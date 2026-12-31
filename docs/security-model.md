# teisync security model

Status: written from the code on `main`, 2026-12-17 (#188), and checked by the internal review of 2026-12-23
(`docs/security-review-2026-12.md`). This is the threat model as built, not as planned.
`docs/research/security.md` holds the research and the plan behind it, and `docs/design.md` §7 and §8.3 hold the
formats. Where this page and the code disagree, the code is right and this page has a bug: open an issue.

Each claim names the code that enforces it. "Server-enforced" means only an honest server enforces it. A
compromised server can drop the check, so a server-enforced claim holds against other users but not against the
operator.

## 1. Assets

| Asset | Where it lives | Protected by |
|---|---|---|
| **Content of private spaces**: records, files, series, notices | Devices (plaintext, in the device database); server and blob store (ciphertext) | Epoch keys (§4); the device database key |
| **Content of readable and server spaces** | Devices and server, in the clear | The server's access rules and the database's encryption at rest. Not end-to-end encrypted, by design |
| **Encrypted fields of readable and server spaces** (`server_encrypt`) | Devices, and the server while it runs, in the clear; the server's database and its backups, sealed | A key per space or person, kept outside the database (`server/fieldkeys`, `server/core/src/fields.rs`) and destroyed to erase |
| **Account root key (ARK)** and everything derived from it | Devices only, sealed by the platform key store | `crates/crypto/src/keys.rs`; never sent except sealed (§4.3) |
| **Device keys** (DSK signing, DBK box) | The one device | Sealed under the AVK in the encrypted device database (`crates/client/src/keys.rs` `open`); the AVK derives from the ARK, which the platform key store keeps (Secure Enclave, Android Keystore) through the host's `KeyStore` port |
| **Epoch keys** of private spaces | Devices, sealed at rest under the AVK (`seal_at_rest` in `crates/client/src/keys.rs`) | Wrapped to member accounts only (hybrid HPKE) |
| **Recovery material** (recovery code, passkey wrap, contact shares) | Envelopes on the server; secrets with the user and their contacts | 128-bit codes, the passkey PRF, Shamir shares sealed to contacts (§4.4) |
| **Sessions and tokens** | Access tokens on devices; refresh token hashes on the server | Signatures, short lifetimes, rotation with reuse detection (`server/auth/src/sessions.rs`) |
| **The admin tokens** (the server's, and one per tenant) | The operator, each app's backend, and the server config | Constant-time comparison of every token (`server/bin/src/admin.rs` `guard`); a tenant's token acts for its tenant only (`Scope`) |
| **Metadata**: who is in which space, when, how much | The server | Not hidden from the server (§5) |

## 2. Actors

| Actor | Trusted for | Not trusted for |
|---|---|---|
| **A user's own devices** | Everything the account holds | — (a lost or stolen device is an attacker once revoked, §6.6) |
| **Other members of a private space** | Reading the space while they are members; writing as their role allows | Reading after removal; forging another member's change; changing membership beyond their role |
| **The teisync server and its operator** | Availability, ordering, and server-enforced checks (§3) | Reading private content; forging a member's change; adding a member or device to a private space unnoticed |
| **The app's backend** (admin API) | Accounts, quotas, space plans, readable-space data, removing devices and accounts, and members of private spaces (an admin's device signs the removal it asks for) | Reading private content (it has no keys); adding members to a private space's key log |
| **The identity provider (OIDC/JWT issuer)** | Saying who signed in | Unlocking keys: signing in is not unlocking (§4.3) |
| **The network** | Nothing | Everything: TLS 1.3 only (`rustls` on aws-lc-rs, hybrid X25519MLKEM768 first) |
| **Anyone on the internet** | Nothing | Everything: every route but health is authenticated, and limits apply (§6.8) |

## 3. Trust boundaries

1. **Device ↔ server (sync and HTTP).**
   - Every request carries a bearer token, checked by `server/auth` on every route.
   - Sync sends the token in `Hello` (`server/gateway/src/lib.rs`), never in the URL.
   - Changes to a private space are `SealedChange`s (`crates/crypto/src/sealed.rs`). The server checks the
     signature with the device's registered key (`check_sealed` in `server/core/src/lib.rs`; `require_device_keys`
     defaults to true). A device that hasn't registered one yet is told to try again, and one that was removed is
     refused. It also checks the device and space in the header against the session, and that the
     account is an active member (`check` there). It never sees a key.
2. **Device ↔ device, through the server.** Key events go in a per-space key log the server orders but can't forge:
   - signed membership entries (`crates/crypto/src/membership.rs`, hash-chained);
   - device certificates signed by the account identity (`DeviceCert`);
   - epoch-key wraps (`delivery.rs`), and the wraps of spaces under a parent (`child.rs`).

   Every device replays and checks every event (`StoreKeyring::check` in `crates/client/src/keys.rs`), and drops
   anything that doesn't verify.
3. **App backend ↔ server (admin API).**
   - A static bearer token (`[admin] token`), compared in constant time.
   - Every call is audited (`/v1/admin/audit`), and so are the device-side events it causes.
   - The admin API reads and writes readable spaces. For private spaces it sees and exports ciphertext only, and
     its read API refuses them (409). A read on behalf of an account applies that account's `Access` checks.
4. **Server ↔ identity provider.**
   - The JWKS is fetched over `https` only, with no redirects and bounded in size and count
     (`server/auth/src/jwks.rs`).
   - Keys come only from configuration: a token header carrying or pointing to a key (`jwk`, `jku`, `x5c`,
     `x5u`) is refused, and so is `crit` (`check_header` in `server/auth/src/tenant.rs`).
5. **Host app ↔ engine (C ABI).**
   - One local RPC boundary (`crates/capi`).
   - Secrets never cross it as bytes, except to the host's `KeyStore` port and the notice keys a notification
     extension asks for (`notice_keys`, or a notice bundle: `METHOD_NOTICE_BUNDLE`).
6. **Server ↔ storage and blob store.** The server trusts its database and object store. Private content in both is
   ciphertext: blobs are sealed chunks under per-file keys (`crates/blobs`).

## 4. Key hierarchy and what each key does

Design §7.1 is the frozen source. In short:

- **ARK**: 32 random bytes per account, never derived from a password. These keys derive from it by HKDF
  (`AccountKeys` in `crates/crypto/src/keys.rs`):
  - **AIK** (Ed25519): the account identity. It signs device certificates, membership entries, recovery envelopes,
    the account box and the recovery-contact list.
  - **ABK** (X25519 + ML-KEM-768): the account's box. Epoch keys and invitations are wrapped to it.
  - **AVK**: seals the key ring at rest.
- **Account box** (`AccountBox`, `delivery.rs`).
  - After a device is revoked, the ABK no longer derives from the ARK. A random box key of generation n+1 is
    sealed to each remaining device's DBK and signed by the AIK.
  - The server keeps the newest generation and refuses a lower one.
  - Since #150, a device removed by the app's backend triggers the same move from the remaining devices
    (`Keys::drop_removed` in `crates/sdk/src/private.rs`).
- **Device keys**: DSK (Ed25519) signs this device's changes; DBK (X25519 + ML-KEM-768) receives the account box.
- **Epoch key EK[n]**: 32 random bytes per space epoch. Change, snapshot, ephemeral, notice and file-key wrapping
  keys derive from it, each with its own label.
  - A new epoch starts on every removal, on a revoke (via the box move), and on demand.
  - Wraps are hybrid: X25519 + ML-KEM-768.
  - A space under a parent has its epoch key sealed once more, under a key derived from the parent's epoch key
    (`ChildWrap`, `crates/crypto/src/child.rs`), for all the parent's members. It starts a new epoch whenever the
    parent does, and when it leaves the parent.
  - Once the log has bound an ML-KEM key to a box, a classic-only wrap to that box is refused as a downgrade
    (`requires_hybrid`).

### 4.3 Signing in is not unlocking

A token proves who signed in. It never gives keys. A new device gets the ARK in one of these ways:

- **Link** (`crates/crypto/src/link.rs`): commit, challenge, reveal, then a six-digit code over the transcript.
  A relaying server that swaps in its own key gets one guess in a million, per request that lives minutes.
- **Recovery code** (`recovery.rs`): 128 bits. The envelope is signed by the AIK, so the server can't swap it.
- **Passkey PRF wrap** (`PasskeyWrap`).
- **Trusted contacts** (`crates/crypto/src/contacts.rs`, #187): a threshold of contacts each return a Shamir share,
  sealed to a one-time key the asking device shows as a code. The server relays sealed shares only.

Each method's envelope is bound to the account identity, which the opener checks after deriving.

### 4.4 Lock everything, start fresh (#151)

- **Repin** (`Action::Repin`): a signed entry that moves every private space to a new identity. Used after a
  suspected ARK compromise when the old identity is still held.
- **Reset**: starts a new identity when the old one is lost. Members see a `ResetNotice` and must accept the new
  identity themselves; the server can't do it for them.

## 5. What the server learns

The server and anyone with its database learn:

- **Accounts:** the account id (derived from issuer and subject), its public keys (card), its devices (ids, public
  keys, names the app gives, last seen), its sessions, and its quota use.
- **Spaces:**
  - the mode;
  - members and roles: the key log is signed but not encrypted, so who invited whom and when is visible;
  - epochs and when they rotate;
  - its limits and stored bytes.
- **Per change:** the cleartext header of a `SealedChange`:
  - space, epoch, change id, device and its sequence, HLC time;
  - a blinded collection (16-byte HMAC under the space key: stable per collection, so it shows which changes touch
    the same collection);
  - the padded size class;
  - the series index (which parent ids have series and how many chunks, §7.2);
  - the months index of a change that touches a collection loading by recency (§6.3): a keyed hash, per epoch, of each
    month the records it touches were made in. It groups the changes of records made in the same month. The hash doesn't
    reveal the month. The server still knows it for certain when the header names one of those records in the clear, in
    the series index or the franking slot (a UUIDv7 id carries its time), and can often infer it otherwise from the
    changes' HLC and arrival times (a record is usually created in the month its id says). So it can tell which creation
    months later changes touch;
  - a franking slot, when the change writes a collection's franking field: the record's id and the sender's commitment
    (§7.6). It is there whatever kinds of space the server is set to tag;
  - any `exposed` fields the schema exposes on purpose.
- **Fetches of old records** in a private space (load by recency, §6.3): which account asks for which months' hashes,
  and when. A device asks for a month's hashes of several epochs together, which can tie them to each other.
- **Files:** chunk counts and padded sizes, and when they are fetched.
- **Ephemeral, presence and notices:** who is online in which space and when; notice sizes and timing. Payloads in
  private spaces are sealed.
- **Recovery:**
  - that an account has a recovery code, passkey wrap or contacts;
  - which accounts are its contacts;
  - when a recovery is asked for, and from whom.
- **Share links (#173):** which space a link was made from and by whom, its expiry, opens, PIN failures and sealed
  size, and when it is opened. The body is sealed under a key that lives only in the URL's fragment. For a link
  with a live part: the channel it follows; the time, size and sending device and account of each copy relayed
  (which it sees for the message itself anyway); how many follow it, from which addresses, and when. Its public
  status says only whether a link has a live part, not which channel. The copies
  are sealed under the link's live key, which also lives only in the fragment.
- **Traffic:** IP addresses and timing, as any server does.

It does not learn record ids (except the parents a series index names and the records a franking slot names), values,
mutation names, file contents or names, collection names, or any key.

## 6. Threats and mitigations, by area

STRIDE letters: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service,
**E**levation of privilege.

### 6.1 Authentication (server/auth)

| Threat | | Mitigation | Code |
|---|---|---|---|
| Forged token with `alg: none`, or HMAC against a public key | S | Each key carries the algorithms it allows. A JWK's algorithms come from its type, and `oct` keys from a JWKS are dropped. `algorithms` pins the list per tenant | `keys.rs` `from_jwk`; `tenant.rs` `verify` |
| Token carries its own key (`jwk`/`jku`/`x5c`/`x5u`) | S | Refused before any key lookup | `tenant.rs` `check_header` |
| ID token used as an access token | S | `token_types` (`at+jwt`) when set; `claim_values` for issuers that mark the kind in a claim (Cognito `token_use`, Keycloak `typ`, Supabase `role`) | `check_header`; `tenant.rs` `principal` |
| Discovery document swapped to point at an attacker's keys | S | `https` only, no redirects; the document must name the configured issuer exactly (OIDC Discovery §4.3); `jwks_uri` held to the same URL rules and never to a loopback host unless the issuer is one; the document is reread on every key refresh | `jwks.rs` `discovered_url` |
| Token for another app or tenant | S/E | `iss` picks the tenant; `aud` (or the tenant's `audience_claim`, with `aud` still checked when present) must be one of the tenant's; `tenant_claim` when set | `tenant.rs` |
| Expired or not-yet-valid token | S | `exp`, `nbf` and `iat` against the server's clock, with leeway (60 s default) | `tenant.rs` `principal` |
| Forged `kid` floods the issuer with JWKS fetches | D | One refetch per issuer every 30 s; stale keys serve meanwhile; fail closed past `jwks_max_stale_secs` | `jwks.rs` |
| Stolen refresh token | S | Rotation on each use; reuse of a rotated token ends the whole family; only SHA-256 hashes are stored; 30 s grace for a lost answer | `sessions.rs` |
| Token for a removed device | S | A removed registered device is refused on every route even before its token expires (#228). Removing a device also ends the account's sessions bound to no device (none passed at exchange, none named by the issuer), also when a refresh races the removal; `POST /v1/auth/logout-all` and the admin API's `DELETE /v1/admin/accounts/{account}/sessions` end every sign-in of an account and close its connections; a sign-in ends after `[sessions] max_family_secs` (180 days) however often it is refreshed (#392). Access tokens already issued lapse within the access TTL | `server/gateway` `principal`; `server/core` `revoke_device_as`; `server/gateway/src/sessions.rs` |
| Stolen or leaked API key | S | 256-bit random secret, stored as SHA-256 only (no slow hash needed at that entropy); bound to one tenant, account and device; optionally read-only (sync reads only, HTTP routes marked as reads only, so new routes refuse it by default); revocation refuses it on every route and closes the device's connections on every node at once, with an hourly re-sign-in as a backstop; never exchangeable for a session; never the person: it can't reset or change the account's identity or box, read or change its recovery material, passkey wraps, contact set or recovery asks, link a device or remove one (`rest::person`, #188); refused once its tenant leaves the configuration; `tsk_` prefix for secret scanners; shown once. An unknown key costs one indexed lookup before any per-account limit: where clients are untrusted, turn on the address scope of `[limits]` | `server/bin/src/api_keys.rs`; `server/gateway/src/rest.rs` `principal`; `lib.rs` `reads` |
| Support staff act for a user without consent, or beyond it | S/E/R | Nothing is issued until the user approves on their own device with their own sign-in (an API key or support access can't approve); the access token is opaque (`tss_`), stored as SHA-256, checked on every use, read-only unless the request asked for more and the user approved that request, bounded to the approved window (at most 24 h), acts as its own device of the account, can't become a session, and over HTTP is taken only by data routes that opt in (the read API, files), never keys, recovery, identity, devices or links, so it never gets the account's keys; the user sees when it was last used and revokes it at once; the request token (`tsr_`) is useless without approval and the admin token; every step audited | `server/bin/src/support.rs`; `server/gateway/src/support.rs`; `SupportRequest::apply` |
| Admin token guessed or timed | S/E | Constant-time comparison. The token's length can leak; use a long random token | `admin.rs` `guard` |
| One client floods the API or sync | D | GCRA rates per address, connection, device, account and tenant (§8.3), cluster-wide through Valkey; judged narrowest first, so a client refused at its own scope can't drain a shared bucket; `X-Forwarded-For` only from `trusted_proxies`; per-node limits (never open) when Valkey is down | `server/core/src/limits.rs`, `server/gateway/src/ip_gate.rs` |

### 6.2 Private spaces (crates/crypto, crates/client)

| Threat | | Mitigation | Code |
|---|---|---|---|
| Server reads content | I | XChaCha20-Poly1305 under epoch keys; the header is AAD | `sealed.rs` |
| Server or member forges a change as another device | S/T | Ed25519 by the device's DSK over header, nonce and ciphertext; the DSK is certified by the account identity; devices check the certificate's account is a member | `sealed.rs` `open`; `keys.rs` `check` (`KeyPayload::Device`) |
| Server delivers a change from an account that may not write (a reader, a removed or demoted member) | E | Devices open a sealed change only if the certifying account held a role in the space kind's `write_roles` from the change's epoch on; removals and demotions start a new epoch. Bounded, not closed, for removed members and revoked devices (R1) | `seal.rs` `open`; `keys.rs` `may_write`; `membership.rs` `held_since` |
| A writer gets a change in a collection its role may not write past the server | E | The admin-signed rules policy of the change's epoch lists the restricted collections blinded under the epoch, with their roles; the server refuses a sealed change whose header names one its author's role isn't listed for. Devices refuse a header whose collection isn't the first op's, and check every op. Not closed: the header names the first op's collection only, and an epoch started by a member who isn't an admin has no policy until an admin's device signs one (R1) | `server/core/src/lib.rs` `check`, `policies_for`; `crypto/src/policy.rs`; `client/src/seal.rs` `open` |
| An app on older rules writes, or reads, a private space after the rules tightened (a downgrade) | E/T | The policy carries a minimum rules version (the space kind's `min_rules`): the server holds back sealed changes from sessions on an older schema, and devices on one neither seal nor open there. Devices and the server take a policy only from an admin, with a higher number and a minimum not lower than the one held | `server/core/src/keys.rs` `post_keys`; `client/src/keys.rs` `check`, `min_rules`; `client/src/seal.rs` |
| Server changes the header (space, device, time) | T | The header is AAD and signed; devices also check the body agrees with the header, the series index and the franking slot | `crates/client/src/seal.rs` `open` |
| Server leaves changes out when it hands an old record back (load by recency, §6.3) | T | The device keeps a digest of each change it applied to the record and takes no answer without one of them. Not covered: changes that only hold series chunks. An answer without those brings the record back with chunks missing, and the device doesn't notice; it can't add or alter any | `crates/store/src/recent.rs` |
| Server adds a member to a private space | E | Membership is a hash-chained log signed by admins. The server's member table controls delivery only; an account the log doesn't name gets no epoch key | `membership.rs` |
| Server rolls back or forks the key log | T | Hash chain and indexes. A fork shows as a conflict on devices that saw the other branch. It is not detected across devices that never compare (R3). A restore (a new backend epoch, which only the server attests) rolls nothing back: devices keep every entry and key they verified, seal nothing below the newest epoch they hold, and seal nothing in the space until the server's log extends theirs again; members relay the entries it lacks (the server takes another account's signed entry from an active member at the next index, and a wrap only from its recipient). A fork keeps the space sealed until the server's branch removes again whom the device saw removed, with an epoch started after, every branch entry was signed with standing the device's own log grants, the branch gives no account another standing than that log does, and box moves (revoked devices) are on it again, with an epoch after (a removed or demoted admin can't sign itself or a puppet back in; a lost demotion is made again by an admin). Until it heals, the space stays locked: it seals nothing, and its writes wait on devices (#184) | `membership.rs`, `crates/client/src/resync.rs`, `post_keys` |
| Removed member keeps reading | I | Removal starts a new epoch wrapped only to the remaining members | `Keys::change`, `rekey` |
| The app's backend removes or bans a member of a private space (admin API), but the signed log still names it | I | The server puts a `RemovalRequest` in the key log: members' devices seal nothing new and the server takes no change under the current epoch until an admin's device removes the account, which starts a new epoch; the ban stays a ban (#396). The backend is trusted for membership: a server can ask admins' devices to remove a member, as it can stop delivering to one | `crates/crypto/src/identity.rs` `RemovalRequest`; `removal_requests` in `crates/client/src/keys.rs`; `server/core/src/keys.rs` `request_removal` |
| A device seals under a key a removed member or revoked device holds (it was offline during the removal, or the new epoch's key hasn't reached it) | I | Devices seal only with the key of the log's epoch, and nothing while a rotation is due or that key is missing; after a reconnect a private space with writes waiting reads its key log to the end before sealing; the server refuses for now (`conflict`, retryable) a change sealed under an older epoch, or under the current one while a rotation is due, and the device seals it again (#188) | `current` in `crates/client/src/keys.rs`; `key_gate` in `crates/client/src/engine.rs`; `server/core/src/policy.rs` `stale` |
| A member puts its own key on another account's device | S/D | A device id another account certified in the space stays that account's (unless it moved to a new identity, `Repin`) | `check` (`KeyPayload::Device`) in `crates/client/src/keys.rs` |
| A second wrap swaps an epoch's key | T/D | The first key of an epoch stays | `check` (`KeyPayload::Epoch`) in `crates/client/src/keys.rs` |
| Lost device keeps reading | I | Revoke moves the account box to a random key the device doesn't get, and rotates each private space. Since #150 this also happens when the backend removes the device | `private.rs` `rekey`, `drop_removed` |
| Classic-only wrap to downgrade post-quantum protection | I | Refused once the log binds an ML-KEM key to the box | `requires_hybrid` |
| A member of a parent space is removed and keeps reading its children | I | Each child starts a new epoch under the parent's new one, by any remaining member; devices in the parent seal nothing in a child until it has | `pending_rotations`, `current` in `crates/client/src/keys.rs` |
| Server takes an epoch of a child space from a stranger | E | Devices in the parent check its author against the parent's log, and seal only with the key of the log's newest epoch; members outside the parent take keys only from an admin of the child | `rightly_started`, `open_child` in `crates/client/src/keys.rs`; `membership.rs` `Starter` |
| Wrap by an account that may not hand out the epoch key | E | Only an admin, or the epoch's rotator, may wrap (`may_wrap`), checked by devices and the server | `membership.rs`; `server/core/src/keys.rs` |
| Ciphertext length leaks content | I | Padding to size classes; zstd before padding | `sealed.rs` |

### 6.3 Invitations and invite codes

| Threat | | Mitigation | Code |
|---|---|---|---|
| Server redirects a claimed code to its own account | S | The claim carries a MAC under the invite key, which the server never sees (derived from the code, one-way) | `invite.rs` |
| Code guessed | S | 80 bits; claims rate-limited per account (`[limits.invite]`); single use; expiry | `server/core/src/invites.rs` |
| Offer changed (space, role) | T | Sealed under the invite key; the admin device checks it before writing the signed `Invite` | `invite.rs` |
| A used claim acts again (the server puts it in the log once more, or a new admin device reads it on its way through the log) and invites back someone removed | E/I | A claim acts once: devices remember the invite ids of the genuine claims they saw (MAC checked), so the same invite's claim again is dropped, and a kept claim acts only while no entry since it came names the claimant. A former member comes back by a new code (#386) | `checked_claim` in `crates/client/src/keys.rs` |

### 6.3a Share links (#173)

| Threat | | Mitigation | Code |
|---|---|---|---|
| Server reads a shared snapshot | I | Sealed on the device under a random link key; the key is in the URL fragment, which browsers never send | `server/core/src/shares.rs` |
| Link id guessed | I | 128 random bits; reads rate-limited per link, and per tenant only for links that exist (`[limits.share]`), so made-up ids can't use up a tenant's reads; the body is sealed anyway | `server/gateway/src/shares.rs` |
| A found link opened by the wrong person | S | Optional PIN: the server compares a check that needs the link key and the PIN, and locks the link after 5 misses, so it can't guess the PIN offline; opens capped; expiry; revoke deletes the body at once | `server/core/src/shares.rs` |
| The reader page runs injected code or leaks the secret | T, I | One static page for every link; its own script only (CSP `script-src 'self'`, `connect-src 'self'`, no framing); content shown with `textContent`, images of four types from blob URLs, anything else saved as `application/octet-stream`, never rendered as a page; `no-referrer`; the fragment is dropped from the address bar once the link opened | `server/gateway/src/reader/` |
| A body moved to another link, or changed | T | AES-256-GCM with the link id as associated data; the reader checks the id in the URL against the secret's | `crates/crypto/src/share.rs` |
| Concurrent guesses get past the PIN or open caps | S | The store reads the link, compares and counts in one transaction (row locked), so 5 wrong PINs lock it however many arrive at once | `server/storage/src/types.rs` (`ShareLink::gate`) |
| An expired body stays in the database and its backups | I | A sweep deletes lapsed links with their bodies every 10 minutes; the last open empties the body | `server/bin/src/share_sweep.rs` |
| Link preview in a chat app spends an open | D | Opening is a POST from the reader page; the status `GET` counts nothing | `server/gateway/src/shares.rs` |
| A demoted or removed admin's links stay open | E | Each read checks the link's maker is still an active admin of the space; otherwise the link is deleted | `server/core/src/shares.rs` |
| Server reads a link's live part | I | Each sending device seals a copy of each message under the link's live key (HKDF of the secret, `link/live`), not the space's key; the server relays ciphertext | `crates/crypto/src/share.rs`, `crates/sdk/src/share_live.rs` |
| A link holder reads another channel or space | I, E | The holder gets no space key; a copy binds the link id, channel, device and seq; copies go out on the link's topic in the sender's space, and a stream keeps only its link's channel, so a copy forged onto another channel, space or link reaches nobody | `server/gateway/src/share_live.rs` |
| Someone with only the link's path follows it | S | Following takes proof of an open (SHA-256 of the sealed body, which only a counted open returns, with the PIN when there is one); max opens caps who follows | `server/core/src/shares.rs` (`follow_share`) |
| A revoked, lapsed or locked link keeps streaming | E | A revoke (members' or admin API) ends its streams at once over the bus; each stream checks the link every 5 s and ends at its expiry | `server/gateway/src/share_live.rs` |
| Server reorders, replays or misattributes live copies | T | The seal binds the device and its seq; the reader drops a copy not newer than the last from that device and shows the sealed send time, so a replayed copy shows its age. The server can still drop or delay copies | `crates/crypto/src/share.rs`, `server/gateway/src/reader/reader.js` |
| Followers exhaust a node | D | Connects share the link's and tenant's `[limits.share]` rate; at most 32 streams per link and 10,000 per node; at most 8 copies per message, each within twice the channel's `max_bytes` plus 160 bytes (3.5 KiB at most), only for messages within the channel's rate | `server/gateway/src/share_live.rs` |

### 6.4 Device linking and recovery

| Threat | | Mitigation | Code |
|---|---|---|---|
| Server in the middle of a link | S | Commitment before challenge; six-digit code over the transcript; or a QR code carrying the key | `link.rs` |
| Server swaps a recovery envelope | T | Envelopes signed by the AIK; the opener checks the identity it derives | `recovery.rs` |
| Brute-forcing a recovery code offline from the envelope | I | 128 random bits (no password) | `recovery.rs` |
| Contacts collude to recover an account | E | Threshold chosen by the owner. Each ask needs the asking device's code, typed by each contact; asks expire in 10 min, at most 8 open | `contacts.rs` (crypto and server/core) |
| Server collects shares | I | Each share is sealed to the asking device's one-time key; the server relays ciphertext | `contacts.rs` |

### 6.5 Files (crates/blobs, server/blobstore)

| Threat | | Mitigation | Code |
|---|---|---|---|
| Blob store reads files | I | Per-file random keys, carried in the sealed change; sealed chunks and manifest | `crates/blobs` |
| Chunk swapped or reordered | T | Chunks bound to the manifest and their index | `crates/blobs` |
| Deduplication across spaces leaks equality | I | Content-defined chunking keyed per space | `crates/blobs` |
| Someone who learned a file's id adds it to a space of their own, downloads it, or keeps it from deletion | I | A file some space holds already is added or uploaded to only by someone who reads it there (#188). Not closed: a file no space holds yet (uploaded, not yet committed) goes to whoever commits it first, and is bound to the account that first asked to upload it: only that account commits it, checked in the commit's transaction (#395). Not closed: a member who sees the record before the owner's device first asks to upload can take the id (integrity and availability, not confidentiality) | `server/gateway/src/files.rs` `may_take` |

### 6.6 Devices

| Threat | | Mitigation |
|---|---|---|
| Stolen locked device | I | The account root key is in the platform key store; device and epoch keys are sealed under the AVK (derived from it) in the device database, which is itself encrypted (sqlite3mc, `cipher` feature) with a key from the key store |
| Stolen unlocked device, or malware in the app's sandbox | I | Out of scope for data already on it. Revoke or backend removal stops new data (§6.2) |
| Secrets in logs | I | The field classes in §6.9; Debug impls redact keys and tokens (`Secret32`, `RefreshToken`, `PushTarget`) |

### 6.7 Admin API and the app's backend

| Threat | | Mitigation |
|---|---|---|
| Leaked admin token | E | Full control of readable data and accounts, but no keys to private content. Rotate the token; every call is audited. A tenant's own token (`[[admin.tenant]]`) reaches only that tenant, so one app's backend leaking its token exposes no other app's data |
| Admin removes a device to cut a user off | D | By design (sign-out). Audited; the user's other devices rekey (#150) |
| Admin erases an account | D | By design; audited |

### 6.8 Denial of service

| Threat | Mitigation | Code |
|---|---|---|
| Floods of requests | Token buckets per connection, account and tenant; `429` with `Retry-After`; `quota` errors with `retry_after_ms` | `server/core/src/limits.rs` |
| Huge frames or changes | Largest frame and change caps; `too_large` refusals | `limits.rs` |
| Storage exhaustion | Space, account and tenant byte quotas; per-collection record caps in readable spaces | `record_limits.rs` |
| Slow TLS handshakes | Off the accept path, 1024 at once, 10 s each | `server/bin` |

### 6.9 Logs, metrics and traces (#193)

The server's logs (text or JSON lines), its Prometheus metrics and its OpenTelemetry spans go to systems with wider
access than the database: log stores, dashboards, a collector run by someone else. Every field they carry belongs to
one of these classes, and the class decides where it may go.

| Class | Examples | Logs and spans | Metric labels |
|---|---|---|---|
| Ids | tenant, space, account, device, change, connection and request ids; notification and job ids | Yes, as fields | Never (a series per id) |
| Words the server chose | operations, outcomes, error kinds and codes, close reasons, route templates (`/v1/spaces/{space}/notify`), table names, push platforms and senders, notification classes | Yes | Yes |
| Counts, sizes and times | rows, bytes, attempts, durations, sequence numbers | Yes | As values, never labels |
| Operator settings | listen addresses, issuer URLs, the files directory or bucket, event feed names | Yes (startup lines, feed names) | Feed names only |
| Error messages | storage, protocol and auth errors | Yes: they name ids and kinds, never values | The kind only |
| Credentials | sign-in tokens, session access and refresh tokens, the admin token, webhook and relay secrets, signing secrets and keys, the files secret and presigned URLs, invite and link codes, push tokens | **Never** | **Never** |
| Keys | account root keys, device and epoch keys, recovery codes and envelopes, passkey outputs | **Never** (the server never holds most of them) | **Never** |
| Values | record field values, change and record bodies, file contents, event payloads, a notification's `disclosed` fields, request and response bodies | **Never** | **Never** |
| Ciphertext | sealed changes, wraps, sealed notifications, share link bodies | **Never** (opaque, and bulky) | **Never** |
| Paths and queries | the request path with its ids, query strings | Never: the route template stands in | Never |
| Replies from elsewhere | a webhook receiver's or the relay's reply | The HTTP status only (a reply may echo what was sent). The webhook reply's first 300 characters are kept with the events, which the admin API shows | Never |

Rules that hold this up:

- A field goes in only when its class allows it; a new kind of field picks its class in review.
- Errors are logged by their `Display`, which names ids and kinds, never a value; HTTP clients drop the URL from
  their errors (`without_url`), since a URL can hold a secret.
- Types that hold secrets redact them in `Debug` (`Secret32`, `RefreshToken`, `PushTarget`, the authenticator's
  keys), so `?value` can't leak one.
- `x-request-id` from a caller is kept only when short and plain (1 to 64 letters, digits, `.`, `-`, `_`);
  otherwise the server makes its own.

The sync inspector (#194, `GET /v1/admin/inspect` and its page) shows operators the same classes as the logs: ids,
words the server chose, counts and times, and the server's error messages. Of push targets it shows the platform and
the outcome's word (`sent`, `gone`, `retry`, `failed`), never the token or the service's reply; of API keys and support
requests their states and times, never a secret's hash or the request's reason; of subscriptions the stream's name,
never its parameters. `server/bin/tests/inspector.rs` plants values, a push token, an API key, a support token and a
private space's plaintext and checks that no answer carries any of them.

`server/bin/tests/redaction.rs` runs the flows that handle these classes (the sync handshake, a readable write sent
to a webhook with its values and echoed back by the receiver, a private-space write, a device with a push target, a
sealed notification through the relay, a session exchange and refresh, admin calls including a feed defined with its
secret) with `RUST_LOG=trace` and JSON logs, and with `otel` every span posted to a collector, and checks that none
of the tokens, secrets, keys, values or sealed payloads appear in the logs or in the spans.

## 7. Open risks

Known gaps, in rough order of weight. Each is either accepted by design or tracked.

- **R1. Write rights in private spaces are bounded by epoch on devices.**
  - Devices open a sealed change under epoch E only if the account that certified its device held a writing role
    (the space kind's `write_roles`) at some point of the log from E's start on (#246). A reader's changes never
    open while it stays a reader. Promoted later, it could have a colluding server deliver changes it sealed as a
    reader under earlier epochs: a promoted writer's device may still seal with an older epoch's key, so devices
    can't refuse those without refusing valid history.
  - A sealed change carries its epoch, not a position in the key log, and the server orders both logs. So a removed
    or demoted member, with a colluding server, can still add changes under the epochs in which it could write: they
    look the same as ones it wrote then. A removal and a demotion each start a new epoch, which ends that window.
  - The same holds per op where a collection has an `access` table (#166): a sealed op opens only if its author
    held a role that may make it from the change's epoch on, and a role change that takes a right away starts a new
    epoch.
  - What the server enforces of those tables (the rules policy, #166) is a check on the header's collection, the first
    op's, per epoch. An epoch a member who isn't an admin started has no policy until an admin's device is online and
    signs one; until then the server checks `write_roles` there only, and keeps what it took in that window. Devices
    check the full rules either way, so this bounds what the server stores and relays, not what members accept.
  - The space kind a device checks against is the one the server lists at the handshake: an app whose kinds give
    different roles the right to write trusts the server for which kind a space is.
  - A device certified before devices kept the certifying account (stores from before #246) is checked on its
    certificate alone, as before.
  - Closing the rest needs an ordering the server can't fake (server-signed acceptances checked against key
    transparency, with R3).
- **R2. A device whose account box moved can still sign.** A revoked device's certificate stays valid inside each
  space while its account is a writer. It holds no key of an epoch started after the revocation, so it falls under
  R1's bound: with a colluding server it can add changes only under epochs from before.
- **R3. No key transparency.** A server can show different devices different key logs, or different account cards.
  Devices detect a fork only when they meet both branches. Key transparency (AKD-style) is planned (research
  §1, "server adds a fake device").
- **R4. Metadata.** §5 is what the server learns. Sealed sender and traffic padding are out of scope because the
  server must check write rights.
- **R5. Readable spaces are not end-to-end encrypted.** That is their definition. Apps choose the mode per space.
  `server_encrypt` (design §5.1) protects chosen fields in the database and its backups, not from the server: a running
  or compromised server has the keys, and the bus carries small changes in clear between nodes.
- **R5a. What a destroyed field key doesn't reach.** Devices' copies, values stored before the field was encrypted, and
  backups of the key directory or key service made before. Their retention bounds crypto-shredding. Other nodes may
  open values with a destroyed key for up to 60 seconds.
- **R6. Admin token length.** The comparison is constant time but returns early on a length mismatch, which shows
  the token's length. Use a fixed-length random token.
- **R7. Forward secrecy is per epoch, not per message.** History stays readable to members on purpose (research
  §5.4).
- **R8. Recovery contacts are social.** A threshold of colluding contacts, with the asking device's code each time,
  can recover the account. Owners choose the threshold.
- **R9. External audit.** Not yet done (#399). The internal review is `docs/security-review-2026-12.md`.
- **R10. A member of a child space who isn't in its parent trusts the server for who in the parent may write.** It
  doesn't see the parent's log, on purpose. With a colluding server, an account that holds the child's current epoch
  key could add changes that only such a member's devices take (#282). It can't give them an epoch key.

- **R11–R13** (a backend's removal of a private-space member, sessions bound to no device, files before their first
  commit), found open by the review of 2026-12-23, are fixed (#396, #392, #395). What #395 leaves open is in §6.5.

## 8. Keeping this page true

Change this page in the same PR as any change to:

- the key hierarchy, envelopes or wraps;
- what the server stores or sees;
- an authentication path;
- the admin API's powers.

New open risks get an issue and a line in §7.
