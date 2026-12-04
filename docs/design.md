# teisync design

Status: draft. This is the working design; the protocol and APIs will change before 1.0.

teisync is a local-first sync engine in Rust with optional end-to-end encryption. Its first two users are
Teiride (a riders' app: garages, rides, papers, medical ID, family safety, messages) and Tithipatra (a calendar app
with families and organisations). Both shape the requirements in §8; nothing app-specific lives in the engine.


## 1. What it promises

| Promise | Measure |
|---|---|
| **Never loses an accepted write** | Zero lost changes in deterministic simulation (seeds per PR, 100k nightly) and in production audits |
| **Local first** | Every read local; a write applied locally in < 5 ms p95; the app works offline for any length of time |
| **Live** | A change on one online device visible on another in < 1 s p95 |
| **Private when asked** | Any space, collection or field can be end-to-end encrypted; the server then stores and orders ciphertext only |
| **Cheap** | An idle device makes no requests except a heartbeat on an open socket; a quiet day moves no data; zstd with trained dictionaries |
| **Small and fast** | Client library under 4 MB compressed per platform; cold open of a 100 MB database under 150 ms; 10k-row bootstrap page applied in under 100 ms on a mid-range Android |
| **Battery-kind** | Pushes batched and coalesced; background work only on OS schedulers and push; no polling |
| **Compatible** | The current protocol and the two before it; old clients never erase fields they don't know |
| **Provable** | Convergence and no-loss checked by simulation and property tests; merge rules commutative, associative, idempotent |
| **Configurable** | Everything below in §3 is configuration, not a fork |
| **Everywhere** | iPhone, iPad, Mac, Android, Windows, Linux and the browser from one core; watches through their phone (§8) |
| **For both apps** | Teiride's and Tithipatra's schemas and simulations run in teisync's CI (§8) |

## 2. Shape

```
teisync/                           (public repository, Apache-2.0 OR MIT)
├─ crates/
│  ├─ foundation     ids (UUIDv7), HLC, errors, time, bytes
│  ├─ schema         collections declared once (a Rust macro and a TOML/JSON form): fields, merge kinds,
│  │                 privacy, load strategy, write rules, indexes; generates SQLite and Postgres SQL,
│  │                 wire types, Swift/Kotlin/TypeScript types, docs
│  ├─ mutations      generic and named mutations; deterministic; same code on device and server
│  ├─ store          SQLite: encrypted at rest (SQLCipher-compatible), migrations, pending queue, change
│  │                 tags, live queries with incremental re-evaluation
│  ├─ crypto         device keys, space keys, MLS groups (OpenMLS), sealing, signing, rotation, recovery
│  │                 envelopes, consent grants; RustCrypto primitives; no home-made crypto
│  ├─ blobs          chunked, content-addressed, encrypted files; resumable up and down; per-space dedupe
│  ├─ proto          Protocol Buffers frames; buf lint and breaking checks
│  ├─ client         push, pull, rebase, cursors, bootstrap, subscriptions, presence, backoff, scheduling
│  ├─ packs          signed one-way data packs (Ed25519, TUF-style): fetch, verify, install, roll back
│  ├─ transport      WebSocket and HTTP; later LAN (mDNS) and Bluetooth peer sync behind the same trait
│  ├─ ffi            UniFFI bindings: Swift (XCFramework), Kotlin (AAR)
│  └─ wasm           browser build: OPFS SQLite, leader tab, WebCrypto keys
├─ server/           the sync service: stateless nodes (api, gateway, worker), Postgres, Valkey, object storage
├─ sim/              deterministic simulation of devices and server (turmoil, proptest)
├─ examples/         a notes app on iOS, Android and web; a self-host compose file
└─ docs/             protocol spec, security model, threat model, configuration reference, guides
```

## 3. Configuration: everything an app can choose

| Level | Setting | Options |
|---|---|---|
| **Space** | Mode | `private` (E2EE; server sees ciphertext) or `readable` (server validates and can act on values) |
| | Members and roles | Owner, admin, writer, reader, custom roles with per-collection rights |
| | Group keys | Single-member symmetric key; MLS for several members |
| | History window, trash | e.g. 90 days and 30 days |
| | Quotas | Records, bytes, blobs, devices |
| **Collection** | Privacy | Inherit the space, or force `private` inside a readable space (a private note in a club) |
| | Load | `instant`, `lazy`, `on_demand`, `pinned` (always on every device, e.g. medical ID) |
| | Write rule | Who may create, update, delete; server-run in readable spaces, device-checked and signed in private ones |
| | Retention | Keep forever, or expire after N days |
| **Field** | Merge kind | `lww` (per-field last writer wins by HLC), `max`, `min`, `counter`, `set`, `intent` (ordered ops), `order` (fractional index), `ref`, `immutable`, `text` (Loro), `append` |
| | Exposure in private spaces | Hidden (default) or **exposed metadata** the app names on purpose (a coarse date bucket for server-side filtering); every exposed field is listed in the space's privacy manifest |
| | Limits | Length, range, required |
| **Server** | Storage | Postgres (production); SQLite (single-node self-host and tests) |
| | Blobs | S3-compatible (R2, MinIO, AWS), or the filesystem |
| | Auth | Any OIDC or JWT issuer with JWKS; DPoP-bound tokens |
| | Push | APNs, FCM, web push, or a webhook; encrypted payloads for private spaces |
| | Hooks | Server-side mutations and outbox events for readable spaces; none can read private data |
| **Client** | Transports | WebSocket first, HTTP fallback, LAN and Bluetooth later |
| | Scheduling | Sync on foreground, push, OS background tasks; Wi-Fi-only for blobs; data saver |
| | Recovery methods allowed | See recovery-and-access; the app picks which to offer and which are required |
| | Telemetry | Hooks for metrics and tracing; never field values |

The same schema file declares all of it, so a reviewer sees in one place what each app syncs, what the server can
read, and why.

## 4. How a write works

As in Tithipatra's design (mutations applied locally at once, pushed in order, the server assigns a gap-free sequence
per space, devices rebase pending mutations on what the server accepted), with two additions for private spaces:

1. **Sealed changes.** The device encrypts each change with the space's current epoch key and signs it with its
   device key. The server checks the signature, the device's membership and role, the size and the quota, assigns
   the sequence number and stores the ciphertext. It can't re-run the mutation; other devices validate when they
   apply, and refuse (and report) anything invalid.
2. **Snapshots by clients.** After the history window, a member device compacts the log into an encrypted snapshot
   (the server can't). Fingerprints cover change ids and ciphertext hashes, so the server can still detect and
   repair divergence without reading.

## 5. The data layer in the apps

**Decision: the Rust core owns the synced database; the apps read and write through it.**

| Option | Read speed | Write and sync correctness | Encryption at rest | Effort | Verdict |
|---|---|---|---|---|---|
| A. Keep GRDB and Room, Rust does sync and crypto only | Fastest native reads | Two writers on one schema: every write path must also log mutations; easy to get wrong | Both stacks need SQLCipher | Low now, high forever | No |
| **B. Rust owns the database; apps use a generated typed API with live queries** | Fast (one FFI call per query result; rows decoded in Rust, passed as compact structs) | One writer, one schema, one set of rules on every platform | One implementation | Medium, once | **Yes** |
| C. Rust owns writes; apps read the same file with GRDB and Room read-only | Fastest | Good | Both read stacks need the key | Medium | Fallback if B misses its read budget |

Why B: correctness of sync depends on every write going through mutations; one owner makes that structural rather
than a convention. matrix-rust-sdk (Element X) proves this shape in production on iOS and Android.

**Budgets that decide it** (spike S0, on a 2019 mid-range Android and an iPhone 12):
- a query returning 500 rows reaches Swift or Kotlin in < 8 ms p95;
- a live query re-emits after a single-row change in < 4 ms;
- scrolling a 10k-ride list at 120 Hz drops no frames (the list pages through the API).

If B misses a budget for a specific screen, that screen reads through option C for that query only.

**Moving Teiride over:** table by table behind a feature flag; a one-time import writes every existing row through
`space.import@1`, keeping `uid` and `updated_at`; GRDB and Room are removed when the last table moves.

## 6. Security

- Threat model published with the code: a curious or compromised server, a stolen device, a malicious member,
  network attackers, supply-chain attacks.
- Audited libraries only (RustCrypto, OpenMLS, vodozemac where useful); constant-time code; zeroised secrets.
- Fuzzing of every decoder (cargo-fuzz), mutation testing of merge and rebase (cargo-mutants), sanitizers in CI.
- `cargo-deny` for licences and advisories; reproducible builds of the client libraries; signed releases.
- A security policy and disclosure address from the first public commit; an external audit before 1.0 and before
  Teiride launches sync.

## 7. Open source

- **Licence:** Apache-2.0 OR MIT (the Rust ecosystem's norm; patent grant from Apache; easy to adopt).
- **Repository:** `teispace/teisync` on GitHub. Public from the first usable milestone (S1), with design docs public
  earlier.
- **Governance:** maintained by Teispace; contributions under the DCO; semantic versioning; the protocol versioned
  separately from the libraries.
- **What stays private:** nothing in teisync. Teiride's schema, server configuration and keys live in Teiride's
  repositories.

## 8. One engine, two apps

| Need | Teiride | Tithipatra | How teisync covers both |
|---|---|---|---|
| Platforms | iPhone, Android, Apple Watch, Wear OS; web later | iPhone, iPad, Mac, Android, Windows, Linux (Tauri), web | One Rust core for every target: Apple (iOS, simulator, macOS), Android (4 ABIs), Windows and Linux (x86_64, aarch64), `wasm32`. Watches run no engine: the phone relays a small, signed snapshot (WatchConnectivity, Wear Data Layer). A standalone Wear OS mode can link the Android library later |
| Privacy | Private (E2EE) by default | Readable, with per-role field visibility (for example birth details) | Space mode per space; in readable spaces, field visibility per role, checked by the server on every write and delivery |
| Data shape | High-volume appends (ride points, OBD logs, messages), big blobs (paper photos, tracks), live location | Small records; the whole space on every device | Merge kinds `append` and `lww`; load strategies; blobs; ephemeral channels |
| Spaces | Personal, family, club, ride group, chat, business (shop, workshop), and a **bike** space that moves to a buyer | Person, family, organisation (a practice) | Generic spaces with roles; **space transfer** and **move records between spaces** are engine features, not app code |
| Host core | teiride-core | `tithipatra-core`: its own megazord, `#[api]` macro, `Watch` and `Subscription` streams, runtime ports | teisync ships as plain Rust crates with no UniFFI types of its own; the host core's facade exports what its app needs (§11) |
| Server | Backend modules in any language | Rust sync service on Postgres | The teisync server is its own Rust service; the rest of a backend talks to it through outbox events, webhooks and server mutations |
| Accounts | Required | Guests allowed | A local-only space plus `space.import@1`; an app that has no guests simply never creates one |
| Reference data | Vehicles, tax, prices, guides | Calendar packs | `packs` crate: one signed-pack format |
| Scale | Millions of riders, live location | 5M accounts, 1.9M sockets | Shard by space; stateless nodes; the same protocol from one node to many regions |

**Rules that keep it general:**
- Nothing app-specific in teisync. A need becomes configuration or an extension trait, and goes in only when it
  makes sense for any app.
- **Both apps' schemas are test fixtures in teisync's CI** (Teiride's and Tithipatra's `model`), with their
  simulations. A change that breaks either app fails the build.
- Tithipatra's sync design is the starting contract. Where teisync differs (E2EE, blobs,
  transfer), the difference is additive, so Tithipatra can adopt S1 without changing its own design.

## 9. Robustness: every hard case

| Case | What teisync does |
|---|---|
| Offline for months | Pending mutations kept on disk, never dropped; on reconnect they rebase. If the device's cursor is older than the history window, it bootstraps from a snapshot and re-pushes its pending mutations (they are intents, so they re-validate) |
| App killed mid-write, battery dies | The data change and its pending mutation commit in one SQLite transaction; nothing is half-written |
| Retry sends a push twice | Mutation ids are idempotent; the server answers the second with the first result |
| Device clock wrong (years ahead or behind) | HLC with a drift bound: the server returns its time with every response, devices correct their offset, and an HLC more than 5 minutes ahead of the server's is refused and re-stamped, so one bad clock can't "win" every edit forever |
| Two devices edit the same field | Per-field merge kinds: `lww` by HLC; `max` for odometers; `counter`, `set`; `intent` for ordered edits. Fields the app marks **review** keep both values and show a "choose one" prompt |
| Edit and delete at the same time | Delete wins with a tombstone; the record sits in Trash (30 days) and can be restored. An app can choose "edit restores" per collection |
| Unique values (one plate number per bike) | Readable spaces: the server refuses. Private spaces: can't be enforced offline, so duplicates are detected on merge and offered to merge or keep |
| Money, points, stock | Never merged on devices: server-authoritative readable spaces with named mutations; the device shows "pending" until accepted |
| Removed from a space while offline | The server refuses pending writes into it; the device keeps them in "Couldn't sync" with the reason, and offers to copy them to the rider's own space |
| A new app version adds fields or mutations | Unknown fields are stored and passed through, never erased; mutations are versioned (`@2`) with upcasters; the server accepts the current and two previous protocol versions |
| Old app meets new data it can't show | It keeps the data intact and shows "Update Teiride to see this" where needed |
| Server restored from a backup | Devices ahead of the server detect it (existence check) and repair; their pending and acknowledged changes re-push |
| Compromised or buggy server | Private spaces: it can't read or forge changes (signatures, AEAD). Gaps or withheld changes are caught by per-device hash chains and member-to-member fingerprints, and reported |
| Malicious or buggy member device | Signed changes; every device re-validates write rules on apply; invalid changes are refused and reported; a member can be removed and keys rotated |
| Device storage full | Writes fail cleanly with a clear error; lazy caches and downloaded blobs are evicted first; the database never corrupts |
| Local database corrupted | Integrity check on open; the pending journal is kept in a separate small file; the database rebuilds from the server and re-applies the journal |
| Large account (10 years of rides) | Hot set first (seconds), the rest lazily; resumable pages; server- or member-built snapshots |
| Reinstall or new phone | Recovery (recovery-and-access), then bootstrap. Device keys are "this device only", so a restored phone backup becomes a new device rather than a clone |
| Sign-out with unsynced changes | Tithipatra's flow: wait until saved, or discard listed changes, or cancel |
| Several accounts on one device | One database file and key set per account; nothing shared |
| iOS background limits, Android Doze | Correctness never depends on background time; sync runs on open, on push (silent push within budget), and on OS schedulers |
| Extensions: widgets, notification extension, Live Activities, CarPlay, Android Auto, watch | They never open the main database for writing. They read a small snapshot the core writes to the App Group (Android: a read-only provider); the notification extension decrypts with keys shared through a keychain access group, within its memory limit (S0 spike) |
| Big blobs on mobile data | Wi-Fi-only option per collection, resumable chunks, background transfer sessions, a data-saver mode |
| A bad release writes wrong data | Kill switch per mutation on the server (kept pending on devices); readable spaces repaired by server mutations; private spaces by a corrective mutation in a fixed app version |
| Floods and oversized writes | Per-device and per-space quotas and rate limits; size limits on both sides |
| Debugging without reading | Metrics and traces carry ids, mutation names and sizes, never field values; a sync inspector for support (with the rider's approval for content) |

## 10. What already exists, and what we take

| Project | What we learn or reuse | Why it isn't the answer alone |
|---|---|---|
| Tithipatra's sync design (ours) | The base: mutations, HLC, gap-free order, rebase, simulation | Readable only; no blobs or E2EE yet |
| matrix-rust-sdk (Element X) | Proof that a Rust core owning the database, with E2EE, ships on iOS and Android through UniFFI | A chat protocol, not a general record store |
| Replicache, Zero (Rocicorp) | Mutations with client rebase and server authority | Server reads everything; JavaScript first |
| PowerSync, ElectricSQL | Partial replication from Postgres to SQLite, sync rules | Server reads everything; no E2EE |
| Automerge, Loro | CRDT documents; Loro for rich text (`text` kind) | Heavy for relational records; history size |
| Keyhive and Beelay (Ink & Switch) | E2EE with capabilities; sync membership before data | Pre-alpha (last activity February 2026) |
| Evolu | E2EE with a mnemonic, SQLite on the device | TypeScript only, small scale |
| Realm Device Sync | Its end of life (2025) is the lesson: don't depend on a vendor's sync | Gone |
| Firestore | Resume tokens and existence filters for large or public sets | Closed, readable |
| Signal, WhatsApp, Apple | Key vaults, recovery contacts, group keys | Not reusable as code beyond libsignal's licence (AGPL), so we use OpenMLS and RustCrypto |

Conclusion: nothing combines E2EE, relational records, every platform, self-hosting and a Rust core. We build
teisync, reusing permissively licensed crates (OpenMLS, RustCrypto, rusqlite, Loro, turmoil, prost) and the ideas
above.

## 11. How an app embeds it

- **As crates in the host core.** Each app has one native library (a "megazord"): UniFFI can't share Rust's runtime
  between two separate libraries, and two libraries double size and memory. teisync crates are dependencies of
  `teiride-core` and `tithipatra-core`; `teisync-ffi` exists only for apps without a core and for the examples.
- **Ports, not platforms.** teisync asks the host for `Clock`, `Spawn`, `KeyStore`, `Transport`, `Files`, `Log`
  and `PushToken`, matching Tithipatra's runtime ports, with ready adapters for tokio and the browser.
- **Streams the hosts already use:** a `Watch<T>` (latest value) and a `Subscription<T>` (every event, with
  `Lagged`), as in Tithipatra's view streams.
- **Names:** Swift puts every exported type of a megazord in one module, so teisync types the host re-exports carry
  a `Sync` prefix where they would clash.
- **Versions:** semantic versioning; hosts pin a version; the wire protocol has its own version (§1, Compatible).

## 12. Plan

| Stage | Deliverable | Exit test |
|---|---|---|
| **S0 Spikes** (2–3 weeks) | UniFFI in both apps with the read budgets of §5; OpenMLS on phones (binary size, speed); SQLCipher-compatible store; passkey PRF stability on iOS and Android; Secure Enclave and StrongBox keys; the notification extension decrypting within its memory limit; the snapshot for widgets and the watch; both apps' schemas as fixtures | Budgets met or fallback chosen |
| **S1 Core** | `foundation`, `schema`, `mutations`, `store`, `proto`, `client`, `server` (readable mode), `sim` | Convergence in simulation, including every case in §9; a notes example syncing iPhone, Android and web; Tithipatra's model passes its simulation on teisync |
| **S2 Private** | `crypto`: device keys, private spaces, sealed changes, signatures, snapshots | Simulation with key rotation and member removal; external design review |
| **S3 Blobs and packs** | `blobs`, `packs` | Resumable encrypted upload of a 50 MB file over a flaky link; pack rollback |
| **S4 Groups and realtime** | MLS spaces, presence, ephemeral channels (live location) | Family of 6 devices in simulation; 100k sockets per gateway in load tests |
| **S5 Recovery and access** | Every method in recovery-and-access | Each method tested end to end, including lockout and abuse cases |
| **S6 1.0** | Audit, docs, versioned protocol | External audit closed |

Teiride adopts each stage as it lands (cloud-sync §13). Tithipatra adopts S1 (readable mode) whenever its own sync
phase begins.

