# Fit check: Teiride and Tithipatra on teisync design v2

Status: research note, 2026-12-05. Checks [design v2](../design.md) against every piece of data the first two apps
hold or plan, before B1–B7 are coded. Where this note proposes a change, the change is written as design text so it
can be pasted into `design.md` once accepted. **[expensive]** marks a change that touches a **[frozen]** section or
the stored bytes, and should be decided before B1 merges records to disk.

## 0. Verdict

v2 fits about 80% of both apps as written. Five holes would force app-side workarounds that break the
"nothing app-specific, one write path" rule, and four of them sit in frozen sections:

1. **Record visibility inside readable spaces** (Tithipatra D-058 birth details, Teiride business orders). v2
   names "field visibility per role" in a table and nowhere else. Shared buckets, `Changes` filtering, `Evict`
   and the server tables all depend on it. **[expensive]**
2. **Who runs a named mutation on the server.** v2 says "the server re-runs it", but the server is a generic
   binary and Teiride's backend is "any language" (D-018). There is no mutation runtime, no async intent, and no
   `queued` result. **[expensive: PushResult and acceptance pipeline]**
3. **Merge gaps that real tables already have:** fields that must move together (`lat`/`lon`,
   `last_km`/`last_date`), a resettable `max` (odometer replaced), `map` values that are not LWW (read
   receipts), first-wins claims that work in E2EE spaces (event capacity, plate uniqueness), deterministic ids
   for one-per-parent rows (`vehicle_extra`, `ride_metric`, settings). **[expensive: §3, §4.2]**
4. **Spaces at Teiride's scale:** one space per DM, per circle, per bike and per club means 50–500 spaces per
   rider. `Hello` with every cursor, one key wrap per member per space, and one seq lock per global social space
   don't hold. Proposed: an account feed, parent spaces with inherited membership and keys, and per-author public
   spaces. **[expensive: key hierarchy]**
5. **Notifications and realtime under E2EE:** no push dispatcher, no sealed fan-out to members, no dead-man's
   switch (Teiride's "phone went silent" and check-in alerts), no HTTP path for ephemeral positions from a
   backgrounded phone, no "nobody is watching" signal, no last-known position.

The rest are additive: local-only collections, guest spaces, an extension inbox, share links, history and undo,
FTS indexes, export, packs.

## 1. What was read

- teisync: `docs/design.md` (v2), `docs/research/{sync-engines,security,files,storage-server-platforms}.md`,
  `crates/merge/src/{field,change,record}.rs`, `crates/foundation/src/ids.rs`.
- Teiride hub (`~/Projects/Teispace/teiride/docs`): `04-architecture/{teisync,cloud-sync,teiride-core,
  recovery-and-access,private-data,realtime,notifications,pulled-data}.md`, `01-product/features-by-backend.md`,
  `01-product/modules/{social,circles,points,marketplace}.md`, `01-product/specs/{group-rides,
  family-and-location}.md`.
- Teiride app (`hero-app`): `shared/schema.sql`, `shared/migrations/002–008*.sql`, `shared/sync.md`,
  `shared/settings-map.json`, `ios/Teiride/Data/AppDatabase.swift` (GRDB v1–v8), `android/.../data/Database.kt`
  (Room version 8), `ios/Teiride/Services/PapersAndBackup.swift` (`PaperVault`), the JSON-file stores under
  `ios/Teiride/Features/{Explore,Market,Partner,Safety}`, `ios/TeirideWidgets/WidgetData.swift`,
  `ios/TeirideShare`, `ios/TeirideWatch`, `ios/Teiride/Services/WatchBridge.swift`.
- Tithipatra (`tithipatra-v2/docs`): `04-architecture/{sync,core,data}.md`, `03-decisions/log.md` (D-023,
  D-044, D-045, D-058, D-073, D-076), `01-product/features.md` (L02, L03, T15–T19, A08, PS13).

## 2. Space kinds

v2 has no notion of a space's kind. Both apps need one: it fixes the mode, the allowed collections, the roles, the
key policy and the history window. Proposed in G9. The kinds used in the tables below:

| Kind | App | Mode | Members | Parent | Notes |
|---|---|---|---|---|---|
| `personal` | Teiride | private | 1 account, its devices | — | Rider's own data |
| `family` | Teiride | private | ≤ 12 | — | Riders, shared safety, family location; parent of family bikes |
| `bike` | Teiride | private | inherits parent + workshop or buyer grants | `personal` or `family` | One per vehicle; sold by transfer, not by moving 5,000 records |
| `circle` | Teiride | private | ≤ 100 | — | Friends, trip and ride group: plan, chat, live map |
| `chat` | Teiride | private | 2 (DM) to ~500 | optional `circle`/`club` | DMs and group chats |
| `club` | Teiride | readable | up to 10k | — | Roster, events, RSVPs, rules; public page. Club chat is a child `chat` space |
| `profile` | Teiride | server | 1 author, everyone reads | — | Public profile, posts, Revs, follows; comments bucketed per post |
| `business` | Teiride | readable | staff + per-record buyers | — | Shop, workshop, rental operator: orders, bookings, jobs, handovers |
| `ledger` | Teiride | server (server-written) | 1 account | — | Points, credits, plan, entitlements |
| `support` | Teiride | private, expiring | rider + support session key | — | Scoped copies for a support grant |
| `person` | Tithipatra | readable | 1 user | — | D-044 user account |
| `org` | Tithipatra | readable | owners, admins, members | — | Family or practice; D-058 visibility |
| `local` | both | none (never syncs) | this device | — | Tithipatra guests (D-045); Teiride pre-account and migration staging |

## 3. Teiride: every data item

Columns: **Space/mode**; **Kind** (table, kv, append); **Key fields → merge**; **Load**; **Files → upload**;
**RT** (realtime or ephemeral); **Volume** per active rider; **Server** (named mutations the server must run).
"`lww`" is the default and is omitted where obvious.

### 3.1 Garage (today GRDB/Room tables, `shared/schema.sql`, `shared/migrations/004,006,007`)

| Data | Space/mode | Kind | Key fields → merge | Load | Files → upload | RT | Volume | Server |
|---|---|---|---|---|---|---|---|---|
| `vehicle` | bike/private | table | `odometer_km` → resettable `max` (G3); `reg_number`, `vin` → `review` + dedupe on merge (G4); `status` lww; `owner` ref; `photo` blob | instant | photo → `sealed` + `thumb_256` inline | — | 1–5 rows, 2 KB, ~1 write/day | — |
| `vehicle_extra` (one per vehicle) | bike/private | fold into `vehicle` as fields; `extra` JSON → `map` | `engine_cc`, `province` lww | instant | — | — | — | — |
| `vehicle_link` (driver, console identity) | bike/private | table | `driver`, `service_uuids` lww | instant | — | — | 1–2 rows | — |
| `vehicle_link.device_id`, `auto_connect`, `last_seen` | — | device-local fields (G14) | iOS peripheral UUID differs per phone | — | — | — | — | — |
| `vehicle_rider` | bike/private | `set<ref<rider>>` field on `vehicle` | OR-set | instant | — | — | few | — |
| `service_item` | bike/private | table | (`last_km`,`last_date`) → field group with `max` (G2) | instant | — | — | 5–15 per bike | — |
| `service_log` (service book) | bike/private | table, `immutable` + record signature (G12) | `workshop` → `ref<workshop>` (today a name match) | instant | receipt photo → `sealed` | — | ~1/month | workshop entries signed by an attested device |
| `fuel_log` | bike/private | table | natural-key dedupe (`FleetMerge.same*`) via redirect (G4); `rider` ref | instant | receipt → `sealed` | — | 2–8/month, 300 B | — |
| `expense`, `earning`, `budget`, `claim` | bike/private (`earning` personal) | table | `claim.status` lww; `claim.document` ref | instant | claim photos → `sealed` | — | ~5/month | — |
| `odometer_reading` | bike/private | **append** (immutable, high rate from the console) | `km`, `source` | lazy | dash photo → `sealed` | — | 1–30/day with a console link | — |
| `vehicle_part` | bike/private | table | `checks` JSON list → child `append` items; `status` lww | instant | — | — | 5–30 per bike | — |
| `workshop` (rider's list) | personal/private | table | (`lat`,`lon`) field group; `favourite` lww | instant | — | — | 1–10 | — |
| `checklist_run` | bike/private | table | `items` → `set` | lazy | — | — | few/year | — |
| `document` (papers) | bike/private (licence: personal) | table | `details` JSON → `map`; `expires_on` → exposed nothing (reminders are device-computed) | instant metadata, `pinned` for the current paper set | 2–4 photos, 200–500 KB → `sealed`, Wi-Fi option | — | 5–15 per bike | — |
| Vehicle photos (`vehicle-photos/`), paper photos (`papers/doc-*.jpg`, sealed `TAV1`), `shared-papers/` | as record | blob fields | — | thumbs instant, full lazy | `sealed` (re-sealed from `PaperVault`, §6) | — | 1–5 MB per bike | — |

### 3.2 Rides, tracks and navigation

| Data | Space/mode | Kind | Key fields → merge | Load | Files → upload | RT | Volume | Server |
|---|---|---|---|---|---|---|---|---|
| `ride` summary | personal/private (learner: family) | table | `bike` → cross-space `ref`; `started_at` immutable, exposed `day_bucket` only if history windows need it; `purpose` lww | instant for 90 days, lazy older (G17) | — | — | 0.5–3/day, 1 KB | — |
| `ride_metric` (30 keys per ride) | personal/private | `map<text,f64>` field on `ride` | lww per key | with ride | — | — | — | — |
| `ride_point` (1 Hz) during recording | personal/private | **append**, chunk = 1,000 points (~16 min) | ordinal key per chunk (G5) | on_demand | — | family/circle positions are ephemeral, not these | 3,600/h; ~10 KB per chunk zstd | — |
| Finished track | personal/private | blob field on `ride` (`track`), append chunks compacted into it (G5) | — | lazy (light polyline instant, full on open) | `sealed`, zstd before seal; Wi-Fi under Data saver | — | 25–40 KB/h; 150–300 MB over 10 years | — |
| `ride_weather` | personal/private | `list<map>` field on `ride` (≤ 40 samples) | lww whole list (written once, backfilled once) | with ride | — | — | 4–20 per ride | — |
| Ride edits (`ride-extras/<id>.json`, `RideEditStore`), ride pins (`pins.json` + `pin-*.m4a`) | personal/private | edits → fields on `ride`; `ride_pin` table | pin `(lat,lon)` group | lazy | voice note → `sealed` | — | 0–10 pins/ride | — |
| `trip` (several rides → one film) | personal/private | table | `rides` text list of local int ids → `list<ref<ride>>` lww; `cover_ride` ref | instant | rendered films stay local (`exports/`) | — | few/month | — |
| Saved places, ride plans (`ride-plans.data`, `destinations/`), routes, parking (`Parking/`) | personal or circle/private | table | (`lat`,`lon`) group; `order` for stops | instant | route image → local cache | — | 10–200 rows | — |
| `navigation/active.json`, Valhalla tiles, map packs, `teigeodata-store` | — | device-only files | — | — | never synced | — | 100 MB–2 GB | — |
| Timelapse/film MP4, GPX exports, CSV exports | — | device-only | — | — | never synced; a reel is published as `direct` | — | — | — |

### 3.3 Safety, family and live location

| Data | Space/mode | Kind | Key fields → merge | Load | Files → upload | RT | Volume | Server |
|---|---|---|---|---|---|---|---|---|
| `rider` (family member) | family/private | table | `role` lww (owner-only write, G10); `remote_id` → `account` ref; safety prefs lww; `prefs` JSON → `map` | instant | avatar → `inline` | — | ≤ 12 | membership changes are space ops |
| Medical ID, emergency contacts (today columns on `rider`) | personal/private, optional copy in family | table, `pinned` | per-field responder opt-in → `set<text>` | **pinned** | — | — | 1 row, 2 KB | — |
| Responder link (24 h), paper link for an insurer | share link (G16) | sealed snapshot | — | — | `sealed` blob, key in URL fragment | — | rare | link expiry, open count |
| Family live location | family/private | ephemeral, sealed | — | — | — | 1/min idle, 5 s riding; needs HTTP batch from background (G19) | 17k msgs/day per always-on member | watcher count back to sender |
| Last known position per member | family/private | kv, `log = latest`, TTL 24 h (G19) | lww per member key | instant | — | updated ≤ 1/min | 1 entry per member | — |
| Places, alert rules (arrive, leave, not-there-by) | family/private | table | (`lat`,`lon`,`radius`) group | instant | — | geofences evaluated on the member's phone | ≤ 25 | — |
| Check-in timer, "phone went silent" | family or circle/private | scheduled sealed notify (G20) | — | — | — | server fires a pre-sealed alert if not cancelled | per ride | dead-man's switch |
| SOS, crash alert to family | family/private | sealed `Notify` fan-out, critical class (G20); SMS via backend (moment-of-use) | — | — | — | yes | rare | backend SMS endpoint (not teisync) |
| Theft kit (`TheftKit/records.json` + photos), stolen alert | bike/private; alert published to `profile`/server | table; publish = copy (G11) | — | lazy | photos → `sealed`; published copy → `direct` | — | rare | `stolen_alert.publish@1` |
| "Contact the owner" QR tag | server tag registry (backend) | — | random tag id, no plate | — | — | relay | rare | backend |
| Safety settings, learner limits, curfew | family/private | table fields on `rider` | lww; guardian writes, learner reads | instant | — | — | — | — |

### 3.4 Social, circles, clubs, chat

| Data | Space/mode | Kind | Key fields → merge | Load | Files → upload | RT | Volume | Server |
|---|---|---|---|---|---|---|---|---|
| Public profile, handle | profile/server | table | `handle` unique | cache | avatar → `direct` + variants | — | 1 | `handle.claim@1` |
| Posts, Revs (reels), stories (24 h) | profile/server | table; stories `retention_days = 1` | `audience` lww | cache via `Window` | photos/video → `direct`, server transcode, moderation hook | — | 0–2/day per author; feed reads 100s/day | `post.create@1`, `post.delete@1` |
| Comments, replies | profile/server, bucket per post (G8) | table | `parent` ref | on_demand per post | — | live while open | 0–50/post | `comment.add@1`, moderation |
| Likes/reactions, saves, reposts | profile/server | intents; count materialised by server | `counter` on post (server-side) | with post | — | — | 10–1000/post | `post.react@1` (idempotent per account) |
| Follows, blocks, mutes, reports | personal/private for mutes; follows and blocks → server | table | — | instant | — | — | 10–1000 | `follow@1`, `block@1`, `report@1` (with franking for chat) |
| Feed (Following, Nearby) | server `Window` from a backend provider (G8) | window | ordered ids, `list_version` | cache | — | pull to refresh | 1–20 windows/day | ranking in backend |
| Drafts (posts, Revs), upload jobs | personal/private | table | lww | instant | media `sealed` until published, then re-uploaded `direct` | — | few | — |
| Circle (friends, trip) and ride plan, RSVP, checklist, roles | circle/private | table | stops `order`; RSVP `map<account,text>`; roles `map` | instant | cover → `sealed` | — | ≤ 100 members | capacity → `first_wins` (G3) |
| Group ride day: positions, gap and regroup | circle/private | ephemeral | — | — | — | 5 s × 20 riders; gap alerts computed by the sweep's phone | 4 msg/s per group | — |
| Circle costs ledger (split, settle) | circle/private | table | amounts immutable; `settled` lww | instant | — | — | ≤ 100/trip | — |
| Messages (DM, circle, club chat) | chat/private | **table**, not append (edits, deletes, reactions) | `body` lww (edit); reactions `map<account,text>`; `reply_to` ref | recent 30 days instant, older lazy (G17) | photos, voice (`voice-*`, `chat/`) → `sealed`, retention per space | typing, presence ephemeral | DM 0–200/day; club 0–1,000/day | franking tag for reports (G13) |
| Read state per member | chat/private | `map<account,max>` on a `chat_state` record (G3) | per-key `max` | instant | — | — | 1 write per read burst | — |
| Clubs: roster, rules, events, RSVPs, dues | club/readable | table | RSVP via server mutation; dues by backend | instant for own clubs | event cover → `direct` | — | 10–10k members | `club.join@1`, `event.rsvp@1` (capacity), `dues.*` |
| Model communities, verified owner badge | club/readable + backend | table | badge server-written | cache | — | — | — | `badge.verify@1` (backend) |
| Road reports, segments, leaderboards, heatmaps | backend from published or anonymous contributions | — | — | API | — | — | — | not teisync |

### 3.5 Shop, partners, points, AI, settings, notifications

| Data | Space/mode | Kind | Key fields → merge | Load | Files → upload | RT | Volume | Server |
|---|---|---|---|---|---|---|---|---|
| Catalogue, stock, prices (`shared/demo/shop.json`) | backend API (live) + packs for layout (`pulled-data.md`) | — | — | cache | — | — | 10k products | not teisync |
| Cart, wishlist, recently viewed (`shop-state.json`) | personal/private | cart `map<product,qty>` (lww per key); wishlist `set`; recents kv TTL | — | instant | — | — | 10–100 | cart copied into `order.place@1` args |
| Orders, returns, disputes | business/readable, record visible to buyer + business staff (G7) | table | `status` server-written | instant active, lazy past | proof photos → `direct` | status push | 0–5/month | `order.place@1` (async: stock, price, payment), `order.cancel@1` |
| Bookings, rentals, handovers, damage claims, mechanic jobs (`PartnerStore`) | business/readable | table | clash check server-side; steps `order` | instant | handover photos → `direct` | — | business: 10–500/day | `booking.request@1`, `handover.record@1` |
| Vendor products, payouts, reviews | business/readable (payouts server-written) | table | — | instant for staff | product photos → `direct` | — | — | `review.create@1` (verified use) |
| Points ledger, plan, credits, entitlements (`points-state.json`) | ledger/server | table, server-only writes | — | instant | — | — | 1–20 entries/day | all writes by backend |
| AI conversations, messages (`ai_conversation`, `ai_message`, v5) | personal/private | table | `title` lww; messages immutable | lazy | — | — | 0–50 msgs/day, 1–4 KB | credits by AI proxy (backend) |
| Settings that follow the rider (`appearance`, `language`, `currency`, `dateMode`, `nepaliNumerals`, `fuelRegion`, `taxTable`, `haptics`, `ai`, `navigation`, `sensors`, `autoPause`, `autoDetect`, `rider.tripShare.interval`, `voiceHome`/`voiceWork` → saved places) | personal/private | kv `prefs` | lww per key | instant | — | — | ~60 keys | — |
| Device-only settings (`onboarded`, `vehicleLink.enabled`, `push.fcmToken`, `crashGuard.*`, `diagnostics.keep`, `pendingShare`, `timelapse.layout.v1`, `activeRider`, `nudge.firstSeen`, app lock, map packs) | — | kv `device_prefs`, `sync = false` (G14) | — | — | — | — | ~50 keys | — |
| Inbox state (`inbox.read`, `inbox.dismissed`, `inbox.muted`, `inbox.followed`) | personal/private | kv with `expires_at` 90 days for read/dismissed; `set` for muted/followed | lww per key | instant | — | — | 10–50/day | — |
| Search recents (`search.recents`), badges seen | personal/private | kv | lww | instant | — | — | small | — |
| Devices page (name, model, last use) | personal/private record + server device registry | table | lww | instant | — | — | ≤ 10 | revoke via `DeviceRevoked` (G21) |
| Recovery methods, key vault, support grants | teisync crypto + backend vault | — | — | — | — | — | — | grants via `support` spaces (G11) |
| Plane A: catalogue, presets, tax, fuel prices, DTCs, config, flags, first aid, banners | packs (G22) | — | — | bundled → last good → newer | CDN | — | 1–50 MB | admin two-person publish |
| BLE captures (`ble_capture`, `teiride-learn-*.csv`), link log, crash and perf reports, diagnostics | — | device-only; shared only by explicit upload | — | — | — | — | — | — |

## 4. Tithipatra: every data item

| Data | Space/mode | Kind | Key fields → merge | Load | Files → upload | RT | Volume | Server |
|---|---|---|---|---|---|---|---|---|
| Profiles / people | person or org/readable | table | name lww; `relation` lww | instant (hot set) | photo → `direct` | — | 2–30 family; 1k–20k practice | plan limit |
| Birth details (`profile_birth`, D-058) | org/readable, **record visibility** `space` / `owners_admins` / `subject` (G7); C3 server field encryption (G15) | table | date/time/place as a field group (G2) | instant | — | — | 1 per profile | visibility change is a named mutation |
| Reminders (shraddha, barkhi, anniversaries) | person or org/readable | table | `rule` lww; `weekdays` `intent` → `set` (G3 note); `position` `order`; `person` strict `ref` | instant, next 30 days first | — | — | 50–500 per space | `limit: plan.reminders` (G18) |
| Events, notes (T16) | person or org/readable | table | `text` later (Loro) | instant | attachments → `direct` | presence T17 | 10–1,000 | — |
| Settings (one typed row, D-215) | person/readable | singleton table (G4 derived id) | lww per column | instant | — | — | 1 | — |
| Poster drafts, brand kits, uploads (PS13) | person or org/readable | table | lww | lazy | images → `direct` with POST-policy validation (G17) | — | 10–200 | — |
| Org membership, roles | org/readable, sourced from identity's feed | membership | — | — | — | — | ≤ 50 | external authority (G9) |
| Device calendar overlay mapping (A08) | — | device-local table (G14) | — | — | — | — | — | — |
| Pins, computed cache | — | device-local | — | — | — | — | — | — |
| Guest data (D-045) | local space; `space.import@1` at sign-up (G14) | — | merge by id + HLC; duplicates offered | — | — | — | — | import validated as a batch |
| Calendar packs (D-025), config and flags | packs (G22) | — | — | — | — | — | — | — |
| Entitlements, plans | backend → teisync quotas (G18) | — | — | — | — | — | — | — |
| AI conversations | backend `ai` (server-side, 30 days); not teisync | — | — | — | — | — | — | — |

**Tithipatra deltas from its accepted design** (`tithipatra-v2/docs/04-architecture/sync.md`): `intent` maps to
`set`/`counter`/`order` except "applied in seq order", which needs `first_wins` (G3); strict `ref` (`missing_ref`)
needs a `ref(strict)` option for readable spaces (G3); `Evict`, `SpaceRevoked`, `DeviceRevoked`, `Existence`
frames (G21); the server-built SQLite snapshot for large spaces (G8); `flush`, sign-out with "discard N changes"
and "keep a copy as guest data" (G14); the identity → sync feed (G9); RLS and the internal query API (G18); C3
field encryption with the account's data key (G15); per-device undo (G16). OS-level encryption at rest (D-073)
fits because v2's `cipher` is a feature.

## 5. Gaps and proposed changes

Each gap: what breaks, evidence, the change. Numbering is referenced from the tables above.

### Data model and merge

**G1. Record header lacks authorship.** "Member leaves a family: their own records go with them"
(`cloud-sync.md` §8), "who changed what" history (§6), service book provenance and Tithipatra's audit all need
the author. `crates/merge/src/record.rs` keeps `created`, `deleted`, `moved_to` only.
*Change* **[expensive]**: add `created_by: AccountId` (immutable, from the signed change's device certificate)
and `updated_by` (the account of the winning stamp) to the header and to `_meta`. Private spaces carry them
inside the ciphertext. Add `Op::LeaveWith { from_space, to_space, filter: created_by = me }`, which expands
locally to `Move` ops in chunks of ≤ 500.

**G2. Fields that must move together.** `workshop.lat/lon`, `service_item.last_km/last_date`, birth
date/time/place, `place.lat/lon/radius`: per-field LWW can mix halves of two edits.
*Change* **[expensive, §4.2]**: a schema `group = "name"` on fields. Fields in a group share one register: a
`set` of any member writes all members with one stamp, and the group merges as one LWW (or `max` on a declared
key field). Wire: `Op::SetGroup { rec, group, values }`.

**G3. Missing merge kinds.**
- **Resettable max.** `vehicle.odometer_km` takes the max (`shared/sync.md`), but "meter replaced" must lower
  it (`cloud-sync.md` §8). *Change*: `max` and `min` compare `(generation: u32, value)`; a deliberate reset
  bumps the generation. Plain `max` is generation 0.
- **Typed maps.** Read receipts (`map<account, seq>` with `max`), RSVPs, reactions, per-member counters. v2's
  `map` is LWW only (`FieldState::Map`). *Change*: `map<K, kind>` where kind ∈ `lww | max | min | counter |
  set`.
- **First wins by server order.** Event and trip capacity, a plate already in the family, a booking slot in a
  private space. Readable spaces can use server mutations; private ones can't. Every device sees the same seq
  order, so "the earliest seq wins" is deterministic even when the server can't read. Tithipatra's `intent`
  ("applied in seq order") needs the same. *Change* **[expensive: "Seq never decides a field value" in §3]**: a
  `first_wins` kind (on a field, or a `claim` collection keyed by a derived id, G4). The local value stays
  `tentative` until the device has applied the assigned seq; losers get a deterministic `lost_claim` state the
  app shows. Amend §3 to say seq decides only `first_wins`.
- **Strict references.** *Change*: `ref(strict)` in readable and server spaces: the server refuses
  `missing_ref`. Private spaces keep "dangling tolerated and flagged".

**G4. Deterministic ids and record merges.** `vehicle_extra` is "one row per vehicle, created on first edit";
`ride_metric` is unique on `(ride_id, key)`; Tithipatra's settings are one row; two phones adding the same bike
must "merge by plate or VIN". UUIDv7 made on the device gives two records.
*Change* **[expensive, §3]**: (a) `RecordId` is opaque 16 bytes; nothing may read time from it (imported Teiride
uids are random hex, `shared/sync.md`). (b) `RecordId::derived(space, coll, key_bytes)` = UUIDv8 from
`SHA-256("teisync/v1/id" ‖ space ‖ coll ‖ key)[..16]`, for singletons and one-per-parent rows; two creates
merge as one record. (c) `Op::Redirect { rec, to }`: a tombstone with `redirect_to`, so refs to the loser
resolve to the winner. Used for plate/VIN dedupe and fill-ups typed twice (`FleetMerge.same*`).

**G5. Append lifecycle.** v2 has `append` chunks of ≤ 1,000 items, but no chunk ordering, no open-chunk rule,
and no way to turn chunks into a blob. A ride records 3,600 points an hour; after the ride the track should be
one sealed blob (`private-data.md` §5, `files.md` §13).
*Change*: each chunk carries `(stream_id, ordinal)`; the device keeps an open buffer in `_ts_append_open` and
flushes a chunk at 1,000 items, 5 minutes or `seal()`; `Op::Compact { stream, into_blob_field }` replaces a
stream's chunks with a blob in one change set, and the chunks are pruned after the history window. Chat uses
`table`, not `append`: messages are edited, deleted and reacted to.

**G6. JSON-in-a-column.** `document.details`, `rider.prefs`, `vehicle_extra.extra`, `vehicle_part.checks`,
`checklist_run.items`, `trip.rides`. *Change*: none in the engine (use `map`, `set`, `list` with lww), but the
schema should accept `list<ref<X>>` so `trip.rides` survives moves and redirects.

### Visibility, authority and the server

**G7. Record and field visibility in readable spaces.** Tithipatra D-058 (birth details visible to everyone,
owners and admins, or only the person) and Teiride business spaces (a buyer sees only their own orders; staff see
all) need per-reader filtering. v2 has one line in §2 and shared buckets that assume every subscriber gets the
same log.
*Change* **[expensive: change storage and buckets]**: a schema `visibility` on collections and fields:
`space | roles:[…] | subject:<ref field or account field>`. The server splits each accepted change into parts by
visibility class and stores and delivers per `(space, class)` bucket; `subject` classes are buckets per
`(space, subject account)`. Narrowing sends `Evict { space, records }`; widening sends the records. Private
spaces can't filter, so a non-`space` visibility there is a schema error. Put the business order in the
business space with `visibility = subject:buyer` instead of a space per order.

**G8. Hot spaces and the social graph.** Seq is per space and one space write locks one row (§4.5, §8.2). A
single "public" space for every post would serialise every like and comment on one lock. v2 also leaves open who
computes a `Window`.
*Change* **[expensive: unit of order in server spaces]**: in `server` spaces, the unit of order is the
**bucket** (`bucket_seq`), declared in the schema (`bucket_by = "post"` for comments); the space is authorisation
and quota only. Profiles are per-author spaces (§2). Counters on hot records are folded asynchronously by the
server, not inside the space lock. A `WindowProvider` hook (webhook or server SDK) returns ordered ids per
`(stream, params, viewer)`; teisync caches, diffs and serves existence filters. Add `Query { stream, params,
cursor }` for server spaces (search results, a vendor's orders), results cached with eviction class `cache`. For
large readable spaces (a practice), offer a server-built SQLite snapshot file as a bootstrap (Tithipatra §8.2).

**G9. Space kinds, lifecycle and external membership.** v2 has no space type, status or membership states.
*Change* **[expensive: space header]**: `space.kind` (a tenant-defined string, immutable) selects a schema
section that fixes mode, allowed collections, roles, history window, key policy and parent kind. Space `status`:
`active | read_only | frozen | archived | deleting`. Member states: `invited | requested | active | left |
removed | banned`, with `expires_at` (support grants, trip circles). A tenant may set `membership_source =
external` for readable spaces, fed by an ordered, idempotent feed (Tithipatra identity → sync, CloudEvents
envelope) instead of member-authored ops.

**G10. Write rules per role and collection.** A workshop may only append signed `service_log` entries to a bike;
only owners change `rider.role`; a learner may not edit limits. v2 has `write = "members"`.
*Change*: `write = { create = [roles], update = [roles] | "author", delete = [roles] | "author" }` per collection
and optionally per field group. In private spaces the owner-signed policy in the membership log lists the
**blinded** collection ids per role, so the server enforces it without reading, and every device re-checks on
apply.

**G11. Server mutation runtime and async intents.** v2 §4.3 lets the server "re-run" a named mutation, but the
server is one generic binary and backends are "any language" (Teiride D-018); Tithipatra requires the same code on
device and server.
*Change* **[expensive: acceptance pipeline, `PushResult`]**: three tiers, declared per mutation:
(a) `generic`: schema ops checked by schema rules, no code;
(b) `shared`: deterministic Rust compiled to a WASM component (wasmtime on the server, native on devices), loaded
per tenant and version, fuel-limited, no I/O;
(c) `async`: needs I/O (payment, stock, SMS). Accepted into an intent queue, `PushResult::Queued { intent_id }`,
handed to the backend through the outbox feed. The backend's server device writes the outcome as a change
referencing `intent_id`. The device shows "pending" until then.
Add a per-mutation kill switch (refuse as `unknown_mutation`, kept pending on devices).
Also `Op::Copy { rec, to_space, transform: none }` with `copied_from` provenance, for publishing (a ride to a
post), support grants and "keep a copy" on sale or sign-out. A sealed blob can't be copied into a `direct`
field: the device re-uploads.

**G12. Signatures that survive compaction.** Workshop entries must stay verifiable after a member device
re-snapshots the log (§6.5), and a buyer must verify them after a sale (`private-data.md` §8).
*Change*: a collection flag `signed = true`: the record keeps `author_device_cert` and an Ed25519 signature over
the canonical record at create (immutable records only), copied into snapshots as-is. A tenant **attestation key**
can certify device keys of verified businesses ("verified entry").

**G13. Envelope extension slot.** Message franking for chat reports (`private-data.md` §6) needs a commitment in
the sealed header; later needs will too, and the header is frozen (§7.2).
*Change* **[expensive, §7.2]**: add `ext: map<u32, bytes>` to the authenticated header (unknown keys preserved),
and define key 1 = franking commitment (HMAC of the plaintext under a per-message franking key carried inside the
ciphertext). Add HKDF purposes `teisync/v1/notify` (push payloads) and `teisync/v1/link` (share links) now.

### Device, local data and accounts

**G14. Local-only data, guests and sign-out.** Device-only settings, `vehicle_link.device_id` (a peripheral UUID
per phone), BLE captures, Tithipatra's guest database (D-045), its calendar overlay mapping (A08) and Teiride's
pre-account migration all need data that never syncs but uses the same store.
*Change*: collection flag `sync = false`; field flag `local = true` (kept in a side table, never sent, kept across
merges); a `local` space kind that never uploads; `space.import@1` = a batch `Move` from a local space into a
synced one, merging by id and HLC and returning likely duplicates for review. Sign-out API: `flush(deadline)`,
`pending_summary()` (collection, record id and mutation name per pending change), `discard_pending(ids)`,
`copy_to_local(filter)`.

**G15. Server-side field encryption in readable spaces.** Tithipatra C3 fields (birth details, family relations)
are "encrypted per field with the account's data key (wrapped by OpenBao)" with crypto-shredding on deletion
(`tithipatra-v2/docs/04-architecture/data.md` §1, §9). v2 relies on disk encryption.
*Change*: field `class = c0..c4` (drives log redaction, export and the privacy manifest) and
`server_encrypt = "space_key" | "subject_key"`. A `FieldCipher` server trait (OpenBao, AWS KMS, local)
wraps per-space or per-account data keys. LWW merges compare stamps without decrypting; validation decrypts
through the trait. Destroying the key shreds every copy, backups included.

**G16. History, undo, trash, share links, export.** "Per-record history for 90 days", "who changed what"
(`cloud-sync.md` §6), Tithipatra per-device undo (D-076). A private space's server can't serve history. Responder
links, insurer links and spectator links (`private-data.md` §1) need a key-in-fragment capability.
*Change*: per-collection `history_days`; devices keep applied change sets per record in `_ts_history` and expose
`history(rec)`, `undo(change_id)` (emits inverse ops with a new stamp) and `trash()`/`restore()`. `ShareLink`:
the device seals chosen records and blobs under a random link key and uploads a sealed snapshot; the server
stores `{link_id, expiry, max_opens, revoked, pin_hash?}` and serves ciphertext only; an optional live part relays
an ephemeral channel to link holders. `export(space, format)` on devices (decrypts, includes blobs) and on the
server for readable and server spaces.

**G17. Load and file details.**
- Load by recency inside one collection (chats: last 30 days instant; rides: 90 days): `load = { instant_within
  = "30d", by = "<exposed day_bucket or created hlc>", else = "lazy" }`. In private spaces this needs an exposed
  coarse bucket, listed in the privacy manifest (or the created HLC in the cleartext header, also listed).
- Per-record `pin()`/`unpin()` and per-blob `offload()` ("keep only on the cloud", Tithipatra T18 pins).
- Blob objects keyed per space (§9, `files.md` §12.4) contradict "blobs are shared, not re-uploaded" on `Move`
  and `Copy`. **[expensive: object layout]** Key sealed objects by `{tenant}/b/{blob_id}/…` with a
  `(space, blob_id)` reference table for quota and GC; dedupe stays scoped to one space key.
- `direct` uploads need presigned **POST policies** (content-length range, type) as well as PUT, for Tithipatra
  D-048.
- Retention per blob field (chat media 1 year, stories 24 h).

**G18. Limits from entitlements, server query API.** Tithipatra `limit: plan.reminders`; Teiride storage quota
per plan. *Change*: an entitlements input on the backend API (`set_limits(account|space, {collection: n,
bytes: n})`) enforced at acceptance in readable spaces and by bytes in private ones; error `limit_reached
{limit}`. A server read API for readable spaces, under the caller's role and RLS, for admin, AI, MCP, export and
support token exchange; generated RLS policies with the server tables.

### Realtime and notifications

**G19. Ephemeral channels at Teiride's rates.** Background location on iOS and Android posts over HTTPS
(`realtime.md` §1); the main battery saver is "the server tells the phone when nobody watches" (§4); circle maps
need last-known positions offline (CI13).
*Change*: `POST /v1/ephemeral` (batched, sealed, per channel `seq`), answered with `{watchers}`; `Ephemeral`
frames carry `watchers` to the publisher; per-collection `log = latest` for kv (server keeps only the newest value
per key, outside the change log's history, with TTL) for last-known positions; ephemeral authorisation re-checked
on every fan-out (removed members stop at once).

**G20. Push and sealed notifications.** v2 has a `PushToken` port and a decrypting crate, but nothing on the
server sends pushes. Teiride needs SOS and crash alerts to family, arrival alerts, chat previews, Live Activity
updates, check-in timers that fire when the phone dies, and "phone went silent" (`family-and-location.md` §3.2).
*Change*: a `notify` server component with APNs, FCM and Web Push adapters; push tokens per device (and per Live
Activity) registered over sync; `Notify { space, recipients: members|roles|accounts, class: critical |
time_sensitive | normal | background, collapse_key, sealed_payload, disclosed: {…} }`, fanned out by membership
(the server never reads `sealed_payload`; `disclosed` fields are plaintext the schema lists, for Live Activities,
which can't be decrypted on the device); delivery and acknowledgement receipts to the backend for SMS escalation;
`ScheduledNotify { fire_at | silence_on_channel: dur, payload, cancel_token }` = a dead-man's switch; silent
pokes rate-limited to one per 15 minutes per device (Tithipatra §8.5).

### Extensions, watches and scale of spaces

**G21. Extensions and satellites write.** The share extension hands links and files to the app
(`ios/TeirideShare/ShareViewController.swift`), Control widgets start rides and SOS, the watch sends quick
messages and "I'm OK", and the widgets read the GRDB file directly today (`ios/TeirideWidgets/WidgetData.swift`).
v2 forbids extension writes and has no snapshot definition.
*Change*: `snapshot!` declarations (a named query, a size cap, a throttle) written to the App Group or a
read-only provider; an **extension inbox** (`inbox.db` in the App Group, append-only intents the main app
replays through mutations on launch or in the background); a **satellite device** (watch, Wear OS standalone,
notification extension) with its own key certified by the account. It may send `Notify`, `Ephemeral` and inbox
intents over HTTP without the engine. Device control frames: `DeviceRevoked` (wipe), `SpaceRevoked`, `Evict`,
`Existence`.

**G22. Account-level feed, parent spaces and packs.** 50–500 spaces per rider (bikes, circles, DMs, clubs)
make `Hello` carry hundreds of cursors, and family bikes need a key wrap per member per bike.
*Change* **[expensive: key hierarchy]**: an **account feed** (a per-account seq of `(space_id, head_seq)`
changes; `Hello` sends one account cursor plus cursors of open spaces only; archived spaces sleep); **parent
spaces**: a child's members are inherited from its parent plus its own, and the child's epoch key is wrapped
under the parent's epoch key (`HKDF(EK_parent, "teisync/v1/child")`), so joining a family opens every family
bike without N wraps, and selling a bike detaches it (new epoch, wrapped to the buyer); deterministic space ids
for 1:1 DMs (`derived(tenant, sorted accounts)`, G4), so two simultaneous "new DM" become one space; invite
links carry a link key that unwraps a pre-wrapped epoch key, so joining doesn't need a member online. **Packs**:
restore the `packs` crate both apps planned (`teiride/docs/04-architecture/teisync.md` §2, Tithipatra D-025) as
`teisync-packs`: TUF-style signed datasets, bundled defaults, targeting (region, version, model) filtered on
device, staged rollout by device bucket, rollback. It is not part of the change log.

### Smaller items

- **Space count and E2EE size limits:** private spaces above ~500 members (large clubs) wait for MLS (phase 2);
  until then make public clubs `readable` and keep only their chat private.
- **Device-side search:** schema `fts = ["title","notes"]` creates FTS5 tables the store keeps in step with
  remote applies; a tokenizer hook for Nepali and Hindi and romanized forms (Tithipatra §8).
- **Device ack:** `Ack { space, seq }` (or the pull cursor) recorded per device, for Tithipatra's "visible push if
  a device hasn't received a shared reminder six hours before it's due".
- **Restore safety:** keep acknowledged change sets on devices for 14 days so a PITR restore (new
  `backend_epoch`) can recover accepted writes; an **erasure ledger** outside backups that the server replays
  after any restore (Tithipatra §9).
- **Attestation on device registration:** an `AttestationVerifier` server trait (App Attest, Play Integrity),
  `private-data.md` §12.
- **In-memory database** for untrusted web devices (`Database::open_ephemeral`, Tithipatra §10).
- **Analytics:** none in teisync beyond metrics; schema field classes (G15) feed the apps' redaction lists.

## 6. Migration plan: Teiride's local data into teisync

Today both apps run schema v8 (`AppDatabase.swift` v1–v8, Room version 8) plus JSON files and UserDefaults.
Every synced table already has `uid` (32 hex), `updated_at` (trigger-maintained) and `deleted_at`
(`shared/sync.md`). The move runs in teiride-core (C3, #204), table by table, behind flags.

**Preconditions (before the first table flips):**
1. Widgets, Control widgets, the watch and CarPlay read teisync snapshots (G21), not `teiride.sqlite`.
2. iCloud backup and restore of the SQLite file (`PapersAndBackup.swift`, `migrateAgain()`,
   `teiride-before-restore.sqlite`) is switched off for migrated tables. Restoring an old file over a synced
   database would roll data back. An old backup becomes an **import source** instead.
3. The rider has an account (D-034). Until they do, rows go into a `local` space and are imported at sign-in (G14).

**One run per table**, flag `sync.<table>`:

| Step | What |
|---|---|
| 1. Map ids | `uid` hex → `RecordId` bytes. Rows without uid (`ride_point`, `ride_metric`, `ride_weather`, `vehicle_extra`) get derived ids (G4) from the parent's uid and key or ordinal. A temporary `_mig_ids(table, local_id, record_id)` table rewrites every integer FK (`vehicle_id`, `rider_id`, `ride_id`, `document_id`, `cover_ride_id`) and the ids inside `trip.rides` ("7,3:skip,9:0.25-0.5") into refs. `service_log.workshop` (a name) becomes a ref when one workshop matches, else stays text |
| 2. Choose the space | Vehicles and their logs → that vehicle's `bike` space (created with a derived id from the vehicle uid); riders → `family`; rides, places, trips, AI, settings → `personal` |
| 3. Write | One `space.import@1` change set per ≤ 500 rows. Every field is stamped `(hlc = updated_at ms, counter 0, device_id)`, so two devices importing the same uid converge on the newer row, as `shared/sync.md` already promises. `deleted_at` → a tombstone with that stamp. `created_at` → `created_hlc` |
| 4. Files | Paper photos: open with `PaperVault` (`TAV1`, AES-GCM, iCloud Keychain key `com.teiride.app.papers`/`vault.v1`), re-seal as teisync `sealed` blobs, verify by `plain_hash`. Vehicle photos, ride-pin voice notes, theft-kit and chat files likewise. Tracks: `ride_point` rows → one zstd track blob per ride (G5). Keep originals until the blob is committed on the server |
| 5. JSON stores and prefs | `records.json`, `pins.json`, `ride-extras/*.json`, `ride-plans.data`, `shop-state.json`, `inbox.*`, and the synced keys of `settings-map.json` → their collections and kv (§3.5). Tag every key in `shared/settings-map.json` with `scope: follows_you | this_device` first |
| 6. Verify | Count and checksum per table (old vs new); parity tests run the same fixtures through the old DAO and the core; mismatches abort and keep the old table authoritative |
| 7. Switch reads | Swift and Kotlin repositories read through the core for that table. The old table becomes read-only. GRDB/Room triggers stay until the last table moves |
| 8. Retire | After two releases with no rollback: drop the table, delete the copies, remove `PaperVault`'s key after every paper is re-sealed and uploaded |

**Order:** settings kv and riders (small, prove the path) → vehicles with `vehicle_extra`, `vehicle_link`,
`vehicle_rider` → service items and logs, fuel, expenses, odometer, parts, claims, budgets, checklists, earnings
→ documents and paper photos → workshops, places, trips → rides with metrics, weather and tracks (the largest) →
AI conversations → JSON stores. **Dedupe:** after import, run plate/VIN and natural-key matching
(`FleetMerge.same*`) and offer `Redirect` merges for review; never merge automatically. **Rollback:** a flag flip
reads the old table again; writes made through teisync meanwhile are exported back through the existing fleet
file format (`shared/fleet-exchange.md`). **Android:** the same steps from Room through the same core code; the
id map and checksums are shared fixtures.

## 7. Ranked design changes

| # | Change | Gap | Expensive later | Phase |
|---|---|---|---|---|
| 1 | Record ids are opaque; derived ids (UUIDv8); `Redirect` op | G4 | **Yes** (§3 ids, every row) | B1 |
| 2 | Header `created_by`/`updated_by`; `LeaveWith`, `Copy` ops | G1, G11 | **Yes** (header, `_meta`) | B1 |
| 3 | Merge additions: field groups, resettable max/min, typed maps, `first_wins`, `ref(strict)` | G2, G3 | **Yes** (§4.2 semantics) | B1 |
| 4 | Space `kind`, status, member states, parent spaces with inherited membership and child keys wrapped under the parent epoch | G9, G22 | **Yes** (key hierarchy §7.1, space header) | B1 header, B4 keys |
| 5 | Record and field visibility classes with per-class buckets and `Evict` | G7 | **Yes** (server storage, buckets) | B2 |
| 6 | Mutation tiers: generic, shared WASM, async intents with `Queued`; kill switch | G11 | **Yes** (`PushResult`, acceptance) | B2 |
| 7 | Sealed header `ext` map; HKDF `notify` and `link` purposes; franking | G13 | **Yes** (§7.2 envelope) | B4 |
| 8 | Blob objects keyed by blob id with a space reference table | G17 | **Yes** (object layout) | B5 |
| 9 | Server spaces ordered per bucket; per-author profile spaces; `WindowProvider`; `Query` | G8 | **Yes** (unit of order) | B6 |
| 10 | Account feed in `Hello`; deterministic DM space ids; invite-link keys | G22 | Medium (protocol) | B2/B4 |
| 11 | `notify` component: APNs/FCM/Web Push, sealed fan-out, `disclosed` fields, scheduled dead-man's switch, receipts | G20 | Medium | B6 |
| 12 | Ephemeral over HTTP, watcher counts, `log = latest` kv | G19 | No | B6 |
| 13 | `sync = false` collections, `local` fields, `local` spaces, import, flush and discard | G14 | No | B1/B3 |
| 14 | Append chunk ordinals, open buffer, `Compact` into blob | G5 | Medium (chunk format) | B1/B5 |
| 15 | Snapshot declarations, extension inbox, satellite devices, `DeviceRevoked`/`SpaceRevoked`/`Existence` | G21 | No | B3 |
| 16 | Write rules per role, per collection, `author`; blinded policy in the membership log | G10 | Medium (membership log format) | B4 |
| 17 | Field classes and server field encryption (`FieldCipher`) | G15 | Medium (server tables) | B2 |
| 18 | History, undo, share links, export | G16 | No | B5/B6 |
| 19 | Entitlement limits, server read API, RLS generation | G18 | No | B2 |
| 20 | `teisync-packs` crate | G22 | No | after B6 |
| 21 | Signed immutable records, tenant attestation key | G12 | Low | B4 |
| 22 | Recency load windows, pin and offload, POST policies, blob retention | G17 | No | B5 |

Items 1–9 should be settled before B1 writes records to disk: each changes bytes that are signed, encrypted or
keyed and that alpha users' devices would then hold. The rest can land in their phase.
