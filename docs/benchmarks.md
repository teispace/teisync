# Benchmarks

Numbers for the parts of teisync that run on every write and every sync: the device store, merge, the frame codec
and the server core on SQLite, plus load tests of the real server binary (up to 10,000 devices). They are here to catch regressions and to
show where time goes, not to compare with other engines.

## Budgets (the CI gate)

The design promises four numbers (`docs/design.md` §1): a client library under 4 MB compressed per platform (5 MB
for Android and iOS, the owner's decision of 2027-01-01; 4.5 MB before), a 100 MB database open in under 150 ms, a local write applied in under 5 ms p95, and a change visible on another online device in under 1 s
p95. The `budgets` workflow
(`.github/workflows/budgets.yml`) measures each one on a GitHub runner. It fails when a measurement is over its design
limit, or more than 10% over its baseline *and* over it by more than the metric's noise floor. The budgets, baselines,
tolerances and floors are in `crates/bench/budgets.toml`, and the table below is generated from that file.

<!-- budgets:begin (generated from crates/bench/budgets.toml by `budgets doc`) -->

| Budget | What CI measures | Design limit | CI baseline | Fails above | Where CI runs it |
|---|---|---|---|---|---|
| `size_android_arm64` | Android library (`libteisync_jni.so`, arm64-v8a, `release-small`, SQLite3 Multiple Ciphers), deflate -9 | 5.00 MB | 4.41 MB | 4.85 MB | Linux, every run |
| `size_ios_arm64` | iOS library (the C ABI linked as an arm64 dylib, `release-small`, SQLite3 Multiple Ciphers), deflate -9 | 5.00 MB | 4.23 MB | 4.66 MB | macOS, nightly and `full-ci` |
| `open_100mb` | Open a 100 MiB device database (`Client::open` and one read), median of 15 opens a round | 150 ms | 0.624 ms | 1.62 ms | Linux, every run |
| `write_p95` | A local write (`Client::write`, a note in its own transaction, 100 MiB database on a file), p95 of 1,000 a round | 5.00 ms | 0.093 ms | 0.193 ms | Linux, every run |
| `live_p95` | Live: a write on one device until another holds it, WebSocket through a local server on SQLite (databases on tmpfs), p95 of 100 a round | 1000 ms | 1.05 ms | 4.05 ms | Linux, every run |

<!-- budgets:end -->

Optional features stay out of the measured libraries. Image variants made on the device (`teisync-jni`'s and
`teisync-capi`'s `variants`, design §9) add 688,000 bytes to `libteisync_jni.so` (arm64-v8a, `release-small`, SQLite3
Multiple Ciphers: 7,255,640 → 7,943,640) and 358,555 bytes compressed (gzip -9: 3,976,799 → 4,335,354), past the 4 MB
budget, so an app that turns them on spends that on its own size (measured 2026-12-22, NDK 30).

A `teisync-bench` test fails when this table and `budgets.toml` disagree, so the table can't drift. The job summary
of every `budgets` run shows what it measured against the baselines.

### What runs where

- **Linux job** (`ubuntu-latest`): on pull requests that change `crates/**`, `server/**`, `Cargo.toml`,
  `Cargo.lock`, `rust-toolchain.toml`, the workflow or this file; nightly on `main`; and on demand
  (`gh workflow run budgets.yml`). It runs next to `ci`, so it doesn't make a PR's other checks slower. It measures:
  - **Android size:** `sdk/kotlin/scripts/build-android.sh` for arm64-v8a with the `release-small` profile, as the
    AAR ships it. The result is `libteisync_jni.so` compressed with deflate at level 9, which is how zip
    compresses it in an APK or AAB. Every size build uses `cargo rustc --crate-type`, because cargo skips the
    profile's fat LTO for a library that also builds an rlib (worth about 0.5 MB compressed on Android, #207).
    Both size builds compile C with the mobile flags in `sdk/mobile-cflags.sh`, as the SDK builds do. The Android
    build also turns off LLVM's machine outliner (Rust and C) and links with lld's `-O2`: outlining makes the library
    smaller raw but about 5% larger compressed, and an APK is compressed (`build-android.sh` says why, #207).
    lld also places functions that look alike next to each other (`--bp-compression-sort=function`) and packs the
    relocations (`--pack-dyn-relocs=android`), together about 229 KB less compressed (NDK 30, 2027-01-02).
  - **Open and write** (`budgets measure`, a release build): a device database filled to 100 MiB with notes another
    device wrote (1 KB bodies, applied as the server delivers them). *Open* is `Client::open` plus one read by id,
    as an app does at launch, with the file in the OS page cache. Each round takes the median of 15 opens.
    *Write* is `Client::write` creating a note (a title and a 200-byte body) in its own transaction in that
    database. Each round takes the p95 of 1,000 writes.
  - **Live** (`server/bin/tests/budgets.rs`, a release build): the `teisync-server` binary on SQLite and two SDK
    clients with stores on files, connected over WebSocket on localhost. Each round takes the p95 of 100 round
    trips, each one a note written on one device until the other holds it. The databases are on tmpfs
    (`TMPDIR=/dev/shm`; see "Noise"). The trips push back to back, far faster than a device writes, so the test
    lifts the push rate limits: at the default 20 a second per connection, about one trip in 20 waited ~1 s for its
    retry-after.
    Every socket on the way turns Nagle's algorithm off (`TCP_NODELAY`): the server's listeners, the SDK's WebSocket,
    and the server's Valkey connections. Before #322 none did, and this p95 was a flat ~42 ms on Linux: a small frame
    written while the one before it was unacknowledged waited for the peer's delayed ACK (40 ms on Linux). With it
    off the same run measures about 1 ms.
- **macOS job** (`macos-latest`; nightly, on demand, and on pull requests labelled `full-ci`, because macOS runners
  are scarce): **iOS size**. The C ABI is built for `aarch64-apple-ios` with `release-small` and SQLite3 Multiple
  Ciphers, and its dylib is compressed with deflate at level 9. Every exported function stays in a dylib, so this is
  an upper bound on what the static library in the XCFramework adds to an app, whose linker drops what the app
  doesn't call.

### Noise

GitHub's runners are shared VMs on varying hardware, so a single timing can be off by tens of percent. The gate:

- runs every timing in 5 rounds and judges their median, so one slow round doesn't fail the build;
- uses a statistic per round that is itself stable: the median for opens, the p95 over 1,000 writes or 100 round
  trips for the p95 budgets;
- compares only against baselines measured on the same runner type (never on a laptop), with a per-metric noise floor
  in the metric's unit: a regression has to be over 10% *and* over the floor (0.1 ms for a write, 1 ms for an open,
  3 ms for a round trip) to fail. Sizes are deterministic and have no floor.
- keeps the live round trip off the runner's disk. The server fsyncs every commit, and the disk alone moved that
  p95 between 1.5 ms and 9 ms on the same code; on tmpfs it stays near 1 ms. The SQLite code path is the same (the
  files and the fsync calls are real), so a slower engine, server or transport still shows; a real disk's fsync
  time adds to it in production.

A metric with no baseline yet is checked against its design limit only. A metric that is over its design limit
when measured can carry `over_budget_accepted` in `budgets.toml`, set by hand in review with the reason and where
the fix is tracked. The table shows it, and the gate then fails it only on a regression from its baseline. No
metric carries one today (the Android library did until #207 brought it under its budget).

### Updating the baselines

Baselines change only on purpose, in a reviewed pull request. CI never writes them, and `budgets update` refuses to
run when `CI` is set. When a change is meant to cost more, or the runners change:

```sh
# The results of a budgets run on the branch (or a nightly run on main): each run uploads them as
# `budgets-linux-<sha>` (and `budgets-ios-<sha>` when the macOS job ran).
gh run list --workflow budgets.yml --branch <branch>
rm -rf target/budgets-ci target/budgets-new
gh run download <run-id> --pattern 'budgets-*' --dir target/budgets-ci
# One directory with every file of that run, and nothing measured locally:
mkdir target/budgets-new && cp target/budgets-ci/*/*.json target/budgets-new/
cargo run -p teisync-bench --bin budgets -- update target/budgets-new   # rewrites budgets.toml and the table above
git diff crates/bench/budgets.toml docs/benchmarks.md                   # say why in the PR
```

`update` takes only results measured in CI: a file from a local run (its `source` isn't a CI run) is refused.

To change a limit, tolerance or floor, edit `crates/bench/budgets.toml` and run
`cargo run -p teisync-bench --bin budgets -- doc` to regenerate the table.

Locally, the same measurements show where a change stands. A relative directory is from the repository root. The
Mac's numbers aren't comparable to the CI baselines, so a local "regressed" says little, while "over budget" still
means over the design's limit:

```sh
cargo run --release -p teisync-bench --bin budgets -- measure target/budgets
TEISYNC_BUDGETS_OUT=target/budgets cargo test -p teisync-server --release --test budgets -- --ignored --nocapture
cargo run -p teisync-bench --bin budgets -- check target/budgets
```

### Needs devices

CI runs on servers, so it can't measure the budgets on a phone. The numbers below are measured on a device and
written down here by hand, with the device, OS version, build and date. **None have been measured yet.**

| Measurement | iPhone | Android phone |
|---|---|---|
| Library download size, compressed | not measured | not measured |
| Open a 100 MiB database | not measured | not measured |
| Local write p95 | not measured | not measured |
| Live p95 (phone ↔ phone through a server) | not measured | not measured |
| Battery, idle with the socket open, per hour | not measured | not measured |

How to measure each one:

1. **Library size as the store delivers it.**
   - *iOS:* build the release XCFramework (`sdk/swift/scripts/release.sh`). Archive a minimal app twice in Xcode,
     once with the `Teisync` package and once without. For each archive, choose Distribute App, then Ad Hoc with
     "App Thinning: All compatible device variants". The difference between the two `App Thinning Size Report.txt`
     files' "compressed" sizes for a current iPhone is the library's download size.
   - *Android:* build the release AAR (`sdk/kotlin/scripts/release.sh`). Build a minimal app's release AAB with
     and without it, and run `bundletool get-size total --apks=<apks> --dimensions=ABI` on `bundletool build-apks`
     output for each. The difference in the arm64-v8a download size is the library's.
2. **Open a 100 MiB database.** `cargo run --release -p teisync-bench --bin budgets -- fixture device.db` writes the
   database the Linux job opens and prints a space id and note id. Copy it into the test app's sandbox (Xcode's
   Devices window, or `adb push` to the app's files directory). In the app, time `TeisyncClient(schema:path:)`
   with the bench schema (`SCHEMA` in `crates/bench/src/lib.rs`) plus one `get` of that note: 15 times, closing
   the client in between, and take the median. Then reboot the phone and time the first open alone (cold flash),
   and record both. For a keyed store, have the app write its own 100 MiB of notes with `storeKey` set, and time
   the same way.
3. **Local write p95.** In the same app, on that database, time 1,000 `write`s that each create a note (a title and
   a 200-byte body), after 100 untimed ones. Record the p95 and the device's thermal state.
4. **Live p95.** Run a `teisync-server` on a machine on the same Wi-Fi, or a deployed one, and sign two phones in
   to one space. On a shared trigger (one phone writes a note whose body is its `Date()`/`System.currentTimeMillis()`),
   the other notes when its change listener sees the note. Use 100 round trips, with phone clocks synced by NTP or
   by timing a round trip from one phone (write, then wait for the other phone's reply note) and halving it. Record
   p50 and p95, the network, and whether either app was in the background.
5. **Battery while idle on an open socket.** Compare the app connected and idle (no writes, only the 30 s heartbeat)
   with the same app offline, one hour each, at the same brightness and on the same network.
   - *iOS:* iOS suspends a backgrounded app and closes its socket, so keep the app in the foreground at the lowest
     brightness. Record with Instruments' Power Profiler on the device (or the Energy Log): the app's CPU and
     networking power, and its wake-ups a minute.
   - *Android:* run `adb shell dumpsys batterystats --reset`, leave the phone idle for an hour, then run
     `adb shell dumpsys batterystats <package>` (or load a bug report into Battery Historian). Keep the screen off
     if the app holds its socket in a foreground service, otherwise on at the lowest brightness. Record the app's
     estimated mAh and its wake-ups.
   - Record mAh (or percent) an hour, the network (Wi-Fi or cellular) and the OS version.

## Machine

Apple M2 Pro (10 cores: 6 performance, 4 efficiency), 16 GB, macOS, internal SSD. Rust stable, the `bench` profile
(the workspace `release` profile: `opt-level = 3`, thin LTO, one codegen unit). The machine is a shared developer Mac,
so runs see some noise from other work: expect a few percent between runs, more on the I/O-bound server benches.

## How to reproduce

```sh
# Every Criterion benchmark (about 6 minutes):
cargo bench -p teisync-bench

# One group, or one benchmark by substring:
cargo bench -p teisync-bench --bench store
cargo bench -p teisync-bench --bench store -- apply_remote

# Compare a change against a saved baseline:
cargo bench -p teisync-bench -- --save-baseline before
# ...make the change...
cargo bench -p teisync-bench -- --baseline before

# The load test of the real server (ignored by default; run it with --release):
cargo test -p teisync-server --release --test load -- --ignored --nocapture
TEISYNC_LOAD_DEVICES=100 TEISYNC_LOAD_WRITES=50 TEISYNC_LOAD_ROUNDS=50 \
  cargo test -p teisync-server --release --test load -- --ignored --nocapture
```

The benches live in `crates/bench` (`benches/store.rs`, `merge.rs`, `codec.rs`, `server.rs`); their shared fixtures
(one schema, change sets shaped like an app's) are in `crates/bench/src/lib.rs`. `cargo test` doesn't build or run
them, and CI only type-checks them (`cargo clippy --all-targets`), so they cost nothing in the default test run. The
budgets gate above is separate and measures the design's budgets, not these benchmarks.

Every change set in the fixtures creates a note with a title, a body of prose (100 to 1000 bytes), a max field, a
counter add, a set add and a map put: six field writes in four ops.

## Results

Medians from Criterion (the middle of its confidence interval), measured on 2026-12-05 at `main` 8f1efa6.

### Device store (`benches/store.rs`)

A store on a file (WAL, `synchronous = NORMAL`) for writes, in memory for reads and applying remote changes.

| What | Time | Per item |
|---|---|---|
| Create a note, one transaction each | 107 µs | |
| Set one field, one transaction each | 117 µs | |
| Counter add, record with 0 to 999 earlier adds | 140 µs | |
| Create 100 notes in one transaction | 1.44 ms | 14 µs |
| Get a record by id (1,000 rows) | 2.3 µs | |
| List 1,000 rows | 721 µs | 0.7 µs |
| Apply 100 remote change sets, nothing pending | 5.44 ms | 54 µs |
| Apply 100 remote change sets, 50 local changes pending | 5.61 ms | 56 µs |

A local write commits well inside the design's 5 ms budget. Applying a remote change costs about half as much as a
local transaction per change, and pending local changes barely affect it (ops commute, so no rebase runs).

### Series (`benches/series.rs`)

A 1 Hz ride track of five columns (time, latitude, longitude, altitude, speed), 1,000 points per run. Measured on
2026-12-05 on the series branch (#106), with the shared Mac under load (expect some noise).

| What | Time | Per 1,000 points |
|---|---|---|
| Pack 1,000 points | 25 µs | 25 µs |
| Unpack 1,000 points | 15 µs | 15 µs |
| Write a 1,000-point chunk to a store on a file (one transaction, packing included) | 209 µs | 209 µs |
| Read 1,000 points from the middle of a 7,200-point ride (in memory, unpacking included) | 44 µs | 44 µs |
| Read the whole 7,200-point ride | 332 µs | 46 µs |

Packed, 1,000 points take 5,392 bytes: 5.4 bytes a point, 1.1 bytes a value, against 40,000 bytes raw. A two-hour
ride is about 39 KB before compression and sealing.

### Merge (`benches/merge.rs`)

1,000 ops from four devices onto one record, in stamp order and in a fixed shuffled order.

| Kind | In order | Out of order | Per op |
|---|---|---|---|
| `lww` | 28.2 µs | 28.6 µs | 28 ns |
| `max` | 12.7 µs | 13.0 µs | 13 ns |
| `counter` | 46.8 µs | 46.8 µs | 47 ns |
| `set` (32 elements) | 111 µs | 110 µs | 110 ns |
| `map` (32 keys) | 98.4 µs | 43.5 µs | 44 to 98 ns |

Order costs nothing except for `map`, where in-order writes all win and replace the old value (an allocation each),
while out of order about half lose and are dropped.

### Frame codec (`benches/codec.rs`)

A page of changes as the server sends it (wire mapping, protobuf, zstd) and a push the other way.

| Frame | Bytes on the wire | Encode | Decode |
|---|---|---|---|
| Page: 1 change, 100 B body | 395 | 1.0 µs | 1.2 µs |
| Page: 100 changes, 200 B bodies | 10,699 | 161 µs | 125 µs |
| Page: 500 changes, 1,000 B bodies | 133,231 | 1.49 ms | 951 µs |
| Push: 100 changes, 200 B bodies | 10,252 | 186 µs | 127 µs |

zstd compression is most of the encode time (`ZSTD_compressBlock_doubleFast` and `ZSTD_encodeSequences` lead the
profile); 500 changes with 1 KB bodies compress to about 270 bytes each.

### Server core on SQLite (`benches/server.rs`)

`Server::push` and `Server::pull` over a SQLite file (WAL), no network.

| What | Time | Per change |
|---|---|---|
| Push 1 change set | 235 µs | 235 µs |
| Push 100 change sets | 8.87 ms | 89 µs |
| Pull a 500-change page of a 10,000-change log | 402 µs | 0.8 µs |

Pushes are bound by SQLite I/O: `pwrite` and the `fsync` of WAL checkpoints lead the profile, then index lookups.
Batching amortises the per-push cost. Pulls are mostly decoding the stored bodies.

### Load test of the real server (`server/bin/tests/load.rs`)

The `teisync-server` binary on SQLite, N SDK clients (`teisync::Client`, in-memory stores) over WebSocket on
localhost, all in one space. The clients run in the test process on the same machine, so their work (applying every
change to every device's store) shares the 10 cores with the server.

- **Fan-out latency**: one device writes a note; the time until every device has it, over 50 rounds.
- **Throughput**: every device writes its notes at once, one transaction each; the time until every device holds
  every note.

| Devices | Fan-out p50 | p95 | Max | Writes | All devices hold all notes | Changes/s accepted | Deliveries/s |
|---|---|---|---|---|---|---|---|
| 8 | 2.3 ms | 3.3 ms | 3.4 ms | 4,000 | 0.90 s | 4,430 | 35,500 |
| 32 | 2.9 ms | 3.4 ms | 3.8 ms | 1,600 | 1.02 s | 1,570 | 50,200 |
| 100 | 10.9 ms | 35.2 ms | 45.6 ms | 5,000 | 14.2 s | 351 | 35,100 |

Deliveries (a change applied on one device) stay around 35,000 to 50,000 a second; with 100 devices the 500,000
deliveries the test needs take most of its time, and the receiving clients' stores are a large part of that work.

### R1 load test: 10,000 devices on one node (`server/bin/tests/load_r1.rs`)

The R1 target (#45): about 10,000 devices on one server node. Each device has its own account and is in a ride
group of ten (1,000 readable spaces). Every device holds an open WebSocket and pings every 30 s, as the SDK does;
1,000 of them (one per group) write a note every 5 s, which is 200 pushes a second, each delivered to the group's
other connections. The devices speak the protocol directly (`teisync-wire` frames, no local store), so the client side
stays light; they run in the test process on the same Mac as the server. Server memory and CPU come from `ps` on the
server process.

```sh
ulimit -n 61440
cargo test -p teisync-server --release --test load_r1 -- --ignored --nocapture
TEISYNC_DATABASE_URL=postgres://… TEISYNC_R1_POOL=64 cargo test -p teisync-server --release --test load_r1 -- --ignored --nocapture
```

| Storage | Connect 10k | Memory per idle connection | CPU idle (10k) | CPU at 200 pushes/s | Push round trip p50 / p95 / p99 | Deliveries |
|---|---|---|---|---|---|---|
| SQLite | 15.7 s | 20 KiB settled (70 KiB just after connecting) | 0.7% of a core | 14.5% of a core | 1.2 / 44.5 / 94.9 ms | 2,000/s, none missed |
| Postgres 17 (Docker), pool 16 | 10.8 s | 24 KiB settled | 0.9% of a core | 15.1% of a core | 6.8 / 976 / 1,379 ms | 2,000/s, none missed |
| Postgres 17 (Docker), pool 64 | 23.1 s | 12 KiB settled | 0.2% of a core | 16.1% of a core | 7.6 / 91 / 144 ms | 2,000/s, none missed |

- **Per connection:** an idle connection costs the server about 20 KiB once the connect burst has been returned to the
  allocator, and nothing measurable in CPU between pings (under 1 ms of CPU a second per 1,000 connections). Before
  this test each connection held a 128 KiB WebSocket read buffer allocated up front (axum's default), which made an
  idle connection about 200 KiB; the gateway now starts it at 8 KiB and lets a large frame grow it.
- **Push tail on Postgres:** with the default pool of 16, writes waited for a connection (`begin_write` averaged
  220 ms in `teisync_storage_seconds`) because each round trip to Postgres in Docker Desktop costs about a
  millisecond. A pool of 64 brings p95 to 91 ms. Size the pool for the write rate: roughly pushes per second × commit
  time × 3, and put PgBouncer in front when several nodes share one database.
- The Mac is shared with other work (load average 13–20 during these runs), and the devices run on it too, so a real
  server node does better. Every connection stayed open in every run and no delivery was missed.

### Account feed: reconnecting with hundreds of spaces (`server/bin/tests/feed_load.rs`)

The acceptance test of #183: one account in N readable spaces (each with a change), a device that holds them all,
then 5 of them move while it is away. It reconnects, first as before (a position per space in `Hello`, the whole list
in `Welcome` and a catch-up answer per space), then with the account feed (one cursor in `Hello`, only the spaces that
moved in `Welcome`, with their heads, and a pull for each). Bytes are frames on the wire (zstd), the time is from
sending `Hello` until the 5 spaces are caught up; median of 5 reconnects each way. SQLite, one node, on the Mac below
with other work running, measured on 2026-12-23.

```sh
cargo test -p teisync-server --release --test feed_load -- --ignored --nocapture
TEISYNC_FEED_SPACES=2000 TEISYNC_FEED_MOVED=20 cargo test -p teisync-server --release --test feed_load -- --ignored --nocapture
```

| Spaces | `Hello` before / with the feed | `Welcome` before / with | Received in all before / with | Caught up before / with |
|---|---|---|---|---|
| 100 | 1,461 B / 373 B | 1.2 KiB / 0.3 KiB | 7.0 KiB / 1.1 KiB | 10.2 ms / 2.2 ms |
| 500 | 5,906 B / 373 B | 5.5 KiB / 0.3 KiB | 32.4 KiB / 1.1 KiB | 37.8 ms / 8.5 ms |
| 1,000 | 11,730 B / 373 B | 11.0 KiB / 0.3 KiB | 64.3 KiB / 1.1 KiB | 70.5 ms / 13.6 ms |

- **`Hello` stays the same size** however many spaces the account has: the sign-in token and a 41-byte cursor. The
  `Welcome` and what follows grow with what moved, not with the account.
- The time with the feed still grows a little with the space count: the server reads the account's whole list (one
  query, for the session and the digest) and the spaces that moved (one query). Without the feed it also reads and
  answers each space's log.
- On a phone the round trips dominate: the feed adds one (the pulls after `Welcome`), and saves the bytes above on
  every reconnect.

### Hot space: many devices like one post (`server/bin/tests/load_hot.rs`)

The acceptance test of #164: 500 devices (one account each, all writers in one readable space) like one post, each
like a counter `add` on the same record, so every push needs the same space's write lock (design §4.5). Each device
pushes one at a time, as the SDK's outbox does; likes tapped while a push is out go with the next. At the end the
post's counter must equal the likes the server acknowledged. Devices speak the protocol directly, on the same Mac as
the server. "Lock wait" and "commit" are `begin_write` and `commit` in `teisync_storage_seconds`.

```sh
ulimit -n 65536
cargo test -p teisync-server --release --test load_hot -- --ignored --nocapture
TEISYNC_HOT_PER_MIN=0 …          # each device pushes again as soon as it is answered: the ceiling
TEISYNC_HOT_GROUP=0 …            # each push commits alone, as before group commit
TEISYNC_HOT_PULL=1 …             # devices also pull the log after every poke
```

SQLite, 20 s per run:

| Load | Group commit | Likes a minute acknowledged | Tap to answer p50 / p95 / p99 / max | Lock takes | Mean lock wait | Pushes per commit |
|---|---|---|---|---|---|---|
| 10,000 a minute | off | 10,032 | 0.9 / 3.8 / 5.8 / 21.5 ms | one per push | 0.27 ms | 1.0 |
| 10,000 a minute | on | 9,999 | 0.9 / 3.0 / 3.8 / 6.3 ms | 3,251 for 3,333 pushes | 0.06 ms | 1.1 |
| 10,000 a minute, pulling | off | 10,011 | 0.8 / 4.2 / 6.2 / 10.6 ms | one per push | 0.23 ms | 1.0 |
| 10,000 a minute, pulling | on | 9,987 | 0.6 / 3.4 / 4.5 / 6.0 ms | 3,261 for 3,329 pushes | 0.06 ms | 1.0 |
| as fast as answered | off | 55,281 to 100,683 (3 runs) | 232–254 / 1,131–1,327 / 1,475–25,242 ms (p50 / p95 / p99) | one per push | 258–479 ms | 1.0 |
| as fast as answered | on | 145,479 to 234,360 (3 runs) | 27–76 / 429–846 / 835–1,534 ms (p50 / p95 / p99) | one per 5 pushes | 0.08–0.19 ms | 10.7–11.9 |

- At 10,000 likes a minute one SQLite space has room to spare either way: a push holds the lock for well under a
  millisecond, so pushes rarely meet. Group commit trims the tail (p99 5.8 to 3.8 ms) because the few that meet share
  a commit instead of queueing.
- Saturated, every push waited its turn for the lock and a commit (mean wait up to 479 ms, a p99 up to 25 s). With
  group commit the pushes queued meanwhile commit together, about 11 a commit: two to three times the likes, and the
  lock is free again within a millisecond. The rest of the tail is the server's CPU, shared here with the 500 devices
  and other work on the Mac (load average 3 to 14 during these runs, hence the spread).
- Postgres and MySQL pay a network round trip per statement while they hold the space's row lock: a push makes
  nine storage calls under it (`begin_write`, `known_changes`, `device_seqs`, `authors`, `limits`,
  `write_account_limits`, `expired`, `read_records`, `commit`), so with the millisecond round trips of Docker Desktop
  (R1, above) one push holds the lock for about 10 ms and a space takes about 100 pushes a second, 6,000 likes a
  minute, below the target. Group commit makes those calls once per group, so the ceiling grows with the group. Run
  the test with `TEISYNC_DATABASE_URL` to measure a deployment.

### A new device brings down a large space (`server/bin/tests/load_bootstrap.rs`)

For #164: would a server-built SQLite file serve new devices of large readable spaces better than the log and
snapshot pages? The backend writes notes (a title, a 230-byte body and a counter) into one readable space; a new SDK
device with a file database, the space's member, syncs until it holds them all. Server and device on this Mac, over
localhost. "Device database" is its pages in use, not the file and its WAL.

```sh
TEISYNC_BOOT_RECORDS=200000 TEISYNC_BOOT_BATCH=10 cargo test -p teisync-server --release --test load_bootstrap -- --ignored --nocapture
```

| Records | Records a change | Changes | Device has them all | Rate | Pulls | Device database |
|---|---|---|---|---|---|---|
| 20,000 | 10 | 2,000 | 0.18 s | 113,000/s | 5 | 26.6 MiB |
| 200,000 | 10 | 20,000 | 1.8 s | 110,000/s | 52 | 264.8 MiB |
| 50,000 | 1 | 50,000 | 0.82 s | 61,000/s | 99 | 68.3 MiB |

- Applying is not the cost: the device takes 60,000 to 110,000 records a second here, so even a phone several times
  slower takes seconds for 200,000.
- The device database is four to five times the records' size (264.8 MiB of pages in use for 200,000 notes of about
  260 bytes: the table, each record's merge state, the indexes). A prebuilt file would send more bytes than the pages, which
  carry each record once.
- The cost on a phone is round trips: a pull is a page of at most 500 changes (or 1 MiB), so a log of 200,000
  one-record changes takes 400 sequential pulls, 40 s at 100 ms each before any byte is applied. Asking for the
  next page before applying the last, or larger pages for a device that is far behind, would cut that; so would
  serving the immutable snapshot pages from a CDN (§6.5).

### Rate limits under a flood (`server/bin/tests/load_limits.rs`)

The acceptance test of #192: 500 honest devices (one account each, in groups of ten) push a note every second and
wait for each answer, first alone for 15 s, then for 15 s while one account floods the same node: 50 connections of
that account push as fast as they can without waiting for answers (about 50,000 pushes a second), and 8 loops request
`GET /v1/devices` as that account (about 20,000 a second). The `[limits]` defaults hold (push: 20/s per connection
and device, 50/s per account, 2,000/s per tenant; HTTP: 20/s per account). SQLite, one node, the devices on the
same Mac (load average 5–6 from other work).

```sh
ulimit -n 16384
cargo test -p teisync-server --release --test load_limits -- --ignored --nocapture
```

| Phase | Honest pushes answered | Round trip p50 / p95 / p99 / max | Server CPU |
|---|---|---|---|
| Alone | 7,501 (500/s) | 0.4 / 1.0 / 3.1 / 23.9 ms | 23% of a core |
| During the flood | 7,504 (500/s) | 0.7 / 22.3 / 91.6 / 139.3 ms | 250% of a core |

- **The flood was held to its account's rate:** 674 of its pushes were answered (45/s, under the 50/s account
  rate), 749,299 were refused (730,249 at the connection scope, 19,050 at the account scope), and 399 of its API
  requests were answered, 294,400 refused. No honest push was refused and none failed.
- **Honest latency:** the median stayed under a millisecond and throughput didn't change; the tail rose (p95 22 ms)
  because the node spent 2.5 cores reading and refusing 70,000 requests a second, on a Mac that also ran the
  flooding clients. Refusing is cheap (no storage is touched) but not free: a flood that large is for a load
  balancer or the `ip` scope (with `trusted_proxies`) to cut off before it reaches a node.
- The test runs only by hand (it takes about 35 s in release and opens 560 sockets); CI runs the smaller
  `server/bin/tests/rate_limits.rs` on every push, which checks the same property over HTTP with eight accounts.

## Profiling

On macOS without extra tools, the built-in `sample` profiler works on a running bench:

```sh
cargo bench -p teisync-bench --no-run
# the bench binaries are under target/release/deps/ (or target/release/build/teisync-bench/*/out/ with a build dir)
target/release/build/teisync-bench/*/out/store-<hash> --bench --profile-time 15 apply_remote &
sample $! 8 -file /tmp/store.txt   # "Sort by top of stack" at the end lists the hottest functions
```

`cargo flamegraph` (Linux `perf`, or DTrace on macOS) and `samply` work the same way with `--profile-time`.
