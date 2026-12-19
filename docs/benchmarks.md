# Benchmarks

Numbers for the parts of teisync that run on every write and every sync: the device store, merge, the frame codec
and the server core on SQLite, plus load tests of the real server binary (up to 10,000 devices). They are here to catch regressions and to
show where time goes, not to compare with other engines.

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
them, and CI only type-checks them (`cargo clippy --all-targets`), so they cost nothing in the default test run.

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
