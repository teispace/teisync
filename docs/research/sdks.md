# Research: SDKs for every platform

Status: research input for [design.md](../design.md), 2026-12-05. Versions were read from crates.io, npm, PyPI and
GitHub releases on that date. It builds on [storage-server-platforms.md](storage-server-platforms.md) §5 (UniFFI,
browser, size, runtime) and on our sister project teistro-sdk (one IDL, generated C header, generated bindings,
parity gate). §13 lists the decisions that are expensive to change later. **This page recommends replacing design
§2's "ffi: UniFFI bindings" with a different boundary; design.md §2 and §11 need updating if it is accepted.**

---

## 0. Summary of recommendations

**The decision in one paragraph.** teisync's API is small (open a database, run named mutations, query, watch,
manage spaces, keys and blobs) while the per-app surface (collections and their fields) is large and comes from
the schema. So the boundary should be **small, generic and frozen**, and the typed surface should be **generated in
each language**. Concretely: one C ABI of about a dozen functions that carry a **local RPC**: protobuf-encoded
requests and responses for a `teisync.client.v1` service, completion callbacks for async calls, item callbacks for
streams, one reverse callback for host ports, and one zero-copy row buffer per query result. Every SDK is a thin
runtime (100–600 lines per language) over that ABI plus code generated from two sources: the client API `.proto`
(standard protobuf generators) and the app's schema (teisync's own generator). The same bytes cross every other
boundary teisync has: the browser's main-thread-to-Worker `postMessage`, a React Native JSI module, a Node addon.
UniFFI stays the fallback for Swift and Kotlin if spike S0 shows the hand-written runtimes cost too much (§12).

| Area | Pick | Why |
|---|---|---|
| Universal boundary | `teisync-capi`: ~12 `tsync_*` C functions, protobuf messages, completion callbacks, row buffers; header by `cbindgen` 0.29.4 | Never grows with the API; every language has a C FFI; one async/stream/cancel design, done once |
| IDL (single source of truth) | `proto/teisync/client/v1/*.proto` (client API) + the schema files (collections) + `proto/teisync/admin/v1` (server API) | One toolchain (`buf`) for wire, client API and server API; `buf breaking` guards all three |
| Rust | `teisync` facade crate (async, typed); hosts with their own core use it directly | Tauri, CLIs, servers and megazords need no FFI at all |
| Swift (iOS, iPadOS, macOS, watchOS later) | Swift calls the C header directly (module map); `swift-protobuf` messages; hand-written async runtime; generated schema types | No UniFFI version coupling with host megazords; `AsyncSequence` streams |
| Kotlin / Android / JVM | Tiny hand-written JNI shim in Rust (`jni` 0.22.4) over the same calls; Wire (Square) messages; coroutines runtime | JNI is ~tens of ns per call vs JNA's µs; Wire is small and Kotlin Multiplatform ready |
| Web (browser) | `wasm-bindgen` 0.2.130 build of the engine in a dedicated Worker; the TS SDK posts the same protobuf bytes | Worker boundary and FFI boundary become one design |
| Node, Bun, Deno, Electron | `napi-rs` 3.16 addon exposing the same dozen calls; per-platform npm packages | Native speed and real files; Bun and Deno load Node-API addons |
| One TypeScript SDK | `@teisync/client` written once with `protobuf-es` 2.17 types; pluggable "engine" = Worker, napi or JSI | Web, Node and React Native share all typed code |
| React Native | Hand-written JSI C++ TurboModule (~500 lines) over `teisync-capi`, in `@teisync/react-native` | Reuses the TS SDK; no extra generator to pin; New Architecture only |
| Flutter / Dart | `dart:ffi` over the C header (`ffigen`), `NativeCallable.listener` for callbacks, Dart build hooks to bundle | Teistro proved it; hooks are stable since Dart 3.10 |
| Python | `ctypes` over the C ABI, one wheel per platform (no per-interpreter builds); PyO3 0.30 only if profiling demands | Teistro proved it; zero runtime dependencies |
| .NET | `LibraryImport` P/Invoke over the C ABI (optionally emitted by `csbindgen` 1.9.8) | Plain, AOT-friendly, MAUI-capable |
| Go | cgo over the C ABI, after 1.0 | Low demand for a Go *client*; Go matters for the server SDK |
| C / C++ | The header and libraries themselves; tarballs per platform; CMake config | A by-product of the boundary |
| Server/backend SDKs | Protobuf services over **Connect** (served by `connectrpc` 0.8 on axum); generated clients via `buf` for TS, Go, Python, Kotlin/Java, Swift, Dart; OpenAPI 3.1 from the same protos for .NET, PHP, Ruby; webhooks signed per **Standard Webhooks** | One description; JSON or binary; curl-able; no hand-written REST clients |
| Versioning | All SDKs in lockstep with the engine version; `tsync_abi_version()` checked on load; protocol versioned separately | Users never solve a compatibility matrix |
| Release | `cargo xtask dist <target>`, GitHub Actions matrix (public repo, free minutes), trusted publishing (npm, PyPI), Central Portal (Maven), signed and attested artifacts | Reproducible, no long-lived tokens |

---

## 1. What a sync engine needs from its bindings (and teistro did not)

teistro-sdk is a stateless calculator: synchronous calls, one thread per context, results as blobs. teisync is a
stateful service living inside the app:

1. **Async everywhere.** Mutations, queries, sign-in, blob transfers, key operations are async; the UI thread never
   waits on SQLite or the network. Every async call is cancellable.
2. **Long-lived background work** the host doesn't drive: socket, push/pull loop, retries, blob queues, compaction.
   It runs on threads the engine owns (storage research §5.6: one tokio current-thread runtime + SQLite writer and
   readers).
3. **Streams**: `Watch<T>` (latest value, coalesced: live queries, sync status) and `Subscription<T>` (every event,
   with `Lagged`: presence, ephemeral channels, conflicts). Thousands of items per minute on a busy screen.
4. **Many rows fast**: a 500-row query must reach Swift or Kotlin in < 8 ms p95 (design §5). One call per result
   set, not per row.
5. **Host ports** called *from* Rust: `Transport` (URLSession, OkHttp on phones), `KeyStore` (Keychain, Keystore,
   WebCrypto), `PushToken`, `Log`. They are async too.
6. **Megazord**: Teiride's and Tithipatra's cores embed teisync crates in one native library (design §11).
7. **Size**: under 4 MB compressed per platform (design §1).

The tools in §3 are judged against these seven.

---

## 2. What teistro-sdk taught us

Read: `teistro-sdk/README.md`, `idl/README.md`, `docs/03-design/ffi-abi-and-api-description.md`,
ADR-0004 and ADR-0007, `bindings/*/README.md`, `xtask/src/*_binding.rs`.

**Worked, and teisync keeps it:**
- **One description, generated mechanical layers, small hand-written ergonomic layers.** ADR-0007 measured the
  hand-written layers at 304 lines (Node) and 161 (Dart); adding an entry point reached every binding by re-running
  the generator.
- **Results as one blob, decoded lazily as typed views.** A depth-3 tree became JS objects in 6 µs from a blob vs
  179 µs through per-row accessors (Diplomat); at 66k nodes accessors cost 20 ms in JS. teisync's `RowBuffer` is the
  same idea.
- **Callbacks through a C ABI are cheap**: ~0.5 µs per call into JS through napi, ~0.05 µs into Dart through
  `NativeCallable` (ADR-0007, finding 2).
- **ABI hygiene**: `struct_size` first in every struct, `#[repr(int)]` enums with explicit values and `_UNKNOWN`,
  `catch_unwind` on every entry, library-owned memory freed by the library, double free a no-op, an ABI version.
- **Parity gate**: one scenario run by every binding, outputs compared line by line (`cargo xtask check-parity`).
- **Packaging patterns**: per-platform wheels with `ctypes` (no per-interpreter builds); a pub package with no
  binaries plus a digest-checked installer; a Flutter package that is only a build hook; Maven jars with platform
  classifiers; `#native` import map so the Node and wasm packages share one JS layer; finalizers *and* an explicit
  `dispose` (a result waiting for the GC exhausted wasm memory).
- **Diplomat rejected** because its JS and Dart backends had no callbacks or traits (0.16); re-check 0.17 but it
  doesn't change teisync's answer (§3).

**Doesn't transfer:**
- teistro's custom JSON IDL extracted from Rust source (`crates/idl`, ~11k lines incl. emitters) pays off for a
  huge, wide, struct-heavy compute API. teisync's API is narrow and **already speaks protobuf** on the wire and on
  the server API, so protobuf is the cheaper IDL: generators exist for every language and are maintained by others.
- teistro is synchronous; it has no completion callbacks, cancellation or streams. teisync must design those once,
  in the C ABI, and test them hard (§6).
- **Prefix clash:** teistro uses `ts_`. teisync uses `tsync_` (C), `TSYNC_` (macros), so one process can load both.

---

## 3. Binding technologies compared

| Tool (version) | Targets | Async | Callbacks / streams | Bulk data | Fit for teisync |
|---|---|---|---|---|---|
| [UniFFI](https://github.com/mozilla/uniffi-rs) 0.33.0 (MPL-2.0) | Swift, Kotlin, Python, Ruby (official) | Swift `async`, Kotlin `suspend`, Python `async`; cancellation drops the Rust future | Foreign traits (sync and async); no stream type (use a listener trait or an object with `async next()`) | `Vec<u8>` copied; `&[u8]` args zero-copy (0.32) | Proven (matrix-rust-sdk, Bitwarden, Firefox). **Minor releases break every 3–5 months**; a host megazord and teisync would have to move in lockstep. Kotlin goes through JNA (µs per call); JNI backend is experimental in 0.33. **Fallback for Swift/Kotlin** |
| [uniffi-bindgen-react-native](https://github.com/jhugman/uniffi-bindgen-react-native) 0.31.0-8 | RN (JSI + TurboModule), now also wasm | Yes, both directions | Async callbacks, also in wasm | Copies | Good, but pinned to UniFFI 0.31 while upstream is 0.33; plans a rename to uniffi-bindgen-javascript. Not needed if the TS SDK is shared (§5) |
| [uniffi-dart](https://github.com/Uniffi-Dart/uniffi-dart) 0.2.1 (+uniffi 0.31.2) | Dart | Yes | Yes | Copies | Young (41 stars), lags upstream |
| [uniffi-bindgen-cs](https://github.com/NordSecurity/uniffi-bindgen-cs) 0.12.1 (+uniffi 0.32.2) | C# | Partial | Yes | Copies | Lags one minor |
| [uniffi-bindgen-go](https://github.com/NordSecurity/uniffi-bindgen-go) 0.7.1 (+uniffi 0.31.0) | Go | Limited | Yes | Copies | Lags two minors; last release April 2026 |
| [Gobley](https://gobley.dev/) 0.3.7 (MPL-2.0) | Kotlin Multiplatform | Yes | Yes | Copies | Last release Oct 2025 |
| **The UniFFI ecosystem rule** | Every external generator must target the **same** uniffi-rs version as the library | | | | Mixing official Swift/Kotlin (0.33) with Dart/.NET/Go backends (0.31–0.32) is impossible in one library. This alone rules out "UniFFI for everything" |
| [Diplomat](https://github.com/rust-diplomat/diplomat) 0.17.0 | C, C++, JS (wasm), Dart, Kotlin, Python (nanobind) | No | Only some backends (none in JS/Dart at 0.16) | Accessors per item | No: no async; teistro's measurements (§2) |
| [interoptopus](https://github.com/ralfbiedert/interoptopus) 0.16.6 | C#-first; C, Python | C# async | Delegates | Slices | Strong for .NET only; one more generator for one language |
| [safer_ffi](https://github.com/getditto/safer_ffi) 0.1.13 | C header | No | Closures as C callbacks | Slices | Nice authoring sugar; our ABI is a dozen functions, `cbindgen` suffices |
| [cbindgen](https://github.com/mozilla/cbindgen) 0.29.4 | C/C++ header from `extern "C"` | n/a | n/a | n/a | **Yes**: generate `teisync.h` |
| [napi-rs](https://github.com/napi-rs/napi-rs) 3.16.3, `@napi-rs/cli` 3.11.1 | Node, Bun, Deno (Node-API), Electron | Promises; ThreadsafeFunction | Yes | `Buffer`/`ArrayBuffer` external (zero-copy) | **Yes** for Node, over `teisync-capi` semantics |
| [wasm-bindgen](https://github.com/wasm-bindgen/wasm-bindgen) 0.2.130 + wasm-pack 0.15.1 | Browser, Deno, Bun, workerd | `Promise` via `wasm-bindgen-futures` | JS closures | `Uint8Array` copy out of linear memory (memory can grow, so views are unsafe to keep) | **Yes** for the browser Worker |
| [PyO3](https://github.com/PyO3/pyo3) 0.30.1 + maturin 1.16.0 | CPython (abi3, free-threaded) | `pyo3-async-runtimes` | Yes | Buffer protocol, Arrow PyCapsule | Best Python ergonomics, but a second hand-written facade. **Later, only if needed** |
| [flutter_rust_bridge](https://github.com/fzyzcjy/flutter_rust_bridge) 2.13.0 | Dart/Flutter | Yes | `StreamSink` | SSE codec | Excellent DX, but its own runtime and glue in our binary, mostly one maintainer, and a second description. **No**: `dart:ffi` over our ABI is lean and proven in teistro |
| JNI ([`jni`](https://crates.io/crates/jni) 0.22.4) vs Java FFM | Android needs JNI (no FFM on ART); FFM is final in JDK 22 | | | DirectByteBuffer zero-copy | **JNI** for Android and JVM (one artifact); FFM only if a desktop-Java user asks |
| [Craby](https://github.com/leegeunhyeok/craby) 0.1.0-rc.8 | RN TurboModules from Rust | | | | Pre-1.0; a hand-written JSI module over our ABI is smaller |
| [csbindgen](https://github.com/Cysharp/csbindgen) 1.9.8 | C# `DllImport`/`LibraryImport` from Rust `extern "C"` | n/a | Function pointers | Spans | **Yes**, or write the dozen signatures by hand |
| Go: cgo vs wazero/wasm | cgo: native speed, needs a C toolchain; wazero: pure Go, slower, no threads | | | | cgo for a client (SQLite file I/O, threads). 1Password's Go SDK runs its core as wasm via Extism+wazero with a shared-library alternative, which suits a request/response core, not a sync engine |

**Verdict.** No single generator covers teisync's platforms with async and streams at one version. Tools that do
cover many languages (UniFFI family, Diplomat) either lag or lack async. A **byte-level C ABI with a handful of
async primitives** is the one thing every runtime can call, and protobuf gives typed messages in every language
without us writing generators for them.

---

## 4. How comparable Rust-core products ship

| Product | Boundary | Languages and how | Lesson |
|---|---|---|---|
| [matrix-rust-sdk](https://github.com/matrix-org/matrix-rust-sdk) (Element X) | UniFFI facade crates `bindings/matrix-sdk-ffi`, `matrix-sdk-crypto-ffi`, own macro crate `matrix-sdk-ffi-macros` | Swift and Kotlin from separate distribution repos (matrix-rust-components-swift/kotlin); JS crypto via wasm-bindgen | A Rust core owning DB + E2EE works on phones; the facade is large and hand-written; subscriptions are listener traits returning a `TaskHandle` |
| [PowerSync](https://github.com/powersync-ja/powersync-sqlite-core) | A Rust **SQLite extension** (`powersync-sqlite-core` 0.5.4): SQL functions taking JSON | Kotlin Multiplatform SDK; **Swift SDK wraps the KMP XCFramework** plus the core extension (see its `Package.swift`); JS, Dart/Flutter, React Native, .NET (alpha) each wrap a SQLite driver | A small, generic, data-shaped boundary lets each SDK reuse the platform's SQLite driver; sync logic has been moving into the Rust core so SDKs get thinner. teisync owns its DB, so our generic boundary is local RPC instead of SQL |
| [Automerge](https://github.com/automerge/automerge) | Rust crate; `automerge-wasm` (wasm-bindgen); `automerge-c` (cbindgen) | JS over wasm; [automerge-swift](https://github.com/automerge/automerge-swift) over UniFFI | Three boundaries, three maintenance streams |
| [Loro](https://github.com/loro-dev/loro) | `loro-wasm`; [loro-ffi](https://github.com/loro-dev/loro-ffi) (UniFFI) | JS over wasm; Swift, Python, Kotlin via UniFFI | Same split: wasm for JS, UniFFI for natives |
| [Yrs / y-crdt](https://github.com/y-crdt/y-crdt) | `yffi` (C ABI, cbindgen), `ywasm` | C ABI feeds .NET (ydotnet), Swift/Kotlin (y-uniffi), Ruby (yrb), Python (pycrdt with PyO3) | A C ABI attracts community bindings; separate repos drift in features |
| [Bitwarden sdk-internal](https://github.com/bitwarden/sdk-internal) | `bitwarden-uniffi`, `bitwarden-uniffi-error`, `bitwarden-wasm-internal`, `bitwarden-ffi-macro` | Swift and Kotlin (UniFFI), web (wasm) | Their own macro crate so one Rust API serves both UniFFI and wasm-bindgen |
| [1Password SDKs](https://github.com/1Password/onepassword-sdk-go) | A core taking serialized invocations ("invoke" a method by name with a JSON payload) | Go loads the core as **wasm through Extism + wazero** or as a shared library; Python and JS likewise thin | **The local-RPC pattern**: one tiny boundary, generated typed clients per language |
| [Mozilla application-services](https://github.com/mozilla/application-services) | UniFFI components linked into one **megazord** (`megazords/full`, `ios-rust`) | Kotlin (Android), Swift (iOS) | Why megazords: one Rust std, one runtime, one binary; UniFFI types from many crates in one library |
| [libsignal](https://github.com/signalapp/libsignal) (AGPL, not a dependency) | One annotated Rust function set in `rust/bridge/shared` expanded by macros into three bridges: `ffi` (C for Swift), `jni`, `node` (Neon) | Swift, Java/Android, Node | Own macros beat generators when the team owns every platform; async bridging written per runtime |
| [Polars](https://github.com/pola-rs/polars) | PyO3 (py-polars), napi-rs ([nodejs-polars](https://github.com/pola-rs/nodejs-polars) on napi 3) | Python, Node | Columnar data crosses as Arrow (C Data Interface) |
| [Deno](https://github.com/denoland/deno) | Rust host embedding V8 | n/a | Node-API addons load in Deno; WebAssembly is the portable fallback |

**Pattern.** Everyone who targets many languages either (a) hand-writes several facades (matrix, Automerge, Loro,
Bitwarden: UniFFI + wasm), or (b) narrows the boundary to data (PowerSync's SQL+JSON, 1Password's invoke). (b)
scales better with language count; (a) feels slightly more native in the first two languages. teisync wants 10+
languages, so (b), with generated typed layers to recover the native feel.

---

## 5. Architecture

### 5.1 Crates and packages

```
teisync/
├─ proto/teisync/
│  ├─ sync/v1/            wire protocol (device <-> server)                      [exists in design]
│  ├─ client/v1/          the client API as a service: Client, Space, Blobs, Keys, Ports (host side)
│  └─ admin/v1/           server/backend API: ServerMutations, Outbox, Admin, Tokens
├─ crates/
│  ├─ teisync            the Rust SDK: public async API (Client, Space, Query, Watch, Subscription), ports traits
│  ├─ teisync-rpc        dispatcher: client.v1 request bytes -> facade calls -> response bytes; stream registry;
│  │                     host-port proxy; RowBuffer encoder. Pure Rust, no unsafe, fully unit-tested
│  ├─ teisync-capi       the C ABI (`tsync_*`), the workspace's only `unsafe` on the client side; cbindgen header;
│  │                     staticlib + cdylib
│  ├─ teisync-jni        ~15 JNI exports mapping 1:1 to tsync_* (Android, JVM)
│  ├─ teisync-node       napi-rs addon mapping 1:1 to tsync_*
│  ├─ teisync-wasm       wasm-bindgen entry for the Worker: same dispatcher, postMessage in and out
│  └─ teisync-codegen    schema -> Swift, Kotlin, TS, Dart, Python, C# typed collections + RowBuffer decoders
├─ sdks/
│  ├─ swift/             TeisyncKit (Swift sources only; binary target lives in teisync-swift repo, §9)
│  ├─ kotlin/            teisync-kotlin (Android AAR + JVM jar), KMP-ready common code
│  ├─ ts/                @teisync/client (engine-agnostic), @teisync/web, @teisync/node, @teisync/react-native,
│  │                     @teisync/react (hooks)
│  ├─ dart/              teisync (Dart), teisync_flutter (build hook + widgets)
│  ├─ python/  dotnet/  go/  c/
│  └─ conformance/       language-neutral scenarios + expected outputs (§8)
└─ xtask/                gen, dist, check-parity, check-abi, sizes, release
```

Rename note: `sdks/` rather than `bindings/` because each is a product with docs and examples, not just glue.

### 5.2 The C ABI (`teisync-capi`)

The whole surface, sketched (final names in the S0 spike):

```c
uint32_t tsync_abi_version(void);
const char *tsync_version(void);

/* Create an engine: config is a client.v1.OpenRequest; host ports arrive through one callback. */
tsync_status tsync_engine_new(const uint8_t *config, size_t len, tsync_host host, tsync_engine **out,
                              tsync_buf *error_out);
void tsync_engine_free(tsync_engine *);           /* closes, waits for clean shutdown, idempotent */

/* Unary async call: method id from client.v1; reply is a client.v1 response or a teisync.Error. */
uint64_t tsync_call(tsync_engine *, uint32_t method, const uint8_t *req, size_t len,
                    tsync_complete cb, void *user);           /* returns call id */
tsync_status tsync_call_blocking(tsync_engine *, uint32_t method, const uint8_t *req, size_t len,
                                 tsync_buf *reply);           /* cheap cached reads only; never I/O */
void tsync_cancel(tsync_engine *, uint64_t call_or_stream_id);

/* Streams: Watch (latest value, coalesced) and Subscription (every event, Lagged). */
uint64_t tsync_stream_open(tsync_engine *, uint32_t method, const uint8_t *req, size_t len,
                           tsync_item cb, void *user);         /* cb(user, kind=ITEM|END|ERROR, buf) */
void tsync_stream_request(tsync_engine *, uint64_t stream, uint32_t n);  /* credit-based backpressure */

/* Host ports: Rust calls host.call(method, bytes, reply_token); host answers with tsync_host_reply. */
void tsync_host_reply(tsync_engine *, uint64_t reply_token, const uint8_t *resp, size_t len, int32_t ok);

/* Buffers: library-owned; RowBuffer and replies. Zero-copy until freed. */
void tsync_buf_free(tsync_buf *);
```

Rules (taken from teistro and extended for async):
- Every entry point under `catch_unwind`; a panic becomes `INTERNAL` with a message; nothing unwinds into C.
- Callbacks fire on **engine threads**, never re-entrantly inside the call that registered them; each SDK hops to its
  own executor (§6.1). A callback fires exactly once per call (`OK`, `ERROR` or `CANCELLED`); for streams `END` or
  `ERROR` is the last item. This contract is property-tested with `loom` and fuzzed.
- `tsync_buf` = `{ptr, len, cap, kind}`; freed by `tsync_buf_free`; zeroed on free so a double free is a no-op.
- Method ids are the protobuf method index fixed in `client.v1` (an `option (teisync.method_id) = N;` per rpc), never
  reordered, so the ABI never changes when the API grows. `tsync_abi_version()` changes only if a C signature does.
- `tsync_engine_from_host(void *arc_ptr)`: a host core that created the engine in Rust hands the same instance to the
  app's SDK (megazord, §5.3).

### 5.3 Megazord: apps with their own Rust core

Teiride (`teiride-core`) and Tithipatra (`tithipatra-core`) link teisync as crates. With this design:

1. The host core depends on `teisync` (Rust API) for its own logic and on `teisync-capi` (as an rlib) so the
   `tsync_*` symbols are **exported from the host's single library**. No UniFFI types from teisync; the host keeps
   its own UniFFI version and API.
2. The host creates the engine in Rust (with its runtime and ports) and returns an opaque handle through its own API;
   the app passes it to `TeisyncKit.Engine(attaching:)` / `Teisync.attach(handle)`.
3. The app adds the Swift package product **`TeisyncKit`** (Swift sources only), not `TeisyncKitBinary`; on Android,
   the `teisync-kotlin` artifact without natives (`teisync-kotlin-nonative`) plus the host's `.so`; the JNI shim is
   compiled into the host library (feature `jni`).
4. Results: one Rust std and allocator, one tokio runtime, one SQLite, no duplicate `tsync_*` symbols, no UniFFI
   lockstep between teisync and hosts, and no Swift name clashes (teisync types live in module `TeisyncKit`, so the
   `Sync` prefix rule of design §11 is no longer needed).

Never link two copies of `teisync-capi` statically into one app (duplicate `#[no_mangle]` symbols fail the link);
the docs say "one library owns teisync".

---

## 6. Mechanics across the boundary

### 6.1 Runtime and threads

- The engine owns its threads: one tokio `current_thread` runtime thread (I/O, timers), one SQLite writer, a small
  reader pool (storage research §5.6). Hosts never enter a tokio context; this is why the boundary uses callbacks
  rather than exporting Rust futures.
- Futures exposed by the Rust `teisync` crate are **runtime-agnostic** (they await a oneshot fed by the engine's
  runtime), so Tauri, axum or any host executor can await them.
- Each SDK resumes on its own executor: Swift resumes a `CheckedContinuation` (the caller's actor/executor takes over);
  Kotlin `suspendCancellableCoroutine`; JS: napi `ThreadsafeFunction` / JSI `CallInvoker` / Worker `onmessage`;
  Dart `NativeCallable.listener` (posts to the isolate); Python `loop.call_soon_threadsafe`; .NET
  `TaskCompletionSource` with `RunContinuationsAsynchronously`; Go a buffered channel.
- Browser: no threads; the Worker runs the engine on `wasm-bindgen-futures`; the main thread never touches wasm.

### 6.2 Async and cancellation

Every async API is cancellable: Swift task cancellation, Kotlin coroutine cancellation, JS `AbortSignal`, Dart
`CancelToken`-style `Future` wrapper, Python task cancel, .NET `CancellationToken`, Go `context.Context` all map to
`tsync_cancel`. Cancelling a **mutation** never undoes it once applied locally (it was durable); it only stops
waiting. Document that per call.

### 6.3 Streams: Watch and Subscription

- Rust side: `Watch<T>` coalesces (only the newest value is kept while the host is busy); `Subscription<T>` buffers up
  to N then emits `Lagged(skipped)`. Backpressure by credits (`tsync_stream_request`), default 1 for Watch.
- Native shapes: Swift `AsyncSequence` (+ an `@Observable` `LiveQuery` for SwiftUI); Kotlin `Flow` / `StateFlow`
  (+ Compose `collectAsState`); TS `AsyncIterable` and `subscribe(cb) => unsubscribe` (+ `@teisync/react`
  `useQuery`); Dart `Stream` (+ `StreamBuilder`); Python async iterator; .NET `IAsyncEnumerable<T>`; Go channel.
- Leaving the loop / dropping the stream cancels it in Rust; a stream keeps a strong reference to nothing in the
  host (no retain cycles through callbacks; `user` pointers are weak/unretained handles in a registry).

### 6.4 Rows: one buffer per result

- Queries return a `RowBuffer`: header (magic `TSRB`-like `TSYR`, version, row count, column table), then columns
  8-byte aligned: fixed-width columns as arrays, strings and bytes as offsets + one data area, nulls as bitmaps,
  record ids as 16-byte UUIDs. Live-query deltas use the same layout plus an ops column (insert/update/delete,
  position).
- Generated per-schema decoders (`teisync-codegen`) give typed row views that decode a field on first access.
  Zero-copy where the host can view native memory: Swift `UnsafeRawBufferPointer` with a deallocator, Kotlin
  `DirectByteBuffer` (JNI `NewDirectByteBuffer`), napi external `ArrayBuffer`, Dart `asTypedList` with a native
  finalizer, Python `memoryview`, .NET `ReadOnlySpan<byte>`. wasm copies once (`postMessage` transfer of an
  `ArrayBuffer`, no further copy).
- Not Arrow on devices: `arrow` 60 is too big for the 4 MB budget, and our results are small and row-oriented.
  Offer an **Arrow C Data Interface export** (feature `arrow`, desktop/server builds only) for Python/Polars/.NET
  analytics users later.
- Page large lists through the API (design §5); never hand a 10k-row result to a UI in one buffer.

### 6.5 Host ports

`client.v1.HostPorts` is a protobuf service the **host** implements: `Transport.Open/Send/Close`, `KeyStore.Get/Put/
Delete/Sign`, `Log`, `PushToken`. Rust calls `host.call(method, bytes, token)`; the SDK runs it and answers with
`tsync_host_reply`. Each SDK ships default adapters: Swift `URLSessionWebSocketTask` + Keychain; Kotlin OkHttp +
Android Keystore; TS (Worker) uses Web APIs from inside wasm and needs no ports; Node, Dart desktop, Python, .NET and
Go use the **built-in Rust adapters** (tungstenite + rustls, an OS keyring crate) unless the app overrides. A port
call is just another async call, so it shares the cancellation and error code paths.

### 6.6 Errors

One protobuf `teisync.Error { Kind kind; uint32 code; string message; bool retryable; map<string,string> details;
string field; }` where `Kind` is the stable enum of storage research §6 (`Retry`, `Conflict`, `NotFound`,
`Unauthorized`, `Quota`, `Corrupt`, `Io`, `Internal`, plus `Cancelled`, `InvalidArgument`, `Unsupported`).
`code` is a documented, append-only number (e.g. `4031 SPACE_REMOVED`). Native shapes: Swift `TeisyncError: Error`
with `kind` and `code` (switchable enum with `.unknown`); Kotlin sealed `TeisyncException`; TS `class TeisyncError
extends Error { kind; code; retryable }`; Python `TeisyncError` subclasses per kind; .NET `TeisyncException` with
`Kind`; Go `*teisync.Error` + `errors.Is(err, teisync.ErrNotFound)`; Dart `TeisyncException`. Messages are English
and stable enough for logs; apps localize by `code`.

### 6.7 Lifetimes

Every handle (`Engine`, `Space`, `Watch`, `Transaction`) has an explicit close (`close()`, `AutoCloseable`,
`[Symbol.asyncDispose]` for `await using`, `IAsyncDisposable`, `defer`) **and** a finalizer as a safety net
(teistro finding 4). Closing the engine flushes pending writes to disk (they are already durable) and stops threads.

### 6.8 Size per platform

The C ABI and dispatcher add little (prost is already linked). Costs to watch on the SDK side: `swift-protobuf`
runtime (~1 MB of Swift code before thinning) and Kotlin protobuf runtime (Wire is small; `protobuf-javalite` larger).
If S0 shows swift-protobuf costs more than ~500 KB in a thinned app, generate a **lean codec** from the same `.proto`
with our own small plugin (only the messages `client.v1` uses; no reflection). Budgets per SDK are checked by
`cargo xtask sizes` in CI next to the core budgets.

---

## 7. API style rules (all SDKs feel native)

| Rule | Rust | Swift | Kotlin | TS | Dart | Python | .NET | Go |
|---|---|---|---|---|---|---|---|---|
| Names | `snake_case` | `lowerCamel`, types `UpperCamel` | same as Swift | `camelCase` | `lowerCamel` | `snake_case` | `PascalCase` methods, `Async` suffix | exported `PascalCase` |
| Async | `async fn` | `async throws` | `suspend` | `Promise` | `Future` | `async def` (+ sync client) | `Task<T>` + `CancellationToken` | blocking + `ctx` |
| Live data | `Watch<T>` | `AsyncSequence`, `@Observable` | `Flow`/`StateFlow` | `AsyncIterable`, `subscribe` | `Stream` | async iterator | `IAsyncEnumerable` | `<-chan` |
| Errors | `Result<T, Error>` | `throws TeisyncError` | `TeisyncException` | `TeisyncError` | `TeisyncException` | `TeisyncError` | `TeisyncException` | `error` |
| Close | `Drop` + `close().await` | `close()` + deinit | `AutoCloseable` | `await using` | `close()` | `async with` | `await using` | `Close()` |
| Options | builder / struct with `Default` | struct with defaults | data class with defaults | object literal | named params | kwargs | record + `init` | `Options` struct |
| Time | `SystemTime`/HLC type | `Date` | `kotlinx.datetime.Instant` | `Date`/epoch ms | `DateTime` | `datetime` (UTC) | `DateTimeOffset` | `time.Time` |
| Ids | `RecordId` (UUIDv7) | `UUID` | `Uuid` | `string` (canonical) | `String` | `uuid.UUID` | `Guid` | `[16]byte` type |

Further rules:
1. **Same nouns everywhere**: `Teisync.open` → `Engine`; `engine.space(id)`; `space.collection<Ride>()`;
   `mutate("ride.finish@1", args)` plus generated typed helpers; `query`, `watch`, `subscribe`. Concepts, docs and
   examples line up across languages.
2. Generated schema types are **plain values** (structs/data classes/records/interfaces), immutable, `Sendable`/
   `Serializable` where idiomatic; unknown fields are preserved by holding the raw field map.
3. Enums from the schema and the API always carry an `unknown(raw)` member; `switch` stays exhaustive across versions.
4. No raw SQL across the boundary: queries are `QueryPlan` builders generated per collection (design §7.3).
5. No global state; several engines (accounts) per process are normal (design §9).
6. Logging goes through the `Log` port into the platform logger (`os.Logger`, `android.util.Log`, `console`,
   `logging`, `ILogger`, `slog`), never stdout.

---

## 8. Keeping N SDKs consistent

- **Sources of truth:** `client/v1/*.proto` (API), schema files (types), `teisync.Error` codes (errors). Docs, types
  and method lists in every SDK are generated from them; hand-written code is only the runtime (§6) and conveniences.
- **Surface check:** `cargo xtask check-surface` reads the proto descriptor and each SDK's public symbols (Swift
  `swift-symbolgraph-extract`, Kotlin `binary-compatibility-validator` dump, TS `api-extractor` report, Dart/Python/
  .NET reflection dumps) and fails if an rpc has no idiomatic method or a name drifts from the naming table.
- **Conformance scenarios:** `sdks/conformance/*.yaml` (open, mutate, go offline, conflict, watch emits N times,
  cancel, error kinds, row decoding of every field kind). A ~200-line runner per SDK executes them against a local
  `teisync-server` (single-node SQLite mode) and prints a normalized transcript; `cargo xtask check-parity` diffs
  transcripts across SDKs (teistro's gate, extended to async and streams). Runs on every PR for Rust, Swift (macOS
  runner), Kotlin (JVM), TS (Node + headless browser); nightly for the rest.
- **Examples are tests:** every README snippet is a file run by CI (teistro's pattern).
- **Docs:** API reference per language from generated doc comments (DocC, Dokka, TypeDoc, dartdoc, Sphinx, docfx,
  pkg.go.dev, rustdoc) plus one concept guide with tabbed per-language snippets taken from the example files.
- **Lockstep versions:** every package publishes the same version as the engine (`1.4.0` everywhere); the wire
  protocol and `client.v1` have their own versions. A changelog per release lists per-SDK notes in one file.
- **Leak and stress tests** per SDK: open/close 10k engines and streams, cancel storms, finalizer-only paths (teistro's
  `leaks/`), ASan/TSan on the C ABI tests, Miri on `teisync-rpc`.

---

## 9. Packaging and distribution

| Ecosystem | Package | Contents | Notes |
|---|---|---|---|
| crates.io | `teisync`, `teisync-*` | Rust | release-plz or `cargo-release`; `teisync-capi` published too for megazords |
| Swift Package Manager | Repo **`teisync-swift`** (Package.swift at root) with products `TeisyncKit` (sources) and `TeisyncKitBinary` (binary target: XCFramework zip on GitHub Releases + checksum) | XCFramework: `ios-arm64`, `ios-arm64_x86_64-simulator`, `macos-arm64_x86_64`, later `watchos`, `xros` | SPM identity is the URL and clones the repo, so a small dedicated repo (matrix, PowerSync do the same). Static library by default; a dynamic variant for apps sharing it with extensions. Sign the XCFramework. **No CocoaPods**: trunk went read-only on 2 Dec 2026 |
| Maven Central | `com.teispace.teisync:teisync-android` (AAR), `teisync-jvm` (jar + natives, classifiers per OS/arch like teistro), `teisync-kotlin-nonative` | `.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, 16 KB aligned (NDK r28+) | Publish through the Central Portal (OSSRH was retired mid-2025); GPG-signed; Gradle module metadata |
| npm | `@teisync/client`, `@teisync/web`, `@teisync/node` (+ `@teisync/node-<os>-<arch>[-<libc>]` as `optionalDependencies` with `os`/`cpu`/`libc` fields, generated by `@napi-rs/cli`), `@teisync/react-native`, `@teisync/react` | wasm brotli < 2 MB; napi `.node` per platform | ESM first, CJS export for Node; trusted publishing with provenance |
| React Native | `@teisync/react-native` | JSI C++ + prebuilt XCFramework and `jniLibs` downloaded at install or bundled | New Architecture only (the legacy one is gone since RN 0.82); still ships a local podspec, since RN iOS builds through CocoaPods locally; Expo config plugin |
| pub.dev | `teisync` (Dart, no binaries) and `teisync_flutter` | `hook/build.dart` downloads the prebuilt library for each target and checks a SHA-256 pinned in the package (teistro pattern); optional source build with cargo | Build hooks are stable since Dart 3.10 |
| PyPI | `teisync` | One wheel per platform carrying the shared library; `py3-none-<platform>` since `ctypes` needs no CPython ABI: manylinux_2_28 x86_64/aarch64, musllinux, macOS arm64/x86_64, Windows x64/arm64; sdist without binary | Trusted publishing; if PyO3 is adopted later, `abi3-py310` wheels via maturin |
| NuGet | `Teisync` | `runtimes/<rid>/native/` for win/linux/osx; iOS/Android for MAUI as static `NativeReference` | Later |
| Go | `github.com/teispace/teisync-go` | cgo; prebuilt static libs per platform in a separate module tag | Later; Go modules can't download at build time |
| C/C++ | `teisync-c-<version>-<platform>.tar.gz` | header, `.a`/`.so`/`.dylib`/`.dll`, CMake config, pkg-config | vcpkg/Conan later |

Reserve names **now** (cheap, prevents squatting): crates `teisync*`, npm scope `@teisync`, PyPI `teisync`, pub.dev
`teisync`/`teisync_flutter`, NuGet `Teisync`, Maven namespace `com.teispace.teisync`, GitHub `teispace/teisync-swift`.

---

## 10. Release automation

- `cargo xtask dist <apple|android|wasm|node|python|c|all>` builds and packages; `cargo xtask release` stages
  digests, versions and changelog; all in Rust (teistro ADR-0014: Rust-only tooling).
- GitHub Actions (public repo, free minutes): `macos-latest` for Apple slices and the XCFramework; Linux for
  Android (`cargo-ndk`), wasm, manylinux/musl (zig or containers), Node prebuilds; Windows for MSVC; arm64 Linux and
  Windows runners for native arm64 tests. Cache with `sccache`.
- Supply chain: `cargo-deny`, `cargo-auditable` in binaries, SBOM per artifact, build provenance attestations
  (`actions/attest-build-provenance`), Sigstore signatures, reproducible builds of the client libraries (design §6).
- Publishing: npm and PyPI by OIDC trusted publishing; Maven Central Portal token in a protected environment;
  SPM release = tag in `teisync-swift` updating the binary URL and checksum (automated PR).
- Every release runs the conformance parity gate and the size budgets before any publish step.

---

## 11. Server and backend SDKs

What backends need: write into **readable / server-owned spaces** (server mutations), **receive intents and outbox
events**, mint or exchange user tokens, and **admin** (tenants, spaces, members, roles, quotas, push config, key
rotation triggers, kill switches). Private spaces stay unreadable; no server SDK can decrypt.

- **Describe it in protobuf** (`proto/teisync/admin/v1`) and serve it with the **Connect protocol**: plain HTTP POST
  with JSON or binary, gRPC and gRPC-Web from the same handlers, curl-able. Rust server: [`connectrpc`](https://github.com/connectrpc/connect-rust)
  0.8 (Tower-based, passes the Connect conformance suite, pre-1.0) mounted in axum. Note it generates messages with
  `buffa`, not `prost`: either use it only for `admin.v1` (two protobuf runtimes on the server, fine) or hand-mount
  Connect's simple unary JSON/binary protocol over prost. Decide in S1; not expensive.
- **Generated clients via `buf generate`:** TS/Node [connect-es](https://github.com/connectrpc/connect-es) 2.3 +
  protobuf-es 2.17; Go [connect-go](https://github.com/connectrpc/connect-go) 2.0; Python
  [connect-python](https://github.com/connectrpc/connect-python) 0.13; Kotlin/Java
  [connect-kotlin](https://github.com/connectrpc/connect-kotlin) 0.10; Swift connect-swift 1.2; Dart connect-dart
  2.0; Rust `connectrpc` client. (`python-betterproto` is unmaintained since 2020; don't use it.)
- **OpenAPI 3.1 from the same protos** with [protoc-gen-connect-openapi](https://github.com/connectrpc/protoc-gen-connect-openapi)
  for .NET (Kiota 1.39), PHP, Ruby and Java via [openapi-generator](https://github.com/OpenAPITools/openapi-generator)
  7.28, and for API explorers.
- **Thin hand-written layer per server SDK** (~200 lines): auth (service tokens, DPoP), retries with idempotency
  keys, pagination helpers, webhook verification, an outbox consumer loop.
- **Events:** primary = `Outbox.Subscribe(cursor)` server stream (at-least-once, resumable, backend acks); convenience
  = **webhooks** signed per [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks)
  (`webhook-id`, `webhook-timestamp`, `webhook-signature`), which already has verifiers in most languages, so we
  document rather than write them.
- **Priority:** TS/Node, Go, Python generated at S1 end (with readable mode); Kotlin/Java and Rust next; .NET, PHP,
  Ruby from OpenAPI at 1.0. Packages: `@teisync/admin`, `teisync-admin` (PyPI), `github.com/teispace/teisync-go/admin`,
  `com.teispace.teisync:teisync-admin`.

---

## 12. Priority order and what to do when

| # | SDK | When | Why this place |
|---|---|---|---|
| 0 | Rust (`teisync`) | S1 | Hosts (Teiride, Tithipatra/Tauri), server, sim and every other SDK sit on it |
| 1 | Swift | S1 | Teiride and Tithipatra on iPhone first; the S1 example |
| 2 | Kotlin / Android (+ JVM) | S1 | Teiride Android; the S1 example |
| 3 | TS web (`@teisync/web`) | S1 | S1 example on the web; Tithipatra web |
| 4 | Node (`@teisync/node`) | S1 | Nearly free once the TS SDK exists; drives conformance in CI, Electron, scripts |
| 5 | React Native | S2–S3 | Largest third-party mobile audience; reuses the TS SDK, adds the JSI module only |
| 6 | Flutter / Dart | S3 | Big audience; `dart:ffi` path proven in teistro |
| 7 | Python | 1.0 | Scripts, data, tests; `ctypes`, cheap |
| 8 | .NET (incl. MAUI) | after 1.0 | PowerSync shows demand; P/Invoke is simple |
| 9 | Kotlin Multiplatform | after 1.0 | Common code over Wire + expect/actual native call (JNI on JVM/Android, cinterop on iOS) |
| 10 | Go client | on demand | Go users mostly need the server SDK |
| 11 | C/C++ packaging | 1.0 | Header exists from S0; packaging is the only work |

**Now (design phase; costs nothing later):**
1. Accept the local-RPC boundary and write `client/v1` protos next to the design (method ids, `teisync.Error`,
   `HostPorts`, Watch/Subscription semantics, `RowBuffer` v1 layout).
2. Fix the C ABI rules (§5.2), the `tsync_` prefix, the callback contract, and the naming table (§7).
3. Design the `teisync` Rust facade as the public API with runtime-agnostic futures; no UniFFI types anywhere.
4. Reserve package names (§9); create `teispace/teisync-swift` empty.
5. Update design.md §2 (`ffi` → `capi`, `jni`, `node`, `wasm`, `rpc`, `codegen`) and §11 (megazord via exported
   `tsync_*`, no `Sync` prefix).

**S0 spike (decides UniFFI vs local RPC for Swift and Kotlin):** build one slice (open, mutate, 500-row query,
live query re-emit, a Transport port call, cancellation) both ways on the iPhone 12 and the 2019 Android of design
§5. Pick local RPC if it meets the budgets (500 rows < 8 ms p95, re-emit < 4 ms) and the Swift + Kotlin runtimes stay
under ~1 500 hand-written lines together; otherwise UniFFI 0.33 for Swift/Kotlin over the same `teisync` facade, and
local RPC for every other language. Also measure swift-protobuf's thinned size (§6.8).

**After the engine works (S1+):** generators in `teisync-codegen` per language as each SDK lands; conformance runner
per SDK; release pipeline; server SDK generation.

---

## 13. Decisions that are expensive to change later

| Decision | Recommendation | Why it's expensive |
|---|---|---|
| Boundary style | Local RPC over a dozen C functions | Every SDK's runtime is built on it |
| API IDL | Protobuf `client.v1`, method ids pinned, `buf breaking` | Every SDK's generated layer and docs |
| C symbol prefix and ABI rules | `tsync_`, callbacks fire once, never re-entrant, library frees what it allocates | Third-party bindings and megazords link to them |
| Callback threading contract | Engine threads; SDK hops; no main-thread assumptions | Changing it breaks every SDK's executor code |
| Error kinds and codes | Stable enum + append-only numeric codes | Apps branch and localize on them |
| Stream semantics | Watch coalesces, Subscription reports `Lagged`, credit backpressure | UI code everywhere depends on it |
| `RowBuffer` layout | Versioned header; columns aligned; offsets for strings | Decoders in every language (versioned, so evolvable) |
| Megazord story | Host exports `tsync_*`; SDKs ship a "no natives" variant | Teiride and Tithipatra integrate once |
| Package coordinates and SPM repo URL | §9 names, `teisync-swift` repo | Users' manifests point at them forever |
| Lockstep versioning | One version for engine and all SDKs | Switching to per-SDK versions later confuses users |
| Minimum platforms | iOS 15, macOS 12, Android API 24, Node 20, Python 3.10, Dart 3.10, .NET 8, JDK 17 (Android/JVM) | Raising later breaks apps; lowering costs testing |
| No UniFFI types in teisync crates | Hosts keep their own UniFFI version | Retro-removing exported types breaks hosts |

Cheap to change later: protobuf runtimes per language (behind generated code), lean codec vs swift-protobuf, napi
vs Node's own FFI, Connect server crate, docs tooling, CI provider.

---

## Sources

- teistro-sdk (local): `README.md`, `idl/README.md`, `docs/03-design/ffi-abi-and-api-description.md`,
  `docs/08-decisions/adr-0004-binding-generation.md`, `adr-0007-binding-toolchain.md`, `bindings/*/README.md`
- UniFFI: [repo and CHANGELOG](https://github.com/mozilla/uniffi-rs/blob/main/CHANGELOG.md), [user guide](https://mozilla.github.io/uniffi-rs/)
- [uniffi-bindgen-react-native](https://github.com/jhugman/uniffi-bindgen-react-native), [docs](https://jhugman.github.io/uniffi-bindgen-react-native), [Mozilla Hacks intro](https://hacks.mozilla.org/2024/12/introducing-uniffi-for-react-native-rust-powered-turbo-modules/)
- [uniffi-dart](https://github.com/Uniffi-Dart/uniffi-dart), [uniffi-bindgen-cs](https://github.com/NordSecurity/uniffi-bindgen-cs), [uniffi-bindgen-go](https://github.com/NordSecurity/uniffi-bindgen-go), [Gobley](https://github.com/gobley/gobley)
- [Diplomat](https://github.com/rust-diplomat/diplomat), [interoptopus](https://github.com/ralfbiedert/interoptopus), [safer_ffi](https://github.com/getditto/safer_ffi), [cbindgen](https://github.com/mozilla/cbindgen), [csbindgen](https://github.com/Cysharp/csbindgen)
- [napi-rs](https://github.com/napi-rs/napi-rs), [wasm-bindgen](https://github.com/wasm-bindgen/wasm-bindgen), [PyO3](https://github.com/PyO3/pyo3), [pyo3-async-runtimes](https://github.com/PyO3/pyo3-async-runtimes), [maturin](https://github.com/PyO3/maturin), [arro3](https://github.com/kylebarron/arro3)
- [flutter_rust_bridge](https://github.com/fzyzcjy/flutter_rust_bridge), [Dart hooks](https://dart.dev/tools/hooks), [code_assets](https://pub.dev/packages/code_assets), [Dart SDK PR 61958](https://github.com/dart-lang/sdk/pull/61958)
- [jni crate](https://crates.io/crates/jni), [JEP 454 FFM API](https://openjdk.org/jeps/454), [Craby](https://github.com/leegeunhyeok/craby)
- [matrix-rust-sdk bindings](https://github.com/matrix-org/matrix-rust-sdk/tree/main/bindings), [PowerSync core](https://github.com/powersync-ja/powersync-sqlite-core), [powersync-swift Package.swift](https://github.com/powersync-ja/powersync-swift/blob/main/Package.swift), [powersync-kotlin](https://github.com/powersync-ja/powersync-kotlin), [powersync-dotnet](https://github.com/powersync-ja/powersync-dotnet)
- [Automerge](https://github.com/automerge/automerge), [automerge-swift](https://github.com/automerge/automerge-swift), [Loro](https://github.com/loro-dev/loro), [loro-ffi](https://github.com/loro-dev/loro-ffi), [y-crdt](https://github.com/y-crdt/y-crdt)
- [Bitwarden sdk-internal](https://github.com/bitwarden/sdk-internal), [1Password Go SDK](https://github.com/1Password/onepassword-sdk-go) (`internal/extism_core.go`, `shared_lib_core.go`), [application-services megazords](https://github.com/mozilla/application-services/tree/main/megazords), [libsignal bridge](https://github.com/signalapp/libsignal/tree/main/rust/bridge), [nodejs-polars](https://github.com/pola-rs/nodejs-polars)
- [Connect](https://connectrpc.com/), [connect-rust](https://github.com/connectrpc/connect-rust), [connect-es](https://github.com/connectrpc/connect-es), [connect-go](https://github.com/connectrpc/connect-go), [connect-python](https://github.com/connectrpc/connect-python), [connect-kotlin](https://github.com/connectrpc/connect-kotlin), [connect-swift](https://github.com/connectrpc/connect-swift), [connect-dart](https://github.com/connectrpc/connect-dart), [protobuf-es](https://github.com/bufbuild/protobuf-es), [buf](https://github.com/bufbuild/buf), [protoc-gen-connect-openapi](https://github.com/connectrpc/protoc-gen-connect-openapi), [Kiota](https://github.com/microsoft/kiota), [openapi-generator](https://github.com/OpenAPITools/openapi-generator), [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks)
- [Wire (Square)](https://github.com/square/wire), [swift-protobuf](https://github.com/apple/swift-protobuf)
- Distribution: [CocoaPods trunk read-only plan](https://blog.cocoapods.org/CocoaPods-Specs-Repo/), [OpenTelemetry Swift CocoaPods notice](https://opentelemetry.io/blog/2026/otel-swift-cocoapods-deprecation/), [Android 16 KB pages](https://developer.android.com/guide/practices/page-sizes), [Maven Central Portal](https://central.sonatype.org/publish/publish-portal-guide/), [npm trusted publishing](https://docs.npmjs.com/trusted-publishers), [PyPI trusted publishers](https://docs.pypi.org/trusted-publishers/), [napi-rs package layout](https://napi.rs/docs/deep-dive/release)
