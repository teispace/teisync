# Research: files and blobs

Status: research note for design review, 2026-12-05. Feeds the `blobs` crate (design.md §2), stage S3, and the
server's object-storage layer. Security background (keys, epochs, envelopes): [security.md](security.md).
Recommendations are marked **Decision**; choices that are costly to change once files exist in storage are marked
**[expensive later]**.

## 0. Summary

1. **Three upload modes per collection:** `direct` (server-readable, presigned PUT or multipart straight to object
   storage; for public media that needs server processing), `sealed` (end-to-end encrypted, fixed-size chunks, one
   random key per file; the default for private spaces), `sealed_cdc` (sealed plus keyed FastCDC chunking and
   per-space chunk dedupe, for large files that change a little at a time). All three are resumable.
2. **Files are referenced by a `blob` field** in a synced record. The record carries the blob id, size, type, a
   ThumbHash, and (for sealed modes) the file key and manifest hash *inside the encrypted change*.
3. **Chunk format:** each chunk is an object addressed by **SHA-256 of its ciphertext**, encrypted with ChaCha20-
   Poly1305 in 64 KiB STREAM segments (age's construction), so any byte range can be fetched and decrypted.
4. **Bytes never pass through sync nodes:** the server hands out short-lived presigned URLs and records commits;
   object storage (S3, R2, GCS, Azure, MinIO, or local disk through a tiny signed endpoint) holds the bytes.
5. **The Rust core owns the transfer state; the OS moves the bytes** (URLSession background sessions, WorkManager or
   user-initiated jobs, `fetch` in the browser). Each chunk is one idempotent HTTP request.
6. **Thumbnails and previews for sealed files are made on the device** and stored as their own small sealed blobs;
   server-readable media go to a pluggable processing hook (ffmpeg workers, Mux, Cloudflare Stream).
7. **GC by explicit release plus a periodic member-signed live set**, since the server can't read which private
   records reference which blobs. Quotas counted on ciphertext bytes at commit.
8. **Server storage adapter:** our own `BlobStore` trait with an `object_store` (Apache-2.0) implementation first;
   OpenDAL (Apache-2.0) as an optional adapter for its long tail of backends.

## 1. How others do it

| System | Upload path | Chunking and addressing | Encryption | Thumbnails / video | Dedupe | GC |
|---|---|---|---|---|---|---|
| **Ente** (AGPL; Go server "museum") | Client asks for presigned URLs; single PUT or S3 multipart with presigned part URLs; replicated to three providers | File encrypted as libsodium secretstream (XChaCha20-Poly1305) in 4 MiB chunks; object keyed by server id | fileKey per file → wrapped by collectionKey → masterKey; thumbnail and metadata encrypted separately | Client makes thumbnails; video played after client decrypts (web uses chunks) | Client-side by file hash in a collection | Server deletes objects when the file is deleted from trash |
| **Immich** (AGPL) | Multipart form POST to the server; server writes to disk or S3 | Whole file; SHA-1 checksum header | None (server-readable) | Server jobs: libvips thumbnails, ffmpeg transcodes, ML | By checksum per user | Server-side jobs |
| **Nextcloud** | Chunked upload v2: create upload dir, PUT chunks, MOVE to assemble; v2 can map to S3 multipart | Fixed client chunks | Server-side or E2EE app (per-folder metadata file, AES-GCM per file key) | Server previews; none for E2EE folders | — | Server |
| **Dropbox** | Upload sessions (start, append, finish), batch finish | `content_hash`: SHA-256 over the concatenated SHA-256 of each 4 MiB block | Server-side | Server | Block-level, global (server-readable) | Server |
| **Git LFS** | Batch API: client posts oids, server answers per object with `upload`/`download`/`verify` actions (href, headers, expiry) | Whole object, `oid = sha256` | None | — | By oid | Server policy |
| **PowerSync** | Attachment queue built into the SDKs (older helper packages deprecated); app supplies a storage adapter (S3, Supabase Storage …) | App-defined id | None built in | App | — | Queue compares ids referenced by synced rows with its local table: missing → upload, new → download, removed → archive |
| **Firebase Storage** | GCS resumable sessions behind the SDK; pause/resume; Security Rules | Whole object | Server-side | Extensions (resize images) | — | App |
| **Proton Drive** | Blocks ≤4 MB uploaded to storage URLs the API returns | Per-block, block hashes signed in the file's manifest | OpenPGP per node key; v2 SEIPD (AEAD) per block | Client thumbnails | — | Server |

Lessons:
- **Presigned URLs and a batch negotiation step** (Git LFS, Ente) keep bytes off the application server and give one
  round trip for many objects.
- **Fixed 4 MiB-class chunks** are the norm for E2EE (Ente, Proton, Dropbox blocks): simple, resumable, cheap to
  index. CDC pays off only for large, mutable files.
- **Client thumbnails** are mandatory for E2EE (Ente, Proton). Keep them as separate encrypted objects so lists load
  without downloading files.
- **The reference set lives on the client** for E2EE (PowerSync's queue compares referenced ids): the server can't
  compute it.

Sources: [Ente architecture](https://ente.io/architecture), [Ente server (museum)](https://github.com/ente-io/ente/tree/main/server),
[Immich architecture](https://immich.app/docs/developer/architecture), [Nextcloud chunked upload
v2](https://docs.nextcloud.com/server/latest/developer_manual/client_apis/WebDAV/chunking.html), [Nextcloud
E2EE](https://github.com/nextcloud/end_to_end_encryption), [Dropbox content hash](https://www.dropbox.com/developers/reference/content-hash),
[Dropbox upload sessions](https://www.dropbox.com/developers/documentation/http/documentation#files-upload_session-start),
[Git LFS batch API](https://github.com/git-lfs/git-lfs/blob/main/docs/api/batch.md), [PowerSync
attachments](https://docs.powersync.com/client-sdks/advanced/attachments), [Firebase Storage upload
files](https://firebase.google.com/docs/storage/ios/upload-files), [Proton Drive
cryptography](https://proton.me/blog/drive-cryptography-update).

## 2. Upload modes (configured per collection in the schema)

| Mode | Server reads bytes | Transport | Chunking | Use |
|---|---|---|---|---|
| **`direct`** | Yes | Presigned single PUT (≤ 64 MiB) or presigned S3 multipart (larger); browser can use presigned POST with `content-length-range` | Multipart parts (8–64 MiB) | Public media: reels, post photos, profile photos, business listings; anything needing server transcoding, moderation or CDN delivery |
| **`sealed`** (default in private spaces) | No | Presigned PUT per chunk object | Fixed 4 MiB plaintext chunks | Documents, medical records, chat media, recorded tracks, exports |
| **`sealed_cdc`** | No | Same | Keyed FastCDC (min 512 KiB, avg 2 MiB, max 8 MiB) | Large files edited in place (backups, a growing archive, document versions); dedupe inside a space |
| `inline` | Per space mode | Inside the change | — | Files ≤ 16 KiB (a signature image, a tiny GPX), carried in the record itself |

Settings beside the mode: `max_size`, `allowed_types` (checked on the device always and by the server for
`direct`), `network` (`any` | `unmetered` | `unmetered_when_data_saver`), `load` (`eager` | `on_open` | `pinned`),
`variants` (thumbnail sizes, video poster), `retention`, `processing` (hook name, `direct` only).

**Why not tus as the core protocol.** tus 1.0 (resumable uploads over PATCH with offsets; `tusd` in Go, MIT) is
good for one long stream through an app server. teisync never streams bytes through its own nodes, and per-chunk
objects are already resumable by construction (a chunk either exists or not). For `direct` mode, presigned S3
multipart gives resumability with the storage provider doing the work. **Decision:** no tus in core; a `tus`
transport adapter can be added for apps that already run tusd. The IETF "resumable uploads for HTTP" draft (tus's
successor) is watched; supported by Apple's URLSession since iOS 17.

## 3. The record side: linking blobs to synced records **[expensive later]**

Schema:

```toml
[collections.document]
mode = "inherit"                       # private in a private space
[collections.document.fields.scan]
kind = "blob"
upload = "sealed"
variants = ["thumb_256", "preview_1024"]
max_size = "25 MiB"
allowed_types = ["image/*", "application/pdf"]
load = "on_open"
```

Value of a `blob` field (inside the encrypted change for private spaces):

```
BlobRef
  blob_id        16 B   random (UUIDv4)               visible to the server (it stores by it)
  mode           enum   direct | sealed | sealed_cdc | inline
  size           u64    plaintext bytes
  media_type     string "image/heic"
  name           string optional original file name
  plain_hash     32 B   BLAKE3-keyed(space content key, plaintext)  local dedupe and integrity of the whole file
  thumbhash      ≤ 32 B ThumbHash for an instant blurred preview in lists
  dims/duration  optional
  variants       map<variant name, BlobRef>          thumbnails, previews, posters (each its own blob)
  # sealed modes only
  file_key       32 B   random per file
  manifest_addr  32 B   SHA-256 of the encrypted manifest object
  chunking       enum   fixed_4m | cdc_v1
  # direct mode only
  url_hint       optional CDN path for public variants
```

- **One blob, many references:** forwarding a chat photo or attaching the same document to two projects copies the
  `BlobRef` (with its file key). No re-upload, no re-encryption. Moving a record to another space or handing a project over
  copies the `BlobRef` into the new space's encrypted change; the server is told only "space B now also holds blob
  X" (`blob.share`), and the object stays where it is.
- **Records sync before their bytes.** The mutation referencing a blob can be pushed while the upload runs; other
  devices see the record with the ThumbHash and an "uploading" state, then fetch when the server announces
  `blob.committed`. The server never blocks a record on its blob, which keeps writes local-first.
- **Old clients** that don't know a variant keep it as an unknown field (design §1 "Compatible").

Server table (both modes):

```
blobs(blob_id PK, space_id, mode, state[reserved|uploading|committed|released|deleted], ciphertext_bytes,
      chunk_count, manifest_addr, created_by_device, created_at, committed_at, released_at)
blob_holders(blob_id, space_id)            -- one row per space that references it (sharing, transfer)
chunks(space_id, addr, bytes, refcount, created_at)   -- sealed modes; dedupe scope is the space
```

## 4. Upload state machine

Persisted in the core's SQLite (`blob_transfers`, `blob_chunks`), never in platform code. Every step is idempotent;
a crash at any point resumes from the stored state.

```
            app picks a file
                  │  (copy into the app's spool or keep a security-scoped bookmark / content URI grant)
                  ▼
 ┌──────────── Queued ──────────────┐
 │  waits for: network policy, quota,  │
 │  Wi-Fi rule, battery saver          │
 └───────────────┬────────────────────┘
                 ▼
             Preparing        hash plaintext, make variants (thumbnails), chunk, encrypt each chunk to a spool
                 │            file, write the manifest. Can run in a BGProcessingTask / WorkManager job.
                 ▼
             Negotiating      POST /blobs/batch {blob_id, mode, chunk addrs + sizes, total} →
                 │            server reserves quota, answers per chunk: present (dedupe) | upload {url, headers,
                 │            expires} ; for direct: single URL or multipart upload id + part URLs
                 ▼
             Uploading        hand each missing chunk file + URL to the platform transport; record each 2xx
                 │  ▲         (ETag / checksum). Expired URL → back to Negotiating for those chunks only.
                 │  └──────── Paused (network lost, policy, user) ── resumes here
                 ▼
             Committing       POST /blobs/{id}/commit {manifest_addr, chunk list, sizes, signature}
                 │            server: HEADs or trusts storage checksums, checks sizes and quota, completes
                 │            multipart, sets state=committed, emits blob.committed to the space
                 ▼
             Committed        spool files deleted; local copy kept per cache policy
   any state ─► Failed(retryable: backoff with jitter | fatal: too big, type refused, quota, removed from space)
   any state ─► Cancelled     (record deleted before commit → server reservation released; orphan parts expire)
```

Downloads: `Remote → Queued → Fetching(chunk by chunk, or ranges) → Verifying(manifest + chunk tags) → Cached →
Evicted`. Eviction is LRU within a per-account cache budget; `pinned` blobs are never evicted; "keep only in the
cloud" evicts on purpose.

Rules:
- **Presigned URL lifetime:** 1 hour for foreground, up to 24 hours for background tasks (SigV4 allows 7 days;
  shorter is safer). The URL is bound to the object key, `Content-Length` and, where the store supports it,
  `x-amz-checksum-sha256`, so storage itself rejects a wrong chunk.
- **Conditional writes:** content-addressed chunks use `If-None-Match: *` (supported by S3 since 2024 and by R2), so
  two devices racing to upload the same chunk can't overwrite each other.
- **Ordering with records:** a record that references an uncommitted blob is valid. If the uploading device is lost
  before commit, other devices show "file not uploaded from <device>" and the GC releases the reservation.

## 5. Encryption format for sealed chunks **[expensive later]**

### 5.1 Keys

- `file_key` (FK): 32 random bytes per file (Ente, Proton, CloudKit per-record keys). It lives in the `BlobRef`
  inside the encrypted change, so it is protected by the space's epoch key and travels with the record.
- `sealed` (fixed): `chunk_key[i] = HKDF-SHA-256(FK, info = "teisync/v1/chunk" ‖ u32 i)`.
- `sealed_cdc`: `chunk_key = BLAKE3-keyed(space chunk secret, plaintext chunk)` — convergent **within a space only**,
  so identical chunks in one space encrypt identically and dedupe, while the server and other spaces learn nothing.
  The space chunk secret is created with the space and wrapped like epoch keys; it is not rotated on member removal
  (rotating it would end dedupe with older chunks); apps that need strict post-removal unlinkability use `sealed`.
- Variants (thumbnails, previews) are separate blobs with their own random keys, so a thumbnail can be shared or
  loaded without the original key.

### 5.2 Chunk object

```
ChunkObject (stored at  {prefix}/{space_id}/c/{hex(SHA-256(entire object))})
  magic     4 B   "TSC1"
  suite     u16   0x0001 = ChaCha20-Poly1305, 64 KiB segments
  segments  STREAM (age construction): plaintext split into 64 KiB segments;
            segment j = ChaCha20-Poly1305(chunk_key, nonce = u88 j ‖ u8 last_flag, aad = header)
            each segment ciphertext = 64 KiB + 16 B tag
  padding   the last segment is padded so the chunk lands on a size bucket (Padmé)
```

- **Unique key per chunk** makes counter nonces safe; no random nonce needed.
- **Truncation and reordering** inside a chunk are caught by the last-segment flag; **across chunks** by the
  manifest.
- **Range reads:** byte offset `o` in the plaintext maps to chunk `o / 4 MiB` and segment `(o mod 4 MiB) / 64 KiB`;
  fetch that segment with an HTTP `Range` on the chunk object and decrypt. Overhead is 16 B per 64 KiB (0.02%).
- **Compression:** zstd before chunking for compressible types (GPS tracks, sensor logs, JSON exports), flagged in the
  manifest; never for already-compressed media.

### 5.3 Manifest

```
Manifest (encrypted with HKDF(FK, "teisync/v1/manifest"), XChaCha20-Poly1305, stored as {space}/m/{sha256})
  v, chunking, plaintext size, compression
  chunks: [ { addr: 32 B, plain_len: u32 } … ]   in order
  plain_hash: 32 B
```

The record holds `manifest_addr`, so the signed change → manifest → chunk addresses → segment tags form one
authenticated chain. The server sees chunk addresses and ciphertext sizes (needed for storage, quotas and GC), never
order, plaintext lengths or which file they form beyond the commit grouping.

### 5.4 Why SHA-256 for addresses (not BLAKE3)

S3 (and GCS's checksum headers) can verify a SHA-256 checksum at PUT time when the presigned URL includes it, so the
store rejects a corrupt or forged chunk without our server downloading it. ARMv8 and x86 have SHA-256 instructions,
so speed on phones is fine. BLAKE3 is used where no third party needs to verify (keyed hashes, plaintext hash).
R2 and MinIO checksum support differs by header; the adapter falls back to a server-side HEAD + sampled verify where
the store can't check.

### 5.5 Leaks and mitigations

| Leak | Mitigation |
|---|---|
| Exact file size | Size buckets on the last chunk; small files padded to 64 KiB |
| CDC boundaries fingerprinting known files | CDC gear table seeded from the space chunk secret (keyed chunker, as restic and Borg do) |
| Server confirms a known file exists | Addresses are of ciphertext under space-scoped keys; no cross-space or global dedupe for sealed data |
| Upload timing reveals photo-taking time | Out of scope; apps may batch |

Sources: [age v1 spec (STREAM payload)](https://age-encryption.org/v1), [STREAM / online AE (Hoang et
al.)](https://eprint.iacr.org/2015/189), [libsodium secretstream](https://doc.libsodium.org/secret-key_cryptography/secretstream),
[FastCDC paper (USENIX ATC '16)](https://www.usenix.org/conference/atc16/technical-sessions/presentation/xia),
[`fastcdc` crate](https://github.com/nlfiedler/fastcdc-rs), [restic chunker design](https://restic.readthedocs.io/en/latest/100_references.html#design),
[S3 checksums](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html),
[S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html),
[ThumbHash](https://evanw.github.io/thumbhash/).

## 6. Direct (server-readable) mode and media pipelines

Flow for a reel:

1. Device makes a client preview (poster + ThumbHash) and, for video, a client compression pass to a sane upload
   size (AVAssetExportSession / Media3 Transformer), so uploads on mobile data stay small.
2. `POST /blobs/batch` with `mode=direct`, size and type → presigned multipart (part size ≥ 8 MiB; S3 minimum is
   5 MiB except the last part, 10,000 parts, 5 TiB per object; R2 additionally wants equal part sizes) into an
   **ingest** prefix that is never public.
3. Commit → server verifies type by sniffing the first bytes, size, and quota → emits `blob.committed` on the
   outbox with `processing = "video_hls"`.
4. A **processing hook** (an app's worker, not teisync code) runs: ffmpeg/libvips workers, or hands the object to
   Mux / Cloudflare Stream (both offer direct creator upload URLs and return HLS/DASH and thumbnails), moderation,
   EXIF/GPS stripping. It writes results back through a server mutation that fills `variants` (HLS manifest URL,
   renditions, poster, duration) and sets `state=ready`.
5. Delivery through a CDN with **signed URLs or signed cookies** (CloudFront, Cloudflare, Bunny) for anything not
   public; public posts get long-cached immutable URLs (`Cache-Control: public, max-age=31536000, immutable`
   since keys are content- or id-addressed).

teisync provides: the ingest prefix, the commit event, the `variants` write-back mutation, and URL signing through
the storage adapter. It does **not** ship a transcoder. Readable thumbnails may be client-made (fast, free) or
server-made (consistent); the schema says which.

### E2EE video

Server transcoding is impossible. Sealed video is stored as one client-compressed rendition plus a sealed poster.
Playback streams through a local decrypting source: iOS `AVAssetResourceLoaderDelegate` with a custom URL scheme
(or a loopback HTTP server for AirPlay), Android Media3 custom `DataSource`, web a Service Worker that decrypts
`Range` requests. Seeking is cheap because of 64 KiB segments (§5.2). Client-side HLS segmentation of sealed video
(encrypting each segment as its own blob) is possible later for adaptive playback but not needed for chat clips and
screen recordings.

Sources: [S3 multipart limits](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html),
[R2 multipart](https://developers.cloudflare.com/r2/objects/multipart-objects/), [Mux direct
uploads](https://www.mux.com/docs/guides/upload-files-directly), [Cloudflare Stream direct creator
uploads](https://developers.cloudflare.com/stream/uploading-videos/direct-creator-uploads/), [CloudFront signed
URLs](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/PrivateContent.html),
[tus protocol](https://tus.io/protocols/resumable-upload), [IETF resumable uploads
draft](https://datatracker.ietf.org/doc/draft-ietf-httpbis-resumable-upload/).

## 7. Background transfer on each platform

The core decides *what* to move and records results; a `BlobTransport` port (implemented in Swift, Kotlin, JS)
moves *bytes*. Interface: `enqueue(task_id, method, url, headers, file_path, policy)`, `cancel(task_id)`, and
callbacks `completed(task_id, status, etag)` / `failed(task_id, error, retryable)` that the host forwards into the
core, even after a relaunch.

| Platform | Mechanism | Constraints that shape the design |
|---|---|---|
| iOS / iPadOS | `URLSession` background configuration (`isDiscretionary` for big non-urgent jobs, `sessionSendsLaunchEvents`) | Uploads **must be from a file** (no streams) → chunks are spooled to files first. The system runs tasks while the app is suspended and relaunches it via `handleEventsForBackgroundURLSession`; force-quit by the user cancels them. Downloads resume with `resumeData`. Preparation (hashing, encryption) needs CPU time → do it in the foreground or a `BGProcessingTask` (charging), and iOS 26's `BGContinuedProcessingTask` for a user-started large export. Presigned URLs must outlive the system's scheduling delay |
| Android | WorkManager (unique work per blob, constraints `UNMETERED`, `BatteryNotLow`), expedited work for small items; for large user-started transfers, **user-initiated data transfer jobs** (Android 14+, `JobInfo.setUserInitiated`) | Android 14 requires a foreground service type (`dataSync`); Android 15 caps `dataSync` foreground services at 6 hours per 24 hours → prefer user-initiated jobs. OkHttp with a file `RequestBody` per chunk |
| macOS / Windows / Linux | The core's own HTTP client (reqwest + tokio) | Runs while the app runs; resumable on restart |
| Browser | `fetch` from the leader tab or a worker; Background Fetch API where available (Chromium) | No reliable background; resume on next open; OPFS spool |
| watchOS / Wear OS | None in the engine | Phone relays (design §8) |

Wi-Fi-only, data saver and "Low Data Mode" (iOS `allowsConstrainedNetworkAccess = false`) map from the
collection's `network` setting.

Sources: [URLSession background
transfers](https://developer.apple.com/documentation/foundation/downloading-files-in-the-background),
[BGTaskScheduler](https://developer.apple.com/documentation/backgroundtasks), [WorkManager](https://developer.android.com/develop/background-work/background-tasks/persistent),
[user-initiated data transfer jobs](https://developer.android.com/develop/background-work/background-tasks/uidt),
[foreground service timeouts (Android 15)](https://developer.android.com/about/versions/15/behavior-changes-15#datasync-timeout).

## 8. Quotas and garbage collection

**Quotas.** Counted on **ciphertext bytes** (what we store), per space, charged to the space owner's account, with
per-device rate limits. `Negotiating` reserves bytes; `Committing` converts the reservation; reservations expire
after 24 hours. Dedupe hits in `sealed_cdc` are not charged twice. Shared blobs (`blob_holders`) count once, against
the space that first committed them.

**GC** (the server can't read private records, so it can't compute references alone):

1. **Explicit release.** When a record's last reference to a blob goes (delete purged from trash, field replaced),
   the device that applies the change sends `blob.release(blob_id, space_id)` with the change. The server marks the
   holder row gone; when no holders remain, the blob enters `released` with a grace period.
2. **Grace period** = space history window + trash retention (e.g. 90 + 30 days), so undo, restore and history views
   still find their files.
3. **Periodic live-set audit** (weekly or on demand): a member device computes the set of blob ids its replica
   references and sends it, signed, with the log position it covers. The server releases committed blobs of that
   space missing from the set *and* older than that position plus grace. Two independent devices must agree before
   anything is deleted in spaces with several members (guards against one buggy client).
4. **Uncommitted uploads** expire after 72 hours; S3 lifecycle rule `AbortIncompleteMultipartUpload` (1–3 days)
   cleans parts; orphaned chunks without a committed manifest are swept by prefix listing.
5. **Chunk refcounts** (`sealed_cdc`): decremented when a blob is deleted; a chunk is deleted at zero after grace.
6. **Space deletion / account deletion:** delete the `{space_id}/` prefix (crypto-shredding already made it
   unreadable when the keys were destroyed).

Readable (`direct`) blobs follow the same holder/release model, but the server can also compute references itself.

## 9. Storage adapter

```rust
#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn presign_put(&self, key: &ObjectKey, opts: PutOpts) -> Result<SignedRequest>;   // len, checksum, ttl, if_none_match
    async fn presign_get(&self, key: &ObjectKey, opts: GetOpts) -> Result<SignedRequest>;   // range ok, ttl
    async fn multipart_begin(&self, key: &ObjectKey, opts: PutOpts) -> Result<UploadId>;
    async fn presign_part(&self, key: &ObjectKey, id: &UploadId, part: u32, opts: PartOpts) -> Result<SignedRequest>;
    async fn multipart_complete(&self, key: &ObjectKey, id: &UploadId, parts: &[PartEtag]) -> Result<()>;
    async fn multipart_abort(&self, key: &ObjectKey, id: &UploadId) -> Result<()>;
    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>>;
    async fn put(&self, key: &ObjectKey, bytes: Bytes, opts: PutOpts) -> Result<()>;         // server-side writes
    async fn get_range(&self, key: &ObjectKey, range: Range<u64>) -> Result<ByteStream>;
    async fn delete_many(&self, keys: &[ObjectKey]) -> Result<()>;
    fn list_prefix(&self, prefix: &str) -> BoxStream<'_, Result<ObjectMeta>>;               // GC sweeps
    fn capabilities(&self) -> Caps;   // presign, checksum_sha256, conditional_put, equal_parts_required, max_parts
}
```

| | `object_store` (Apache Arrow) | OpenDAL (Apache) | `aws-sdk-s3` |
|---|---|---|---|
| Licence | Apache-2.0 | Apache-2.0 | Apache-2.0 |
| Backends | S3 and S3-compatibles (R2, MinIO, Ceph, B2), GCS, Azure Blob, local, memory, HTTP | 50+ (S3, GCS, Azure, OSS, COS, HDFS, WebDAV, Google Drive, local …) | S3 only |
| Presigned URLs | Yes, `Signer` for AWS, GCS, Azure | Yes for most object stores (`presign_write`, `presign_read`) | Yes |
| Multipart | `MultipartUpload` (server-driven); presigned parts need a small S3-specific helper | Writers with concurrent parts; presigned multipart limited | Full |
| Weight | Lean; widely used (DataFusion, delta-rs, Polars) | Heavier; rich layers (retry, metrics, tracing, throttle) | Heavy SDK |
| Verdict | **Server default** | Optional adapter for exotic backends | Use only for S3 features others lack (checksums on presigned multipart) behind the trait |

**Decision:** server uses `object_store` behind `BlobStore`, plus a thin SigV4 helper (`aws-sigv4`, Apache-2.0) for
presigned multipart parts and checksum headers. The **client links neither**: it only performs plain HTTP requests
to presigned URLs through the platform transport, which saves megabytes and lets the OS run transfers in the
background.

**Local disk (self-host, tests):** the server signs `/_blob/{key}?exp&sig` (HMAC-SHA-256) and serves PUT/GET with
`Range` itself; `tower-http` serve-file for reads. Same `BlobStore` contract, so the simulator covers it.

**Object key layout [expensive later]:**

```
{tenant}/{space_id}/c/{sha256}        sealed chunks (immutable)
{tenant}/{space_id}/m/{sha256}        sealed manifests (immutable)
{tenant}/{space_id}/b/{blob_id}       direct originals (ingest; never public)
{tenant}/{space_id}/v/{blob_id}/{variant}   processed variants (public or signed)
```

Per-space prefixes make space deletion, export, per-region placement and lifecycle rules simple. Sealed objects
are immutable and safe to cache anywhere, including a public CDN behind signed URLs.

## 10. Crates

| Need | Crate | Licence |
|---|---|---|
| Content-defined chunking | `fastcdc` (v2020 algorithm, streaming) | MIT |
| Hashes | `sha2` (addresses), `blake3` (keyed hashes) | MIT OR Apache-2.0; CC0-1.0 OR Apache-2.0 |
| AEAD | `chacha20poly1305` | MIT OR Apache-2.0 |
| KDF | `hkdf` | MIT OR Apache-2.0 |
| Compression | `zstd` | MIT |
| Storage (server) | `object_store`; optional `opendal`; `aws-sigv4` | Apache-2.0 |
| HTTP (desktop client, server) | `reqwest`, `hyper` | MIT OR Apache-2.0; MIT |
| ThumbHash | `thumbhash` | MIT |
| Images and video on device | Platform APIs (ImageIO `CGImageSourceCreateThumbnailAtIndex`, AVFoundation; Android `ImageDecoder`, Media3) | — (keeps the Rust library small; Rust `image` crate only for desktop/wasm fallback) |
| Server image work (readable, optional) | libvips via an app worker, ffmpeg | LGPL; outside teisync |

## 11. Stage plan

| Stage | Blob work |
|---|---|
| S1 | `inline` blobs; `BlobRef` field kind in the schema; `BlobStore` trait with local-disk and `object_store` S3 |
| S3 | `sealed` and `direct`; negotiation/commit API; state machine; iOS/Android/desktop transports; client thumbnails; quotas; explicit release + grace GC. Exit test (design §12): resumable sealed upload of a 50 MB file over a flaky link, plus app kill mid-upload and resume |
| S3+ | Processing hook and variants write-back; CDN signed URLs; sealed video playback sources |
| Later | `sealed_cdc`; live-set audits with two-device agreement; OpenDAL adapter; web Background Fetch; tus adapter |

## 12. Expensive-to-change decisions (decide at S3 design review)

1. `BlobRef` shape and that the file key travels inside the record's encrypted change.
2. Chunk object format (`TSC1`, 64 KiB STREAM segments, per-chunk keys) and manifest format.
3. Chunk address = SHA-256 of the whole ciphertext object; dedupe scope = one space.
4. Object key layout with per-space prefixes.
5. Fixed 4 MiB plaintext chunk size for `sealed` (changing it later is fine for new files, since the manifest
   records `chunking`, but old files keep the old size forever).
6. Bytes never through sync nodes; the client depends only on presigned HTTP.

## 13. Open questions

- R2 and MinIO checksum-header coverage for presigned PUTs (spike against each; fallback is HEAD + sampled verify).
- Spool disk use on low-storage phones: encrypt-while-uploading per chunk (spool one chunk ahead) vs encrypt all
  first; the state machine supports both.
- Whether chat media should default to `sealed` with a short retention (WhatsApp-style) and how that interacts with
  forwards (shared holders keep it alive).
- Location tracks (an app's choice): `sealed` with zstd (compressible) vs `append` records; probably blobs for full
  point streams and records for summaries.
