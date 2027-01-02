// The Swift runtime over the teisync C ABI: async calls, AsyncSequence streams with credit-based backpressure,
// cancellation and errors. Request and reply types are generated from teisync.client.v1 (Generated/).

import CTeisync
import Foundation
import SwiftProtobuf

public typealias SyncStatus = Teisync_Client_V1_SyncStatus
public typealias ErrorCode = Teisync_Client_V1_ErrorCode
public typealias Row = Teisync_Client_V1_Row
public typealias WriteOp = Teisync_Client_V1_WriteOp
public typealias WriteReply = Teisync_Client_V1_WriteReply
public typealias LeaveWithReply = Teisync_Client_V1_LeaveWithReply
public typealias ChangesItem = Teisync_Client_V1_ChangesItem
public typealias Value = Teisync_Sync_V1_ValueMsg
public typealias MutationCall = Teisync_Client_V1_MutationCall
public typealias Window = Teisync_Client_V1_Window
public typealias FileInfo = Teisync_Client_V1_FileInfoReply
public typealias KvEntry = Teisync_Client_V1_KvEntry
public typealias PinnedRecord = Teisync_Client_V1_PinnedRecord
/// A record this device let go of for its age (`id`, and `by`, its `by` field's value in Unix milliseconds).
public typealias EvictedRecord = Teisync_Client_V1_EvictedRecord
public typealias FileMode = Teisync_Client_V1_FileMode
public typealias UploadState = Teisync_Client_V1_UploadState
public typealias UploadPhase = Teisync_Client_V1_UploadPhase
/// Transfers for the host's background session to run (`planUploads`, `planDownload(_:to:)`).
public typealias TransferPlan = Teisync_Client_V1_TransferPlanReply
/// One request of a `TransferPlan`.
public typealias TransferTask = Teisync_Client_V1_TransferTask
/// What a reported task meant for its file (`reportTransfer`).
public typealias TransferReport = Teisync_Client_V1_ReportTransferReply
/// The state in a `TransferReport`.
public typealias TransferState = Teisync_Client_V1_TransferState
public typealias Role = Teisync_Client_V1_Role
public typealias Member = Teisync_Client_V1_Member
/// A member's move to a new identity (`oldIdentity` to `newIdentity`): the same account, with new keys.
public typealias IdentityChange = Teisync_Client_V1_IdentityChange
/// An account's card (`card`, to add it to a space) and its identity key (`identity`, to remove it).
public typealias AccountCard = Teisync_Client_V1_AccountCardReply
public typealias Ephemeral = Teisync_Client_V1_Ephemeral
/// An ephemeral message (`message`), or `lagged`: the reader fell behind and messages were dropped.
public typealias EphemeralItem = Teisync_Client_V1_EphemeralItem
/// What the server did with one message of `sendEphemeralHTTP(_:)`: its `delivery`, `error` when refused, and
/// `watchers` (with `hasWatchers`): how many other devices watch the channel.
public typealias EphemeralPublished = Teisync_Client_V1_EphemeralPublished
/// Sent, superseded by a newer message on the same channel, dropped over the channel's rate, or refused.
public typealias EphemeralDelivery = Teisync_Client_V1_EphemeralDelivery
public typealias SpaceGrant = Teisync_Client_V1_SpaceGrant
public typealias SpaceMode = Teisync_Client_V1_SpaceMode
/// How far a private space is on this device (`privateState(space:)`).
public typealias PrivateState = Teisync_Client_V1_PrivateState
/// What `exportSpace(_:to:)` wrote: `counts`, `files`, and `missingFiles` (blob ids it couldn't get).
public typealias ExportSummary = Teisync_Client_V1_ExportSpaceReply
/// What `importSpace(from:)` read: the new local `space`, `counts`, `files` and `missingFiles`.
public typealias ImportSummary = Teisync_Client_V1_ImportSpaceReply
public typealias SpaceStatus = Teisync_Client_V1_SpaceStatus
public typealias Invitation = Teisync_Client_V1_Invitation
/// An invite code an admin made: `code` to pass on, `id` to list or revoke it, `expiresMs`.
public typealias CreatedInvite = Teisync_Client_V1_CreateInviteReply
/// An open invitation by code.
public typealias OpenInvite = Teisync_Client_V1_OpenInvite
/// What a redeemed invite code offers: `space`, `role`, `history`.
public typealias RedeemedInvite = Teisync_Client_V1_RedeemInviteReply
/// A share link just made: `url` to hand out (its fragment carries the secret), `id` to revoke it, `expiresMs`.
public typealias CreatedShare = Teisync_Client_V1_CreateShareReply
/// One of a space's live share links: `id`, `createdMs`, `expiresMs`, `maxOpens` (0: no cap), `opens`, `pin`,
/// `locked`.
public typealias ShareLinkInfo = Teisync_Client_V1_ShareLinkInfo
/// What a share link shows: `contentType`, `title`, `body`.
public typealias SharedContent = Teisync_Client_V1_ReadShareReply
/// A share link this device seals live copies for: `id`, `space`, `channel`, `expiresMs`.
public typealias LiveShare = Teisync_Client_V1_LiveShare
/// How urgent a notification is: `.critical`, `.timeSensitive`, `.normal` or `.background`.
public typealias NotifyClass = Teisync_Client_V1_NotifyClass
/// One of the account's armed scheduled notifications: `name`, `space`, `dueMs`, `silenceMs` (0 for a set time),
/// `createdMs`, `extendOn` (the channel whose messages extend it; empty for none).
public typealias ScheduledNotify = Teisync_Client_V1_ScheduledNotify
/// A support operator's request to act for this account (#191): `id`, `operator`, `reason`, `readOnly`, `status`,
/// `createdMs`, `expiresMs`, `decidedMs`, `endsMs` and `usedMs` (0 when not yet), `device` (16 bytes).
public typealias SupportRequest = Teisync_Client_V1_SupportRequest
/// Where a support request stands: `.pending`, `.lapsed`, `.active`, `.ended`, `.denied` or `.revoked`.
public typealias SupportStatus = Teisync_Client_V1_SupportStatus
/// The push service a target is reached through: `.apns`, `.apnsSandbox`, `.fcm` or `.webpush`.
public typealias PushPlatform = Teisync_Client_V1_PushPlatform
/// What a push target shows: `.device` (the app's notifications) or `.liveActivity` (APNs only).
public typealias PushKind = Teisync_Client_V1_PushKind
/// One of this device's push targets: `id`, `platform`, `topic`, `kind`, `updatedMs` (never its token).
public typealias PushTargetInfo = Teisync_Client_V1_PushTargetInfo
/// A notification the server took: its `id` (every push of it carries it) and how many `recipients` it goes to.
public typealias Notified = Teisync_Client_V1_NotifyReply
/// A push, opened: `id` (the same on every retry), `notice`, `space`, `from` (as the server says), `notifyClass`,
/// `collapseKey`, `createdMs`, `sender` (the identity the seal proves; empty when nothing was sealed), `epoch`,
/// `payload` (opened, or as given outside a private space) and `disclosed`.
public typealias PushNotice = Teisync_Client_V1_OpenPushReply

/// When a scheduled notification fires.
public enum FireWhen: Sendable, Equatable {
    /// At this time (Unix milliseconds, at most 30 days ahead); one already past fires at once.
    case at(UInt64)
    /// Once the account's devices have been silent this many milliseconds (5 seconds to 7 days): arming and every
    /// `extendScheduled(name:)` make it due that long from then.
    case silence(UInt64)
    /// As `.silence`, and the account's messages on `channel` (an ephemeral channel declared in the schema) in the
    /// timer's space count as extends: what `send` or `sendEphemeralHTTP` sends there from any of its devices, such
    /// as a rider's live location, so the app needn't send heartbeats too. Another account's messages don't count.
    /// A message counts within a quarter of the silence (at most 30 s), so send at least every half of it.
    case silenceOn(UInt64, channel: String)
}
public typealias LocalChange = Teisync_Client_V1_LocalChange
public typealias CouldntSync = Teisync_Client_V1_CouldntSync
public typealias Quarantined = Teisync_Client_V1_Quarantined
/// A space this device dropped because the account lost access to it: `space`, `kind`, `leftMs`, `couldntSync`.
public typealias LeftSpace = Teisync_Client_V1_LeftSpace
public typealias LostClaim = Teisync_Client_V1_LostClaim
/// Where sync stands: `status`, `pending` (changes waiting to reach the server), `uploads` (files waiting to go),
/// `couldntSync` (changes it refused), and `lastError` (when `hasLastError`) saying why sync last stopped working.
public typealias SyncInfo = Teisync_Client_V1_SyncInfoReply
/// A `review` field's open conflict: the value `shown` and the `others` written concurrently, oldest first.
public typealias Conflict = Teisync_Client_V1_Conflict
/// A record a search found: `space`, `id`, `score` (BM25, higher is better) and `snippet` when one was asked for
/// (`hasSnippet`).
public typealias SearchHit = Teisync_Client_V1_SearchHit
/// How a search marks up each hit's excerpt: `open` and `close` around matched words, `ellipsis` where the text is
/// cut, `tokens` the most words (0 takes 16, at most 64).
public typealias SearchSnippet = Teisync_Client_V1_SearchSnippet
/// One change that altered a record (`history`): `changeID`, `device`, `author` (empty when unknown), `hlc`,
/// `created`, `deleted` when it deleted (true) or restored (false) the record (`hasDeleted`), and `fields`.
public typealias HistoryEntry = Teisync_Client_V1_HistoryEntry
/// One field a change altered: `field`, `before` and `after` (`hasBefore`/`hasAfter` false when it had no value).
public typealias FieldChange = Teisync_Client_V1_FieldChange
/// What an undo did: `undone`, the new change (`changeID`, empty when nothing was put back or in a local space),
/// `space` and what it left alone (`skipped`).
public typealias Undone = Teisync_Client_V1_UndoReply
/// A record or field an undo left alone: `collection`, `id`, `field` (`hasField` false for the record itself) and
/// `reason` (`changed_since`, `cant_go_back`, `in_trash` or `expired`).
public typealias UndoSkip = Teisync_Client_V1_UndoSkip
/// A deleted record that can still be restored: `collection`, `row`, `deletedMs` and `expiresMs` (`hasExpiresMs`
/// false when its collection keeps Trash until emptied).
public typealias TrashItem = Teisync_Client_V1_TrashItem
/// A record's signature, checked (`verifyRecord`): `status` (only `.intact` verifies), `device` and `identity` (the
/// account identity that certified the device; empty unless the signature verifies), `signedMs`, the `signed` values
/// by field name, the fields `edited` since, and the `problem` when `.invalid`.
public typealias RecordSignature = Teisync_Client_V1_RecordSignature
/// What a record's signature says of it now (`RecordSignature.status`).
public typealias SignatureStatus = Teisync_Client_V1_SignatureStatus
/// An open request to link a new device to this account.
public typealias PendingLink = Teisync_Client_V1_PendingLink
/// An ask to this account as another account's recovery contact.
public typealias RecoveryAsk = Teisync_Client_V1_RecoveryAsk
/// One of this account's devices (`revokedMs` set once revoked).
public typealias AccountDevice = Teisync_Client_V1_AccountDevice
/// A series read: the points of each chunk in the range (`parts`), and `more` when the limit cut it short.
public typealias SeriesRead = Teisync_Client_V1_ReadSeriesReply
/// A sealed payload, opened: the `plaintext`, its `sender` (an account identity key, 32 bytes) and its key `epoch`.
public typealias Unsealed = Teisync_Client_V1_OpenSealedReply
/// What hasn't reached the server yet (`unsynced()`, `flush(timeout:)`): `changes` in the outbox and file `uploads`
/// waiting to go. Both 0: everything reached the server.
public typealias Unsynced = Teisync_Client_V1_UnsyncedReply
/// A space that lives only on this device: `space`, `kind` and `createdMs`.
public typealias LocalSpace = Teisync_Client_V1_LocalSpace
/// What `importLocal(_:into:)` wrote: `records`, `entries` (kv) and `chunks` (series), and likely `duplicates`.
public typealias ImportedLocal = Teisync_Client_V1_ImportLocalReply
/// A likely duplicate an import found: the `imported` record and the one the space already had (`existing`) hold the
/// same values in `collection`.
public typealias LocalDuplicate = Teisync_Client_V1_LocalDuplicate

/// What `copyToLocal(_:_:)` copies into a local space.
public enum CopyToLocal: Sendable, Equatable {
    /// The records and kv entries every pending change touches ("keep a copy" of what didn't sync).
    case pending
    /// The records and kv entries these pending changes touch (`LocalChange.changeID` from `pending()`).
    case changes([Data])
    /// Every record and kv entry of a space.
    case space(Data)
}

/// A failed call: a stable code and a developer-facing message.
public struct TeisyncError: Error, Sendable, CustomStringConvertible {
    /// What the caller can do about it.
    public let code: ErrorCode
    /// For logs; not for people.
    public let message: String
    /// How long the server asked to wait before trying again, in milliseconds, when it said (a rate-limited request's
    /// refusal does); 0 otherwise.
    public let retryAfterMs: UInt64

    public var description: String { "teisync \(code): \(message)" }

    init(_ e: Teisync_Client_V1_Error) {
        code = e.code
        message = e.message
        retryAfterMs = e.retryAfterMs
    }

    init(_ code: ErrorCode, _ message: String, retryAfterMs: UInt64 = 0) {
        self.code = code
        self.message = message
        self.retryAfterMs = retryAfterMs
    }

    /// The engine's encoded client.v1 `Error`, or an internal error when it doesn't decode.
    init(encoded data: Data) {
        self = (try? Teisync_Client_V1_Error(serializedBytes: data)).map(TeisyncError.init)
            ?? TeisyncError(.internal, "undecodable error")
    }
}

/// How the schema text is written.
public enum SchemaFormat: Sendable {
    case toml, json
}

/// Turns on files: where the files API is and a local directory for staged uploads and the download cache.
public struct FilesConfig: Sendable {
    /// The server's base URL (`https://sync.example.com`); nil for the client's `apiURL`.
    public var url: String?
    /// A directory for staged uploads and the download cache.
    public var directory: String

    public init(url: String? = nil, directory: String) {
        self.url = url
        self.directory = directory
    }
}

/// One message of `sendEphemeralHTTP(_:)`: what to say on a `channel` the schema declares in `space`; `ttlMs` 0 uses
/// the channel's own. `atMs` is when the app made it (Unix ms; 0: when sent): it orders the message, so a batch sent
/// again after a failure keeps its place.
public struct EphemeralMessage: Sendable {
    /// The space (16 bytes).
    public var space: Data
    /// The channel, as declared in the schema.
    public var channel: String
    /// What to say.
    public var value: Value
    /// How long receivers keep it (ms); 0 for the channel's own.
    public var ttlMs: UInt32
    /// When the app made it (this device's clock, Unix ms); 0 for when it is sent.
    public var atMs: UInt64

    public init(space: Data, channel: String, _ value: Value, ttlMs: UInt32 = 0, atMs: UInt64 = 0) {
        self.space = space
        self.channel = channel
        self.value = value
        self.ttlMs = ttlMs
        self.atMs = atMs
    }
}

// MARK: - Callback plumbing

private func bytes(_ data: UnsafePointer<UInt8>?, _ len: Int) -> Data {
    guard let data, len > 0 else { return Data() }
    return Data(bytes: data, count: len)
}

/// One unary call in flight. Retained by the C side until its single callback.
private final class CallBox: @unchecked Sendable {
    let continuation: CheckedContinuation<Data, Error>
    init(_ c: CheckedContinuation<Data, Error>) { continuation = c }
}

private let callCallback: TsyncCallback = { ctx, status, data, len in
    guard let ctx else { return }
    let box = Unmanaged<CallBox>.fromOpaque(ctx).takeRetainedValue()
    switch status {
    case TSYNC_STATUS_OK.rawValue:
        box.continuation.resume(returning: bytes(data, len))
    case TSYNC_STATUS_ERROR.rawValue:
        box.continuation.resume(throwing: TeisyncError(encoded: bytes(data, len)))
    default:
        box.continuation.resume(throwing: CancellationError())
    }
}

/// The ids of a call, shared with its cancellation handler.
private final class CallId: @unchecked Sendable {
    private let lock = NSLock()
    private var id: UInt64 = 0
    private var cancelled = false

    /// Records the id; true when the task was cancelled before it was known.
    func set(_ id: UInt64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        self.id = id
        return cancelled
    }

    /// Marks cancelled; the id if already known.
    func cancel() -> UInt64? {
        lock.lock(); defer { lock.unlock() }
        cancelled = true
        return id == 0 ? nil : id
    }
}

// MARK: - Streams

/// A stream's buffer and waiting reader. Retained by the C side until the stream's last callback.
final class StreamState<Element: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var buffer: [Element] = []
    private var end: Result<Void, Error>?
    private var waiter: CheckedContinuation<Element?, Error>?
    private let decode: @Sendable (Data) throws -> Element
    weak var client: TeisyncClient?
    var id: UInt64 = 0

    init(decode: @escaping @Sendable (Data) throws -> Element) {
        self.decode = decode
    }

    /// One item for each call: grants the engine one credit, then waits for the item.
    func next() async throws -> Element? {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Element?, Error>) in
            lock.lock()
            if !buffer.isEmpty {
                let item = buffer.removeFirst()
                lock.unlock()
                c.resume(returning: item)
            } else if let end {
                lock.unlock()
                switch end {
                case .success: c.resume(returning: nil)
                case .failure(let e): c.resume(throwing: e)
                }
            } else {
                waiter = c
                let id = self.id
                lock.unlock()
                client?.credit(id, 1)
            }
        }
    }

    func deliver(_ status: Int32, _ data: Data) {
        lock.lock()
        let waiter = self.waiter
        self.waiter = nil
        switch status {
        case TSYNC_STATUS_ITEM.rawValue:
            do {
                let item = try decode(data)
                if let waiter {
                    lock.unlock()
                    waiter.resume(returning: item)
                } else {
                    buffer.append(item)
                    lock.unlock()
                }
            } catch {
                end = .failure(error)
                lock.unlock()
                waiter?.resume(throwing: error)
            }
            return
        case TSYNC_STATUS_END.rawValue:
            end = .success(())
        case TSYNC_STATUS_ERROR.rawValue:
            end = .failure(TeisyncError(encoded: data))
        default:
            end = .failure(CancellationError())
        }
        let result = end
        lock.unlock()
        switch result {
        case .failure(let e)?: waiter?.resume(throwing: e)
        default: waiter?.resume(returning: nil)
        }
    }
}

private let streamCallback: TsyncCallback = { ctx, status, data, len in
    guard let ctx else { return }
    let last = status != TSYNC_STATUS_ITEM.rawValue
    let unmanaged = Unmanaged<AnyObject>.fromOpaque(ctx)
    let state = unmanaged.takeUnretainedValue() as! StreamDelivering
    state.deliverAny(status, bytes(data, len))
    if last { unmanaged.release() }
}

protocol StreamDelivering: AnyObject {
    func deliverAny(_ status: Int32, _ data: Data)
}

extension StreamState: StreamDelivering {
    func deliverAny(_ status: Int32, _ data: Data) { deliver(status, data) }
}

/// Cancels the stream when the last copy of its sequence or iterator goes away.
final class StreamToken: @unchecked Sendable {
    let client: TeisyncClient
    let id: UInt64
    init(client: TeisyncClient, id: UInt64) {
        self.client = client
        self.id = id
    }
    deinit { client.cancel(id) }
}

/// Live items from the engine. Each `next()` grants the engine one credit, so a slow reader never makes the
/// engine buffer. Dropping the sequence and its iterators cancels the stream.
public struct TeisyncStream<Element: Sendable>: AsyncSequence, Sendable {
    let state: StreamState<Element>
    let token: StreamToken

    public func makeAsyncIterator() -> Iterator { Iterator(state: state, token: token) }

    /// Reads items one by one.
    public struct Iterator: AsyncIteratorProtocol {
        let state: StreamState<Element>
        let token: StreamToken

        public mutating func next() async throws -> Element? {
            let token = self.token
            return try await withTaskCancellationHandler {
                try await state.next()
            } onCancel: {
                token.client.cancel(token.id)
            }
        }
    }
}

// MARK: - Client

/// A readers-writer lock around the engine handle: native calls share it, and `close()` takes it alone, so the
/// handle is never freed while a call is using it.
final class HandleLock: @unchecked Sendable {
    private let rw: UnsafeMutablePointer<pthread_rwlock_t>

    init() {
        rw = .allocate(capacity: 1)
        rw.initialize(to: pthread_rwlock_t())
        pthread_rwlock_init(rw, nil)
    }

    deinit {
        pthread_rwlock_destroy(rw)
        rw.deinitialize(count: 1)
        rw.deallocate()
    }

    /// Runs `body` alongside other readers. Never nest: a waiting writer blocks new readers.
    func read<T>(_ body: () throws -> T) rethrows -> T {
        pthread_rwlock_rdlock(rw)
        defer { pthread_rwlock_unlock(rw) }
        return try body()
    }

    /// Runs `body` alone, once the readers in flight are done.
    func write<T>(_ body: () throws -> T) rethrows -> T {
        pthread_rwlock_wrlock(rw)
        defer { pthread_rwlock_unlock(rw) }
        return try body()
    }
}

/// A local database that syncs, run by the teisync engine. Calls are `async`; streams are `AsyncSequence`s.
/// Thread-safe. Close it with `close()` (or let it go: the last reference closes it).
public final class TeisyncClient: @unchecked Sendable {
    /// Readers are native calls on the handle; `close()` writes, so it never frees the handle under them.
    private let lock = HandleLock()
    private var handle: OpaquePointer?
    /// This device's id (16 bytes).
    public let deviceID: Data

    /// The engine library's version.
    public static var version: String { String(cString: tsync_v1_version()) }

    /// Opens a database. `path` nil keeps it in memory; `serverURL` (the sync endpoint, `wss://…/v1/sync`) nil stays
    /// local. `apiURL` is the server's base URL for its HTTP API (`https://sync.example.com`), needed by private
    /// spaces and, unless `files.url` is set, files. `files` turns files on. `accountRoot` (32 bytes) turns private
    /// spaces on: keep it in the Keychain and pass it at every open; the engine keeps it in memory only.
    /// `storeKey` (32 bytes) encrypts the database file at rest, applied before any other statement; keep it in the
    /// Keychain too. The codec comes from the SQLite the engine links (SQLCipher, or SQLite3 Multiple Ciphers in
    /// SQLCipher v4 mode); the engine built from this package links plain SQLite for now. Without a codec, opening
    /// throws `.unsupported` rather than write in the clear; a wrong key throws `.invalid`. Ignored when `path` is
    /// nil.
    /// `windowTTL` (seconds) is how long a record from a window stays on the device after no window lists it; nil
    /// for the engine's default (7 days).
    /// `autoMls` lets an admin's device switch a private space it administers to MLS group keys on its own once the
    /// space has more than 200 members; `false` keeps every space on its phase-1 keys, nil leaves the engine's default
    /// (off: no space moves to MLS on its own).
    public init(
        schema: String,
        format: SchemaFormat = .toml,
        path: String? = nil,
        token: String = "",
        build: String = "",
        serverURL: String? = nil,
        apiURL: String? = nil,
        files: FilesConfig? = nil,
        accountRoot: Data? = nil,
        windowTTL: TimeInterval? = nil,
        storeKey: Data? = nil,
        autoMls: Bool? = nil
    ) throws {
        guard tsync_v1_abi_version() == UInt32(TSYNC_ABI_VERSION) else {
            throw TeisyncError(.unsupported, "engine ABI \(tsync_v1_abi_version()), expected \(TSYNC_ABI_VERSION)")
        }
        var req = Teisync_Client_V1_OpenRequest()
        req.schema = schema
        req.schemaFormat = format == .json ? .json : .toml
        req.path = path ?? ""
        req.token = token
        req.build = build
        req.serverURL = serverURL ?? ""
        req.apiURL = apiURL ?? ""
        if let files {
            var f = Teisync_Client_V1_FilesConfig()
            f.url = files.url ?? ""
            f.dir = files.directory
            req.files = f
        }
        req.accountRoot = accountRoot ?? Data()
        req.storeKey = storeKey ?? Data()
        if let windowTTL {
            guard windowTTL.isFinite, windowTTL >= 0 else {
                throw TeisyncError(.invalid, "windowTTL must be a finite number of seconds, 0 or more")
            }
            req.windowTtlMs = UInt64(min(windowTTL, 1e15) * 1000)
        }
        if let autoMls { req.autoMls = autoMls }
        let body: Data = try req.serializedBytes()
        var out: OpaquePointer?
        var reply = TsyncBytes(data: nil, len: 0, cap: 0)
        let status = body.withUnsafeBytes { raw in
            tsync_v1_open(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, &out, &reply)
        }
        let replyData = bytes(reply.data, Int(reply.len))
        tsync_v1_free_bytes(&reply)
        guard status == TSYNC_STATUS_OK.rawValue, let out else {
            let e = try? Teisync_Client_V1_Error(serializedBytes: replyData)
            throw e.map(TeisyncError.init) ?? TeisyncError(.internal, "open failed")
        }
        handle = out
        deviceID = (try? Teisync_Client_V1_OpenReply(serializedBytes: replyData))?.deviceID ?? Data()
    }

    deinit { close() }

    /// Closes the engine; calls and streams in flight end with `CancellationError`. Idempotent.
    public func close() {
        // Waits for native calls in flight, then hides the handle; the engine closes outside the lock so its last
        // callbacks never wait on it.
        let h: OpaquePointer? = lock.write {
            let h = handle
            handle = nil
            return h
        }
        if let h { tsync_v1_close(h) }
    }

    /// Runs `body` with the live handle, held for the whole native call; throws when the client is closed.
    private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        try lock.read {
            guard let handle else { throw TeisyncError(.invalid, "the client is closed") }
            return try body(handle)
        }
    }

    /// Whether `close()` has run.
    private var isClosed: Bool { lock.read { handle == nil } }

    /// Runs `body` with the live handle; does nothing when the client is closed.
    private func ifOpen(_ body: (OpaquePointer) -> Void) {
        lock.read {
            if let handle { body(handle) }
        }
    }

    func credit(_ stream: UInt64, _ n: UInt32) {
        ifOpen { tsync_v1_stream_credit($0, stream, n) }
    }

    func cancel(_ id: UInt64) {
        ifOpen { tsync_v1_cancel($0, id) }
    }

    /// Runs one unary method.
    public func call<Reply: SwiftProtobuf.Message>(
        _ method: Teisync_Client_V1_Method, _ request: some SwiftProtobuf.Message, as _: Reply.Type = Reply.self
    ) async throws -> Reply {
        let body: Data = try request.serializedBytes()
        let ids = CallId()
        let data = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
                let ctx = Unmanaged.passRetained(CallBox(c)).toOpaque()
                let id: UInt64
                do {
                    id = try withHandle { handle in
                        body.withUnsafeBytes { raw in
                            tsync_v1_call(
                                handle, UInt32(method.rawValue), raw.bindMemory(to: UInt8.self).baseAddress,
                                raw.count, callCallback, ctx)
                        }
                    }
                } catch {
                    Unmanaged<CallBox>.fromOpaque(ctx).release()
                    c.resume(throwing: error)
                    return
                }
                if id == 0 {
                    Unmanaged<CallBox>.fromOpaque(ctx).release()
                    c.resume(throwing: TeisyncError(.internal, "the call could not start"))
                } else if ids.set(id) {
                    self.cancel(id)
                }
            }
        } onCancel: {
            if let id = ids.cancel() { self.cancel(id) }
        }
        return try Reply(serializedBytes: data)
    }

    private func stream<Item: SwiftProtobuf.Message, Element: Sendable>(
        _ method: Teisync_Client_V1_Method, _ request: some SwiftProtobuf.Message,
        _ map: @escaping @Sendable (Item) -> Element
    ) throws -> TeisyncStream<Element> {
        let body: Data = try request.serializedBytes()
        let state = StreamState<Element> { data in map(try Item(serializedBytes: data)) }
        state.client = self
        let ctx = Unmanaged.passRetained(state as AnyObject).toOpaque()
        let id: UInt64
        do {
            id = try withHandle { handle in
                body.withUnsafeBytes { raw in
                    tsync_v1_stream_open(
                        handle, UInt32(method.rawValue), raw.bindMemory(to: UInt8.self).baseAddress, raw.count,
                        streamCallback, ctx)
                }
            }
        } catch {
            Unmanaged<AnyObject>.fromOpaque(ctx).release()
            throw error
        }
        guard id != 0 else {
            Unmanaged<AnyObject>.fromOpaque(ctx).release()
            throw TeisyncError(.internal, "the stream could not open")
        }
        state.id = id
        return TeisyncStream(state: state, token: StreamToken(client: self, id: id))
    }

    // MARK: Methods

    /// Starts syncing.
    public func start() async throws {
        let _: Teisync_Client_V1_StartReply = try await call(.start, Teisync_Client_V1_StartRequest())
    }

    /// Stops syncing; local reads and writes keep working.
    public func stop() async throws {
        let _: Teisync_Client_V1_StopReply = try await call(.stop, Teisync_Client_V1_StopRequest())
    }

    /// Replaces the sign-in token (used from the next handshake).
    public func setToken(_ token: String) async throws {
        var req = Teisync_Client_V1_SetTokenRequest()
        req.token = token
        let _: Teisync_Client_V1_SetTokenReply = try await call(.setToken, req)
    }

    /// Writes `ops` in one local transaction, with an optional `mutation` intent (for servers that re-run it); the
    /// change syncs in the background. A change refused because it points at a record of a later change goes again
    /// under a new id: match by record, or read `pending()` and `couldntSync()` afresh before acting on ids.
    @discardableResult
    public func write(space: Data, _ ops: [WriteOp], mutation: MutationCall? = nil) async throws -> WriteReply {
        var req = Teisync_Client_V1_WriteRequest()
        req.space = space
        req.ops = ops
        if let mutation { req.mutation = mutation }
        return try await call(.write, req)
    }

    /// A record (also when in Trash), or nil.
    public func get(space: Data, collection: String, id: Data) async throws -> Row? {
        var req = Teisync_Client_V1_GetRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let reply: Teisync_Client_V1_GetReply = try await call(.get, req)
        return reply.hasRow ? reply.row : nil
    }

    /// A collection's records in a space, oldest first; `trash` lists deleted ones instead.
    public func list(space: Data, collection: String, trash: Bool = false) async throws -> [Row] {
        var req = Teisync_Client_V1_ListRequest()
        req.space = space
        req.collection = collection
        req.trash = trash
        let reply: Teisync_Client_V1_ListReply = try await call(.list, req)
        return reply.rows
    }

    /// A kv entry's value, or nil.
    public func kvGet(space: Data, collection: String, key: Data) async throws -> Value? {
        var req = Teisync_Client_V1_KvGetRequest()
        req.space = space
        req.collection = collection
        req.key = key
        let reply: Teisync_Client_V1_KvGetReply = try await call(.kvGet, req)
        return reply.hasValue ? reply.value : nil
    }

    /// Runs read-only SQL over the typed tables (`c_<collection>`).
    public func query(_ sql: String, _ args: [Value] = []) async throws -> [[Value]] {
        var req = Teisync_Client_V1_QueryRequest()
        req.sql = sql
        req.args = args
        let reply: Teisync_Client_V1_QueryReply = try await call(.query, req)
        return reply.rows.map(\.values)
    }

    /// Searches the records of table collection `collection` on this device for `text` in its `fts` fields (design
    /// §14.2 B6): records holding every word, the last one as a prefix unless the text ends with a space, best first,
    /// at most `limit` (0 takes 20, at most 1000). Case and diacritics don't matter, and FTS5 query syntax is taken
    /// as words. `space` nil searches every space; `snippet` asks for an excerpt of each hit. Local: it never asks
    /// the server, so it works offline and a search in a private space stays on the device.
    public func search(
        space: Data? = nil, collection: String, text: String, limit: UInt32 = 0, snippet: SearchSnippet? = nil
    ) async throws -> [SearchHit] {
        var req = Teisync_Client_V1_SearchRequest()
        if let space { req.space = space }
        req.collection = collection
        req.text = text
        req.limit = limit
        if let snippet { req.snippet = snippet }
        let reply: Teisync_Client_V1_SearchReply = try await call(.search, req)
        return reply.hits
    }

    // MARK: History, undo and Trash

    /// A record's history, newest first (#172): each change that altered it within its collection's `history_days`,
    /// this device's and others', with who wrote it and each field from what to what, as this device saw it. Empty
    /// when the collection keeps none. Local: it works offline and in private spaces.
    public func history(space: Data, collection: String, id: Data) async throws -> [HistoryEntry] {
        var req = Teisync_Client_V1_HistoryRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let reply: Teisync_Client_V1_HistoryReply = try await call(.history, req)
        return reply.entries
    }

    /// Checks the signature of a record of a `signed = true` collection (design §7.8): who signed it (device and
    /// account identity), when, the signed values, and whether it still verifies (`.intact`; an edit since leaves it
    /// `.edited`). A client opened with an account signs each record it creates in such a collection; without one the
    /// create throws `.invalid`. nil when this device doesn't hold the record. Local: no keys, no network.
    public func verifyRecord(space: Data, collection: String, id: Data) async throws -> RecordSignature? {
        var req = Teisync_Client_V1_VerifyRecordRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let reply: Teisync_Client_V1_VerifyRecordReply = try await call(.verifyRecord, req)
        return reply.hasSignature ? reply.signature : nil
    }

    /// Undoes a change from `history(space:collection:id:)` with a new change that syncs like any write: fields back
    /// to their earlier values, a create to Trash, a delete restored. A field that changed again since stays as it is
    /// and is listed in `skipped`, so an undo never overwrites a later edit; undoing the undo redoes the change.
    /// Throws `.notFound` when the change isn't in any history on this device. Take the id from
    /// `history(space:collection:id:)`: a write that went again after a refusal has a new one.
    public func undo(changeID: Data) async throws -> Undone {
        var req = Teisync_Client_V1_UndoRequest()
        req.changeID = changeID
        return try await call(.undo, req)
    }

    /// The deleted records of `space` that can still be restored, most recently deleted first. Restore one with
    /// `write(space:_:)` and `.restore(_:id:)`; a record past its collection's `retention_days` left Trash for good,
    /// and restoring it throws `.notFound`.
    public func trash(space: Data) async throws -> [TrashItem] {
        var req = Teisync_Client_V1_TrashRequest()
        req.space = space
        let reply: Teisync_Client_V1_TrashReply = try await call(.trash, req)
        return reply.items
    }

    /// Every live entry of a kv collection in a space, in key order.
    public func kvEntries(space: Data, collection: String) async throws -> [KvEntry] {
        var req = Teisync_Client_V1_KvEntriesRequest()
        req.space = space
        req.collection = collection
        let reply: Teisync_Client_V1_KvEntriesReply = try await call(.kvEntries, req)
        return reply.entries
    }

    // MARK: Windows

    /// Subscribes to a server stream, such as a ranked feed or a post's comments. The window is kept on this device
    /// and read with `window(_:)`, offline too; `changes()` tells when it changes. The same stream and params give
    /// the same id.
    public func subscribe(stream: String, params: [String: Value] = [:]) async throws -> UInt64 {
        var req = Teisync_Client_V1_SubscribeRequest()
        req.stream = stream
        req.params = params
        let reply: Teisync_Client_V1_SubscribeReply = try await call(.subscribe, req)
        return reply.id
    }

    /// Subscribes to one page of a stream (design §6.4, queries), such as a long ranked list: at most `limit`
    /// records (1 to 1000), the first page with an empty `cursor`, the next with the
    /// `nextCursor` of the page before's window. Each page is a subscription of its own, kept on this device and
    /// read with `window(_:)`, offline too; unsubscribe from the pages the app no longer shows.
    public func subscribePage(
        stream: String, params: [String: Value] = [:], limit: UInt32, cursor: Data = Data()
    ) async throws -> UInt64 {
        var req = Teisync_Client_V1_SubscribeRequest()
        req.stream = stream
        req.params = params
        req.limit = limit
        req.cursor = cursor
        let reply: Teisync_Client_V1_SubscribeReply = try await call(.subscribe, req)
        return reply.id
    }

    /// Asks the server for a subscription's window again (pull to refresh).
    public func refresh(_ subscription: UInt64) async throws {
        var req = Teisync_Client_V1_RefreshRequest()
        req.id = subscription
        let _: Teisync_Client_V1_RefreshReply = try await call(.refresh, req)
    }

    /// Ends a subscription.
    public func unsubscribe(_ subscription: UInt64) async throws {
        var req = Teisync_Client_V1_UnsubscribeRequest()
        req.id = subscription
        let _: Teisync_Client_V1_UnsubscribeReply = try await call(.unsubscribe, req)
    }

    /// A subscription's window as this device has it (its records in order, when it was loaded, any error), or
    /// nil when there is no such subscription.
    public func window(_ subscription: UInt64) async throws -> Window? {
        var req = Teisync_Client_V1_WindowRequest()
        req.id = subscription
        let reply: Teisync_Client_V1_WindowReply = try await call(.window, req)
        return reply.hasWindow ? reply.window : nil
    }

    // MARK: Files

    /// Attaches a file: returns the value for a `blob` field and uploads the bytes in the background (they are
    /// staged on this device until then). Write the value in the same space. Needs `files` at open.
    public func attach(
        space: Data, _ data: Data, mode: FileMode = .sealed, mediaType: String, name: String? = nil
    ) async throws -> Value {
        var req = Teisync_Client_V1_AttachRequest()
        req.space = space
        req.data = data
        req.mode = mode
        req.mediaType = mediaType
        if let name { req.name = name }
        let reply: Teisync_Client_V1_AttachReply = try await call(.attach, req)
        return reply.value
    }

    /// Attaches a file for the blob field `collection`.`field`, like `attach(space:_:mode:mediaType:name:)`: stored
    /// the way the field's `upload` says, and refused at once (`.tooLarge`, or `.invalid` for another type) past
    /// the field's `max_bytes` or `types`. The upload names the field, so the server applies the same policy.
    public func attach(
        space: Data, _ data: Data, collection: String, field: String, mediaType: String, name: String? = nil
    ) async throws -> Value {
        var req = Teisync_Client_V1_AttachRequest()
        req.space = space
        req.data = data
        req.collection = collection
        req.field = field
        req.mediaType = mediaType
        if let name { req.name = name }
        let reply: Teisync_Client_V1_AttachReply = try await call(.attach, req)
        return reply.value
    }

    /// What a file reference (a `blob` field's value) says about its file: size, media type, name, pixel size
    /// (`hasWidth`), length, the names of its variants and how it is stored. Local; needs no `files`.
    public func fileInfo(_ value: Value) async throws -> FileInfo {
        var req = Teisync_Client_V1_FileInfoRequest()
        req.value = value
        return try await call(.fileInfo, req)
    }

    /// The bytes of a file's variant `name` (a thumbnail, a preview), fetched without the original: a list shows
    /// thumbnails without downloading originals. nil when the file has no such variant. Needs `files` at open.
    public func fetchVariant(_ value: Value, name: String) async throws -> Data? {
        var req = Teisync_Client_V1_FetchVariantRequest()
        req.value = value
        req.name = name
        let reply: Teisync_Client_V1_FetchVariantReply = try await call(.fetchVariant, req)
        return reply.hasData ? reply.data : nil
    }

    /// Writes a file's variant `name` to `path` like `fetch(_:to:)`; false (and nothing written) when the file has
    /// no such variant. Needs `files` at open.
    public func fetchVariant(_ value: Value, name: String, to path: String) async throws -> Bool {
        var req = Teisync_Client_V1_FetchVariantToPathRequest()
        req.value = value
        req.name = name
        req.path = path
        let reply: Teisync_Client_V1_FetchVariantToPathReply = try await call(.fetchVariantToPath, req)
        return reply.found
    }

    /// A file's bytes (a `blob` field's value): inline, staged or cached on this device, or downloaded and checked.
    public func fetch(_ value: Value) async throws -> Data {
        var req = Teisync_Client_V1_FetchRequest()
        req.value = value
        let reply: Teisync_Client_V1_FetchReply = try await call(.fetch, req)
        return reply.data
    }

    /// Writes a file's bytes (a `blob` field's value) to `path` without holding the file in memory: downloaded
    /// chunk by chunk, each checked. `path` appears only once it is complete. A download stopped by the network
    /// keeps its partial file beside `path`, and the next call for the same file and path resumes from it; bad bytes
    /// are never kept. For large files; `fetch(_:)` for small ones.
    public func fetch(_ value: Value, to path: String) async throws {
        var req = Teisync_Client_V1_FetchToPathRequest()
        req.value = value
        req.path = path
        let _: Teisync_Client_V1_FetchToPathReply = try await call(.fetchToPath, req)
    }

    // MARK: Series (ride tracks, sensor logs; design §9b)

    /// Writes one chunk of `parent`'s series in append collection `collection` (a ride's track points, say), in its
    /// own transaction, numbered one past the series' last chunk on this device; it syncs in the background.
    /// `values` holds `columns` integers per point, row after row; scale real numbers first (degrees × 10⁷ for
    /// latitude and longitude, centimetres, milliseconds). Column 0 is the key (time, distance) and must not go
    /// down within a chunk. Batch points into chunks of a few hundred (a minute or five of a 1 Hz track). Returns
    /// the chunk's number.
    @discardableResult
    public func appendSeries(
        space: Data, collection: String, parent: Data, columns: Int, values: [Int64]
    ) async throws -> UInt64 {
        var req = Teisync_Client_V1_AppendSeriesRequest()
        req.space = space
        req.collection = collection
        req.parent = parent
        req.points.columns = UInt32(clamping: columns)
        req.points.values = values
        let reply: Teisync_Client_V1_AppendSeriesReply = try await call(.appendSeries, req)
        return reply.seq
    }

    /// `parent`'s series points whose key is in `from..<to` (nil: open), in series order, at most `limit` (0: all),
    /// chunk by chunk. When `more` is set, read on from the last key plus one. From the local database, offline
    /// too; only the chunks that overlap the range are unpacked.
    public func readSeries(
        space: Data, collection: String, parent: Data, from: Int64? = nil, to: Int64? = nil, limit: Int = 0
    ) async throws -> SeriesRead {
        var req = Teisync_Client_V1_ReadSeriesRequest()
        req.space = space
        req.collection = collection
        req.parent = parent
        if let from { req.from = from }
        if let to { req.to = to }
        req.limit = UInt32(clamping: limit)
        return try await call(.readSeries, req)
    }

    /// Deletes `parent`'s series in `collection` for good, here and on the server (which stops counting it and
    /// refuses later chunks). Deleting the parent record does this already when the collection says
    /// `on_delete = "cascade"`.
    public func deleteSeries(space: Data, collection: String, parent: Data) async throws {
        var req = Teisync_Client_V1_DeleteSeriesRequest()
        req.space = space
        req.collection = collection
        req.parent = parent
        let _: Teisync_Client_V1_DeleteSeriesReply = try await call(.deleteSeries, req)
    }

    /// Where this device's upload of a file stands, or nil when it wasn't uploaded from here.
    public func uploadState(_ value: Value) async throws -> UploadState? {
        var req = Teisync_Client_V1_UploadStateRequest()
        req.value = value
        let reply: Teisync_Client_V1_UploadStateReply = try await call(.uploadState, req)
        return reply.hasState ? reply.state : nil
    }

    /// Frees the space a file (a `blob` field's value) takes on this device: its cached copy goes, and `fetch`
    /// downloads it again. Returns the bytes freed (0 for a file kept inside its record, or not cached). Throws
    /// `.invalid` for a file that hasn't uploaded yet: this device holds its only copy.
    public func offload(_ value: Value) async throws -> UInt64 {
        var req = Teisync_Client_V1_OffloadRequest()
        req.value = value
        let reply: Teisync_Client_V1_OffloadReply = try await call(.offload, req)
        return reply.freed
    }

    /// Pins a record for offline use: time never evicts it from this device (load by recency, a feed window's TTL, a
    /// stream's `since` window). Losing access to its space still takes it away. One this device let go of for its
    /// age comes back with the next change, or when opened (`openRecord`).
    public func pin(space: Data, collection: String, id: Data) async throws {
        var req = Teisync_Client_V1_PinRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let _: Teisync_Client_V1_PinReply = try await call(.pin, req)
    }

    /// Unpins a record; if time would have evicted it already, it goes now.
    public func unpin(space: Data, collection: String, id: Data) async throws {
        var req = Teisync_Client_V1_UnpinRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let _: Teisync_Client_V1_UnpinReply = try await call(.unpin, req)
    }

    /// The records pinned in `space`, by collection then id.
    public func pinned(space: Data) async throws -> [PinnedRecord] {
        var req = Teisync_Client_V1_PinnedRequest()
        req.space = space
        let reply: Teisync_Client_V1_PinnedReply = try await call(.pinned, req)
        return reply.records
    }

    /// A record as `get` reads it, fetched from the server first when this device let it go of for its age (a
    /// collection's `load = { instant_within, by }`); it then stays for the window TTL, offline too. Needs the network
    /// only for such a record; nil when there is no such record.
    public func openRecord(space: Data, collection: String, id: Data) async throws -> Row? {
        var req = Teisync_Client_V1_GetRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let reply: Teisync_Client_V1_GetReply = try await call(.openRecord, req)
        return reply.hasRow ? reply.row : nil
    }

    /// The records of `collection` this device let go of for their age, newest first, records in Trash left out; at
    /// most `limit` (0: all). `openRecord` brings one back.
    public func evicted(space: Data, collection: String, limit: Int = 0) async throws -> [EvictedRecord] {
        var req = Teisync_Client_V1_EvictedRequest()
        req.space = space
        req.collection = collection
        req.limit = UInt32(clamping: limit)
        let reply: Teisync_Client_V1_EvictedReply = try await call(.evicted, req)
        return reply.records
    }

    /// The id that stands for record `id` of `collection` (design §4.3): where its redirects (`WriteOp.redirect`) lead
    /// among the records this device holds, or `id` itself. Stored references are never rewritten; resolve one with
    /// this before following it. `get` resolves on its own (and marks the row `redirectedFrom`).
    public func resolve(space: Data, collection: String, id: Data) async throws -> Data {
        var req = Teisync_Client_V1_ResolveRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let reply: Teisync_Client_V1_ResolveReply = try await call(.resolve, req)
        return reply.id
    }

    /// Says that `space` no longer needs a file (a `blob` field's value): call it when the record holding it is
    /// deleted, or the field gets another file, and no other record of the space refers to it. The server stops
    /// counting it for quotas at once and deletes it after its grace period unless the space commits it again.
    /// This device's copies go now; the request is sent in the background.
    public func releaseFile(space: Data, _ value: Value) async throws {
        var req = Teisync_Client_V1_ReleaseFileRequest()
        req.space = space
        req.value = value
        let _: Teisync_Client_V1_ReleaseFileReply = try await call(.releaseFile, req)
    }

    /// File bytes the signed-in account holds on the server and its quota, and those of `space` when given (for a
    /// storage page). Needs the network.
    public func fileUsage(space: Data? = nil) async throws -> Teisync_Client_V1_FileUsageReply {
        var req = Teisync_Client_V1_FileUsageRequest()
        if let space { req.space = space }
        return try await call(.fileUsage, req)
    }

    /// The device's network and power state. Call it from `NWPathMonitor` (`isExpensive`, `isConstrained`,
    /// `status`) and on `NSProcessInfoPowerStateDidChange`; background uploads follow it and the transfer policy,
    /// and nothing polls in between.
    public func setTransferConditions(online: Bool, metered: Bool, lowPower: Bool) async throws {
        var req = Teisync_Client_V1_SetTransferConditionsRequest()
        req.online = online
        req.metered = metered
        req.lowPower = lowPower
        let _: Teisync_Client_V1_SetTransferConditionsReply = try await call(.setTransferConditions, req)
    }

    /// When background uploads may run: on metered networks (an app's data-saver setting) and in Low Power Mode.
    /// Until set: metered yes, low power no. Downloads the app asks for always run.
    public func setTransferPolicy(onMetered: Bool, onLowPower: Bool) async throws {
        var req = Teisync_Client_V1_SetTransferPolicyRequest()
        req.onMetered = onMetered
        req.onLowPower = onLowPower
        let _: Teisync_Client_V1_SetTransferPolicyReply = try await call(.setTransferPolicy, req)
    }

    /// Hands up to `maxFiles` due uploads to a background `URLSession` (design §9, background transfers): one task
    /// per object the server doesn't hold yet, each a request that sends a staged file. Run them and report each
    /// with `reportTransfer(task:error:)`; the engine commits a file after its last task. The files are the host's
    /// for a day (the engine's own worker leaves them) unless a failure is reported first. `BackgroundTransfers`
    /// does all of this. Needs the network and `files` at open.
    public func planUploads(maxFiles: Int = 8) async throws -> TransferPlan {
        var req = Teisync_Client_V1_PlanUploadsRequest()
        req.maxFiles = UInt32(clamping: maxFiles)
        return try await call(.planUploads, req)
    }

    /// Plans downloading a file (a `blob` field's value) to `path` in a background `URLSession`: tasks that write
    /// the file's objects to the paths they name. After the last one is reported the engine checks the file and
    /// puts it at `path`, as `fetch(_:to:)` does. A file this device holds is written at once (no tasks).
    public func planDownload(_ value: Value, to path: String) async throws -> TransferPlan {
        var req = Teisync_Client_V1_PlanDownloadRequest()
        req.value = value
        req.path = path
        return try await call(.planDownload, req)
    }

    /// Reports a planned task: `error` nil when it succeeded (a 2xx answer, and a download's body is at the task's
    /// path), else what went wrong. The file's last task commits an upload (needs the network) or puts a download in
    /// place; a failure sends the upload back to the queue with backoff (`.retry`) or fails the download.
    @discardableResult
    public func reportTransfer(task: UInt64, error: String? = nil) async throws -> TransferReport {
        var req = Teisync_Client_V1_ReportTransferRequest()
        req.task = task
        req.ok = error == nil
        req.error = error ?? ""
        return try await call(.reportTransfer, req)
    }

    /// Attaches the file at `path` like `attach(space:_:mode:mediaType:name:)`, without reading it into memory: it
    /// is sealed and staged chunk by chunk, so a large video costs one chunk of memory. Needs `files` at open.
    public func attach(
        space: Data, path: String, mode: FileMode = .sealed, mediaType: String, name: String? = nil
    ) async throws -> Value {
        var req = Teisync_Client_V1_AttachPathRequest()
        req.space = space
        req.path = path
        req.mode = mode
        req.mediaType = mediaType
        if let name { req.name = name }
        let reply: Teisync_Client_V1_AttachReply = try await call(.attachPath, req)
        return reply.value
    }

    /// Attaches the file at `path` for the blob field `collection`.`field`, like
    /// `attach(space:_:collection:field:mediaType:name:)`, without reading it into memory; its size is checked
    /// before anything is staged.
    public func attach(
        space: Data, path: String, collection: String, field: String, mediaType: String, name: String? = nil
    ) async throws -> Value {
        var req = Teisync_Client_V1_AttachPathRequest()
        req.space = space
        req.path = path
        req.collection = collection
        req.field = field
        req.mediaType = mediaType
        if let name { req.name = name }
        let reply: Teisync_Client_V1_AttachReply = try await call(.attachPath, req)
        return reply.value
    }

    // MARK: Ephemeral channels

    /// Sends an ephemeral message on a channel the schema declares (presence, typing, live location) to the space's
    /// connected members. Never stored, sealed in private spaces, dropped when offline (it would be stale).
    /// `ttlMs` 0 uses the channel's own. The server enforces the channel's size and rate.
    public func send(space: Data, channel: String, _ value: Value, ttlMs: UInt32 = 0) async throws {
        var req = Teisync_Client_V1_SendRequest()
        req.space = space
        req.channel = channel
        req.value = value
        req.ttlMs = ttlMs
        let _: Teisync_Client_V1_SendReply = try await call(.send, req)
    }

    /// Sends a batch of ephemeral messages over HTTP, for an app the system keeps in the background, where it can't
    /// hold the connection open (live location from a phone in a pocket). Needs `apiURL` and a token bound to this
    /// device (a server-issued session's). Messages in a private space are sealed here; one this device has no key
    /// for yet is refused without being sent. Only the newest message per space and channel goes (the others are
    /// `.superseded`) and counts against the channel's rate. Answers one result per message, in order; throws when the
    /// request as a whole failed (the network, the token), so the batch can be sent again.
    public func sendEphemeralHTTP(_ messages: [EphemeralMessage]) async throws -> [EphemeralPublished] {
        var req = Teisync_Client_V1_SendEphemeralHttpRequest()
        req.messages = messages.map { m in
            var out = Teisync_Client_V1_SendRequest()
            out.space = m.space
            out.channel = m.channel
            out.value = m.value
            out.ttlMs = m.ttlMs
            out.atMs = m.atMs
            return out
        }
        let reply: Teisync_Client_V1_SendEphemeralHttpReply = try await call(.sendEphemeralHTTP, req)
        return reply.results
    }

    /// Watches an ephemeral channel while it is on screen (a map that is open): the devices sending on it learn
    /// someone watches, through `watchers(space:channel:)` on theirs, and can send more often. Told to the server now
    /// and on every connection. Each call is ended by one `unwatch(space:channel:)`; the last one stops watching.
    public func watch(space: Data, channel: String) async throws {
        var req = Teisync_Client_V1_WatchRequest()
        req.space = space
        req.channel = channel
        let _: Teisync_Client_V1_WatchReply = try await call(.watch, req)
    }

    /// Ends one `watch(space:channel:)` of the channel.
    public func unwatch(space: Data, channel: String) async throws {
        var req = Teisync_Client_V1_UnwatchRequest()
        req.space = space
        req.channel = channel
        let _: Teisync_Client_V1_UnwatchReply = try await call(.unwatch, req)
    }

    /// How many other devices watch `channel` in `space`, as the server last told this device after it sent there (on
    /// the connection, or in `sendEphemeralHTTP(_:)`'s answers); nil before that. On the connection a change arrives
    /// within a few seconds. Lets a phone send its location less often while nobody looks.
    public func watchers(space: Data, channel: String) async throws -> UInt32? {
        var req = Teisync_Client_V1_WatchersRequest()
        req.space = space
        req.channel = channel
        let reply: Teisync_Client_V1_WatchersReply = try await call(.watchers, req)
        return reply.hasWatchers ? reply.watchers : nil
    }

    /// Who is present in `space` on `channel` now: each device's latest message that hasn't expired, newest first.
    /// Empty while offline.
    public func presence(space: Data, channel: String) async throws -> [Ephemeral] {
        var req = Teisync_Client_V1_PresenceRequest()
        req.space = space
        req.channel = channel
        let reply: Teisync_Client_V1_PresenceReply = try await call(.presence, req)
        return reply.messages
    }

    // MARK: Account and grants

    /// The spaces this account belongs to, with kind, mode, status and role, as of the last connection; offline
    /// too. Read it again when `status()` turns `.live`.
    public func spaces() async throws -> [SpaceGrant] {
        let reply: Teisync_Client_V1_SpacesReply = try await call(.spaces, Teisync_Client_V1_SpacesRequest())
        return reply.spaces
    }

    /// The signed-in account (16 bytes), once the server has told it (after the first connection), else nil.
    public func account() async throws -> Data? {
        let reply: Teisync_Client_V1_AccountReply = try await call(.account, Teisync_Client_V1_AccountRequest())
        return reply.account.isEmpty ? nil : reply.account
    }

    // MARK: Recovery

    /// A new random recovery code, as the user writes it down (`XXXX-XXXX-…`). Show it once and never keep it.
    public func newRecoveryCode() async throws -> String {
        let reply: Teisync_Client_V1_RecoveryCodeReply =
            try await call(.newRecoveryCode, Teisync_Client_V1_NewRecoveryCodeRequest())
        return reply.code
    }

    /// Reads a code the user typed (case, spaces and dashes don't matter) and returns it as written down; throws
    /// `.invalid` when it isn't a code.
    public func parseRecoveryCode(_ text: String) async throws -> String {
        var req = Teisync_Client_V1_ParseRecoveryCodeRequest()
        req.text = text
        let reply: Teisync_Client_V1_RecoveryCodeReply = try await call(.parseRecoveryCode, req)
        return reply.code
    }

    /// Stores this account's root key on the server sealed under `code`, so a new device can get the account back
    /// with `recover(code:token:url:)`. Saving again with a new code replaces the old one. Needs the network,
    /// `accountRoot` and `apiURL`.
    public func saveRecovery(code: String) async throws {
        var req = Teisync_Client_V1_SaveRecoveryRequest()
        req.code = code
        let _: Teisync_Client_V1_SaveRecoveryReply = try await call(.saveRecovery, req)
    }

    /// Gets an account back on a new device: fetches the recovery envelope of the account `token` signs in as, from
    /// `url` (nil for `apiURL`), and opens it with `code`. Returns the account root key (32 bytes): keep it in the
    /// Keychain and open the client again with it. Throws `.notFound` when the account saved none.
    public func recover(code: String, token: String, url: String? = nil) async throws -> Data {
        var req = Teisync_Client_V1_RecoverRequest()
        req.code = code
        req.token = token
        req.url = url ?? ""
        let reply: Teisync_Client_V1_RecoverReply = try await call(.recover, req)
        return reply.accountRoot
    }

    /// The PRF input to ask a passkey to evaluate (WebAuthn `prf.eval.first`, 32 bytes), the same for every account
    /// and credential.
    public func passkeyPRFInput() async throws -> Data {
        let reply: Teisync_Client_V1_PasskeyPrfInputReply = try await call(.passkeyPrfInput, Teisync_Client_V1_PasskeyPrfInputRequest())
        return reply.input
    }

    /// A credential's ref on the server (32 bytes), to match `passkeyWraps()` with the app's passkeys.
    public func passkeyRef(credentialID: Data) async throws -> Data {
        var req = Teisync_Client_V1_PasskeyRefRequest()
        req.credentialID = credentialID
        let reply: Teisync_Client_V1_PasskeyRefReply = try await call(.passkeyRef, req)
        return reply.ref
    }

    /// Stores this account's root key on the server sealed under a passkey: `prf` is the PRF output (32 bytes) of the
    /// passkey `credentialID` for `passkeyPRFInput()`, so `recoverWithPasskey` gets the account back on a new device
    /// signing in with it. One wrap per credential, at most 16 per account. Needs the network, `accountRoot` and
    /// `apiURL`.
    public func savePasskeyWrap(credentialID: Data, prf: Data) async throws {
        var req = Teisync_Client_V1_SavePasskeyWrapRequest()
        req.credentialID = credentialID
        req.prf = prf
        let _: Teisync_Client_V1_SavePasskeyWrapReply = try await call(.savePasskeyWrap, req)
    }

    /// The refs of the credentials this account keeps a passkey wrap for. Needs the network.
    public func passkeyWraps() async throws -> [Data] {
        let reply: Teisync_Client_V1_PasskeyWrapsReply = try await call(.passkeyWraps, Teisync_Client_V1_PasskeyWrapsRequest())
        return reply.credentials
    }

    /// Removes this account's passkey wrap for `credential`, a ref as `passkeyWraps()` lists it or
    /// `passkeyRef(credentialID:)` makes it. Returns whether there was one. Needs the network.
    @discardableResult
    public func deletePasskeyWrap(credential: Data) async throws -> Bool {
        var req = Teisync_Client_V1_DeletePasskeyWrapRequest()
        req.credential = credential
        let reply: Teisync_Client_V1_DeletePasskeyWrapReply = try await call(.deletePasskeyWrap, req)
        return reply.existed
    }

    /// Gets an account back on a new device with the passkey `credentialID` the user just signed in with, and its
    /// PRF output `prf`. Returns the account root key (32 bytes). Throws `.notFound` when the account saved no wrap
    /// for that credential, and an error when the PRF output differs.
    public func recoverWithPasskey(credentialID: Data, prf: Data, token: String, url: String? = nil) async throws -> Data {
        var req = Teisync_Client_V1_RecoverWithPasskeyRequest()
        req.credentialID = credentialID
        req.prf = prf
        req.token = token
        req.url = url ?? ""
        let reply: Teisync_Client_V1_RecoverReply = try await call(.recoverWithPasskey, req)
        return reply.accountRoot
    }

    /// Whether the account `token` signs in as already has keys (a device of it registered its card), asked at `url`
    /// (nil for `apiURL`) before this device holds any: on a new phone, offer `recover(code:token:url:)` or
    /// `linkRequest(token:url:)` when it has, and make new keys when it hasn't. Reveals nothing else.
    public func accountHasKeys(token: String, url: String? = nil) async throws -> Bool {
        var req = Teisync_Client_V1_AccountHasKeysRequest()
        req.token = token
        req.url = url ?? ""
        let reply: Teisync_Client_V1_AccountHasKeysReply = try await call(.accountHasKeys, req)
        return reply.keys
    }

    // MARK: Recovery contacts

    /// Splits this account's root key among recovery contacts: the `cards` of 2 to 8 accounts the user trusts
    /// (`accountCard(of:)`), any `threshold` of whom (at least 2) give the key back to a new device of this account
    /// when every device and the recovery code are lost; fewer learn nothing. Replaces the contacts saved before.
    public func saveRecoveryContacts(cards: [Data], threshold: UInt32) async throws {
        var req = Teisync_Client_V1_SaveRecoveryContactsRequest()
        req.cards = cards
        req.threshold = threshold
        let _: Teisync_Client_V1_SaveRecoveryContactsReply = try await call(.saveRecoveryContacts, req)
    }

    /// This account's recovery contacts as saved: how many give the key back, and the contacts' identity keys; nil
    /// when it keeps none.
    public func recoveryContacts() async throws -> (threshold: UInt32, contacts: [Data], createdMs: UInt64)? {
        let reply: Teisync_Client_V1_RecoveryContactsReply =
            try await call(.recoveryContacts, Teisync_Client_V1_RecoveryContactsRequest())
        return reply.present ? (reply.threshold, reply.contacts, reply.createdMs) : nil
    }

    /// Forgets this account's recovery contacts; false when it kept none.
    @discardableResult
    public func deleteRecoveryContacts() async throws -> Bool {
        let reply: Teisync_Client_V1_DeleteRecoveryContactsReply =
            try await call(.deleteRecoveryContacts, Teisync_Client_V1_DeleteRecoveryContactsRequest())
        return reply.existed
    }

    /// The open asks to this account as another account's recovery contact.
    public func recoveryAsks() async throws -> [RecoveryAsk] {
        let reply: Teisync_Client_V1_RecoveryAsksReply =
            try await call(.recoveryAsks, Teisync_Client_V1_RecoveryAsksRequest())
        return reply.asks
    }

    /// Begins answering an ask, waits for the asking device and returns the code to compare. Approve
    /// (`recoveryAskApprove(id:)`) only when the account's owner, on a call with this user (never through the app),
    /// reads the same digits; otherwise `recoveryAskDeny(id:)`.
    public func recoveryAskBegin(id: String) async throws -> (id: String, code: String, owner: Data) {
        var req = Teisync_Client_V1_RecoveryAskBeginRequest()
        req.id = id
        let reply: Teisync_Client_V1_RecoveryAskBeginReply = try await call(.recoveryAskBegin, req)
        return (reply.id, reply.code, reply.ownerIdentity)
    }

    /// Hands this account's share to the asking device, sealed to it and signed by this account.
    public func recoveryAskApprove(id: String) async throws {
        var req = Teisync_Client_V1_RecoveryAskApproveRequest()
        req.id = id
        let _: Teisync_Client_V1_RecoveryAskApproveReply = try await call(.recoveryAskApprove, req)
    }

    /// Turns an ask down: it ends, and the asking device gets nothing from this account.
    public func recoveryAskDeny(id: String) async throws {
        var req = Teisync_Client_V1_RecoveryAskDenyRequest()
        req.id = id
        let _: Teisync_Client_V1_RecoveryAskDenyReply = try await call(.recoveryAskDeny, req)
    }

    /// Starts getting the account `token` signs in as back from its recovery contacts, on a new device with no key.
    /// Returns the recovery's session, how many contacts must answer, and the contacts' identity keys. Then, for each
    /// contact the user calls: `contactRecoveryAsk`, `contactRecoveryCode` (read the digits to the contact),
    /// `contactRecoveryCollect`; then `contactRecoveryFinish`. Throws `.notFound` when the account keeps none.
    public func contactRecoveryStart(token: String, url: String? = nil) async throws -> (session: String, threshold: UInt32, contacts: [Data]) {
        var req = Teisync_Client_V1_ContactRecoveryStartRequest()
        req.token = token
        req.url = url ?? ""
        let reply: Teisync_Client_V1_ContactRecoveryStartReply = try await call(.contactRecoveryStart, req)
        return (reply.session, reply.threshold, reply.contacts)
    }

    /// Asks one contact (its identity key) for its share; returns the ask's id.
    public func contactRecoveryAsk(session: String, contact: Data) async throws -> String {
        var req = Teisync_Client_V1_ContactRecoveryAskRequest()
        req.session = session
        req.contact = contact
        let reply: Teisync_Client_V1_ContactRecoveryAskReply = try await call(.contactRecoveryAsk, req)
        return reply.id
    }

    /// Waits for the contact to begin answering; returns the six digits to read to it.
    public func contactRecoveryCode(session: String, id: String) async throws -> String {
        var req = Teisync_Client_V1_ContactRecoveryCodeRequest()
        req.session = session
        req.id = id
        let reply: Teisync_Client_V1_ContactRecoveryCodeReply = try await call(.contactRecoveryCode, req)
        return reply.code
    }

    /// Waits for the contact's approval and keeps its share; returns how many shares this device holds.
    @discardableResult
    public func contactRecoveryCollect(session: String, id: String) async throws -> UInt32 {
        var req = Teisync_Client_V1_ContactRecoveryCollectRequest()
        req.session = session
        req.id = id
        let reply: Teisync_Client_V1_ContactRecoveryCollectReply = try await call(.contactRecoveryCollect, req)
        return reply.collected
    }

    /// The account root key (32 bytes), rebuilt from the shares collected: keep it in the Keychain, open the client
    /// again with it, and save a new recovery code.
    public func contactRecoveryFinish(session: String) async throws -> Data {
        var req = Teisync_Client_V1_ContactRecoveryFinishRequest()
        req.session = session
        let reply: Teisync_Client_V1_RecoverReply = try await call(.contactRecoveryFinish, req)
        return reply.accountRoot
    }

    /// Ends the asks still open and forgets the recovery.
    public func contactRecoveryCancel(session: String) async throws {
        var req = Teisync_Client_V1_ContactRecoveryCancelRequest()
        req.session = session
        let _: Teisync_Client_V1_ContactRecoveryCancelReply = try await call(.contactRecoveryCancel, req)
    }

    // MARK: Devices

    /// Asks, on a new device, to link it to the account `token` signs in as, from a device that already holds the
    /// account's keys. Returns the request's id, the payload to show as a QR code and when it lapses. Then call
    /// `linkCode(id:)` and `linkFinish(id:)`. Throws `.notFound` when the account has no device yet and `.quota`
    /// past three open requests.
    public func linkRequest(token: String, url: String? = nil) async throws -> (id: String, payload: String, expiresMs: Int64) {
        var req = Teisync_Client_V1_LinkRequestRequest()
        req.token = token
        req.url = url ?? ""
        let reply: Teisync_Client_V1_LinkRequestReply = try await call(.linkRequest, req)
        return (reply.id, reply.payload, reply.expiresMs)
    }

    /// Waits for a trusted device to begin answering and returns the six digits to show; the user checks the
    /// trusted device shows the same. Throws `.notFound` when the request lapsed or was turned down.
    public func linkCode(id: String) async throws -> String {
        var req = Teisync_Client_V1_LinkCodeRequest()
        req.id = id
        let reply: Teisync_Client_V1_LinkCodeReply = try await call(.linkCode, req)
        return reply.code
    }

    /// Waits for the trusted device's approval and returns the account root key (32 bytes): keep it in the
    /// Keychain and open the client again with it.
    public func linkFinish(id: String) async throws -> Data {
        var req = Teisync_Client_V1_LinkFinishRequest()
        req.id = id
        let reply: Teisync_Client_V1_LinkFinishReply = try await call(.linkFinish, req)
        return reply.accountRoot
    }

    /// Ends this device's link request.
    public func linkCancel(id: String) async throws {
        var req = Teisync_Client_V1_LinkCancelRequest()
        req.id = id
        let _: Teisync_Client_V1_LinkCancelReply = try await call(.linkCancel, req)
    }

    /// The open requests to link a new device to this account, oldest first.
    public func linkRequests() async throws -> [PendingLink] {
        let reply: Teisync_Client_V1_LinkRequestsReply =
            try await call(.linkRequests, Teisync_Client_V1_LinkRequestsRequest())
        return reply.links
    }

    /// Begins answering a link request (its id, or the payload scanned from the new device's QR code), waits for
    /// the new device and returns the code to compare. Show it and ask whether the new device shows the same: then
    /// `linkApprove(id:)`, else `linkDeny(id:)`. Throws `.conflict` when another device began answering first.
    public func linkBegin(_ request: String) async throws -> (id: String, code: String) {
        var req = Teisync_Client_V1_LinkBeginRequest()
        req.request = request
        let reply: Teisync_Client_V1_LinkBeginReply = try await call(.linkBegin, req)
        return (reply.id, reply.code)
    }

    /// Hands the account's keys to the new device, sealed to it and signed by this account, after the user
    /// confirmed the codes match.
    public func linkApprove(id: String) async throws {
        var req = Teisync_Client_V1_LinkApproveRequest()
        req.id = id
        let _: Teisync_Client_V1_LinkApproveReply = try await call(.linkApprove, req)
    }

    /// Turns a link request down: it ends, and the new device's wait fails.
    public func linkDeny(id: String) async throws {
        var req = Teisync_Client_V1_LinkDenyRequest()
        req.id = id
        let _: Teisync_Client_V1_LinkDenyReply = try await call(.linkDeny, req)
    }

    /// Moves the account to the new phone a link this device approved (`linkApprove(id:)`), and takes this device out
    /// of it (design §7.4): waits up to `wait` seconds for the new device to sign in with the keys (the one device that
    /// joined since `linkBegin`), grants it the account's current box key when it has none (so it reads every private
    /// space's history), then removes this device on the server; the new device moves the account's keys on. Returns
    /// the new device's id (16 bytes) and whether this device saw it move the keys on (`rekeyed`; when false, keep the
    /// new phone online and signed in a while). Throws `.invalid` for a link begun but not approved, while changes or
    /// uploads haven't reached the server (let them sync, or discard them, first), when more than one device joined
    /// meanwhile (revoke the one that isn't the new phone), or when the new device doesn't sign in in time (this
    /// device stays in the account; call it again), and `.notFound` for a link this client didn't begin. Writes that
    /// would sync are refused from the start until it fails, or for good once it succeeded. Afterwards sync stops:
    /// `wipe()`, then remove the account root key and the sign-in from the Keychain. Needs the network.
    public func handOver(linkId: String, wait: TimeInterval = 60) async throws -> (device: Data, rekeyed: Bool) {
        guard wait.isFinite, wait >= 0 else { throw TeisyncError(.invalid, "wait must be a finite number of seconds, 0 or more") }
        var req = Teisync_Client_V1_HandOverRequest()
        req.id = linkId
        req.waitMs = UInt64(min(wait, 1e15) * 1000)
        let reply: Teisync_Client_V1_HandOverReply = try await call(.handOver, req)
        return (reply.device, reply.rekeyed)
    }

    /// This account's devices as the server lists them, oldest first, revoked ones included.
    public func devices() async throws -> [AccountDevice] {
        let reply: Teisync_Client_V1_DevicesReply = try await call(.devices, Teisync_Client_V1_DevicesRequest())
        return reply.devices
    }

    /// Revokes one of this account's devices (a lost phone) and moves the account's keys on: it can't read anything
    /// written from now on, and history stays readable on the devices that remain. Not this device. On `.conflict` the
    /// device is removed already, and only a private space that can't take its new key yet is left: that follows by
    /// itself, so the call needn't be repeated.
    public func revokeDevice(_ device: Data) async throws {
        var req = Teisync_Client_V1_RevokeDeviceRequest()
        req.device = device
        let _: Teisync_Client_V1_RevokeDeviceReply = try await call(.revokeDevice, req)
    }

    /// Locks everything (design §7.3): moves this account to a new root key, so a lost device that kept the old one
    /// can't act as the account or read anything written from now on. The devices in `keep` (as `devices()` lists
    /// them) get the new key and take it with `adoptAccountChange()`; every other device is removed, and every
    /// recovery envelope and passkey wrap deleted. This device is always kept. Returns the new account root key
    /// (32 bytes): keep it in the Keychain and open the client again with it; this client stops. Save a new recovery
    /// code afterwards.
    public func rotateAccount(keep: [Data]) async throws -> Data {
        var req = Teisync_Client_V1_RotateAccountRequest()
        req.keep = keep
        let reply: Teisync_Client_V1_RecoverReply = try await call(.rotateAccount, req)
        return reply.accountRoot
    }

    /// Starts the account `token` signs in as fresh when every device and the recovery code are lost: a new root
    /// key, and the server at `url` (nil for `apiURL`) re-pins the account to it on the sign-in alone. Every device
    /// is removed and every recovery envelope and passkey wrap deleted; members of its private spaces see an
    /// unsigned `IdentityChange`, and an admin re-adds the new card. Ask the identity provider for a step-up first.
    /// Returns the new account root key (32 bytes): keep it in the Keychain, open the client with it and save a new
    /// recovery code. Throws `.notFound` when the account has no keys yet.
    public func resetAccount(token: String, url: String? = nil) async throws -> Data {
        var req = Teisync_Client_V1_ResetAccountRequest()
        req.token = token
        req.url = url ?? ""
        let reply: Teisync_Client_V1_RecoverReply = try await call(.resetAccount, req)
        return reply.accountRoot
    }

    /// Takes the account's new root key after another of its devices locked everything and kept this one: nil when
    /// there is nothing to take. When it returns a key, keep it in the Keychain and open the client again with it;
    /// this client stops. Call it when the app starts.
    public func adoptAccountChange() async throws -> Data? {
        let reply: Teisync_Client_V1_AdoptAccountChangeReply =
            try await call(.adoptAccountChange, Teisync_Client_V1_AdoptAccountChangeRequest())
        return reply.accountRoot.isEmpty ? nil : reply.accountRoot
    }

    // MARK: Private spaces

    /// An account's card: this account's own when `account` is nil, else the one the server holds for `account`
    /// (checked). Share your own (a link, a QR code) so others can add you with `addMember(space:card:role:)`.
    public func accountCard(of account: Data? = nil) async throws -> AccountCard {
        var req = Teisync_Client_V1_AccountCardRequest()
        req.account = account ?? Data()
        return try await call(.accountCard, req)
    }

    /// The members of a private space and their roles, from its membership log on this device.
    public func members(space: Data) async throws -> [Member] {
        var req = Teisync_Client_V1_MembersRequest()
        req.space = space
        let reply: Teisync_Client_V1_MembersReply = try await call(.members, req)
        return reply.members
    }

    /// The identity changes in `space` (a member locked everything and moved to a new root key), oldest first, from
    /// its membership log on this device. Show them as a key-change notice: the same account, with new keys.
    public func identityChanges(space: Data) async throws -> [IdentityChange] {
        var req = Teisync_Client_V1_IdentityChangesRequest()
        req.space = space
        let reply: Teisync_Client_V1_IdentityChangesReply = try await call(.identityChanges, req)
        return reply.changes
    }

    /// Whether this device holds a key for `space` (it can read and write it).
    public func hasKey(space: Data) async throws -> Bool {
        var req = Teisync_Client_V1_HasKeyRequest()
        req.space = space
        let reply: Teisync_Client_V1_HasKeyReply = try await call(.hasKey, req)
        return reply.hasKey_p
    }

    // MARK: Franking

    /// The franking of a message this device received in a private space (design §7.6): the sender's commitment and
    /// the server's tag (32 bytes each), when the record's collection has a franking field and the server tags the
    /// space's kind; nil otherwise. A report hands both to the operator with the plaintext and the opening key.
    public func franking(space: Data, record: Data) async throws -> (commitment: Data, tag: Data)? {
        var req = Teisync_Client_V1_FrankingRequest()
        req.space = space
        req.record = record
        let reply: Teisync_Client_V1_FrankingReply = try await call(.franking, req)
        return reply.hasFranking ? (reply.franking.commitment, reply.franking.tag) : nil
    }

    /// A new opening key for one franked message (32 random bytes). Keep it inside the encrypted record, never in
    /// the clear.
    public func frankingOpeningKey() async throws -> Data {
        let reply: Teisync_Client_V1_FrankingOpeningKeyReply =
            try await call(.frankingOpeningKey, Teisync_Client_V1_FrankingOpeningKeyRequest())
        return reply.key
    }

    /// The commitment to a message's `plaintext` under its `openingKey` (HMAC-SHA256, 32 bytes), for the collection's
    /// franking field. Throws `.invalid` unless the key is 32 bytes.
    public func frankingCommitment(openingKey: Data, plaintext: Data) async throws -> Data {
        var req = Teisync_Client_V1_FrankingCommitmentRequest()
        req.openingKey = openingKey
        req.plaintext = plaintext
        let reply: Teisync_Client_V1_FrankingCommitmentReply = try await call(.frankingCommitment, req)
        return reply.commitment
    }

    /// Seals `plaintext` for the current members of the private space `space`, signed by this account, for the app
    /// to relay (a push, an alert) through a server that can't read it. `label` names what it is for (1 to 64
    /// printable ASCII characters, such as `myapp/v1/alert`) and `context` what it is about (a kind, an alert id);
    /// both are bound into it, so it opens only with the same ones, in the same space. Leave `signLabel` empty
    /// unless an existing format needs one. Local: no network. Throws `.notFound` while this device holds no key
    /// for the space and `.forbidden` once this account was removed from it.
    public func sealForSpace(
        space: Data, label: String, context: Data = Data(), plaintext: Data, signLabel: String = ""
    ) async throws -> Data {
        var req = Teisync_Client_V1_SealForSpaceRequest()
        req.space = space
        req.purpose.label = label
        req.purpose.signLabel = signLabel
        req.context = context
        req.plaintext = plaintext
        let reply: Teisync_Client_V1_SealForSpaceReply = try await call(.sealForSpace, req)
        return reply.sealed
    }

    /// Opens a payload sealed with `sealForSpace` for `space`, with the same `label`, `context` and `signLabel`,
    /// and says who sealed it. The sender must be a member of the space now. Throws `.notFound` without a key for
    /// the epoch it names, `.forbidden` when the sender isn't a member and `.corrupt` when it doesn't open.
    public func openSealed(
        space: Data, label: String, context: Data = Data(), sealed: Data, signLabel: String = ""
    ) async throws -> Unsealed {
        var req = Teisync_Client_V1_OpenSealedRequest()
        req.space = space
        req.purpose.label = label
        req.purpose.signLabel = signLabel
        req.context = context
        req.sealed = sealed
        return try await call(.openSealed, req)
    }

    /// Creates an end-to-end encrypted space of the app-defined `kind`, with this account as its only member and
    /// admin, and returns its id. Needs the network.
    ///
    /// Throws `.retry` while this device doesn't have the account's newest key (it just signed in with a recovery code,
    /// say): another of the account's devices hands it over when it is online. Try again after its `retryAfterMs`;
    /// nothing was created. After a server restore it may throw `.forbidden` until the app restarts or the account's key
    /// moves on. Writes to a new space wait on this device until its first key exists; when the network fails
    /// before that, this device goes on by itself later.
    public func createPrivateSpace(kind: String) async throws -> Data {
        var req = Teisync_Client_V1_CreatePrivateSpaceRequest()
        req.kind = kind
        let reply: Teisync_Client_V1_CreatePrivateSpaceReply = try await call(.createPrivateSpace, req)
        return reply.space
    }

    /// Starts the key log of a private space the app's backend created with this account as an admin member, or that an
    /// earlier version made and then failed to start: that one can't be deleted before it started.
    public func startPrivateSpace(_ space: Data) async throws {
        var req = Teisync_Client_V1_StartPrivateSpaceRequest()
        req.space = space
        let _: Teisync_Client_V1_StartPrivateSpaceReply = try await call(.startPrivateSpace, req)
    }

    /// Opens a space the server already created private, such as the personal space of a server with
    /// `[personal_space] mode = "private"`, or a private space the app's backend created with this account as admin.
    /// Local and offline: call it before the first write, even before the first connection. Writes wait on this device
    /// and are sealed once the space's first key exists, never sent plain; the engine starts the key log once a
    /// handshake lists the space as private with this account as admin, and resumes after a restart. Calling it again
    /// changes nothing. A space's mode is fixed: throws `.invalid` when the last handshake listed the space as
    /// readable. Follow it with `privateState(space:)`.
    public func openPrivateSpace(_ space: Data) async throws {
        var req = Teisync_Client_V1_OpenPrivateSpaceRequest()
        req.space = space
        let _: Teisync_Client_V1_OpenPrivateSpaceReply = try await call(.openPrivateSpace, req)
    }

    /// How far `space` is on this device as a private space: not opened, waiting for its first key, private, or failed
    /// (the server keeps it readable; this account isn't its admin and no key log exists). Local; poll it while the UI
    /// shows it.
    public func privateState(space: Data) async throws -> PrivateState {
        var req = Teisync_Client_V1_PrivateStateRequest()
        req.space = space
        let reply: Teisync_Client_V1_PrivateStateReply = try await call(.privateState, req)
        return reply.state
    }

    /// Exports `space` to a zip at `path` for the person whose data it is: every record, append chunk, kv entry and
    /// series chunk this device holds, decrypted, as JSON lines named by the schema, each file's bytes, and a manifest
    /// (`export.json`). Files this device doesn't have are downloaded; one it can't get is listed in `missingFiles`
    /// rather than failing the export. `path` appears only once complete.
    public func exportSpace(_ space: Data, to path: String) async throws -> ExportSummary {
        var req = Teisync_Client_V1_ExportSpaceRequest()
        req.space = space
        req.path = path
        return try await call(.exportSpace, req)
    }

    /// Imports a zip made by `exportSpace(_:to:)` (on this device or another, or by a server) into a new local space
    /// of its kind: records keep their ids, files are attached in the new space and stay on this device. Lines,
    /// collections and fields this schema doesn't have are skipped and counted. Local; on failure nothing is kept.
    public func importSpace(from path: String) async throws -> ImportSummary {
        var req = Teisync_Client_V1_ImportSpaceRequest()
        req.path = path
        return try await call(.importSpace, req)
    }

    /// Adds the account of `card` to `space` with `role` and gives it every key this device holds for the space.
    /// Only an admin can. Fails with `.conflict` when another admin changed the members first.
    public func addMember(space: Data, card: Data, role: Role) async throws {
        try await addMember(space, .card(card), role)
    }

    /// Adds an account by its id (its card is looked up on the server).
    public func addMember(space: Data, account: Data, role: Role) async throws {
        try await addMember(space, .account(account), role)
    }

    private func addMember(_ space: Data, _ who: Teisync_Client_V1_AddMemberRequest.OneOf_Who, _ role: Role) async throws {
        var req = Teisync_Client_V1_AddMemberRequest()
        req.space = space
        req.who = who
        req.role = role
        let _: Teisync_Client_V1_AddMemberReply = try await call(.addMember, req)
    }

    /// Removes a member (by identity key) and moves the space to a new key epoch only the remaining members get.
    public func removeMember(space: Data, identity: Data) async throws {
        try await removeMember(space, .identity(identity))
    }

    /// Removes an account by its id (its card names its identity).
    public func removeMember(space: Data, account: Data) async throws {
        try await removeMember(space, .account(account))
    }

    private func removeMember(_ space: Data, _ who: Teisync_Client_V1_RemoveMemberRequest.OneOf_Who) async throws {
        var req = Teisync_Client_V1_RemoveMemberRequest()
        req.space = space
        req.who = who
        let _: Teisync_Client_V1_RemoveMemberReply = try await call(.removeMember, req)
    }

    /// Invites the account of `card` to `space` with `role`. It joins only when it accepts; until then it reads
    /// nothing and isn't a member. With `history` it reads everything written before too once it accepts. Only an
    /// admin can.
    public func invite(space: Data, card: Data, role: Role, history: Bool = true) async throws {
        try await invite(space, .card(card), role, history)
    }

    /// Invites an account by its id (its card is looked up on the server).
    public func invite(space: Data, account: Data, role: Role, history: Bool = true) async throws {
        try await invite(space, .account(account), role, history)
    }

    private func invite(
        _ space: Data, _ who: Teisync_Client_V1_InviteRequest.OneOf_Who, _ role: Role, _ history: Bool
    ) async throws {
        var req = Teisync_Client_V1_InviteRequest()
        req.space = space
        req.who = who
        req.role = role
        req.history = history
        let _: Teisync_Client_V1_InviteReply = try await call(.invite, req)
    }

    /// The private spaces this account is invited to and hasn't answered, as this device knows them.
    public func invitations() async throws -> [Invitation] {
        let reply: Teisync_Client_V1_InvitationsReply =
            try await call(.invitations, Teisync_Client_V1_InvitationsRequest())
        return reply.invitations
    }

    /// Accepts the invitation to `space`: this account becomes a member and the space syncs. Needs the network.
    public func accept(space: Data) async throws {
        var req = Teisync_Client_V1_AcceptRequest()
        req.space = space
        let _: Teisync_Client_V1_AcceptReply = try await call(.accept, req)
    }

    /// Declines the invitation to `space`. Needs the network.
    public func decline(space: Data) async throws {
        var req = Teisync_Client_V1_DeclineRequest()
        req.space = space
        let _: Teisync_Client_V1_DeclineReply = try await call(.decline, req)
    }

    /// Leaves the private space `space`. This account stops receiving it at once, and its devices drop the space
    /// (`leftSpaces()`); a remaining member's device starts a new key epoch on its own, so it reads nothing written after. The
    /// space keeps an admin: its last admin hands the role over first (`setRole`), and its last member deletes it
    /// instead (`deletePrivateSpace`). Fails with `.conflict` when the members changed first. Needs the network.
    public func leave(space: Data) async throws {
        var req = Teisync_Client_V1_LeaveRequest()
        req.space = space
        let _: Teisync_Client_V1_LeaveReply = try await call(.leave, req)
    }

    /// Leaves `from` with the records this account created there (#156): each moves to `to` with the same id and its
    /// values as merged (other members' edits included), leaving a tombstone in `from` that names `to`, at most 200
    /// records per change. Records others created stay, and so do key-value entries and series chunks; only records
    /// this device holds move. The copies in `to` go first and the server takes them (it waits up to `timeout`
    /// seconds in all; sync must be on) before `from` lets go; a refused copy (`refused`) stops it there. It leaves
    /// `from` when it is private and nothing was refused. What the app writes in `from` meanwhile comes along; from the
    /// last check on, writes in a private `from` throw `.invalid` until the account is out. When the server's answer to
    /// the leave doesn't come in time, `pending` is above 0 and `from` stays closed until the server's next list of
    /// spaces.
    ///
    /// What anyone changes on a copy in `to` meanwhile stays, and a copy put in Trash there stays there, unless its
    /// record was written in `from` since. Three things don't come along: a field another device set in `from` before
    /// the record was copied, heard of only after (the copy's value wins); what is counted, or added to or taken from a
    /// set, on a record after it left `from`; and what another device of the account wrote in `from` and this one hasn't
    /// heard of when it leaves, which stays behind or is refused on that device.
    ///
    /// Files of moved records stay held by `from` alone. A readable or server space's membership is the app's
    /// backend's, so there it stops after the moves. Call it again when `pending` is above 0 or leaving failed:
    /// it moves nothing twice. Throws `.invalid` before the account is known (the first connection, or `accountRoot`
    /// for a private space) or when `from` and `to` are the same.
    public func leaveWith(from: Data, to: Data, timeout: TimeInterval = 30) async throws -> LeaveWithReply {
        guard timeout.isFinite, timeout >= 0 else { throw TeisyncError(.invalid, "timeout must be a finite number of seconds, 0 or more") }
        var req = Teisync_Client_V1_LeaveWithRequest()
        req.from = from
        req.to = to
        // Past 10^15 seconds it waits as long as it takes.
        req.timeoutMs = UInt64(min(timeout, 1e15) * 1000)
        return try await call(.leaveWith, req)
    }

    /// Asks to join the readable or server space `space` (a club, a team): the app's backend decides, and the space
    /// syncs once the membership is active. True when the request is stored, false when this account is in the space
    /// already. Throws `.forbidden` for an account the space banned, `.invalid` for a private space. Needs `apiUrl` and
    /// the network.
    public func askToJoin(_ space: Data) async throws -> Bool {
        var req = Teisync_Client_V1_AskToJoinRequest()
        req.space = space
        let reply: Teisync_Client_V1_AskToJoinReply = try await call(.askToJoin, req)
        return reply.requested
    }

    /// Puts the private space `space` under `parent`, another private space: the parent's members become members of it,
    /// with their role there, and read all of it. Whoever joins the parent later opens every space under it too (a
    /// family and its bikes). Only an admin of `space` who may write in `parent` can; a parent can't have a parent
    /// itself. Fails with `.conflict` when the members changed first. Needs the network.
    public func attachSpace(_ space: Data, to parent: Data) async throws {
        var req = Teisync_Client_V1_AttachSpaceRequest()
        req.space = space
        req.parent = parent
        let _: Teisync_Client_V1_AttachSpaceReply = try await call(.attachSpace, req)
    }

    /// Takes the private space `space` out of its parent and starts a new key epoch (a bike is sold): the parent's
    /// members stop receiving it at once and read nothing written after. The space's own members stay. Only an admin
    /// of the space can. Needs the network.
    public func detachSpace(_ space: Data) async throws {
        var req = Teisync_Client_V1_DetachSpaceRequest()
        req.space = space
        let _: Teisync_Client_V1_DetachSpaceReply = try await call(.detachSpace, req)
    }

    /// Gives a member (by identity key) a new role: hands the admin role over, or makes a writer a reader. Only an
    /// admin can, and the space must keep an admin. Needs the network.
    public func setRole(space: Data, identity: Data, role: Role) async throws {
        try await setRole(space, .identity(identity), role)
    }

    /// Gives a member (by account id) a new role (its card names its identity).
    public func setRole(space: Data, account: Data, role: Role) async throws {
        try await setRole(space, .account(account), role)
    }

    private func setRole(_ space: Data, _ who: Teisync_Client_V1_SetRoleRequest.OneOf_Who, _ role: Role) async throws {
        var req = Teisync_Client_V1_SetRoleRequest()
        req.space = space
        req.who = who
        req.role = role
        let _: Teisync_Client_V1_SetRoleReply = try await call(.setRole, req)
    }

    /// Deletes the private space `space` for everyone: the server erases it and everything in it (records,
    /// history, keys, files). Only an admin can; members' devices see the admin's signed delete first. Needs the
    /// network.
    public func deletePrivateSpace(space: Data) async throws {
        var req = Teisync_Client_V1_DeletePrivateSpaceRequest()
        req.space = space
        let _: Teisync_Client_V1_DeletePrivateSpaceReply = try await call(.deletePrivateSpace, req)
    }

    /// Makes an invite code for `space`, open for `ttlMs` (a minute to 7 days; 2 days by default), offering
    /// `role` (with `history`, what was written before too). Pass the code on any way you like: whoever redeems it
    /// first is invited by an admin device of the space, and no one's account id is needed. Only an admin can; a
    /// space has at most 20 open. Needs the network.
    public func createInvite(
        space: Data, role: Role = .writer, history: Bool = false, ttlMs: UInt64 = 2 * 24 * 3600 * 1000
    ) async throws -> CreatedInvite {
        var req = Teisync_Client_V1_CreateInviteRequest()
        req.space = space
        req.role = role
        req.history = history
        req.ttlMs = ttlMs
        return try await call(.createInvite, req)
    }

    /// The open invitations of `space`, oldest first (admins only). Needs the network.
    public func invites(space: Data) async throws -> [OpenInvite] {
        var req = Teisync_Client_V1_InvitesRequest()
        req.space = space
        let reply: Teisync_Client_V1_InvitesReply = try await call(.invites, req)
        return reply.invites
    }

    /// Revokes an invitation by its id: a code no one claimed stops working. Needs the network.
    public func revokeInvite(space: Data, id: Data) async throws {
        var req = Teisync_Client_V1_RevokeInviteRequest()
        req.space = space
        req.id = id
        let _: Teisync_Client_V1_RevokeInviteReply = try await call(.revokeInvite, req)
    }

    /// Makes a share link for `space` (#173): `body` (of media type `contentType`, shown under `title`) sealed
    /// under a new random secret that only the returned URL's fragment carries. Anyone holding the URL opens it in
    /// a browser without an account, for `ttlMs` (a minute to 30 days; a day by default), at most `maxOpens` times
    /// (0: no cap), and with `pin` when one is given (4 to 64 characters; hand it out apart from the link). The
    /// server never sees the secret or the content. With `liveChannel`, the link's holders also follow that
    /// ephemeral channel of the space live while the link lasts (a rider's location): this device seals a copy of
    /// each message it sends there for them. Admins only. Needs the network.
    public func createShare(
        space: Data, contentType: String, title: String, body: Data, ttlMs: UInt64 = 24 * 3600 * 1000,
        maxOpens: UInt32 = 0, pin: String = "", liveChannel: String = ""
    ) async throws -> CreatedShare {
        var req = Teisync_Client_V1_CreateShareRequest()
        req.space = space
        req.contentType = contentType
        req.title = title
        req.body = body
        req.ttlMs = ttlMs
        req.maxOpens = maxOpens
        req.pin = pin
        req.liveChannel = liveChannel
        return try await call(.createShare, req)
    }

    /// Seals copies of what this device sends on `channel` in `space` for a share link's holders, from now on until
    /// the link lapses: for a link another device made (a group's spectator link that every rider's phone feeds),
    /// handed over by the app with the channel it follows. Fails with `.notFound` when the link doesn't stand or has
    /// no live part. Needs the network.
    public func addLiveShare(space: Data, channel: String, url: String) async throws -> LiveShare {
        var req = Teisync_Client_V1_AddLiveShareRequest()
        req.space = space
        req.channel = channel
        req.url = url
        let reply: Teisync_Client_V1_AddLiveShareReply = try await call(.addLiveShare, req)
        return reply.share
    }

    /// The share links this device seals live copies for, without their secrets. Local.
    public func liveShares() async throws -> [LiveShare] {
        let reply: Teisync_Client_V1_LiveSharesReply = try await call(.liveShares, Teisync_Client_V1_LiveSharesRequest())
        return reply.shares
    }

    /// Stops sealing live copies for share link `id` on this device (the link stays); `false` when it didn't.
    /// Local.
    @discardableResult
    public func dropLiveShare(id: Data) async throws -> Bool {
        var req = Teisync_Client_V1_DropLiveShareRequest()
        req.id = id
        let reply: Teisync_Client_V1_DropLiveShareReply = try await call(.dropLiveShare, req)
        return reply.dropped
    }

    /// The live share links of `space`, oldest first (admins only). Needs the network.
    public func shares(space: Data) async throws -> [ShareLinkInfo] {
        var req = Teisync_Client_V1_SharesRequest()
        req.space = space
        let reply: Teisync_Client_V1_SharesReply = try await call(.shares, req)
        return reply.shares
    }

    /// Revokes a share link by its id: its next open fails (admins only). Needs the network.
    public func revokeShare(space: Data, id: Data) async throws {
        var req = Teisync_Client_V1_RevokeShareRequest()
        req.space = space
        req.id = id
        let _: Teisync_Client_V1_RevokeShareReply = try await call(.revokeShare, req)
    }

    /// Opens a share link from its `url`, with its `pin` when it has one, and counts one open, as the browser
    /// reader does. Needs no account. Fails with `.notFound` when it can't be opened (lapsed, spent, revoked or
    /// locked), `.unauthorized` when it needs a PIN and `.forbidden` for a wrong one (counted). Needs the network.
    public func readShare(url: String, pin: String = "") async throws -> SharedContent {
        var req = Teisync_Client_V1_ReadShareRequest()
        req.url = url
        req.pin = pin
        return try await call(.readShare, req)
    }

    // MARK: Scheduled notifications

    /// Arms, or re-arms, the account's scheduled notification `name` (1 to 64 letters, digits, `-`, `_` or `.`)
    /// for the members of `space` (`to`: these account ids instead, 16 bytes each): the server sends it at a set time,
    /// or once the account's devices stop calling `extendScheduled(name:)` (a dead-man's switch), even when this
    /// device has died. Arming the same name again replaces it. In a private space `payload` is sealed here for the
    /// space's members with `label`, `context` and `signLabel`, as `sealForSpace` seals, and the recipients open it
    /// with `openSealed`; in any other space it goes as given. `disclosed` holds plaintext fields the push itself
    /// shows (text, numbers or booleans). Returns when it is due (Unix milliseconds). Throws `.notFound` while this
    /// device holds no key for a private space or doesn't know the space yet, `.conflict` past 16 armed per account
    /// and `.unsupported` when the server sends no notifications. Needs `apiURL`.
    public func scheduleNotify(
        name: String, space: Data, when fire: FireWhen, to: [Data] = [], notifyClass: NotifyClass = .normal,
        collapseKey: String = "", payload: Data = Data(), label: String = "", context: Data = Data(),
        disclosed: [String: Value] = [:], signLabel: String = ""
    ) async throws -> UInt64 {
        var req = Teisync_Client_V1_ScheduleNotifyRequest()
        req.name = name
        req.space = space
        req.to = to
        req.notifyClass = notifyClass
        req.collapseKey = collapseKey
        req.payload = payload
        req.purpose.label = label
        req.purpose.signLabel = signLabel
        req.context = context
        req.disclosed = disclosed
        switch fire {
        case .at(let ms): req.fireAtMs = ms
        case .silence(let ms): req.silenceMs = ms
        case .silenceOn(let ms, let channel):
            // An empty channel would arm a plain silence timer that the messages never extend.
            guard !channel.isEmpty else { throw TeisyncError(.invalid, "silenceOn needs a channel") }
            req.silenceMs = ms
            req.extendOn = channel
        }
        let reply: Teisync_Client_V1_ScheduleNotifyReply = try await call(.scheduleNotify, req)
        return reply.dueMs
    }

    /// The heartbeat of the account's scheduled notification `name`: a silence timer becomes due its silence from
    /// now, or either kind moves to `fireAtMs` when given (a set time needs one). Returns when it is due. Throws
    /// `.notFound` once it fired or was cancelled. Needs `apiURL`.
    public func extendScheduled(name: String, fireAtMs: UInt64? = nil) async throws -> UInt64 {
        var req = Teisync_Client_V1_ExtendScheduledRequest()
        req.name = name
        req.fireAtMs = fireAtMs ?? 0
        let reply: Teisync_Client_V1_ExtendScheduledReply = try await call(.extendScheduled, req)
        return reply.dueMs
    }

    /// Cancels the account's scheduled notification `name`, so it never goes out. Returns whether it was still armed
    /// (`false`: it already fired, or was cancelled). Needs `apiURL`.
    @discardableResult
    public func cancelScheduled(name: String) async throws -> Bool {
        var req = Teisync_Client_V1_CancelScheduledRequest()
        req.name = name
        let reply: Teisync_Client_V1_CancelScheduledReply = try await call(.cancelScheduled, req)
        return reply.cancelled
    }

    /// The account's armed scheduled notifications, whichever of its devices armed them, without what they send.
    /// Needs `apiURL`.
    public func scheduled() async throws -> [ScheduledNotify] {
        let reply: Teisync_Client_V1_ScheduledReply = try await call(.scheduled, Teisync_Client_V1_ScheduledRequest())
        return reply.scheduled
    }

    // MARK: Support access

    /// Support operators' requests to act for this account (#191), newest first: pending ones to decide, and past
    /// ones with when their access was last used. Needs `apiURL` and the person's own sign-in.
    public func supportRequests() async throws -> [SupportRequest] {
        let reply: Teisync_Client_V1_SupportRequestsReply =
            try await call(.supportRequests, Teisync_Client_V1_SupportRequestsRequest())
        return reply.requests
    }

    /// Approves a pending support request: its operator may act for this account, read-only unless it said
    /// otherwise, until `endsMs`. Show the user who asks, why and for how long first. Needs `apiURL`.
    public func approveSupport(id: String) async throws {
        var req = Teisync_Client_V1_ApproveSupportRequest()
        req.id = id
        let _: Teisync_Client_V1_ApproveSupportReply = try await call(.approveSupport, req)
    }

    /// Turns a pending support request down. Needs `apiURL`.
    public func denySupport(id: String) async throws {
        var req = Teisync_Client_V1_DenySupportRequest()
        req.id = id
        let _: Teisync_Client_V1_DenySupportReply = try await call(.denySupport, req)
    }

    /// Ends a pending or active support request: its access is refused at once. Needs `apiURL`.
    public func revokeSupport(id: String) async throws {
        var req = Teisync_Client_V1_RevokeSupportRequest()
        req.id = id
        let _: Teisync_Client_V1_RevokeSupportReply = try await call(.revokeSupport, req)
    }

    // MARK: Push notifications

    /// Registers where notifications reach this device, or updates it: the push target `id` (1 to 64 letters,
    /// digits, `-`, `_` or `.`, such as `apns`), set again with the same id whenever the platform hands the app a new
    /// token. `token` is the APNs device token as hex, the FCM registration token, or a Web Push subscription as JSON;
    /// `topic` is the app's bundle id, for APNs only. At most 8 per device (`.conflict` past that). Needs `apiURL`.
    public func setPushTarget(
        id: String, platform: PushPlatform, token: String, topic: String = "", kind: PushKind = .device
    ) async throws {
        var req = Teisync_Client_V1_SetPushTargetRequest()
        req.id = id
        req.platform = platform
        req.token = token
        req.topic = topic
        req.kind = kind
        let _: Teisync_Client_V1_SetPushTargetReply = try await call(.setPushTarget, req)
    }

    /// Registers this device's APNs token (`deviceToken` from `didRegisterForRemoteNotificationsWithDeviceToken`)
    /// as push target `id`. `sandbox` for development builds; `topic` is the app's bundle id. Needs `apiURL`.
    public func setAPNsTarget(
        id: String = "apns", deviceToken: Data, topic: String, sandbox: Bool = false, kind: PushKind = .device
    ) async throws {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        try await setPushTarget(
            id: id, platform: sandbox ? .apnsSandbox : .apns, token: hex, topic: topic, kind: kind
        )
    }

    /// Removes this device's push target `id`. Returns whether it was there. Needs `apiURL`.
    @discardableResult
    public func removePushTarget(id: String) async throws -> Bool {
        var req = Teisync_Client_V1_RemovePushTargetRequest()
        req.id = id
        let reply: Teisync_Client_V1_RemovePushTargetReply = try await call(.removePushTarget, req)
        return reply.removed
    }

    /// This device's push targets, without their tokens. Needs `apiURL`.
    public func pushTargets() async throws -> [PushTargetInfo] {
        let reply: Teisync_Client_V1_PushTargetsReply =
            try await call(.pushTargets, Teisync_Client_V1_PushTargetsRequest())
        return reply.targets
    }

    /// Notifies members of `space` now (`to`: these account ids instead, 16 bytes each): the server pushes it to every
    /// push target of each recipient's devices. In a private space `payload` is sealed here for the space's members
    /// with `label`, `context` and `signLabel`, as `sealForSpace` seals; in any other space it goes as given.
    /// `disclosed` holds plaintext fields the push itself shows (a `title`, a Live Activity's state). Throws
    /// `.notFound` while this device holds no key for a private space or doesn't know the space, `.forbidden` when
    /// this account or a recipient isn't an active member, `.retry` over the account's notify rate and
    /// `.unsupported` when the server sends no notifications. Needs `apiURL`.
    @discardableResult
    public func notify(
        space: Data, to: [Data] = [], notifyClass: NotifyClass = .normal, collapseKey: String = "",
        payload: Data = Data(), label: String = "", context: Data = Data(), disclosed: [String: Value] = [:],
        signLabel: String = ""
    ) async throws -> Notified {
        var req = Teisync_Client_V1_NotifyRequest()
        req.space = space
        req.to = to
        req.notifyClass = notifyClass
        req.collapseKey = collapseKey
        req.payload = payload
        req.purpose.label = label
        req.purpose.signLabel = signLabel
        req.context = context
        req.disclosed = disclosed
        return try await call(.notify, req)
    }

    /// What the app's notification service extension needs to open pushes for `spaces` with
    /// `TeisyncClient.openPush(bundle:push:label:context:signLabel:)`, without the app's database: the notice keys of
    /// each private space's newest `maxEpochs` epochs and the identities allowed to send there, and nothing else of
    /// the spaces. Store it in a keychain group the app and the extension share (after first unlock), make it again
    /// whenever the client syncs (keys and members change), and delete it at sign-out. Local.
    public func noticeBundle(spaces: [Data], maxEpochs: UInt32 = 2) async throws -> Data {
        var req = Teisync_Client_V1_NoticeBundleRequest()
        req.spaces = spaces
        req.maxEpochs = maxEpochs
        let reply: Teisync_Client_V1_NoticeBundleReply = try await call(.noticeBundle, req)
        return reply.bundle
    }

    /// Opens a push that arrived for this account with this device's keys: `push` is the notification's `userInfo`
    /// as JSON (`TeisyncClient.pushJSON(_:)`), and `label`, `context` and `signLabel` the sender's. Local. Throws
    /// `.invalid` when it isn't a teisync push, `.notFound` without the key it needs, `.forbidden` when the sender
    /// isn't a member and `.corrupt` when it doesn't open.
    public func openPush(
        _ push: Data, label: String, context: Data = Data(), signLabel: String = ""
    ) async throws -> PushNotice {
        try await call(.openPush, Self.openPushRequest(bundle: Data(), push: push, label, context, signLabel))
    }

    /// Opens a push in a notification service extension, with a bundle the app exported (`noticeBundle(spaces:)`)
    /// and without the app's database: it runs on a throwaway in-memory engine with no file, no account and no
    /// network. `push` is the notification's `userInfo` as JSON (`pushJSON(_:)`). Throws as `openPush(_:label:)`;
    /// `.notFound` means the bundle is older than the push (show the placeholder; the app exports again when it next
    /// syncs).
    public static func openPush(
        bundle: Data, push: Data, label: String, context: Data = Data(), signLabel: String = ""
    ) async throws -> PushNotice {
        guard !bundle.isEmpty else { throw TeisyncError(.invalid, "an extension opens pushes with a bundle") }
        let scratch = try TeisyncClient(schema: "version = 1")
        defer { scratch.close() }
        return try await scratch.call(.openPush, openPushRequest(bundle: bundle, push: push, label, context, signLabel))
    }

    /// A notification's `userInfo` as JSON, for `openPush`.
    public static func pushJSON(_ userInfo: [AnyHashable: Any]) throws -> Data {
        var object: [String: Any] = [:]
        for (key, value) in userInfo {
            guard let key = key as? String else { continue }
            object[key] = value
        }
        guard JSONSerialization.isValidJSONObject(object) else {
            throw TeisyncError(.invalid, "the notification's userInfo isn't JSON")
        }
        return try JSONSerialization.data(withJSONObject: object)
    }

    private static func openPushRequest(
        bundle: Data, push: Data, _ label: String, _ context: Data, _ signLabel: String
    ) -> Teisync_Client_V1_OpenPushRequest {
        var req = Teisync_Client_V1_OpenPushRequest()
        req.bundle = bundle
        req.push = push
        req.purpose.label = label
        req.purpose.signLabel = signLabel
        req.context = context
        return req
    }

    /// Redeems an invite code (case, spaces and dashes don't matter): claims it for this account, once, and says
    /// what it offers. An admin device of the space invites the account as soon as it is online; the invitation
    /// then shows in `invitations()` and `accept(space:)` joins. Fails with `.notFound` when the code is wrong,
    /// lapsed or revoked, and `.conflict` when someone else used it. Needs the network.
    public func redeemInvite(code: String) async throws -> RedeemedInvite {
        var req = Teisync_Client_V1_RedeemInviteRequest()
        req.code = code
        return try await call(.redeemInvite, req)
    }

    // MARK: Outbox

    /// The changes waiting to upload, oldest first within each space: `space` nil for every space, `limit` per
    /// space (0 for all).
    public func pending(space: Data? = nil, limit: UInt32 = 0) async throws -> [LocalChange] {
        var req = Teisync_Client_V1_PendingRequest()
        req.space = space ?? Data()
        req.limit = limit
        let reply: Teisync_Client_V1_PendingReply = try await call(.pending, req)
        return reply.changes
    }

    /// The changes the server refused for good, with its code and reason.
    public func couldntSync() async throws -> [CouldntSync] {
        let reply: Teisync_Client_V1_CouldntSyncReply =
            try await call(.couldntSync, Teisync_Client_V1_CouldntSyncRequest())
        return reply.changes
    }

    /// The spaces this device dropped because the account lost access to them (it left, was removed or banned, or
    /// the space was deleted), oldest first, so the app can tell the person; `couldntSync` counts the changes made here
    /// that went to `couldntSync()` with it. `changes()` names them in `leftSpaces` as it happens; this list keeps
    /// them until `dismissLeftSpaces(_:)`, or until the account is back in the space (which then syncs from the
    /// start). A space that is only read-only, frozen or archived is still the account's and keeps its data. Local.
    public func leftSpaces() async throws -> [LeftSpace] {
        let reply: Teisync_Client_V1_LeftSpacesReply =
            try await call(.leftSpaces, Teisync_Client_V1_LeftSpacesRequest())
        return reply.spaces
    }

    /// Takes `spaces` off `leftSpaces()` once the app has told the person. Local.
    public func dismissLeftSpaces(_ spaces: [Data]) async throws {
        var req = Teisync_Client_V1_DismissLeftSpacesRequest()
        req.spaces = spaces
        let _: Teisync_Client_V1_DismissLeftSpacesReply = try await call(.dismissLeftSpaces, req)
    }

    /// Where sync stands, for an offline badge or a settings screen: the status, what waits to reach the server, what
    /// it refused, and why sync last stopped working. Local. `observeSyncInfo()` keeps it current.
    public func syncInfo() async throws -> SyncInfo {
        try await call(.syncInfo, Teisync_Client_V1_SyncInfoRequest())
    }

    /// A record's open conflicts: `review` fields with values written concurrently waiting beside the one shown, for
    /// a "pick one" UI (empty when none). Settle one with a `.resolve` op. Local.
    public func conflicts(space: Data, collection: String, id: Data) async throws -> [Conflict] {
        var req = Teisync_Client_V1_ConflictsRequest()
        req.space = space
        req.collection = collection
        req.id = id
        let reply: Teisync_Client_V1_ConflictsReply = try await call(.conflicts, req)
        return reply.conflicts
    }

    /// The records (ids) of a collection in a space with open conflicts, oldest first; Trash left out. Local.
    public func conflicted(space: Data, collection: String) async throws -> [Data] {
        var req = Teisync_Client_V1_ConflictedRequest()
        req.space = space
        req.collection = collection
        let reply: Teisync_Client_V1_ConflictedReply = try await call(.conflicted, req)
        return reply.ids
    }

    /// This device's `first_wins` writes that lost to an earlier one in the server's order, oldest first, so the app
    /// can tell the person ("that name was taken"). `changes()` names the changes in `lostClaims` as it happens; this
    /// list keeps them until `dismissLostClaims(_:)`. A write still pending shows as written, tentatively. A write that
    /// went again after a refusal has a new id. Local.
    public func lostClaims() async throws -> [LostClaim] {
        let reply: Teisync_Client_V1_LostClaimsReply =
            try await call(.lostClaims, Teisync_Client_V1_LostClaimsRequest())
        return reply.claims
    }

    /// Takes the claims of `changes` off `lostClaims()` once the app has told the person. Local.
    public func dismissLostClaims(_ changes: [Data]) async throws {
        var req = Teisync_Client_V1_DismissLostClaimsRequest()
        req.changes = changes
        let _: Teisync_Client_V1_DismissLostClaimsReply = try await call(.dismissLostClaims, req)
    }

    /// Erases what this device holds for the account, at sign-out or once `status()` says `.revoked`. Nothing is
    /// uploaded first. Sync stops; the database (records, the outbox, "Couldn't sync", cursors, sealed keys, the
    /// device id) is scrubbed and its files deleted; the keys in memory are zeroed; staged uploads and cached
    /// downloads are deleted.
    ///
    /// `keepLocal`: the local spaces (a space `importSpace(from:)` read in, guest data) and the files their records
    /// refer to stay. The database file stays, scrubbed, with a new device id, and a client opened on the same path
    /// (and store key) finds them.
    ///
    /// The client is closed afterwards. Then remove the account root key and the sign-in from the Keychain, and open a
    /// new client for the next account. When it throws the client is closed too: open the path again and wipe again
    /// (`.retry`: another connection was still reading the database). Local.
    public func wipe(keepLocal: Bool = false) async throws {
        defer { close() }
        var req = Teisync_Client_V1_WipeRequest()
        req.keepLocal = keepLocal
        let _: Teisync_Client_V1_WipeReply = try await call(.wipe, req)
    }

    /// What hasn't reached the server yet: changes in the outbox and file uploads waiting to go. Sign-out asks this
    /// before `wipe(keepLocal:)`. Local, offline too.
    public func unsynced() async throws -> Unsynced {
        try await call(.unsynced, Teisync_Client_V1_UnsyncedRequest())
    }

    /// Pushes what is pending now and waits until the server has all of it or `timeout` seconds pass, whichever comes
    /// first; returns what is left (empty when everything synced). Sync must be on (`start()`); uploads also wait for
    /// the transfer policy. Sign-out: flush for a few seconds; if anything is left, show it (`pending()`) and let the
    /// person sync (flush again), discard (`discardPending(_:)`, after `copyToLocal(_:_:)` to keep a copy) or stay
    /// signed in.
    public func flush(timeout: TimeInterval = 5) async throws -> Unsynced {
        guard timeout.isFinite, timeout >= 0 else {
            throw TeisyncError(.invalid, "timeout must be a finite number of seconds, 0 or more")
        }
        var req = Teisync_Client_V1_FlushRequest()
        // Past 10^15 seconds it waits as long as it takes.
        req.timeoutMs = UInt64(min(timeout, 1e15) * 1000)
        return try await call(.flush, req)
    }

    /// Drops pending changes (`LocalChange.changeID` from `pending()`) and undoes them on this device, at the person's
    /// request: what they touched goes back to what the server confirmed plus the changes still pending. Ids no longer
    /// pending are skipped, so take them from the newest list: a write that went again after a refusal has a new id. A
    /// change already on its way may still reach the server: `stop()` first, then read `pending()`, to be sure. Local.
    public func discardPending(_ changes: [Data]) async throws {
        var req = Teisync_Client_V1_DiscardPendingRequest()
        req.changes = changes
        let _: Teisync_Client_V1_DiscardPendingReply = try await call(.discardPending, req)
    }

    /// Makes a space that lives only on this device (guest data before sign-in, drafts that must never leave, a copy
    /// kept at sign-out) and returns its id: everything written to it stays here, and `wipe(keepLocal: true)` keeps it.
    /// Local.
    public func createLocalSpace(kind: String) async throws -> Data {
        var req = Teisync_Client_V1_CreateLocalSpaceRequest()
        req.kind = kind
        let reply: Teisync_Client_V1_CreateLocalSpaceReply = try await call(.createLocalSpace, req)
        return reply.space
    }

    /// The spaces that live only on this device, oldest first. Local.
    public func localSpaces() async throws -> [LocalSpace] {
        let reply: Teisync_Client_V1_LocalSpacesReply =
            try await call(.localSpaces, Teisync_Client_V1_LocalSpacesRequest())
        return reply.spaces
    }

    /// Deletes a local space and everything in it, its files' bytes on this device too. Throws `.invalid` for a space
    /// that syncs. Local.
    public func deleteLocalSpace(_ space: Data) async throws {
        var req = Teisync_Client_V1_DeleteLocalSpaceRequest()
        req.space = space
        let _: Teisync_Client_V1_DeleteLocalSpaceReply = try await call(.deleteLocalSpace, req)
    }

    /// Copies records and kv entries into the local space `target`, every field with its stamp, and returns how many
    /// it copied. A record already there with the same id is replaced; series points are not copied. Throws `.invalid`
    /// unless `target` is a local space. Local.
    public func copyToLocal(_ target: Data, _ what: CopyToLocal) async throws -> UInt64 {
        var req = Teisync_Client_V1_CopyToLocalRequest()
        req.target = target
        switch what {
        case .pending: req.pending = Teisync_Client_V1_CopyPending()
        case .changes(let changes):
            var c = Teisync_Client_V1_CopyChanges()
            c.changes = changes
            req.changes = c
        case .space(let space): req.space = space
        }
        let reply: Teisync_Client_V1_CopyToLocalReply = try await call(.copyToLocal, req)
        return reply.copied
    }

    /// Imports the local space `from` into the synced space `into` (guest data at sign-in): each record merges by id
    /// and stamp, kv entries by stamp, and series chunks the target lacks are appended. The writes sync like any other.
    /// Idempotent. Reports likely duplicates for the app to merge or keep. A move is this followed by
    /// `deleteLocalSpace(_:)`. Local.
    public func importLocal(_ from: Data, into: Data) async throws -> ImportedLocal {
        var req = Teisync_Client_V1_ImportLocalRequest()
        req.from = from
        req.into = into
        return try await call(.importLocal, req)
    }

    /// Opens a space that sleeps: an archived space isn't pulled until it moves (design §6.3), so a device that never
    /// synced it has none of its records. Call it when the person opens one; it is pulled now (or once connected)
    /// and kept up while the client runs.
    public func wakeSpace(_ space: Data) async throws {
        var req = Teisync_Client_V1_WakeSpaceRequest()
        req.space = space
        let _: Teisync_Client_V1_WakeSpaceReply = try await call(.wakeSpace, req)
    }

    /// Changes from the server this device couldn't open (a missing key, a bad signature).
    public func quarantined() async throws -> [Quarantined] {
        let reply: Teisync_Client_V1_QuarantinedReply =
            try await call(.quarantined, Teisync_Client_V1_QuarantinedRequest())
        return reply.changes
    }

    // MARK: Derived ids

    /// The account id for `subject` at `issuer` in `tenant`, as the server derives it.
    public func accountID(tenant: Data, issuer: String, subject: String) async throws -> Data {
        var a = Teisync_Client_V1_DeriveIdRequest.AccountOf()
        a.tenant = tenant
        a.issuer = issuer
        a.subject = subject
        return try await derive(.account(a))
    }

    /// An account's personal space: a device can write into it before it ever connects.
    public func personalSpace(tenant: Data, account: Data) async throws -> Data {
        var p = Teisync_Client_V1_DeriveIdRequest.PersonalSpaceOf()
        p.tenant = tenant
        p.account = account
        return try await derive(.personalSpace(p))
    }

    /// The one space of `kind` two accounts share (a direct-message thread, a shared ride): both sides derive the
    /// same id without asking the server, whichever account comes first.
    public func directSpace(tenant: Data, kind: String, _ a: Data, _ b: Data) async throws -> Data {
        var d = Teisync_Client_V1_DeriveIdRequest.DirectSpaceOf()
        d.tenant = tenant
        d.kind = kind
        d.a = a
        d.b = b
        return try await derive(.directSpace(d))
    }

    /// The id of the one record for `key` in a collection of a space (settings rows, one-to-one chats): every
    /// device derives the same id, so concurrent creates merge into one record.
    public func recordID(space: Data, collection: String, key: Data) async throws -> Data {
        var r = Teisync_Client_V1_DeriveIdRequest.RecordOf()
        r.space = space
        r.collection = collection
        r.key = key
        return try await derive(.record(r))
    }

    private func derive(_ kind: Teisync_Client_V1_DeriveIdRequest.OneOf_Kind) async throws -> Data {
        var req = Teisync_Client_V1_DeriveIdRequest()
        req.kind = kind
        let reply: Teisync_Client_V1_DeriveIdReply = try await call(.deriveID, req)
        return reply.id
    }

    // MARK: Streams

    /// The sync status: the current one first, then each change (coalesced while the reader is busy). `.revoked`:
    /// this device was removed from its account. Sync stays off for good and the data stays: tell the person, and
    /// when the app chooses, `wipe()` and remove the account root key and the sign-in from the Keychain.
    public func status() throws -> TeisyncStream<SyncStatus> {
        try stream(.status, Teisync_Client_V1_StatusRequest()) { (item: Teisync_Client_V1_StatusItem) in item.status }
    }

    /// What changed, after every local write and every applied server batch.
    public func changes() throws -> TeisyncStream<ChangesItem> {
        try stream(.changes, Teisync_Client_V1_ChangesRequest()) { (item: ChangesItem) in item }
    }

    // MARK: Live reads

    /// A live list for a screen: a collection's records in a space (`list(space:collection:trash:)`) now, then again
    /// each time a change touches that collection there and the list is different. A reader that falls behind gets
    /// the newest list, not every one in between. Ending the iteration (or cancelling its task) stops it; closing the
    /// client ends it.
    public func observeList(
        space: Data, collection: String, trash: Bool = false
    ) -> AsyncThrowingStream<[Row], Error> {
        observing({ item in item.records.contains { $0.space == space && $0.collection == collection } }) {
            try await self.list(space: space, collection: collection, trash: trash)
        }
    }

    /// A live record for a detail screen: `get(space:collection:id:)` now, then again each time a change touches
    /// that record and it is different (nil once it is gone; a deleted record is still returned, see `hasDeleted`).
    /// Ends as `observeList(space:collection:trash:)` does.
    public func observeRecord(space: Data, collection: String, id: Data) -> AsyncThrowingStream<Row?, Error> {
        observing({ item in
            item.records.contains { $0.space == space && $0.collection == collection && $0.ids.contains(id) }
        }) {
            try await self.get(space: space, collection: collection, id: id)
        }
    }

    /// A live query: `query(_:_:)` now, then again each time a change touches one of `collections` (table or kv,
    /// by name, in any space) and the rows are different. Name every collection the SQL reads: the SQL itself is not
    /// parsed. Ends as `observeList(space:collection:trash:)` does.
    public func observeQuery(
        _ sql: String, _ args: [Value] = [], collections: Set<String>
    ) -> AsyncThrowingStream<[[Value]], Error> {
        observe(collections: collections) { try await self.query(sql, args) }
    }

    /// Any read made live: `read` now, then again each time a change touches one of `collections` (table or kv, by
    /// name; only in `space` when given) and its result is different. For reads the other `observe` methods don't
    /// cover, such as several reads combined into one view model. Ends as `observeList(space:collection:trash:)` does.
    public func observe<T: Equatable & Sendable>(
        collections: Set<String>, space: Data? = nil, _ read: @escaping @Sendable () async throws -> T
    ) -> AsyncThrowingStream<T, Error> {
        observing({ item in
            let named = { (t: Teisync_Client_V1_Touched) in
                collections.contains(t.collection) && (space == nil || t.space == space)
            }
            return item.records.contains(where: named) || item.kv.contains(where: named)
        }, read)
    }

    /// Where sync stands (`syncInfo()`) now, then again each time it is different: read again when the status
    /// changes and when what waits to reach the server moves (a write, the server taking or refusing a change, an
    /// upload finishing). For an offline badge or a settings screen. Ends as `observeList(space:collection:trash:)`
    /// does.
    public func observeSyncInfo() -> AsyncThrowingStream<SyncInfo, Error> {
        observing({ item in item.outbox }, onStatus: true) { try await self.syncInfo() }
    }

    /// A record's open conflicts (`conflicts(space:collection:id:)`) now, then again each time a change touches that
    /// record and they are different, for a "pick one" view. Ends as `observeList(space:collection:trash:)` does.
    public func observeConflicts(space: Data, collection: String, id: Data) -> AsyncThrowingStream<[Conflict], Error> {
        observing({ item in
            item.records.contains { $0.space == space && $0.collection == collection && $0.ids.contains(id) }
        }) {
            try await self.conflicts(space: space, collection: collection, id: id)
        }
    }

    /// Reads now, then after each change `touches` matches (or after the change stream lagged), and with `onStatus`
    /// after each status, yielding only new results. The streams open before the first read, so a write between the
    /// two is not missed, and what arrives during a read is coalesced into one more read.
    private func observing<T: Equatable & Sendable>(
        _ touches: @escaping @Sendable (ChangesItem) -> Bool, onStatus: Bool = false,
        _ read: @escaping @Sendable () async throws -> T
    ) -> AsyncThrowingStream<T, Error> {
        AsyncThrowingStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
            let changes: TeisyncStream<ChangesItem>
            let statuses: TeisyncStream<SyncStatus>?
            do {
                changes = try self.changes()
                statuses = onStatus ? try self.status() : nil
            } catch {
                continuation.finish(throwing: error)
                return
            }
            // Holds at most one pending "read again", however many changes arrive meanwhile.
            let (dirty, mark) = AsyncThrowingStream<Void, Error>.makeStream(bufferingPolicy: .bufferingNewest(1))
            let watcher = Task {
                do {
                    for try await item in changes where item.lagged || touches(item) {
                        mark.yield()
                    }
                    mark.finish()
                } catch {
                    mark.finish(throwing: error)
                }
            }
            let statusWatcher = statuses.map { statuses in
                Task {
                    // Ends with the client, as the changes stream does; that one finishes the reads.
                    for try await _ in statuses {
                        mark.yield()
                    }
                }
            }
            let reader = Task {
                do {
                    var last = try await read()
                    continuation.yield(last)
                    for try await _ in dirty {
                        let now = try await read()
                        if now != last {
                            last = now
                            continuation.yield(now)
                        }
                    }
                    continuation.finish()
                } catch {
                    // The reader stopped iterating, or the client closed (also when a read was pending or under way
                    // then, which fails as closed): that ends it, as it ends the changes stream.
                    if error is CancellationError || self.isClosed {
                        continuation.finish()
                    } else {
                        continuation.finish(throwing: error)
                    }
                }
                watcher.cancel()
                statusWatcher?.cancel()
            }
            continuation.onTermination = { _ in
                reader.cancel()
                watcher.cancel()
                statusWatcher?.cancel()
            }
        }
    }

    /// Other devices' ephemeral messages as they arrive (a message without a value: that device left).
    public func ephemeral() throws -> TeisyncStream<EphemeralItem> {
        try stream(.ephemeral, Teisync_Client_V1_EphemeralRequest()) { (item: EphemeralItem) in item }
    }
}

// MARK: - Building values and ops

extension Teisync_Sync_V1_ValueMsg {
    /// Text.
    public static func text(_ s: String) -> Self { var v = Self(); v.textValue = s; return v }
    /// A 64-bit integer.
    public static func int(_ i: Int64) -> Self { var v = Self(); v.i64Value = i; return v }
    /// A 64-bit float.
    public static func double(_ d: Double) -> Self { var v = Self(); v.f64Value = d; return v }
    /// True or false.
    public static func bool(_ b: Bool) -> Self { var v = Self(); v.boolValue = b; return v }
    /// Raw bytes.
    public static func bytes(_ b: Data) -> Self { var v = Self(); v.bytesValue = b; return v }
    /// A 16-byte id.
    public static func uuid(_ id: Data) -> Self { var v = Self(); v.uuidValue = id; return v }
    /// An ordered list.
    public static func list(_ items: [Self]) -> Self {
        var l = Teisync_Sync_V1_ValueList()
        l.items = items
        var v = Self()
        v.listValue = l
        return v
    }
    /// A map with text keys.
    public static func map(_ entries: [String: Self]) -> Self {
        var m = Teisync_Sync_V1_ValueMap()
        m.entries = entries
        var v = Self()
        v.mapValue = m
        return v
    }
    /// No value.
    public static var null: Self { var v = Self(); v.nullValue = true; return v }
}

extension Teisync_Client_V1_MutationCall {
    /// The intent of a write (`task.finish@2`), for servers that re-run it.
    public init(_ name: String, version: UInt32, args: Value = .null) {
        self.init()
        self.name = name
        self.version = version
        self.args = args
    }
}

extension Teisync_Client_V1_WriteOp {
    private static func make(_ fill: (inout Self) -> Void) -> Self {
        var op = Self()
        fill(&op)
        return op
    }

    /// Creates a record (a new id unless `id` is given; the id comes back in `WriteReply.created`).
    public static func create(_ collection: String, id: Data = Data(), _ fields: [String: Value]) -> Self {
        var c = Create()
        c.collection = collection
        c.id = id
        c.fields = fields
        return make { $0.create = c }
    }

    /// The one record for `key` (a settings row, one metric per day): created with `fields` under its derived id
    /// (`recordID(space:collection:key:)`) unless this device holds it already, in which case it stays as it is.
    /// Its id comes back in `WriteReply.created` either way.
    public static func ensure(_ collection: String, key: Data, _ fields: [String: Value] = [:]) -> Self {
        var e = Ensure()
        e.collection = collection
        e.key = key
        e.fields = fields
        return make { $0.ensure = e }
    }

    /// Marks record `id` a duplicate of record `to` (design §4.3): reads of `id` answer with `to`, lists and searches
    /// leave `id` out, and references to it resolve to `to` (`resolve(space:collection:id:)`). `to` must be the
    /// smaller id; when several redirects name targets for one record, the smallest wins. `id`'s fields aren't
    /// merged: copy what should survive into `to` in the same write. A redirect isn't undone.
    public static func redirect(_ collection: String, id: Data, to: Data) -> Self {
        var r = Redirect()
        r.collection = collection
        r.id = id
        r.to = to
        return make { $0.redirect = r }
    }

    /// Writes a field.
    public static func set(_ collection: String, id: Data, _ field: String, _ value: Value) -> Self {
        make { $0.set = setMessage(collection, id, field, value) }
    }

    /// Picks the value of a review field.
    public static func resolve(_ collection: String, id: Data, _ field: String, _ value: Value) -> Self {
        make { $0.resolve = setMessage(collection, id, field, value) }
    }

    /// Resets a resettable `max` or `min` field (`resettable = true`) to `value`: it beats every value written
    /// before it, larger or not (a season's best starting over). Sets after it merge as `max` (`min`) again.
    public static func reset(_ collection: String, id: Data, _ field: String, _ value: Value) -> Self {
        make { $0.reset = setMessage(collection, id, field, value) }
    }

    private static func setMessage(_ collection: String, _ id: Data, _ field: String, _ value: Value) -> Set {
        var s = Set()
        s.collection = collection
        s.id = id
        s.field = field
        s.value = value
        return s
    }

    /// Adds `delta` (may be negative) to a counter field.
    public static func add(_ collection: String, id: Data, _ field: String, _ delta: Int64) -> Self {
        var a = Add()
        a.collection = collection
        a.id = id
        a.field = field
        a.delta = delta
        return make { $0.add = a }
    }

    /// Adds an element to a set field.
    public static func setAdd(_ collection: String, id: Data, _ field: String, _ elem: Value) -> Self {
        make { $0.setAdd = setElem(collection, id, field, elem) }
    }

    /// Removes an element from a set field.
    public static func setRemove(_ collection: String, id: Data, _ field: String, _ elem: Value) -> Self {
        make { $0.setRemove = setElem(collection, id, field, elem) }
    }

    private static func setElem(_ collection: String, _ id: Data, _ field: String, _ elem: Value) -> SetElem {
        var e = SetElem()
        e.collection = collection
        e.id = id
        e.field = field
        e.elem = elem
        return e
    }

    /// Puts `key` in a map field.
    public static func put(_ collection: String, id: Data, _ field: String, key: String, _ value: Value) -> Self {
        var p = Put()
        p.collection = collection
        p.id = id
        p.field = field
        p.key = key
        p.value = value
        return make { $0.put = p }
    }

    /// Deletes `key` from a map field.
    public static func del(_ collection: String, id: Data, _ field: String, key: String) -> Self {
        var d = Del()
        d.collection = collection
        d.id = id
        d.field = field
        d.key = key
        return make { $0.del = d }
    }

    /// Adds `delta` (may be negative) to `key` of a `map<counter>` field: each key is a counter.
    public static func mapAdd(_ collection: String, id: Data, _ field: String, key: String, _ delta: Int64) -> Self {
        var a = MapAdd()
        a.collection = collection
        a.id = id
        a.field = field
        a.key = key
        a.delta = delta
        return make { $0.mapAdd = a }
    }

    /// Adds an element to `key` of a `map<set>` field: each key is a set.
    public static func mapSetAdd(_ collection: String, id: Data, _ field: String, key: String, _ elem: Value) -> Self {
        make { $0.mapSetAdd = mapSetElem(collection, id, field, key, elem) }
    }

    /// Removes an element from `key` of a `map<set>` field (the adds this device has seen).
    public static func mapSetRemove(
        _ collection: String, id: Data, _ field: String, key: String, _ elem: Value
    ) -> Self {
        make { $0.mapSetRemove = mapSetElem(collection, id, field, key, elem) }
    }

    private static func mapSetElem(
        _ collection: String, _ id: Data, _ field: String, _ key: String, _ elem: Value
    ) -> MapSetElem {
        var e = MapSetElem()
        e.collection = collection
        e.id = id
        e.field = field
        e.key = key
        e.elem = elem
        return e
    }

    /// Moves a record to Trash.
    public static func delete(_ collection: String, id: Data) -> Self {
        make { $0.delete = recordRef(collection, id) }
    }

    /// Brings a record back from Trash.
    public static func restore(_ collection: String, id: Data) -> Self {
        make { $0.restore = recordRef(collection, id) }
    }

    private static func recordRef(_ collection: String, _ id: Data) -> RecordRef {
        var r = RecordRef()
        r.collection = collection
        r.id = id
        return r
    }

    /// Puts an entry in a kv collection, expiring at `expiresAtMs` (Unix ms) if given.
    public static func kvPut(_ collection: String, key: Data, _ value: Value, expiresAtMs: UInt64? = nil) -> Self {
        var k = KvPut()
        k.collection = collection
        k.key = key
        k.value = value
        if let expiresAtMs { k.expiresAtMs = expiresAtMs }
        return make { $0.kvPut = k }
    }

    /// Deletes an entry from a kv collection.
    public static func kvDel(_ collection: String, key: Data) -> Self {
        var k = KvDel()
        k.collection = collection
        k.key = key
        return make { $0.kvDel = k }
    }

    /// Writes one chunk of an append collection (its id comes back in `WriteReply.created`).
    public static func append(_ collection: String, _ items: [Value]) -> Self {
        var a = Append()
        a.collection = collection
        a.items = items
        return make { $0.append = a }
    }
}
