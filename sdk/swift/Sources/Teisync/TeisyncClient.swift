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
public typealias ChangesItem = Teisync_Client_V1_ChangesItem
public typealias Value = Teisync_Sync_V1_ValueMsg

/// A failed call: a stable code and a developer-facing message.
public struct TeisyncError: Error, Sendable, CustomStringConvertible {
    /// What the caller can do about it.
    public let code: ErrorCode
    /// For logs; not for people.
    public let message: String

    public var description: String { "teisync \(code): \(message)" }

    init(_ e: Teisync_Client_V1_Error) {
        code = e.code
        message = e.message
    }

    init(_ code: ErrorCode, _ message: String) {
        self.code = code
        self.message = message
    }
}

/// How the schema text is written.
public enum SchemaFormat: Sendable {
    case toml, json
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
        let e = (try? Teisync_Client_V1_Error(serializedBytes: bytes(data, len)))
            .map(TeisyncError.init) ?? TeisyncError(.internal, "undecodable error")
        box.continuation.resume(throwing: e)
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
            let e = (try? Teisync_Client_V1_Error(serializedBytes: data))
                .map(TeisyncError.init) ?? TeisyncError(.internal, "undecodable error")
            end = .failure(e)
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

    /// Opens a database. `path` nil keeps it in memory; `serverURL` nil stays local.
    public init(
        schema: String,
        format: SchemaFormat = .toml,
        path: String? = nil,
        token: String = "",
        build: String = "",
        serverURL: String? = nil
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

    /// Writes `ops` in one local transaction; the change syncs in the background.
    @discardableResult
    public func write(space: Data, _ ops: [WriteOp]) async throws -> WriteReply {
        var req = Teisync_Client_V1_WriteRequest()
        req.space = space
        req.ops = ops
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

    /// The sync status: the current one first, then each change (coalesced while the reader is busy).
    public func status() throws -> TeisyncStream<SyncStatus> {
        try stream(.status, Teisync_Client_V1_StatusRequest()) { (item: Teisync_Client_V1_StatusItem) in item.status }
    }

    /// What changed, after every local write and every applied server batch.
    public func changes() throws -> TeisyncStream<ChangesItem> {
        try stream(.changes, Teisync_Client_V1_ChangesRequest()) { (item: ChangesItem) in item }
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
    /// No value.
    public static var null: Self { var v = Self(); v.nullValue = true; return v }
}

extension Teisync_Client_V1_WriteOp {
    /// Creates a record (a new id unless `id` is given; the id comes back in `WriteReply.created`).
    public static func create(_ collection: String, id: Data = Data(), _ fields: [String: Value]) -> Self {
        var c = Teisync_Client_V1_WriteOp.Create()
        c.collection = collection
        c.id = id
        c.fields = fields
        var op = Self()
        op.create = c
        return op
    }

    /// Writes a field.
    public static func set(_ collection: String, id: Data, _ field: String, _ value: Value) -> Self {
        var s = Teisync_Client_V1_WriteOp.Set()
        s.collection = collection
        s.id = id
        s.field = field
        s.value = value
        var op = Self()
        op.set = s
        return op
    }

    /// Moves a record to Trash.
    public static func delete(_ collection: String, id: Data) -> Self {
        var r = Teisync_Client_V1_WriteOp.RecordRef()
        r.collection = collection
        r.id = id
        var op = Self()
        op.delete = r
        return op
    }
}
