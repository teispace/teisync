// The Kotlin runtime over the teisync C ABI (through the JNI shim, crates/jni): suspend calls, Flows with
// credit-based backpressure, cancellation and errors. Request and reply types are generated from teisync.client.v1
// (com.teispace.teisync.proto, scripts/gen.sh).
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import com.google.protobuf.MessageLite
import com.teispace.teisync.proto.client.v1.GetReply
import com.teispace.teisync.proto.client.v1.KvGetReply
import com.teispace.teisync.proto.client.v1.ListReply
import com.teispace.teisync.proto.client.v1.Method
import com.teispace.teisync.proto.client.v1.OpenReply
import com.teispace.teisync.proto.client.v1.QueryReply
import com.teispace.teisync.proto.client.v1.StatusItem
import com.teispace.teisync.proto.client.v1.changesRequest
import com.teispace.teisync.proto.client.v1.getRequest
import com.teispace.teisync.proto.client.v1.kvGetRequest
import com.teispace.teisync.proto.client.v1.listRequest
import com.teispace.teisync.proto.client.v1.openRequest
import com.teispace.teisync.proto.client.v1.queryRequest
import com.teispace.teisync.proto.client.v1.setTokenRequest
import com.teispace.teisync.proto.client.v1.startRequest
import com.teispace.teisync.proto.client.v1.statusRequest
import com.teispace.teisync.proto.client.v1.stopRequest
import com.teispace.teisync.proto.client.v1.writeRequest
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.suspendCancellableCoroutine
import com.teispace.teisync.proto.client.v1.Error as ErrorMessage
import com.teispace.teisync.proto.client.v1.SchemaFormat as SchemaFormatMessage

public typealias SyncStatus = com.teispace.teisync.proto.client.v1.SyncStatus
public typealias ErrorCode = com.teispace.teisync.proto.client.v1.ErrorCode
public typealias Row = com.teispace.teisync.proto.client.v1.Row
public typealias WriteOp = com.teispace.teisync.proto.client.v1.WriteOp
public typealias WriteReply = com.teispace.teisync.proto.client.v1.WriteReply
public typealias MutationCall = com.teispace.teisync.proto.client.v1.MutationCall
public typealias ChangesItem = com.teispace.teisync.proto.client.v1.ChangesItem
public typealias Value = com.teispace.teisync.proto.sync.v1.ValueMsg

/** A failed call: a stable [code] and a developer-facing [detail] (for logs, not for people). */
public class TeisyncException(public val code: ErrorCode, public val detail: String) :
    Exception("teisync $code: $detail")

/** How the schema text is written. */
public enum class SchemaFormat { TOML, JSON }

/** The error in an `ERROR` reply, or an `INTERNAL` one when it doesn't decode. */
private fun decodeError(data: ByteArray): TeisyncException =
    try {
        val e = ErrorMessage.parseFrom(data)
        TeisyncException(e.code, e.message)
    } catch (_: InvalidProtocolBufferException) {
        TeisyncException(ErrorCode.ERROR_CODE_INTERNAL, "undecodable error")
    }

/** What the engine reports when it cancels a call or stream itself (the client closed). */
private fun engineCancelled(): CancellationException = CancellationException("teisync: cancelled by the engine")

/**
 * A local database that syncs, run by the teisync engine. Calls are `suspend` functions; [status] and [changes] are
 * [Flow]s. Thread-safe. Opens in the constructor (`path` null keeps it in memory; `serverUrl` null stays local).
 * Close it with [close]: calls and streams in flight then end with a [CancellationException].
 *
 * Cancelling the coroutine of a call cancels the call in the engine. Each collection of a Flow opens its own
 * engine stream, asks for one item at a time (one credit per item the collector takes), and cancels the stream
 * when the collector stops.
 */
public class TeisyncClient(
    schema: String,
    format: SchemaFormat = SchemaFormat.TOML,
    path: String? = null,
    token: String = "",
    build: String = "",
    serverUrl: String? = null,
) : AutoCloseable {
    /** Readers are native calls on the handle; [close] takes the write side so it never frees it under them. */
    private val lock = ReentrantReadWriteLock()
    private var handle: Long = 0

    /** This device's id (16 bytes). */
    public val deviceId: ByteString

    init {
        val abi = NativeBridge.abiVersion()
        if (abi != NativeBridge.ABI_VERSION) {
            throw TeisyncException(
                ErrorCode.ERROR_CODE_UNSUPPORTED,
                "engine ABI $abi, expected ${NativeBridge.ABI_VERSION}",
            )
        }
        val request = openRequest {
            this.schema = schema
            schemaFormat = if (format == SchemaFormat.JSON) SchemaFormatMessage.SCHEMA_FORMAT_JSON else SchemaFormatMessage.SCHEMA_FORMAT_TOML
            this.path = path.orEmpty()
            this.token = token
            this.build = build
            this.serverUrl = serverUrl.orEmpty()
        }
        val out = LongArray(1)
        val reply = NativeBridge.open(request.toByteArray(), out)
        if (out[0] == 0L) throw decodeError(reply)
        handle = out[0]
        deviceId = try {
            OpenReply.parseFrom(reply).deviceId
        } catch (_: InvalidProtocolBufferException) {
            ByteString.EMPTY
        }
    }

    public companion object {
        /** The engine library's version. */
        @JvmStatic
        public val version: String
            get() = NativeBridge.version()
    }

    /** Closes the engine; calls and streams in flight end with a [CancellationException]. Idempotent. */
    override fun close() {
        // Waits for native calls in flight, then hides the handle; the engine closes outside the lock so its last
        // callbacks never wait on it.
        val h = lock.write {
            val h = handle
            handle = 0
            h
        }
        if (h != 0L) NativeBridge.close(h)
    }

    /** Runs [block] with the live handle, or throws when the client is closed. */
    private inline fun <T> live(block: (Long) -> T): T =
        lock.read {
            val h = handle
            if (h == 0L) throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "the client is closed")
            block(h)
        }

    /** Runs [block] with the live handle; does nothing when the client is closed. */
    private inline fun ifOpen(block: (Long) -> Unit) {
        lock.read {
            val h = handle
            if (h != 0L) block(h)
        }
    }

    private fun cancel(id: Long) = ifOpen { NativeBridge.cancel(it, id) }

    /** Runs one unary method and returns the encoded reply. */
    internal suspend fun call(method: Method, request: MessageLite): ByteArray {
        val body = request.toByteArray()
        return suspendCancellableCoroutine { cont ->
            val id = live { h ->
                NativeBridge.call(h, method.number, body) { status, data ->
                    when (status) {
                        Status.OK -> cont.resume(data)
                        Status.ERROR -> cont.resumeWithException(decodeError(data))
                        else -> cont.resumeWithException(engineCancelled())
                    }
                }
            }
            if (id == 0L) {
                cont.resumeWithException(TeisyncException(ErrorCode.ERROR_CODE_INTERNAL, "the call could not start"))
            } else {
                cont.invokeOnCancellation { cancel(id) }
            }
        }
    }

    /** A stream: one engine stream per collection, one credit per item, cancelled when collection stops. */
    internal fun <T> stream(method: Method, request: MessageLite, decode: (ByteArray) -> T): Flow<T> = flow {
        val body = request.toByteArray()
        // Holds at most one item (one credit at a time) and the last status.
        val events = Channel<Pair<Int, ByteArray>>(Channel.UNLIMITED)
        val id = live { h -> NativeBridge.streamOpen(h, method.number, body) { s, d -> events.trySend(s to d) } }
        if (id == 0L) throw TeisyncException(ErrorCode.ERROR_CODE_INTERNAL, "the stream could not open")
        try {
            while (true) {
                ifOpen { NativeBridge.streamCredit(it, id, 1) }
                val (status, data) = events.receive()
                when (status) {
                    Status.ITEM -> emit(decode(data))
                    Status.END -> break
                    Status.ERROR -> throw decodeError(data)
                    else -> throw engineCancelled()
                }
            }
        } finally {
            // A no-op when the stream already ended.
            cancel(id)
        }
    }

    // Methods

    /** Starts syncing. */
    public suspend fun start() {
        call(Method.METHOD_START, startRequest {})
    }

    /** Stops syncing; local reads and writes keep working. */
    public suspend fun stop() {
        call(Method.METHOD_STOP, stopRequest {})
    }

    /** Replaces the sign-in token (used from the next handshake). */
    public suspend fun setToken(token: String) {
        call(Method.METHOD_SET_TOKEN, setTokenRequest { this.token = token })
    }

    /** Writes [ops] in one local transaction, with an optional [mutation] intent; the change syncs in the background. */
    public suspend fun write(space: ByteString, ops: List<WriteOp>, mutation: MutationCall? = null): WriteReply {
        val request = writeRequest {
            this.space = space
            this.ops += ops
            if (mutation != null) this.mutation = mutation
        }
        return WriteReply.parseFrom(call(Method.METHOD_WRITE, request))
    }

    /** A record (also when in Trash), or null. */
    public suspend fun get(space: ByteString, collection: String, id: ByteString): Row? {
        val request = getRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        val reply = GetReply.parseFrom(call(Method.METHOD_GET, request))
        return if (reply.hasRow()) reply.row else null
    }

    /** A collection's records in a space, oldest first; [trash] lists deleted ones instead. */
    public suspend fun list(space: ByteString, collection: String, trash: Boolean = false): List<Row> {
        val request = listRequest {
            this.space = space
            this.collection = collection
            this.trash = trash
        }
        return ListReply.parseFrom(call(Method.METHOD_LIST, request)).rowsList
    }

    /** A kv entry's value, or null. */
    public suspend fun kvGet(space: ByteString, collection: String, key: ByteString): Value? {
        val request = kvGetRequest {
            this.space = space
            this.collection = collection
            this.key = key
        }
        val reply = KvGetReply.parseFrom(call(Method.METHOD_KV_GET, request))
        return if (reply.hasValue()) reply.value else null
    }

    /** Runs read-only SQL over the typed tables (`c_<collection>`); one list of values per result row. */
    public suspend fun query(sql: String, args: List<Value> = emptyList()): List<List<Value>> {
        val request = queryRequest {
            this.sql = sql
            this.args += args
        }
        return QueryReply.parseFrom(call(Method.METHOD_QUERY, request)).rowsList.map { it.valuesList }
    }

    /** The sync status: the current one first, then each change (coalesced while the collector is busy). */
    public fun status(): Flow<SyncStatus> =
        stream(Method.METHOD_STATUS, statusRequest {}) { StatusItem.parseFrom(it).status }

    /** What changed, after every local write and every applied server batch. */
    public fun changes(): Flow<ChangesItem> =
        stream(Method.METHOD_CHANGES, changesRequest {}) { ChangesItem.parseFrom(it) }
}
