// The Kotlin runtime over the teisync C ABI (through the JNI shim, crates/jni): suspend calls, Flows with
// credit-based backpressure, cancellation and errors. Request and reply types are generated from teisync.client.v1
// (com.teispace.teisync.proto, scripts/gen.sh).
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import com.google.protobuf.MessageLite
import com.teispace.teisync.proto.client.v1.AccountCardReply
import com.teispace.teisync.proto.client.v1.AttachReply
import com.teispace.teisync.proto.client.v1.CreatePrivateSpaceReply
import com.teispace.teisync.proto.client.v1.DeriveIdReply
import com.teispace.teisync.proto.client.v1.DeriveIdRequestKt
import com.teispace.teisync.proto.client.v1.FetchReply
import com.teispace.teisync.proto.client.v1.GetReply
import com.teispace.teisync.proto.client.v1.HasKeyReply
import com.teispace.teisync.proto.client.v1.KvEntriesReply
import com.teispace.teisync.proto.client.v1.KvGetReply
import com.teispace.teisync.proto.client.v1.ListReply
import com.teispace.teisync.proto.client.v1.MembersReply
import com.teispace.teisync.proto.client.v1.Method
import com.teispace.teisync.proto.client.v1.OpenReply
import com.teispace.teisync.proto.client.v1.QueryReply
import com.teispace.teisync.proto.client.v1.StatusItem
import com.teispace.teisync.proto.client.v1.SubscribeReply
import com.teispace.teisync.proto.client.v1.UploadStateReply
import com.teispace.teisync.proto.client.v1.WindowReply
import com.teispace.teisync.proto.client.v1.accountCardRequest
import com.teispace.teisync.proto.client.v1.addMemberRequest
import com.teispace.teisync.proto.client.v1.attachRequest
import com.teispace.teisync.proto.client.v1.changesRequest
import com.teispace.teisync.proto.client.v1.createPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.deriveIdRequest
import com.teispace.teisync.proto.client.v1.fetchRequest
import com.teispace.teisync.proto.client.v1.filesConfig
import com.teispace.teisync.proto.client.v1.getRequest
import com.teispace.teisync.proto.client.v1.hasKeyRequest
import com.teispace.teisync.proto.client.v1.kvEntriesRequest
import com.teispace.teisync.proto.client.v1.kvGetRequest
import com.teispace.teisync.proto.client.v1.listRequest
import com.teispace.teisync.proto.client.v1.membersRequest
import com.teispace.teisync.proto.client.v1.openRequest
import com.teispace.teisync.proto.client.v1.queryRequest
import com.teispace.teisync.proto.client.v1.refreshRequest
import com.teispace.teisync.proto.client.v1.removeMemberRequest
import com.teispace.teisync.proto.client.v1.setTokenRequest
import com.teispace.teisync.proto.client.v1.startPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.startRequest
import com.teispace.teisync.proto.client.v1.statusRequest
import com.teispace.teisync.proto.client.v1.stopRequest
import com.teispace.teisync.proto.client.v1.subscribeRequest
import com.teispace.teisync.proto.client.v1.unsubscribeRequest
import com.teispace.teisync.proto.client.v1.uploadStateRequest
import com.teispace.teisync.proto.client.v1.windowRequest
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
public typealias Window = com.teispace.teisync.proto.client.v1.Window
public typealias KvEntry = com.teispace.teisync.proto.client.v1.KvEntry
public typealias FileMode = com.teispace.teisync.proto.client.v1.FileMode
public typealias UploadState = com.teispace.teisync.proto.client.v1.UploadState
public typealias UploadPhase = com.teispace.teisync.proto.client.v1.UploadPhase
public typealias Role = com.teispace.teisync.proto.client.v1.Role
public typealias Member = com.teispace.teisync.proto.client.v1.Member

/** An account's card: [card] (encoded, to add the account to a space) and its [identity] key (to remove it). */
public typealias AccountCard = AccountCardReply

/** A failed call: a stable [code] and a developer-facing [detail] (for logs, not for people). */
public class TeisyncException(public val code: ErrorCode, public val detail: String) :
    Exception("teisync $code: $detail")

/** How the schema text is written. */
public enum class SchemaFormat { TOML, JSON }

/**
 * Turns on files: a local [directory] for staged uploads and the download cache, and the files API's base [url]
 * (`https://sync.example.com`; null for the client's `apiUrl`).
 */
public data class FilesConfig(val directory: String, val url: String? = null)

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
 * [Flow]s. Thread-safe. Opens in the constructor: `path` null keeps it in memory; `serverUrl` (the sync endpoint,
 * `wss://…/v1/sync`) null stays local. `apiUrl` is the server's base URL for its HTTP API
 * (`https://sync.example.com`), needed by private spaces and, unless `files.url` is set, files. `files` turns files
 * on. `accountRoot` (32 bytes) turns private spaces on: keep it in the Android Keystore and pass it at every open;
 * the engine keeps it in memory only.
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
    apiUrl: String? = null,
    files: FilesConfig? = null,
    accountRoot: ByteString? = null,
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
            this.apiUrl = apiUrl.orEmpty()
            if (files != null) {
                this.files = filesConfig {
                    url = files.url.orEmpty()
                    dir = files.directory
                }
            }
            this.accountRoot = accountRoot ?: ByteString.EMPTY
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

    /** Every live entry of a kv collection in a space, in key order. */
    public suspend fun kvEntries(space: ByteString, collection: String): List<KvEntry> {
        val request = kvEntriesRequest {
            this.space = space
            this.collection = collection
        }
        return KvEntriesReply.parseFrom(call(Method.METHOD_KV_ENTRIES, request)).entriesList
    }

    // Windows

    /**
     * Subscribes to a server stream, such as a ranked feed or a post's comments. The window is kept on this device
     * and read with [window], offline too; [changes] tells when it changes. The same stream and params give the same
     * id.
     */
    public suspend fun subscribe(stream: String, params: Map<String, Value> = emptyMap()): Long {
        val request = subscribeRequest {
            this.stream = stream
            this.params.putAll(params)
        }
        return SubscribeReply.parseFrom(call(Method.METHOD_SUBSCRIBE, request)).id
    }

    /** Asks the server for a subscription's window again (pull to refresh). */
    public suspend fun refresh(subscription: Long) {
        call(Method.METHOD_REFRESH, refreshRequest { id = subscription })
    }

    /** Ends a subscription. */
    public suspend fun unsubscribe(subscription: Long) {
        call(Method.METHOD_UNSUBSCRIBE, unsubscribeRequest { id = subscription })
    }

    /** A subscription's window as this device has it (records in order, when loaded, any error), or null. */
    public suspend fun window(subscription: Long): Window? {
        val reply = WindowReply.parseFrom(call(Method.METHOD_WINDOW, windowRequest { id = subscription }))
        return if (reply.hasWindow()) reply.window else null
    }

    // Files

    /**
     * Attaches a file: returns the value for a `blob` field and uploads the bytes in the background (staged on this
     * device until then). Write the value in the same space. Needs `files` at open.
     */
    public suspend fun attach(
        space: ByteString,
        data: ByteString,
        mediaType: String,
        mode: FileMode = FileMode.FILE_MODE_SEALED,
        name: String? = null,
    ): Value {
        val request = attachRequest {
            this.space = space
            this.data = data
            this.mode = mode
            this.mediaType = mediaType
            if (name != null) this.name = name
        }
        return AttachReply.parseFrom(call(Method.METHOD_ATTACH, request)).value
    }

    /** A file's bytes (a `blob` field's value): inline, staged or cached on this device, or downloaded and checked. */
    public suspend fun fetch(value: Value): ByteString =
        FetchReply.parseFrom(call(Method.METHOD_FETCH, fetchRequest { this.value = value })).data

    /** Where this device's upload of a file stands, or null when it wasn't uploaded from here. */
    public suspend fun uploadState(value: Value): UploadState? {
        val reply = UploadStateReply.parseFrom(call(Method.METHOD_UPLOAD_STATE, uploadStateRequest { this.value = value }))
        return if (reply.hasState()) reply.state else null
    }

    // Private spaces

    /**
     * An account's card: this account's own when [account] is null, else the one the server holds for [account]
     * (checked). Share your own (a link, a QR code) so others can add you with [addMember].
     */
    public suspend fun accountCard(account: ByteString? = null): AccountCard =
        AccountCardReply.parseFrom(call(Method.METHOD_ACCOUNT_CARD, accountCardRequest { this.account = account ?: ByteString.EMPTY }))

    /** The members of a private space and their roles, from its membership log on this device. */
    public suspend fun members(space: ByteString): List<Member> =
        MembersReply.parseFrom(call(Method.METHOD_MEMBERS, membersRequest { this.space = space })).membersList

    /** Whether this device holds a key for [space] (it can read and write it). */
    public suspend fun hasKey(space: ByteString): Boolean =
        HasKeyReply.parseFrom(call(Method.METHOD_HAS_KEY, hasKeyRequest { this.space = space })).hasKey

    /**
     * Creates an end-to-end encrypted space of the app-defined [kind], with this account as its only member and
     * admin, and returns its id. Needs the network.
     */
    public suspend fun createPrivateSpace(kind: String): ByteString =
        CreatePrivateSpaceReply.parseFrom(call(Method.METHOD_CREATE_PRIVATE_SPACE, createPrivateSpaceRequest { this.kind = kind })).space

    /** Starts the key log of a private space the app's backend created with this account as an admin member. */
    public suspend fun startPrivateSpace(space: ByteString) {
        call(Method.METHOD_START_PRIVATE_SPACE, startPrivateSpaceRequest { this.space = space })
    }

    /**
     * Adds an account to [space] with [role], by its [card] or its [account] id (exactly one), and gives it every key
     * this device holds for the space. Only an admin can. Fails with `ERROR_CODE_CONFLICT` when another admin changed
     * the members first.
     */
    public suspend fun addMember(space: ByteString, role: Role, card: ByteString? = null, account: ByteString? = null) {
        require((card == null) != (account == null)) { "pass a card or an account" }
        val request = addMemberRequest {
            this.space = space
            this.role = role
            if (card != null) this.card = card else if (account != null) this.account = account
        }
        call(Method.METHOD_ADD_MEMBER, request)
    }

    /**
     * Removes a member, by its [identity] key or its [account] id (exactly one), and moves the space to a new key
     * epoch that only the remaining members receive.
     */
    public suspend fun removeMember(space: ByteString, identity: ByteString? = null, account: ByteString? = null) {
        require((identity == null) != (account == null)) { "pass an identity or an account" }
        val request = removeMemberRequest {
            this.space = space
            if (identity != null) this.identity = identity else if (account != null) this.account = account
        }
        call(Method.METHOD_REMOVE_MEMBER, request)
    }

    // Derived ids

    /** The account id for [subject] at [issuer] in [tenant], as the server derives it. */
    public suspend fun accountId(tenant: ByteString, issuer: String, subject: String): ByteString =
        derive {
            account = DeriveIdRequestKt.accountOf {
                this.tenant = tenant
                this.issuer = issuer
                this.subject = subject
            }
        }

    /** An account's personal space: a device can write into it before it ever connects. */
    public suspend fun personalSpace(tenant: ByteString, account: ByteString): ByteString =
        derive {
            personalSpace = DeriveIdRequestKt.personalSpaceOf {
                this.tenant = tenant
                this.account = account
            }
        }

    /**
     * The id of the one record for [key] in a collection of a space (settings rows, one-to-one chats): every device
     * derives the same id, so concurrent creates merge into one record.
     */
    public suspend fun recordId(space: ByteString, collection: String, key: ByteString): ByteString =
        derive {
            record = DeriveIdRequestKt.recordOf {
                this.space = space
                this.collection = collection
                this.key = key
            }
        }

    private suspend fun derive(kind: DeriveIdRequestKt.Dsl.() -> Unit): ByteString =
        DeriveIdReply.parseFrom(call(Method.METHOD_DERIVE_ID, deriveIdRequest(kind))).id
}
