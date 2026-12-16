// The Kotlin runtime over the teisync C ABI (through the JNI shim, crates/jni): suspend calls, Flows with
// credit-based backpressure, cancellation and errors. Request and reply types are generated from teisync.client.v1
// (com.teispace.teisync.proto, scripts/gen.sh).
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import com.google.protobuf.MessageLite
import com.teispace.teisync.proto.client.v1.AccountCardReply
import com.teispace.teisync.proto.client.v1.AccountHasKeysReply
import com.teispace.teisync.proto.client.v1.AccountReply
import com.teispace.teisync.proto.client.v1.AppendSeriesReply
import com.teispace.teisync.proto.client.v1.AttachReply
import com.teispace.teisync.proto.client.v1.CopyToLocalReply
import com.teispace.teisync.proto.client.v1.CouldntSyncReply
import com.teispace.teisync.proto.client.v1.CreateInviteReply
import com.teispace.teisync.proto.client.v1.CreateLocalSpaceReply
import com.teispace.teisync.proto.client.v1.CreatePrivateSpaceReply
import com.teispace.teisync.proto.client.v1.DeriveIdReply
import com.teispace.teisync.proto.client.v1.DeriveIdRequestKt
import com.teispace.teisync.proto.client.v1.DevicesReply
import com.teispace.teisync.proto.client.v1.EphemeralItem
import com.teispace.teisync.proto.client.v1.ExportToReply
import com.teispace.teisync.proto.client.v1.FetchReply
import com.teispace.teisync.proto.client.v1.FileUsageReply
import com.teispace.teisync.proto.client.v1.FrankingCommitmentReply
import com.teispace.teisync.proto.client.v1.FrankingOpeningKeyReply
import com.teispace.teisync.proto.client.v1.FrankingReply
import com.teispace.teisync.proto.client.v1.GetReply
import com.teispace.teisync.proto.client.v1.HasKeyReply
import com.teispace.teisync.proto.client.v1.HistoryEntry
import com.teispace.teisync.proto.client.v1.HistoryReply
import com.teispace.teisync.proto.client.v1.ImportFromReply
import com.teispace.teisync.proto.client.v1.ImportLocalReply
import com.teispace.teisync.proto.client.v1.InvitationsReply
import com.teispace.teisync.proto.client.v1.InvitesReply
import com.teispace.teisync.proto.client.v1.KvEntriesReply
import com.teispace.teisync.proto.client.v1.KvGetReply
import com.teispace.teisync.proto.client.v1.LinkBeginReply
import com.teispace.teisync.proto.client.v1.LinkCodeReply
import com.teispace.teisync.proto.client.v1.LinkFinishReply
import com.teispace.teisync.proto.client.v1.LinkRequestReply
import com.teispace.teisync.proto.client.v1.LinkRequestsReply
import com.teispace.teisync.proto.client.v1.ListReply
import com.teispace.teisync.proto.client.v1.LocalSpace
import com.teispace.teisync.proto.client.v1.LocalSpacesReply
import com.teispace.teisync.proto.client.v1.MembersReply
import com.teispace.teisync.proto.client.v1.Method
import com.teispace.teisync.proto.client.v1.OpenReply
import com.teispace.teisync.proto.client.v1.PendingReply
import com.teispace.teisync.proto.client.v1.PresenceReply
import com.teispace.teisync.proto.client.v1.QuarantinedReply
import com.teispace.teisync.proto.client.v1.QueryReply
import com.teispace.teisync.proto.client.v1.ReadSeriesReply
import com.teispace.teisync.proto.client.v1.RecoverReply
import com.teispace.teisync.proto.client.v1.RecoveryCodeReply
import com.teispace.teisync.proto.client.v1.RedeemInviteReply
import com.teispace.teisync.proto.client.v1.SealForSpaceReply
import com.teispace.teisync.proto.client.v1.SpacesReply
import com.teispace.teisync.proto.client.v1.StatusItem
import com.teispace.teisync.proto.client.v1.SubscribeReply
import com.teispace.teisync.proto.client.v1.TrashReply
import com.teispace.teisync.proto.client.v1.TrashedRow
import com.teispace.teisync.proto.client.v1.UndoReply
import com.teispace.teisync.proto.client.v1.UnsyncedReply
import com.teispace.teisync.proto.client.v1.UploadStateReply
import com.teispace.teisync.proto.client.v1.WindowReply
import com.teispace.teisync.proto.client.v1.acceptRequest
import com.teispace.teisync.proto.client.v1.accountCardRequest
import com.teispace.teisync.proto.client.v1.accountHasKeysRequest
import com.teispace.teisync.proto.client.v1.accountRequest
import com.teispace.teisync.proto.client.v1.addMemberRequest
import com.teispace.teisync.proto.client.v1.appendSeriesRequest
import com.teispace.teisync.proto.client.v1.attachPathRequest
import com.teispace.teisync.proto.client.v1.attachRequest
import com.teispace.teisync.proto.client.v1.changesRequest
import com.teispace.teisync.proto.client.v1.copyToLocalRequest
import com.teispace.teisync.proto.client.v1.couldntSyncRequest
import com.teispace.teisync.proto.client.v1.createInviteRequest
import com.teispace.teisync.proto.client.v1.createLocalSpaceRequest
import com.teispace.teisync.proto.client.v1.createPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.declineRequest
import com.teispace.teisync.proto.client.v1.deleteLocalSpaceRequest
import com.teispace.teisync.proto.client.v1.deletePrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.deleteSeriesRequest
import com.teispace.teisync.proto.client.v1.deriveIdRequest
import com.teispace.teisync.proto.client.v1.discardPendingRequest
import com.teispace.teisync.proto.client.v1.devicesRequest
import com.teispace.teisync.proto.client.v1.ephemeralRequest
import com.teispace.teisync.proto.client.v1.exportToRequest
import com.teispace.teisync.proto.client.v1.fetchRequest
import com.teispace.teisync.proto.client.v1.fetchToPathRequest
import com.teispace.teisync.proto.client.v1.fileUsageRequest
import com.teispace.teisync.proto.client.v1.filesConfig
import com.teispace.teisync.proto.client.v1.flushRequest
import com.teispace.teisync.proto.client.v1.frankingCommitmentRequest
import com.teispace.teisync.proto.client.v1.frankingOpeningKeyRequest
import com.teispace.teisync.proto.client.v1.frankingRequest
import com.teispace.teisync.proto.client.v1.getRequest
import com.teispace.teisync.proto.client.v1.hasKeyRequest
import com.teispace.teisync.proto.client.v1.historyRequest
import com.teispace.teisync.proto.client.v1.importFromRequest
import com.teispace.teisync.proto.client.v1.importLocalRequest
import com.teispace.teisync.proto.client.v1.invitationsRequest
import com.teispace.teisync.proto.client.v1.invitesRequest
import com.teispace.teisync.proto.client.v1.inviteRequest
import com.teispace.teisync.proto.client.v1.kvEntriesRequest
import com.teispace.teisync.proto.client.v1.kvGetRequest
import com.teispace.teisync.proto.client.v1.leaveRequest
import com.teispace.teisync.proto.client.v1.linkApproveRequest
import com.teispace.teisync.proto.client.v1.linkBeginRequest
import com.teispace.teisync.proto.client.v1.linkCancelRequest
import com.teispace.teisync.proto.client.v1.linkCodeRequest
import com.teispace.teisync.proto.client.v1.linkDenyRequest
import com.teispace.teisync.proto.client.v1.linkFinishRequest
import com.teispace.teisync.proto.client.v1.linkRequestRequest
import com.teispace.teisync.proto.client.v1.linkRequestsRequest
import com.teispace.teisync.proto.client.v1.listRequest
import com.teispace.teisync.proto.client.v1.localSpacesRequest
import com.teispace.teisync.proto.client.v1.membersRequest
import com.teispace.teisync.proto.client.v1.newRecoveryCodeRequest
import com.teispace.teisync.proto.client.v1.openRequest
import com.teispace.teisync.proto.client.v1.openSealedRequest
import com.teispace.teisync.proto.client.v1.parseRecoveryCodeRequest
import com.teispace.teisync.proto.client.v1.pendingRequest
import com.teispace.teisync.proto.client.v1.presenceRequest
import com.teispace.teisync.proto.client.v1.quarantinedRequest
import com.teispace.teisync.proto.client.v1.readSeriesRequest
import com.teispace.teisync.proto.client.v1.queryRequest
import com.teispace.teisync.proto.client.v1.recoverRequest
import com.teispace.teisync.proto.client.v1.redeemInviteRequest
import com.teispace.teisync.proto.client.v1.refreshRequest
import com.teispace.teisync.proto.client.v1.releaseFileRequest
import com.teispace.teisync.proto.client.v1.removeMemberRequest
import com.teispace.teisync.proto.client.v1.revokeDeviceRequest
import com.teispace.teisync.proto.client.v1.revokeInviteRequest
import com.teispace.teisync.proto.client.v1.saveRecoveryRequest
import com.teispace.teisync.proto.client.v1.PasskeyPrfInputReply
import com.teispace.teisync.proto.client.v1.PasskeyRefReply
import com.teispace.teisync.proto.client.v1.PasskeyWrapsReply
import com.teispace.teisync.proto.client.v1.DeletePasskeyWrapReply
import com.teispace.teisync.proto.client.v1.passkeyPrfInputRequest
import com.teispace.teisync.proto.client.v1.passkeyRefRequest
import com.teispace.teisync.proto.client.v1.savePasskeyWrapRequest
import com.teispace.teisync.proto.client.v1.passkeyWrapsRequest
import com.teispace.teisync.proto.client.v1.deletePasskeyWrapRequest
import com.teispace.teisync.proto.client.v1.recoverWithPasskeyRequest
import com.teispace.teisync.proto.client.v1.sealForSpaceRequest
import com.teispace.teisync.proto.client.v1.sealPurpose
import com.teispace.teisync.proto.client.v1.sendRequest
import com.teispace.teisync.proto.client.v1.seriesPoints
import com.teispace.teisync.proto.client.v1.setRoleRequest
import com.teispace.teisync.proto.client.v1.setTokenRequest
import com.teispace.teisync.proto.client.v1.setTransferConditionsRequest
import com.teispace.teisync.proto.client.v1.setTransferPolicyRequest
import com.teispace.teisync.proto.client.v1.spacesRequest
import com.teispace.teisync.proto.client.v1.startPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.startRequest
import com.teispace.teisync.proto.client.v1.statusRequest
import com.teispace.teisync.proto.client.v1.stopRequest
import com.teispace.teisync.proto.client.v1.subscribeRequest
import com.teispace.teisync.proto.client.v1.trashRequest
import com.teispace.teisync.proto.client.v1.undoRequest
import com.teispace.teisync.proto.client.v1.unsubscribeRequest
import com.teispace.teisync.proto.client.v1.unsyncedRequest
import com.teispace.teisync.proto.client.v1.uploadStateRequest
import com.teispace.teisync.proto.client.v1.windowRequest
import com.teispace.teisync.proto.client.v1.wipeKeepingLocalRequest
import com.teispace.teisync.proto.client.v1.wipeRequest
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
public typealias Ephemeral = com.teispace.teisync.proto.client.v1.Ephemeral
public typealias SpaceGrant = com.teispace.teisync.proto.client.v1.SpaceGrant
public typealias SpaceMode = com.teispace.teisync.proto.client.v1.SpaceMode
public typealias SpaceStatus = com.teispace.teisync.proto.client.v1.SpaceStatus
public typealias Invitation = com.teispace.teisync.proto.client.v1.Invitation

/** An invite code an admin made: `code` to pass on, `id` to list or revoke it, `expiresMs`. */
public typealias CreatedInvite = CreateInviteReply

/** An open invitation by code. */
public typealias OpenInvite = com.teispace.teisync.proto.client.v1.OpenInvite

/** What a redeemed invite code offers: `space`, `role`, `history`. */
public typealias RedeemedInvite = RedeemInviteReply
public typealias LocalChange = com.teispace.teisync.proto.client.v1.LocalChange
public typealias CouldntSync = com.teispace.teisync.proto.client.v1.CouldntSync
public typealias Quarantined = com.teispace.teisync.proto.client.v1.Quarantined
/** An open request to link a new device to this account. */
public typealias PendingLink = com.teispace.teisync.proto.client.v1.PendingLink
/** One of this account's devices (`hasRevokedMs()` once revoked). */
public typealias AccountDevice = com.teispace.teisync.proto.client.v1.AccountDevice
/** A sealed payload, opened: the `plaintext`, its `sender` (an account identity key, 32 bytes) and its key `epoch`. */
public typealias Unsealed = com.teispace.teisync.proto.client.v1.OpenSealedReply

/** A link request open on the server: its [id], the [payload] to show as a QR code, and when it lapses. */
public data class LinkRequest(val id: String, val payload: String, val expiresMs: Long)

/** A link request this device began answering: its [id] and the [code] to compare. */
public data class LinkApproval(val id: String, val code: String)

/** What hasn't reached the server yet ([TeisyncClient.flush], [TeisyncClient.unsynced]). */
public data class Unsynced(
    /** Changes waiting in the outbox. */
    val changes: Long,
    /** File uploads waiting to go (their bytes are only on this device). */
    val uploads: Long,
) {
    /** Whether everything reached the server. */
    val isEmpty: Boolean get() = changes == 0L && uploads == 0L
}

/** A received message's franking ([TeisyncClient.franking]): the sender's commitment and the server's tag. */
public data class Franking(val commitment: ByteString, val tag: ByteString)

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
 * the engine keeps it in memory only. `windowTtlMs` is how long a record from a window stays on the device after no
 * window lists it; null for the engine's default (7 days).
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
    windowTtlMs: Long? = null,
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
            if (windowTtlMs != null) this.windowTtlMs = windowTtlMs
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

    /**
     * Other devices' ephemeral messages as they arrive (a message without a value: that device left). An item with
     * `lagged` set means the collector fell behind and messages were dropped.
     */
    public fun ephemeral(): Flow<EphemeralItem> =
        stream(Method.METHOD_EPHEMERAL, ephemeralRequest {}) { EphemeralItem.parseFrom(it) }

    // Ephemeral channels

    /**
     * Sends an ephemeral message on a [channel] the schema declares (presence, typing, live location) to the space's
     * connected members. Never stored, sealed in private spaces, dropped when offline (it would be stale). [ttlMs] 0
     * uses the channel's own. The server enforces the channel's size and rate.
     */
    public suspend fun send(space: ByteString, channel: String, value: Value, ttlMs: Int = 0) {
        val request = sendRequest {
            this.space = space
            this.channel = channel
            this.value = value
            this.ttlMs = ttlMs
        }
        call(Method.METHOD_SEND, request)
    }

    /** Who is present in [space] on [channel] now: each device's latest unexpired message, newest first. */
    public suspend fun presence(space: ByteString, channel: String): List<Ephemeral> {
        val request = presenceRequest {
            this.space = space
            this.channel = channel
        }
        return PresenceReply.parseFrom(call(Method.METHOD_PRESENCE, request)).messagesList
    }

    // Account and grants

    /**
     * The spaces this account belongs to, with kind, mode, status and role, as of the last connection; offline too.
     * Read it again when [status] turns live.
     */
    public suspend fun spaces(): List<SpaceGrant> =
        SpacesReply.parseFrom(call(Method.METHOD_SPACES, spacesRequest {})).spacesList

    /** The signed-in account (16 bytes), once the server has told it (after the first connection), else null. */
    public suspend fun account(): ByteString? {
        val account = AccountReply.parseFrom(call(Method.METHOD_ACCOUNT, accountRequest {})).account
        return if (account.isEmpty) null else account
    }

    // Recovery

    /** A new random recovery code, as the user writes it down (`XXXX-XXXX-…`). Show it once and never keep it. */
    public suspend fun newRecoveryCode(): String =
        RecoveryCodeReply.parseFrom(call(Method.METHOD_NEW_RECOVERY_CODE, newRecoveryCodeRequest {})).code

    /**
     * Reads a code the user typed (case, spaces and dashes don't matter) and returns it as written down; throws
     * `ERROR_CODE_INVALID` when it isn't a code.
     */
    public suspend fun parseRecoveryCode(text: String): String =
        RecoveryCodeReply.parseFrom(call(Method.METHOD_PARSE_RECOVERY_CODE, parseRecoveryCodeRequest { this.text = text })).code

    /**
     * Stores this account's root key on the server sealed under [code], so a new device can get the account back with
     * [recover]. Saving again with a new code replaces the old one. Needs the network, `accountRoot` and `apiUrl`.
     */
    public suspend fun saveRecovery(code: String) {
        call(Method.METHOD_SAVE_RECOVERY, saveRecoveryRequest { this.code = code })
    }

    /**
     * Gets an account back on a new device: fetches the recovery envelope of the account [token] signs in as, from
     * [url] (null for `apiUrl`), and opens it with [code]. Returns the account root key (32 bytes): keep it in the
     * Android Keystore and open the client again with it. Throws `ERROR_CODE_NOT_FOUND` when the account saved none.
     */
    public suspend fun recover(code: String, token: String, url: String? = null): ByteString {
        val request = recoverRequest {
            this.code = code
            this.token = token
            this.url = url.orEmpty()
        }
        return RecoverReply.parseFrom(call(Method.METHOD_RECOVER, request)).accountRoot
    }

    /** The PRF input to ask a passkey to evaluate (WebAuthn `prf.eval.first`, 32 bytes), the same for every account. */
    public suspend fun passkeyPrfInput(): ByteString =
        PasskeyPrfInputReply.parseFrom(call(Method.METHOD_PASSKEY_PRF_INPUT, passkeyPrfInputRequest {})).input

    /** A credential's ref on the server (32 bytes), to match [passkeyWraps] with the app's passkeys. */
    public suspend fun passkeyRef(credentialId: ByteString): ByteString =
        PasskeyRefReply.parseFrom(call(Method.METHOD_PASSKEY_REF, passkeyRefRequest { this.credentialId = credentialId })).ref

    /**
     * Stores this account's root key on the server sealed under a passkey: [prf] is the PRF output (32 bytes) of the
     * passkey [credentialId] for [passkeyPrfInput], so [recoverWithPasskey] gets the account back on a new device
     * signing in with it. One wrap per credential, at most 16 per account. Needs the network, `accountRoot` and
     * `apiUrl`.
     */
    public suspend fun savePasskeyWrap(credentialId: ByteString, prf: ByteString) {
        call(Method.METHOD_SAVE_PASSKEY_WRAP, savePasskeyWrapRequest {
            this.credentialId = credentialId
            this.prf = prf
        })
    }

    /** The refs of the credentials this account keeps a passkey wrap for. Needs the network. */
    public suspend fun passkeyWraps(): List<ByteString> =
        PasskeyWrapsReply.parseFrom(call(Method.METHOD_PASSKEY_WRAPS, passkeyWrapsRequest {})).credentialsList

    /**
     * Removes this account's passkey wrap for [credential], a ref as [passkeyWraps] lists it or [passkeyRef] makes it.
     * Returns whether there was one. Needs the network.
     */
    public suspend fun deletePasskeyWrap(credential: ByteString): Boolean =
        DeletePasskeyWrapReply.parseFrom(
            call(Method.METHOD_DELETE_PASSKEY_WRAP, deletePasskeyWrapRequest { this.credential = credential }),
        ).existed

    /**
     * Gets an account back on a new device with the passkey [credentialId] the user just signed in with, and its PRF
     * output [prf]. Returns the account root key (32 bytes). Throws `ERROR_CODE_NOT_FOUND` when the account saved no
     * wrap for that credential, and an error when the PRF output differs.
     */
    public suspend fun recoverWithPasskey(
        credentialId: ByteString,
        prf: ByteString,
        token: String,
        url: String? = null,
    ): ByteString {
        val request = recoverWithPasskeyRequest {
            this.credentialId = credentialId
            this.prf = prf
            this.token = token
            this.url = url.orEmpty()
        }
        return RecoverReply.parseFrom(call(Method.METHOD_RECOVER_WITH_PASSKEY, request)).accountRoot
    }

    /**
     * Whether the account [token] signs in as already has keys (a device of it registered its card), asked at [url]
     * (null for `apiUrl`) before this device holds any: on a new phone, offer [recover] or [linkRequest] when it has,
     * and make new keys when it hasn't. Reveals nothing else about the account.
     */
    public suspend fun accountHasKeys(token: String, url: String? = null): Boolean {
        val request = accountHasKeysRequest {
            this.token = token
            this.url = url.orEmpty()
        }
        return AccountHasKeysReply.parseFrom(call(Method.METHOD_ACCOUNT_HAS_KEYS, request)).keys
    }

    // Devices

    /**
     * Asks, on a new device, to link it to the account [token] signs in as, from a device that already holds the
     * account's keys. Then call [linkCode] and [linkFinish]. Throws `ERROR_CODE_NOT_FOUND` when the account has no
     * device yet and `ERROR_CODE_QUOTA` past three open requests.
     */
    public suspend fun linkRequest(token: String, url: String? = null): LinkRequest {
        val request = linkRequestRequest {
            this.token = token
            this.url = url.orEmpty()
        }
        val reply = LinkRequestReply.parseFrom(call(Method.METHOD_LINK_REQUEST, request))
        return LinkRequest(reply.id, reply.payload, reply.expiresMs)
    }

    /**
     * Waits for a trusted device to begin answering and returns the six digits to show; the user checks the trusted
     * device shows the same. Throws `ERROR_CODE_NOT_FOUND` when the request lapsed or was turned down.
     */
    public suspend fun linkCode(id: String): String =
        LinkCodeReply.parseFrom(call(Method.METHOD_LINK_CODE, linkCodeRequest { this.id = id })).code

    /**
     * Waits for the trusted device's approval and returns the account root key (32 bytes): keep it in the Android
     * Keystore and open the client again with it.
     */
    public suspend fun linkFinish(id: String): ByteString =
        LinkFinishReply.parseFrom(call(Method.METHOD_LINK_FINISH, linkFinishRequest { this.id = id })).accountRoot

    /** Ends this device's link request. */
    public suspend fun linkCancel(id: String) {
        call(Method.METHOD_LINK_CANCEL, linkCancelRequest { this.id = id })
    }

    /** The open requests to link a new device to this account, oldest first. */
    public suspend fun linkRequests(): List<PendingLink> =
        LinkRequestsReply.parseFrom(call(Method.METHOD_LINK_REQUESTS, linkRequestsRequest {})).linksList

    /**
     * Begins answering a link request (its id, or the payload scanned from the new device's QR code), waits for the
     * new device and returns the code to compare. Show it and ask whether the new device shows the same: then
     * [linkApprove], else [linkDeny]. Throws `ERROR_CODE_CONFLICT` when another device began answering first.
     */
    public suspend fun linkBegin(request: String): LinkApproval {
        val reply = LinkBeginReply.parseFrom(call(Method.METHOD_LINK_BEGIN, linkBeginRequest { this.request = request }))
        return LinkApproval(reply.id, reply.code)
    }

    /** Hands the account's keys to the new device, sealed to it and signed by this account, after the user confirmed the codes match. */
    public suspend fun linkApprove(id: String) {
        call(Method.METHOD_LINK_APPROVE, linkApproveRequest { this.id = id })
    }

    /** Turns a link request down: it ends, and the new device's wait fails. */
    public suspend fun linkDeny(id: String) {
        call(Method.METHOD_LINK_DENY, linkDenyRequest { this.id = id })
    }

    /** This account's devices as the server lists them, oldest first, revoked ones included. */
    public suspend fun devices(): List<AccountDevice> =
        DevicesReply.parseFrom(call(Method.METHOD_DEVICES, devicesRequest {})).devicesList

    /**
     * Revokes one of this account's devices (a lost phone) and moves the account's keys on: it can't read anything
     * written from now on, and history stays readable on the devices that remain. Not this device.
     */
    public suspend fun revokeDevice(device: ByteString) {
        call(Method.METHOD_REVOKE_DEVICE, revokeDeviceRequest { this.device = device })
    }

    // Outbox

    /** The changes waiting to upload, oldest first within each space: [space] null for every space, [limit] per space (0 for all). */
    public suspend fun pending(space: ByteString? = null, limit: Int = 0): List<LocalChange> {
        val request = pendingRequest {
            this.space = space ?: ByteString.EMPTY
            this.limit = limit
        }
        return PendingReply.parseFrom(call(Method.METHOD_PENDING, request)).changesList
    }

    // Sign-out

    /**
     * Pushes what is pending and waits until the server has it all or [timeoutMs] passes, whichever comes first;
     * returns what is left (both zero when everything synced). Sync must be on ([start]). Sign out like this: flush
     * for a few seconds; if anything is left, show "3 changes not synced" from [pending] and let the person sync
     * again, discard ([discardPending]) or stay signed in; then [wipe] and remove the account root key from the
     * Keystore.
     */
    public suspend fun flush(timeoutMs: Long): Unsynced =
        unsyncedOf(UnsyncedReply.parseFrom(call(Method.METHOD_FLUSH, flushRequest { this.timeoutMs = timeoutMs })))

    /** What hasn't reached the server yet; offline too. */
    public suspend fun unsynced(): Unsynced =
        unsyncedOf(UnsyncedReply.parseFrom(call(Method.METHOD_UNSYNCED, unsyncedRequest {})))

    /**
     * Discards pending changes (ids from [pending]) and undoes them on this device, at the person's request. Ids no
     * longer pending are skipped. A change already on its way may still reach the server: [stop] first to be sure.
     */
    public suspend fun discardPending(changes: List<ByteString>) {
        call(Method.METHOD_DISCARD_PENDING, discardPendingRequest { this.changes.addAll(changes) })
    }

    /**
     * Erases everything this device holds for the account, without uploading anything: sync stops, the database
     * (records, outbox, sealed keys) is scrubbed and its files removed, keys in memory are zeroed, and staged uploads
     * and cached downloads are deleted. The client is spent afterwards: [close] it, remove the account root key from
     * the Keystore, and open a new client for the next account.
     */
    public suspend fun wipe() {
        call(Method.METHOD_WIPE, wipeRequest {})
    }

    /**
     * Like [wipe], but keeps this device's local spaces (a copy kept with [copyToLocal], guest data) and the files
     * their records refer to. The database stays, with a new device id: a client opened on it later finds them.
     */
    public suspend fun wipeKeepingLocal() {
        call(Method.METHOD_WIPE_KEEPING_LOCAL, wipeKeepingLocalRequest {})
    }

    private fun unsyncedOf(reply: UnsyncedReply): Unsynced = Unsynced(reply.changes, reply.uploads)

    // Local-only data

    /** Makes a space that lives only on this device (guest data, drafts); returns its id. */
    public suspend fun createLocalSpace(kind: String): ByteString =
        CreateLocalSpaceReply.parseFrom(call(Method.METHOD_CREATE_LOCAL_SPACE, createLocalSpaceRequest { this.kind = kind }))
            .space

    /** This device's local spaces, oldest first. */
    public suspend fun localSpaces(): List<LocalSpace> =
        LocalSpacesReply.parseFrom(call(Method.METHOD_LOCAL_SPACES, localSpacesRequest {})).spacesList

    /** Deletes a local space and everything in it. */
    public suspend fun deleteLocalSpace(space: ByteString) {
        call(Method.METHOD_DELETE_LOCAL_SPACE, deleteLocalSpaceRequest { this.space = space })
    }

    /**
     * Copies records and kv entries into the local space [target], each field with its stamp: what every pending
     * change touches (sign-out: "keep a copy"), what [changes] touch, or the whole [space]. Give exactly one.
     */
    public suspend fun copyToLocal(
        target: ByteString,
        pending: Boolean = false,
        changes: List<ByteString> = emptyList(),
        space: ByteString = ByteString.EMPTY,
    ): Long {
        val request = copyToLocalRequest {
            this.target = target
            this.pending = pending
            this.changes.addAll(changes)
            this.space = space
        }
        return CopyToLocalReply.parseFrom(call(Method.METHOD_COPY_TO_LOCAL, request)).copied
    }

    /**
     * Imports the local space [from] into the space [into], which syncs (guest data at sign-in): records merge by id
     * and stamp, kv entries by stamp, series chunks the target lacks are appended. Running it again writes nothing
     * new. The reply lists likely duplicates for the app to merge or keep.
     */
    public suspend fun importLocal(from: ByteString, into: ByteString): ImportLocalReply =
        ImportLocalReply.parseFrom(
            call(Method.METHOD_IMPORT_LOCAL, importLocalRequest {
                this.from = from
                this.into = into
            }),
        )

    // Export

    /**
     * Writes what this device holds of [space] to a zip at [path]: export.json (format teisync-export v1) and the
     * files the data refers to, decrypted. Files not on this device are downloaded; one that can't be is listed as
     * missing.
     */
    public suspend fun exportTo(space: ByteString, path: String): ExportToReply =
        ExportToReply.parseFrom(
            call(Method.METHOD_EXPORT_TO, exportToRequest {
                this.space = space
                this.path = path
            }),
        )

    /** Reads an export zip into a new local space, keeping record ids; returns the space. */
    public suspend fun importFrom(path: String): ByteString =
        ImportFromReply.parseFrom(call(Method.METHOD_IMPORT_FROM, importFromRequest { this.path = path })).space

    // History, undo and Trash

    /** A record's history, newest first (collections with `history_days`). */
    public suspend fun history(space: ByteString, collection: String, id: ByteString): List<HistoryEntry> {
        val request = historyRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        return HistoryReply.parseFrom(call(Method.METHOD_HISTORY, request)).entriesList
    }

    /**
     * Undoes a change in a record's history with a new change that syncs: fields back, a create deleted, a delete
     * restored. Fields changed again since are left alone and listed in the reply's `skipped`.
     */
    public suspend fun undo(change: ByteString): UndoReply =
        UndoReply.parseFrom(call(Method.METHOD_UNDO, undoRequest { this.change = change }))

    /** Deleted records of every table collection in [space], with their collections. */
    public suspend fun trash(space: ByteString): List<TrashedRow> =
        TrashReply.parseFrom(call(Method.METHOD_TRASH, trashRequest { this.space = space })).rowsList

    /** The changes the server refused for good, with its code and reason. */
    public suspend fun couldntSync(): List<CouldntSync> =
        CouldntSyncReply.parseFrom(call(Method.METHOD_COULDNT_SYNC, couldntSyncRequest {})).changesList

    /** Changes from the server this device couldn't open (a missing key, a bad signature). */
    public suspend fun quarantined(): List<Quarantined> =
        QuarantinedReply.parseFrom(call(Method.METHOD_QUARANTINED, quarantinedRequest {})).changesList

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

    /**
     * Attaches the file at [path] like [attach], without reading it into memory: it is sealed and staged chunk by
     * chunk, so a large video costs one chunk of memory. Needs `files` at open.
     */
    public suspend fun attachPath(
        space: ByteString,
        path: String,
        mediaType: String,
        mode: FileMode = FileMode.FILE_MODE_SEALED,
        name: String? = null,
    ): Value {
        val request = attachPathRequest {
            this.space = space
            this.path = path
            this.mode = mode
            this.mediaType = mediaType
            if (name != null) this.name = name
        }
        return AttachReply.parseFrom(call(Method.METHOD_ATTACH_PATH, request)).value
    }

    /** A file's bytes (a `blob` field's value): inline, staged or cached on this device, or downloaded and checked. */
    public suspend fun fetch(value: Value): ByteString =
        FetchReply.parseFrom(call(Method.METHOD_FETCH, fetchRequest { this.value = value })).data

    /**
     * Writes a file's bytes (a `blob` field's value) to [path] without holding the file in memory: downloaded chunk
     * by chunk, each checked. [path] appears only once it is complete. A download stopped by the network keeps its
     * partial file beside [path], and the next call for the same file and path resumes from it; bad bytes are never
     * kept. For large files; [fetch] for small ones.
     */
    public suspend fun fetchToPath(value: Value, path: String) {
        val request = fetchToPathRequest {
            this.value = value
            this.path = path
        }
        call(Method.METHOD_FETCH_TO_PATH, request)
    }

    /**
     * Says that [space] no longer needs a file (a `blob` field's value): call it when the record holding it is
     * deleted, or the field gets another file, and no other record of the space refers to it. The server stops
     * counting it for quotas at once and deletes it after its grace period unless the space commits it again. This
     * device's copies go now; the request is sent in the background.
     */
    public suspend fun releaseFile(space: ByteString, value: Value) {
        call(Method.METHOD_RELEASE_FILE, releaseFileRequest {
            this.space = space
            this.value = value
        })
    }

    /**
     * File bytes the signed-in account holds on the server and its quota, and those of [space] when given (for a
     * storage page). Needs the network.
     */
    public suspend fun fileUsage(space: ByteString? = null): FileUsageReply =
        FileUsageReply.parseFrom(call(Method.METHOD_FILE_USAGE, fileUsageRequest { this.space = space ?: ByteString.EMPTY }))

    /**
     * The device's network and power state. Call it from a `ConnectivityManager.NetworkCallback` (validated, not
     * metered) and on `PowerManager.ACTION_POWER_SAVE_MODE_CHANGED`; background uploads follow it and the transfer
     * policy, and nothing polls in between.
     */
    public suspend fun setTransferConditions(online: Boolean, metered: Boolean, lowPower: Boolean) {
        call(Method.METHOD_SET_TRANSFER_CONDITIONS, setTransferConditionsRequest {
            this.online = online
            this.metered = metered
            this.lowPower = lowPower
        })
    }

    /**
     * When background uploads may run: on metered networks (an app's data-saver setting) and in battery saver.
     * Until set: metered yes, low power no. Downloads the app asks for always run.
     */
    public suspend fun setTransferPolicy(onMetered: Boolean, onLowPower: Boolean) {
        call(Method.METHOD_SET_TRANSFER_POLICY, setTransferPolicyRequest {
            this.onMetered = onMetered
            this.onLowPower = onLowPower
        })
    }

    // Series (ride tracks, sensor logs; design §9b)

    /**
     * Writes one chunk of [parent]'s series in append collection [collection] (a ride's track points, say), in its
     * own transaction, numbered one past the series' last chunk on this device; it syncs in the background.
     * [values] holds [columns] integers per point, row after row; scale real numbers first (degrees × 10⁷ for
     * latitude and longitude, centimetres, milliseconds). Column 0 is the key (time, distance) and must not go down
     * within a chunk. Batch points into chunks of a few hundred (a minute or five of a 1 Hz track). Returns the
     * chunk's number.
     */
    public suspend fun appendSeries(
        space: ByteString,
        collection: String,
        parent: ByteString,
        columns: Int,
        values: LongArray,
    ): Long {
        val request = appendSeriesRequest {
            this.space = space
            this.collection = collection
            this.parent = parent
            this.points = seriesPoints {
                this.columns = columns
                this.values.addAll(values.asList())
            }
        }
        return AppendSeriesReply.parseFrom(call(Method.METHOD_APPEND_SERIES, request)).seq
    }

    /**
     * [parent]'s series points whose key is in [[from], [to]) (null: open), in series order, at most [limit] (0:
     * all), chunk by chunk. When `more` is set, read on from the last key plus one. From the local database, offline
     * too; only the chunks that overlap the range are unpacked.
     */
    public suspend fun readSeries(
        space: ByteString,
        collection: String,
        parent: ByteString,
        from: Long? = null,
        to: Long? = null,
        limit: Int = 0,
    ): ReadSeriesReply {
        val request = readSeriesRequest {
            this.space = space
            this.collection = collection
            this.parent = parent
            if (from != null) this.from = from
            if (to != null) this.to = to
            this.limit = limit
        }
        return ReadSeriesReply.parseFrom(call(Method.METHOD_READ_SERIES, request))
    }

    /**
     * Deletes [parent]'s series in [collection] for good, here and on the server (which stops counting it and refuses
     * later chunks). Deleting the parent record does this already when the collection says `on_delete = "cascade"`.
     */
    public suspend fun deleteSeries(space: ByteString, collection: String, parent: ByteString) {
        call(Method.METHOD_DELETE_SERIES, deleteSeriesRequest {
            this.space = space
            this.collection = collection
            this.parent = parent
        })
    }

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

    // Franking

    /**
     * The franking of a message this device received in a private space (design §7.6), when the record's collection
     * has a franking field and the server tags the space's kind; null otherwise. A report hands both to the operator
     * with the plaintext and the opening key.
     */
    public suspend fun franking(space: ByteString, record: ByteString): Franking? {
        val request = frankingRequest {
            this.space = space
            this.record = record
        }
        val reply = FrankingReply.parseFrom(call(Method.METHOD_FRANKING, request))
        return if (reply.hasFranking()) Franking(reply.franking.commitment, reply.franking.tag) else null
    }

    /** A new opening key for one franked message (32 random bytes). Keep it inside the encrypted record. */
    public suspend fun frankingOpeningKey(): ByteString =
        FrankingOpeningKeyReply.parseFrom(call(Method.METHOD_FRANKING_OPENING_KEY, frankingOpeningKeyRequest {})).key

    /**
     * The commitment to a message's [plaintext] under its [openingKey] (HMAC-SHA256, 32 bytes), for the collection's
     * franking field. Fails with INVALID unless the key is 32 bytes.
     */
    public suspend fun frankingCommitment(openingKey: ByteString, plaintext: ByteString): ByteString {
        val request = frankingCommitmentRequest {
            this.openingKey = openingKey
            this.plaintext = plaintext
        }
        return FrankingCommitmentReply.parseFrom(call(Method.METHOD_FRANKING_COMMITMENT, request)).commitment
    }

    /**
     * Seals [plaintext] for the current members of the private space [space], signed by this account, for the app
     * to relay (a push, an alert) through a server that can't read it. [label] names what it is for (1 to 64
     * printable ASCII characters, such as `myapp/v1/alert`) and [context] what it is about (a kind, an alert id);
     * both are bound into it, so it opens only with the same ones, in the same space. Leave [signLabel] empty
     * unless an existing format needs one. Local: no network. Fails with NOT_FOUND while this device holds no key
     * for the space and FORBIDDEN once this account was removed from it.
     */
    public suspend fun sealForSpace(
        space: ByteString,
        label: String,
        context: ByteString,
        plaintext: ByteString,
        signLabel: String = "",
    ): ByteString {
        val request = sealForSpaceRequest {
            this.space = space
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
            this.plaintext = plaintext
        }
        return SealForSpaceReply.parseFrom(call(Method.METHOD_SEAL_FOR_SPACE, request)).sealed
    }

    /**
     * Opens a payload sealed with [sealForSpace] for [space], with the same [label], [context] and [signLabel], and
     * says who sealed it. The sender must be a member of the space now. Fails with NOT_FOUND without a key for the
     * epoch it names, FORBIDDEN when the sender isn't a member and CORRUPT when it doesn't open.
     */
    public suspend fun openSealed(
        space: ByteString,
        label: String,
        context: ByteString,
        sealed: ByteString,
        signLabel: String = "",
    ): Unsealed {
        val request = openSealedRequest {
            this.space = space
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
            this.sealed = sealed
        }
        return Unsealed.parseFrom(call(Method.METHOD_OPEN_SEALED, request))
    }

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

    /**
     * Invites an account to [space] with [role], by its [card] or its [account] id (exactly one). It joins only when
     * it accepts; until then it reads nothing and isn't a member. With [history] it reads everything written before
     * too once it accepts. Only an admin can.
     */
    public suspend fun invite(
        space: ByteString,
        role: Role,
        card: ByteString? = null,
        account: ByteString? = null,
        history: Boolean = true,
    ) {
        require((card == null) != (account == null)) { "pass a card or an account" }
        val request = inviteRequest {
            this.space = space
            this.role = role
            this.history = history
            if (card != null) this.card = card else if (account != null) this.account = account
        }
        call(Method.METHOD_INVITE, request)
    }

    /** The private spaces this account is invited to and hasn't answered, as this device knows them. */
    public suspend fun invitations(): List<Invitation> =
        InvitationsReply.parseFrom(call(Method.METHOD_INVITATIONS, invitationsRequest {})).invitationsList

    /** Accepts the invitation to [space]: this account becomes a member and the space syncs. Needs the network. */
    public suspend fun accept(space: ByteString) {
        call(Method.METHOD_ACCEPT, acceptRequest { this.space = space })
    }

    /** Declines the invitation to [space]. Needs the network. */
    public suspend fun decline(space: ByteString) {
        call(Method.METHOD_DECLINE, declineRequest { this.space = space })
    }

    /**
     * Leaves the private space [space]. This account stops receiving it at once and keeps what it could already read;
     * a remaining member's device starts a new key epoch on its own, so it reads nothing written after. The space
     * keeps an admin: its last admin hands the role over first ([setRole]), and its last member deletes it instead
     * ([deletePrivateSpace]). Fails with CONFLICT when the members changed first. Needs the network.
     */
    public suspend fun leave(space: ByteString) {
        call(Method.METHOD_LEAVE, leaveRequest { this.space = space })
    }

    /**
     * Gives a member, by its [identity] key or its [account] id (exactly one), a new [role]: hands the admin role
     * over, or makes a writer a reader. Only an admin can, and the space must keep an admin. Needs the network.
     */
    public suspend fun setRole(
        space: ByteString,
        role: Role,
        identity: ByteString? = null,
        account: ByteString? = null,
    ) {
        require((identity == null) != (account == null)) { "pass an identity or an account" }
        val request = setRoleRequest {
            this.space = space
            this.role = role
            if (identity != null) this.identity = identity else if (account != null) this.account = account
        }
        call(Method.METHOD_SET_ROLE, request)
    }

    /**
     * Deletes the private space [space] for everyone: the server erases it and everything in it (records, history,
     * keys, files). Only an admin can; members' devices see the admin's signed delete first. Needs the network.
     */
    public suspend fun deletePrivateSpace(space: ByteString) {
        call(Method.METHOD_DELETE_PRIVATE_SPACE, deletePrivateSpaceRequest { this.space = space })
    }

    /**
     * Makes an invite code for [space], open for [ttlMs] (a minute to 7 days; 2 days by default), offering [role]
     * (with [history], what was written before too). Pass the code on any way you like: whoever redeems it first is
     * invited by an admin device of the space, and no one's account id is needed. Only an admin can; a space has at
     * most 20 open. Needs the network.
     */
    public suspend fun createInvite(
        space: ByteString,
        role: Role = Role.ROLE_WRITER,
        history: Boolean = false,
        ttlMs: Long = 2L * 24 * 3600 * 1000,
    ): CreatedInvite =
        CreateInviteReply.parseFrom(
            call(
                Method.METHOD_CREATE_INVITE,
                createInviteRequest {
                    this.space = space
                    this.role = role
                    this.history = history
                    this.ttlMs = ttlMs
                },
            ),
        )

    /** The open invitations of [space], oldest first (admins only). Needs the network. */
    public suspend fun invites(space: ByteString): List<OpenInvite> =
        InvitesReply.parseFrom(call(Method.METHOD_INVITES, invitesRequest { this.space = space })).invitesList

    /** Revokes an invitation by its [id]: a code no one claimed stops working. Needs the network. */
    public suspend fun revokeInvite(space: ByteString, id: ByteString) {
        call(
            Method.METHOD_REVOKE_INVITE,
            revokeInviteRequest {
                this.space = space
                this.id = id
            },
        )
    }

    /**
     * Redeems an invite [code] (case, spaces and dashes don't matter): claims it for this account, once, and says what
     * it offers. An admin device of the space invites the account as soon as it is online; the invitation then shows
     * in [invitations] and [accept] joins. Fails with `NOT_FOUND` when the code is wrong, lapsed or revoked, and
     * `CONFLICT` when someone else used it. Needs the network.
     */
    public suspend fun redeemInvite(code: String): RedeemedInvite =
        RedeemInviteReply.parseFrom(call(Method.METHOD_REDEEM_INVITE, redeemInviteRequest { this.code = code }))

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
