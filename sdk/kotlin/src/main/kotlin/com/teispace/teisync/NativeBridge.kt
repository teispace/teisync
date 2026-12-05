package com.teispace.teisync

/**
 * One callback from the engine: a status from [Status] and the bytes (empty when there are none). Called on an
 * engine thread; must not block or throw.
 */
internal fun interface NativeCallback {
    fun onResult(status: Int, data: ByteArray)
}

/** The tsync_v1 statuses (include/teisync.h). Values this SDK doesn't know are treated like [UNKNOWN]. */
internal object Status {
    const val UNKNOWN = -1
    const val OK = 0
    const val ERROR = 1
    const val CANCELLED = 2
    const val ITEM = 3
    const val END = 4
}

/**
 * The native methods of the JNI shim (crates/jni), one per tsync_v1 function. Requests and replies are encoded
 * teisync.client.v1 messages; a handle is the engine pointer, valid until [close].
 *
 * The library is `libteisync_jni` from the app's jniLibs, or the file named by the `teisync.library.path` system
 * property (the JVM unit tests use a host build).
 */
internal object NativeBridge {
    /** The C ABI version this SDK speaks (TSYNC_ABI_VERSION). */
    const val ABI_VERSION = 1

    init {
        val path = System.getProperty("teisync.library.path")
        if (path.isNullOrEmpty()) System.loadLibrary("teisync_jni") else System.load(path)
    }

    @JvmStatic external fun version(): String

    @JvmStatic external fun abiVersion(): Int

    /** Opens an engine: `handleOut[0]` is the handle (0 on failure); the reply is an OpenReply or an Error. */
    @JvmStatic external fun open(request: ByteArray, handleOut: LongArray): ByteArray

    /** Starts a call; its id, or 0 when it could not start (then [callback] never fires). */
    @JvmStatic external fun call(handle: Long, method: Int, request: ByteArray, callback: NativeCallback): Long

    /** Opens a stream; its id, or 0 when it could not open (then [callback] never fires). */
    @JvmStatic external fun streamOpen(handle: Long, method: Int, request: ByteArray, callback: NativeCallback): Long

    @JvmStatic external fun streamCredit(handle: Long, stream: Long, n: Int)

    @JvmStatic external fun cancel(handle: Long, id: Long)

    @JvmStatic external fun close(handle: Long)
}
