// Uploads and downloads that keep going while the app is in the background or its process is gone (design §9,
// "Handed to the OS"). The engine decides what is due, seals, retries and commits; WorkManager runs the requests it
// plans and the engine hears back about each one.
package com.teispace.teisync

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.google.protobuf.InvalidProtocolBufferException
import com.teispace.teisync.proto.sync.v1.ValueMsg
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext

/**
 * What [TransferWorker] needs from the app. Implement it on the app's `Application`: WorkManager may start the worker
 * in a new process, before any screen has opened the client.
 */
public interface TeisyncClientProvider {
    /** The app's client, opened with `files` (the same one the app uses, or opened now). */
    public suspend fun teisyncClient(): TeisyncClient

    /**
     * A notification for a run that sends at least [bytes], so it can go on as a foreground service; null keeps it in
     * the background. Return a `ForegroundInfo` with `ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC`, and declare
     * WorkManager's `SystemForegroundService` with `foregroundServiceType="dataSync"` and the
     * `FOREGROUND_SERVICE_DATA_SYNC` permission in the app's manifest (Android 14 and later).
     */
    public fun transferForegroundInfo(context: Context, bytes: Long): ForegroundInfo? = null
}

/** How a run of upload plans ended: when the next is due (Unix ms; 0 when none waits) and the policy to wait with. */
public data class UploadRun(
    val nextAtMs: Long,
    val onMetered: Boolean,
    val onLowPower: Boolean,
    /** Requests run. */
    val sent: Int,
)

/**
 * Runs the engine's transfer plans: each request with [send] (HTTP by default), each one reported back. Plain JVM
 * code, so it runs anywhere; [TransferWorker] runs it under WorkManager.
 */
public class TransferRunner internal constructor(
    private val client: TeisyncClient,
    /** Runs one request: null when it succeeded, else why not. It hands `abort` what stops it mid-way. */
    private val send: (task: TransferTask, abort: (() -> Unit) -> Unit) -> String?,
) {
    public constructor(client: TeisyncClient) : this(client, HttpTransfer::run)

    /**
     * Hands due uploads off and runs them, plan after plan (at most [rounds]), until none is due now. Before a plan of
     * [LARGE_BYTES] or more, [beforeLarge] hears its size (to go foreground). A failed request sends its file back to
     * the engine's queue with its usual backoff; the result says when the next is due.
     */
    public suspend fun runUploads(
        maxFiles: Int = 8,
        rounds: Int = 8,
        beforeLarge: suspend (Long) -> Unit = {},
    ): UploadRun {
        var sent = 0
        var plan = client.planUploads(maxFiles)
        var round = 1
        while (plan.tasksCount > 0) {
            val bytes = plan.tasksList.sumOf { it.size }
            if (bytes >= LARGE_BYTES) beforeLarge(bytes)
            run(plan.tasksList)
            sent += plan.tasksCount
            if (round++ >= rounds) {
                // More may be due: the next run goes at once rather than wait for a time this plan doesn't know.
                return UploadRun(System.currentTimeMillis(), plan.onMetered, plan.onLowPower, sent)
            }
            plan = client.planUploads(maxFiles)
        }
        return UploadRun(plan.nextAtMs, plan.onMetered, plan.onLowPower, sent)
    }

    /**
     * Downloads a file (a `blob` field's value) to [path]: true once it is there, checked; false when a request
     * failed (the parts that came stay for the next try).
     */
    public suspend fun runDownload(value: Value, path: String): Boolean {
        val plan = client.planDownload(value, path)
        var done = plan.tasksCount == 0
        for (r in run(plan.tasksList)) {
            done = r.state == TransferState.TRANSFER_STATE_DONE
            if (r.state == TransferState.TRANSFER_STATE_FAILED) return false
        }
        return done
    }

    /**
     * Runs [tasks] in order, reporting each. Stopped (WorkManager's constraints went) or failed on the way, it reports
     * the rest as failed, so their files go back to the engine's queue now rather than when the day's lease runs out.
     */
    private suspend fun run(tasks: List<TransferTask>): List<TransferReport> {
        val reports = ArrayList<TransferReport>(tasks.size)
        var i = 0
        try {
            while (i < tasks.size) {
                val t = tasks[i]
                reports += client.reportTransfer(t.id, sendCancellably(t))
                i++
            }
        } finally {
            if (i < tasks.size) {
                withContext(NonCancellable) {
                    for (t in tasks.drop(i)) {
                        try {
                            client.reportTransfer(t.id, "stopped")
                        } catch (_: TeisyncException) {
                        }
                    }
                }
            }
        }
        return reports
    }

    /** One request on the IO threads; cancelled, its connection is closed, since a blocked socket ignores interrupts. */
    private suspend fun sendCancellably(t: TransferTask): String? = coroutineScope {
        val abort = AtomicReference<(() -> Unit)?>(null)
        val request = async(Dispatchers.IO) { runInterruptible { send(t) { abort.set(it) } } }
        try {
            request.await()
        } catch (e: CancellationException) {
            abort.get()?.invoke()
            throw e
        }
    }

    public companion object {
        /** A plan this large may run as a foreground service ([TeisyncClientProvider.transferForegroundInfo]). */
        public const val LARGE_BYTES: Long = 32L shl 20
    }
}

/** One planned request over HttpURLConnection: the staged file streamed with its length, or the body to the path. */
internal object HttpTransfer {
    fun run(t: TransferTask, abort: (() -> Unit) -> Unit): String? {
        val conn = try {
            URL(t.url).openConnection() as HttpURLConnection
        } catch (e: IOException) {
            return e.toString()
        }
        abort { conn.disconnect() }
        return try {
            conn.requestMethod = t.method
            conn.connectTimeout = 30_000
            conn.readTimeout = 60_000
            for (h in t.headersList) conn.setRequestProperty(h.name, h.value)
            if (t.upload) {
                val file = File(t.path)
                conn.doOutput = true
                conn.setFixedLengthStreamingMode(file.length())
                file.inputStream().use { input -> conn.outputStream.use { input.copyTo(it, 64 shl 10) } }
            }
            val status = conn.responseCode
            if (status !in 200..299) {
                val body = conn.errorStream?.use { it.readBytes().decodeToString().take(500) }.orEmpty()
                return "HTTP $status: $body"
            }
            if (t.upload) {
                conn.inputStream.use { it.readBytes() }
            } else {
                // Whole or not at all: the engine checks it once every task is in.
                val dest = File(t.path)
                dest.parentFile?.mkdirs()
                val part = File(dest.path + ".tmp")
                conn.inputStream.use { input -> part.outputStream().use { input.copyTo(it, 64 shl 10) } }
                if (!part.renameTo(dest)) {
                    dest.delete()
                    if (!part.renameTo(dest)) return "couldn't keep the download at ${t.path}"
                }
            }
            null
        } catch (e: IOException) {
            e.toString()
        } catch (e: RuntimeException) {
            // A header or method HttpURLConnection refuses: a failed request, not a crashed worker.
            e.toString()
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * Runs the engine's transfers under WorkManager: uploads (and, with a file and a path in its input, a download).
 * Schedule it with [BackgroundTransfers]; the app's `Application` implements [TeisyncClientProvider].
 */
public class TransferWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val provider = applicationContext as? TeisyncClientProvider ?: return Result.failure()
        return try {
            val runner = TransferRunner(provider.teisyncClient())
            val value = inputData.getByteArray(BackgroundTransfers.KEY_VALUE)
            val path = inputData.getString(BackgroundTransfers.KEY_PATH)
            if (value != null && path != null) {
                when {
                    runner.runDownload(ValueMsg.parseFrom(value), path) -> Result.success()
                    // Gone from the server, say: not forever.
                    runAttemptCount + 1 >= MAX_DOWNLOAD_ATTEMPTS -> Result.failure()
                    else -> Result.retry()
                }
            } else {
                val run = runner.runUploads(beforeLarge = { bytes ->
                    provider.transferForegroundInfo(applicationContext, bytes)?.let { info ->
                        try {
                            setForeground(info)
                        } catch (_: IllegalStateException) {
                            // Not allowed from the background now (Android 12 and later): it goes on as it is.
                        }
                    }
                })
                BackgroundTransfers.scheduleNext(applicationContext, run)
                Result.success()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: TeisyncException) {
            if (e.code == ErrorCode.ERROR_CODE_RETRY) Result.retry() else Result.failure()
        } catch (_: InvalidProtocolBufferException) {
            Result.failure()
        } catch (_: Exception) {
            // The app couldn't open its client (a full disk, say): WorkManager's backoff.
            Result.retry()
        }
    }

    private companion object {
        /** Tries of one download before it fails for good. */
        const val MAX_DOWNLOAD_ATTEMPTS = 8
    }
}

/**
 * Schedules [TransferWorker]. Call [handOffUploads] at launch, when the app goes to the background, and after attaching
 * a large file; the worker then schedules itself for when the engine says the next upload is due, so retries follow
 * the engine's backoff. While the app is open the client's own worker uploads too: a file handed to WorkManager is
 * left to it.
 */
public object BackgroundTransfers {
    /** The unique work that hands uploads off now. */
    public const val UPLOADS: String = "teisync-uploads"

    /** The unique work that runs when the next upload is due; also its tag. */
    public const val RETRY: String = "teisync-uploads-retry"

    internal const val KEY_VALUE: String = "teisync.value"
    internal const val KEY_PATH: String = "teisync.path"

    /**
     * Hands due uploads to WorkManager, which runs them when the network ([onMetered]: any, else unmetered only) and
     * the battery ([onLowPower]: even when low) allow; pass the policy the app gives the client.
     */
    public fun handOffUploads(context: Context, onMetered: Boolean = true, onLowPower: Boolean = false) {
        WorkManager.getInstance(context)
            .enqueueUniqueWork(UPLOADS, ExistingWorkPolicy.KEEP, uploads(onMetered, onLowPower, 0, UPLOADS))
    }

    /**
     * Downloads a file (a `blob` field's value) to [path] under WorkManager, on any network: it appears there once the
     * engine has checked it. A failed try is retried with WorkManager's backoff and keeps the parts it got.
     */
    public fun download(context: Context, value: Value, path: String) {
        val input = Data.Builder().putByteArray(KEY_VALUE, value.toByteArray()).putString(KEY_PATH, path).build()
        val request = OneTimeWorkRequestBuilder<TransferWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .setInputData(input)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork("teisync-download:$path", ExistingWorkPolicy.REPLACE, request)
    }

    /** After a run: the next one when the engine says an upload is due again. */
    internal fun scheduleNext(context: Context, run: UploadRun) {
        if (run.nextAtMs <= 0) return
        val delay = (run.nextAtMs - System.currentTimeMillis()).coerceAtLeast(0)
        val work = WorkManager.getInstance(context)
        // Replacing a running retry (this very worker, or one moving a large file) would cancel it: then the next one
        // goes after it.
        val running = try {
            work.getWorkInfosForUniqueWork(RETRY).get().any { it.state == WorkInfo.State.RUNNING }
        } catch (_: Exception) {
            true
        }
        val policy = if (running) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.REPLACE
        work.enqueueUniqueWork(RETRY, policy, uploads(run.onMetered, run.onLowPower, delay, RETRY))
    }

    internal fun constraints(onMetered: Boolean, onLowPower: Boolean): Constraints =
        Constraints.Builder()
            .setRequiredNetworkType(if (onMetered) NetworkType.CONNECTED else NetworkType.UNMETERED)
            .setRequiresBatteryNotLow(!onLowPower)
            .build()

    private fun uploads(onMetered: Boolean, onLowPower: Boolean, delayMs: Long, tag: String): OneTimeWorkRequest =
        OneTimeWorkRequestBuilder<TransferWorker>()
            .setConstraints(constraints(onMetered, onLowPower))
            .setInitialDelay(delayMs, TimeUnit.MILLISECONDS)
            // A run that couldn't start (the client didn't open): WorkManager's backoff. The engine's own backoff
            // drives everything else through `scheduleNext`.
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .addTag(tag)
            .build()
}
