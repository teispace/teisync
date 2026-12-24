package com.teispace.teisync

import com.google.protobuf.ByteString
import java.io.File
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.path.createTempDirectory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okio.Buffer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

private val schema = """
    version = 1
    [collections.note]
    id = 1
    fields = { photo = { tag = 1, type = "blob" } }
""".trimIndent()

private fun newSpace(): ByteString {
    val u = UUID.randomUUID()
    return ByteString.copyFrom(ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array())
}

private fun test(block: suspend kotlinx.coroutines.CoroutineScope.() -> Unit) =
    runBlocking(Dispatchers.Default) { withTimeout(30_000) { block() } }

/**
 * The files API as a store-backed server answers it: upload and download URLs that point back at itself, objects kept
 * in memory, commits counted.
 */
private class FakeFiles : Dispatcher() {
    val server = MockWebServer()
    val objects = ConcurrentHashMap<String, ByteArray>()
    val puts = AtomicInteger()
    val commits = AtomicInteger()
    val failPuts = AtomicInteger()
    private val obj = Regex("\"kind\":\"(\\w)\",\"name\":\"([0-9a-f]*)\",\"size\":(\\d+)")

    val url: String get() = server.url("/").toString().trimEnd('/')

    override fun dispatch(request: RecordedRequest): MockResponse {
        val path = request.path ?: return MockResponse().setResponseCode(404)
        val key = path.removePrefix("/o/")
        return when {
            path == "/v1/files/batch" -> {
                val body = request.body.readUtf8()
                val upload = body.contains("\"operation\":\"upload\"")
                val actions = obj.findAll(body).map { m ->
                    val k = "${m.groupValues[1]}-${m.groupValues[2]}"
                    if (upload && objects.containsKey(k)) {
                        "{\"action\":null}"
                    } else {
                        val method = if (upload) "PUT" else "GET"
                        "{\"action\":{\"method\":\"$method\",\"url\":\"${server.url("/o/$k")}\",\"headers\":[[\"x-test\",\"1\"]]}}"
                    }
                }
                MockResponse().setBody("{\"objects\":[${actions.joinToString(",")}]}")
            }
            path == "/v1/files/commit" -> {
                commits.incrementAndGet()
                MockResponse().setBody("{}")
            }
            path.startsWith("/o/") && request.method == "PUT" -> {
                if (failPuts.getAndDecrement() > 0) return MockResponse().setResponseCode(503)
                assertEquals("1", request.getHeader("x-test"))
                puts.incrementAndGet()
                objects[key] = request.body.readByteArray()
                MockResponse()
            }
            path.startsWith("/o/") ->
                objects[key]?.let { MockResponse().setBody(Buffer().write(it)) } ?: MockResponse().setResponseCode(404)
            else -> MockResponse().setResponseCode(404)
        }
    }
}

/** [TransferRunner] against the real engine and a stand-in files API: what TransferWorker does under WorkManager. */
class TransferRunnerTest {
    private val files = FakeFiles()
    private val dir = createTempDirectory("teisync-runner").toFile()

    @Before
    fun start() {
        files.server.dispatcher = files
        files.server.start()
    }

    @After
    fun stop() {
        files.server.shutdown()
        dir.deleteRecursively()
    }

    private fun open(name: String) = TeisyncClient(schema, files = FilesConfig(File(dir, name).path, url = files.url))

    @Test
    fun uploadsRetryWithTheEnginesBackoffThenCommitAndDownloadsLandChecked() = test {
        val photo = ByteString.copyFrom(ByteArray(9_000_000) { (it * 31 + it / 4093).toByte() })
        val value = open("a").use { a ->
            // Two whole chunks, a short one and the manifest. The first request fails: the file goes back to the
            // engine's queue, and the run says when it is due again.
            val value = a.attach(newSpace(), photo, "image/jpeg", name = "ride.jpg")
            files.failPuts.set(1)
            val first = TransferRunner(a).runUploads()
            assertEquals(4, first.sent)
            assertTrue(first.nextAtMs > System.currentTimeMillis())
            assertTrue(first.onMetered)
            assertEquals(1, a.uploadState(value)?.attempts)
            assertEquals(0, files.commits.get())
            // When it is due, only the missing object goes, and the engine commits.
            delay(first.nextAtMs - System.currentTimeMillis() + 200)
            val second = TransferRunner(a).runUploads()
            assertEquals(1, second.sent)
            assertEquals(0L, second.nextAtMs)
            assertEquals(UploadPhase.UPLOAD_PHASE_DONE, a.uploadState(value)?.phase)
            assertEquals(1, files.commits.get())
            assertEquals(4, files.puts.get())
            value
        }
        open("b").use { b ->
            val out = File(dir, "out").apply { mkdirs() }
            val dest = File(out, "ride.jpg")
            assertTrue(TransferRunner(b).runDownload(value, dest.path))
            assertEquals(photo, ByteString.copyFrom(dest.readBytes()))
        }
    }

    @Test
    fun aStoppedRunGivesItsFilesBackToTheEngine() = test {
        open("a").use { a ->
            val value = a.attach(newSpace(), ByteString.copyFrom(ByteArray(9_000_000) { it.toByte() }), "video/mp4")
            val calls = AtomicInteger()
            // The first request goes, the second hangs until WorkManager stops the worker.
            val runner = TransferRunner(a) { _, abort ->
                if (calls.getAndIncrement() == 0) {
                    null
                } else {
                    // A socket blocked in a write ignores interrupts: closing it is what ends the request.
                    val gone = java.util.concurrent.CountDownLatch(1)
                    abort { gone.countDown() }
                    gone.await(20, java.util.concurrent.TimeUnit.SECONDS)
                    "closed"
                }
            }
            val job = launch { runner.runUploads() }
            while (calls.get() < 2) delay(20)
            val stopped = System.nanoTime()
            job.cancel()
            job.join()
            assertTrue("closed, not waited out", System.nanoTime() - stopped < 10_000_000_000L)
            // Back in the queue with backoff, not leased for a day.
            assertEquals(1, a.uploadState(value)?.attempts)
            assertEquals(UploadPhase.UPLOAD_PHASE_QUEUED, a.uploadState(value)?.phase)
        }
    }
}
