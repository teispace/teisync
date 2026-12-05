package com.teispace.teisync

import com.google.protobuf.ByteString
import java.nio.ByteBuffer
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

// These tests drive the real engine: the host build of the JNI shim (target/debug/libteisync_jni), loaded through
// the `teisync.library.path` system property that build.gradle.kts sets.

private val schema = """
    version = 1
    [collections.note]
    id = 1
    fields = { body = { tag = 1, type = "text" } }
    [collections.prefs]
    id = 2
    kind = "kv"
""".trimIndent()

private fun newSpace(): ByteString {
    val u = UUID.randomUUID()
    return ByteString.copyFrom(ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array())
}

private fun test(block: suspend kotlinx.coroutines.CoroutineScope.() -> Unit) =
    runBlocking(Dispatchers.Default) { withTimeout(20_000) { block() } }

class TeisyncClientTest {
    @Test
    fun openWriteRead() = test {
        TeisyncClient(schema).use { client ->
            assertEquals(16, client.deviceId.size())
            assertFalse(TeisyncClient.version.isEmpty())
            val space = newSpace()

            val reply = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("hi from Kotlin")))))
            assertEquals(1, reply.createdCount)
            val id = reply.getCreated(0)

            assertEquals("hi from Kotlin", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)
            assertEquals(1, client.list(space, "note").size)
            val rows = client.query("SELECT body, ?1 FROM c_note", listOf(Values.int(7)))
            assertEquals(1, rows.size)
            assertEquals("hi from Kotlin", rows[0].first().textValue)
            assertEquals(7L, rows[0].last().i64Value)

            client.write(space, listOf(Ops.set("note", id, "body", Values.text("edited"))))
            assertEquals("edited", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)
            client.write(space, listOf(Ops.delete("note", id)))
            assertTrue(client.list(space, "note").isEmpty())
            assertEquals(1, client.list(space, "note", trash = true).size)

            assertNull(client.get(space, "note", newSpace()))
            assertNull(client.kvGet(space, "prefs", ByteString.copyFromUtf8("theme")))

            client.start()
            client.setToken("token")
            client.stop()
        }
    }

    @Test
    fun errorsCarryCodes() = test {
        TeisyncClient(schema).use { client ->
            try {
                client.list(newSpace(), "missing")
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }
            try {
                client.write(ByteString.copyFromUtf8("short"), listOf(Ops.create("note", emptyMap())))
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
        }
        try {
            TeisyncClient("not = [valid")
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
    }

    @Test
    fun jsonSchemasOpen() = test {
        val json = """{"version":1,"collections":{"note":{"id":1,"fields":{"body":{"tag":1,"type":"text"}}}}}"""
        TeisyncClient(json, format = SchemaFormat.JSON).use { client ->
            assertTrue(client.list(newSpace(), "note").isEmpty())
        }
    }

    @Test
    fun streams() = test {
        val client = TeisyncClient(schema)
        assertEquals(SyncStatus.SYNC_STATUS_STOPPED, client.status().first())

        val space = newSpace()
        // Started undispatched, each collector has opened its engine stream and asked for an item before the
        // writes. Three writes, one credit at a time: each item is asked for, then delivered.
        val items = async(start = CoroutineStart.UNDISPATCHED) { client.changes().take(3).toList() }
        val first = async(start = CoroutineStart.UNDISPATCHED) { client.changes().first() }
        repeat(3) { client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("n$it"))))) }
        assertEquals("note", first.await().getRecords(0).collection)
        val seen = items.await()
        assertEquals(3, seen.size)
        assertTrue(seen.all { it.getRecords(0).collection == "note" && it.getRecords(0).idsCount == 1 })

        // Closing the client ends a stream in flight with a CancellationException.
        val pending = async(start = CoroutineStart.UNDISPATCHED) {
            try {
                client.changes().collect {}
                "ended"
            } catch (_: CancellationException) {
                "cancelled"
            }
        }
        client.close()
        assertEquals("cancelled", pending.await())
    }

    @Test
    fun cancellingTheCollectorCancelsTheStream() = test {
        TeisyncClient(schema).use { client ->
            val seen = mutableListOf<SyncStatus>()
            val job = launch { client.status().collect { seen += it } }
            while (seen.isEmpty()) kotlinx.coroutines.delay(10)
            job.cancelAndJoin()
            assertTrue(job.isCancelled)
            // The client still works after a cancelled stream.
            assertEquals(SyncStatus.SYNC_STATUS_STOPPED, client.status().first())
        }
    }

    @Test
    fun cancellingACallReturnsPromptly() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            repeat(50) {
                val job = launch { client.list(space, "note") }
                job.cancelAndJoin()
            }
            // Calls that were cancelled leave the engine usable.
            assertTrue(client.list(space, "note").isEmpty())
        }
    }

    @Test
    fun aClosedClientRefusesCalls() = test {
        val client = TeisyncClient(schema)
        client.close()
        client.close()
        try {
            client.list(newSpace(), "note")
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
        try {
            client.status().first()
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
    }

    @Test
    fun concurrentCallsAndClose() = test {
        // Many coroutines call while another closes: each call either completes, fails as closed, or is cancelled;
        // nothing crashes or hangs. A call whose blocking work had not started when the engine closed currently ends
        // INTERNAL "task N was cancelled" rather than CANCELLED (crates/capi engine.rs maps the JoinError to
        // Internal); accepted here until the engine reports it as CANCELLED.
        repeat(5) {
            val client = TeisyncClient(schema)
            val space = newSpace()
            val calls = List(32) {
                async {
                    try {
                        client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("x")))))
                        "ok"
                    } catch (e: TeisyncException) {
                        if (e.code == ErrorCode.ERROR_CODE_INTERNAL && e.detail.endsWith("was cancelled")) {
                            "cancelled"
                        } else {
                            e.code.name
                        }
                    } catch (_: CancellationException) {
                        "cancelled"
                    }
                }
            }
            client.close()
            val outcomes = calls.map { it.await() }.toSet()
            assertTrue(outcomes.toString(), outcomes.all { it in setOf("ok", "ERROR_CODE_INVALID", "cancelled") })
        }
    }
}
