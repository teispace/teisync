package com.teispace.teisync

import com.teispace.teisync.proto.client.v1.Error as ErrorMessage
import org.junit.Assert.assertEquals
import org.junit.Test

// Decoding the engine's client.v1 Error needs no engine.

class ErrorTest {
    @Test
    fun anErrorCarriesTheServersWait() {
        val encoded = ErrorMessage.newBuilder()
            .setCode(ErrorCode.ERROR_CODE_QUOTA)
            .setMessage("slow down")
            .setRetryAfterMs(1500)
            .build()
            .toByteArray()
        val e = decodeError(encoded)
        assertEquals(ErrorCode.ERROR_CODE_QUOTA, e.code)
        assertEquals("slow down", e.detail)
        assertEquals(1500L, e.retryAfterMs)
    }

    @Test
    fun anErrorWithoutAWaitHasZero() {
        val encoded = ErrorMessage.newBuilder().setCode(ErrorCode.ERROR_CODE_RETRY).build().toByteArray()
        assertEquals(0L, decodeError(encoded).retryAfterMs)
        assertEquals(0L, TeisyncException(ErrorCode.ERROR_CODE_INVALID, "bad").retryAfterMs)
    }
}
