package com.teispace.teisync

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** How [BackgroundTransfers] schedules [TransferWorker] with WorkManager (Robolectric; no device). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BackgroundTransfersTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val work: WorkManager get() = WorkManager.getInstance(context)

    @Before
    fun setUp() {
        val config = Configuration.Builder().setExecutor(SynchronousExecutor()).build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
    }

    @Test
    fun uploadsWaitForTheNetworkAndBatteryThePolicyAllows() {
        BackgroundTransfers.handOffUploads(context, onMetered = false, onLowPower = false)
        val info = work.getWorkInfosForUniqueWork(BackgroundTransfers.UPLOADS).get().single()
        assertEquals(NetworkType.UNMETERED, info.constraints.requiredNetworkType)
        assertTrue(info.constraints.requiresBatteryNotLow())
        assertTrue(BackgroundTransfers.UPLOADS in info.tags)
        // Asked again while it waits: still one.
        BackgroundTransfers.handOffUploads(context)
        assertEquals(1, work.getWorkInfosForUniqueWork(BackgroundTransfers.UPLOADS).get().size)
    }

    @Test
    fun theNextRunIsWhenTheEngineSaysTheNextUploadIsDue() {
        val due = System.currentTimeMillis() + 60_000
        BackgroundTransfers.scheduleNext(context, UploadRun(due, onMetered = true, onLowPower = true, sent = 4), self = false)
        val info = work.getWorkInfosForUniqueWork(BackgroundTransfers.RETRY).get().single()
        assertTrue("${info.initialDelayMillis}", info.initialDelayMillis in 50_000..60_000)
        assertEquals(NetworkType.CONNECTED, info.constraints.requiredNetworkType)
        assertFalse(info.constraints.requiresBatteryNotLow())
        assertTrue(BackgroundTransfers.RETRY in info.tags)
        // Nothing waits: nothing is scheduled.
        BackgroundTransfers.scheduleNext(context, UploadRun(0, onMetered = true, onLowPower = false, sent = 0), self = false)
        assertEquals(1, work.getWorkInfosForUniqueWork(BackgroundTransfers.RETRY).get().size)
    }

    @Test
    fun aWorkerNeedsTheAppToProvideTheClient() = runBlocking {
        // The test application isn't a TeisyncClientProvider.
        val worker = TestListenableWorkerBuilder<TransferWorker>(context).build()
        assertEquals(ListenableWorker.Result.failure(), worker.doWork())
    }
}
