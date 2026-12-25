package io.github.mthli.appine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisplayPerfHintTest {

    @Test
    fun targetWorkDurationMatchesRefreshRateAndClampsBounds() {
        assertEquals(8_333_333L, DisplayPerfHintMath.targetWorkDurationNanos(120_000))
        assertEquals(16_666_666L, DisplayPerfHintMath.targetWorkDurationNanos(60_000))
        assertEquals(11_111_111L, DisplayPerfHintMath.targetWorkDurationNanos(90_000))
        assertEquals(DisplayPerfHintMath.DEFAULT_TARGET_NS, DisplayPerfHintMath.targetWorkDurationNanos(0))
        assertEquals(DisplayPerfHintMath.MIN_DURATION_NS, DisplayPerfHintMath.targetWorkDurationNanos(2_000_000))
    }

    @Test
    fun threadSyncRetriesRespectConfiguredIntervals() {
        assertTrue(DisplayPerfHintMath.shouldRetryThreadSync(1_000_000_000L, 0L))
        assertFalse(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + 50_000_000L,
                1_000_000_000L,
                DisplayPerfHintMath.NULL_SESSION_RETRY_NS,
            ),
        )
        assertTrue(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + DisplayPerfHintMath.NULL_SESSION_RETRY_NS,
                1_000_000_000L,
                DisplayPerfHintMath.NULL_SESSION_RETRY_NS,
            ),
        )
        assertFalse(DisplayPerfHintMath.shouldRetryThreadSync(1_100_000_000L, 1_000_000_000L))
        assertTrue(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + DisplayPerfHintMath.THREAD_SYNC_RETRY_NS,
                1_000_000_000L,
            ),
        )
        assertFalse(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + DisplayPerfHintMath.THREAD_SYNC_RETRY_NS,
                1_000_000_000L,
                DisplayPerfHintMath.ACTIVE_THREAD_RESYNC_NS,
            ),
        )
        assertTrue(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + DisplayPerfHintMath.ACTIVE_THREAD_RESYNC_NS,
                1_000_000_000L,
                DisplayPerfHintMath.ACTIVE_THREAD_RESYNC_NS,
            ),
        )
    }

    @Test
    fun packedVsyncOutcomeRoundTripsFlagsAndWorkDuration() {
        val duration = 16_666_666L
        val packed = (duration shl DisplayPerfHintMath.TICK_WORK_DURATION_SHIFT) or
            DisplayPerfHintMath.TICK_FLAG_KEEP_ARMED or
            DisplayPerfHintMath.TICK_FLAG_RESYNC_TIDS or
            DisplayPerfHintMath.TICK_FLAG_WORKLOAD_SPIKE

        assertTrue(DisplayPerfHintMath.isKeepArmed(packed))
        assertTrue(DisplayPerfHintMath.shouldResyncTids(packed))
        assertTrue(DisplayPerfHintMath.hasWorkloadSpike(packed))
        assertFalse(DisplayPerfHintMath.isIdleCooldown(packed))
        assertEquals(duration, DisplayPerfHintMath.unpackWorkDurationNanos(packed))

        val idle = DisplayPerfHintMath.TICK_FLAG_IDLE_COOLDOWN
        assertFalse(DisplayPerfHintMath.isKeepArmed(idle))
        assertTrue(DisplayPerfHintMath.isIdleCooldown(idle))
        assertEquals(0L, DisplayPerfHintMath.unpackWorkDurationNanos(idle))
    }

    @Test
    fun venusPidRegistryRefcountsOverlappingConnections() {
        VenusPidRegistry.resetForTest()
        try {
            assertEquals(0, VenusPidRegistry.currentPid)
            // Probe connection opens and closes while persistent compositor context stays alive.
            VenusPidRegistry.acquire(4200)
            VenusPidRegistry.acquire(4200)
            assertEquals(4200, VenusPidRegistry.currentPid)
            VenusPidRegistry.release(4200)
            assertEquals(4200, VenusPidRegistry.currentPid)

            // Secondary process joins, then closes -> falls back to still-active 4200.
            VenusPidRegistry.acquire(4300)
            assertEquals(4300, VenusPidRegistry.currentPid)
            VenusPidRegistry.release(4300)
            assertEquals(4200, VenusPidRegistry.currentPid)

            // Last connection closes -> clears cleanly to 0.
            VenusPidRegistry.release(4200)
            assertEquals(0, VenusPidRegistry.currentPid)
        } finally {
            VenusPidRegistry.resetForTest()
        }
    }
}
