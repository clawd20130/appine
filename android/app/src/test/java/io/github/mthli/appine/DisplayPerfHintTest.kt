package io.github.mthli.appine

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DisplayPerfHintTest {

    @Test
    fun targetWorkDurationMatchesRefreshRateAndClampsBounds() {
        assertEquals(8_333_333L, DisplayPerfHintMath.targetWorkDurationNanos(120_000))
        assertEquals(16_666_666L, DisplayPerfHintMath.targetWorkDurationNanos(60_000))
        assertEquals(11_111_111L, DisplayPerfHintMath.targetWorkDurationNanos(90_000))
        assertEquals(DisplayPerfHintMath.DEFAULT_TARGET_NS, DisplayPerfHintMath.targetWorkDurationNanos(0))
        assertEquals(
            DisplayPerfHintMath.MIN_TARGET_DURATION_NS,
            DisplayPerfHintMath.targetWorkDurationNanos(2_000_000),
        )
        assertEquals(
            DisplayPerfHintMath.MAX_TARGET_DURATION_NS,
            DisplayPerfHintMath.targetWorkDurationNanos(1_000),
        )
    }

    @Test
    fun reportedWorkDurationPreservesLightFramesClampsOverrunsAndFiltersOutliers() {
        assertNull(DisplayPerfHintMath.reportedWorkDurationNanos(0L))
        assertNull(DisplayPerfHintMath.reportedWorkDurationNanos(-1_000L))
        assertNull(
            DisplayPerfHintMath.reportedWorkDurationNanos(DisplayPerfHintMath.MAX_VALID_WORK_NS + 1L),
        )
        // Sub-millisecond frames keep their real duration instead of being inflated to 1 ms.
        assertEquals(1L, DisplayPerfHintMath.reportedWorkDurationNanos(1L))
        assertEquals(250_000L, DisplayPerfHintMath.reportedWorkDurationNanos(250_000L))
        assertEquals(12_500_000L, DisplayPerfHintMath.reportedWorkDurationNanos(12_500_000L))
        assertEquals(
            DisplayPerfHintMath.MAX_REPORTED_WORK_NS,
            DisplayPerfHintMath.reportedWorkDurationNanos(DisplayPerfHintMath.MAX_VALID_WORK_NS),
        )
    }

    @Test
    fun packedVsyncOutcomeRoundTripsFlagsAndWorkDuration() {
        val duration = 16_666_666L
        val packed = (duration shl DisplayPerfHintMath.TICK_WORK_DURATION_SHIFT) or
            DisplayPerfHintMath.TICK_FLAG_KEEP_ARMED

        assertTrue(DisplayPerfHintMath.isKeepArmed(packed))
        assertFalse(DisplayPerfHintMath.isIdleCooldown(packed))
        assertEquals(duration, DisplayPerfHintMath.unpackWorkDurationNanos(packed))

        val idle = DisplayPerfHintMath.TICK_FLAG_IDLE_COOLDOWN
        assertFalse(DisplayPerfHintMath.isKeepArmed(idle))
        assertTrue(DisplayPerfHintMath.isIdleCooldown(idle))
        assertEquals(0L, DisplayPerfHintMath.unpackWorkDurationNanos(idle))
    }

    @Test
    fun threadSyncRetriesAreThrottledAndSessionCreateFailuresAreCapped() {
        assertTrue(DisplayPerfHintMath.shouldRetryThreadSync(1_000_000_000L, 0L))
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
                DisplayPerfHintMath.ACTIVE_VENUS_RESYNC_NS,
            ),
        )
        assertTrue(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + DisplayPerfHintMath.ACTIVE_VENUS_RESYNC_NS,
                1_000_000_000L,
                DisplayPerfHintMath.ACTIVE_VENUS_RESYNC_NS,
            ),
        )

        assertTrue(DisplayPerfHintMath.canRetrySessionCreate(0))
        assertTrue(DisplayPerfHintMath.canRetrySessionCreate(DisplayPerfHintMath.MAX_CREATE_FAILURES - 1))
        assertFalse(DisplayPerfHintMath.canRetrySessionCreate(DisplayPerfHintMath.MAX_CREATE_FAILURES))
    }

    @Test
    fun sanitizeThreadIdsAndOrderInsensitiveComparison() {
        assertArrayEquals(intArrayOf(), DisplayPerfHintMath.sanitizeThreadIds(null))
        assertArrayEquals(intArrayOf(), DisplayPerfHintMath.sanitizeThreadIds(intArrayOf(0, -1, -42)))
        assertArrayEquals(
            intArrayOf(101, 202),
            DisplayPerfHintMath.sanitizeThreadIds(intArrayOf(0, 101, -5, 202, 101)),
        )

        assertTrue(DisplayPerfHintMath.sameThreadSet(intArrayOf(101, 202, 303), intArrayOf(101, 303, 202)))
        assertFalse(DisplayPerfHintMath.sameThreadSet(intArrayOf(101, 202), intArrayOf(101, 202, 303)))
        assertFalse(DisplayPerfHintMath.sameThreadSet(intArrayOf(101, 202), intArrayOf(101, 203)))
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
