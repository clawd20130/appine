package io.github.mthli.appine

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
        assertEquals(DisplayPerfHintMath.MIN_DURATION_NS, DisplayPerfHintMath.targetWorkDurationNanos(2_000_000))
    }

    @Test
    fun reportedWorkDurationFiltersIdleGapsAndThrottlesThreadSyncRetries() {
        val target120 = DisplayPerfHintMath.targetWorkDurationNanos(120_000)
        assertNull(DisplayPerfHintMath.reportedWorkDurationNanos(0L, target120))
        assertNull(DisplayPerfHintMath.reportedWorkDurationNanos(200_000_000L, target120))
        assertEquals(16_666_666L, DisplayPerfHintMath.reportedWorkDurationNanos(16_666_666L, target120))
        assertEquals(
            DisplayPerfHintMath.MAX_DURATION_NS,
            DisplayPerfHintMath.reportedWorkDurationNanos(80_000_000L, target120),
        )

        assertTrue(DisplayPerfHintMath.shouldRetryThreadSync(1_000_000_000L, 0L))
        assertFalse(DisplayPerfHintMath.shouldRetryThreadSync(1_100_000_000L, 1_000_000_000L))
        assertTrue(
            DisplayPerfHintMath.shouldRetryThreadSync(
                1_000_000_000L + DisplayPerfHintMath.THREAD_SYNC_RETRY_NS,
                1_000_000_000L,
            ),
        )
    }
}
