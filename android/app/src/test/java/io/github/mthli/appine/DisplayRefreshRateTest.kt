package io.github.mthli.appine

import io.github.mthli.appine.DisplayActivity.Companion.DisplayModeCandidate
import io.github.mthli.appine.DisplayActivity.Companion.refreshRateToMhz
import io.github.mthli.appine.DisplayActivity.Companion.selectPreferredDisplayModeId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DisplayRefreshRateTest {

    @Test
    fun selectsHighestRefreshRateAtMatchingPhysicalResolution() {
        val current = DisplayModeCandidate(modeId = 1, physicalWidth = 1264, physicalHeight = 2650, refreshRate = 60f)
        val supported = listOf(
            current,
            DisplayModeCandidate(modeId = 2, physicalWidth = 1264, physicalHeight = 2650, refreshRate = 90f),
            DisplayModeCandidate(modeId = 3, physicalWidth = 1264, physicalHeight = 2650, refreshRate = 120f),
            // Higher refresh rate at a different resolution must be ignored.
            DisplayModeCandidate(modeId = 4, physicalWidth = 720, physicalHeight = 1600, refreshRate = 144f),
        )
        assertEquals(3, selectPreferredDisplayModeId(current, supported))
    }

    @Test
    fun prefersSeamlessSwitchingGroupOverNonSeamlessMode() {
        val current = DisplayModeCandidate(
            modeId = 3,
            physicalWidth = 1264,
            physicalHeight = 2780,
            refreshRate = 90f,
            hasSeamlessGroup = false,
        )
        val supported = listOf(
            DisplayModeCandidate(1, 1264, 2780, 120f, hasSeamlessGroup = true),
            DisplayModeCandidate(2, 1264, 2780, 165f, hasSeamlessGroup = false),
            current,
            DisplayModeCandidate(4, 1264, 2780, 60f, hasSeamlessGroup = true),
        )
        assertEquals(1, selectPreferredDisplayModeId(current, supported))
    }

    @Test
    fun preservesCurrentModeOnHighestRefreshRateTie() {
        val current = DisplayModeCandidate(
            modeId = 2,
            physicalWidth = 1264,
            physicalHeight = 2780,
            refreshRate = 120f,
            hasSeamlessGroup = true,
        )
        val supported = listOf(
            DisplayModeCandidate(1, 1264, 2780, 120f, hasSeamlessGroup = true),
            current,
            DisplayModeCandidate(3, 1264, 2780, 60f, hasSeamlessGroup = true),
        )
        assertEquals(2, selectPreferredDisplayModeId(current, supported))
    }

    @Test
    fun prefersSeamlessModeOverNonSeamlessCurrentAtSameRate() {
        val current = DisplayModeCandidate(
            modeId = 2,
            physicalWidth = 1264,
            physicalHeight = 2780,
            refreshRate = 120f,
            hasSeamlessGroup = false,
        )
        val supported = listOf(
            DisplayModeCandidate(1, 1264, 2780, 120f, hasSeamlessGroup = true),
            current,
        )
        assertEquals(1, selectPreferredDisplayModeId(current, supported))
    }

    @Test
    fun preservesResolutionWhenHigherRateDiffersInSize() {
        val current = DisplayModeCandidate(modeId = 10, physicalWidth = 1440, physicalHeight = 3200, refreshRate = 60f)
        val supported = listOf(
            DisplayModeCandidate(modeId = 11, physicalWidth = 1080, physicalHeight = 2400, refreshRate = 120f),
            current,
        )
        assertEquals(10, selectPreferredDisplayModeId(current, supported))
    }

    @Test
    fun handlesSingleModeEmptyAndInvalidRates() {
        val current = DisplayModeCandidate(modeId = 1, physicalWidth = 1080, physicalHeight = 2400, refreshRate = 60f)
        assertEquals(1, selectPreferredDisplayModeId(current, listOf(current)))
        assertNull(selectPreferredDisplayModeId(current, emptyList()))
        assertNull(
            selectPreferredDisplayModeId(
                current,
                listOf(
                    DisplayModeCandidate(2, 1080, 2400, 0f),
                    DisplayModeCandidate(3, 1080, 2400, Float.NaN),
                    DisplayModeCandidate(4, 1080, 2400, Float.POSITIVE_INFINITY),
                ),
            ),
        )
    }

    @Test
    fun convertsRefreshRateToMillihertzWithRoundingAndBounds() {
        assertEquals(60_000, refreshRateToMhz(60f))
        assertEquals(120_000, refreshRateToMhz(120f))
        assertEquals(119_980, refreshRateToMhz(119.98f))
        assertEquals(59_940, refreshRateToMhz(59.94f))
        assertEquals(1_000, refreshRateToMhz(0.1f))
        assertEquals(1_000_000, refreshRateToMhz(2_000f))
        assertEquals(0, refreshRateToMhz(0f))
        assertEquals(0, refreshRateToMhz(-60f))
        assertEquals(0, refreshRateToMhz(Float.NaN))
        assertEquals(0, refreshRateToMhz(Float.POSITIVE_INFINITY))
    }
}
