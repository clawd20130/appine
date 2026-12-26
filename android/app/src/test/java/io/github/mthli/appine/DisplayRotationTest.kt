package io.github.mthli.appine

import android.view.Surface
import io.github.mthli.appine.DisplayActivity.Companion.needsRotationReattach
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisplayRotationTest {

    @Test
    fun reattachesOnHalfTurnRotations() {
        val halfTurns = listOf(
            Surface.ROTATION_0 to Surface.ROTATION_180,
            Surface.ROTATION_180 to Surface.ROTATION_0,
            Surface.ROTATION_90 to Surface.ROTATION_270,
            Surface.ROTATION_270 to Surface.ROTATION_90,
        )
        for ((prev, cur) in halfTurns) {
            assertTrue(
                "rectangular half turn $prev -> $cur must reattach",
                needsRotationReattach(prev, cur, 2650, 1264),
            )
            assertTrue(
                "square half turn $prev -> $cur must reattach",
                needsRotationReattach(prev, cur, 1080, 1080),
            )
        }
    }

    @Test
    fun reattachesOnSquareSurfaceQuarterTurnsOnly() {
        val quarterTurns = listOf(
            Surface.ROTATION_0 to Surface.ROTATION_90,
            Surface.ROTATION_0 to Surface.ROTATION_270,
            Surface.ROTATION_90 to Surface.ROTATION_0,
            Surface.ROTATION_90 to Surface.ROTATION_180,
            Surface.ROTATION_180 to Surface.ROTATION_90,
            Surface.ROTATION_180 to Surface.ROTATION_270,
            Surface.ROTATION_270 to Surface.ROTATION_0,
            Surface.ROTATION_270 to Surface.ROTATION_180,
        )
        for ((prev, cur) in quarterTurns) {
            assertFalse(
                "rectangular quarter turn $prev -> $cur should rely on surfaceChanged",
                needsRotationReattach(prev, cur, 1264, 2650),
            )
            assertTrue(
                "square quarter turn $prev -> $cur has unchanged SurfaceView dimensions",
                needsRotationReattach(prev, cur, 1080, 1080),
            )
        }
    }

    @Test
    fun ignoresZeroSizedNoOpAndInvalidRotations() {
        val rotations = listOf(
            Surface.ROTATION_0,
            Surface.ROTATION_90,
            Surface.ROTATION_180,
            Surface.ROTATION_270,
        )
        for (rot in rotations) {
            assertFalse(needsRotationReattach(rot, rot, 1080, 1080))
            assertFalse(needsRotationReattach(-1, rot, 1080, 1080))
            assertFalse(needsRotationReattach(rot, -1, 1080, 1080))
            assertFalse(needsRotationReattach(4, rot, 1080, 1080))
            assertFalse(needsRotationReattach(rot, 4, 1080, 1080))
        }
        assertFalse(needsRotationReattach(Surface.ROTATION_0, Surface.ROTATION_180, 0, 0))
        assertFalse(needsRotationReattach(Surface.ROTATION_0, Surface.ROTATION_90, 0, 0))
        assertFalse(needsRotationReattach(Surface.ROTATION_0, Surface.ROTATION_180, 1080, 0))
        assertFalse(needsRotationReattach(Surface.ROTATION_0, Surface.ROTATION_180, 0, 1080))
    }
}
