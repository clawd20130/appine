package io.github.mthli.appine

import android.view.Surface
import io.github.mthli.appine.DisplayActivity.Companion.isHalfTurnRotation
import io.github.mthli.appine.DisplayActivity.Companion.needsRotationReattach
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisplayRotationTest {

    @Test
    fun detectsHalfTurnRotationsWithoutSurfaceSizeChange() {
        assertTrue(isHalfTurnRotation(Surface.ROTATION_0, Surface.ROTATION_180))
        assertTrue(isHalfTurnRotation(Surface.ROTATION_180, Surface.ROTATION_0))
        assertTrue(isHalfTurnRotation(Surface.ROTATION_90, Surface.ROTATION_270))
        assertTrue(isHalfTurnRotation(Surface.ROTATION_270, Surface.ROTATION_90))
    }

    @Test
    fun ignoresQuarterTurnsNoOpsAndInvalidRotations() {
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
            assertFalse("quarter turn $prev -> $cur should rely on surfaceChanged", isHalfTurnRotation(prev, cur))
            assertFalse(
                "rectangular quarter turn $prev -> $cur should rely on surfaceChanged",
                needsRotationReattach(prev, cur, 1264, 2650),
            )
            assertTrue(
                "square quarter turn $prev -> $cur has unchanged SurfaceView dimensions",
                needsRotationReattach(prev, cur, 1080, 1080),
            )
            assertFalse(
                "zero-sized surface must not treat quarter turn as square",
                needsRotationReattach(prev, cur, 0, 0),
            )
        }
        for (rot in listOf(Surface.ROTATION_0, Surface.ROTATION_90, Surface.ROTATION_180, Surface.ROTATION_270)) {
            assertFalse(isHalfTurnRotation(rot, rot))
            assertFalse(isHalfTurnRotation(-1, rot))
            assertFalse(isHalfTurnRotation(rot, -1))
            assertFalse(isHalfTurnRotation(4, rot))
            assertFalse(isHalfTurnRotation(rot, 4))
            assertFalse(needsRotationReattach(rot, rot, 1080, 1080))
            assertFalse(needsRotationReattach(-1, rot, 1080, 1080))
            assertFalse(needsRotationReattach(rot, -1, 1080, 1080))
            assertFalse(needsRotationReattach(4, rot, 1080, 1080))
            assertFalse(needsRotationReattach(rot, 4, 1080, 1080))
        }
        assertTrue(needsRotationReattach(Surface.ROTATION_90, Surface.ROTATION_270, 2650, 1264))
        assertTrue(needsRotationReattach(Surface.ROTATION_0, Surface.ROTATION_180, 1080, 1080))
    }
}
