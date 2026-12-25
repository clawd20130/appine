package io.github.mthli.appine

import android.content.Context
import android.os.Build
import android.os.PerformanceHintManager
import androidx.annotation.RequiresApi

internal object DisplayPerfHintMath {
    const val MIN_DURATION_NS = 1_000_000L
    const val MAX_DURATION_NS = 50_000_000L
    const val DEFAULT_TARGET_NS = 8_333_333L
    const val THREAD_SYNC_RETRY_NS = 500_000_000L

    fun targetWorkDurationNanos(refreshMhz: Int): Long {
        if (refreshMhz <= 0) return DEFAULT_TARGET_NS
        val clampedMhz = refreshMhz.coerceIn(1_000, 1_000_000).toLong()
        return (1_000_000_000_000L / clampedMhz).coerceIn(MIN_DURATION_NS, MAX_DURATION_NS)
    }

    fun reportedWorkDurationNanos(frameIntervalNs: Long, targetNs: Long): Long? {
        if (frameIntervalNs <= 0L || frameIntervalNs > MAX_DURATION_NS * 2L) return null
        return frameIntervalNs.coerceIn(MIN_DURATION_NS, MAX_DURATION_NS.coerceAtLeast(targetNs))
    }

    fun shouldRetryThreadSync(nowNs: Long, lastAttemptNs: Long): Boolean =
        lastAttemptNs <= 0L || (nowNs - lastAttemptNs) >= THREAD_SYNC_RETRY_NS
}

internal class DisplayPerfHintSession(context: Context) {
    private val manager: PerformanceHintManager? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { context.getSystemService(PerformanceHintManager::class.java) }.getOrNull()
        } else {
            null
        }

    private var session: PerformanceHintManager.Session? = null
    private var registeredTids: IntArray = IntArray(0)
    private var targetNs: Long = DisplayPerfHintMath.DEFAULT_TARGET_NS
    private var lastFrameNs: Long = 0L
    private var lastSyncAttemptNs: Long = 0L

    fun shouldSyncThreads(nowNs: Long): Boolean {
        if (manager == null) return false
        if (session != null && registeredTids.size >= 2) return false
        if (!DisplayPerfHintMath.shouldRetryThreadSync(nowNs, lastSyncAttemptNs)) return false
        lastSyncAttemptNs = nowNs
        return true
    }

    fun sync(tids: IntArray?, refreshMhz: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val mgr = manager ?: return
        val newTarget = DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz)
        val cleanTids = tids?.filter { it > 0 }?.distinct()?.toIntArray() ?: IntArray(0)
        if (cleanTids.isEmpty()) return

        if (session == null) {
            createSession(mgr, cleanTids, newTarget)
            return
        }
        updateRefreshRate(refreshMhz)
        if (!cleanTids.contentEquals(registeredTids)) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                if (runCatching { session?.setThreads(cleanTids) }.isSuccess) {
                    registeredTids = cleanTids
                }
            } else {
                close()
                createSession(mgr, cleanTids, newTarget)
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private fun createSession(mgr: PerformanceHintManager, tids: IntArray, newTarget: Long) {
        targetNs = newTarget
        val created = runCatching { mgr.createHintSession(tids, targetNs) }.getOrNull()
        session = created
        if (created != null) {
            registeredTids = tids
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                disablePowerEfficiencyApi35(created)
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun disablePowerEfficiencyApi35(s: PerformanceHintManager.Session) {
        runCatching { s.setPreferPowerEfficiency(false) }
    }

    fun updateRefreshRate(refreshMhz: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val newTarget = DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz)
        if (newTarget == targetNs) return
        if (session == null) {
            targetNs = newTarget
            return
        }
        if (runCatching { session?.updateTargetWorkDuration(newTarget) }.isSuccess) {
            targetNs = newTarget
        }
    }

    fun reportActiveVsync(frameTimeNanos: Long) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val s = session ?: return
        val prev = lastFrameNs
        lastFrameNs = frameTimeNanos
        if (prev <= 0L) return
        val intervalNs = frameTimeNanos - prev
        val reported = DisplayPerfHintMath.reportedWorkDurationNanos(intervalNs, targetNs) ?: return
        runCatching { s.reportActualWorkDuration(reported) }
    }

    fun resetFrameTiming() {
        lastFrameNs = 0L
    }

    fun close() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { session?.close() }
        }
        session = null
        registeredTids = IntArray(0)
        lastFrameNs = 0L
        lastSyncAttemptNs = 0L
    }
}
