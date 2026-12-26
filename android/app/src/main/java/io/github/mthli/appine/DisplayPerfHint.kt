package io.github.mthli.appine

import android.content.Context
import android.os.Build
import android.os.PerformanceHintManager
import androidx.annotation.RequiresApi

internal object DisplayPerfHintMath {
    const val MIN_TARGET_DURATION_NS = 1_000_000L
    const val MAX_TARGET_DURATION_NS = 50_000_000L
    const val DEFAULT_TARGET_NS = 16_666_666L
    const val MIN_REPORTED_WORK_NS = 1L
    const val MAX_REPORTED_WORK_NS = 100_000_000L
    const val MAX_VALID_WORK_NS = 500_000_000L
    const val THREAD_SYNC_RETRY_NS = 500_000_000L
    const val MAX_CREATE_FAILURES = 3
    const val EXPECTED_THREAD_COUNT = 2

    fun targetWorkDurationNanos(refreshMhz: Int): Long {
        if (refreshMhz <= 0) return DEFAULT_TARGET_NS
        val clampedMhz = refreshMhz.coerceIn(1_000, 1_000_000).toLong()
        return (1_000_000_000_000L / clampedMhz)
            .coerceIn(MIN_TARGET_DURATION_NS, MAX_TARGET_DURATION_NS)
    }

    /**
     * Filters and clamps actual render-thread work duration for Android ADPF
     * `PerformanceHintManager.Session.reportActualWorkDuration`.
     *
     * Returns `null` when no frame completed (`<= 0`) or the sample exceeds `MAX_VALID_WORK_NS`
     * (suspend/pause outlier); preserves sub-millisecond positive durations down to `1 ns` so
     * light frames are not artificially inflated.
     */
    fun reportedWorkDurationNanos(workDurationNs: Long): Long? {
        if (workDurationNs <= 0L || workDurationNs > MAX_VALID_WORK_NS) return null
        return workDurationNs.coerceIn(MIN_REPORTED_WORK_NS, MAX_REPORTED_WORK_NS)
    }

    fun shouldRetryThreadSync(nowNs: Long, lastAttemptNs: Long): Boolean =
        lastAttemptNs <= 0L || (nowNs - lastAttemptNs) >= THREAD_SYNC_RETRY_NS

    fun canRetrySessionCreate(consecutiveFailures: Int): Boolean =
        consecutiveFailures < MAX_CREATE_FAILURES

    fun sanitizeThreadIds(tids: IntArray?): IntArray =
        tids?.filter { it > 0 }?.distinct()?.toIntArray() ?: IntArray(0)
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
    private var lastSyncAttemptNs: Long = 0L
    private var createFailures: Int = 0

    val isActive: Boolean
        get() = session != null

    fun shouldSyncThreads(nowNs: Long): Boolean {
        if (manager == null) return false
        if (session == null && !DisplayPerfHintMath.canRetrySessionCreate(createFailures)) {
            return false
        }
        if (session != null && registeredTids.size >= DisplayPerfHintMath.EXPECTED_THREAD_COUNT) {
            return false
        }
        if (!DisplayPerfHintMath.shouldRetryThreadSync(nowNs, lastSyncAttemptNs)) return false
        lastSyncAttemptNs = nowNs
        return true
    }

    fun sync(tids: IntArray?, refreshMhz: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val mgr = manager ?: return
        val newTarget = DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz)
        val cleanTids = DisplayPerfHintMath.sanitizeThreadIds(tids)
        if (cleanTids.isEmpty()) return

        if (session == null) {
            if (!DisplayPerfHintMath.canRetrySessionCreate(createFailures)) return
            createSession(mgr, cleanTids, newTarget)
            return
        }
        if (cleanTids.contentEquals(registeredTids)) {
            updateTargetNanos(newTarget)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            updateTargetNanos(newTarget)
            if (runCatching { session?.setThreads(cleanTids) }.isSuccess) {
                registeredTids = cleanTids
            }
        } else {
            closeSessionOnly()
            createSession(mgr, cleanTids, newTarget)
        }
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private fun createSession(mgr: PerformanceHintManager, tids: IntArray, newTarget: Long) {
        targetNs = newTarget
        val created = runCatching { mgr.createHintSession(tids, targetNs) }.getOrNull()
        session = created
        if (created != null) {
            registeredTids = tids
            createFailures = 0
        } else {
            registeredTids = IntArray(0)
            createFailures += 1
        }
    }

    fun updateRefreshRate(refreshMhz: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        updateTargetNanos(DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz))
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private fun updateTargetNanos(newTarget: Long) {
        if (newTarget == targetNs) return
        val active = session
        if (active == null) {
            targetNs = newTarget
            return
        }
        if (runCatching { active.updateTargetWorkDuration(newTarget) }.isSuccess) {
            targetNs = newTarget
        }
    }

    fun reportWorkDuration(workDurationNs: Long) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val s = session ?: return
        val reported = DisplayPerfHintMath.reportedWorkDurationNanos(workDurationNs) ?: return
        runCatching { s.reportActualWorkDuration(reported) }
    }

    private fun closeSessionOnly() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { session?.close() }
        }
        session = null
        registeredTids = IntArray(0)
    }

    fun close() {
        closeSessionOnly()
        lastSyncAttemptNs = 0L
        createFailures = 0
    }
}
