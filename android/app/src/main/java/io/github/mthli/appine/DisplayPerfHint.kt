package io.github.mthli.appine

import android.content.Context
import android.os.Build
import android.os.PerformanceHintManager
import android.os.SystemClock
import androidx.annotation.RequiresApi

internal object DisplayPerfHintMath {
    const val MIN_DURATION_NS = 1_000_000L
    const val MAX_DURATION_NS = 50_000_000L
    const val DEFAULT_TARGET_NS = 8_333_333L
    const val NULL_SESSION_RETRY_NS = 150_000_000L
    const val THREAD_SYNC_RETRY_NS = 500_000_000L
    const val ACTIVE_THREAD_RESYNC_NS = 1_000_000_000L
    const val INPUT_HINT_COOLDOWN_NS = 250_000_000L

    // Packed bitfield layout shared with `hosts/android/src/display/vsync_phase.rs`.
    const val TICK_FLAG_KEEP_ARMED = 1L shl 0
    const val TICK_FLAG_RESYNC_TIDS = 1L shl 1
    const val TICK_FLAG_WORKLOAD_SPIKE = 1L shl 2
    const val TICK_FLAG_IDLE_COOLDOWN = 1L shl 3
    const val TICK_WORK_DURATION_SHIFT = 4

    const val WORKLOAD_INCREASE = 0
    const val WORKLOAD_SPIKE = 1
    const val WORKLOAD_RESET = 2

    fun targetWorkDurationNanos(refreshMhz: Int): Long {
        if (refreshMhz <= 0) return DEFAULT_TARGET_NS
        val clampedMhz = refreshMhz.coerceIn(1_000, 1_000_000).toLong()
        return (1_000_000_000_000L / clampedMhz).coerceIn(MIN_DURATION_NS, MAX_DURATION_NS)
    }

    fun isKeepArmed(packed: Long): Boolean = (packed and TICK_FLAG_KEEP_ARMED) != 0L
    fun shouldResyncTids(packed: Long): Boolean = (packed and TICK_FLAG_RESYNC_TIDS) != 0L
    fun hasWorkloadSpike(packed: Long): Boolean = (packed and TICK_FLAG_WORKLOAD_SPIKE) != 0L
    fun isIdleCooldown(packed: Long): Boolean = (packed and TICK_FLAG_IDLE_COOLDOWN) != 0L
    fun unpackWorkDurationNanos(packed: Long): Long = (packed ushr TICK_WORK_DURATION_SHIFT).coerceAtLeast(0L)

    fun shouldRetryThreadSync(nowNs: Long, lastAttemptNs: Long, intervalNs: Long = THREAD_SYNC_RETRY_NS): Boolean =
        lastAttemptNs <= 0L || (nowNs - lastAttemptNs) >= intervalNs
}

/**
 * Manages an Android 12+ (API 31+) ADPF [PerformanceHintManager.Session] for the display
 * pipeline, active native guest helpers, active RPC workers, and `:venus` rings.
 */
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
    private var lastInputHintNs: Long = 0L
    private var lastAttemptedVenusPid: Int = 0
    private var powerEfficient: Boolean? = null

    fun isSyncDue(nowNs: Long): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || manager == null) return false
        val intervalNs = when {
            session == null -> DisplayPerfHintMath.NULL_SESSION_RETRY_NS
            GpuService.venusPid != lastAttemptedVenusPid -> DisplayPerfHintMath.THREAD_SYNC_RETRY_NS
            registeredTids.size >= 2 -> {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return false
                DisplayPerfHintMath.ACTIVE_THREAD_RESYNC_NS
            }
            else -> DisplayPerfHintMath.THREAD_SYNC_RETRY_NS
        }
        return DisplayPerfHintMath.shouldRetryThreadSync(nowNs, lastSyncAttemptNs, intervalNs)
    }

    fun sync(tids: IntArray?, refreshMhz: Int, fallbackRetry: (() -> IntArray?)? = null) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val mgr = manager ?: return
        val newTarget = DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz)
        val cleanTids = sanitizeTids(tids)
        if (cleanTids.isEmpty()) return
        lastAttemptedVenusPid = GpuService.venusPid

        if (session == null) {
            if (createSession(mgr, cleanTids, newTarget)) return
            val fresh = fallbackRetry?.let { sanitizeTids(it()) } ?: IntArray(0)
            if (fresh.isNotEmpty() && !fresh.contentEquals(cleanTids) && createSession(mgr, fresh, newTarget)) {
                return
            }
            val core = cleanTids.take(2).toIntArray()
            if (core.size < cleanTids.size) {
                createSession(mgr, core, newTarget)
            }
            return
        }
        if (newTarget != targetNs) {
            targetNs = newTarget
            runCatching { session?.updateTargetWorkDuration(targetNs) }
        }
        if (!cleanTids.contentEquals(registeredTids)) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                if (trySetThreadsApi34(cleanTids)) return
                val fresh = fallbackRetry?.let { sanitizeTids(it()) } ?: IntArray(0)
                if (fresh.isNotEmpty() && !fresh.contentEquals(cleanTids) && trySetThreadsApi34(fresh)) {
                    return
                }
                val core = cleanTids.take(2).toIntArray()
                if (core.size < cleanTids.size) {
                    trySetThreadsApi34(core)
                }
            } else {
                // Create replacement before closing so a transient TID exit never leaves session null.
                val previous = session
                val replacement = runCatching { mgr.createHintSession(cleanTids, newTarget) }.getOrNull()
                if (replacement != null) {
                    session = replacement
                    registeredTids = cleanTids
                    targetNs = newTarget
                    powerEfficient = null
                    setPowerEfficiency(false)
                    runCatching { previous?.close() }
                }
            }
        }
    }

    private fun sanitizeTids(tids: IntArray?): IntArray =
        tids?.filter { it > 0 }?.distinct()?.toIntArray() ?: IntArray(0)

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun trySetThreadsApi34(tids: IntArray): Boolean {
        if (tids.isEmpty()) return false
        return if (runCatching { session?.setThreads(tids) }.isSuccess) {
            registeredTids = tids
            true
        } else {
            false
        }
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private fun createSession(mgr: PerformanceHintManager, tids: IntArray, newTarget: Long): Boolean {
        targetNs = newTarget
        val created = runCatching { mgr.createHintSession(tids, targetNs) }.getOrNull() ?: return false
        session = created
        registeredTids = tids
        powerEfficient = null
        setPowerEfficiency(false)
        return true
    }

    private fun setPowerEfficiency(enabled: Boolean) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) return
        val s = session ?: return
        if (powerEfficient == enabled) return
        if (runCatching { setPowerEfficiencyApi35(s, enabled) }.isSuccess) {
            powerEfficient = enabled
        }
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun setPowerEfficiencyApi35(s: PerformanceHintManager.Session, enabled: Boolean) {
        s.setPreferPowerEfficiency(enabled)
    }

    fun updateRefreshRate(refreshMhz: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val newTarget = DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz)
        if (newTarget == targetNs) return
        targetNs = newTarget
        runCatching { session?.updateTargetWorkDuration(targetNs) }
    }

    fun onUserInteraction() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val s = session ?: return
        setPowerEfficiency(false)
        val nowNs = SystemClock.elapsedRealtimeNanos()
        if (nowNs - lastInputHintNs >= DisplayPerfHintMath.INPUT_HINT_COOLDOWN_NS) {
            lastInputHintNs = nowNs
            runCatching {
                Native.displayPerfNotifyWorkload(
                    s,
                    DisplayPerfHintMath.WORKLOAD_INCREASE,
                    GpuService.venusPid > 0,
                )
            }
        }
    }

    fun applyVsyncOutcome(packed: Long, frameTimeNanos: Long, syncNow: () -> IntArray?, refreshMhz: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        if (DisplayPerfHintMath.shouldResyncTids(packed) || isSyncDue(frameTimeNanos)) {
            lastSyncAttemptNs = frameTimeNanos
            sync(syncNow(), refreshMhz, fallbackRetry = syncNow)
        }
        val s = session ?: return
        val hasGpu = GpuService.venusPid > 0
        if (DisplayPerfHintMath.isIdleCooldown(packed)) {
            setPowerEfficiency(true)
            runCatching {
                Native.displayPerfNotifyWorkload(s, DisplayPerfHintMath.WORKLOAD_RESET, hasGpu)
            }
            return
        }
        if (DisplayPerfHintMath.hasWorkloadSpike(packed)) {
            setPowerEfficiency(false)
            runCatching {
                Native.displayPerfNotifyWorkload(s, DisplayPerfHintMath.WORKLOAD_SPIKE, hasGpu)
            }
        }
        val workDurationNs = DisplayPerfHintMath.unpackWorkDurationNanos(packed)
        if (workDurationNs > 0L) {
            setPowerEfficiency(false)
            runCatching { s.reportActualWorkDuration(workDurationNs) }
        }
    }

    fun resetFrameTiming() {
        setPowerEfficiency(true)
    }

    fun close() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { session?.close() }
        }
        session = null
        registeredTids = IntArray(0)
        lastSyncAttemptNs = 0L
        lastInputHintNs = 0L
        lastAttemptedVenusPid = 0
        powerEfficient = null
    }
}
