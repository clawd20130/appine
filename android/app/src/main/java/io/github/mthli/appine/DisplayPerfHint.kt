package io.github.mthli.appine

import android.content.Context
import android.os.Build
import android.os.PerformanceHintManager
import android.os.SystemClock
import androidx.annotation.RequiresApi

internal object DisplayPerfHintMath {
    const val MIN_TARGET_DURATION_NS = 1_000_000L
    const val MAX_TARGET_DURATION_NS = 50_000_000L
    const val DEFAULT_TARGET_NS = 16_666_666L
    const val MIN_REPORTED_WORK_NS = 1L
    const val MAX_REPORTED_WORK_NS = 100_000_000L
    const val MAX_VALID_WORK_NS = 500_000_000L
    const val THREAD_SYNC_RETRY_NS = 500_000_000L
    const val ACTIVE_VENUS_RESYNC_NS = 2_000_000_000L
    const val INPUT_HINT_COOLDOWN_NS = 250_000_000L
    const val MAX_CREATE_FAILURES = 3
    const val EXPECTED_CORE_THREAD_COUNT = 2
    const val MAX_VENUS_DISCOVERY_RETRIES = 3

    // Packed bitfield layout shared with `hosts/android/src/display/vsync_phase.rs`.
    const val TICK_FLAG_KEEP_ARMED = 1L shl 0
    const val TICK_FLAG_IDLE_COOLDOWN = 1L shl 1
    const val TICK_WORK_DURATION_SHIFT = 2

    // Workload hint kinds shared with `hosts/android/src/lib.rs`.
    const val WORKLOAD_INCREASE = 0
    const val WORKLOAD_RESET = 1

    fun targetWorkDurationNanos(refreshMhz: Int): Long {
        if (refreshMhz <= 0) return DEFAULT_TARGET_NS
        val clampedMhz = refreshMhz.coerceIn(1_000, 1_000_000).toLong()
        return (1_000_000_000_000L / clampedMhz)
            .coerceIn(MIN_TARGET_DURATION_NS, MAX_TARGET_DURATION_NS)
    }

    /**
     * Filters and clamps work duration for Android ADPF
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

    fun isKeepArmed(packed: Long): Boolean = (packed and TICK_FLAG_KEEP_ARMED) != 0L

    fun isIdleCooldown(packed: Long): Boolean = (packed and TICK_FLAG_IDLE_COOLDOWN) != 0L

    fun unpackWorkDurationNanos(packed: Long): Long =
        (packed ushr TICK_WORK_DURATION_SHIFT).coerceAtLeast(0L)

    fun shouldRetryThreadSync(
        nowNs: Long,
        lastAttemptNs: Long,
        intervalNs: Long = THREAD_SYNC_RETRY_NS,
    ): Boolean = lastAttemptNs <= 0L || (nowNs - lastAttemptNs) >= intervalNs

    fun canRetrySessionCreate(consecutiveFailures: Int): Boolean =
        consecutiveFailures < MAX_CREATE_FAILURES

    fun sanitizeThreadIds(tids: IntArray?): IntArray =
        tids?.filter { it > 0 }?.distinct()?.toIntArray() ?: IntArray(0)

    /** Order-insensitive equality for deduplicated thread ID arrays. */
    fun sameThreadSet(a: IntArray, b: IntArray): Boolean {
        if (a.size != b.size) return false
        if (a.contentEquals(b)) return true
        for (tid in a) {
            if (tid !in b) return false
        }
        return true
    }
}

/**
 * Manages an Android 12+ (API 31+) ADPF [PerformanceHintManager.Session] for the display
 * compositor (`appine-gles`, `appine-wayland`) and active `:venus` worker rings.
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
    private var venusDiscoveryAttempts: Int = 0
    private var createFailures: Int = 0
    private var powerEfficient: Boolean? = null

    fun isSyncDue(nowNs: Long, venusPid: Int): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || manager == null) return false
        val intervalNs = when {
            session == null -> {
                if (!DisplayPerfHintMath.canRetrySessionCreate(createFailures)) return false
                DisplayPerfHintMath.THREAD_SYNC_RETRY_NS
            }
            venusPid != lastAttemptedVenusPid -> DisplayPerfHintMath.THREAD_SYNC_RETRY_NS
            registeredTids.size < DisplayPerfHintMath.EXPECTED_CORE_THREAD_COUNT ->
                DisplayPerfHintMath.THREAD_SYNC_RETRY_NS
            venusPid > 0 -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    DisplayPerfHintMath.ACTIVE_VENUS_RESYNC_NS
                } else if (
                    registeredTids.size <= DisplayPerfHintMath.EXPECTED_CORE_THREAD_COUNT &&
                    venusDiscoveryAttempts < DisplayPerfHintMath.MAX_VENUS_DISCOVERY_RETRIES
                ) {
                    DisplayPerfHintMath.THREAD_SYNC_RETRY_NS
                } else {
                    return false
                }
            }
            else -> return false
        }
        return DisplayPerfHintMath.shouldRetryThreadSync(nowNs, lastSyncAttemptNs, intervalNs)
    }

    fun sync(
        refreshMhz: Int,
        venusPid: Int = GpuService.venusPid,
        fetchTids: (Int) -> IntArray?,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val mgr = manager ?: return
        val newTarget = DisplayPerfHintMath.targetWorkDurationNanos(refreshMhz)
        val cleanTids = DisplayPerfHintMath.sanitizeThreadIds(fetchTids(venusPid))
        if (cleanTids.isEmpty()) return

        if (venusPid != lastAttemptedVenusPid) {
            venusDiscoveryAttempts = 0
        }
        lastAttemptedVenusPid = venusPid
        if (venusPid > 0 &&
            cleanTids.size == DisplayPerfHintMath.EXPECTED_CORE_THREAD_COUNT
        ) {
            venusDiscoveryAttempts += 1
        }

        if (session == null) {
            if (!DisplayPerfHintMath.canRetrySessionCreate(createFailures)) return
            val created = applyWithFallback(cleanTids, venusPid, skipRegistered = false, fetchTids) {
                tryCreateSession(mgr, it, newTarget)
            }
            createFailures = if (created) 0 else createFailures + 1
            return
        }

        updateTargetNanos(newTarget)
        if (DisplayPerfHintMath.sameThreadSet(cleanTids, registeredTids)) {
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            applyWithFallback(cleanTids, venusPid, skipRegistered = true, fetchTids) {
                trySetThreadsApi34(it)
            }
        } else {
            // Create the replacement before closing so a transient TID exit never drops the session.
            val previous = session
            val replaced = applyWithFallback(cleanTids, venusPid, skipRegistered = true, fetchTids) {
                tryCreateSession(mgr, it, newTarget)
            }
            if (replaced) {
                runCatching { previous?.close() }
            }
        }
    }

    /**
     * Tries [apply] with [initial], then once with a fresh sample if a thread exited mid-scan, and
     * finally with in-process compositor threads only (`venusPid = 0`) when [venusPid] > 0.
     */
    private fun applyWithFallback(
        initial: IntArray,
        venusPid: Int,
        skipRegistered: Boolean,
        fetchTids: (Int) -> IntArray?,
        apply: (IntArray) -> Boolean,
    ): Boolean {
        if (apply(initial)) return true
        val fresh = DisplayPerfHintMath.sanitizeThreadIds(fetchTids(venusPid))
        if (fresh.isNotEmpty() && !DisplayPerfHintMath.sameThreadSet(fresh, initial)) {
            if (skipRegistered && DisplayPerfHintMath.sameThreadSet(fresh, registeredTids)) {
                return false
            }
            if (apply(fresh)) return true
        }
        if (venusPid > 0) {
            val core = DisplayPerfHintMath.sanitizeThreadIds(fetchTids(0))
            if (core.isNotEmpty() &&
                !DisplayPerfHintMath.sameThreadSet(core, initial) &&
                (!skipRegistered || !DisplayPerfHintMath.sameThreadSet(core, registeredTids))
            ) {
                return apply(core)
            }
        }
        return false
    }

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
    private fun tryCreateSession(
        mgr: PerformanceHintManager,
        tids: IntArray,
        newTarget: Long,
    ): Boolean {
        val created = runCatching { mgr.createHintSession(tids, newTarget) }.getOrNull() ?: return false
        session = created
        registeredTids = tids
        targetNs = newTarget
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

    fun applyVsyncOutcome(
        packed: Long,
        frameTimeNanos: Long,
        refreshMhz: Int,
        fetchTids: (Int) -> IntArray?,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val venusPid = GpuService.venusPid
        if (isSyncDue(frameTimeNanos, venusPid)) {
            lastSyncAttemptNs = frameTimeNanos
            sync(refreshMhz = refreshMhz, venusPid = venusPid, fetchTids = fetchTids)
        }
        val s = session ?: return
        if (DisplayPerfHintMath.isIdleCooldown(packed)) {
            setPowerEfficiency(true)
            runCatching {
                Native.displayPerfNotifyWorkload(
                    s,
                    DisplayPerfHintMath.WORKLOAD_RESET,
                    venusPid > 0,
                )
            }
            return
        }
        val reported = DisplayPerfHintMath.reportedWorkDurationNanos(
            DisplayPerfHintMath.unpackWorkDurationNanos(packed),
        )
        if (reported != null) {
            setPowerEfficiency(false)
            runCatching { s.reportActualWorkDuration(reported) }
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
        venusDiscoveryAttempts = 0
        createFailures = 0
        powerEfficient = null
    }
}
