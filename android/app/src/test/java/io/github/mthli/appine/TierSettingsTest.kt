package io.github.mthli.appine

import android.content.SharedPreferences
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TierSettingsTest {
    private class FakeIntPreferences : SharedPreferences {
        private val values = linkedMapOf<String, Int>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(values)
        override fun getInt(key: String?, defValue: Int): Int = values[key] ?: defValue
        override fun contains(key: String?): Boolean = values.containsKey(key)
        override fun edit(): SharedPreferences.Editor = Editor()
        override fun getString(key: String?, defValue: String?): String? = throw UnsupportedOperationException()
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = throw UnsupportedOperationException()
        override fun getLong(key: String?, defValue: Long): Long = throw UnsupportedOperationException()
        override fun getFloat(key: String?, defValue: Float): Float = throw UnsupportedOperationException()
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = throw UnsupportedOperationException()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

        private inner class Editor : SharedPreferences.Editor {
            private val updates = linkedMapOf<String, Int>()

            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply {
                if (key != null) updates[key] = value
            }

            override fun apply() {
                values.putAll(updates)
            }

            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = throw UnsupportedOperationException()
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = throw UnsupportedOperationException()
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = throw UnsupportedOperationException()
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = throw UnsupportedOperationException()
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = throw UnsupportedOperationException()
            override fun remove(key: String?): SharedPreferences.Editor = throw UnsupportedOperationException()
            override fun clear(): SharedPreferences.Editor = throw UnsupportedOperationException()
        }
    }

    @Test
    fun tier2SupportedOnlyOn4KiBHostPages() {
        assertTrue(Settings.tier2SupportedForPageSize(4096L))
        assertFalse(Settings.tier2SupportedForPageSize(16384L))
        assertFalse(Settings.tier2SupportedForPageSize(65536L))
    }

    @Test
    fun tierDefaultsToTier1AndNormalizesTier2WhenUnsupported() {
        val prefs = FakeIntPreferences()
        assertEquals(1, Settings.tier(prefs, tier2Supported = true))
        assertEquals(1, Settings.tier(prefs, tier2Supported = false))

        Settings.setTier(prefs, 2, tier2Supported = true)
        assertEquals(2, Settings.tier(prefs, tier2Supported = true))
        assertEquals(2, prefs.all["tier"])
        // Saved Tier 2 falls back cleanly to Tier 1 on 16 KiB / 64 KiB devices.
        assertEquals(1, Settings.tier(prefs, tier2Supported = false))

        Settings.setTier(prefs, 0, tier2Supported = true)
        assertEquals(0, Settings.tier(prefs, tier2Supported = true))
        assertEquals(0, Settings.tier(prefs, tier2Supported = false))

        // Tier 3 (Native) is supported on both 4 KiB and non-4 KiB host page sizes when available,
        // and falls back cleanly to Tier 1 when native execution is unavailable.
        Settings.setTier(prefs, 3, tier2Supported = false, tier3Supported = true)
        assertEquals(3, Settings.tier(prefs, tier2Supported = false, tier3Supported = true))
        assertEquals(3, Settings.tier(prefs, tier2Supported = true, tier3Supported = true))
        assertEquals(1, Settings.tier(prefs, tier2Supported = false, tier3Supported = false))
        assertEquals(1, Settings.tier(prefs, tier2Supported = true, tier3Supported = false))
        assertEquals(3, prefs.all["tier"])

        // Writing Tier 3 when unsupported clamps to Tier 1.
        Settings.setTier(prefs, 3, tier2Supported = true, tier3Supported = false)
        assertEquals(1, prefs.all["tier"])

        // Writing Tier 2 when unsupported clamps to Tier 1.
        Settings.setTier(prefs, 2, tier2Supported = false, tier3Supported = false)
        assertEquals(1, prefs.all["tier"])
    }

    @Test
    fun normalizeTierRespectsTier2AndTier3Support() {
        assertEquals(0, Settings.normalizeTier(0, tier2Supported = false, tier3Supported = false))
        assertEquals(1, Settings.normalizeTier(1, tier2Supported = false, tier3Supported = false))
        assertEquals(2, Settings.normalizeTier(2, tier2Supported = true, tier3Supported = false))
        assertEquals(1, Settings.normalizeTier(2, tier2Supported = false, tier3Supported = true))
        assertEquals(3, Settings.normalizeTier(3, tier2Supported = false, tier3Supported = true))
        assertEquals(3, Settings.normalizeTier(3, tier2Supported = true, tier3Supported = true))
        assertEquals(1, Settings.normalizeTier(3, tier2Supported = true, tier3Supported = false))
        assertEquals(1, Settings.normalizeTier(3, tier2Supported = false, tier3Supported = false))
        assertEquals(1, Settings.normalizeTier(99, tier2Supported = true, tier3Supported = true))
    }

    @Test
    fun setTierSkipsNoOpRestartWhenNormalizedTierUnchanged() {
        // Requesting Tier 2 on a non-4 KiB device already running Tier 1 normalizes to Tier 1 (no-op).
        assertEquals(null, TerminalService.tierChangeTarget(current = 1, requested = 2, tier2Supported = false))
        // Requesting Tier 2 from Tier 0 on a non-4 KiB device still transitions to Tier 1.
        assertEquals(1, TerminalService.tierChangeTarget(current = 0, requested = 2, tier2Supported = false))
        // Requesting Tier 2 on a 4 KiB device transitions from Tier 1 to Tier 2, and is a no-op if already Tier 2.
        assertEquals(2, TerminalService.tierChangeTarget(current = 1, requested = 2, tier2Supported = true))
        assertEquals(null, TerminalService.tierChangeTarget(current = 2, requested = 2, tier2Supported = true))
        // Requesting Tier 3 transitions on both 4 KiB and non-4 KiB devices, and is a no-op if already Tier 3.
        assertEquals(3, TerminalService.tierChangeTarget(current = 1, requested = 3, tier2Supported = false))
        assertEquals(3, TerminalService.tierChangeTarget(current = 2, requested = 3, tier2Supported = true))
        assertEquals(null, TerminalService.tierChangeTarget(current = 3, requested = 3, tier2Supported = false))
        // Unknown values normalize to Tier 1 and avoid restarting when already Tier 1.
        assertEquals(null, TerminalService.tierChangeTarget(current = 1, requested = 99, tier2Supported = true))
    }

    @Test
    fun settingsTierOptionsLabelsSummariesAndMessages() {
        assertArrayEquals(intArrayOf(1, 2, 3, 0), SettingsFragment.tierOptions(tier2Supported = true, tier3Supported = true))
        assertArrayEquals(intArrayOf(1, 3, 0), SettingsFragment.tierOptions(tier2Supported = false, tier3Supported = true))
        assertArrayEquals(intArrayOf(1, 2, 0), SettingsFragment.tierOptions(tier2Supported = true, tier3Supported = false))
        assertArrayEquals(intArrayOf(1, 0), SettingsFragment.tierOptions(tier2Supported = false, tier3Supported = false))

        assertEquals(R.string.tier_0, SettingsFragment.tierLabelRes(0))
        assertEquals(R.string.tier_1, SettingsFragment.tierLabelRes(1))
        assertEquals(R.string.tier_2, SettingsFragment.tierLabelRes(2))
        assertEquals(R.string.tier_3, SettingsFragment.tierLabelRes(3))

        assertEquals(R.string.tier_0_summary, SettingsFragment.tierSummaryRes(0))
        assertEquals(R.string.tier_1_summary, SettingsFragment.tierSummaryRes(1))
        assertEquals(R.string.tier_2_summary, SettingsFragment.tierSummaryRes(2))
        assertEquals(R.string.tier_3_summary, SettingsFragment.tierSummaryRes(3))

        assertEquals(R.string.restart_message, SettingsFragment.tierRestartMessageRes(0))
        assertEquals(R.string.restart_message, SettingsFragment.tierRestartMessageRes(1))
        assertEquals(R.string.tier_2_enable_message, SettingsFragment.tierRestartMessageRes(2))
        assertEquals(R.string.tier_3_enable_message, SettingsFragment.tierRestartMessageRes(3))
    }

    @Test
    fun diagnosticsRuntimeLineFormatsTier2AndTier3() {
        assertEquals(
            "Alpine Linux, Tier 2",
            Diagnostics.formatRuntimeLine(distro = "Alpine Linux", tier = 2, gpu = false, gpuDmabuf = false, gui = false),
        )
        assertEquals(
            "Alpine Linux, Tier 2, Vulkan GPU (dma-buf), Wayland GUI",
            Diagnostics.formatRuntimeLine(distro = "Alpine Linux", tier = 2, gpu = true, gpuDmabuf = true, gui = true),
        )
        assertEquals(
            "Alpine Linux, Tier 3",
            Diagnostics.formatRuntimeLine(
                distro = "Alpine Linux",
                tier = 3,
                gpu = false,
                gpuDmabuf = false,
                gui = false,
                tier3Supported = true,
            ),
        )
        assertEquals(
            "Alpine Linux, Tier 3, Vulkan GPU (dma-buf), Wayland GUI",
            Diagnostics.formatRuntimeLine(
                distro = "Alpine Linux",
                tier = 3,
                gpu = true,
                gpuDmabuf = true,
                gui = true,
                tier3Supported = true,
            ),
        )
        assertEquals(
            "Alpine Linux, Tier 1",
            Diagnostics.formatRuntimeLine(
                distro = "Alpine Linux",
                tier = 3,
                gpu = false,
                gpuDmabuf = false,
                gui = false,
                tier3Supported = false,
            ),
        )
        assertEquals(
            "Alpine Linux, Tier 1, Vulkan GPU (dma-buf), Wayland GUI",
            Diagnostics.formatRuntimeLine(
                distro = "Alpine Linux",
                tier = 3,
                gpu = true,
                gpuDmabuf = true,
                gui = true,
                tier3Supported = false,
            ),
        )
    }
}
