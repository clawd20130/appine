package io.github.mthli.appine

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GpuDmabufSettingsTest {
    private class FakeSharedPreferences : SharedPreferences {
        private val values = linkedMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(values)

        override fun getString(key: String?, defValue: String?): String? = values[key] as? String ?: defValue

        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? {
            @Suppress("UNCHECKED_CAST")
            val existing = values[key] as? Set<String> ?: return defValues
            return LinkedHashSet(existing)
        }

        override fun getInt(key: String?, defValue: Int): Int = values[key] as? Int ?: defValue

        override fun getLong(key: String?, defValue: Long): Long = values[key] as? Long ?: defValue

        override fun getFloat(key: String?, defValue: Float): Float = values[key] as? Float ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean = values[key] as? Boolean ?: defValue

        override fun contains(key: String?): Boolean = values.containsKey(key)

        override fun edit(): SharedPreferences.Editor = Editor()

        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

        private inner class Editor : SharedPreferences.Editor {
            private var clearAll = false
            private val updates = linkedMapOf<String, Any?>()
            private val removals = linkedSetOf<String>()

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.remove(key)
                    updates[key] = value
                }
            }

            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.remove(key)
                    updates[key] = values?.let(::LinkedHashSet)
                }
            }

            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.remove(key)
                    updates[key] = value
                }
            }

            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.remove(key)
                    updates[key] = value
                }
            }

            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.remove(key)
                    updates[key] = value
                }
            }

            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.remove(key)
                    updates[key] = value
                }
            }

            override fun remove(key: String?): SharedPreferences.Editor = apply {
                if (key != null) {
                    updates.remove(key)
                    removals.add(key)
                }
            }

            override fun clear(): SharedPreferences.Editor = apply {
                clearAll = true
                updates.clear()
                removals.clear()
            }

            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun apply() {
                if (clearAll) values.clear()
                for (key in removals) values.remove(key)
                for ((key, value) in updates) {
                    if (value == null) values.remove(key) else values[key] = value
                }
            }
        }
    }

    @Test
    fun gpuDmabufDefaultsToFalseAndPersistsChanges() {
        val prefs = FakeSharedPreferences()
        assertFalse(Settings.gpuDmabuf(prefs))

        Settings.setGpuDmabuf(prefs, true)
        assertTrue(Settings.gpuDmabuf(prefs))
        assertEquals(true, prefs.all["gpu_dmabuf"])

        Settings.setGpuDmabuf(prefs, false)
        assertFalse(Settings.gpuDmabuf(prefs))
        assertEquals(false, prefs.all["gpu_dmabuf"])
    }

    @Test
    fun diagnosticsEnvironmentFormatsGpuAndDmabufCombinations() {
        assertEquals(
            "Alpine Linux, Tier 1",
            Diagnostics.formatRuntimeLine(distro = "Alpine Linux", tier = 1, gpu = false, gpuDmabuf = false, gui = false),
        )
        assertEquals(
            "Alpine Linux, Tier 1",
            Diagnostics.formatRuntimeLine(distro = "Alpine Linux", tier = 1, gpu = false, gpuDmabuf = true, gui = false),
        )

        val gpuOnly = Diagnostics.formatRuntimeLine(
            distro = "Alpine Linux",
            tier = 1,
            gpu = true,
            gpuDmabuf = false,
            gui = false,
        )
        assertEquals("Alpine Linux, Tier 1, Vulkan GPU", gpuOnly)
        assertTrue(gpuOnly.contains(", Vulkan GPU"))
        assertFalse(gpuOnly.contains("(dma-buf)"))

        val gpuWithDmabuf = Diagnostics.formatRuntimeLine(
            distro = "Alpine Linux",
            tier = 1,
            gpu = true,
            gpuDmabuf = true,
            gui = false,
        )
        assertEquals("Alpine Linux, Tier 1, Vulkan GPU (dma-buf)", gpuWithDmabuf)
        assertTrue(gpuWithDmabuf.contains(", Vulkan GPU"))
        assertTrue(gpuWithDmabuf.contains(", Vulkan GPU (dma-buf)"))

        assertEquals(
            "unknown distribution, Tier 0, Vulkan GPU (dma-buf), Wayland GUI",
            Diagnostics.formatRuntimeLine(distro = null, tier = 0, gpu = true, gpuDmabuf = true, gui = true),
        )
    }

    @Test
    fun settingsGpuDmabufRowDisabledWhenGpuOffOrUnavailable() {
        // Vulkan GPU off: always disabled with gpu_dmabuf_requires_gpu.
        for (running in listOf(false, true)) {
            for (switching in listOf(false, true)) {
                for (gpuAvailable in listOf(false, true)) {
                    assertFalse(SettingsFragment.gpuDmabufEnabled(running, switching, gpu = false, gpuAvailable = gpuAvailable))
                    assertEquals(
                        R.string.gpu_dmabuf_requires_gpu,
                        SettingsFragment.gpuDmabufSummary(running, gpu = false, gpuAvailable = gpuAvailable),
                    )
                }
            }
        }

        // Running with Vulkan GPU enabled in Settings but unavailable on this device.
        assertFalse(SettingsFragment.gpuDmabufEnabled(running = true, switching = false, gpu = true, gpuAvailable = false))
        assertFalse(SettingsFragment.gpuDmabufEnabled(running = true, switching = true, gpu = true, gpuAvailable = false))
        assertEquals(
            R.string.gpu_unavailable,
            SettingsFragment.gpuDmabufSummary(running = true, gpu = true, gpuAvailable = false),
        )

        // Machine not running yet or switching distro: disabled, normal summary.
        assertFalse(SettingsFragment.gpuDmabufEnabled(running = false, switching = false, gpu = true, gpuAvailable = false))
        assertEquals(
            R.string.gpu_dmabuf_summary,
            SettingsFragment.gpuDmabufSummary(running = false, gpu = true, gpuAvailable = false),
        )
        assertFalse(SettingsFragment.gpuDmabufEnabled(running = true, switching = true, gpu = true, gpuAvailable = true))
        assertEquals(
            R.string.gpu_dmabuf_summary,
            SettingsFragment.gpuDmabufSummary(running = true, gpu = true, gpuAvailable = true),
        )

        // Idle, Vulkan GPU enabled and available: enabled with normal summary.
        assertTrue(SettingsFragment.gpuDmabufEnabled(running = true, switching = false, gpu = true, gpuAvailable = true))
    }
}
