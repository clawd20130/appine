package io.github.mthli.appine

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Verifies the ARM64 Native Execution Backend on a real Android device with
 * `jniLibs.useLegacyPackaging = false`, launching `libappine_native_guest.so` directly from the
 * uncompressed 16 KiB-aligned APK entry via `/system/bin/linker64 <apk>!/lib/arm64-v8a/...`.
 */
@RunWith(AndroidJUnit4::class)
class NativeExecTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun readAll(machine: Long, console: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (true) {
            val n = Native.read(machine, console, buf)
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toString("UTF-8").replace("\r\n", "\n")
    }

    private fun checkedShell(machine: Long, script: String): String {
        val console = Native.openConsole(machine, 24, 120)
        val pid = Native.spawn(
            machine,
            console,
            "/bin/sh",
            arrayOf("sh", "-c", script),
            ConsolePty.ENVIRONMENT,
        )
        val output = readAll(machine, console)
        val status = Native.waitFor(machine, pid)
        Native.closeConsole(machine, console)
        assertEquals("$script\n$output", 0, status)
        return output
    }

    @Test
    fun nativeGuestLaunchesInPlaceFromUncompressedApkViaLinker64() {
        val extracted = File(context.applicationInfo.nativeLibraryDir)
            .listFiles()
            .orEmpty()
            .filter { it.name.endsWith(".so") }
        assertTrue(
            "expected no extracted .so files with useLegacyPackaging=false, found: $extracted",
            extracted.isEmpty(),
        )

        val store = File(context.cacheDir, "native-exec-test")
        store.deleteRecursively()
        try {
            Rootfs.prepare(context, Rootfs.Distro.ALPINE, store = store)
            val machine = Native.start(store.path, 1, false)
            try {
                // 1. Explicit APPINE_NATIVE_EXEC=1 (Fast-SVC enabled by default)
                val fastMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox cat /proc/self/maps",
                )
                assertTrue("expected native 16 GiB ET_DYN base:\n$fastMaps", fastMaps.contains("400000000-"))
                assertTrue("expected guest exe label:\n$fastMaps", fastMaps.contains("/bin/busybox"))
                assertTrue("expected [stack] label:\n$fastMaps", fastMaps.contains("[stack]"))
                assertFalse("leaked helper name:\n$fastMaps", fastMaps.contains("libappine_native_guest.so"))
                assertFalse("leaked linker64:\n$fastMaps", fastMaps.contains("linker64"))
                assertFalse("leaked base.apk:\n$fastMaps", fastMaps.contains("base.apk"))
                assertFalse("leaked sigreturn stub:\n$fastMaps", fastMaps.contains("3ff8000000"))

                // 2. Explicit APPINE_NATIVE_FAST_SVC=0 (seccomp SIGSYS path)
                val sigsysMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 APPINE_NATIVE_FAST_SVC=0 /bin/busybox cat /proc/self/maps",
                )
                assertTrue("expected native 16 GiB ET_DYN base under SIGSYS:\n$sigsysMaps", sigsysMaps.contains("400000000-"))

                // 3. Explicit APPINE_NATIVE_EXEC=0 escape hatch must stay in DBT
                val dbtMaps = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=0 /bin/busybox cat /proc/self/maps",
                )
                assertFalse("expected DBT VA layout when disabled:\n$dbtMaps", dbtMaps.contains("400000000-"))

                // 4. Default auto mode keeps lightweight busybox in DBT, runs non-lightweight binaries
                // natively, and supports native fork + wait + cached IDs cleanly.
                val autoBusyboxMaps = checkedShell(machine, "/bin/busybox cat /proc/self/maps")
                assertFalse("expected busybox in DBT under auto:\n$autoBusyboxMaps", autoBusyboxMaps.contains("400000000-"))

                val autoNativeMaps = checkedShell(
                    machine,
                    "cp /bin/busybox /tmp/tac && chmod +x /tmp/tac && /tmp/tac /proc/self/maps",
                )
                assertTrue("expected /tmp/tac to run natively under auto:\n$autoNativeMaps", autoNativeMaps.contains("400000000-"))
                assertTrue("expected /tmp/tac label:\n$autoNativeMaps", autoNativeMaps.contains("/tmp/tac"))

                val forkOut = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox sh -c 'pid=\$\$; sub=\$(/bin/busybox sh -c \"echo \\\$PPID:\$(/bin/busybox head -n 1 /proc/self/maps)\"); echo FORK_OK:\$pid:\$sub'",
                )
                assertTrue("expected native fork+wait+ppid output:\n$forkOut", forkOut.contains("FORK_OK:"))
                assertTrue("expected forked child native 16 GiB base:\n$forkOut", forkOut.contains("400000000-"))
            } finally {
                Native.stop(machine)
            }
        } finally {
            store.deleteRecursively()
        }
    }
}
