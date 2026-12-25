package io.github.mthli.appine

import android.system.Os
import android.system.OsConstants
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Locale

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
        val output: String
        val status: Int
        try {
            val pid = Native.spawn(
                machine,
                console,
                "/bin/sh",
                arrayOf("sh", "-c", script),
                ConsolePty.ENVIRONMENT,
            )
            output = readAll(machine, console)
            status = Native.waitFor(machine, pid)
        } finally {
            Native.closeConsole(machine, console)
        }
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
            val machine = Native.start(store.path, 3, false)
            try {
                // 0. Direct Machine::spawn (no execve wrapper) enters native mode on Tier 3
                val directConsole = Native.openConsole(machine, 24, 120)
                val directMaps: String
                val directStatus: Int
                try {
                    val directPid = Native.spawn(
                        machine,
                        directConsole,
                        "/bin/busybox",
                        arrayOf("busybox", "cat", "/proc/self/maps"),
                        ConsolePty.ENVIRONMENT + "APPINE_NATIVE_EXEC=1",
                    )
                    directMaps = readAll(machine, directConsole)
                    directStatus = Native.waitFor(machine, directPid)
                } finally {
                    Native.closeConsole(machine, directConsole)
                }
                assertEquals("direct Machine::spawn failed:\n$directMaps", 0, directStatus)
                assertTrue("expected native 16 GiB ET_DYN base from Machine::spawn:\n$directMaps", directMaps.contains("400000000-"))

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
                    "APPINE_NATIVE_EXEC=1 /bin/busybox sh -c 'pid=\$\$; sub=\$(/bin/busybox sh -c \"echo \\\$\\\$:\\\$PPID:\\\$(/bin/busybox head -n 1 /proc/self/maps)\"); echo FORK_OK:\$pid:\$sub'",
                )
                val forkLine = forkOut.lines().firstOrNull { it.startsWith("FORK_OK:") }
                assertTrue("expected native fork+wait+ppid output:\n$forkOut", forkLine != null)
                val forkParts = forkLine!!.split(':', limit = 5)
                assertEquals("expected FORK_OK:<pid>:<childPid>:<ppid>:<maps>:\n$forkOut", 5, forkParts.size)
                val parentPid = forkParts[1].toIntOrNull()
                val childPid = forkParts[2].toIntOrNull()
                val childPpid = forkParts[3].toIntOrNull()
                val childMap = forkParts[4]
                assertTrue("expected positive parent pid in $forkLine", parentPid != null && parentPid > 0)
                assertTrue("expected positive child pid in $forkLine", childPid != null && childPid > 0)
                assertTrue("expected positive child PPID in $forkLine", childPpid != null && childPpid > 0)
                assertEquals("expected child PPID to match parent pid in $forkLine", parentPid, childPpid)
                assertTrue("expected distinct child pid in $forkLine", childPid != parentPid)
                assertTrue("expected forked child native 16 GiB base in $forkLine", childMap.contains("400000000-"))

                // 5. Verify AT_PAGESZ exposed to native guest matches the host kernel page size
                //    (4 KiB on 4K devices, 16 KiB on 16K devices) while DBT keeps 4 KiB, and
                //    exercise heap/mmap-heavy CLI commands natively (awk/sort/sha256sum).
                val hostPageSize = Os.sysconf(OsConstants._SC_PAGESIZE)
                val expectedAuxvHex = String.format(Locale.ROOT, "%016x %016x", 6L, hostPageSize)
                val nativeAuxv = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox od -tx8 -An -w16 /proc/self/auxv",
                )
                assertTrue(
                    "expected AT_PAGESZ=$hostPageSize ($expectedAuxvHex) in native auxv:\n$nativeAuxv",
                    nativeAuxv.contains(expectedAuxvHex),
                )
                val dbtAuxv = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=0 /bin/busybox od -tx8 -An -w16 /proc/self/auxv",
                )
                assertTrue(
                    "expected AT_PAGESZ=4096 in DBT auxv:\n$dbtAuxv",
                    dbtAuxv.contains("0000000000000006 0000000000001000"),
                )

                val cliOut = checkedShell(
                    machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox awk 'BEGIN{s=0; for(i=1;i<=20000;i++){a[i]=i*3; s+=a[i]} print s}'",
                )
                assertEquals("awk heap/mmap stress output", "600030000\n", cliOut)
            } finally {
                Native.stop(machine)
            }

            // 6. Tier 1 (DBT) must stay in pure DBT even if APPINE_NATIVE_EXEC=1 is set
            val tier1Machine = Native.start(store.path, 1, false)
            try {
                val tier1Forced = checkedShell(
                    tier1Machine,
                    "APPINE_NATIVE_EXEC=1 /bin/busybox cat /proc/self/maps",
                )
                assertFalse("Tier 1 must not enter native execution:\n$tier1Forced", tier1Forced.contains("400000000-"))
                val tier1Auto = checkedShell(tier1Machine, "/tmp/tac /proc/self/maps")
                assertFalse("Tier 1 must keep non-lightweight binary in DBT:\n$tier1Auto", tier1Auto.contains("400000000-"))
            } finally {
                Native.stop(tier1Machine)
            }
        } finally {
            store.deleteRecursively()
        }
    }
}
