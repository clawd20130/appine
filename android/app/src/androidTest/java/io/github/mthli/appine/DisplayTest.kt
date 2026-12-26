package io.github.mthli.appine

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.PixelCopy
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import android.view.inputmethod.EditorInfo
import android.view.inspector.WindowInspector
import android.widget.Button
import android.widget.TextView
import androidx.core.content.edit
import androidx.preference.SwitchPreferenceCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * End-to-end verification for the experimental Wayland graphical display stack:
 * lazy GLES renderer lifecycle, Settings toggle restart, guest profile setup, and
 * real Wayland client rendering (`weston-simple-shm`, `foot`) via `PixelCopy`.
 */
@RunWith(AndroidJUnit4::class)
class DisplayTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app: Context = instrumentation.targetContext

    private fun countThreads(name: String): Int =
        File("/proc/self/task").listFiles().orEmpty().count {
            runCatching { File(it, "comm").readText().trim() }.getOrNull() == name
        }

    private fun awaitCondition(description: String, timeoutMs: Long = 30_000, predicate: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + timeoutMs
        while (SystemClock.uptimeMillis() < deadline) {
            if (predicate()) return
            SystemClock.sleep(50)
        }
        throw AssertionError("Timed out waiting for: $description")
    }

    private fun awaitThreadsGone(vararg names: String, timeoutMs: Long = 5_000) {
        awaitCondition("threads reclaimed: ${names.joinToString()}", timeoutMs) {
            names.all { countThreads(it) == 0 }
        }
    }

    private fun runGuest(machine: Long, script: String, user: String = "root"): String {
        val console = Native.openConsole(machine, 24, 120)
        try {
            val argv = if (user == "root") {
                arrayOf("sh", "-c", script)
            } else {
                arrayOf("su", "-s", "/bin/sh", user, "-c", script)
            }
            val program = if (user == "root") "/bin/sh" else "/bin/su"
            val env = mutableListOf(
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=${if (user == "root") "/root" else "/home/$user"}",
            )
            InstrumentationRegistry.getArguments().getString("guestProxy")?.takeIf { it.isNotBlank() }?.let { proxy ->
                env += "http_proxy=$proxy"
                env += "https_proxy=$proxy"
                env += "HTTP_PROXY=$proxy"
                env += "HTTPS_PROXY=$proxy"
            }
            val pid = Native.spawn(
                machine,
                console,
                program,
                argv,
                env.toTypedArray(),
            )
            val output = StringBuilder()
            val buf = ByteArray(4096)
            while (true) {
                val n = Native.read(machine, console, buf)
                if (n <= 0) break
                val s = buf.decodeToString(0, n)
                output.append(s)
                Log.i(TAG, s)
            }
            val status = Native.waitFor(machine, pid)
            assertEquals("Guest command failed ($status):\n$output", 0, status)
            return output.toString()
        } finally {
            Native.closeConsole(machine, console)
        }
    }

    private fun withTempAlpineStore(gui: Boolean = false, block: (storePath: String) -> Unit) {
        val dir = File.createTempFile("display-", ".store", app.cacheDir)
        check(dir.delete() && dir.mkdir())
        val tar = File.createTempFile("display-", ".tgz", app.cacheDir)
        try {
            app.assets.open("rootfs.tgz").use { input ->
                tar.outputStream().use(input::copyTo)
            }
            Native.importRootfs(dir.path, tar.path)
            Rootfs.prepareStart(
                context = app,
                store = dir.path,
                distro = Rootfs.Distro.ALPINE,
                gpu = false,
                gui = gui,
                browserConfiguration = null,
                importing = false,
            )
            block(dir.path)
        } finally {
            dir.deleteRecursively()
            tar.delete()
        }
    }

    private fun findResumedDisplayActivity(): DisplayActivity? {
        var found: DisplayActivity? = null
        instrumentation.runOnMainSync {
            found = ActivityLifecycleMonitorRegistry.getInstance()
                .getActivitiesInStage(Stage.RESUMED)
                .filterIsInstance<DisplayActivity>()
                .firstOrNull()
        }
        return found
    }

    private fun isMainActivityResumed(): Boolean {
        var resumed = false
        instrumentation.runOnMainSync {
            resumed = ActivityLifecycleMonitorRegistry.getInstance()
                .getActivitiesInStage(Stage.RESUMED)
                .any { it is MainActivity }
        }
        return resumed
    }

    private fun captureSurface(activity: DisplayActivity, saveName: String? = null): Bitmap? {
        var w = 0
        var h = 0
        awaitCondition("DisplayActivity SurfaceView has non-zero bounds", 15_000) {
            instrumentation.runOnMainSync {
                w = activity.displaySurfaceView.width
                h = activity.displaySurfaceView.height
            }
            w > 0 && h > 0
        }
        val bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val latch = CountDownLatch(1)
        var copyResult = -1
        val handler = Handler(Looper.getMainLooper())
        instrumentation.runOnMainSync {
            val view = activity.displaySurfaceView
            if (!view.holder.surface.isValid) {
                copyResult = PixelCopy.ERROR_SOURCE_INVALID
                latch.countDown()
                return@runOnMainSync
            }
            PixelCopy.request(
                view,
                bitmap,
                { result ->
                    copyResult = result
                    latch.countDown()
                },
                handler,
            )
        }
        assertTrue("PixelCopy timed out", latch.await(10, TimeUnit.SECONDS))
        if (copyResult == PixelCopy.ERROR_SOURCE_NO_DATA || copyResult == PixelCopy.ERROR_SOURCE_INVALID) {
            bitmap.recycle()
            return null
        }
        assertEquals("PixelCopy failed with code $copyResult", PixelCopy.SUCCESS, copyResult)
        if (saveName != null && InstrumentationRegistry.getArguments().getString("saveScreenshots") == "true") {
            val outDir = app.getExternalFilesDir(null) ?: app.cacheDir
            val out = File(outDir, saveName)
            runCatching {
                FileOutputStream(out).use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
                Log.i(TAG, "Saved screenshot: ${out.path} (${w}x${h})")
            }
        }
        return bitmap
    }

    private fun countNonBlackPixels(bitmap: Bitmap): Pair<Int, Int> {
        val stepX = (bitmap.width / 120).coerceAtLeast(1)
        val stepY = (bitmap.height / 120).coerceAtLeast(1)
        var nonBlack = 0
        val colors = HashSet<Int>()
        var y = 0
        while (y < bitmap.height) {
            var x = 0
            while (x < bitmap.width) {
                val px = bitmap.getPixel(x, y)
                val r = Color.red(px)
                val g = Color.green(px)
                val b = Color.blue(px)
                if (r > 8 || g > 8 || b > 8) {
                    nonBlack++
                    colors.add((r shr 4) shl 8 or ((g shr 4) shl 4) or (b shr 4))
                }
                x += stepX
            }
            y += stepY
        }
        return nonBlack to colors.size
    }

    private fun hasBlueDominantPixels(bitmap: Bitmap): Boolean {
        val stepX = (bitmap.width / 120).coerceAtLeast(1)
        val stepY = (bitmap.height / 120).coerceAtLeast(1)
        var blueCount = 0
        var y = 0
        while (y < bitmap.height) {
            var x = 0
            while (x < bitmap.width) {
                val px = bitmap.getPixel(x, y)
                if (Color.blue(px) > Color.red(px) + 40 && Color.blue(px) > 80) {
                    blueCount++
                }
                x += stepX
            }
            y += stepY
        }
        return blueCount >= 20
    }

    private fun bitmapsDiffer(a: Bitmap, b: Bitmap): Boolean {
        if (a.width != b.width || a.height != b.height) return true
        val stepX = (a.width / 80).coerceAtLeast(1)
        val stepY = (a.height / 80).coerceAtLeast(1)
        var diffs = 0
        var y = 0
        while (y < a.height) {
            var x = 0
            while (x < a.width) {
                if (a.getPixel(x, y) != b.getPixel(x, y)) diffs++
                x += stepX
            }
            y += stepY
        }
        return diffs > 20
    }

    @Test(timeout = 60_000)
    fun disabledByDefault() {
        val prefs = app.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val hadGui = prefs.contains("gui")
        val previous = prefs.getBoolean("gui", false)
        try {
            prefs.edit(commit = true) { remove("gui") }
            assertFalse(Settings.gui(app))
            withTempAlpineStore { store ->
                var machine = 0L
                try {
                    machine = Native.start(store, 1, false, false)
                    assertFalse(Native.hasGui(machine))
                    runGuest(machine, "test ! -e /run/appine/wayland-0 && test ! -e /usr/local/bin/appine-x11", "nobody")
                    assertEquals(0, countThreads("appine-wayland"))
                    assertEquals(0, countThreads("appine-gles"))
                } finally {
                    if (machine != 0L) Native.stop(machine)
                }
            }
        } finally {
            prefs.edit(commit = true) {
                if (hadGui) putBoolean("gui", previous) else remove("gui")
            }
        }
    }

    @Test(timeout = 60_000)
    fun lazyThreadLifecycleAndProfileEnv() {
        withTempAlpineStore(gui = true) { store ->
            var machine = 0L
            try {
                // Seed profile.sh from APK assets into the temporary store.
                app.assets.open("profile.sh").use { input ->
                    Native.writeFile(store, "/etc/profile.d/appine.sh", input.readBytes(), 0b110_100_100, true)
                }
                machine = Native.start(store, 1, false, true)
                assertTrue(Native.hasGui(machine))
                // Compositor worker runs lazily without EGL/GLES thread until a Surface attaches.
                assertTrue("Expected appine-wayland thread", countThreads("appine-wayland") >= 1)
                assertEquals("appine-gles must stay lazy without a Surface", 0, countThreads("appine-gles"))

                // Verify socket permissions, appine-x11 installation, and root profile setup.
                val rootOut = runGuest(
                    machine,
                    """
                    set -eu
                    test -S /run/appine/wayland-0
                    test "$(stat -c '%a' /run/appine/wayland-0)" = "666"
                    test -x /usr/local/bin/appine-x11
                    set +e
                    /usr/local/bin/appine-x11 2>/tmp/x11-usage.err
                    rc_usage=$?
                    /usr/local/bin/appine-x11 true 2>/tmp/x11-missing.err
                    rc_missing=$?
                    set -e
                    test "${'$'}rc_usage" -eq 2
                    test "${'$'}rc_missing" -eq 1
                    grep -q 'apk add xwayland' /tmp/x11-missing.err
                    . /etc/profile.d/appine.sh
                    echo "XDG_RUNTIME_DIR=${'$'}XDG_RUNTIME_DIR"
                    echo "WAYLAND_DISPLAY=${'$'}WAYLAND_DISPLAY"
                    echo "XDG_SESSION_TYPE=${'$'}XDG_SESSION_TYPE"
                    echo "CHROMIUM_USER_FLAGS=${'$'}{CHROMIUM_USER_FLAGS-}"
                    (CHROMIUM_USER_FLAGS='--custom'; . /etc/profile.d/appine.sh; test "${'$'}CHROMIUM_USER_FLAGS" = '--custom')
                    test -L "${'$'}XDG_RUNTIME_DIR/wayland-0"
                    test "$(readlink "${'$'}XDG_RUNTIME_DIR/wayland-0")" = "/run/appine/wayland-0"
                    """.trimIndent(),
                    user = "root",
                )
                assertTrue(rootOut, "XDG_RUNTIME_DIR=/run/user/0" in rootOut)
                assertTrue(rootOut, "WAYLAND_DISPLAY=wayland-0" in rootOut)
                assertTrue(rootOut, "XDG_SESSION_TYPE=wayland" in rootOut)
                assertTrue(rootOut, "CHROMIUM_USER_FLAGS=--disable-gpu-sandbox" in rootOut)

                // Create UID 1000 user and verify login.sh + profile.sh sets up /run/user/1000 (0700).
                runGuest(machine, "set -eu; adduser -D -u 1000 guiuser", user = "root")
                val loginScript = app.assets.open("login.sh").use { it.readBytes().decodeToString() }
                // Prepare /run/user/1000 the same way login.sh does before su, then source profile.sh as UID 1000.
                val uid1000Out = runGuest(
                    machine,
                    """
                    set -eu
                    mkdir -p /run/user && mkdir -m 0700 /run/user/1000 && chown 1000:1000 /run/user/1000
                    su -s /bin/sh guiuser -c '. /etc/profile.d/appine.sh && test "$(stat -c %a /run/user/1000)" = "700" && test -L /run/user/1000/wayland-0 && echo "UID1000_OK:${'$'}XDG_RUNTIME_DIR:${'$'}WAYLAND_DISPLAY"'
                    """.trimIndent(),
                    user = "root",
                )
                assertTrue("login.sh should prepare /run/user/\$uid", "/run/user/\$uid" in loginScript)
                assertTrue(uid1000Out, "UID1000_OK:/run/user/1000:wayland-0" in uid1000Out)
                assertNull("Unexpected BKL stall", Native.bklStall(machine))
            } finally {
                if (machine != 0L) Native.stop(machine)
            }
            awaitThreadsGone("appine-wayland", "appine-gles")
        }
    }

    private fun withBoundService(initialGui: Boolean, block: (TerminalService) -> Unit) {
        val prefs = app.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val hadGui = prefs.contains("gui")
        val previousGui = prefs.getBoolean("gui", false)
        val previousPrivacy = Settings.privacyMode(app)
        prefs.edit(commit = true) {
            putBoolean("privacy_mode", false)
            putBoolean("gui", initialGui)
        }

        val bound = CountDownLatch(1)
        var service: TerminalService? = null
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                service = (binder as TerminalService.LocalBinder).service
                bound.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName) {
                service = null
            }
        }
        val keepAlive = object : TerminalService.Listener {}
        val intent = Intent(app, TerminalService::class.java)
        app.startForegroundService(intent)
        assertTrue(app.bindService(intent, connection, Context.BIND_AUTO_CREATE))
        try {
            assertTrue("TerminalService failed to bind", bound.await(15, TimeUnit.SECONDS))
            val s = service!!
            instrumentation.runOnMainSync { s.addListener(keepAlive) }
            block(s)
        } finally {
            service?.let { s ->
                instrumentation.runOnMainSync {
                    s.removeListener(keepAlive)
                    s.exitAll()
                }
                runCatching {
                    awaitCondition("TerminalService exited cleanly", 35_000) {
                        var idle = false
                        instrumentation.runOnMainSync { idle = s.isIdle }
                        idle
                    }
                }
            }
            runCatching { app.unbindService(connection) }
            runCatching { awaitThreadsGone("appine-wayland", "appine-gles", timeoutMs = 10_000) }
            SystemClock.sleep(200)
            prefs.edit(commit = true) {
                putBoolean("privacy_mode", previousPrivacy)
                if (hadGui) putBoolean("gui", previousGui) else remove("gui")
            }
        }
    }

    private fun awaitMachine(
        service: TerminalService,
        previous: Long = 0L,
        timeoutMs: Long = 90_000,
    ): Long {
        var handle = 0L
        awaitCondition("kernel handle != $previous", timeoutMs) {
            instrumentation.runOnMainSync { handle = service.machine }
            handle != 0L && handle != previous
        }
        return handle
    }

    private fun ensureDistroWithGui(
        service: TerminalService,
        distro: Rootfs.Distro,
        timeoutMs: Long = 90_000,
    ): Long {
        var m = awaitMachine(service)
        if (Rootfs.installed(app) != distro) {
            val old = m
            instrumentation.runOnMainSync { service.switchTo(distro) }
            awaitCondition("switched to ${distro.label} with GUI", timeoutMs) {
                instrumentation.runOnMainSync { m = service.machine }
                m != 0L && m != old && Rootfs.installed(app) == distro && service.guiAvailable
            }
        } else if (!service.guiAvailable) {
            instrumentation.runOnMainSync { service.setGui(true) }
            m = awaitMachine(service, m)
        }
        assertTrue("Expected guiAvailable=true", service.guiAvailable)
        assertTrue("Expected Native.hasGui=true", Native.hasGui(m))
        return m
    }

    private fun spawnGuiUser(machine: Long, script: String, description: String = "guiuser command"): Int {
        val pid = Native.spawn(
            machine,
            -1,
            "/bin/su",
            arrayOf("su", "-s", "/bin/sh", "guiuser", "-c", script),
            arrayOf("PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/guiuser"),
        )
        assertTrue("Failed to spawn $description", pid > 0)
        return pid
    }

    private fun findTextView(root: View, text: String): TextView? {
        if (root is TextView && root.text?.toString() == text) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                findTextView(root.getChildAt(i), text)?.let { return it }
            }
        }
        return null
    }

    private fun findTextViewContaining(root: View, needle: String): TextView? {
        if (root is TextView && root.text?.toString()?.contains(needle) == true) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                findTextViewContaining(root.getChildAt(i), needle)?.let { return it }
            }
        }
        return null
    }

    private fun findWindowRootContaining(needle: String): View? =
        WindowInspector.getGlobalWindowViews().lastOrNull { root ->
            findTextViewContaining(root, needle) != null
        }

    private fun spawnFoot(machine: Long, banner: String, logPath: String): Int =
        spawnGuiUser(
            machine,
            ". /etc/profile.d/appine.sh && exec foot -f 'DejaVu Sans Mono:size=14' sh -c 'printf \"\\033[44;37m  $banner  \\033[0m\\n\"; sleep 60' >$logPath 2>&1",
            "foot ($banner)",
        )

    private fun awaitFootDisplay(
        service: TerminalService,
        machine: Long,
        logPath: String,
        screenshotName: String,
    ): Pair<DisplayActivity, List<DisplayWindow>> {
        var footAct: DisplayActivity? = null
        try {
            awaitCondition("DisplayActivity auto-opened for foot", 20_000) {
                footAct = findResumedDisplayActivity()
                footAct != null && service.displayWindowCount >= 1
            }
        } catch (e: AssertionError) {
            val log = runCatching { runGuest(machine, "cat $logPath 2>&1", "root") }.getOrDefault("")
            throw AssertionError("${e.message}\nfoot log:\n${log.takeLast(2000)}", e)
        }
        val windows = Native.readDisplayWindows(machine)
        assertEquals(1, windows.size)
        assertEquals("foot", windows[0].appId)
        Log.i(TAG, "foot window: ${windows[0]}")

        awaitCondition("foot rendered visible blue-banner terminal content", 10_000) {
            val bmp = captureSurface(footAct!!, screenshotName) ?: return@awaitCondition false
            val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
            val hasBlue = hasBlueDominantPixels(bmp)
            Log.i(TAG, "foot frame ($screenshotName): nonBlack=$nonBlack, distinctColors=$distinctColors, hasBlue=$hasBlue")
            bmp.recycle()
            nonBlack > 100 && distinctColors >= 2 && hasBlue
        }
        return footAct!! to windows
    }

    @Test(timeout = 180_000)
    fun toggleRestartsKernel() {
        fun findDialogRoot(expectedMessage: String): View? =
            WindowInspector.getGlobalWindowViews().lastOrNull { root ->
                root.findViewById<TextView>(android.R.id.message)?.text?.toString() == expectedMessage
            }

        fun clickDialogButton(expectedMessage: String, buttonId: Int, expectedLabel: String? = null) {
            var dialog: View? = null
            awaitCondition("confirmation dialog ($expectedMessage)") {
                instrumentation.runOnMainSync { dialog = findDialogRoot(expectedMessage) }
                dialog != null
            }
            instrumentation.runOnMainSync {
                val button = dialog!!.findViewById<Button>(buttonId)
                assertNotNull(button)
                if (expectedLabel != null) assertEquals(expectedLabel, button.text.toString())
                button.performClick()
            }
        }

        withBoundService(initialGui = false) { s ->
            fun toggleInSettings(
                expectChecked: Boolean,
                targetValue: Boolean,
                expectedDialogMessage: String,
            ) {
                ActivityScenario.launch<SettingsActivity>(Intent(app, SettingsActivity::class.java)).use { scenario ->
                    fun guiPref(activity: SettingsActivity): SwitchPreferenceCompat {
                        val fragment = activity.supportFragmentManager.findFragmentById(R.id.content) as SettingsFragment
                        return fragment.findPreference("settings_gui")!!
                    }
                    val expectedSummary = app.getString(R.string.gui_summary)
                    awaitCondition("settings_gui preference bound and enabled") {
                        var ready = false
                        scenario.onActivity { activity ->
                            val pref = guiPref(activity)
                            ready = pref.isEnabled && pref.isChecked == expectChecked && pref.summary == expectedSummary
                        }
                        ready
                    }
                    val beforeCancel = awaitMachine(s)
                    scenario.onActivity { activity ->
                        val pref = guiPref(activity)
                        assertFalse(pref.onPreferenceChangeListener!!.onPreferenceChange(pref, targetValue))
                    }
                    clickDialogButton(expectedDialogMessage, android.R.id.button2)
                    awaitCondition("dialog dismissed after cancel") {
                        var open = true
                        instrumentation.runOnMainSync { open = findDialogRoot(expectedDialogMessage) != null }
                        !open
                    }
                    scenario.onActivity { activity ->
                        val pref = guiPref(activity)
                        assertEquals(expectChecked, pref.isChecked)
                        assertEquals(beforeCancel, s.machine)
                        assertEquals(expectChecked, s.gui)
                        assertFalse(pref.onPreferenceChangeListener!!.onPreferenceChange(pref, targetValue))
                    }
                    clickDialogButton(expectedDialogMessage, android.R.id.button1, app.getString(R.string.restart))
                }
            }

            var m0 = awaitMachine(s)
            if (s.gui) {
                instrumentation.runOnMainSync { s.setGui(false) }
                m0 = awaitMachine(s, m0)
            }
            assertFalse(s.gui)
            assertFalse(s.guiAvailable)
            assertFalse(Native.hasGui(m0))
            assertFalse(Diagnostics.environment(app).contains(", Wayland GUI"))
            runGuest(m0, "test ! -e /run/appine/wayland-0", "nobody")

            toggleInSettings(
                expectChecked = false,
                targetValue = true,
                expectedDialogMessage = app.getString(R.string.gui_enable_message),
            )
            val m1 = awaitMachine(s, m0)
            assertNotEquals(m0, m1)
            assertTrue(s.gui)
            assertTrue(s.guiAvailable)
            assertTrue(Native.hasGui(m1))
            assertTrue(Diagnostics.environment(app).contains(", Wayland GUI"))
            runGuest(m1, "test -S /run/appine/wayland-0", "nobody")
            assertEquals("appine-gles must remain lazy until DisplayActivity opens", 0, countThreads("appine-gles"))

            toggleInSettings(
                expectChecked = true,
                targetValue = false,
                expectedDialogMessage = app.getString(R.string.gui_disable_message),
            )
            val m2 = awaitMachine(s, m1)
            assertNotEquals(m1, m2)
            assertFalse(s.gui)
            assertFalse(s.guiAvailable)
            assertFalse(Native.hasGui(m2))
            assertFalse(Diagnostics.environment(app).contains(", Wayland GUI"))
            runGuest(m2, "test ! -e /run/appine/wayland-0", "nobody")
            awaitThreadsGone("appine-wayland", "appine-gles")
        }
    }

    @Test(timeout = 600_000)
    fun alpineWestonSimpleShmAndFootRenderPixels() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        withBoundService(initialGui = true) { s ->
            val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

            // Ensure Alpine packages and a UID 1000 user exist.
            runGuest(
                m,
                """
                set -eu
                id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                if ! command -v weston-simple-shm >/dev/null 2>&1 || ! command -v foot >/dev/null 2>&1; then
                    apk update
                    apk add --no-cache weston-clients foot font-dejavu
                fi
                """.trimIndent(),
                user = "root",
            )

            ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use { mainScenario ->
                awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                // ---- 1. weston-simple-shm: auto-open, real GLES pixels, live VSync animation, auto-close ----
                val shmPid = spawnGuiUser(
                    m,
                    ". /etc/profile.d/appine.sh && exec weston-simple-shm",
                    "weston-simple-shm",
                )

                var displayAct: DisplayActivity? = null
                awaitCondition("DisplayActivity auto-opened for weston-simple-shm", 20_000) {
                    displayAct = findResumedDisplayActivity()
                    displayAct != null && s.displayWindowCount >= 1
                }
                val shmAct = displayAct!!
                awaitCondition("appine-gles render thread active", 10_000) { countThreads("appine-gles") >= 1 }
                val shmWindows = Native.readDisplayWindows(m)
                assertEquals(1, shmWindows.size)
                Log.i(TAG, "weston-simple-shm window: ${shmWindows[0]}")

                // Wait for rendered pixels via PixelCopy and verify live animation across VSync frames.
                var frame1: Bitmap? = null
                awaitCondition("weston-simple-shm rendered colorful pixels", 10_000) {
                    val bmp = captureSurface(shmAct, "weston-simple-shm-1.png") ?: return@awaitCondition false
                    val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
                    Log.i(TAG, "weston-simple-shm frame1: nonBlack=$nonBlack, distinctColors=$distinctColors")
                    if (nonBlack > 100 && distinctColors >= 5) {
                        frame1 = bmp
                        true
                    } else {
                        bmp.recycle()
                        false
                    }
                }
                SystemClock.sleep(250)
                var frame2: Bitmap? = null
                awaitCondition("weston-simple-shm second frame captured", 10_000) {
                    frame2 = captureSurface(shmAct, "weston-simple-shm-2.png")
                    frame2 != null
                }
                assertTrue("weston-simple-shm should animate across VSync frames", bitmapsDiffer(frame1!!, frame2!!))
                frame1!!.recycle()
                frame2!!.recycle()

                // Close weston-simple-shm via xdg_toplevel.close (falls back to kill if client ignores close).
                instrumentation.runOnMainSync { Native.displayCloseWindow(m, shmWindows[0].id) }
                try {
                    awaitCondition("DisplayActivity auto-closed after weston-simple-shm exit", 5_000) {
                        s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                    }
                } catch (_: AssertionError) {
                    runGuest(m, "kill $shmPid 2>/dev/null || true", "root")
                    awaitCondition("DisplayActivity auto-closed after weston-simple-shm kill", 10_000) {
                        s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                    }
                }
                Native.waitFor(m, shmPid)
                awaitThreadsGone("appine-gles")

                // ---- 2. foot: real production Wayland client (fractional scale, SSD, keymap mmap, resize) ----
                awaitCondition("MainActivity resumed again after DisplayActivity closed", 15_000) {
                    isMainActivityResumed()
                }
                val footPid = spawnFoot(m, "HELLO APPINE WAYLAND", "/tmp/foot.log")
                val (footAct, footWindows) = awaitFootDisplay(s, m, "/tmp/foot.log", "foot-1.png")

                // Switch back to MainActivity without closing foot; verify foot survives and appine-gles stops.
                instrumentation.runOnMainSync {
                    footAct.startActivity(
                        Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT),
                    )
                }
                awaitCondition("Returned to MainActivity with foot still running", 10_000) {
                    isMainActivityResumed() && s.displayWindowCount == 1
                }
                awaitThreadsGone("appine-gles")

                // Re-open DisplayActivity from MainActivity and verify instant redraw.
                mainScenario.onActivity { act ->
                    act.startActivity(
                        Intent(act, DisplayActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT),
                    )
                }
                var footAct2: DisplayActivity? = null
                awaitCondition("DisplayActivity re-opened for running foot", 15_000) {
                    footAct2 = findResumedDisplayActivity()
                    footAct2 != null
                }
                awaitCondition("foot redrew after re-entering DisplayActivity", 10_000) {
                    val bmp = captureSurface(footAct2!!, "foot-2.png") ?: return@awaitCondition false
                    val (nonBlack, _) = countNonBlackPixels(bmp)
                    bmp.recycle()
                    nonBlack > 100
                }

                // Close foot gracefully via xdg_toplevel.close and verify auto-close.
                instrumentation.runOnMainSync { Native.displayCloseWindow(m, footWindows[0].id) }
                awaitCondition("foot exited on xdg_toplevel.close and DisplayActivity closed", 15_000) {
                    s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                }
                Native.waitFor(m, footPid)
                awaitThreadsGone("appine-gles")
                assertNull("Unexpected BKL stall", Native.bklStall(m))
            }
        }
    }

    @Test(timeout = 600_000)
    fun alpineFootInputImeExtraKeysAndTouchpad() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        val prefs = app.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val prevDirectTouch = prefs.getBoolean("display_direct_touch", false)
        prefs.edit(commit = true) { putBoolean("display_direct_touch", false) }

        try {
            withBoundService(initialGui = true) { s ->
                val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

                runGuest(
                    m,
                    """
                    set -eu
                    id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                    mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                    rm -f /tmp/foot-in.bin /tmp/foot-in-ready /tmp/foot-in.log
                    if ! command -v foot >/dev/null 2>&1; then
                        apk update
                        apk add --no-cache foot font-dejavu
                    fi
                    """.trimIndent(),
                    user = "root",
                )

                fun readCapturedBytes(): ByteArray =
                    Native.readFile(Rootfs.store(app).path, "/tmp/foot-in.bin") ?: ByteArray(0)

                fun readCapturedString(): String = readCapturedBytes().decodeToString()

                ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                    awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                    val script = """
                        . /etc/profile.d/appine.sh
                        exec foot -- /bin/sh -c 'stty raw -echo; printf "\033[?1000h\033[?1006h"; touch /tmp/foot-in-ready; exec dd bs=1 of=/tmp/foot-in.bin 2>/dev/null' >/tmp/foot-in.log 2>&1
                    """.trimIndent()
                    val footPid = spawnGuiUser(m, script, "interactive foot")

                    var displayAct: DisplayActivity? = null
                    awaitCondition("DisplayActivity auto-opened for interactive foot", 20_000) {
                        displayAct = findResumedDisplayActivity()
                        displayAct != null && s.displayWindowCount >= 1
                    }
                    val act = displayAct!!
                    val wins = Native.readDisplayWindows(m)
                    assertEquals(1, wins.size)

                    awaitCondition("foot shell ready and text-input-v3 active", 15_000) {
                        Native.readFile(Rootfs.store(app).path, "/tmp/foot-in-ready") != null &&
                            s.displayImeActive
                    }

                    // ---- 1. Hardware keyboard KeyEvent -> wl_keyboard -> foot ----
                    instrumentation.runOnMainSync {
                        val iv = act.displayInputView
                        val t = SystemClock.uptimeMillis()
                        for (kc in intArrayOf(KeyEvent.KEYCODE_A, KeyEvent.KEYCODE_B, KeyEvent.KEYCODE_ENTER)) {
                            iv.onKeyDown(kc, KeyEvent(t, t, KeyEvent.ACTION_DOWN, kc, 0))
                            iv.onKeyUp(kc, KeyEvent(t, t + 10, KeyEvent.ACTION_UP, kc, 0))
                        }
                    }
                    awaitCondition("foot received hardware keys ab\\r", 10_000) {
                        "ab\r" in readCapturedString()
                    }

                    // ---- 2. Chinese IME preedit + commit + deleteSurroundingText -> foot ----
                    val ic = arrayOfNulls<android.view.inputmethod.InputConnection>(1)
                    instrumentation.runOnMainSync {
                        ic[0] = act.displayInputView.onCreateInputConnection(EditorInfo())
                        ic[0]!!.setComposingText("nihao", 1)
                        ic[0]!!.commitText("你好世界", 1)
                        ic[0]!!.deleteSurroundingText(1, 0)
                    }
                    awaitCondition("foot received UTF-8 Chinese text and Backspace (0x7f)", 10_000) {
                        val data = readCapturedString()
                        "你好世界" in data && '\u007f' in data
                    }

                    // ---- 3. GUI Extra Keys Bar: ESC, arrow, one-shot CTRL+c, locked CTRL+d/l ----
                    instrumentation.runOnMainSync {
                        val ek = act.displayExtraKeysView
                        findTextView(ek, "ESC")!!.performClick()
                        findTextView(ek, "↑")!!.performClick()

                        val ctrlView = findTextView(ek, "CTRL")!!
                        ctrlView.performClick()
                        assertTrue("CTRL should be one-shot active", ek.ctrl)
                        ic[0]!!.commitText("c", 1)
                        assertFalse("One-shot CTRL must clear after commitText", ek.ctrl)

                        // Lock CTRL via long-click and verify it applies across two keys.
                        ctrlView.performLongClick()
                        assertTrue("CTRL should be locked on", ek.ctrl)
                        ic[0]!!.commitText("d", 1)
                        assertTrue("Locked CTRL must stay active after first key", ek.ctrl)
                        ic[0]!!.commitText("l", 1)
                        assertTrue("Locked CTRL must stay active after second key", ek.ctrl)
                        ctrlView.performClick()
                        assertFalse("Tap clears locked CTRL", ek.ctrl)
                    }
                    awaitCondition("foot received ESC, arrow, Ctrl+C (0x03), Ctrl+D (0x04), Ctrl+L (0x0c)", 10_000) {
                        val data = readCapturedString()
                        "\u001b" in data &&
                            ("\u001b[A" in data || "\u001bOA" in data) &&
                            '\u0003' in data &&
                            '\u0004' in data &&
                            '\u000c' in data
                    }

                    // ---- 4. Virtual Touchpad gestures: left tap, right 2-finger tap, middle 3-finger tap, 2-finger scroll ----
                    instrumentation.runOnMainSync {
                        val iv = act.displayInputView
                        val base = SystemClock.uptimeMillis()

                        fun touch1(action: Int, x: Float, y: Float, t: Long) {
                            val ev = MotionEvent.obtain(base, t, action, x, y, 0)
                            ev.source = InputDevice.SOURCE_TOUCHSCREEN
                            iv.onTouchEvent(ev)
                            ev.recycle()
                        }
                        // Single-finger drag + tap -> BTN_LEFT -> SGR button 0.
                        touch1(MotionEvent.ACTION_DOWN, 200f, 200f, base)
                        touch1(MotionEvent.ACTION_MOVE, 240f, 220f, base + 20)
                        touch1(MotionEvent.ACTION_UP, 240f, 220f, base + 40)

                        touch1(MotionEvent.ACTION_DOWN, 240f, 220f, base + 400)
                        touch1(MotionEvent.ACTION_UP, 241f, 221f, base + 450)

                        val p0 = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }
                        val p1 = MotionEvent.PointerProperties().apply { id = 1; toolType = MotionEvent.TOOL_TYPE_FINGER }
                        val p2 = MotionEvent.PointerProperties().apply { id = 2; toolType = MotionEvent.TOOL_TYPE_FINGER }
                        val c0 = MotionEvent.PointerCoords().apply { x = 200f; y = 300f; pressure = 1f; size = 1f }
                        val c1 = MotionEvent.PointerCoords().apply { x = 280f; y = 300f; pressure = 1f; size = 1f }
                        val c2 = MotionEvent.PointerCoords().apply { x = 360f; y = 300f; pressure = 1f; size = 1f }
                        fun touchMulti(
                            downTime: Long,
                            t: Long,
                            action: Int,
                            props: Array<MotionEvent.PointerProperties>,
                            coords: Array<MotionEvent.PointerCoords>,
                        ) {
                            val ev = MotionEvent.obtain(
                                downTime, t, action, props.size, props, coords,
                                0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0,
                            )
                            iv.onTouchEvent(ev)
                            ev.recycle()
                        }

                        // Two-finger tap -> BTN_RIGHT -> SGR button 2.
                        val t2 = base + 800
                        touchMulti(t2, t2, MotionEvent.ACTION_DOWN, arrayOf(p0), arrayOf(c0))
                        touchMulti(t2, t2 + 10, MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1), arrayOf(c0, c1))
                        touchMulti(t2, t2 + 60, MotionEvent.ACTION_POINTER_UP or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1), arrayOf(c0, c1))
                        touchMulti(t2, t2 + 70, MotionEvent.ACTION_UP, arrayOf(p0), arrayOf(c0))

                        // Three-finger tap -> BTN_MIDDLE -> SGR button 1.
                        val t3 = base + 1200
                        touchMulti(t3, t3, MotionEvent.ACTION_DOWN, arrayOf(p0), arrayOf(c0))
                        touchMulti(t3, t3 + 10, MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1), arrayOf(c0, c1))
                        touchMulti(t3, t3 + 20, MotionEvent.ACTION_POINTER_DOWN or (2 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1, p2), arrayOf(c0, c1, c2))
                        touchMulti(t3, t3 + 60, MotionEvent.ACTION_POINTER_UP or (2 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1, p2), arrayOf(c0, c1, c2))
                        touchMulti(t3, t3 + 70, MotionEvent.ACTION_POINTER_UP or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1), arrayOf(c0, c1))
                        touchMulti(t3, t3 + 80, MotionEvent.ACTION_UP, arrayOf(p0), arrayOf(c0))

                        // Two-finger vertical drag -> AXIS_SOURCE_FINGER scroll -> SGR button 64/65.
                        val t4 = base + 1600
                        val s0 = MotionEvent.PointerCoords().apply { x = 200f; y = 400f; pressure = 1f; size = 1f }
                        val s1 = MotionEvent.PointerCoords().apply { x = 280f; y = 400f; pressure = 1f; size = 1f }
                        val s0Moved = MotionEvent.PointerCoords().apply { x = 200f; y = 260f; pressure = 1f; size = 1f }
                        val s1Moved = MotionEvent.PointerCoords().apply { x = 280f; y = 260f; pressure = 1f; size = 1f }
                        touchMulti(t4, t4, MotionEvent.ACTION_DOWN, arrayOf(p0), arrayOf(s0))
                        touchMulti(t4, t4 + 10, MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1), arrayOf(s0, s1))
                        touchMulti(t4, t4 + 40, MotionEvent.ACTION_MOVE, arrayOf(p0, p1), arrayOf(s0Moved, s1Moved))
                        touchMulti(t4, t4 + 70, MotionEvent.ACTION_POINTER_UP or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), arrayOf(p0, p1), arrayOf(s0Moved, s1Moved))
                        touchMulti(t4, t4 + 80, MotionEvent.ACTION_UP, arrayOf(p0), arrayOf(s0Moved))
                    }
                    awaitCondition("foot received SGR left (0), middle (1), right (2), and 2-finger scroll (64/65)", 10_000) {
                        val data = readCapturedString()
                        "\u001b[<0;" in data &&
                            "\u001b[<1;" in data &&
                            "\u001b[<2;" in data &&
                            ("\u001b[<64;" in data || "\u001b[<65;" in data)
                    }

                    // ---- 5. Hardware mouse scroll wheel -> SGR button 64/65 ----
                    val beforeWheelLen = readCapturedBytes().size
                    instrumentation.runOnMainSync {
                        val iv = act.displayInputView
                        val t = SystemClock.uptimeMillis()
                        val mp = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_MOUSE }
                        val mc = MotionEvent.PointerCoords().apply {
                            x = 240f
                            y = 240f
                            setAxisValue(MotionEvent.AXIS_VSCROLL, 1f)
                        }
                        val scrollEv = MotionEvent.obtain(
                            t, t, MotionEvent.ACTION_SCROLL, 1, arrayOf(mp), arrayOf(mc),
                            0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_MOUSE, 0,
                        )
                        iv.onGenericMotionEvent(scrollEv)
                        scrollEv.recycle()
                    }
                    awaitCondition("foot received hardware mouse wheel scroll", 10_000) {
                        val tail = readCapturedBytes().drop(beforeWheelLen).toByteArray().decodeToString()
                        "\u001b[<64;" in tail || "\u001b[<65;" in tail
                    }

                    // ---- 6. Toolbar Touchpad <-> Direct Touch toggle & wl_touch dispatch ----
                    instrumentation.runOnMainSync {
                        val rootView = act.window.decorView
                        val modeBtn = findTextView(rootView, "↖")!!
                        modeBtn.performClick()
                        assertTrue(Settings.displayDirectTouch(app))

                        // Dispatch direct multi-touch down/move/up while in Direct Touch mode.
                        val iv = act.displayInputView
                        val t = SystemClock.uptimeMillis()
                        for ((actCode, y) in listOf(
                            MotionEvent.ACTION_DOWN to 200f,
                            MotionEvent.ACTION_MOVE to 240f,
                            MotionEvent.ACTION_UP to 240f,
                        )) {
                            val ev = MotionEvent.obtain(t, t + 10, actCode, 200f, y, 0)
                            ev.source = InputDevice.SOURCE_TOUCHSCREEN
                            iv.onTouchEvent(ev)
                            ev.recycle()
                        }

                        val directBtn = findTextView(rootView, "◎")!!
                        directBtn.performClick()
                        assertFalse(Settings.displayDirectTouch(app))
                    }

                    // ---- 7. Clean close & zero BKL stalls ----
                    instrumentation.runOnMainSync { Native.displayCloseWindow(m, wins[0].id) }
                    awaitCondition("interactive foot exited and DisplayActivity closed", 15_000) {
                        s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                    }
                    Native.waitFor(m, footPid)
                    awaitThreadsGone("appine-gles")
                    assertNull("Unexpected BKL stall", Native.bklStall(m))
                }
            }
        } finally {
            prefs.edit(commit = true) { putBoolean("display_direct_touch", prevDirectTouch) }
        }
    }

    @Test(timeout = 600_000)
    fun alpineClipboardSwitcherScaleAndPrivacy() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        val prefs = app.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val prevScale = prefs.getFloat("display_scale", 0f)
        prefs.edit(commit = true) { putFloat("display_scale", 0f) }

        try {
            withBoundService(initialGui = true) { s ->
                val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

                runGuest(
                    m,
                    """
                    set -eu
                    id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                    mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                    rm -f /tmp/p5-paste.bin /tmp/p5-ready /tmp/p5-size.txt /tmp/p5-foot1.log /tmp/p5-foot2.log /tmp/p5-foot3.log
                    if ! command -v foot >/dev/null 2>&1 || ! command -v wl-copy >/dev/null 2>&1; then
                        apk update
                        apk add --no-cache foot font-dejavu wl-clipboard
                    fi
                    """.trimIndent(),
                    user = "root",
                )

                ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                    awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                    // ---- 1. Launch Foot One with resize/paste capture shell ----
                    val foot1Script = """
                        . /etc/profile.d/appine.sh
                        exec foot -T "Foot One" -f 'DejaVu Sans Mono:size=12' -- /bin/sh -c '
                            stty raw -echo
                            stty size > /tmp/p5-size.txt
                            (
                                while true; do
                                    stty size < /dev/tty > /tmp/p5-size.txt.tmp 2>/dev/null && mv /tmp/p5-size.txt.tmp /tmp/p5-size.txt
                                    sleep 0.1
                                done
                            ) &
                            touch /tmp/p5-ready
                            exec dd bs=1 of=/tmp/p5-paste.bin 2>/dev/null
                        ' >/tmp/p5-foot1.log 2>&1
                    """.trimIndent()
                    val foot1Pid = spawnGuiUser(m, foot1Script, "Foot One")

                    var displayAct: DisplayActivity? = null
                    awaitCondition("DisplayActivity auto-opened for Foot One", 20_000) {
                        displayAct = findResumedDisplayActivity()
                        displayAct != null && s.displayWindowCount == 1
                    }
                    val act = displayAct!!
                    awaitCondition("Foot One shell ready", 15_000) {
                        Native.readFile(Rootfs.store(app).path, "/tmp/p5-ready") != null
                    }

                    // ---- 2. Android -> Guest clipboard paste (Ctrl+Shift+V into foot) ----
                    awaitCondition("DisplayActivity has window focus", 10_000) {
                        var focused = false
                        instrumentation.runOnMainSync { focused = act.hasWindowFocus() }
                        focused
                    }
                    val hostClipText = "Hello Appine 剪贴板 2026"
                    instrumentation.runOnMainSync {
                        val cm = act.getSystemService(ClipboardManager::class.java)!!
                        cm.setPrimaryClip(ClipData.newPlainText("test", hostClipText))
                        act.syncHostClipboardToGuest()
                    }
                    SystemClock.sleep(200)
                    instrumentation.runOnMainSync {
                        // Send Ctrl+Shift+V to paste Wayland clipboard into foot.
                        val t = SystemClock.uptimeMillis()
                        val iv = act.displayInputView
                        val meta = KeyEvent.META_CTRL_ON or KeyEvent.META_CTRL_LEFT_ON or
                            KeyEvent.META_SHIFT_ON or KeyEvent.META_SHIFT_LEFT_ON
                        iv.onKeyDown(KeyEvent.KEYCODE_V, KeyEvent(t, t, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_V, 0, meta))
                        iv.onKeyUp(KeyEvent.KEYCODE_V, KeyEvent(t, t + 10, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_V, 0, meta))
                        Native.displayKey(m, 0, pressed = false, modsMask = 0, lockedMask = 0, timeMs = (t + 20).toInt())
                    }
                    try {
                        awaitCondition("foot pasted Android UTF-8 clipboard text", 15_000) {
                            val got = Native.readFile(Rootfs.store(app).path, "/tmp/p5-paste.bin")
                                ?.decodeToString().orEmpty()
                            hostClipText in got
                        }
                    } catch (e: AssertionError) {
                        val pasteHex = Native.readFile(Rootfs.store(app).path, "/tmp/p5-paste.bin")
                            ?.joinToString(" ") { "%02x".format(it) }.orEmpty()
                        val footLog = Native.readFile(Rootfs.store(app).path, "/tmp/p5-foot1.log")
                            ?.decodeToString().orEmpty()
                        val wlPaste = runCatching {
                            runGuest(m, ". /etc/profile.d/appine.sh && wl-paste --no-newline 2>&1 || true", "guiuser")
                        }.getOrDefault("")
                        throw AssertionError(
                            "${e.message}\npasteHex=[$pasteHex]\nwl-paste=[$wlPaste]\nfootLog=[$footLog]",
                            e,
                        )
                    }

                    // ---- 3. Guest -> Android clipboard copy (wl-copy --foreground) ----
                    val guestClipText = "Copied from Guest 世界"
                    val copyPid = spawnGuiUser(
                        m,
                        ". /etc/profile.d/appine.sh && exec wl-copy --foreground '$guestClipText'",
                        "wl-copy",
                    )
                    awaitCondition("Android ClipboardManager received guest clipboard text", 15_000) {
                        var current: String? = null
                        instrumentation.runOnMainSync {
                            val cm = act.getSystemService(ClipboardManager::class.java)!!
                            current = cm.primaryClip?.takeIf { it.itemCount > 0 }
                                ?.getItemAt(0)?.coerceToText(act)?.toString()
                        }
                        current == guestClipText
                    }
                    runGuest(m, "kill $copyPid 2>/dev/null || true", "root")
                    Native.waitFor(m, copyPid)
                    awaitCondition("returned to 1 window after wl-copy exit", 10_000) {
                        s.displayWindowCount == 1
                    }

                    // ---- 4. Manual HiDPI scale selector (100% vs 200%) ----
                    fun readFootCols(): Int {
                        val raw = Native.readFile(Rootfs.store(app).path, "/tmp/p5-size.txt")
                            ?.decodeToString()?.trim().orEmpty()
                        val parts = raw.split(Regex("\\s+"))
                        return parts.getOrNull(1)?.toIntOrNull() ?: 0
                    }

                    fun clickDialogChoice(dialogRoot: View, label: String) {
                        val item = findTextViewContaining(dialogRoot, label)!!
                        val list = item.parent as android.widget.ListView
                        val pos = list.getPositionForView(item)
                        list.performItemClick(item, pos, list.getItemIdAtPosition(pos))
                    }

                    instrumentation.runOnMainSync { act.displayScaleButton.performClick() }
                    var scaleDialog: View? = null
                    awaitCondition("scale picker dialog shown", 10_000) {
                        instrumentation.runOnMainSync { scaleDialog = findWindowRootContaining("100%") }
                        scaleDialog != null
                    }
                    instrumentation.runOnMainSync { clickDialogChoice(scaleDialog!!, "100%") }
                    awaitCondition("scale switched to 100%", 10_000) {
                        Settings.displayScale(app) == 1.0f &&
                            act.displayScaleButton.text.toString() == "100%"
                    }
                    SystemClock.sleep(300)
                    val cols100 = readFootCols()
                    assertTrue("Expected positive cols at 100%, got $cols100", cols100 > 20)

                    instrumentation.runOnMainSync { act.displayScaleButton.performClick() }
                    scaleDialog = null
                    awaitCondition("scale picker dialog shown for 200%", 10_000) {
                        instrumentation.runOnMainSync { scaleDialog = findWindowRootContaining("200%") }
                        scaleDialog != null
                    }
                    instrumentation.runOnMainSync { clickDialogChoice(scaleDialog!!, "200%") }
                    awaitCondition("scale switched to 200% and foot columns shrank", 10_000) {
                        Settings.displayScale(app) == 2.0f &&
                            act.displayScaleButton.text.toString() == "200%" &&
                            readFootCols() in 1 until cols100
                    }
                    val cols200 = readFootCols()
                    Log.i(TAG, "foot cols: 100%=$cols100, 200%=$cols200")
                    instrumentation.runOnMainSync { act.applyDisplayScale(0f) }

                    // ---- 5. Multi-window switcher/closer + SIGKILL recovery ----
                    val foot2Pid = spawnGuiUser(
                        m,
                        ". /etc/profile.d/appine.sh && exec foot -T 'Foot Two' sh -c 'sleep 120' >/tmp/p5-foot2.log 2>&1",
                        "Foot Two",
                    )
                    awaitCondition("2 windows mapped and toolbar badge shows 2", 15_000) {
                        s.displayWindowCount == 2 && act.displayWindowsButton.text.toString() == "2"
                    }

                    // Switch focus back to Foot One via the toolbar window switcher dialog.
                    instrumentation.runOnMainSync { act.displayWindowsButton.performClick() }
                    var winDialog: View? = null
                    awaitCondition("window switcher dialog lists Foot One & Foot Two", 10_000) {
                        instrumentation.runOnMainSync {
                            val root = findWindowRootContaining("Foot One")
                            if (root != null && findTextViewContaining(root, "Foot Two") != null) {
                                winDialog = root
                            }
                        }
                        winDialog != null
                    }
                    instrumentation.runOnMainSync {
                        val rowLabel = findTextViewContaining(winDialog!!, "Foot One")!!
                        (rowLabel.parent as View).performClick()
                    }
                    awaitCondition("Foot One activated via switcher", 10_000) {
                        Native.readDisplayWindows(m).any { it.title == "Foot One" && it.active }
                    }

                    // Close Foot Two from the window switcher's row close button.
                    instrumentation.runOnMainSync { act.displayWindowsButton.performClick() }
                    winDialog = null
                    awaitCondition("window switcher reopened", 10_000) {
                        instrumentation.runOnMainSync { winDialog = findWindowRootContaining("Foot Two") }
                        winDialog != null
                    }
                    instrumentation.runOnMainSync {
                        val row = findTextViewContaining(winDialog!!, "Foot Two")!!.parent as ViewGroup
                        findTextViewContaining(row, "×")!!.performClick()
                    }
                    awaitCondition("Foot Two closed via switcher", 15_000) {
                        s.displayWindowCount == 1 &&
                            Native.readDisplayWindows(m).singleOrNull()?.title == "Foot One"
                    }
                    Native.waitFor(m, foot2Pid)

                    // SIGKILL recovery: spawn a 2nd window and kill -9 it.
                    val foot3Pid = spawnGuiUser(
                        m,
                        ". /etc/profile.d/appine.sh && exec foot -T 'Foot Kill' sh -c 'sleep 120' >/tmp/p5-foot3.log 2>&1",
                        "Foot Kill",
                    )
                    awaitCondition("Foot Kill window mapped", 15_000) { s.displayWindowCount == 2 }
                    runGuest(m, "kill -9 $foot3Pid 2>/dev/null || true", "root")
                    Native.waitFor(m, foot3Pid)
                    awaitCondition("SIGKILLed window cleanly removed", 10_000) {
                        s.displayWindowCount == 1 && act.displayWindowsButton.text.toString() == "1"
                    }

                    // ---- 6. Privacy Mode hardening: FLAG_SECURE, setSecure, paused GLES, blocked clipboard ----
                    prefs.edit(commit = true) { putBoolean("privacy_mode", true) }
                    instrumentation.runOnMainSync { act.recreate() }
                    var lockedAct: DisplayActivity? = null
                    awaitCondition("recreated DisplayActivity locked with Privacy shield", 15_000) {
                        lockedAct = findResumedDisplayActivity()
                        val a = lockedAct ?: return@awaitCondition false
                        var ok = false
                        instrumentation.runOnMainSync {
                            ok = Privacy.locked(a) &&
                                a.isSurfaceSecure &&
                                (a.window.attributes.flags and FLAG_SECURE) != 0 &&
                                a.findViewById<View>(android.R.id.content).visibility == View.INVISIBLE
                        }
                        ok
                    }
                    awaitThreadsGone("appine-gles")
                    // Guest clipboard event while locked must not modify Android's ClipboardManager.
                    instrumentation.runOnMainSync {
                        val cm = lockedAct!!.getSystemService(ClipboardManager::class.java)!!
                        cm.setPrimaryClip(ClipData.newPlainText("guard", "LOCKED_GUARD"))
                        lockedAct!!.onDisplayGuestClipboard("SHOULD_NOT_WRITE_WHILE_LOCKED")
                        val got = cm.primaryClip?.getItemAt(0)?.coerceToText(lockedAct!!)?.toString()
                        assertEquals("LOCKED_GUARD", got)
                    }

                    // Restore privacy off and clean up Foot One.
                    prefs.edit(commit = true) { putBoolean("privacy_mode", false) }
                    runGuest(m, "kill $foot1Pid 2>/dev/null || true", "root")
                    Native.waitFor(m, foot1Pid)
                    awaitCondition("DisplayActivity closed after Foot One exit", 15_000) {
                        s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                    }
                    awaitThreadsGone("appine-gles")
                    assertNull("Unexpected BKL stall", Native.bklStall(m))
                }
            }
        } finally {
            prefs.edit(commit = true) { putFloat("display_scale", prevScale) }
        }
    }

    @Test(timeout = 600_000)
    fun alpineAppineX11RootfulXwayland() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        val prefs = app.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val prevScale = prefs.getFloat("display_scale", 0f)
        prefs.edit(commit = true) { putFloat("display_scale", 1.0f) }

        try {
            withBoundService(initialGui = true) { s ->
                val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

                runGuest(
                    m,
                    """
                    set -eu
                    test -x /usr/local/bin/appine-x11
                    id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                    mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                    (umask 0; mkdir -m 1777 -p /tmp/.X11-unix)
                    rm -f /tmp/x11-res1.txt /tmp/x11-res2.txt /tmp/x11-go-measure1 /tmp/x11-go-resize /tmp/x11-exit /tmp/x11.log
                    if ! command -v Xwayland >/dev/null 2>&1 || ! command -v xkbcomp >/dev/null 2>&1 || ! command -v xsetroot >/dev/null 2>&1 || ! command -v xrandr >/dev/null 2>&1 || [ ! -e /usr/lib/libEGL.so.1 ] || [ ! -d /usr/share/X11/xkb ]; then
                        apk update
                        apk add --no-cache xwayland mesa-egl xkbcomp xkeyboard-config xsetroot xrandr
                    fi
                    """.trimIndent(),
                    user = "root",
                )

                ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                    awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                    val x11Cmd = """
                        . /etc/profile.d/appine.sh
                        exec appine-x11 /bin/sh -c '
                            xsetroot -solid "#1e64ff"
                            i=0
                            while [ ! -f /tmp/x11-go-measure1 ] && [ "${'$'}i" -lt 300 ]; do
                                sleep 0.1
                                i=${'$'}((i + 1))
                            done
                            sleep 0.3
                            xrandr --current | grep "current" > /tmp/x11-res1.txt.tmp && mv /tmp/x11-res1.txt.tmp /tmp/x11-res1.txt
                            i=0
                            while [ ! -f /tmp/x11-go-resize ] && [ "${'$'}i" -lt 300 ]; do
                                sleep 0.1
                                i=${'$'}((i + 1))
                            done
                            sleep 0.4
                            xrandr --current | grep "current" > /tmp/x11-res2.txt.tmp && mv /tmp/x11-res2.txt.tmp /tmp/x11-res2.txt
                            i=0
                            while [ ! -f /tmp/x11-exit ] && [ "${'$'}i" -lt 300 ]; do
                                sleep 0.1
                                i=${'$'}((i + 1))
                            done
                        ' >/tmp/x11.log 2>&1
                    """.trimIndent()
                    val x11Pid = spawnGuiUser(m, x11Cmd, "appine-x11")

                    var displayAct: DisplayActivity? = null
                    try {
                        awaitCondition("DisplayActivity auto-opened for rootful Xwayland", 25_000) {
                            displayAct = findResumedDisplayActivity()
                            displayAct != null && s.displayWindowCount >= 1
                        }
                    } catch (e: AssertionError) {
                        val log = runCatching { runGuest(m, "cat /tmp/x11.log 2>&1", "root") }.getOrDefault("")
                        throw AssertionError("${e.message}\nappine-x11 log:\n${log.takeLast(2000)}", e)
                    }
                    val act = displayAct!!

                    awaitCondition("Xwayland rendered blue root window via xsetroot", 15_000) {
                        val bmp = captureSurface(act, "xwayland-blue.png") ?: return@awaitCondition false
                        val hasBlue = hasBlueDominantPixels(bmp)
                        bmp.recycle()
                        hasBlue
                    }
                    runGuest(m, "touch /tmp/x11-go-measure1", "root")
                    awaitCondition("xrandr recorded initial 100% resolution", 10_000) {
                        Native.readFile(Rootfs.store(app).path, "/tmp/x11-res1.txt") != null
                    }
                    val res1 = Native.readFile(Rootfs.store(app).path, "/tmp/x11-res1.txt")!!
                        .decodeToString().trim()

                    // Change scale 100% -> 200% and verify Xwayland dynamically resizes RandR output.
                    instrumentation.runOnMainSync { act.applyDisplayScale(2.0f) }
                    runGuest(m, "touch /tmp/x11-go-resize", "root")
                    awaitCondition("xrandr recorded resized 200% resolution", 15_000) {
                        Native.readFile(Rootfs.store(app).path, "/tmp/x11-res2.txt") != null
                    }
                    val res2 = Native.readFile(Rootfs.store(app).path, "/tmp/x11-res2.txt")!!
                        .decodeToString().trim()
                    Log.i(TAG, "Xwayland xrandr resize: 100%=[$res1] -> 200%=[$res2]")
                    assertTrue("Expected xrandr output at 100%, got [$res1]", "current" in res1)
                    assertTrue("Expected xrandr output at 200%, got [$res2]", "current" in res2)
                    assertNotEquals("Xwayland RandR output should resize on scale change", res1, res2)

                    // Signal X11 child to exit -> appine-x11 must cleanly terminate Xwayland.
                    runGuest(m, "touch /tmp/x11-exit", "root")
                    assertEquals(0, Native.waitFor(m, x11Pid))
                    awaitCondition("Xwayland exited cleanly and DisplayActivity closed", 15_000) {
                        s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                    }
                    awaitThreadsGone("appine-gles")
                    assertNull("Unexpected BKL stall", Native.bklStall(m))
                }
            }
        } finally {
            prefs.edit(commit = true) { putFloat("display_scale", prevScale) }
        }
    }

    @Test(timeout = 600_000)
    fun debianFootAndWestonRenderPixels() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        assumeTrue(InstrumentationRegistry.getArguments().getString("guiDebian") == "true")

        withBoundService(initialGui = true) { s ->
            val m = ensureDistroWithGui(s, Rootfs.Distro.DEBIAN, timeoutMs = 240_000)

            runGuest(
                m,
                """
                set -eu
                id guiuser >/dev/null 2>&1 || useradd -m -u 1000 -s /bin/bash guiuser
                mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                if ! command -v foot >/dev/null 2>&1; then
                    export DEBIAN_FRONTEND=noninteractive
                    apt-get update
                    apt-get install -y --no-install-recommends foot fonts-dejavu-core
                fi
                """.trimIndent(),
                user = "root",
            )

            ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }
                val footPid = spawnFoot(m, "HELLO DEBIAN 13 WAYLAND", "/tmp/foot-deb.log")
                val (_, wins) = awaitFootDisplay(s, m, "/tmp/foot-deb.log", "debian-foot.png")

                instrumentation.runOnMainSync { Native.displayCloseWindow(m, wins[0].id) }
                awaitCondition("Debian foot exited and DisplayActivity closed", 15_000) {
                    s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                }
                Native.waitFor(m, footPid)
                awaitThreadsGone("appine-gles")
                assertNull("Unexpected BKL stall", Native.bklStall(m))
            }
        }
    }

    private fun awaitDisplayActivity(
        service: TerminalService,
        machine: Long,
        label: String,
        logPaths: String,
        timeoutMs: Long = 30_000,
    ): DisplayActivity {
        var displayAct: DisplayActivity? = null
        try {
            awaitCondition("DisplayActivity auto-opened for $label", timeoutMs) {
                displayAct = findResumedDisplayActivity()
                displayAct != null && service.displayWindowCount >= 1
            }
        } catch (e: AssertionError) {
            val log = runCatching { runGuest(machine, "cat $logPaths 2>&1", "root") }.getOrDefault("")
            throw AssertionError("${e.message}\n$label log:\n${log.takeLast(3000)}", e)
        }
        return displayAct!!
    }

    private fun closeWindowsAndAwaitExit(
        service: TerminalService,
        machine: Long,
        pid: Int,
        label: String,
        timeoutMs: Long = 15_000,
    ) {
        for (w in Native.readDisplayWindows(machine)) {
            instrumentation.runOnMainSync { Native.displayCloseWindow(machine, w.id) }
        }
        awaitCondition("$label exited and DisplayActivity closed", timeoutMs) {
            service.displayWindowCount == 0 && findResumedDisplayActivity() == null
        }
        Native.waitFor(machine, pid)
        awaitThreadsGone("appine-gles")
    }

    @Test(timeout = 900_000)
    fun alpineGtk3AndGtk4AppsPopupsImeClipboard() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        assumeTrue(InstrumentationRegistry.getArguments().getString("guiHeavy") == "true")

        withBoundService(initialGui = true) { s ->
            val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

            runGuest(
                m,
                """
                set -eu
                id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                rm -f /tmp/gtk-test.txt /tmp/mousepad.log /tmp/gtk4-demo.log
                touch /tmp/gtk-test.txt && chown 1000:1000 /tmp/gtk-test.txt
                if ! command -v mousepad >/dev/null 2>&1; then
                    apk update
                    apk add --no-cache mousepad font-dejavu adwaita-icon-theme
                fi
                """.trimIndent(),
                user = "root",
            )

            ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                // ---- Part A: GTK3 mousepad (SSD, text-input-v3 CJK IME, xdg_popup context menu, clipboard, Ctrl+S) ----
                val mousepadPid = spawnGuiUser(
                    m,
                    ". /etc/profile.d/appine.sh && exec mousepad /tmp/gtk-test.txt >/tmp/mousepad.log 2>&1",
                    "mousepad",
                )
                val act = awaitDisplayActivity(s, m, "mousepad", "/tmp/mousepad.log")
                val wins = Native.readDisplayWindows(m)
                Log.i(TAG, "GTK3 mousepad windows: $wins")

                // Verify DisplayActivity settles fullscreen (soft keyboard hidden on entry from MainActivity).
                val screenH = app.resources.displayMetrics.heightPixels
                awaitCondition("mousepad rendered fullscreen visible GTK3 UI (>65% of $screenH)", 15_000) {
                    val bmp = captureSurface(act, "gtk3-mousepad.png") ?: return@awaitCondition false
                    val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
                    val ok = bmp.height > (screenH * 0.65f).toInt() && nonBlack >= 100 && distinctColors >= 4
                    bmp.recycle()
                    ok
                }

                // Click center of the text editor area to ensure GtkTextView focus, then verify IME & type CJK text.
                instrumentation.runOnMainSync {
                    val cx = act.displaySurfaceView.width * 0.5f
                    val cy = act.displaySurfaceView.height * 0.5f
                    val now = SystemClock.uptimeMillis().toInt()
                    Native.displayPointerMotion(m, cx, cy, now)
                    Native.displayPointerButton(m, DisplayKeys.BTN_LEFT, true, now + 10)
                    Native.displayPointerButton(m, DisplayKeys.BTN_LEFT, false, now + 30)
                }
                awaitCondition("mousepad enabled text-input-v3", 10_000) { s.displayImeActive }

                instrumentation.runOnMainSync {
                    val ic = act.displayInputView.onCreateInputConnection(EditorInfo())
                    ic.commitText("Hello ", 1)
                    ic.setComposingText("nihao", 1)
                    ic.commitText("你好GTK3", 1)
                }
                SystemClock.sleep(500)

                // Capture baseline AFTER typing so popup assertion strictly verifies the xdg_popup menu itself.
                var beforePopupBmp: Bitmap? = null
                awaitCondition("captured mousepad frame with typed text", 10_000) {
                    beforePopupBmp = captureSurface(act, "gtk3-mousepad-typed.png")
                    beforePopupBmp != null
                }

                // Right-click in the editor to open GTK3 xdg_popup context menu and verify visual change.
                instrumentation.runOnMainSync {
                    val cx = act.displaySurfaceView.width * 0.45f
                    val cy = act.displaySurfaceView.height * 0.45f
                    val now = SystemClock.uptimeMillis().toInt()
                    Native.displayPointerMotion(m, cx, cy, now)
                    Native.displayPointerButton(m, DisplayKeys.BTN_RIGHT, true, now + 10)
                }
                SystemClock.sleep(50)
                instrumentation.runOnMainSync {
                    val now = SystemClock.uptimeMillis().toInt()
                    Native.displayPointerButton(m, DisplayKeys.BTN_RIGHT, false, now)
                }
                awaitCondition("mousepad xdg_popup context menu rendered", 10_000) {
                    val bmp = captureSurface(act, "gtk3-mousepad-popup.png") ?: return@awaitCondition false
                    val differed = bitmapsDiffer(beforePopupBmp!!, bmp)
                    bmp.recycle()
                    differed
                }
                beforePopupBmp?.recycle()
                beforePopupBmp = null

                // Dismiss popup via Escape, then Ctrl+S to save and Ctrl+A / Ctrl+C to test clipboard.
                instrumentation.runOnMainSync {
                    val iv = act.displayInputView
                    val t = SystemClock.uptimeMillis()
                    iv.onKeyDown(KeyEvent.KEYCODE_ESCAPE, KeyEvent(t, t, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ESCAPE, 0))
                    iv.onKeyUp(KeyEvent.KEYCODE_ESCAPE, KeyEvent(t, t + 10, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_ESCAPE, 0))
                }
                SystemClock.sleep(300)
                instrumentation.runOnMainSync {
                    val iv = act.displayInputView
                    val t = SystemClock.uptimeMillis()
                    val ctrl = KeyEvent.META_CTRL_ON or KeyEvent.META_CTRL_LEFT_ON
                    iv.onKeyDown(KeyEvent.KEYCODE_S, KeyEvent(t, t, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_S, 0, ctrl))
                    iv.onKeyUp(KeyEvent.KEYCODE_S, KeyEvent(t, t + 10, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_S, 0, ctrl))
                }
                awaitCondition("mousepad saved UTF-8 text to /tmp/gtk-test.txt", 15_000) {
                    val saved = Native.readFile(Rootfs.store(app).path, "/tmp/gtk-test.txt")?.decodeToString() ?: ""
                    "Hello 你好GTK3" in saved
                }

                // Select all + copy in mousepad -> verify Android clipboard receives UTF-8 text.
                instrumentation.runOnMainSync {
                    val iv = act.displayInputView
                    val t = SystemClock.uptimeMillis()
                    val ctrl = KeyEvent.META_CTRL_ON or KeyEvent.META_CTRL_LEFT_ON
                    iv.onKeyDown(KeyEvent.KEYCODE_A, KeyEvent(t, t, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A, 0, ctrl))
                    iv.onKeyUp(KeyEvent.KEYCODE_A, KeyEvent(t, t + 10, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_A, 0, ctrl))
                    iv.onKeyDown(KeyEvent.KEYCODE_C, KeyEvent(t + 40, t + 40, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_C, 0, ctrl))
                    iv.onKeyUp(KeyEvent.KEYCODE_C, KeyEvent(t + 40, t + 50, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_C, 0, ctrl))
                }
                awaitCondition("mousepad Ctrl+C synced to Android ClipboardManager", 10_000) {
                    var clip = ""
                    instrumentation.runOnMainSync {
                        val cm = act.getSystemService(ClipboardManager::class.java)!!
                        clip = cm.primaryClip?.getItemAt(0)?.coerceToText(act)?.toString() ?: ""
                    }
                    "Hello 你好GTK3" in clip
                }

                val mousepadLog = runCatching { runGuest(m, "cat /tmp/mousepad.log 2>&1", "root") }.getOrDefault("")
                Log.i(TAG, "GTK3 mousepad log:\n$mousepadLog")

                closeWindowsAndAwaitExit(s, m, mousepadPid, "mousepad")

                // ---- Part B: GTK4 gtk4-demo (test default renderer without overrides) ----
                runGuest(
                    m,
                    """
                    set -eu
                    if ! command -v gtk4-demo >/dev/null 2>&1; then
                        apk update
                        apk add --no-cache gtk4.0-demo
                    fi
                    """.trimIndent(),
                    user = "root",
                )
                awaitCondition("MainActivity resumed before gtk4-demo", 15_000) { isMainActivityResumed() }
                val gtk4Pid = spawnGuiUser(
                    m,
                    ". /etc/profile.d/appine.sh && exec gtk4-demo >/tmp/gtk4-demo.log 2>&1",
                    "gtk4-demo",
                )
                val g4Act = awaitDisplayActivity(s, m, "gtk4-demo", "/tmp/gtk4-demo.log")
                Log.i(TAG, "GTK4 gtk4-demo windows: ${Native.readDisplayWindows(m)}")
                try {
                    awaitCondition("gtk4-demo rendered visible GTK4 UI", 15_000) {
                        val bmp = captureSurface(g4Act, "gtk4-demo.png") ?: return@awaitCondition false
                        val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
                        bmp.recycle()
                        nonBlack >= 100 && distinctColors >= 4
                    }
                } catch (e: AssertionError) {
                    val log = runCatching { runGuest(m, "cat /tmp/gtk4-demo.log 2>&1", "root") }.getOrDefault("")
                    throw AssertionError("${e.message}\ngtk4-demo log:\n${log.takeLast(3000)}", e)
                }
                val gtk4Log = runCatching { runGuest(m, "cat /tmp/gtk4-demo.log 2>&1", "root") }.getOrDefault("")
                Log.i(TAG, "GTK4 gtk4-demo log:\n$gtk4Log")

                closeWindowsAndAwaitExit(s, m, gtk4Pid, "gtk4-demo")
                assertNull("Unexpected BKL stall", Native.bklStall(m))
            }
        }
    }

    @Test(timeout = 600_000)
    fun alpineMpvVideoAndAlsaAudio() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        assumeTrue(InstrumentationRegistry.getArguments().getString("guiHeavy") == "true")

        withBoundService(initialGui = true) { s ->
            val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

            runGuest(
                m,
                """
                set -eu
                id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                rm -f /tmp/mpv.log /tmp/mpv-default.log /tmp/mpv-test.mkv
                if ! command -v mpv >/dev/null 2>&1 || ! command -v ffmpeg >/dev/null 2>&1; then
                    apk update
                    apk add --no-cache mpv ffmpeg
                fi
                ffmpeg -y -f lavfi -i testsrc2=size=640x360:rate=30:duration=6 \
                    -f lavfi -i sine=frequency=440:sample_rate=48000:duration=6 \
                    -c:v libx264 -preset ultrafast -pix_fmt yuv420p -c:a pcm_s16le \
                    /tmp/mpv-test.mkv >/tmp/ffmpeg.log 2>&1 || \
                ffmpeg -y -f lavfi -i testsrc2=size=640x360:rate=30:duration=6 \
                    -f lavfi -i sine=frequency=440:sample_rate=48000:duration=6 \
                    -c:v mpeg4 -q:v 5 -c:a pcm_s16le \
                    /tmp/mpv-test.mkv >/tmp/ffmpeg.log 2>&1
                chown 1000:1000 /tmp/mpv-test.mkv
                """.trimIndent(),
                user = "root",
            )

            ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                val mpvPid = spawnGuiUser(
                    m,
                    ". /etc/profile.d/appine.sh && exec mpv --no-config --vo=wlshm --ao=alsa --msg-level=vo=v,ao=v,cplayer=v /tmp/mpv-test.mkv >/tmp/mpv.log 2>&1",
                    "mpv --vo=wlshm --ao=alsa",
                )

                val act = awaitDisplayActivity(s, m, "mpv", "/tmp/mpv.log", timeoutMs = 25_000)
                Log.i(TAG, "mpv windows: ${Native.readDisplayWindows(m)}")

                var frame1: Bitmap? = null
                awaitCondition("mpv rendered colorful frame 1", 15_000) {
                    val bmp = captureSurface(act, "mpv-frame1.png") ?: return@awaitCondition false
                    val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
                    if (nonBlack >= 100 && distinctColors >= 12) {
                        frame1 = bmp
                        true
                    } else {
                        bmp.recycle()
                        false
                    }
                }
                SystemClock.sleep(800)
                awaitCondition("mpv animated to a distinct frame 2", 15_000) {
                    val bmp = captureSurface(act, "mpv-frame2.png") ?: return@awaitCondition false
                    val differed = bitmapsDiffer(frame1!!, bmp)
                    bmp.recycle()
                    differed
                }
                frame1?.recycle()

                val exitStatus = Native.waitFor(m, mpvPid)
                val mpvLog = runCatching { runGuest(m, "cat /tmp/mpv.log 2>&1", "root") }.getOrDefault("")
                Log.i(TAG, "mpv exit=$exitStatus log:\n${mpvLog.takeLast(4000)}")
                assertEquals("mpv failed:\n${mpvLog.takeLast(3000)}", 0, exitStatus)
                assertTrue("Expected VO: [wlshm] in mpv log:\n${mpvLog.takeLast(2000)}", "VO: [wlshm]" in mpvLog)
                assertTrue("Expected AO: [alsa] in mpv log:\n${mpvLog.takeLast(2000)}", "AO: [alsa]" in mpvLog)

                awaitCondition("DisplayActivity closed after mpv finished", 15_000) {
                    s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                }
                awaitThreadsGone("appine-gles")
                assertNull("Unexpected BKL stall", Native.bklStall(m))
            }
        }
    }

    @Test(timeout = 600_000)
    fun alpineXwaylandDesktopAndX11Apps() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        assumeTrue(InstrumentationRegistry.getArguments().getString("guiHeavy") == "true")

        withBoundService(initialGui = true) { s ->
            val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

            runGuest(
                m,
                """
                set -eu
                id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                (umask 0; mkdir -m 1777 -p /tmp/.X11-unix)
                rm -f /tmp/x11-desktop.log /tmp/x11-keys.txt /tmp/x11-desktop-ready /tmp/x11-desktop-exit
                if ! command -v Xwayland >/dev/null 2>&1 || ! command -v openbox >/dev/null 2>&1 || ! command -v xterm >/dev/null 2>&1 || ! command -v xclock >/dev/null 2>&1; then
                    apk update
                    apk add --no-cache xwayland mesa-egl xkbcomp xkeyboard-config openbox xterm xclock xsetroot xrandr font-dejavu
                fi
                """.trimIndent(),
                user = "root",
            )

            ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                val desktopCmd = """
                    . /etc/profile.d/appine.sh
                    exec appine-x11 /bin/sh -c '
                        xsetroot -solid "#264653"
                        openbox >/tmp/openbox.log 2>&1 &
                        OB_PID=$!
                        sleep 0.5
                        xclock -geometry 180x180+20+20 &
                        xterm -fa "DejaVu Sans Mono" -fs 12 -geometry 60x20+40+220 -e /bin/sh -c "stty raw -echo; touch /tmp/x11-desktop-ready; exec dd bs=1 of=/tmp/x11-keys.txt 2>/dev/null" &
                        i=0
                        while [ ! -f /tmp/x11-desktop-exit ] && [ "${'$'}i" -lt 600 ]; do
                            sleep 0.1
                            i=${'$'}((i + 1))
                        done
                        kill ${'$'}OB_PID 2>/dev/null || true
                    ' >/tmp/x11-desktop.log 2>&1
                """.trimIndent()
                val x11Pid = spawnGuiUser(m, desktopCmd, "appine-x11 openbox+xclock+xterm")

                val act = awaitDisplayActivity(s, m, "X11 desktop", "/tmp/x11-desktop.log /tmp/openbox.log")

                awaitCondition("xterm ready inside openbox/Xwayland", 20_000) {
                    Native.readFile(Rootfs.store(app).path, "/tmp/x11-desktop-ready") != null
                }

                awaitCondition("X11 openbox + xclock + xterm rendered multi-color UI", 15_000) {
                    val bmp = captureSurface(act, "xwayland-openbox-xterm.png") ?: return@awaitCondition false
                    val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
                    bmp.recycle()
                    nonBlack >= 100 && distinctColors >= 6
                }

                // Click inside xterm window and type hardware keys -> verify Xwayland XKB delivers them to xterm.
                instrumentation.runOnMainSync {
                    val cx = act.displaySurfaceView.width * 0.5f
                    val cy = act.displaySurfaceView.height * 0.5f
                    val now = SystemClock.uptimeMillis().toInt()
                    Native.displayPointerMotion(m, cx, cy, now)
                    Native.displayPointerButton(m, DisplayKeys.BTN_LEFT, true, now + 10)
                    Native.displayPointerButton(m, DisplayKeys.BTN_LEFT, false, now + 30)
                }
                SystemClock.sleep(300)
                instrumentation.runOnMainSync {
                    val iv = act.displayInputView
                    val t = SystemClock.uptimeMillis()
                    for (kc in intArrayOf(KeyEvent.KEYCODE_X, KeyEvent.KEYCODE_1, KeyEvent.KEYCODE_1, KeyEvent.KEYCODE_ENTER)) {
                        iv.onKeyDown(kc, KeyEvent(t, t, KeyEvent.ACTION_DOWN, kc, 0))
                        iv.onKeyUp(kc, KeyEvent(t, t + 10, KeyEvent.ACTION_UP, kc, 0))
                    }
                }
                awaitCondition("xterm received hardware keys 'x11\\r' via Xwayland XKB", 10_000) {
                    val data = Native.readFile(Rootfs.store(app).path, "/tmp/x11-keys.txt")?.decodeToString() ?: ""
                    "x11\r" in data
                }

                // Also test IME commitText fallback (since Xwayland does not enable text-input-v3).
                instrumentation.runOnMainSync {
                    val ic = act.displayInputView.onCreateInputConnection(EditorInfo())
                    ic.commitText("ok", 1)
                }
                awaitCondition("xterm received IME fallback ASCII 'ok'", 10_000) {
                    val data = Native.readFile(Rootfs.store(app).path, "/tmp/x11-keys.txt")?.decodeToString() ?: ""
                    "ok" in data
                }

                runGuest(m, "touch /tmp/x11-desktop-exit", "root")
                assertEquals(0, Native.waitFor(m, x11Pid))
                awaitCondition("X11 desktop exited cleanly and DisplayActivity closed", 15_000) {
                    s.displayWindowCount == 0 && findResumedDisplayActivity() == null
                }
                awaitThreadsGone("appine-gles")
                assertNull("Unexpected BKL stall", Native.bklStall(m))
            }
        }
    }

    @Test(timeout = 900_000)
    fun alpineFirefoxWayland() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        assumeTrue(InstrumentationRegistry.getArguments().getString("guiHeavy") == "true")

        withBoundService(initialGui = true) { s ->
            val m = ensureDistroWithGui(s, Rootfs.Distro.ALPINE)

            runGuest(
                m,
                """
                set -eu
                id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
                mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
                rm -rf /tmp/ff-profile /tmp/firefox.log /tmp/test-page.html
                mkdir -p /tmp/ff-profile && chown 1000:1000 /tmp/ff-profile
                cat >/tmp/test-page.html <<'HTML'
                <!doctype html>
                <html><body style="margin:0;background:#1e64ff;color:#fff;font-family:sans-serif;">
                  <div style="padding:32px;background:#e63946;font-size:32px;">Appine Wayland Firefox Test</div>
                  <div style="padding:32px;background:#2a9d8f;height:2000px;font-size:24px;">Scrollable Content</div>
                </body></html>
                HTML
                chown 1000:1000 /tmp/test-page.html
                if ! command -v firefox >/dev/null 2>&1; then
                    apk update
                    apk add --no-cache firefox font-dejavu adwaita-icon-theme
                fi
                """.trimIndent(),
                user = "root",
            )

            ActivityScenario.launch<MainActivity>(Intent(app, MainActivity::class.java)).use {
                awaitCondition("MainActivity resumed", 15_000) { isMainActivityResumed() }

                val ffPid = spawnGuiUser(
                    m,
                    ". /etc/profile.d/appine.sh && exec firefox --no-remote --profile /tmp/ff-profile file:///tmp/test-page.html >/tmp/firefox.log 2>&1",
                    "firefox",
                )

                val act = awaitDisplayActivity(s, m, "Firefox", "/tmp/firefox.log", timeoutMs = 90_000)
                Log.i(TAG, "Firefox windows: ${Native.readDisplayWindows(m)}")

                var ffBaseBmp: Bitmap? = null
                try {
                    awaitCondition("Firefox rendered colorful web page", 45_000) {
                        val bmp = captureSurface(act, "firefox-wayland.png") ?: return@awaitCondition false
                        val (nonBlack, distinctColors) = countNonBlackPixels(bmp)
                        val hasBlue = hasBlueDominantPixels(bmp)
                        if (nonBlack >= 100 && distinctColors >= 8 && hasBlue) {
                            ffBaseBmp = bmp
                            true
                        } else {
                            bmp.recycle()
                            false
                        }
                    }
                } catch (e: AssertionError) {
                    val log = runCatching { runGuest(m, "cat /tmp/firefox.log 2>&1", "root") }.getOrDefault("")
                    throw AssertionError("${e.message}\nfirefox log:\n${log.takeLast(4000)}", e)
                }
                val screenH = app.resources.displayMetrics.heightPixels
                assertTrue(
                    "Expected fullscreen Firefox height (>65% of $screenH), got ${ffBaseBmp!!.height}",
                    ffBaseBmp!!.height > (screenH * 0.65f).toInt(),
                )

                // Exercise touchpad scroll + right-click context menu on Firefox and verify visual update.
                instrumentation.runOnMainSync {
                    val cx = act.displaySurfaceView.width * 0.5f
                    val cy = act.displaySurfaceView.height * 0.5f
                    val now = SystemClock.uptimeMillis().toInt()
                    Native.displayPointerMotion(m, cx, cy, now)
                    Native.displayPointerAxis(m, 0f, 120f, 0, 1, DisplayKeys.AXIS_SOURCE_FINGER, now + 20)
                    Native.displayPointerAxisStop(m, false, true, DisplayKeys.AXIS_SOURCE_FINGER, now + 40)
                    Native.displayPointerButton(m, DisplayKeys.BTN_RIGHT, true, now + 60)
                    Native.displayPointerButton(m, DisplayKeys.BTN_RIGHT, false, now + 80)
                }
                awaitCondition("Firefox scrolled and opened right-click xdg_popup menu", 10_000) {
                    val bmp = captureSurface(act, "firefox-wayland-menu.png") ?: return@awaitCondition false
                    val differed = bitmapsDiffer(ffBaseBmp!!, bmp)
                    bmp.recycle()
                    differed
                }
                ffBaseBmp?.recycle()

                val ffLog = runCatching { runGuest(m, "cat /tmp/firefox.log 2>&1", "root") }.getOrDefault("")
                Log.i(TAG, "Firefox log:\n${ffLog.takeLast(3000)}")

                closeWindowsAndAwaitExit(s, m, ffPid, "Firefox", timeoutMs = 30_000)
                assertNull("Unexpected BKL stall", Native.bklStall(m))
            }
        }
    }

    companion object {
        private const val TAG = "appine-display-test"
    }
}
