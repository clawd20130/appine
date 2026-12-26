package io.github.mthli.appine

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.text.TextUtils
import android.util.TypedValue
import android.view.Choreographer
import android.view.Display
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.InputMethodManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import androidx.fragment.app.FragmentActivity
import com.google.android.material.color.DynamicColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Fullscreen Wayland graphical display host.
 *
 * Extends [FragmentActivity] so [Privacy] automatically enforces `FLAG_SECURE` and the locked-page
 * shield; additionally sets [SurfaceView.setSecure] before surface creation, protects toolbar
 * dialogs via [showPrivate], and pauses VSync frame callbacks, input, IME, and clipboard sync
 * whenever backgrounded or locked. Guest Wayland clients live inside [TerminalService] and survive
 * activity switches, screen rotation, and backgrounding intact.
 */
class DisplayActivity : FragmentActivity(), TerminalService.Listener, Privacy.Listener {

    private lateinit var root: FrameLayout
    private lateinit var contentColumn: LinearLayout
    private lateinit var surfaceContainer: FrameLayout
    private lateinit var surfaceView: SurfaceView
    private lateinit var inputView: DisplayInputView
    private lateinit var extraKeysView: DisplayExtraKeysView
    private lateinit var toolbar: LinearLayout
    private lateinit var toolbarActions: LinearLayout
    private lateinit var windowsButton: TextView
    private lateinit var touchModeButton: TextView
    private lateinit var keyboardButton: TextView
    private lateinit var scaleButton: TextView
    private lateinit var toggleButton: TextView
    private lateinit var closeButton: TextView

    /** Exposed for instrumentation verification. */
    internal val displaySurfaceView: SurfaceView get() = surfaceView
    internal val displayInputView: DisplayInputView get() = inputView
    internal val displayExtraKeysView: DisplayExtraKeysView get() = extraKeysView
    internal val displayWindowsButton: TextView get() = windowsButton
    internal val displayScaleButton: TextView get() = scaleButton
    internal val isSurfaceSecure: Boolean get() = appliedSecure

    private val main = Handler(Looper.getMainLooper())
    private var service: TerminalService? = null
    private var displayManager: DisplayManager? = null
    private var displayListening = false
    private var clipboardManager: ClipboardManager? = null
    private var clipboardListening = false
    private var bound = false
    private var resumed = false
    private var activeSurface: Surface? = null
    private var surfaceWidth = 0
    private var surfaceHeight = 0
    private var attachedMachine = 0L
    private var lastRefreshMhz = 0
    private var lastFrameRateSurface: Surface? = null
    private var lastSurfaceFrameRateHz = 0f
    private var lastDisplayRotation = UNKNOWN_ROTATION
    private var vsyncPosted = false
    private var perfHintSession: DisplayPerfHintSession? = null
    private var toolbarExpanded = true
    private var appliedSecure = false
    private var directTouch = false
    private var displayScale = AUTO_SCALE_OVERRIDE
    private var imeVisible = false
    private var lastUserTouchMs = 0L
    private var lastGuestClipboard: String? = null
    private var lastHostClipboard: String? = null
    private var hostClipboardActive = false
    private var activeDialog: AlertDialog? = null
    private var noticeToast: Toast? = null

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) = Unit
        override fun onDisplayRemoved(displayId: Int) = Unit
        override fun onDisplayChanged(displayId: Int) {
            if (isFinishing || isDestroyed || !resumed || Privacy.locked(this@DisplayActivity)) return
            val d = display ?: return
            if (d.displayId != displayId) return
            val preferredMode = requestPreferredDisplayMode()
            if (needsRotationReattach(lastDisplayRotation, d.rotation, surfaceWidth, surfaceHeight)) {
                attachSurfaceIfReady(preferredMode)
            } else {
                syncDisplayRefreshRate(preferredMode)
            }
        }
    }

    private val primaryClipListener = ClipboardManager.OnPrimaryClipChangedListener {
        main.post {
            if (isFinishing || isDestroyed) return@post
            syncHostClipboardToGuest()
        }
    }

    private val privacyListener: () -> Unit = {
        main.post {
            if (isFinishing || isDestroyed) return@post
            syncSurfaceSecurity()
            if (Privacy.locked(this)) {
                applyLockedState()
            } else {
                resumeUnlockedSession(requestFocus = false)
            }
        }
    }

    private val fadeToolbar = Runnable {
        toolbar.animate().alpha(TOOLBAR_IDLE_ALPHA).setDuration(TOOLBAR_FADE_MS).start()
    }

    private val frameCallback = Choreographer.FrameCallback { frameTimeNanos ->
        onChoreographerVsync(frameTimeNanos)
    }

    private fun onChoreographerVsync(frameTimeNanos: Long) {
        vsyncPosted = false
        val m = attachedMachine
        if (!resumed || m == 0L || Privacy.locked(this)) return
        val packed = Native.displayVsyncNanos(m, frameTimeNanos)
        perfHintSession?.applyVsyncOutcome(
            packed = packed,
            frameTimeNanos = frameTimeNanos,
            refreshMhz = lastRefreshMhz,
            fetchTids = { venusPid -> Native.displayPerfThreadIds(m, venusPid) },
        )
        if (DisplayPerfHintMath.isKeepArmed(packed)) {
            scheduleVsync()
        }
    }

    private val surfaceCallback = object : SurfaceHolder.Callback {
        override fun surfaceCreated(holder: SurfaceHolder) {
            activeSurface = holder.surface
        }

        override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
            activeSurface = holder.surface
            surfaceWidth = width
            surfaceHeight = height
            attachSurfaceIfReady()
        }

        override fun surfaceDestroyed(holder: SurfaceHolder) {
            // Release ANativeWindow and EGLSurface synchronously before SurfaceFlinger reclaims them.
            detachSurface()
            clearActiveSurface()
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val s = (binder as TerminalService.LocalBinder).service
            service = s
            s.addListener(this@DisplayActivity)
            if (s.machine == 0L || !s.guiAvailable || s.displayWindowCount <= 0) {
                finish()
                return
            }
            updateToolbarState()
            attachSurfaceIfReady()
            syncHostClipboardToGuest()
        }

        override fun onServiceDisconnected(name: ComponentName) {
            inputView.resetInput()
            detachSurface()
            service = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        DynamicColors.applyToActivityIfAvailable(this)
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        displayManager = getSystemService(DisplayManager::class.java)
        clipboardManager = getSystemService(ClipboardManager::class.java)
        perfHintSession = DisplayPerfHintSession(this)
        requestPreferredDisplayMode()
        directTouch = Settings.displayDirectTouch(this)
        displayScale = Settings.displayScale(this)

        root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }
        contentColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.BLACK)
        }
        surfaceContainer = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }
        contentColumn.addView(
            surfaceContainer,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            ),
        )

        installSurfaceView(Settings.privacyMode(this))

        inputView = DisplayInputView(
            this,
            object : DisplayInputView.Host {
                override fun machineHandle(): Long = activeMachine()
                override fun isLocked(): Boolean = Privacy.locked(this@DisplayActivity)
                override fun isDirectTouch(): Boolean = directTouch
                override fun extraModsMask(): Int = extraKeysView.modsMask()
                override fun consumeExtraMods() = extraKeysView.modifiersUsed()
                override fun onUserTouchInteraction() {
                    lastUserTouchMs = SystemClock.uptimeMillis()
                    perfHintSession?.onUserInteraction()
                    scheduleVsync()
                }
            },
        )
        surfaceContainer.addView(
            inputView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )

        extraKeysView = DisplayExtraKeysView(
            this,
            object : DisplayExtraKeysView.Target {
                override fun key(linuxKeycode: Int) = inputView.sendExtraKey(linuxKeycode)
                override fun modifiersChanged(modsMask: Int) = inputView.syncExtraModifiers(modsMask)
                override fun notice(text: String) = showNotice(text)
            },
        ).apply {
            visibility = View.GONE
        }
        contentColumn.addView(
            extraKeysView,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        root.addView(
            contentColumn,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )

        toolbar = buildToolbar()
        root.addView(
            toolbar,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP or Gravity.END,
            ).apply {
                val margin = dp(TOOLBAR_MARGIN_DP)
                setMargins(margin, margin, margin, margin)
            },
        )

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime(),
            )
            contentColumn.updatePadding(bars.left, bars.top, bars.right, bars.bottom)

            val chrome = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout(),
            )
            val margin = dp(TOOLBAR_MARGIN_DP)
            (toolbar.layoutParams as FrameLayout.LayoutParams).setMargins(
                chrome.left + margin,
                chrome.top + margin,
                chrome.right + margin,
                chrome.bottom + margin,
            )
            toolbar.requestLayout()

            imeVisible = insets.isVisible(WindowInsetsCompat.Type.ime())
            extraKeysView.visibility =
                if (imeVisible && !Privacy.locked(this)) View.VISIBLE else View.GONE
            if (!imeVisible) {
                extraKeysView.cancelPresses()
            }
            WindowInsetsCompat.CONSUMED
        }

        setContentView(root)
        inputView.requestFocus()
        Privacy.addListener(privacyListener)
        updateTouchModeButton()
        updateScaleButton()
        updateToolbarState()
        scheduleToolbarFade()
    }

    override fun onStart() {
        super.onStart()
        val intent = Intent(this, TerminalService::class.java)
        startForegroundService(intent)
        bound = bindService(intent, connection, BIND_AUTO_CREATE)
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        registerDisplayListener()
        syncSurfaceSecurity()
        registerClipboardListener()
        if (Privacy.locked(this)) {
            applyLockedState()
        } else {
            resumeUnlockedSession(requestFocus = true)
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            syncHostClipboardToGuest()
        }
    }

    override fun onPause() {
        resumed = false
        unregisterDisplayListener()
        unregisterClipboardListener()
        dismissActiveDialog()
        clearHostClipboardOffer()
        cancelVsync()
        inputView.resetInput()
        extraKeysView.cancelPresses()
        super.onPause()
    }

    override fun onStop() {
        unregisterDisplayListener()
        unregisterClipboardListener()
        dismissActiveDialog()
        clearHostClipboardOffer()
        cancelVsync()
        inputView.resetInput()
        extraKeysView.clearAll()
        detachSurface()
        service?.removeListener(this)
        if (bound) {
            unbindService(connection)
            bound = false
        }
        service = null
        super.onStop()
    }

    override fun onDestroy() {
        main.removeCallbacks(fadeToolbar)
        unregisterDisplayListener()
        unregisterClipboardListener()
        dismissActiveDialog()
        clearHostClipboardOffer()
        noticeToast?.cancel()
        noticeToast = null
        Privacy.removeListener(privacyListener)
        detachSurface()
        perfHintSession = null
        clearActiveSurface()
        super.onDestroy()
    }

    // ---- Privacy.Listener ----

    override fun onPrivacyUnlocked() {
        syncSurfaceSecurity()
        resumeUnlockedSession(requestFocus = true)
    }

    override fun onPrivacyLocked() {
        applyLockedState()
    }

    private fun syncSurfaceSecurity() {
        val wantSecure = Settings.privacyMode(this)
        if (wantSecure != appliedSecure) recreateSurfaceView(wantSecure)
    }

    private fun resumeUnlockedSession(requestFocus: Boolean) {
        if (requestFocus) inputView.requestFocus()
        attachSurfaceIfReady(requestPreferredDisplayMode())
        scheduleVsync()
        syncHostClipboardToGuest()
    }

    private fun activeMachine(): Long {
        val s = service ?: return 0L
        return if (s.guiAvailable) s.machine else 0L
    }

    private fun applyLockedState() {
        dismissActiveDialog()
        clearHostClipboardOffer()
        if (::inputView.isInitialized) {
            inputView.resetInput()
            hideSoftKeyboard()
        }
        if (::extraKeysView.isInitialized) {
            extraKeysView.clearAll()
            extraKeysView.visibility = View.GONE
        }
        detachSurface()
    }

    // ---- TerminalService.Listener ----

    override fun onDisplayWindowsChanged(count: Int, activeId: Long, openedFirst: Boolean) {
        updateToolbarState()
        if (count <= 0 && !isFinishing) {
            dismissActiveDialog()
            detachSurface()
            finish()
        }
    }

    override fun onDisplayFrameRequested() {
        scheduleVsync()
    }

    override fun onDisplayImeState(active: Boolean) {
        if (!resumed || Privacy.locked(this)) return
        if (active && !imeVisible && SystemClock.uptimeMillis() - lastUserTouchMs <= AUTO_IME_WINDOW_MS) {
            showSoftKeyboard()
        }
    }

    override fun onDisplayGuestClipboard(text: String) {
        if (!resumed || Privacy.locked(this)) return
        val bounded = truncateUtf8(text, MAX_CLIPBOARD_BYTES)
        lastGuestClipboard = bounded
        lastHostClipboard = null
        hostClipboardActive = false
        clipboardManager?.setPrimaryClip(ClipData.newPlainText(getString(R.string.app_name), bounded))
    }

    override fun onRestarting() = closeForServiceStop()

    override fun onExitAll() = closeForServiceStop()

    private fun closeForServiceStop() {
        dismissActiveDialog()
        clearHostClipboardOffer()
        inputView.resetInput()
        detachSurface()
        finish()
    }

    // ---- Foreground-only unlocked clipboard sync ----

    private fun registerClipboardListener() {
        if (clipboardListening) return
        clipboardManager?.addPrimaryClipChangedListener(primaryClipListener)
        clipboardListening = true
    }

    private fun unregisterClipboardListener() {
        if (!clipboardListening) return
        clipboardManager?.removePrimaryClipChangedListener(primaryClipListener)
        clipboardListening = false
    }

    private fun readPrimaryClipboardText(): String? {
        val cm = clipboardManager ?: return null
        val clip = runCatching { cm.primaryClip }.getOrNull() ?: return null
        if (clip.itemCount <= 0) return null
        val text = clip.getItemAt(0).coerceToText(this)?.toString() ?: return null
        if (text.isEmpty()) return null
        return truncateUtf8(text, MAX_CLIPBOARD_BYTES)
    }

    internal fun syncHostClipboardToGuest() {
        if (!resumed || !hasWindowFocus() || Privacy.locked(this)) return
        val m = activeMachine()
        if (m == 0L) return

        val text = readPrimaryClipboardText()
        // Keep the guest's own wl_data_source (which may offer non-text MIME types too) when
        // Android's clipboard still matches what the guest itself just copied.
        if (text != null && text == lastGuestClipboard && !hostClipboardActive) return
        if (hostClipboardActive && text == lastHostClipboard) return
        lastGuestClipboard = null
        lastHostClipboard = text
        hostClipboardActive = text != null
        Native.displaySetClipboard(m, text)
    }

    internal fun clearHostClipboardOffer() {
        hostClipboardActive = false
        lastGuestClipboard = null
        lastHostClipboard = null
        val m = activeMachine()
        if (m != 0L) {
            Native.displaySetClipboard(m, null)
        }
    }

    // ---- Surface & VSync ----

    private fun installSurfaceView(secure: Boolean) {
        appliedSecure = secure
        surfaceView = SurfaceView(this).apply {
            setSecure(secure)
            holder.addCallback(surfaceCallback)
        }
        surfaceContainer.addView(
            surfaceView,
            0,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
    }

    private fun clearActiveSurface() {
        activeSurface = null
        surfaceWidth = 0
        surfaceHeight = 0
        lastFrameRateSurface = null
        lastSurfaceFrameRateHz = 0f
        lastDisplayRotation = UNKNOWN_ROTATION
    }

    private fun recreateSurfaceView(secure: Boolean) {
        detachSurface()
        surfaceView.holder.removeCallback(surfaceCallback)
        surfaceContainer.removeView(surfaceView)
        clearActiveSurface()
        installSurfaceView(secure)
    }

    private fun registerDisplayListener() {
        if (displayListening) return
        displayManager?.registerDisplayListener(displayListener, main)
        displayListening = true
    }

    private fun unregisterDisplayListener() {
        if (!displayListening) return
        displayManager?.unregisterDisplayListener(displayListener)
        displayListening = false
    }

    private fun preferredDisplayMode(): Display.Mode? {
        val d = display ?: return null
        val supported = d.supportedModes
        if (supported.isEmpty()) return null
        val bestId = selectPreferredDisplayModeId(
            toModeCandidate(d.mode),
            supported.map(::toModeCandidate),
        ) ?: return null
        return supported.firstOrNull { it.modeId == bestId }
    }

    private fun toModeCandidate(mode: Display.Mode): DisplayModeCandidate {
        val hasSeamlessGroup = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            mode.alternativeRefreshRates.isNotEmpty()
        return DisplayModeCandidate(
            modeId = mode.modeId,
            physicalWidth = mode.physicalWidth,
            physicalHeight = mode.physicalHeight,
            refreshRate = mode.refreshRate,
            hasSeamlessGroup = hasSeamlessGroup,
        )
    }

    private fun requestPreferredDisplayMode(): Display.Mode? {
        val best = preferredDisplayMode() ?: return null
        val lp = window.attributes
        if (lp.preferredDisplayModeId != best.modeId) {
            lp.preferredDisplayModeId = best.modeId
            window.attributes = lp
        }
        return best
    }

    private fun applySurfaceFrameRate(surface: Surface, preferredMode: Display.Mode?) {
        if (!surface.isValid) return
        val targetHz = preferredMode?.refreshRate ?: display?.refreshRate ?: return
        if (!targetHz.isFinite() || targetHz <= 0f) return
        if (lastFrameRateSurface === surface && lastSurfaceFrameRateHz == targetHz) return
        lastFrameRateSurface = surface
        lastSurfaceFrameRateHz = targetHz
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            surface.setFrameRate(
                targetHz,
                Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE,
                Surface.CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS,
            )
        } else {
            surface.setFrameRate(targetHz, Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE)
        }
    }

    private fun syncDisplayRefreshRate(preferredMode: Display.Mode?) {
        activeSurface?.let { applySurfaceFrameRate(it, preferredMode) }
        val machine = attachedMachine
        if (machine == 0L) return
        val mhz = refreshRateToMhz(display?.refreshRate ?: 0f)
        if (mhz <= 0 || mhz == lastRefreshMhz) return
        lastRefreshMhz = mhz
        Native.displaySetRefreshRate(machine, mhz)
        perfHintSession?.updateRefreshRate(mhz)
    }

    private fun attachSurfaceIfReady(preferredMode: Display.Mode? = null) {
        if (Privacy.locked(this)) return
        val m = activeMachine()
        val surface = activeSurface ?: return
        if (m == 0L || surfaceWidth <= 0 || surfaceHeight <= 0 || !surface.isValid) {
            return
        }
        if (attachedMachine != 0L && attachedMachine != m) {
            perfHintSession?.close()
            Native.displayDetachSurface(attachedMachine)
            attachedMachine = 0L
        }
        attachedMachine = m
        applySurfaceFrameRate(surface, preferredMode ?: preferredDisplayMode())
        val d = display
        val mhz = refreshRateToMhz(d?.refreshRate ?: 0f)
        lastRefreshMhz = mhz
        lastDisplayRotation = d?.rotation ?: UNKNOWN_ROTATION
        Native.displaySetCursorVisible(m, !directTouch)
        Native.displayAttachSurface(
            m,
            surface,
            surfaceWidth,
            surfaceHeight,
            resources.displayMetrics.density,
            displayScale,
            mhz,
        )
        perfHintSession?.sync(refreshMhz = mhz) { venusPid ->
            Native.displayPerfThreadIds(m, venusPid)
        }
        scheduleVsync()
    }

    private fun detachSurface() {
        cancelVsync()
        perfHintSession?.close()
        lastRefreshMhz = 0
        lastDisplayRotation = UNKNOWN_ROTATION
        val m = attachedMachine
        if (m != 0L) {
            attachedMachine = 0L
            Native.displayDetachSurface(m)
        }
    }

    private fun scheduleVsync() {
        if (vsyncPosted || !resumed || attachedMachine == 0L || Privacy.locked(this)) return
        vsyncPosted = true
        Choreographer.getInstance().postFrameCallback(frameCallback)
    }

    private fun cancelVsync() {
        if (!vsyncPosted) return
        Choreographer.getInstance().removeFrameCallback(frameCallback)
        vsyncPosted = false
        perfHintSession?.resetFrameTiming()
    }

    // ---- Soft keyboard ----

    internal fun showSoftKeyboard() {
        if (Privacy.locked(this)) return
        inputView.requestFocus()
        WindowCompat.getInsetsController(window, inputView).show(WindowInsetsCompat.Type.ime())
        getSystemService(InputMethodManager::class.java)?.showSoftInput(inputView, 0)
    }

    internal fun hideSoftKeyboard() {
        WindowCompat.getInsetsController(window, inputView).hide(WindowInsetsCompat.Type.ime())
        getSystemService(InputMethodManager::class.java)
            ?.hideSoftInputFromWindow(inputView.windowToken, 0)
    }

    private fun toggleSoftKeyboard() {
        if (imeVisible) {
            hideSoftKeyboard()
        } else {
            showSoftKeyboard()
        }
    }

    private fun toggleTouchMode() {
        directTouch = !directTouch
        Settings.setDisplayDirectTouch(this, directTouch)
        inputView.resetInput()
        val m = activeMachine()
        if (m != 0L) {
            Native.displaySetCursorVisible(m, !directTouch)
        }
        updateTouchModeButton()
        showNotice(
            getString(
                if (directTouch) R.string.display_mode_direct_touch else R.string.display_mode_touchpad,
            ),
        )
    }

    private fun updateTouchModeButton() {
        touchModeButton.text = if (directTouch) "◎" else "↖"
        val desc = getString(
            if (directTouch) R.string.display_mode_direct_touch else R.string.display_mode_touchpad,
        )
        touchModeButton.contentDescription = desc
        touchModeButton.tooltipText = desc
    }

    // ---- Manual HiDPI scale selector ----

    private fun formatScaleLabel(scale: Float): String =
        if (scale <= 0f) getString(R.string.display_scale_auto) else "${(scale * 100f).roundToInt()}%"

    private fun updateScaleButton() {
        val label = formatScaleLabel(displayScale)
        scaleButton.text = label
        val desc = "${getString(R.string.display_scale)}: $label"
        scaleButton.contentDescription = desc
        scaleButton.tooltipText = desc
    }

    internal fun applyDisplayScale(scale: Float) {
        val normalized = Settings.normalizeDisplayScale(scale)
        displayScale = normalized
        Settings.setDisplayScale(this, normalized)
        updateScaleButton()
        val m = activeMachine()
        if (m != 0L) {
            Native.displaySetScale(m, normalized)
        }
    }

    internal fun showScalePicker() {
        if (Privacy.locked(this)) return
        dismissActiveDialog()
        val options = Settings.DISPLAY_SCALE_OPTIONS
        val labels = Array(options.size) { i -> formatScaleLabel(options[i]) }
        val checked = options.indexOfFirst { kotlin.math.abs(it - displayScale) < 0.01f }.coerceAtLeast(0)
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.display_scale)
            .setSingleChoiceItems(labels, checked) { d, which ->
                applyDisplayScale(options[which])
                d.dismiss()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .showPrivate()
        trackDialog(dialog)
    }

    // ---- Multi-window switcher ----

    internal fun showWindowSwitcher() {
        if (Privacy.locked(this)) return
        val m = activeMachine()
        if (m == 0L) return
        val windows = Native.readDisplayWindows(m)
        if (windows.isEmpty()) return

        dismissActiveDialog()
        val list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val padV = dp(8)
            setPadding(0, padV, 0, padV)
        }
        lateinit var dialog: AlertDialog
        val primaryColor = themeColor(androidx.appcompat.R.attr.colorPrimary)
        val normalColor = themeColor(com.google.android.material.R.attr.colorOnSurface)

        for (win in windows.asReversed()) {
            list.addView(
                buildWindowRow(m, win, primaryColor, normalColor) { dialog.dismiss() },
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
        }

        val scroll = ScrollView(this).apply { addView(list) }
        dialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.display_windows)
            .setView(scroll)
            .setNegativeButton(android.R.string.cancel, null)
            .showPrivate()
        trackDialog(dialog)
    }

    private fun buildWindowRow(
        machine: Long,
        win: DisplayWindow,
        primaryColor: Int,
        normalColor: Int,
        dismiss: () -> Unit,
    ): LinearLayout {
        val labelText = win.title.ifBlank {
            win.appId.ifBlank { getString(R.string.display_window_untitled, win.id.toInt()) }
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(48)
            setPadding(dp(20), dp(4), dp(8), dp(4))
            background = touchFeedback()
            setOnClickListener {
                if (Privacy.locked(this@DisplayActivity)) return@setOnClickListener
                Native.displayActivateWindow(machine, win.id)
                dismiss()
            }
        }
        val titleView = TextView(this).apply {
            text = if (win.active) "● $labelText" else labelText
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setTextColor(if (win.active) primaryColor else normalColor)
            setTypeface(null, if (win.active) Typeface.BOLD else Typeface.NORMAL)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        val closeRowButton = TextView(this).apply {
            text = "×"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            setTextColor(normalColor)
            gravity = Gravity.CENTER
            background = touchFeedback()
            contentDescription = getString(R.string.display_close_window)
            tooltipText = contentDescription
            setOnClickListener {
                if (Privacy.locked(this@DisplayActivity)) return@setOnClickListener
                Native.displayCloseWindow(machine, win.id)
                dismiss()
            }
        }
        row.addView(
            titleView,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
        )
        row.addView(closeRowButton, LinearLayout.LayoutParams(dp(44), dp(44)))
        return row
    }

    private fun trackDialog(dialog: AlertDialog) {
        activeDialog = dialog
        dialog.setOnDismissListener {
            if (activeDialog === dialog) activeDialog = null
        }
    }

    private fun dismissActiveDialog() {
        activeDialog?.dismiss()
        activeDialog = null
    }

    private fun showNotice(text: String) {
        noticeToast?.cancel()
        noticeToast = Toast.makeText(this, text, Toast.LENGTH_SHORT).also { it.show() }
    }

    // ---- Floating toolbar ----

    private fun buildToolbar(): LinearLayout {
        val pill = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(TOOLBAR_RADIUS_DP).toFloat()
            setColor(TOOLBAR_BG)
            setStroke(line(), TOOLBAR_STROKE)
        }

        val terminalButton = toolbarButton(">_", R.string.display_switch_terminal) {
            switchToTerminal()
        }
        windowsButton = toolbarButton("1", R.string.display_windows) {
            showWindowSwitcher()
        }.apply {
            setTypeface(null, Typeface.BOLD)
        }
        touchModeButton = toolbarButton("↖", R.string.display_mode_touchpad) {
            toggleTouchMode()
        }
        keyboardButton = toolbarButton("Aa", R.string.display_toggle_keyboard) {
            toggleSoftKeyboard()
        }
        scaleButton = toolbarButton(formatScaleLabel(displayScale), R.string.display_scale) {
            showScalePicker()
        }.apply {
            setTextSize(TypedValue.COMPLEX_UNIT_DIP, TOOLBAR_COMPACT_LABEL_DP)
            minWidth = dp(TOOLBAR_ITEM_DP)
            val padH = dp(6)
            setPadding(padH, 0, padH, 0)
        }
        closeButton = toolbarButton("×", R.string.display_close_window) {
            closeActiveWindow()
        }
        toolbarActions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(terminalButton, toolbarItemParams())
            addView(windowsButton, toolbarItemParams())
            addView(touchModeButton, toolbarItemParams())
            addView(keyboardButton, toolbarItemParams())
            addView(
                scaleButton,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    dp(TOOLBAR_ITEM_DP),
                ),
            )
            addView(closeButton, toolbarItemParams())
        }
        toggleButton = toolbarButton("▸", R.string.display_toolbar_toggle) {
            toolbarExpanded = !toolbarExpanded
            toolbarActions.visibility = if (toolbarExpanded) View.VISIBLE else View.GONE
            toggleButton.text = if (toolbarExpanded) "▸" else "◂"
            wakeToolbar()
        }

        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = pill
            elevation = dp(4).toFloat()
            val pad = dp(4)
            setPadding(pad, 0, pad, 0)
            addView(toolbarActions)
            addView(toggleButton, toolbarItemParams())
        }
    }

    private fun toolbarButton(label: String, descriptionRes: Int, onClick: () -> Unit): TextView =
        TextView(this).apply {
            text = label
            setTextSize(TypedValue.COMPLEX_UNIT_DIP, TOOLBAR_LABEL_DP)
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            background = touchFeedback()
            contentDescription = getString(descriptionRes)
            tooltipText = contentDescription
            setOnClickListener {
                if (Privacy.locked(this@DisplayActivity)) return@setOnClickListener
                performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                wakeToolbar()
                onClick()
            }
        }

    private fun toolbarItemParams() =
        LinearLayout.LayoutParams(dp(TOOLBAR_ITEM_DP), dp(TOOLBAR_ITEM_DP))

    private fun updateToolbarState() {
        val count = service?.displayWindowCount ?: 0
        val hasActive = (service?.displayActiveWindowId ?: 0L) != 0L
        windowsButton.text = String.format(Locale.getDefault(), "%d", count.coerceAtLeast(0))
        windowsButton.isEnabled = count > 0
        windowsButton.alpha = if (count > 0) 1f else 0.38f
        closeButton.isEnabled = hasActive
        closeButton.alpha = if (hasActive) 1f else 0.38f
    }

    private fun wakeToolbar() {
        toolbar.animate().cancel()
        toolbar.alpha = 1f
        scheduleToolbarFade()
    }

    private fun scheduleToolbarFade() {
        main.removeCallbacks(fadeToolbar)
        main.postDelayed(fadeToolbar, TOOLBAR_IDLE_MS)
    }

    private fun switchToTerminal() {
        startActivity(
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT),
        )
    }

    private fun closeActiveWindow() {
        val s = service ?: return
        val m = activeMachine()
        val activeId = s.displayActiveWindowId
        if (m != 0L && activeId != 0L) {
            Native.displayCloseWindow(m, activeId)
        }
    }

    companion object {
        private const val AUTO_SCALE_OVERRIDE = 0f
        private const val AUTO_IME_WINDOW_MS = 1_500L
        internal const val MAX_CLIPBOARD_BYTES = 1024 * 1024
        private const val TOOLBAR_MARGIN_DP = 8
        private const val TOOLBAR_RADIUS_DP = 18
        private const val TOOLBAR_ITEM_DP = 36
        private const val TOOLBAR_LABEL_DP = 14f
        private const val TOOLBAR_COMPACT_LABEL_DP = 12f
        private const val TOOLBAR_BG = 0xCC1E1E24.toInt()
        private const val TOOLBAR_STROKE = 0x33FFFFFF
        private const val TOOLBAR_IDLE_ALPHA = 0.4f
        private const val TOOLBAR_IDLE_MS = 3_000L
        private const val TOOLBAR_FADE_MS = 250L
        private const val MIN_REFRESH_MHZ = 1_000
        private const val MAX_REFRESH_MHZ = 1_000_000
        private const val UNKNOWN_ROTATION = -1

        internal data class DisplayModeCandidate(
            val modeId: Int,
            val physicalWidth: Int,
            val physicalHeight: Int,
            val refreshRate: Float,
            val hasSeamlessGroup: Boolean = false,
        )

        /**
         * Selects the mode ID with the highest refresh rate matching [current]'s physical
         * dimensions, preferring modes in a seamless-switching group (when any exist) so OEM
         * non-seamless modes (e.g. game-only 165 Hz) do not trigger a fallback to a lower rate.
         */
        internal fun selectPreferredDisplayModeId(
            current: DisplayModeCandidate,
            supported: List<DisplayModeCandidate>,
        ): Int? {
            val matching = supported.filter {
                it.physicalWidth == current.physicalWidth &&
                    it.physicalHeight == current.physicalHeight &&
                    it.refreshRate.isFinite() &&
                    it.refreshRate > 0f
            }
            if (matching.isEmpty()) return null
            val pool = matching.filter { it.hasSeamlessGroup }.ifEmpty { matching }
            val maxRate = pool.maxOf { it.refreshRate }
            return pool.firstOrNull { it.modeId == current.modeId && it.refreshRate == maxRate }?.modeId
                ?: pool.first { it.refreshRate == maxRate }.modeId
        }

        /** Converts a display refresh rate in Hz to Wayland millihertz, or `0` if invalid. */
        internal fun refreshRateToMhz(refreshRateHz: Float): Int {
            if (!refreshRateHz.isFinite() || refreshRateHz <= 0f) return 0
            return (refreshRateHz * 1000f).roundToInt().coerceIn(MIN_REFRESH_MHZ, MAX_REFRESH_MHZ)
        }

        /**
         * Returns true when a display rotation change preserves the `SurfaceView`'s pixel
         * dimensions so Android will not fire `surfaceChanged` even though `BLASTBufferQueue`'s
         * transform hint changed: any 180-degree flip (`0 <-> 180` or `90 <-> 270`), or any
         * rotation change on a square surface (`surfaceWidth == surfaceHeight`, such as a foldable
         * or split-screen pane). Quarter turns on rectangular surfaces intentionally return false
         * so `surfaceChanged` reattaches once with the new dimensions.
         */
        internal fun needsRotationReattach(
            previousRotation: Int,
            currentRotation: Int,
            surfaceWidth: Int,
            surfaceHeight: Int,
        ): Boolean {
            if (surfaceWidth <= 0 || surfaceHeight <= 0) return false
            if (previousRotation !in Surface.ROTATION_0..Surface.ROTATION_270 ||
                currentRotation !in Surface.ROTATION_0..Surface.ROTATION_270 ||
                previousRotation == currentRotation
            ) {
                return false
            }
            return (previousRotation xor currentRotation) == 2 || surfaceWidth == surfaceHeight
        }

        /** Truncates [text] so its UTF-8 encoding does not exceed [maxBytes] without splitting code points. */
        internal fun truncateUtf8(text: String, maxBytes: Int): String {
            if (maxBytes <= 0 || text.isEmpty()) return ""
            // Each UTF-16 code unit encodes to at most 3 UTF-8 bytes (surrogate pairs = 2 units -> 4 bytes).
            if (text.length <= maxBytes / 3) return text
            var bytes = 0
            var i = 0
            while (i < text.length) {
                val cp = text.codePointAt(i)
                val cpBytes = when {
                    cp <= 0x7F -> 1
                    cp <= 0x7FF -> 2
                    cp <= 0xFFFF -> 3
                    else -> 4
                }
                if (bytes + cpBytes > maxBytes) break
                bytes += cpBytes
                i += Character.charCount(cp)
            }
            return if (i == text.length) text else text.substring(0, i)
        }
    }
}
