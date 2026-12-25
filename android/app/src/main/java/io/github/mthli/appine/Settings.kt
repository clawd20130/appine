package io.github.mthli.appine

import android.content.Context
import android.content.SharedPreferences
import android.content.res.Configuration
import android.system.Os
import android.system.OsConstants
import androidx.core.content.edit

/** Persisted screen-off policy; the notification remembers the last non-ALWAYS choice. */
internal enum class RunPolicy(val value: String, val label: Int, val summary: Int) {
    SLEEP("sleep", R.string.allow_sleep, R.string.run_sleep_summary),
    BUSY("busy", R.string.run_busy, R.string.run_busy_summary),
    ALWAYS("always", R.string.run_always, R.string.run_always_summary),
}

/**
 * The settings kept in the `settings` preferences (the android/service map). Settings shows and
 * changes them through [TerminalService], except for authenticated changes owned by [Privacy].
 * [Documents] and [MainActivity] (before it binds the service) read them here.
 */
internal object Settings {
    private const val PREFS = "settings"
    private const val KEY_TIER = "tier"
    private const val KEY_GPU = "gpu"
    private const val KEY_GPU_DMABUF = "gpu_dmabuf"
    private const val KEY_GUI = "gui"
    private const val KEY_DISPLAY_DIRECT_TOUCH = "display_direct_touch"
    private const val KEY_DISPLAY_SCALE = "display_scale"
    private const val KEY_LOGIN = "login"
    private const val KEY_KEEP_AWAKE = "keep_awake"
    private const val KEY_RUN_POLICY = "run_policy"
    private const val KEY_IDLE_POLICY = "idle_policy"
    private const val KEY_FILE_ACCESS = "file_access"
    private const val KEY_PRIVACY_MODE = "privacy_mode"
    private const val KEY_FILL_WIDE = "fill_wide"
    private const val KEY_CURSOR_STYLE = "cursor_style"
    private const val KEY_CURSOR_BLINK = "cursor_blink"
    private const val KEY_VOLUME_KEYS_SWITCH_TABS = "volume_keys_switch_tabs"
    private const val KEY_SHOW_TAB_LIST = "show_tab_list"
    private const val KEY_ENGLISH_KEYBOARD = "english_keyboard"
    private const val KEY_TERMINAL_THEME = "terminal_theme"

    /** The terminal theme values: follow the system, or force dark or light. */
    const val THEME_SYSTEM = "system"
    const val THEME_DARK = "dark"
    const val THEME_LIGHT = "light"

    // The cursor shapes as recorded, Ghostty's cursor-style values
    private const val CURSOR_BLOCK = "block"
    private const val CURSOR_BAR = "bar"
    private const val CURSOR_UNDERLINE = "underline"

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Whether this host page size supports Tier 2 (Direct Arena requires 4 KiB host pages). */
    internal fun tier2SupportedForPageSize(pageSize: Long): Boolean = pageSize == 4096L

    /** Whether the current Android device supports Tier 2. */
    fun isTier2Supported(): Boolean = tier2SupportedForPageSize(Os.sysconf(OsConstants._SC_PAGESIZE))

    private val tier3Supported: Boolean by lazy {
        try {
            Native.isNativeSupported()
        } catch (_: LinkageError) {
            false
        }
    }

    /** Whether the current Android device supports Tier 3 (ARM64 native execution). */
    fun isTier3Supported(): Boolean = tier3Supported

    internal fun normalizeTier(
        value: Int,
        tier2Supported: Boolean,
        tier3Supported: Boolean = true,
    ): Int = when (value) {
        0 -> 0
        2 -> if (tier2Supported) 2 else 1
        3 -> if (tier3Supported) 3 else 1
        else -> 1
    }

    /**
     * The execution tier (see the engine map): 1 is Tier 1 (the default), 2 is experimental
     * Tier 2 (Direct Arena on 4 KiB-page hosts, normalizing to 1 on other page sizes), 3 is
     * experimental Tier 3 (ARM64 native execution with Tier 1 DBT fallback, normalizing to 1 when
     * unsupported on the current host), and 0 is the interpreter. Both debug and release builds
     * use the saved choice, effective at the next kernel start.
     */
    fun tier(context: Context): Int = tier(prefs(context), isTier2Supported(), isTier3Supported())

    internal fun tier(
        prefs: SharedPreferences,
        tier2Supported: Boolean = true,
        tier3Supported: Boolean = true,
    ): Int = normalizeTier(prefs.getInt(KEY_TIER, 1), tier2Supported, tier3Supported)

    fun setTier(context: Context, value: Int) =
        setTier(prefs(context), value, isTier2Supported(), isTier3Supported())

    internal fun setTier(
        prefs: SharedPreferences,
        value: Int,
        tier2Supported: Boolean = true,
        tier3Supported: Boolean = true,
    ) = prefs.edit { putInt(KEY_TIER, normalizeTier(value, tier2Supported, tier3Supported)) }

    /**
     * Whether to probe and expose the experimental Vulkan GPU renderer (off by default, effective
     * at the next kernel start).
     */
    fun gpu(context: Context): Boolean = prefs(context).getBoolean(KEY_GPU, false)

    fun setGpu(context: Context, on: Boolean) = prefs(context).edit { putBoolean(KEY_GPU, on) }

    /**
     * Whether to enable experimental GPU dma-buf emulation over AHB and EGL display import
     * (off by default, effective at the next kernel start when [gpu] is enabled).
     */
    fun gpuDmabuf(context: Context): Boolean = gpuDmabuf(prefs(context))

    internal fun gpuDmabuf(prefs: SharedPreferences): Boolean = prefs.getBoolean(KEY_GPU_DMABUF, false)

    fun setGpuDmabuf(context: Context, on: Boolean) = setGpuDmabuf(prefs(context), on)

    internal fun setGpuDmabuf(prefs: SharedPreferences, on: Boolean) = prefs.edit { putBoolean(KEY_GPU_DMABUF, on) }

    /**
     * Whether to enable the experimental Wayland graphical display compositor (off by default,
     * effective at the next kernel start).
     */
    fun gui(context: Context): Boolean = prefs(context).getBoolean(KEY_GUI, false)

    fun setGui(context: Context, on: Boolean) = prefs(context).edit { putBoolean(KEY_GUI, on) }

    /**
     * Whether touchscreen fingers in [DisplayActivity] send direct `wl_touch` events instead of
     * driving the virtual touchpad (off by default: virtual touchpad).
     */
    fun displayDirectTouch(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DISPLAY_DIRECT_TOUCH, false)

    fun setDisplayDirectTouch(context: Context, on: Boolean) =
        prefs(context).edit { putBoolean(KEY_DISPLAY_DIRECT_TOUCH, on) }

    /** Allowed manual display scale presets (`0f` = Auto). */
    val DISPLAY_SCALE_OPTIONS = floatArrayOf(0f, 1.0f, 1.25f, 1.5f, 2.0f)

    internal fun normalizeDisplayScale(value: Float): Float {
        if (!value.isFinite() || value <= 0f) return 0f
        return DISPLAY_SCALE_OPTIONS.firstOrNull { kotlin.math.abs(it - value) < 0.01f } ?: 0f
    }

    /** Persisted display scale override (`0f` = Auto, or `1.0f`/`1.25f`/`1.5f`/`2.0f`). */
    fun displayScale(context: Context): Float =
        normalizeDisplayScale(prefs(context).getFloat(KEY_DISPLAY_SCALE, 0f))

    fun setDisplayScale(context: Context, scale: Float) =
        prefs(context).edit { putFloat(KEY_DISPLAY_SCALE, normalizeDisplayScale(scale)) }

    /**
     * The login account of new tabs (the android/setup map): [ConsolePty.LOGIN_AUTO],
     * [ConsolePty.LOGIN_ROOT] or an account name. Goes back to automatic after a distro switch or
     * a rootfs reset ([clearLogin]).
     */
    fun login(context: Context): String = prefs(context).getString(KEY_LOGIN, null) ?: ConsolePty.LOGIN_AUTO

    fun setLogin(context: Context, value: String) = prefs(context).edit { putString(KEY_LOGIN, value) }

    /** Back to automatic: the accounts went with the store. */
    fun clearLogin(context: Context) = prefs(context).edit { remove(KEY_LOGIN) }

    /** Old boolean preferences keep their behaviour until the first policy change. */
    fun runPolicy(context: Context): RunPolicy {
        val p = prefs(context)
        return RunPolicy.entries.firstOrNull { it.value == p.getString(KEY_RUN_POLICY, null) }
            ?: if (p.getBoolean(KEY_KEEP_AWAKE, false)) RunPolicy.ALWAYS else RunPolicy.SLEEP
    }

    /** The other end of the notification's ALWAYS toggle, SLEEP until explicitly chosen. */
    fun idlePolicy(context: Context): RunPolicy =
        if (prefs(context).getString(KEY_IDLE_POLICY, null) == RunPolicy.BUSY.value) RunPolicy.BUSY else RunPolicy.SLEEP

    fun setRunPolicy(context: Context, policy: RunPolicy) = prefs(context).edit {
        putString(KEY_RUN_POLICY, policy.value)
        if (policy != RunPolicy.ALWAYS) putString(KEY_IDLE_POLICY, policy.value)
        remove(KEY_KEEP_AWAKE)
    }

    fun nextRunPolicy(context: Context): RunPolicy =
        if (runPolicy(context) == RunPolicy.ALWAYS) idlePolicy(context) else RunPolicy.ALWAYS

    /**
     * Whether other apps may access documents, including the home directory (off by default,
     * the android/documents map). The old system_documents preference is intentionally ignored:
     * enabling file access now requires confirmation of the sensitive-file warning.
     */
    fun fileAccess(context: Context): Boolean = !privacyMode(context) && prefs(context).getBoolean(KEY_FILE_ACCESS, false)

    fun privacyMode(context: Context): Boolean = prefs(context).getBoolean(KEY_PRIVACY_MODE, false)

    /** Enabling privacy also forgets file access; disabling never restores old grants. */
    fun setPrivacyMode(context: Context, on: Boolean) = prefs(context).edit {
        putBoolean(KEY_PRIVACY_MODE, on)
        if (on) putBoolean(KEY_FILE_ACCESS, false)
    }

    fun setFileAccess(context: Context, on: Boolean) = prefs(context).edit { putBoolean(KEY_FILE_ACCESS, on) }

    /**
     * Whether the terminal enlarges CJK characters to fill their two cells (a switch in Settings,
     * off by default, the android/vtview map); [MainActivity] reads it whenever it starts.
     */
    fun fillWide(context: Context): Boolean = prefs(context).getBoolean(KEY_FILL_WIDE, false)

    fun setFillWide(context: Context, on: Boolean) = prefs(context).edit { putBoolean(KEY_FILL_WIDE, on) }

    /**
     * The cursor's default shape, as Ghostty's cursor-style (a choice in Settings): a block by
     * default ([VtNative.CURSOR_BLOCK]), a bar or an underline. Every tab takes it at once, unless
     * a program chose its own cursor (DECSCUSR), which the program's reset brings back to it.
     */
    fun cursorStyle(context: Context): Int = when (prefs(context).getString(KEY_CURSOR_STYLE, null)) {
        CURSOR_BAR -> VtNative.CURSOR_BAR
        CURSOR_UNDERLINE -> VtNative.CURSOR_UNDERLINE
        else -> VtNative.CURSOR_BLOCK
    }

    fun setCursorStyle(context: Context, style: Int) {
        val name = when (style) {
            VtNative.CURSOR_BAR -> CURSOR_BAR
            VtNative.CURSOR_UNDERLINE -> CURSOR_UNDERLINE
            else -> CURSOR_BLOCK
        }
        prefs(context).edit { putString(KEY_CURSOR_STYLE, name) }
    }

    /**
     * Whether the cursor blinks by default, as Ghostty's cursor-style-blink (a switch in Settings,
     * on by default); programs may still choose otherwise.
     */
    fun cursorBlink(context: Context): Boolean = prefs(context).getBoolean(KEY_CURSOR_BLINK, true)

    fun setCursorBlink(context: Context, on: Boolean) = prefs(context).edit { putBoolean(KEY_CURSOR_BLINK, on) }

    /**
     * Whether the volume keys switch tabs in the terminal, up to the previous and down to the next
     * (a switch in Settings, on by default, the android/terminal map); off, they change the volume.
     * [MainActivity] reads it at each press.
     */
    fun volumeKeysSwitchTabs(context: Context): Boolean = prefs(context).getBoolean(KEY_VOLUME_KEYS_SWITCH_TABS, true)

    fun setVolumeKeysSwitchTabs(context: Context, on: Boolean) =
        prefs(context).edit { putBoolean(KEY_VOLUME_KEYS_SWITCH_TABS, on) }

    /** Whether the tab bar shows its leftmost list button (on by default). */
    fun showTabList(context: Context): Boolean = prefs(context).getBoolean(KEY_SHOW_TAB_LIST, true)

    fun setShowTabList(context: Context, on: Boolean) =
        prefs(context).edit { putBoolean(KEY_SHOW_TAB_LIST, on) }

    /**
     * Whether the terminal and search bar request an English keyboard layout by default
     * (`EditorInfo.hintLocales`, off by default); [MainActivity] applies it on start and when
     * settings change.
     */
    fun englishKeyboard(context: Context): Boolean = prefs(context).getBoolean(KEY_ENGLISH_KEYBOARD, false)

    fun setEnglishKeyboard(context: Context, on: Boolean) =
        prefs(context).edit { putBoolean(KEY_ENGLISH_KEYBOARD, on) }

    /**
     * The terminal's theme (a choice in Settings): [THEME_SYSTEM] by default follows the system's
     * light or dark mode; [THEME_DARK] and [THEME_LIGHT] force it. Only the terminal activity, its
     * chrome and its sessions follow it; Settings and the license pages keep the system mode.
     */
    fun terminalTheme(context: Context): String =
        normalizeTerminalTheme(prefs(context).getString(KEY_TERMINAL_THEME, null))

    fun setTerminalTheme(context: Context, value: String) {
        prefs(context).edit { putString(KEY_TERMINAL_THEME, normalizeTerminalTheme(value)) }
    }

    /** Whether the terminal's colours are light under [config] ([THEME_SYSTEM] reads its night bit). */
    fun terminalLight(context: Context, config: Configuration = context.resources.configuration): Boolean =
        isTerminalLight(terminalTheme(context), config.uiMode)

    internal fun normalizeTerminalTheme(value: String?): String = when (value) {
        THEME_DARK -> THEME_DARK
        THEME_LIGHT -> THEME_LIGHT
        else -> THEME_SYSTEM
    }

    /** Night-mode bit for [Configuration.uiMode] when [theme] forces dark or light, else null. */
    internal fun terminalNightOverride(theme: String): Int? = when (normalizeTerminalTheme(theme)) {
        THEME_DARK -> Configuration.UI_MODE_NIGHT_YES
        THEME_LIGHT -> Configuration.UI_MODE_NIGHT_NO
        else -> null
    }

    /** Whether [theme] resolves to light under a [Configuration.uiMode] value. */
    internal fun isTerminalLight(theme: String, uiMode: Int): Boolean = when (normalizeTerminalTheme(theme)) {
        THEME_LIGHT -> true
        THEME_DARK -> false
        else -> (uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_NO
    }

    /**
     * Whether [MainActivity] must recreate to match [currentTheme] and [uiMode]: any change of the
     * stored theme choice requires recreation to update [MainActivity.attachBaseContext]'s override,
     * and [THEME_SYSTEM] also recreates when the system night bit flips.
     */
    internal fun needsThemeRecreation(
        appliedTheme: String,
        appliedLight: Boolean,
        currentTheme: String,
        uiMode: Int,
    ): Boolean {
        val current = normalizeTerminalTheme(currentTheme)
        if (appliedTheme != current) return true
        return current == THEME_SYSTEM && isTerminalLight(THEME_SYSTEM, uiMode) != appliedLight
    }
}
