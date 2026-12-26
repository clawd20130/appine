# android/display Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/display.md` for the paired decision history.
>
> Verified: 2026-12-13 (full mapping, 12 claims independently verified across DisplayActivity, DisplayInputView, DisplayTouchpad, DisplayExtraKeysView, DisplayKeys, manifest/Privacy integration, and DisplayInputUnitTest)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: packed VSync ADPF pacing, cross-process `:venus` thread registration, and API 35/36 workload and power-efficiency hints)

## Responsibilities

`android/display` owns the Android UI, input translation, IME bridge, and clipboard/Privacy integration for Appine's experimental Wayland graphical display (`DisplayActivity.kt`, `DisplayPerfHint.kt`, `DisplayInputView.kt`, `DisplayTouchpad.kt`, `DisplayExtraKeysView.kt`, `DisplayKeys.kt`, and JVM unit tests in `DisplayInputUnitTest.kt`, `DisplayRefreshRateTest.kt`, `DisplayRotationTest.kt`, and `DisplayPerfHintTest.kt`).

- Hosts the fullscreen `SurfaceView` backing `hosts/android/src/display.rs`'s lazy EGL/GLES 3.0 renderer, recreating the `SurfaceView` whenever Privacy Mode's `setSecure` flag changes, requesting the native highest seamless display mode and `Surface.setFrameRate`, forwarding active display refresh rates and reattaching on same-size rotations (180° flips or square surfaces) via `DisplayManager.DisplayListener`, and synchronously detaching on `surfaceDestroyed`.
- Drives phase-aligned nanosecond `Choreographer` VSync pacing (self-rearming while native reports active work or keepalive ticks) and Android 12+ ADPF `PerformanceHintManager` work-duration hints while resumed, attached, and unlocked, and handles `WindowInsetsCompat` padding (system bars, display cutout, IME) plus IME-gated visibility of the single-row extra-keys bar.
- Captures touchscreen fingers (virtual touchpad by default or toggleable direct `wl_touch`), hardware mice/trackpads, hardware keyboards, and Android soft-keyboard/IME `InputConnection` events, merging latched extra-key modifiers and dropping input under Privacy Mode lock.
- Mediates foreground-only, unlocked, 1 MiB UTF-8-bounded bidirectional `ClipboardManager` sync with echo/multi-MIME deduplication.
- Presents the collapsible auto-fading floating toolbar (Terminal switch, multi-window switcher/closer dialog, touch mode toggle, keyboard toggle, manual HiDPI scale picker dialog, and active-window close) and auto-closes when the last Wayland window exits or the service stops.

Outside the module: native EGL/GLES rendering, scaling math, and JNI live in `android/native`; `TerminalService` lifecycle and listener dispatch live in `android/service`; the terminal tab-bar display button and auto-open trigger live in `android/terminal`/`android/tabbar`; Privacy Mode's activity gate and biometric lock live in `android/privacy`; manifest/Gradle packaging lives in `android/build`; instrumentation tests (`DisplayTest`) live in `android/tests`.

## Key types

- `DisplayActivity` (`FragmentActivity`, `TerminalService.Listener`, `Privacy.Listener`): Non-exported `singleTop` activity owning `SurfaceView`, `DisplayPerfHintSession`, `DisplayInputView`, `DisplayExtraKeysView`, floating toolbar, `showPrivate()`-protected dialogs, native refresh-rate mode selection and `DisplayManager.DisplayListener`, `Choreographer` VSync, and foreground clipboard sync. `DisplayActivity.Companion` exposes constants (`AUTO_SCALE_OVERRIDE = 0f`, `AUTO_IME_WINDOW_MS = 1_500L`, `MAX_CLIPBOARD_BYTES = 1 MiB`), `DisplayModeCandidate`, `selectPreferredDisplayModeId`, `refreshRateToMhz`, `needsRotationReattach`, and `truncateUtf8`.
- `DisplayPerfHintMath` / `DisplayPerfHintSession` (`DisplayPerfHint.kt`): Android 12+ (API 31+) ADPF `PerformanceHintManager.Session` wrapper registering `appine-gles`, `appine-wayland`, and active `:venus` worker thread IDs (`GpuService.venusPid`, 500 ms retry / 2 s active-`:venus` resync on API 34+ / up to 3 `:venus` discovery retries on API 31–33, 3 consecutive create-failure cap, order-insensitive set diff, fallback retry plus core-only `venusPid = 0` fallback, API 34+ `setThreads` else replace-before-close), updating target work duration from refresh rate (1–50 ms, default 60 Hz / `16_666_666 ns`), reporting packed VSync work duration (`1 ns..=100 ms`, ignoring `<= 0` or `> 500 ms` outliers), toggling API 35 `setPreferPowerEfficiency` on active/idle/cancel transitions, and dispatching API 36 workload increase (250 ms touch cooldown) and idle-reset hints via `Native.displayPerfNotifyWorkload`.
- `DisplayInputView` (and inner `DisplayInputConnection : BaseInputConnection`, `DisplayInputView.Host`): Transparent focusable `View` layered over `SurfaceView`, routing hardware pointers, direct `wl_touch`, virtual touchpad gestures, hardware keys, and Android IME sessions to `Native.display*`.
- `DisplayTouchpad` (and `DisplayTouchpad.Sink`): View-decoupled gesture state machine translating touchscreen streams into relative pointer deltas with velocity acceleration, 1/2/3-finger tap clicks, double-tap-drag left hold, and two-finger natural scrolling.
- `DisplayExtraKeysView` (and `DisplayExtraKeysView.Target`): 36 dp single-row IME-attached modifier/navigation bar (`ESC`, `TAB`, `CTRL`, `ALT`, `SUPER`, `←`, `↓`, `↑`, `→`) with one-shot latch, long-press lock + indicator bar, and 80 ms arrow key repeat.
- `DisplayKeys`: Stateless `internal object` defining Linux evdev mouse/key scancode constants, Wayland `wl_pointer::axis_source` constants, `Native.displayTouch` action constants, XKB modifier bitmasks aligned with `core/wayland/src/keymap.rs`, Android `KeyEvent` → evdev/XKB translation helpers, and UTF-16 → UTF-8 byte-offset conversion.
- `DisplayInputUnitTest`: Pure-JVM JUnit 4 suite (10 cases) testing `DisplayTouchpad`, `DisplayKeys`, `Settings.normalizeDisplayScale`, and `DisplayActivity.truncateUtf8`.
- `DisplayRefreshRateTest`: Pure-JVM JUnit 4 suite (7 cases) testing `DisplayActivity.selectPreferredDisplayModeId` (highest matching-resolution rate, seamless-switching group preference, current-mode tie-breaking, invalid rates) and `DisplayActivity.refreshRateToMhz`.
- `DisplayRotationTest`: Pure-JVM JUnit 4 suite (3 cases) testing `DisplayActivity.needsRotationReattach` across 180° flips, rectangular vs square quarter turns, zero-sized surfaces, no-ops, and out-of-range rotations.
- `DisplayPerfHintTest`: Pure-JVM JUnit 4 suite (6 cases) testing `DisplayPerfHintMath` target duration clamping/defaults, work-duration filtering/clamping, packed VSync outcome round-tripping, thread-sync retry throttling, create-failure capping, order-insensitive thread-ID sanitization/comparison, and `VenusPidRegistry` overlapping connection refcounting.

## Public entry points

- **Manifest & Activity launch**: Registered as `.DisplayActivity` (`exported="false"`, `launchMode="singleTop"`, `theme="@style/Theme.Appine.Terminal"`, `windowSoftInputMode="stateAlwaysHidden|adjustResize"`, in-place `configChanges` matching `MainActivity` and omitting `density`). Launched by `MainActivity.openDisplay()` with `Intent.FLAG_ACTIVITY_REORDER_TO_FRONT` when unlocked, `guiAvailable`, and `displayWindowCount > 0`.
- **`TerminalService.Listener` callbacks on `DisplayActivity`**: `onDisplayWindowsChanged`, `onDisplayFrameRequested`, `onDisplayImeState`, `onDisplayGuestClipboard`, `onRestarting`, `onExitAll`.
- **`Privacy` callbacks on `DisplayActivity`**: `Privacy.Listener.onPrivacyUnlocked`, `Privacy.Listener.onPrivacyLocked`, and `Privacy.addListener` mode-change callback.
- **`DisplayInputView` input hooks**: `onTouchEvent`, `onGenericMotionEvent`, `onKeyDown`, `onKeyUp`, `onCheckIsTextEditor`, `onCreateInputConnection`, `sendExtraKey`, `syncExtraModifiers`, `resetInput`.
- **`DisplayTouchpad` hooks**: `onMotionEvent` and internal `onPointerDown`, `onPointersMove`, `onPointerUp`, `cancel` (also used directly by `DisplayInputUnitTest`).
- **`DisplayExtraKeysView` hooks**: `ctrl`/`alt`/`superKey`, `modsMask()`, `modifiersUsed()`, `clearAll()`, `cancelPresses()`.
- **`DisplayKeys` helpers**: `evdevOf(androidKeyCode)`, `isModifier(androidKeyCode)`, `depressedMods(metaState)`, `lockedMods(metaState)`, `utf16OffsetToUtf8Bytes(text, utf16Offset)`.
- **Test-visible hooks on `DisplayActivity`**: `displaySurfaceView`, `displayInputView`, `displayExtraKeysView`, `displayWindowsButton`, `displayScaleButton`, `isSurfaceSecure`, `syncHostClipboardToGuest()`, `clearHostClipboardOffer()`, `showSoftKeyboard()`, `hideSoftKeyboard()`, `applyDisplayScale(scale)`, `showScalePicker()`, `showWindowSwitcher()`, `DisplayModeCandidate`, `selectPreferredDisplayModeId`, `refreshRateToMhz`, `needsRotationReattach`, `truncateUtf8`.

## Data flow / lifecycle

### Activity, service binding, and auto-close

- `onCreate` enables edge-to-edge layout (`decorFitsSystemWindows = false`), requests the preferred high-refresh display mode, loads persisted `Settings.displayDirectTouch` and `Settings.displayScale`, builds `contentColumn` (`surfaceContainer` stacking `SurfaceView` beneath `DisplayInputView`, above `DisplayExtraKeysView`) plus the top-right floating `toolbar`, registers `Privacy.addListener`, and starts the 3 s toolbar idle fade timer (`alpha = 0.4f` over 250 ms).
- `OnApplyWindowInsetsListener` pads `contentColumn` with `systemBars | displayCutout | ime` (shrinking the Wayland surface and lifting `DisplayExtraKeysView` above the IME), positions `toolbar` using `systemBars | displayCutout` + `8 dp`, sets `extraKeysView` visible only when `imeVisible && !Privacy.locked(this)`, cancels active extra-key presses when `!imeVisible`, and consumes the insets.
- `onStart` starts and binds `TerminalService`. `onServiceConnected` registers `DisplayActivity` as a listener and immediately calls `finish()` if `machine == 0L || !guiAvailable || displayWindowCount <= 0`; otherwise it updates toolbar state, attaches the surface if ready, and syncs the host clipboard.
- `onDisplayWindowsChanged` calls `finish()` (after dismissing active dialogs and detaching the surface) when `count <= 0`; `onRestarting` and `onExitAll` run `closeForServiceStop()` (dismiss dialogs, clear host clipboard offer, reset input, detach surface, `finish()`).
- `onPause` stops display and clipboard listening, dismisses dialogs, clears the host clipboard offer, cancels VSync, resets `DisplayInputView`, and calls `extraKeysView.cancelPresses()` (preserving locked modifiers). `onStop` additionally calls `extraKeysView.clearAll()`, detaches the surface, removes the listener, and unbinds `TerminalService` while guest Wayland clients keep running inside the service.

### Surface attachment, `setSecure`, refresh rate, and VSync

- `installSurfaceView(secure)` sets `SurfaceView.setSecure(secure)` before inserting it at `surfaceContainer` index `0` and installing `SurfaceHolder.Callback`.
- `syncSurfaceSecurity()` runs on `onResume`, `onPrivacyUnlocked`, and `Privacy.addListener` broadcasts; when `Settings.privacyMode(this)` differs from `appliedSecure`, `recreateSurfaceView` detaches the native surface, removes the old view, zeroes surface dimensions and cached frame-rate surface state, and inserts a new `SurfaceView`.
- `requestPreferredDisplayMode()` runs on `onCreate`, unlocked resume (`resumeUnlockedSession`), and foreground `DisplayManager.DisplayListener.onDisplayChanged`, setting `window.attributes.preferredDisplayModeId` via `selectPreferredDisplayModeId` (highest refresh rate matching current physical dimensions, preferring API 31+ modes with non-empty `alternativeRefreshRates`, preserving `current.modeId` on ties) and returning the chosen `Display.Mode` for `Surface.setFrameRate`. `displayListener` is registered between `onResume` and `onPause` (with `onStop`/`onDestroy` cleanup) and ignores callbacks while finishing, destroyed, paused, or Privacy-locked.
- `surfaceChanged` calls `attachSurfaceIfReady()`, which checks unlocked state, valid non-zero `Surface`, and active GUI machine handle, closes `perfHintSession` if switching machines, applies `Surface.setFrameRate` (`FRAME_RATE_COMPATIBILITY_FIXED_SOURCE` plus `CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS` on API 31+, deduplicated per `(Surface, targetHz)`), records `lastDisplayRotation = d?.rotation ?: UNKNOWN_ROTATION`, pushes `Native.displaySetCursorVisible(m, !directTouch)`, passes the active `display.refreshRate` in mHz (`refreshRateToMhz`, clamped `1_000..=1_000_000`) atomically into `Native.displayAttachSurface(m, surface, w, h, density, displayScale, mhz)`, syncs `perfHintSession` with `Native.displayPerfThreadIds(m, GpuService.venusPid)` (with retry and core-only `venusPid = 0` fallback), and posts a VSync frame. Subsequent foreground `onDisplayChanged` events call `attachSurfaceIfReady(preferredMode)` when `needsRotationReattach(lastDisplayRotation, d.rotation, surfaceWidth, surfaceHeight)` holds (180° flips or any rotation on a square surface where `surfaceChanged` does not fire), and otherwise call `syncDisplayRefreshRate(preferredMode)` to re-apply `Surface.setFrameRate`, `Native.displaySetRefreshRate(machine, mhz)`, and `perfHintSession.updateRefreshRate(mhz)` when `mhz` changes (`lastRefreshMhz`).
- `surfaceDestroyed` calls `detachSurface()` synchronously (cancelling VSync, closing `perfHintSession`, and clearing `lastRefreshMhz` and `lastDisplayRotation`) and resets the active surface, `lastDisplayRotation`, and cached `lastFrameRateSurface` (`clearActiveSurface()`) before returning so native code releases `EGLSurface` and `ANativeWindow` before SurfaceFlinger reclaims the buffer queue.
- `Choreographer` VSync is demand-started and self-rearming while active: `onDisplayFrameRequested` and `onUserTouchInteraction()` call `scheduleVsync()`, which posts one `FrameCallback` only while `resumed && attachedMachine != 0L && !Privacy.locked(this)`; `onUserTouchInteraction()` also calls `perfHintSession?.onUserInteraction()` (clearing power-efficiency mode and sending a throttled API 36 `WORKLOAD_INCREASE` hint). `onChoreographerVsync(frameTimeNanos)` invokes `Native.displayVsyncNanos(m, frameTimeNanos)` (returning a packed `Long` with keep-armed, idle-cooldown, and work duration), passes it to `perfHintSession?.applyVsyncOutcome(...)` (lazy thread sync, API 35/36 idle cooldown, or actual/missed-VSync work duration reporting), and calls `scheduleVsync()` again while `DisplayPerfHintMath.isKeepArmed(packed)` holds. `cancelVsync()` calls `perfHintSession?.resetFrameTiming()` to re-enable API 35 power efficiency when paused or locked.

### Touch, pointer, hardware keyboard, and IME input

- `DisplayInputView` gates live input via `activeMachine()` (returns `0L`/null when `host.isLocked()` or handle is `0L`), consuming and dropping blocked events. `resetInput()` intentionally bypasses `isLocked()` (setting `resetting = true` for `DisplayTouchpad.Sink.button` releases and `DisplayTouchpad.Sink.scrollStop`, and reading `host.machineHandle()` directly) so locking mid-gesture still releases held buttons, terminates active scrolls (`axis_stop`), cancels direct touches (`TOUCH_CANCEL`), and clears native preedit.
- `onTouchEvent` requests focus and stamps `lastUserTouchMs` on `ACTION_DOWN`, then routes pointer devices (`SOURCE_MOUSE`, `SOURCE_MOUSE_RELATIVE`, `SOURCE_TOUCHPAD`, `TOOL_TYPE_MOUSE`) to `handleMouseTouch`, direct-touch mode to `handleDirectTouch` (`wl_touch` `DOWN`/`MOTION`/`UP`/`FRAME`/`CANCEL`), and default touchscreen mode to `DisplayTouchpad`.
- `onGenericMotionEvent` routes hardware pointer hover (`displayPointerMotion`), scroll wheel (batching `-AXIS_VSCROLL` and `AXIS_HSCROLL` scaled by `15f` with discrete steps and `AXIS_SOURCE_WHEEL` into one atomic `displayPointerAxis` frame), and `ACTION_BUTTON_PRESS`/`ACTION_BUTTON_RELEASE`.
- `DisplayTouchpad` tracks active pointers with reusable scratch arrays:
  - 1-finger drag beyond `slopPx` (`max(touchSlopPx, 4dp)`) emits relative deltas with velocity gain `clamp(1.0 + (distDp / dtMs) * 1.2, 1.0, 2.8)`.
  - 1-finger tap (`<= 240 ms`) emits `BTN_LEFT` click and records `lastLeftTapUpMs`; a second press within `280 ms` and `doubleTapSlopPx` enters `draggingLeft` (`BTN_LEFT` held until release, or cancelled if a second finger lands).
  - 2-finger drag beyond `slopPx` enters `scrolling`, tracks active X/Y scroll axes, and emits atomic natural finger-scroll frames (`-cdx / max(density, 1f) * 0.75f`, `-cdy / max(density, 1f) * 0.75f`, `discrete = 0`, `AXIS_SOURCE_FINGER`); leaving 2-finger state (finger lift or 3rd finger down) or calling `cancel()` emits `scrollStop` (`wl_pointer.axis_stop`) once for active axes.
  - 2-finger and 3-finger taps (`<= 300 ms`, within `multiTapSlopPx`) emit `BTN_RIGHT` and `BTN_MIDDLE` clicks.
- Hardware `KeyEvent`s in `onKeyDown`/`onKeyUp` pass system keys (`BACK`, `HOME`, `APP_SWITCH`, `VOLUME_*`, `POWER`) to `super`; mapped keys translate via `DisplayKeys.evdevOf`, OR `DisplayKeys.depressedMods` with `host.extraModsMask()`, attach `lockedMods`, and call `Native.displayKey`. Non-modifier key releases consume one-shot extra-key modifiers and send a keycode-`0` modifier sync.
- `DisplayInputView.onCreateInputConnection` configures `TYPE_CLASS_TEXT | TYPE_TEXT_FLAG_NO_SUGGESTIONS`, `IME_FLAG_NO_EXTRACT_UI | IME_FLAG_NO_FULLSCREEN | IME_ACTION_NONE`, optional English `hintLocales` when `Settings.englishKeyboard` is enabled, and clears any active native preedit (`clearComposing`). `DisplayInputConnection` routes `setComposingText` (converting cursor offset to UTF-8 bytes), `finishComposingText`/`commitText` (merging & consuming extra-key modifiers), `deleteSurroundingText` (clearing preedit, forwarding UTF-16 lengths to native), `performEditorAction` (`KEY_ENTER`), and `sendKeyEvent` (`KEYCODE_DEL` preedit clear, `ACTION_DOWN`/`UP`, `ACTION_MULTIPLE`).
- `onDisplayImeState(active)` auto-shows the soft keyboard only when `resumed && !Privacy.locked(this) && active && !imeVisible` and `uptimeMillis - lastUserTouchMs <= 1_500 ms`; it never auto-hides on `active == false`.

### GUI extra-keys bar

- `DisplayExtraKeysView` lays out 9 keys (`ESC`, `TAB`, `CTRL`, `ALT`, `SUPER`, `←`, `↓`, `↑`, `→`) in a 36 dp `HorizontalScrollView` (minimum 40 dp per cell, scrolling horizontally only when `row.width` exceeds available width).
- Modifiers (`CTRL`, `ALT`, `SUPER`) support three states: Off, One-shot (tap toggles, cleared by `modifiersUsed()`), and Locked (long-press toggles, survives `modifiersUsed()`, shows `R.string.modifier_locked` notice and draws a rounded pill bar via `ExtraKeysView.drawIndicator`).
- Arrow keys repeat every 80 ms after the system long-press timeout; leaving the key's touch slop cancels the press. Accessibility click/long-click hooks mirror tap and long-press actions.

### Foreground clipboard sync and Privacy lockdown

- `primaryClipListener` is registered only between `onResume` and `onPause`.
- **Android → Guest** (`syncHostClipboardToGuest`, triggered on service bind, `onWindowFocusChanged(true)`, unlock resume, and `primaryClipListener`): runs only when `resumed && hasWindowFocus() && !Privacy.locked(this)` and `activeMachine() != 0L`. Reads item 0 plain text (code-point-safe 1 MiB UTF-8 truncation via `truncateUtf8`), skips sending when text matches `lastGuestClipboard` (avoiding echo loops and preserving multi-MIME guest `wl_data_source`s) or unchanged `lastHostClipboard`, otherwise calls `Native.displaySetClipboard(m, text)`.
- **Guest → Android** (`onDisplayGuestClipboard`): runs only when `resumed && !Privacy.locked(this)`, truncates to 1 MiB UTF-8, records `lastGuestClipboard`, clears host-offer tracking, and writes plain text `ClipData` to `ClipboardManager`.
- **Revocation**: `clearHostClipboardOffer()` calls `Native.displaySetClipboard(m, null)` on `onPause`, `onStop`, `onDestroy`, `applyLockedState`, and `closeForServiceStop`.
- **Privacy lock/unlock**: `onPrivacyLocked` (`applyLockedState`) dismisses dialogs, revokes the host clipboard offer, resets input, hides the soft keyboard, calls `extraKeysView.clearAll()` and hides `extraKeysView`, and detaches the surface (cancelling VSync). `onPrivacyUnlocked` rechecks `syncSurfaceSecurity()` and resumes focus, surface attach, VSync, and host clipboard sync.

### Floating toolbar and dialogs

- Collapsible pill (`▸`/`◂`) offers 6 Privacy-gated actions: switch to `MainActivity` (`FLAG_ACTIVITY_REORDER_TO_FRONT`, keeping GUI windows alive), multi-window switcher/closer dialog (lists `Native.readDisplayWindows` in reverse/most-recent-first order with row activate and per-row `×` close), touch mode toggle (`↖` touchpad ↔ `◎` direct touch, persisted via `Settings.setDisplayDirectTouch` and updating cursor visibility), soft keyboard toggle (`Aa`), manual HiDPI scale picker (`Settings.DISPLAY_SCALE_OPTIONS`: Auto, 100%, 125%, 150%, 200%, persisted via `Settings.setDisplayScale` and applied via `Native.displaySetScale`), and close active window (`×`).
- Both dialogs open via `MaterialAlertDialogBuilder.showPrivate()` (`FLAG_SECURE`) and are tracked in `activeDialog` for automatic dismissal on pause, stop, lock, zero windows, or service stop.

## Dependencies (inbound / outbound)

### Inbound

- `android/terminal` (`MainActivity.openDisplay`, triggered on first mapped window while resumed/unlocked or tab-bar display button tap).
- `android/service` (`TerminalService` posting `TerminalService.Listener` callbacks to the main thread).
- `android/privacy` (`Privacy` lifecycle gate invoking `Privacy.Listener` and `Privacy.addListener` callbacks).
- `android/tests` (`DisplayTest` instrumentation suite exercising internal view/method hooks).

### Outbound

- `android/native` (`Native.display*` JNI methods and `DisplayWindow`).
- `android/gpu` (`GpuService.venusPid` / `VenusPidRegistry` for cross-process ADPF `:venus` thread discovery and GPU workload hints).
- `android/service` (`TerminalService` bind/state queries, `Settings` display/privacy/keyboard preferences).
- `android/terminal` (`MainActivity` target for Terminal switch, `Ui.kt` helpers `dp`/`line`/`themeColor`/`touchFeedback`/`showPrivate`, shared string/theme resources).
- `android/keys` (`ExtraKeysView.indicatorPaint` and `ExtraKeysView.drawIndicator`).
- `android/privacy` (`Privacy.locked`, `Privacy.addListener`/`removeListener`, `Privacy.protect` via `showPrivate`).
- `wayland` protocol contract (`DisplayKeys` evdev scancodes and XKB modifier bits must stay aligned with `core/wayland/src/keymap.rs`, notably `MOD_SUPER = 1 shl 6`).

## Invariants and gotchas

- `SurfaceView.setSecure` takes effect only before Surface creation; toggling Privacy Mode requires full `recreateSurfaceView` at `surfaceContainer` index `0` beneath `DisplayInputView`.
- `surfaceDestroyed` must call `detachSurface()` synchronously before returning so native releases `EGLSurface` and `ANativeWindow` prior to SurfaceFlinger teardown.
- Because `Privacy.Gate.resume()` runs in `onActivityPostResumed` after `DisplayActivity.onResume()`, resuming with Privacy Mode enabled sees `Privacy.locked(this) == true` during `onResume()` and attaches once `onPrivacyUnlocked()` fires; `applyLockedState()` defensively guards `::inputView.isInitialized` / `::extraKeysView.isInitialized` (while `Privacy.onActivityPostCreated` can lock immediately after `onCreate` returns, before `onStart`/`onResume`).
- `resetInput()` must bypass `Privacy.locked()` for button releases, `scrollStop`, `TOUCH_CANCEL`, and preedit clearing so locking mid-gesture never strands held input state or unterminated scroll gestures in Wayland clients.
- `DisplayActivity` dialogs use separate Android windows and must always use `showPrivate()` + `trackDialog()`.
- `syncHostClipboardToGuest()` requires `hasWindowFocus()` (Android 10+ clipboard visibility rule) and deduplicates against `lastGuestClipboard` so writing guest text into `ClipboardManager` does not echo back and strip non-text MIME types from the guest's `wl_data_source`.
- `DisplayTouchpad` enters `scrolling` on 2-finger motion at `slopPx` (rather than `multiTapSlopPx`), and lifting one finger during a 2-finger scroll leaves `points.size == 1` with `movedPastSlop == true` so continuing to move emits 1-finger `moveDelta`; double-tap-drag (`draggingLeft`) intentionally cancels and releases `BTN_LEFT` if a second finger lands.
- `DisplayKeys.MOD_SUPER` is bit 6 (`1 shl 6`, `Mod4`, skipping unused bit 5), `DisplayKeys` emits raw Linux evdev scancodes (XKB keycode `evdev + 8`) to match `core/wayland/src/keymap.rs`, `KEYCODE_SCROLL_LOCK` is treated as a modifier (`isModifier == true`) without a `lockedMods` bit, and `utf16OffsetToUtf8Bytes` counts the full 4-byte supplementary code point if an offset splits a UTF-16 surrogate pair.
- `DisplayActivity` uses `windowSoftInputMode="stateAlwaysHidden|adjustResize"` so entering from `MainActivity` (where the terminal soft keyboard may be open) opens GUI apps fullscreen instead of leaving the keyboard covering half the viewport.

## Confirmed bugs / technical debt

- **Locked `sendKeyEvent` asymmetry**: `DisplayInputConnection.sendKeyEvent` drops all keys when locked, whereas `DisplayInputView.onKeyDown`/`onKeyUp` delegate system keys (`BACK`, `HOME`, `APP_SWITCH`, `VOLUME_*`, `POWER`) to `super`.

## Open questions

None.
