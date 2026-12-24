# Settings screen (android/settings) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/settings"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)
>
> Decisions on android/settings made before it was split from android/setup keep their `android/setup` tags and live in `.agents/decisions/android/setup.md`: D10–D12, D21–D23, D25, D26, D28, D31–D33, D35, D36, D38, D41, and the Settings halves of D1, D3, D9, D14 and D15.

## Active

### D1: The Settings screen has a dedicated module

- **What**: android/settings owns `SettingsActivity.kt` (`SettingsActivity`, `SettingsFragment`, `ChoiceDialog` and `PendingLogSave`), while preference storage stays in `android/service`, rootfs/account queries in `android/setup` and archive export in `android/reports`.
- **Why**: The 728-line Settings UI needed a focused map independent of rootfs import and guest shell integration.
- **Tradeoffs**: Pre-split decisions remain in `.agents/decisions/android/setup.md`.
- **Watch out**: Changes touching service setters, diagnostic export or login-account lists require reading `android/settings` together with `android/service`, `android/reports` or `android/setup`.
- **Source**: e4d7bbe5

### D2: Package source selection reads the running guest’s configuration

- **What**: Read the guest file when Settings opens and again on tap, select the detected preset, and apply the user’s choice after confirming any overwrite of custom sources.
- **Why**: The picker must reflect edits made in the terminal and preserve them until the user confirms replacement.
- **Tradeoffs**: Choosing a preset requires a running guest.
- **Watch out**: Discard callbacks from a replaced machine or an older Settings page.
- **Source**: b7f8f58f

### D3: Settings offers a terminal-specific theme

- **What**: Offer Follow system, Dark and Light in the Terminal group and persist the selection through the service.
- **Why**: Users need to choose the terminal’s appearance independently of the system theme.
- **Tradeoffs**: The choice applies to the terminal and its chrome while Settings and license pages follow the system.
- **Watch out**: A theme change recreates the terminal activity while the service keeps its sessions alive.
- **Source**: 4976b6f2

### D4: Settings exposes local network access while permission is missing

- **What**: On Android 17+, show Local network access below App battery usage while permission is missing, share the notification permission launcher, and refresh on creation, permission results and resume.
- **Why**: A user who dismissed the terminal banner still needs a way to grant LAN access.
- **Tradeoffs**: After the first request, the row opens app details, where the user must find the Nearby devices permission.
- **Watch out**: The Android 17 settings flow and vendor permission layouts still need device verification.
- **Source**: 0e3bd4c3

### D5: Settings exposes a default English keyboard toggle in the Terminal group

- **What**: Add a nonpersistent `englishKeyboard` switch after `volumeKeys` in the Terminal category, disabled while unbound and rendered with localized on/off summaries through `TerminalService.setEnglishKeyboard`.
- **Why**: Multilingual users need an accessible, off-by-default Terminal setting that applies immediately and tracks service binding state.
- **Tradeoffs**: Adds one row to the Terminal settings category.
- **Watch out**: Standard layout checks across locales and font scales remain needed.
- **Source**: 30970360

### D6: Backup export and import rows hand off SAF URIs through `PendingBackupExport`

- **What**: Add Export backup and Import backup rows to the System group with `showPrivate()` confirmation dialogs, `CreateDocument("application/gzip")`, broadened `OpenDocument` MIME filters, and a fragment-scoped `PendingBackupExport` ViewModel for single-use authorization, deferred URI dispatch across rebind, and `Privacy.deferNextUnlock`.
- **Why**: Returning from Android's SAF document picker delivers `ActivityResultCallback` before `SettingsFragment` rebinds `TerminalService`, and Privacy mode background-locks Settings while the picker is open.
- **Tradeoffs**: Transient picker state lives in a fragment-scoped ViewModel and is intentionally discarded on process death to prevent stale replays.
- **Watch out**: Some OEM document pickers may still grey out `.tar.gz` files based on local MIME sniffing despite the broadened filter list.
- **Source**: 7c8c57c9

### D7: Settings displays toast-flagged service notices as long toasts

- **What**: Update `SettingsFragment.onNotice` to display toast-flagged `TerminalService.Notice` values with `Toast.LENGTH_LONG` while keeping `showPrivate()` dialogs for non-toast notices.
- **Why**: Reopening Settings before `MainActivity` consumes a pending backup result must honor the service's toast presentation flag.
- **Tradeoffs**: `SettingsFragment` does not retain a cancelable toast handle on privacy pause, matching its existing diagnostic-export and mirror toasts.
- **Watch out**: Keep `SettingsFragment.onNotice` aligned with `MainActivity.onNotice` if future `TerminalService.Notice` presentation modes are added.
- **Source**: 8ec2095f

### D8: Settings exposes a restart-confirmed Graphical display toggle ordered before Vulkan GPU

- **What**: Add a nonpersistent `settings_gui` switch in the Debugging category across all builds ordered as `tier, gui, gpu, export`, confirming with a `showPrivate` restart dialog before calling `service.setGui(enabled)`.
- **Why**: Users need safe, broadly available access to experimental Wayland GUI mode without accidental session loss or implying a dependency on device-dependent Vulkan GPU support.
- **Tradeoffs**: Toggling GUI mode requires confirming a kernel restart, and placing `gui` ahead of `gpu` prioritizes user availability over bottom-up stack order.
- **Watch out**: CJK and Korean label wrapping at large font scales still needs visual review on physical devices, while `DisplayTest` and `GpuTest` look up preferences by key rather than row index.
- **Source**: de5bb148, 15cc0def

### D9: Settings exposes a `Vulkan GPU`-gated `GPU dma-buf` toggle in Debugging

- **What**: Place `settings_gpu_dmabuf` below `settings_gpu` in the Debugging category, disable it with `gpu_dmabuf_requires_gpu` when `!s.gpu` while keeping its checked state visible, and confirm changes with a `showPrivate()` restart dialog before calling `service.setGpuDmabuf`.
- **Why**: Users need an in-app dma-buf toggle whose dependency on `Vulkan GPU` is clear without hiding the saved preference.
- **Tradeoffs**: Adds a permanent row to Debugging even while `Vulkan GPU` is turned off.
- **Watch out**: Label wrapping and TalkBack behavior across all five locales have not been verified on physical devices.
- **Source**: 9a7d20f6

### D10: Restart-gated Settings toggles share `restartToggle` and `confirmRestart` helpers

- **What**: Extract `SettingsFragment.restartToggle` and `confirmRestart` to centralize restart-gated switch wiring and confirmation dialogs across `tier`, `gui`, `gpu`, and `gpu_dmabuf` (re-reading `this.service` at click time and preserving `.showPrivate()` and `return false`), while trimming `FakeSharedPreferences` boilerplate and asserting `gpuDmabufSummary` in `GpuDmabufSettingsTest`.
- **Why**: Removing duplicated inline switch listeners and `MaterialAlertDialogBuilder` blocks keeps restart confirmation behavior consistent across Debugging preferences and simplifies unit tests.
- **Tradeoffs**: Introduces small fragment-private helper indirection while leaving `gpuDmabufEnabled` and `gpuDmabufSummary` test seams unchanged.
- **Watch out**: The refactor was verified with `compileDebugKotlin` and `testDebugUnitTest` only, leaving `lintDebug` and on-device UI checks pending.
- **Source**: 9c63d02b

## Superseded

- ~~Ordering `settings_gui` after `gpu` (`tier, gpu, gui, export`) in Debugging (de5bb148)~~ → replaced by **D8** in 15cc0def (2026-12-14, implicit refinement)
