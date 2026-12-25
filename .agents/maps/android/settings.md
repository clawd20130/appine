# android/settings Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/settings.md` for the paired decision history (decisions from before the split are D10–D12, D21–D23, D25, D26, D28, D31–D33, D35, D36, D38, D41, and the Settings halves of D1, D3, D9, D14 and D15 in `.agents/decisions/android/setup.md`).
>
> Verified: 2026-12-17 (full refresh: 9 claims independently verified — 9 confirmed, 0 partial, 0 refuted)
>
> Maintained: 2026-12-26 (targeted verification only since the full refresh; latest change: added experimental Tier 3 native execution option to `settings_tier` when `Settings.isTier3Supported()`)

## Responsibilities

`android/settings` is the app's settings screen:

- displaying service-owned preferences and forwarding changes to `TerminalService` (distribution switch and reset, login account, backup export/import, screen-off running policy, external file access, terminal theme, CJK wide-cell fill, cursor shape and blinking, tab-list button visibility, volume-key tab switching, default English keyboard, execution mode, Wayland graphical display, Vulkan GPU, and GPU dma-buf);
- reading and updating the package source preset on the running guest, confirming before overwriting custom configurations;
- exposing Android and debugging controls (conditional notification, battery-usage, and local-network rows, authenticated privacy mode, and authorized diagnostic log export via Save to file or Share);
- presenting About actions (Telegram, project website, privacy policy, open-source licenses, and version / Google Play link).

Root: `android/app/src/main/java/io/github/mthli/appine/SettingsActivity.kt`.

Outside the module: rootfs import, downloads, mirrors, login account resolution, and shell integration (`android/setup`); foreground service lifecycle and the `settings` preferences store (`android/service`); diagnostic archive retention and `DiagnosticProvider` (`android/reports`); the shared page layout, `Ui.showPrivate`, `NotificationPermission`, `BatteryOptimization`, and `LocalNetworkPermission` (`android/terminal`); open-source notices UI (`android/licenses`); app-wide authentication and window protection (`android/privacy`); cursor and login constants (`android/vtcore`, `android/vt`).

## Key types

- `SettingsActivity` — non-exported `AppCompatActivity` implementing `Privacy.Listener` and `Privacy.ExportListener`, hosting `SettingsFragment` in `R.layout.page` (`android/terminal`) with Material 3 `DynamicColors` and edge-to-edge insets.
- `SettingsFragment` — `PreferenceFragmentCompat` and `TerminalService.Listener` building five `PreferenceCategory` groups (`System`, `Android`, `Terminal`, `Debugging`, `About`) from nonpersistent `Preference`, `SwitchPreferenceCompat`, and `ListPreference` items with resource-name keys.
- `ChoiceDialog` — nested `ListPreferenceDialogFragmentCompat` using `MaterialAlertDialogBuilder` and `Privacy.protect` for login account, screen-off running policy, terminal theme, and cursor shape choices.
- `PendingLogSave` — fragment-scoped `ViewModel` retaining `saveRequested` and a single-use authorized diagnostic ZIP across configuration recreation while the SAF `CreateDocument` picker is open, deleting any unconsumed archive in `onCleared`.
- `PendingBackupExport` — fragment-scoped `ViewModel` retaining single-use backup export authorization and import-arm tokens plus picked SAF `Uri`s across picker return and `ServiceConnection` rebinding, clearing state in `onCleared`.

## Public entry points

- `SettingsActivity`, launched from `MainActivity`'s overflow menu (not exported; `configChanges` handles orientation, size, keyboard, and navigation, leaving out `uiMode` and `density` so dark-mode and display-size changes recreate the screen).

## Data flow / lifecycle

### Android and diagnostic actions

- The `Android` group begins with conditional permission/exemption rows updated during preference creation, permission-result callbacks, and `onResume`:
  - Enable notifications (`settings_notifications`), visible only while `!NotificationPermission.enabled(context)` regardless of terminal banner dismissal; delegates to `NotificationPermission.enable` using the fragment's `RequestPermission` launcher on Android 13+ once, then opens system notification settings (or app details fallback).
  - App battery usage (`settings_battery_usage`), visible while `!BatteryOptimization.isExempt(context)`; opens system application details via `BatteryOptimization.openAppSettings`.
  - Local network access (`settings_local_network`), visible on Android 17+ while `!LocalNetworkPermission.granted(context)`; delegates to `LocalNetworkPermission.enable` using the same `RequestPermission` launcher once, then opens application details.
- All three permission rows check `Privacy.locked` inside their shared helpers and work without service binding.
- Diagnostic export (`settings_export_logs`, in `Debugging` across all builds) works without service binding or kernel readiness. Tapping opens a `showPrivate()` choice dialog (`Save to file` or `Share`), records `logSave.saveRequested`, and requests `Privacy.requestLogExport`. Only `SettingsActivity.onLogExportAuthorized` starts the `appine-export` background thread after checking `!exporting`, `!logSave.pending`, `isResumed`, and `Privacy.canExport`.
- On UI-thread return from `Diagnostics.export(context, forSave)`, an unadded, non-resumed, stale-generation (`exportGeneration`), or failed-`canExport` result deletes the generated archive immediately. Otherwise:
  - Save stages the archive in `PendingLogSave` (`stage(archive)`), clears progress, and launches `CreateDocument("application/zip")`. When the picker returns, `logSave.take()` consumes the archive once and calls `Privacy.deferNextUnlock`; null URI deletes the file, while a non-null URI launches `appine-save-logs` to copy via `openOutputStream(destination, "wt")` and delete the staging file afterward (the already-authorized transfer may finish while locked/backgrounded). Save files live in `cache/diagnostic-saves`, separate from share-cache pruning and `DiagnosticProvider`.
  - Share calls `Diagnostics.shareIntent` and opens `Intent.createChooser` (deleting the archive and showing `export_logs_no_app` on `ActivityNotFoundException`).
- Privacy mode (`settings_privacy`) is nonpersistent: enabling shows a `showPrivate()` confirmation dialog before `Privacy.requestMode(activity, true)`; disabling calls `Privacy.requestMode(activity, false)` directly (which still authenticates). Cancellation or unavailable credentials leave preferences unchanged. While privacy mode is enabled, `settings_file_access` renders disabled with `privacy_file_access`.

### Service binding and service-owned rows

- `SettingsFragment.onStart` starts and binds `TerminalService`; `onStop` increments `exportGeneration`, `accountLoad`, and `sourceRequest`, removes the listener, unbinds, clears `service`/`sourceLabel`/`sourceBusy`, and re-renders.
- On `onServiceConnected`, if `dispatchPendingBackup()` starts a pending backup (`s.startExport(uri)` or `s.startImport(uri)` returning `true`), `SettingsActivity` immediately finishes back to `MainActivity`; otherwise it renders, processes `onNotice()`, loads regular accounts on `appine-accounts` (`Rootfs.regularAccounts` with generation discard), and refreshes package sources.
- `onMachineReady` re-renders, reloads accounts, and refreshes package sources. `onSettingsChanged` re-renders. `onProgress`, `onRestarting`, and `onExitAll` finish the activity so switches, resets, backups, and restarts display progress in the terminal. `onNotice` (also called from `SettingsActivity.onPrivacyUnlocked`) skips when `Privacy.locked`, takes `service.takeNotice()`, and shows `Toast.LENGTH_LONG` when `notice.toast` is true or a `showPrivate()` OK dialog otherwise.
- System group rows:
  - Distribution (`settings_distro`): enabled when `switching != null || s.canSwitch`; during a switch offers to cancel download (`cancelSwitch()`), otherwise lets the user pick another `Rootfs.Distro` and confirms destructive switch (showing download size when applicable) via `showPrivate()`.
  - Package source (`settings_package_source`): enabled when `running && sw == null && !sourceBusy`. A serial single-thread executor (`appine-package-source`) reads `Rootfs.packageSources(machine, installed)` on bind, machine ready, and tap; callbacks verify `request == sourceRequest`, `service === s`, and `s.machine == machine`, plus `isResumed && packageSource.isEnabled && !Privacy.locked` before opening the picker. Replacing a custom configuration (`current.mirror == null`) confirms with `distro.sourcesPath` first; stale writes prompt `mirror_changed`.
  - Login account (`settings_login`): `ChoiceDialog` enabled when `installed != null && sw == null`; lists automatic, `root`, and regular `/etc/passwd` accounts, calling `s.setLogin` and showing a toast naming the resolved account.
  - Export backup (`settings_export_backup`): enabled when `s.canExport && !backupPending.exportBusy`; confirms via `showPrivate()` and requests `Privacy.requestBackupExport`. On `onBackupExportAuthorized` (rechecking `isResumed`, `Privacy.canExport(..., EXPORT_BACKUP)`, and `service?.canExport == true`), arms `PendingBackupExport` and launches `CreateDocument("application/gzip")` with `appine-<distro>-<yyyyMMdd-HHmm>.tar.gz`. Returning calls `consumeExportAuthorization()`, `Privacy.deferNextUnlock`, stores `pendingExportUri`, and calls `dispatchPendingBackup()`.
  - Import backup (`settings_import_backup`): enabled when `s.canImport && !backupPending.importBusy`; confirms via `showPrivate()`, arms `PendingBackupExport`, and launches `OpenDocument` with `application/gzip`, `application/x-gzip`, `application/x-compressed-tar`, and `application/octet-stream`. Returning calls `consumeImportArm()`, `Privacy.deferNextUnlock`, stores `pendingImportUri`, and calls `dispatchPendingBackup()`.
  - Reset (`settings_reset`): enabled when `s.canSwitch`; confirms destructive replacement of the installed distro (or Alpine when no store is ready) via `showPrivate()`.
- Android policy and access rows:
  - Screen-off running (`settings_run_policy`): `ChoiceDialog` (`Allow sleep`, `Run while busy`, `Always run`) calling `s.setRunPolicy`, always enabled when bound.
  - External file access (`settings_file_access`): enabled when bound outside privacy mode; enabling confirms the sensitive-files warning via `showPrivate()` before `s.setFileAccess(true)`, while disabling calls `s.setFileAccess(false)` immediately.
- Terminal group rows (enabled whenever bound):
  - Terminal theme (`settings_theme`, `ChoiceDialog`: `THEME_SYSTEM`, `THEME_DARK`, `THEME_LIGHT`), CJK wide-cell fill (`settings_fill_wide`), Cursor shape (`settings_cursor_style`, `ChoiceDialog`: `CURSOR_BLOCK`, `CURSOR_BAR`, `CURSOR_UNDERLINE`), Blinking cursor (`settings_cursor_blink`), Show tab list button (`settings_show_tab_list`), Volume keys switch tabs (`settings_volume_keys`), and Default English keyboard (`settings_english_keyboard`).
- Debugging group rows (enabled when `running && sw == null` except export):
  - Execution mode (`settings_tier`): single-choice Tier 1 / Tier 2 (shown only when `Settings.isTier2Supported()`, i.e. 4 KiB host pages) / Tier 3 (shown only when `Settings.isTier3Supported()`) / Tier 0 dialog via `tierOptions(tier2Supported, tier3Supported)` / `tierLabelRes` / `tierSummaryRes` / `tierRestartMessageRes`, followed by restart confirmation (`tier_2_enable_message` for Tier 2, `tier_3_enable_message` for Tier 3, else `restart_message`) calling `s.setTier`.
  - Graphical display (`settings_gui`): placed above Vulkan GPU; toggling either way shows a restart confirmation (`showPrivate()`) calling `s.setGui`.
  - Vulkan GPU (`settings_gpu`): toggling either way shows a restart confirmation (`showPrivate()`) calling `s.setGpu`; summary switches to `gpu_unavailable` when `running && s.gpu && !s.gpuAvailable`.
  - GPU dma-buf (`settings_gpu_dmabuf`): placed below Vulkan GPU; enabled only when `idle && s.gpu && s.gpuAvailable` via shared `gpuDmabufEnabled`/`gpuDmabufSummary` helpers (showing `gpu_dmabuf_requires_gpu` while `Vulkan GPU` is off and `gpu_unavailable` when `running && s.gpu && !s.gpuAvailable`, preserving the saved toggle state); the change listener enforces the same guard, and toggling either way shows a restart confirmation (`showPrivate()`) calling `s.setGpuDmabuf`.
- When unbound (`service == null`), the 19 service-owned preferences and `privacy` (20 rows total) are disabled; permission rows, diagnostic export, and About rows remain active.

### About and presentation

- `About` includes Telegram (`https://t.me/appinesh`), Project website (`https://github.com/mthli/appine`), Privacy policy (`https://appine.sh/privacy`)—all opened via `CustomTabsIntent` with `link_no_app` fallback—Open-source licenses (`LicensesActivity`), and Version (`BuildConfig.VERSION_NAME (BuildConfig.VERSION_CODE)`), which targets `https://play.google.com/store/apps/details?id=io.github.mthli.appine` first on `com.android.vending` and then without a package.
- `SettingsActivity` sets `appBar.liftOnScrollTargetViewId = androidx.preference.R.id.recycler_view` and applies top/side system-bar and cutout insets; `SettingsFragment` disables `listView.itemAnimator`, disables `clipToPadding`, applies the bottom inset to `listView`, and defers `RecyclerView.Adapter` state restoration (`PREVENT` -> `ALLOW`) until both `service != null` and `insetsApplied` hold so saved scroll positions are not clamped before summaries and bottom padding exist.

## Dependencies (inbound / outbound)

### Inbound

- `MainActivity` (`android/terminal`: launches `SettingsActivity` from the ⋮ menu).
- `android/tests` (`BackupTest`, `DiagnosticsTest`, `GpuTest`, `DisplayTest`).

### Outbound

- `android/service` (`TerminalService`, `TerminalService.Listener`, `TerminalService.Notice`, `Settings`, `RunPolicy`).
- `android/setup` (`Rootfs.Distro`, `Rootfs.Mirror`, `Rootfs.PackageSources`, `Rootfs.installed`, `Rootfs.regularAccounts`, `Rootfs.packageSources`, `Rootfs.applyMirror`).
- `android/reports` (`Diagnostics.export`, `Diagnostics.shareIntent`).
- `android/privacy` (`Privacy.Listener`, `Privacy.ExportListener`, `Privacy.ExportAuthorization`, `Privacy.Purpose`, `Privacy.locked`, `Privacy.requestMode`, `Privacy.requestLogExport`, `Privacy.requestBackupExport`, `Privacy.canExport`, `Privacy.deferNextUnlock`, `Privacy.protect`).
- `android/terminal` (`R.layout.page`, `R.layout.preference_switch`, `Ui.showPrivate`, `NotificationPermission`, `BatteryOptimization`, `LocalNetworkPermission`).
- `android/licenses` (`LicensesActivity`), `android/vtcore` (`VtNative.CURSOR_*`), `android/vt` (`ConsolePty.LOGIN_*`).
- Material Components, AndroidX Preference, AndroidX Browser (`CustomTabsIntent`), AndroidX ViewModel, and `BuildConfig`.

## Invariants and gotchas

- `SettingsActivity` must set `appBar.liftOnScrollTargetViewId` to AndroidX Preference's `recycler_view` because the list lives inside the fragment container; without it, preference updates can drop the app bar's lifted background while scrolled.
- Every preference must keep `isPersistent = false` and route writes through `TerminalService` (or `Rootfs` for package sources and shared controllers for privacy/permissions) so Settings never maintains a duplicate preferences store or bypasses side effects.
- Material dialogs must use `showPrivate()` and restored `ChoiceDialog` instances must call `Privacy.protect` so separate dialog windows carry `FLAG_SECURE` when privacy mode is active.
- `ChoiceDialog` calls `onClick(dialog, DialogInterface.BUTTON_NEGATIVE)` on creation so Back, Cancel, or outside taps never commit an unconfirmed selection.
- Export and import pickers pause `SettingsActivity` (triggering `Privacy` lock on stop); `PendingBackupExport` and `PendingLogSave` retain single-use tokens in fragment `ViewModel`s across `ServiceConnection` rebind and configuration changes, never across process death, while `Privacy.deferNextUnlock` suppresses only the single return-to-shield auto-prompt.

## Open questions

None.

## To verify

- Notification authorization on Android 11–12, vendor notification settings, and TalkBack accessibility on physical devices.
- Local network access row and `ACCESS_LOCAL_NETWORK` system settings navigation on physical Android 17+ hardware and vendor permission screens.
- Diagnostic export and SAF backup export/import with real biometric hardware, OEM file managers (`.tar.gz` MIME filtering), and cloud document providers.
- External links (`CustomTabsIntent`, non-Custom-Tabs browsers, no-handler fallback, and live Google Play listing after publication) on physical devices.
- Settings layout (including `settings_gui`, `settings_gpu`, and `settings_english_keyboard`) and TalkBack across all five locales and large font/display sizes on physical devices.
