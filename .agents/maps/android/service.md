# android/service Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/service.md` for the paired decision history (still holds pre-split decisions on notifications, fault reports, and diagnostics moved to `android/reports`).
>
> Verified: 2026-12-16 (full mapping, 15 claims independently verified; 2 confirmed bugs, 2 external-verification residuals)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `Settings.tier` adds Tier 3 native execution gated by `Settings.isTier3Supported()` via `Native.isNativeSupported()`)

## Responsibilities

`TerminalService` owns the guest kernel handle, authenticated loopback `BrowserBridge`, Wayland display listener forwarding, and all `VtSession` terminal tabs across activity stops and recreation. It coordinates rootfs import, OpenRC/kernel boot, shutdown, reboot, distro replacement, and backup export/import; manages foreground notification **id 1**, `PARTIAL_WAKE_LOCK`, `appine-worker` serialization, 2 s kernel polling, tab recovery (`Tabs`), Kitty-image trimming, LAN IP lookup (`LanAddresses`), and service-owned `Settings`.

Root: `TerminalService.kt`, `BrowserBridge.kt`, `LanAddresses.kt`, `Settings.kt`, `Tabs.kt` (`android/app/src/main/java/io/github/mthli/appine/`), and the `.TerminalService` declaration in `AndroidManifest.xml`. `android/setup` owns store/guest setup; `android/reports` owns channels, non-ongoing notifications, fault reports, and diagnostics.

## Key types

| Type | Role |
| --- | --- |
| `TerminalService`, `LocalBinder`, `Listener`, `Notice` | Non-exported `specialUse` service, same-process binder, 15 main-thread UI callbacks (`onProgress`, `onMachineReady`, `onSessionsChanged`, `onBell`, `onClipboardRead`, `onOpenUrl`, `onTabStatus`, `onSettingsChanged`, `onNotice`, `onRestarting`, `onDisplayWindowsChanged`, `onDisplayFrameRequested`, `onDisplayImeState`, `onDisplayGuestClipboard`, `onExitAll`), and single-slot `Notice(text, toast)` (`takeNotice()`). |
| `ServiceLifecycle` | Main-thread flags (`destroyed`, `starting`, `transitioning`, `booting`, `exiting`, `isIdle`), wake-lock policy check, and post-destroy guards (`completeStart`, `completeTransition`, `finishExit`, `completeExit`). |
| `StartedKernel`, `prepareStartBridge` | Startup handoff (`handle`, nullable `browser`, `booted`, `gpuAvailable`, `setupError`, `guiAvailable`; `machine == 0L` means unpublished) and helper pairing `BrowserBridge` with `Rootfs.prepareStart`. |
| `Switch` | Download state (`distro`, `done`, `total`, `cancelled`); `switching` (visible download), `downloader` (unfinished thread), `pendingReplace` (completed choice awaiting start). |
| `BackupJob`, `BackupKind` | Active `EXPORT`/`IMPORT` job holding `cancelFlag` and volatile progress (`done`, `total`, `bytes`, `percent` capped at `0..99`, `finalizing`, `cancelled`, `canCancel`), mutually exclusive with switch/start/transition/exit. |
| `ConsoleTracker` | Monitor-guarded monotonic epoch pairing console lifetimes (`open`, `close` draining `Native.takeKills`), batched `Native.poll` (`withEpoch`), and epoch-checked `queryIfOwned`. |
| `GuestActivity`, `RunPolicy` | 2 s guest CPU grace tracker (`IDLE_MS = 30s`, `SAMPLE_MS = 2s`) and persisted `SLEEP`/`BUSY`/`ALWAYS` enum. |
| `BackgroundImageTrim`, `PeriodicSaveGate` | LRU queue (`MAX_RETAINED = 2`, `DELAY_MS = 60s`) of left started tabs + trimmed set; minute save deferral (`DEFER_MS = 5s`, max `30s`, while visible tab output `< 1s`). |
| `BrowserBridge` | Per-kernel `127.0.0.1` `ServerSocket` (backlog 4, UUID token, `/etc/appine/browser`, 8192 B URL cap) serving one client at a time on `appine-browser`. |
| `LanAddresses` | `ConnectivityManager` non-VPN Wi-Fi/Ethernet sequence (`lanAddresses`, `isUsableLanAddress`, `firstUsableLanIp`): active network first, IPv4 before IPv6, zone stripped. |
| `Settings`, `Tabs` | Private `"settings"` `SharedPreferences` facade (19 keys) and `files/tabs/` recovery store (`Tab`, `Saved`, `Killed`). |

The single `appine-worker` orders polls, routes, saves, trims, stop/shutdown, and store reset; start, boot, download, backup, and browser I/O use dedicated threads.

## Public entry points

### Android and UI

- Manifest declares non-exported `specialUse` `.TerminalService`. Android calls `onCreate`, `onBind` (`LocalBinder`), `onStartCommand` (`EXIT_ALL`, `CANCEL_SWITCH`, `CANCEL_BACKUP`, `TOGGLE_KEEP_AWAKE`, legacy `Notifications.ACTION_COPY_REPORT`; `START_NOT_STICKY`), `onConfigurationChanged`, `onTrimMemory`, `onDestroy`.
- `MainActivity`, `DisplayActivity`, and `SettingsFragment` bind and call `addListener`/`removeListener`. Clients inspect `machine`, `gpuAvailable`, `guiAvailable`, `displayWindowCount`, `displayActiveWindowId`, `displayImeActive`, `startError`, `progress`, `switching`, `backup`, `sessions`, `focus`, `current`, `takeNotice`; invoke `createSession`, `removeSession`, `exitAll`, `canSwitch`/`switchTo`/`cancelSwitch`, `canExport`/`canImport`/`startExport`/`startImport`/`cancelBackup`, and `portMappings` (queries `Native.readPortMappings` and `firstUsableLanIp` on `worker`).

### Settings and side effects

| Preference | Default and service behavior |
| --- | --- |
| `tier`, `gpu`, `gpu_dmabuf`, `gui` | Tier 1 (`0` = Tier 0, `1` = Tier 1 default, `2` = experimental Tier 2 Direct Arena on 4 KiB-page hosts, `3` = experimental Tier 3 ARM64 native execution with Tier 1 DBT fallback gated by `Settings.isTier3Supported()` lazily querying `Native.isNativeSupported()` and catching `LinkageError`; unsupported `2`/`3` normalize to `1` via `Settings.normalizeTier`), GPU off, GPU dma-buf off, GUI off. `setTier`/`setGpu`/`setGpuDmabuf`/`setGui` persist changes and `restart()` a live kernel (`setGpuDmabuf` notifies without restart when `gpu` is off); `gpuAvailable`/`guiAvailable` reflect startup probes and clear on detach/destroy. |
| `login` | `auto` (or `root`/named). `setLogin` updates new tabs, refreshes Files roots, notifies listeners; `clearLogin` clears on replace/import. |
| `run_policy`, `idle_policy`, `keep_awake` | `sleep`/`busy`/`always` (absent falls back to legacy `keep_awake`: `true -> ALWAYS`, else `SLEEP`). Policy writes clear `keep_awake`; non-`ALWAYS` updates `idle_policy`. |
| `privacy_mode`, `file_access` | Both off (legacy `system_documents` ignored). Enabling privacy clears `file_access`; `setFileAccess(true)` no-ops while privacy is on. Toggling `file_access` (or `privacyChanged`) revokes grants, clears `Native.setTrackChangedDirs(m, false)` on disable, refreshes roots, and notifies listeners. |
| `terminal_theme`, `fill_wide`, `cursor_style`, `cursor_blink` | `system`/`dark`/`light`, `false`, `block`/`bar`/`underline`, `true`. `setTerminalTheme`/`onConfigurationChanged` re-theme every session; `setCursorStyle`/`setCursorBlink` update defaults on all sessions. |
| `volume_keys_switch_tabs`, `show_tab_list`, `english_keyboard` | `true`, `true`, `false`. Persisted via setters with `settingsChanged()`. |
| `display_direct_touch`, `display_scale` | `false`, `0f` (`Auto`; presets `0f, 1.0f, 1.25f, 1.5f, 2.0f`). Written directly by `DisplayActivity`, bypassing `TerminalService`. |

## Data flow / lifecycle

### Service creation and previous run

`onCreate` registers the `Privacy` listener, creates 4 channels (`Notifications`), calls `startForeground(1, ...)` (`FOREGROUND_SERVICE_TYPE_SPECIAL_USE` on API 34+), calls `Tabs.takeKilled` (clears `files/tabs` if `running` missing; reads PID + `index.json`), inspects `ApplicationExitInfo` via `lastExit` -> `endedText` (7 outcomes; crash/ANR posts `Notifications.crash` immediately), and runs `startOrImport` (`Rootfs.recoverSwap`, then `start(null)` if `Rootfs.isReady` else `start(Rootfs.importing)`).

### Private startup, publication, and recovery

- `start` sets `starting`, updates wake lock, and runs on `appine-start`. If `distro != null`, `Rootfs.prepare` imports with `Rootfs::probeMirrors`. `startKernel` calls `prepareStartBridge` (`BrowserBridge` + `Rootfs.prepareStart(gpu, gui, browserConfig, importing)`), enters `Rootfs.access.write` for `Native.start(store, tier, gpu, gui, gpuDmabuf)`, computes `gpuAvailable`/`guiAvailable`, and runs `Rootfs.ensureOpenRc` on Alpine unless `prep.openRcDone` is true. Existing-store config/OpenRC `IOException` degrades to `Diagnostics.record` / `setupError`; fresh-import errors abort and close the bridge / stop handle.
- On main, `completeStart` handles `destroyed` (updates lock, closes bridge, `appine-stop` shutdown), `exiting` (closes bridge, `finishExit`), else dispatches `started` or `startFailed`.
- `started` installs `browserBridge`, `consoleTracker`, `loginRules`, `autoRoots`, `machine`, `gpuAvailable`, `guiAvailable`, resets display fields, sets `Native.displaySetListener` if `guiAvailable`, sets `booting`, resets `guestActivity`, clears `progress`, calls `Documents.rootsChanged`. A `pendingReplace` triggers `replace` immediately **before** notices/restore/boot; otherwise main updates lock, calls `tell(setupError)`, `Tabs.markRunning`, `restoreTabs`, arms `periodicSave`, spawns `appine-boot` (`Rootfs.boot` unless `kernel.booted`, then `failedServices` -> clears `booting`, resets activity, posts boot failures), registers default-network callback, posts `poll`, refreshes id 1, and fires `onMachineReady(null)`.
- `startFailed` falls back to Alpine (deleting failed distro tarball/`.part` via `Rootfs.deleteTarball`) when `distro != null && distro != ALPINE && !Rootfs.isReady`; else consumes `pendingReplace`, or records `startError`, fires `onMachineReady(error)`, and checks `stopIfFailed` (`machine == 0L && startError != null && switching == null && backup == null && listeners.isEmpty() && !starting && !transitioning && !exiting`).

### Polling, console ownership and routes

- Every 2 s, main `poll` reads BKL-free `Native.bklStall` (`notifications.stall`) and gates `worker` submission with `pollInFlight` (`AtomicBoolean`). On `worker`, `poll` computes `trackDirs`, `needAutoRoots`, `needLoginRules`, and runs one `Native.poll(m, trackDirs, sampleInputs)` under `tracker.withEpoch` (or epoch 0), dispatching non-null `changedDirs` to `Documents.dirsChanged` and `loginRuleInputs` to `AutoRootsWatcher` + `LoginRules`.
- On main (verifying `machine == m`), `poll` updates `guestActivity` and wake lock, forwards `listens` (`notifications.listen`) and `kills` (`reportKill` matches 7 tab fields against `VtSession`/`ConsolePty`'s disjoint `[openedEpoch, closedEpoch]` intervals tracked by `ConsoleTracker`; `bug` records always notify, while showing the yellow `[appine]` line in an in-front non-alternate-screen tab suppresses ordinary notification), and handles `power` (`REBOOT -> restart()`, `HALT/OFF -> exitAll()`, else idle exit when no session is running, `listeners.isEmpty()`, and `processes == 0`).
- Default-network callbacks post `routes(lp)` (hex dst/prefix, gateway/`-`, iface; API 33+ `RTN_UNICAST` only) or `emptyArray()` to `worker` -> `Native.setRoutes`.

### Running policy and notification

- `updateWakeLock` manages non-ref-counted `PARTIAL_WAKE_LOCK` (`appine:keep-awake`): `destroyed -> false`; `backup != null -> true`; `SLEEP -> false`; `ALWAYS -> machine != 0L || transition`; `BUSY -> transition || switching || (machine != 0L && guestActivity.isBusy)`. `GuestActivity` ignores `now < activeAt`, resets grace on `>= 2 s` late delivery, renews on negative or changed CPU samples, and times out after 30 s idle.
- Notification id 1 title precedence: `exiting` ("Stopping services…"), `machine == 0 && progress != null` (`progress`), `startError != null` ("Cannot start"), `runningSessions == 0 && machine != 0` ("Running in the background"), else running-session count (`Privacy` mode overrides title to "Privacy mode" and bodies to policy label). Actions: cancellable `backup` places Cancel Backup (req 4) before Exit all (req 1); non-cancellable/absent backup keeps Exit all, appends Cancel Download (req 2) on `switching`, and appends policy toggle (req 3) if `!exiting`. Locale changes in `onConfigurationChanged` repost id 1 only when `Notifications.createChannels` returns true.

### Sessions, guest requests and display forwarding

- `createSession` pairs `ConsolePty` + `VtSession` (eager `Rootfs.loginAccount` for `auto`) and sets `activeTabHandle` on `onStarted` when `current`. `inFront(session)` requires `!Privacy.locked && session === current && listeners.any { it is MainActivity }`.
- Guest events: bell/OSC 9/777 (`onBell` in front else throttled 1 s/tab `notifications.bell` or `program`), progress/OSC 7501 (`onTabStatus` + `notifications.status`), OSC 133 (`notifications.commandFinished` at `>= 10 s` outside front), OSC 52 write (any tab unless `Privacy.locked`; toast `< API 33`), OSC 52 read (in-front `onClipboardRead`, else queued in `VtSession.clipboardReads`), tmux detach (`showMessage("[appine] ...")`). Display listener forwards `onWindowsChanged`, `onFrameRequested`, `onImeState` (deduped), and `onGuestClipboard`.

### Guest browser endpoint

- `BrowserBridge` listens on `127.0.0.1` (backlog 4, UUID token written to `/etc/appine/browser`), handling one client at a time on `appine-browser`. Enforces a 2 s read deadline across strict UTF-8 LF lines (token `<= 64 B`, URL `<= 8192 B`), validates lower-case `http`/`https` URI (host present, no whitespace/controls, port `-1..65535`), posts `FutureTask` to main (2 s wait, `MainActivity.onOpenUrl` enforces `!Privacy.locked && hasWindowFocus()`), and replies `OK\n` or `ERROR ...\n`. `close()` closes sockets idempotently.

### Saving, restoring and memory trimming

- `saveTabs` snapshots sessions + `unshown` on main, then on `worker` gathers `takeTranscript`, epoch-checked `Native.consoleCwd`, `snapshotOf` (`Tabs.writeSnapshot` writes `s-<hash>.snap` with DEFLATE `BEST_SPEED`, and `Tabs.readSnapshot` enforces `<= 16 MiB` inflated), and cached `resolvedLogin`. `Tabs.save` writes missing `t-<hash>.txt` (last `256 * 1024` chars) via `.tmp` + rename, rewrites `index.json` (`vt = VtNative.version().orEmpty()`) only when `"$current:$entries"` changed (or missing), and then prunes unreferenced `t-*.txt`/`s-*.snap`/`.tmp` blobs. Triggered every 60 s (`PeriodicSaveGate` defers 5 s up to 30 s when visible foreground tab had output `< 1 s` via `VtNative.recentlyActive`), 2 s after tab changes, on last-listener exit, and on `onTrimMemory`.
- `BackgroundImageTrim` queues up to 2 left started tabs for 60 s (`DELAY_MS`); overflow and due tabs call `VtNative.dropImages` on `worker` (rechecking `activeTabHandle`). Last-listener removal arms 60 s `trimWhenHidden`; `onTrimMemory` (`>= TRIM_MEMORY_RUNNING_LOW`, `!= TRIM_MEMORY_UI_HIDDEN`) calls `saveTabs()` then `trimMemory(includeCurrent = listeners.isEmpty())` (`Native.trimMemory`, `dropImages` off-active, `VtNative.compressAll(exclude)` where `exclude` is `0L` only when `includeCurrent && !uiVisible`, else `activeTabHandle`).

### Exit, restart, replacement, backup and destruction

- `exitAll`: marks `exiting`, cancels switch/backup, clears `pendingReplace`, calls `onExitAll`, clears `listeners` & `uiVisible`, detaches kernel; if `starting || transitioning` lets completion call `finishExit`, else `finishExit` shuts down (`Native.shutdown` if booted else `Native.stop`) and `completeExit` clears `exiting`, updates lock, clears `Tabs` unless `restore != null`, and calls `startOrImport` (if listeners returned) else `stopSelf`.
- `restart`: sets `transitioning`, detaches, calls `onRestarting`, shuts down on `worker`, calls `completeTransition(null)`.
- `switchTo`/`cancelSwitch`/`replace`: downloads on `appine-download` while current kernel runs; replaces immediately or sets `pendingReplace`. `replace` clears login, revokes grants/refreshes roots, sets `transitioning`, detaches, clears `startError`, stops old kernel + `Rootfs.reset` + re-revokes grants; errors route to `startFailed`/`finishExit`, success calls `completeTransition(distro)` (starting `distro` even if `exiting`).
- `startExport`/`startImport`/`cancelBackup`: sets `transitioning` + `backup`, updates lock, detaches (revoking grants on import), notifies `onRestarting` + `preparing` + `settingsChanged`, runs `appine-backup` (`Native.shutdown`, `openBackupFd`, `Rootfs.exportBackup`/`importBackup` with 150 ms/99%-cap progress and non-cancellable `backup_finalizing`, deletes partial export via `DocumentsContract.deleteDocument` on failure/cancel, clears `Tabs` + revokes grants on import success, frees cancel flag in `finally`), then `finishBackup` clears `backup`/`progress`/`transitioning`, clears login on import success, posts toast notice, and calls `startOrImport()`.
- `onDestroy`: removes privacy listener, sets `destroyed`, closes bridge, cancels switch/backup and handler callbacks, clears `Tabs` unless `restore != null`, unregisters network/display listeners, clears kernel/display state, releases sessions, drops trackers, queues best-effort `Native.shutdown(m)`, calls `worker.shutdown()`, releases wake lock.

## Dependencies (inbound / outbound)

### Inbound

- Android service/network/trim/config/notification actions (`android/build`).
- `MainActivity` (`android/terminal`), `DisplayActivity` & `DisplayInputView` (`android/display`), `SettingsFragment` (`android/settings`) bind/listen and read/write `Settings`.
- `VtSession`/`ConsolePty` (`android/vt`) emit `VtSession.Events`, use `ConsoleTracker`, and read `Tabs.MAX_TRANSCRIPT`. `Rootfs` (`android/setup`) reads `BrowserBridge.CONFIG_PATH`; `open-url.c` (`android/native`) connects to `BrowserBridge`.
- `android/documents`, `android/privacy`, `android/reports` read `Settings`; `Privacy` writes `privacy_mode` and invokes `privacyChanged`; `Notifications` reads `TerminalService.sessions` and `LanAddresses`.

### Outbound

- `android/native` (`Native` kernel/display/poll/route/backup JNI); `android/setup` (`Rootfs` prepare/boot/OpenRC/download/backup/login/reset/mirrors); `android/documents` (`AutoRootsWatcher`, `rootsChanged`, `dirsChanged`, `revokeAccess`); `android/privacy` (`Privacy.locked`, listeners); `android/vt` & `android/vtcore` (`VtSession`, `ConsolePty`, `VtNative.{recentlyActive, dropImages, compressAll, version}`); `android/reports` (`Notifications`, `Diagnostics`); Android framework (`NotificationManager`, `PowerManager`, `ActivityManager`, `ConnectivityManager`, `ClipboardManager`, `DocumentsContract`, `SharedPreferences`).

## Invariants and gotchas

- `pollInFlight` prevents queued poll closures behind a held BKL while `bklStall` runs on main; `ConsoleTracker` enforces disjoint epochs before BKL queries (`consoleCwd`, `takeKills`); `ServiceLifecycle.destroyed` gates main-thread continuations after `worker.shutdown()`.
- `listeners.clear()` in `exitAll` treats any later `addListener` as a returning UI even before prior `onStop`.
- `replace` preserves `restore` (saved `login`/`cwd` may be absent in the replacement distro); `startImport` backup clears `Tabs` on success.
- A kill between `Tabs.markRunning` and first `Tabs.save` pairs the new PID with the previous layout.
- Under `SLEEP`, a ready-store restart after `exitAll` leaves "Stopping services…" posted until `started()` because `wakeLock == null` short-circuits `updateWakeLock()`.
- Direct `onDestroy` calls `Tabs.clear` before `worker.shutdown()`, so an in-flight `saveTabs` can write an unmarked layout that the next `takeKilled` deletes.
- Direct `Settings.*` writes (`displayDirectTouch`, `displayScale`) bypass `TerminalService` setters and do not trigger `onSettingsChanged`.

## Confirmed bugs / technical debt

- `TerminalService.notification()` casts `sw.total.toInt()` and `sw.done.toInt()` for `Notification.Builder.setProgress`, which overflows if a future distro archive exceeds `Int.MAX_VALUE`.
- Single-slot `notice` overwrites any unconsumed prior notice (including `toast = true` backup notices) when multiple notices arrive while no UI is attached.
- `TerminalService.tierChangeTarget` calls `Settings.normalizeTier(requested, tier2Supported)` using the default `tier3Supported = true`, so a programmatic `setTier(3)` on a Tier 3-unsupported host currently triggers a redundant `restart()` before `Settings.setTier` clamps it back to `1` (`SettingsFragment` hides Tier 3 when `!Settings.isTier3Supported()`).

## Open questions

None.

## To verify

- On-device notification id 1 collapsed/expanded truncation on narrow screens for long startup errors, privacy redaction during download/backup, backup action ordering, and runtime locale changes.
- `RunPolicy.BUSY` wake-lock release/reacquisition across physical suspend, foreground bell/program haptics with system touch feedback toggled, and SAF `deleteDocument`/`OpenableColumns.SIZE` behavior with third-party providers.
