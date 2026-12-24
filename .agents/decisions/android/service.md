# Terminal service (android/service) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/service"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D6 were seeded by hand from the retired design
> doc §11.2 and the round records in `docs/rounds/`, so their sources cite rounds; later entries
> cite commits.

## Constraint index (compressed active decisions)

> Full text of D13: `git show ec9ad94b862479935821fbfad2affa7bbdba355e:.agents/decisions/android/service.md`

- **D13** — Preference writes use the androidx.core edit extension with asynchronous apply, as required by the lint build. (4c1a3ce)

> Full text of D10, D15, D16, D22, D30: `git show c4db5db249c93e2e122d88ef60153f67c94a1f62:.agents/decisions/android/service.md`

- **D10** — Every build honors the saved execution tier (default Tier 1), `setTier` persists changes and restarts the kernel, bug reports keep Tier numbers, and a Tier 0 preference saved by an earlier debug build applies in release builds (62a8c07; cf4f5e20; 20137e4c; d053be24; 39e55b4b)
- **D15** — Copied bug reports open with `Appine <version> (<code>, <build type>)`, while the `[appine]` in-tab tag before restore, kill and tmux notices stays lowercase and must change with `android/setup` D16 if ever capitalized (3f04bf5; 77d7f36)
- **D16** — Without a ready store, `startOrImport` (shared by `onCreate` and post-Exit-all restart) resumes `Rootfs.importing(this)` with the existing Alpine fallback on download/import failure, needing network again if a resumed Debian tarball left cache (237d663; 6560af6)
- **D22** — `cursor_style` and `cursor_blink` live in `settings` preferences; `setCursorStyle` and `setCursorBlink` update every live session under its lock on the main thread and notify listeners, while unstarted sessions store values until started (77d7f36)
- **D30** — `show_tab_list` defaults to true in `Settings` and notifies activity listeners through service setters, so direct `Settings` writes bypass listener notification (5c49c5a7; 39e55b4b)

> Full text of D1, D2, D6, D11, D12, D14, D18, D24, D29, D31: `git show 1ea0c1ef9d686d7126bec2029fc928d4f6fdfc6b:.agents/decisions/android/service.md`

- **D1** — `TerminalService` runs as a `specialUse` foreground service owning the kernel handle and every session across Activity recreation, and watches UI visibility to trim memory (D4) because Android 14+ omits `onTrimMemory` (rounds 07 (`07-m5`), 187 (`187-app-init`))
- **D2** — Closing the last tab only finishes the Activity while the 2 s poll stops the service when no sessions, UI or guest processes remain, running inittab shutdown on `exitAll`/poweroff/halt and clearing listeners immediately in `exitAll` so a fast shutdown cannot restart the kernel (round 187 (`187-app-init`); design doc §11.2)
- **D6** — Kill reports go to their controlling console tab as yellow lines (or to a notification when away, full-screen or tabless), while Appine bugs and failed OpenRC boot services always notify with copyable reports subject to D28 privacy checks; the unimplemented-paths field remains untested on devices (rounds 195 (`195-kill-reports`), 205 (`205-copy-bug-report`), 207 (`207-report-kernel-log`); 99b4216; f61072f3; d053be24; 39e55b4b)
- **D11** — `Settings` keeps `fill_wide` default-off and `volume_keys_switch_tabs` default-on (preserving saved true values) with service setters notifying listeners; `MainActivity` rereads `fill_wide` on start and volume behavior on each press, and writes bypassing the service skip listeners (0478dd5; 0553229 (read through `Settings`); 61df6915; 75123eef; 20137e4c; d053be24; 39e55b4b)
- **D12** — `TerminalService` orders types/state, creation/start, commands/binding, sessions/saving, reports/routes, memory/settings, replacement and shutdown while keeping Kotlin initializer order safe and running `started`/`startFailed` only after start's main-thread post clears `starting` and checks `exiting` (a546fea; 4de8aacd; e35f9f7c; 20137e4c; d053be24; 39e55b4b)
- **D14** — `markRunning` writes the pid so restored tabs explain kills via `getHistoricalProcessExitReasons` (seven reasons) and crashes/ANRs post notification 3 with a copyable report (retained evidence lives in D29); low-memory kills require `isLowMemoryKillReportSupported`, and low-memory/background/ANR paths and Chinese strings remain untested (a1f47cc; c7309c0c; d053be24; 39e55b4b)
- **D18** — The 2 s poll calls lock-free `Native.bklStall` directly on the main thread (never taking the BKL) to post notification 4 ("is stuck" then silently "was stuck" with total and kernel log if undismissed, with live seconds updates left open) (64a6107 (with kernel/process D38))
- **D24** — Shared builders create non-ongoing notifications, ICU formats failed-service lists, and changed locales rename channels and repost the ongoing notification while bug reports stay English and posted notifications keep their language; the locale-change path remains untested on devices (aed99afb; 20137e4c; d053be24; 39e55b4b)
- **D29** — `Diagnostics` retains own-PID logs and fault reports for the current and previous runs within 2 MiB and exports metadata, exit records and bounded traces independently of the kernel worker, isolating pending saves from the three-archive share cache; sudden death can lose final logcat lines and retained messages can contain names and paths (c7309c0c; d053be24; 39e55b4b)
- **D31** — The ongoing notification shows the current state title and running-policy body, except non-private startup failures show "Cannot start" with the error in both body layouts (privacy mode always shows privacy title and policy); exit/progress precedence and vendor layouts remain unverified on devices (c7e338a5, c97b00bf)

> Full text of D3, D7, D9, D17, D19, D21, D23, D25–D28 and D32–D34: `git show a60d888f88cb61b69b1d5dfa7fde25e9dd17328f:.agents/decisions/android/service.md`

- **D3** — Screen-off behavior persists `SLEEP`, `BUSY` (2 s guest CPU change poll with 30 s idle grace, protecting transitions/downloads and rejecting pre-reset samples), or `ALWAYS` independently of battery exemption (`android/terminal` D69), with real-device suspend and power savings unverified (round 191 (`191-keep-awake`); a3f7507e; 1e5de64e; 20137e4c; d053be24; 39e55b4b; 7a931d97)
- **D7** — `android/service` owns `TerminalService.kt`, `BrowserBridge.kt`, `Settings.kt`, and `Tabs.kt` (keeping ongoing notification id 1 disjoint from `android/reports` IDs and routing decisions) while `Notifications.kt` and `Diagnostics.kt` live in `android/reports` and pre-split report/diagnostic decisions stay here (12c4afa (bug list since updated by 89ad551, 3beb038, d9e1f0c, 6560af6); 0553229 (files, D23); 8e211142; 9015b244; c7309c0c, 8a17e4a9, 81f60bef; d053be24; 60790c14; 39e55b4b; e4d7bbe5)
- **D9** — Exit all, restart, and distro replacement serialize around `starting`/`transitioning` with the wake lock held, queuing mid-restart downloads in `pendingReplace`, guarding notification 1 through `updateNotification` against `destroyed`, counting kill notification ids from 100000, and requiring every path clearing `starting`/`transitioning` to check `exiting` (89ad551; 6560af6 (a switch's completion crashing a destroyed service, recorded in d9e1f0c))
- **D17** — Startup invokes `Rootfs.ensureContainersConfig` after `ensureNetworkConfig` (`android/setup` D18) via `Rootfs.prepareStart`, aborting fresh imports on store write errors while degrading quietly on existing stores under D37 (0eb9e19, 12ac97cf)
- **D19** — Foreground bells and OSC 9/777 invoke `onBell`, background bells (1/s per tab) and OSC 9/777 post per-tab `terminal` notifications (`200000 + id`), privacy-gated clipboard writes go through the service, and foreground clipboard reads go to `onClipboardRead` while unclaimed reads wait until expiry (d89b5fa (with android/terminal D36); 600700b (clipboard reads); f61072f3; d053be24; 2ff6f22c; 39e55b4b; a13a8b98, f3d226d5)
- **D21** — `notifyStatus` and `onCommandFinished` (>= 10 s background commands) share the per-tab notification (D19) using `statusNotified` for withdrawal, requiring other tab-notification paths to clear `statusNotified` first and depending on shell prompt integration (`android/setup` D20, `android/vt` D5–D7) (22c8ab0, 5256ae2; a7d8c9f5; a809c5a8; 7aa817af (prompt integration))
- **D23** — `Notifications` owns channels, non-ongoing ids, and report formatting while `Settings` wraps the `settings` preferences (`file_access` replacing `system_documents`, D27) and `TerminalService` retains routing decisions and effectful setters so direct `Settings` writes skip side effects (0553229; d0ddf170; d053be24; 39e55b4b)
- **D25** — Mirror selection passes its probe factory into rootfs preparation so completed measurements apply during import without mutating a live published store (a1367531; 20137e4c; d053be24; 39e55b4b, 568b6a48)
- **D26** — Each kernel owns a bounded authenticated loopback browser endpoint dispatching to the focused UI and closing on failure, detach, or destroy; isolated guest network namespaces cannot reach it and slow clients delay its serial worker (8e211142; d053be24; 39e55b4b)
- **D27** — `Settings.fileAccess` defaults false (ignoring `system_documents` and forced false under privacy mode), revoking provider grants and refreshing roots on disable and both before and after distro replacement (d0ddf170, f61072f3 (android/documents); d053be24; 39e55b4b, 6e9bd7a7)
- **D28** — Privacy mode redacts notification details, clears old detail notifications, guards guest clipboard access, and routes ordinary vs. private report copies through separate non-exported receivers/authentication activities with delivery-time lock checks (f61072f3; d053be24; 39e55b4b; c7e338a5, c97b00bf)
- **D32** — `Settings.gpu` defaults false with restart-gated `setGpu`, invokes `Rootfs.ensureGpuCommand` only when enabled, clears `gpuAvailable` on detach/destroy, and appends `, Vulkan GPU` to `Diagnostics.environment`; disabling leaves any existing `/usr/local/bin/appine-gpu` in the rootfs (9cafc90b, b605a0a3)
- **D33** — First-boot OpenRC setup publishes kernel handle, browser endpoint, and boot state atomically after setup, while existing-store upgrade failures surface the error and open a repair terminal so `inittab` runs once (keeping import-time errors fatal) (d0ff9a31, 7e85e8dc)
- **D34** — `TerminalService.startKernel` runs `Rootfs.ensureBashStartup` via `Rootfs.prepareStart` before `Native.start`, failing fresh imports on I/O errors while degrading quietly and retrying obstructed paths on existing stores under D37 (9f3e93ed, 12ac97cf)

## Active (full detail)

### D4: Hidden and pressured sessions trim memory and background images
- **What**: After 60 seconds without the UI, trim kernel memory and compress scrollback on the worker, and trim noncurrent Kitty images on pressure or after the background-tab grace period.
- **Why**: A grace period avoids unnecessary retranslations and image loss during a brief switch while still reclaiming memory on Android versions that omit pressure callbacks.
- **Tradeoffs**: The two most recently left tabs keep their images for up to 60 seconds and older tabs can be reduced immediately to 4 MiB per screen.
- **Watch out**: Clear current when a tab closes and keep periodic re-trims cheap when storage is already below the limit.
- **Source**: round 37 (`37-trim-memory`); 3f45ad0, c1a37da, 19e8be6f

### D5: After a kill, tabs come back on their saved screens without their processes
- **What**: A `running` marker detects an abnormal end; each running tab's login (an "auto" tab as the account `Rootfs.loginAccount` resolves at session start under D46, kept in `VtSession.resolvedLogin`), foreground cwd, plain-text scrollback (last 256 K, in transcripts named by their content) and, when its terminal changed, a deflated libghostty-vt snapshot (`s-*.snap`, named by content, android/terminal D44) are saved on the worker every minute, when the UI hides, on memory pressure and after tabs open, close or end, with `VtNative.version` in the index; on restart each tab gets a new shell in its directory below its restored screen (the snapshot, read at the tab's first show, else the transcript) and a notice, snapshots from another version are dropped, and saved tabs are kept until a killed run's tabs have been restored; a `name` key in an index from an earlier version is ignored. Tab layout saves compare the complete serialized layout, eliminating hash collisions.
- **Why**: v1 restores the layout, directories and screens but not programs, and says so; plain transcripts lost colours, images and layout; kills mostly happen in the background, hence the save on hide; unchanged files are not rewritten so the minute timer does not wear the flash; an "auto" tab resolved again at restore could become another user after accounts changed.
- **Tradeoffs**: Programs are not restored; each save may write both a transcript and a snapshot; a libghostty-vt upgrade sends tabs back to their transcripts once; tabs never shown since the restore keep their old files; names saved by earlier versions are lost at the next restore.
- **Watch out**: Old indexes load only because fields are looked up by name and extra keys are skipped, and no test reads such an index; an index naming a snapshot deleted by other means falls back to the transcript silently (logged); the Tabs lock protects the last serialized layout.
- **Source**: round 194 (`194-restore-tabs`); design doc §11.2; 2af55e2, 89ad551; 7c35183; 3beb038; 600700b; 807e9ba1; 20137e4c; d053be24; 39e55b4b, 6f2776f3, 6560af61, 0dbe5b03

### D8: The service holds `VtSession`s and releases them before the kernel stops
- **What**: `sessions`, `unshown`, `focus` and `current` are `VtSession`s; saving reads each session's console and login on the worker (no separate pty map); `removeSession`, `detach` and `onDestroy` release sessions (hang up and free the emulator) before the kernel is shut down or stopped; title changes and ends arrive through `VtSession.Events` as `onSessionsChanged`; `releaseSessions` centralizes detach/onDestroy release, notification removal and clearing `sessions` and `unshown`. ConsoleTracker drains kill reports on close and matches reused console numbers to session ownership epochs under a tracker-before-BKL lock order.
- **Why**: The service held Termux `TerminalSession`s directly with a separate session → `ConsolePty` map, so the libghostty-vt terminal could not be one of its tabs (android/terminal D8).
- **Tradeoffs**: Listeners get no per-text-change callback; tabs redraw their view directly, and closing a console drains pending kills.
- **Watch out**: `ConsolePty.console` keeps its number after close, so routing must check the ownership epoch; ended tabs keeping the service alive, saved tabs lost or paired with other tabs' transcripts and colliding kill notification ids were fixed in 89ad551 (D9).
- **Source**: 6ffb912; 89ad551; 6560af6 (reports to ended tabs, recorded in d9e1f0c); e35f9f7c, 6f2776f3, 807e9ba1

### D20: Each machine polls its own login rules and document roots

- **What**: Capture rule state per machine, queue rule refresh on the service worker, wait for process exit separately, and poll the auto-root watcher with changed directories.
- **Why**: Directory notifications alone miss in-place account edits and obsolete machines can outlive queued work.
- **Tradeoffs**: The worker and exit waiter have separate lifetimes.
- **Watch out**: Detach and destroy must clear the watcher.
- **Source**: d03c9b6, d5b808e8, ae1e05e0

### D35: Clipboard reads wait for the owning session to reach the foreground

- **What**: Offer a foreground session's read to listeners until one claims it and let the session retain unclaimed reads until expiry.
- **Why**: A background tab can ask before the user returns.
- **Tradeoffs**: The guest may wait for an answer.
- **Watch out**: Removing a session must release its timer and requests.
- **Source**: d10f2973, f3d226d5, ab417943

### D36: Abandon only the failed distro's tarball during fallback

- **What**: Delete the abandoned distro cache when initial store preparation fails and the service falls back to Alpine.
- **Why**: A failed download can occupy storage after fallback.
- **Tradeoffs**: A retry of the abandoned distro may download again.
- **Watch out**: Normal termination and retry paths must preserve their tarballs.
- **Source**: 9b179de1

### D37: Existing-store per-start configuration failures degrade quietly while fresh imports fail fast

- **What**: `TerminalService.startKernel` uses `prepareStartBridge` (with an immutable `val bridge` and nullable `StartedKernel.browser`) to run `Rootfs.prepareStart`, aborting and closing `BrowserBridge` on fresh-import I/O errors while quietly logging and recording (`Log.w` and `Diagnostics.record`) skipped steps on existing stores and closing `BrowserBridge` if opening it or writing `/etc/appine/browser` fails before calling `Native.start`.
- **Why**: Existing stores need the same repair-terminal guarantee as OpenRC setup without leaking an unconfigured `BrowserBridge` or nagging users who intentionally customized guest paths.
- **Tradeoffs**: Users whose `/etc/appine/browser` write failed see browser-launch errors in guest tools rather than a startup dialog and must inspect diagnostic logs.
- **Watch out**: Non-`IOException` errors still close `BrowserBridge` and abort startup, and `Native.start` remains the fatal integrity check for a corrupt or unopenable store.
- **Source**: 12ac97cf, f7d164db

### D38: `ServiceLifecycle` centralizes main-thread lifecycle flags and post-destroy guards

- **What**: `internal class ServiceLifecycle` (with top-level `StartedKernel` accepting `Closeable?`) owns lifecycle flags, `wantsWakeLock` (always `false` after `destroyed`), and `completeStart`/`completeTransition`/`finishExit`/`completeExit`, guarding `start`, `replace`, `restart`, `exitAll`, and late import progress against `destroyed` with JUnit 4 regression tests.
- **Why**: `replace()` and `restart()` main-thread continuations lacked `destroyed` guards, risking wake-lock leaks via `start()` or uncaught `RejectedExecutionException` on the shut-down worker after `onDestroy()`.
- **Tradeoffs**: Adds a small helper class and callback indirection in `TerminalService.kt` compared to inline early returns.
- **Watch out**: Future lifecycle callbacks added to `TerminalService` must route through `ServiceLifecycle` or check `lifecycle.destroyed` to avoid reintroducing post-destroy wake-lock or executor bugs.
- **Source**: 0160070e

### D39: `startKernel` skips `ensureOpenRc` when `prepareStart` confirms OpenRC is already done

- **What**: `TerminalService.startKernel` captures `StartPreparation.openRcDone` from `Rootfs.prepareStart` and skips calling `Rootfs.ensureOpenRc` when true while preserving `browserReady` handling and falling back to `ensureOpenRc` whenever the marker is absent or obstructed.
- **Why**: Calling `Rootfs.ensureOpenRc` right after `Native.start` opened a second concurrent store connection on every normal Alpine cold start solely to check `/var/lib/appine/openrc-setup-done`.
- **Tradeoffs**: Couples `startKernel`'s OpenRC fast-skip to `prepareStart`'s precheck immediately before `Native.start`.
- **Watch out**: Relies on nothing deleting `/var/lib/appine/openrc-setup-done` between `prepareStart` and `Native.start`.
- **Source**: 641769ab

### D40: `saveTabs` runs on the worker, defers during active output, and foreground trims spare the visible tab

- **What**: `saveTabs()` captures live sessions and unshown restored records on main and reads transcripts, cwds and snapshots on `worker`, `PeriodicSaveGate` defers minute `periodicSave` by 5 s up to 30 s while a visible tab had output within 1 s, and `onTrimMemory()` enqueues `saveTabs()` before `trimMemory(includeCurrent = false)` so foreground trims exclude `current.tab` from synchronous `compressAll()` while hidden trims compress all tabs.
- **Why**: Main-thread transcript decompression, undelayed minute snapshots, and foreground `compressAll()` could stall active scrolling output under `Tab.term` or re-inflate pages queued for compression.
- **Tradeoffs**: A process kill during a 5–30 s output burst deferral or backed-up worker queue can lose up to 30 s of additional scrollback, and foreground memory pressure relies on incremental `vt-compress` for the visible tab.
- **Watch out**: Serialization latency on the service worker stays shared across save and trim operations, and Android 13 and earlier foreground pressure depends on incremental `vt-compress` reclaiming cold pages touched by `saveTabs()`.
- **Source**: 2f321b12, 870c9810

### D41: Port mappings and the phone’s LAN address are queried together

- **What**: On demand, read port mappings on the serial worker, resolve a Wi-Fi or Ethernet address for nonempty results, and deliver both on main after checking the machine handle.
- **Why**: The dialog needs current bindings without blocking the UI or showing ports from a replaced kernel.
- **Tradeoffs**: The query waits behind other worker tasks and adds an address lookup when bindings exist.
- **Watch out**: A network change can make the displayed address stale while the dialog is open.
- **Source**: 46f3f5e5, 09abc97f

### D42: The service applies the terminal theme to every session

- **What**: Use shared, JVM-tested `Settings` helpers for system, dark and light themes, apply the result at session creation and on preference or configuration changes, and skip redundant selections.
- **Why**: Sessions outlive the activity, and choosing the same theme again should avoid preference writes and listener notifications.
- **Tradeoffs**: Background tabs also receive theme changes, and four internal helpers centralize normalization, night overrides, light-mode resolution and activity recreation.
- **Watch out**: Direct preference writes bypass the service setter and its live updates.
- **Source**: 4976b6f2, 3ddcc3bb

### D43: Default English keyboard preference is persisted in `Settings` and broadcast by the service

- **What**: Store `english_keyboard` (default `false`) in `Settings` and expose `englishKeyboard` and `setEnglishKeyboard` on `TerminalService` calling `settingsChanged()`, matching `fillWide` and `showTabList`.
- **Why**: Centralizing terminal preferences in `Settings` and broadcasting through `TerminalService` lets active activities apply changes immediately without a second store.
- **Tradeoffs**: Adds another boolean entry to the `settings` shared preferences file and service API surface.
- **Watch out**: Direct writes to `Settings.setEnglishKeyboard` bypassing `TerminalService` skip `settingsChanged()`.
- **Source**: 30970360

### D44: Backups run on `appine-backup` with wake lock, 0–99% streaming progress, finalizing phase, and leftmost Cancel

- **What**: `TerminalService` owns `BackupJob`/`BackupKind` (`canExport`/`canImport`/`startExport`/`startImport`/`cancelBackup`) on `appine-backup` with `ServiceLifecycle.wantsWakeLock(..., backup)` across all `RunPolicy` values, puts `ACTION_CANCEL_BACKUP` ahead of Exit all on ongoing notification id 1 while `canCancel`, caps streaming progress at 99% before entering a non-cancellable `backup_finalizing` phase, shows `restarting` before `startOrImport()`, attempts `DocumentsContract.deleteDocument` on export cancel/failure, and clears login/tabs and revokes document grants on import success.
- **Why**: Backups require stopping the guest cleanly, staying awake with screen off, showing truthful progress and safe cancellation order on notification id 1, and automatically restarting the guest afterward.
- **Tradeoffs**: All guest sessions and services stop during both export and import, `PARTIAL_WAKE_LOCK` stays held even under `RunPolicy.SLEEP`, Exit all temporarily shifts to slot 1 while a backup is cancellable, and Cancel hides once uninterruptible post-stream validation/sync/swap begins.
- **Watch out**: Cloud or third-party SAF providers may ignore `DocumentsContract.deleteDocument` or omit `OpenableColumns.SIZE`, and notification action ordering and truncation on narrow screens, Privacy mode, and non-English/Chinese locales still need device verification.
- **Source**: 7c8c57c9, 0e8b2b24

### D45: Pending service notices carry a toast presentation flag

- **What**: Wrap pending service messages in `TerminalService.Notice(text, toast = false)` delivered via `tell`/`takeNotice`, passing `toast = true` only for `finishBackup` while keeping dialogs for distro-switch and setup failures.
- **Why**: Backup outcomes should appear as non-blocking toasts without giving up single-slot deferred delivery across backgrounding or privacy lock.
- **Tradeoffs**: Toast and dialog notices share one pending slot, so a newer notice arriving while the UI is detached overwrites an unconsumed earlier one.
- **Watch out**: Future callers of `tell(..., toast = true)` share these single-slot deferral semantics and cannot rely on queuing multiple toasts while backgrounded.
- **Source**: 8ec2095f

### D46: The 2 s poll batches JNI calls, gates directory tracking, and rechecks live state on the worker

- **What**: `TerminalService.poll` batches kernel queries into `Native.poll` under `ConsoleTracker.withEpoch` guarded by `pollInFlight`, disables `changed_dirs` tracking when file access is off or privacy is active, deduplicates `loginRuleInputs`, rechecks `activeTabHandle`/`uiVisible` before trimming or compressing and verifies ownership via `ConsoleTracker.queryIfOwned` in `saveTabs`, resolves `auto` login on session start, and routes `Rootfs.reset` failures in `replace()` to `startFailed()`.
- **Why**: Per-field 2 s JNI calls took 7–8 BKL acquisitions per tick, unconditional `changed_dirs` tracking ran with file access off, and worker-vs-main races affected trimming, `saveTabs` cwd lookups, `auto` login persistence, and `replace()` reset errors.
- **Tradeoffs**: Couples `TerminalService.poll` closely to the `Native.PollBatch` payload structure.
- **Watch out**: Keep `Native.PollBatch` object-array slot indices synchronized between `Native.kt` and `hosts/android/src/lib.rs`.
- **Source**: 0dbe5b03

### D47: The service owns opt-in Wayland display settings, lifecycle state, and listener dispatch

- **What**: Persist default-off `Settings.gui` (restart-gated, passed to `Native.start` and `Rootfs.prepareStart` for `/usr/local/bin/appine-x11`), `display_direct_touch` (written directly by `DisplayActivity` without `onSettingsChanged`), and `display_scale`/`DISPLAY_SCALE_OPTIONS`/`normalizeDisplayScale`, while `TerminalService` tracks `guiAvailable`, `displayWindowCount`, `displayActiveWindowId`, and `displayImeActive`, registers `Native.displaySetListener` on kernel publish (cleared on detach/destroy), and forwards window, frame, IME, and guest-clipboard callbacks on the main thread.
- **Why**: Keeping compositor lifetime and state in `TerminalService` preserves Wayland clients across activity switches, rotations, and backgrounding while isolating GUI features behind an opt-in restart-gated setting and reusing `TerminalService.Listener`.
- **Tradeoffs**: Toggling `gui` restarts the kernel and ends active sessions, turning `gui` off leaves any previously installed `/usr/local/bin/appine-x11` in the rootfs, and direct `display_direct_touch` writes skip `onSettingsChanged` broadcasts.
- **Watch out**: Keep main-thread `DisplayListener` posts guarded by live `machine == m` checks across detach or restart, and route `display_direct_touch` through a service setter if settings outside `DisplayActivity` ever expose it.
- **Source**: de5bb148, 9de424ff, 23a6ba8d

### D48: Oversized service map sections are refreshed and condensed in place rather than splitting helper files

- **What**: Full-refresh and trim `.agents/maps/android/service.md` in place against current source (from 38,801 B to 19,712 B / 42.8%, 15 claims verified, 2 confirmed bugs and 2 external residuals recorded) rather than splitting out `BrowserBridge`, `LanAddresses`, `Tabs`, or `Settings`.
- **Why**: `android/service.md` reached 84.2% of one read with 51.7% byte drift across backup and Wayland display changes while 49 of 52 non-sweeping commits concentrated in `TerminalService.kt`.
- **Tradeoffs**: Replaces verbose prose with concise contract statements while preserving all lifecycle and dispatch invariants.
- **Watch out**: Two confirmed bugs remain unfixed in `android/service`, and `TerminalService.kt` growth should be watched if more subsystems attach to the service.
- **Source**: f4140be4

### D49: `GPU dma-buf` is persisted in `Settings` and gated on `Vulkan GPU` through `TerminalService`

- **What**: Persist default-off `KEY_GPU_DMABUF` (`gpu_dmabuf`) in `Settings`, expose `TerminalService.{gpuDmabuf, setGpuDmabuf}` restarting the kernel on change only while `gpu` is enabled (otherwise notifying listeners), and pass `gpu && gpuDmabuf` through `startKernel` aligned to `Native.start`'s `(gpu, gui, dmabuf)` order with named arguments.
- **Why**: The dma-buf emulation toggle needs shared preference persistence, clean restart handling matching `tier`, `gpu`, and `gui`, and unambiguous boolean argument order between `startKernel` and `Native.start`.
- **Tradeoffs**: Disabling `Vulkan GPU` retains the stored `gpu_dmabuf` preference rather than clearing it so re-enabling `Vulkan GPU` restores the prior choice.
- **Watch out**: Toggling `gpu_dmabuf` while `Vulkan GPU` is enabled shares the same kernel restart lifecycle and session teardown as `setGpu` and `setGui`.
- **Source**: 9a7d20f6, 9c63d02b

## Superseded

- ~~A `Session` interface in the service, with `createSession` building a `TermuxSession` or a `VtSession` by `VtNative.available` (6ffb912)~~ → narrowed to `VtSession` only by android/terminal **D8** in b38d29c (2026-11-04)
- ~~A tab's name among D5's saved fields, saved again after each rename (2af55e2, 89ad551)~~ → dropped from **D5** in 7c35183 (2026-11-05), with renaming gone from the terminal
- ~~The trim releases only the kernel's caches (D4, round 37)~~ → replaced by **D4** in 3f45ad0 (2026-11-10)
- ~~Restored tabs show their old scrollback as plain text, losing colours (D5's tradeoff, round 194)~~ → replaced by **D5** in 600700b (2026-11-10, no SUPERSEDES declared)
- ~~Settings read across modules through the static `TerminalService.fillWide(context)`, `login()` and `showSystemDocuments()` (D11, 0478dd5)~~ → replaced by **D23** in 0553229 (2026-11-12)
- ~~D3’s boolean keep-awake preference and notification toggle~~ → replaced by **D3** in 1e5de64e (2026-11-13)
- ~~D10’s release-only Tier 1 enforcement~~ → replaced by **D10** in cf4f5e20 (2026-11-13)
- ~~D11’s default-on fill_wide preference~~ → replaced by **D11** in 75123eef (2026-11-13)
- ~~D12’s former ordering of settings followed directly by exit and stop paths~~ → replaced by **D12** in 4de8aacd (2026-11-13)
- ~~D23 system_documents getter/setter contract from 0553229~~ → replaced by **D23 and D27** in d0ddf170 (2026-11-14)
- ~~D19 dropping foreground OSC 9/777 requests~~ → replaced by **D19** in 2ff6f22c (2026-11-15; background routing remains unchanged)
- ~~No exemption request anywhere in the app under D3~~ → narrowed by **android/terminal D69** in 7a931d97 (2026-11-16, implicit cross-module change).
- ~~The generic privacy body under D28~~ → replaced by **D28 and D31** in c7e338a5 (2026-11-17).
- ~~Always showing the policy body for a non-private startup failure in c7e338a5~~ → replaced by **D31** in c97b00bf (2026-11-17, recovered headingless block).
- ~~Unconditionally calling `Rootfs.ensureGpuCommand` during every per-start guest setup in 9cafc90b~~ → narrowed by **D32** in b605a0a3 (2026-11-21, implicit refinement).
- ~~D7 combined ownership of TerminalService, Notifications.kt and Diagnostics.kt (12c4afa, 0553229, c7309c0c)~~ → replaced by **D7** and android/reports **D1** in e4d7bbe5 (2026-11-22).
- ~~Matching saved layouts by 32-bit hash and assigning a reused console number to the open or most recently ended tab~~ → replaced by **D5** and **D8** in 6f2776f3 (2026-11-23)
- ~~Using one directory-change list as the sole input to login-rule and document refresh~~ → replaced by **D20** in d5b808e8 (2026-11-24)
- ~~Starting a post-import mirror thread and joining it on replacement~~ → replaced by **D25** in 568b6a48 (2026-11-24)
- ~~Reducing background Kitty image storage only under memory pressure~~ → replaced by **D4** in 19e8be6f (2026-11-25)
- ~~Fail startup on per-start container or bash-startup store write errors (D17 in 0eb9e19, D34 in 9f3e93ed)~~ → replaced by **D37** in 12ac97cf (2026-11-26)
- ~~Unconditional foreground `compressAll()` on `onTrimMemory` and undelayed minute `periodicSave` (D40 in 2f321b12)~~ → replaced by **D40** in 870c9810 (2026-12-05)
- ~~Reporting 0–100% streaming progress without a finalizing phase and placing `ACTION_CANCEL_BACKUP` after Exit all on ongoing notification id 1 (7c8c57c9)~~ → replaced by **D44** in 0e8b2b24 (2026-12-09, implicit refinement)
- ~~Per-field 2 s JNI polling without `pollInFlight`, unconditional `changed_dirs` tracking, and resolving `"auto"` tab login at first save (D5 in part)~~ → replaced by **D5** and **D46** in 0dbe5b03 (2026-12-12, implicit refinement)
