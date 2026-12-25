# android/tests Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/tests.md` for the paired decision history (pre-split decisions D5, D8, and the test portions of D9, D12–D14, D16, D19 and D23–D32 remain in `.agents/decisions/android/native.md`).
>
> Verified: 2026-12-17 (full refresh: 16 claims independently verified — 14 confirmed, 2 partial patched, 0 refuted)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: added `NativeExecTest` instrumentation suite (18 classes, 160 tests))

## Responsibilities

`android/tests` owns Android instrumentation tests under `android/app/src/androidTest/java/io/github/mthli/appine/` (18 classes, 160 `@Test` cases): kernel/JNI bridge, Tier 3 native execution, guest setup and mirrors, backups, GPU Vulkan/Venus, ALSA/AAudio, Wayland/Xwayland GUI display and input, terminal input/resizing/shell integration, `DocumentsProvider`, privacy, diagnostics, run policy, and offline license reader checks.

Outside the module: runtime implementations belong to their `android/*` and `kernel/*` maps; Gradle test runner, debug variant (`test-hooks`), manifest, and debug network-security config belong to `android/build`; pure-JVM unit tests under `android/app/src/test/` (12 classes: `BackgroundImageTrimTest`, `BackupUnitTest`, `ClipboardReadsTest`, `DisplayInputUnitTest`, `GpuDmabufSettingsTest`, `PeriodicSaveGateTest`, `SearchExtraKeysTest`, `StartConfigTest`, `TerminalServiceLifecycleTest`, `TerminalThemeTest`, `TierSettingsTest`, `VtRendererTest`) sit alongside their runtime modules.

## Key types

- Kernel, native execution, setup, mirrors, Files provider, and fault containment: `MachineTest` (52 cases; real app store/prefs for most cases, isolated cache stores for 18 cases), `NativeExecTest` (1 case; isolated cache store verifying Tier 3 uncompressed APK `/system/bin/linker64` launch).
- Backups, GPU, Audio, and Wayland Display: `BackupTest` (5 cases), `GpuTest` (4 cases), `AudioTest` (3 cases), `DisplayTest` (12 cases; 2 isolated-store cases and 10 live `TerminalService`/app-store cases).
- Terminal sessions, input, rendering, and shell integration: `TerminalInputTest` (27 cases), `TerminalResizeTest` (8 cases), `VtShellIntegrationTest` (5 cases), `ShellTitleTest` (2 cases), `TabListTest` (3 cases), `SearchExtraKeysInstrumentedTest` (2 cases).
- App features and security: `BrowserTest` (5 cases), `TerminalFilesTest` (10 cases), `DiagnosticsTest` (6 cases), `PrivacyTest` (7 cases), `RunPolicyTest` (6 cases), `LicenseTest` (2 cases).

## Public entry points

- From `android/`: `./gradlew connectedDebugAndroidTest` (runs all 18 `@RunWith(AndroidJUnit4::class)` classes against the debug APK).
- Runner arguments (`-Pandroid.testInstrumentationRunnerArguments.<key>=<value>`):
  - `network=true`: enables `MachineTest.downloadedDistributionsRun`, `MachineTest.debianImportsBothSourcesWithTheSelectedMirror` (~50 MB Debian download), `BrowserTest.tmuxAndScreenSurviveReattachAndNesting`, `AudioTest.alpineAlsaPlaybackMixerConcurrentAndKill`, `AudioTest.alpinePulseAudioAlsaSinkPlayback`, and the 9 network-gated `DisplayTest` cases (`alpineWestonSimpleShmAndFootRenderPixels`, `alpineFootInputImeExtraKeysAndTouchpad`, `alpineClipboardSwitcherScaleAndPrivacy`, `alpineAppineX11RootfulXwayland`, plus the `guiHeavy`/`guiDebian` tests below).
  - `guiHeavy=true`: alongside `network=true`, enables 4 heavy desktop `DisplayTest` cases (`alpineGtk3AndGtk4AppsPopupsImeClipboard`, `alpineMpvVideoAndAlsaAudio`, `alpineXwaylandDesktopAndX11Apps`, `alpineFirefoxWayland`).
  - `guestProxy=<url>`: optional proxy URL exported as `http_proxy`/`https_proxy`/`HTTP_PROXY`/`HTTPS_PROXY` inside `DisplayTest.runGuest` for faster package installs.
  - `guiDebian=true`: alongside `network=true`, enables `DisplayTest.debianFootAndWestonRenderPixels` (switches the real app store to Debian 13 and verifies `foot` rendering).
  - `saveScreenshots=true`: saves `PixelCopy` PNGs from `DisplayTest` into `getExternalFilesDir(null)` (falling back to `cacheDir`).
  - `screenshots=true`: saves `cacheDir/paste-preview.png` in `TerminalInputTest.removingTrailingNewlinesPreservesOtherWhitespaceAndDoesNotReplay`.
  - `gpuDistro=alpine|debian`: enables `GpuTest.distributionVenus` (requires `cacheDir/venus-<distro>.tgz`).
  - `gpuUnsupported=true`: enables `GpuTest.unsupportedDriver`.

## Data flow / lifecycle

### Kernel, setup, mirrors, and Files provider (`MachineTest`)

- `@Before` prepares the real store (`Rootfs.prepare(context, ALPINE)` + `Rootfs.updateProfile(context)`); `start(tier)` passes `gpu = false` and records handles stopped in `@After`. Mutations to the shared store, accounts, or `settings` prefs are restored in `finally`; 18 cases use isolated cache stores.
- Kernel & JNI: `busyboxRunsUnderBothTiers` (both tiers, guest page size 4096), `guestCpuTimeTracksRunningAndExitedThreads` (both tiers, exited/pooled threads, idle stability, `-1` after stop), `bootsAndShutsDownByInittab` (`failedServices`, `poweroff`/`takePower`, `< 10 s` shutdown, loopback `interfaces`), `prefersOsclockOverHwclock` (skips if OpenRC exists; console `-1` spawn), `interactiveShellTakesInputAndControlC`, `consolesRunConcurrently`, `consoleCwdFollowsTheForegroundShell`, `trimMemoryKeepsTheMachineWorking`, `callsAfterStopAreHarmless`.
- Fault containment & crashes: `bugsKillOnlyTheGuestProcess` (both tiers; static aarch64 ELFs calling `0xa991` for engine fault, kernel panic, and host-call panic; checks ART GC and `StackOverflowError`), `killsAreReportedToTheApp` (bug kmsg fields + cgroup `memory.max` 16 MiB OOM), `guestCrashesReachTheKernelLog` (`debug.exception-trace == 1` + `udf #0` `SIGILL`). Both hook cases call `Os.setenv("APPINE_TEST_HOOKS", "1", true)` without unsetting it.
- Networking: `routesComeFromLinkProperties` (requires active network with IPv4 default gateway), `lowPortsTheHostRefusesMoveToHighPorts` (79 -> 10079, `takeListens`, dmesg), `lowPortsTheHostAllowsAreBoundAsTheyAre` (gated on binding port 22).
- Login, bundles, & OpenRC: `loginShellComesFromPasswd`, `profileMarksPrompts` (ash marks, physical prompt vs logical title with control/backslash/symlink dirs, `~/.profile` + nested ash), `bashRecallsHistoryAfterForcedStop` (`SIGKILL` + restart + Up), `newSystemsLogInWithBash` (offline bash install, `/bin/sh` fallback, bash/nested-sh marks, `adduser` `/etc/skel` ownership, non-interactive `bash -lc`), `existingAlpineStoresSeedBashStartupFilesOnce`, `degradedPerStartConfigAllowsExistingStoreToBoot` (fresh-import abort vs existing-store degradation via `prepareStartBridge`, symlink obstructions, bridge closure, `openRcDone == false`, obstructed `bash-startup-done`), `newSystemsInstallProcpsOffline`, `newSystemsInstallBubblewrapOffline`, four OpenRC cases (`newSystemsBootOpenRcBeforeLogin`, `existingAlpineInstallsMissingOpenRcOnce`, `interruptedOpenRcSetupKeepsTheUpgradeRecoverable`, `existingAlpineKeepsInstalledOpenRc`), `loginStartsInTheSavedDirectory`, `loginAccountsAndDoas`, `loginsInstallOneAtATime`, `rulesFollowAPasswordSetLater` (`LoginRules.poll`, in-place shadow/group edits, retry), `loginProtectsSetupFromCtrlCAndRestoresItForInstallAndShell`, `deleteTarballRemovesOnlyAbandonedDistroCache`.
- Downloads, mirrors, & tabs: `downloadsAreVerified`, `downloadsResumeWhereTheyBrokeOff`, `downloadsHandleResumesWithNothingToGet`, `downloadsCanBeCancelled`, `mirrorSelectionEndsBeforeTheGuestCanEditSources`, `mirrorSelectionFallsBackToOfficialSources`, `manualMirrorSelectionChecksTheLiveConfiguration`, `downloadedDistributionsRun` (`network=true`), `debianImportsBothSourcesWithTheSelectedMirror` (`network=true`), `tabsComeBackOnlyAfterAKill` (`/Aa` vs `/BB` hash collision, snapshots, vt mismatch).
- `NativeExecTest` (1 case, isolated cache store): asserts no extracted `.so` files exist under `nativeLibraryDir` (`useLegacyPackaging = false`), starts `Native.start(store, 3, false)`, and verifies direct `Machine::spawn`, `APPINE_NATIVE_EXEC=1`/`APPINE_NATIVE_FAST_SVC=0`/`APPINE_NATIVE_EXEC=0`/`auto` selection (lightweight `busybox` in DBT vs `/tmp/tac` native), `/proc/self/maps` 16 GiB `ET_DYN` base + guest labels without leaking helper/linker64/APK/sigreturn stub, native `fork`+`wait`+PPID, host-matching `AT_PAGESZ` vs DBT 4 KiB, `awk` heap/mmap stress, and Tier 1 staying in DBT even with `APPINE_NATIVE_EXEC=1`.
- Files provider & browse JNI: `documentsShowTheHomeDirectory` (default-off + legacy `system_documents` ignored, MIME, canonical `%XX` & `%2E`/`%2F` tree-grant rejection, search, read-only outside home, privacy override), `documentsWithoutAHomeDirectory`, `documentsWriteInTheHomeDirectory`, `documentsRevokeAccess`, `documentsGrantsBelowADirectory`, `documentsChangesReachTheKernelAndBack` (`inotifyd` + `takeChangedDirs`/`dirsChanged`), `documentsRefreshRootsWhenAutoLoginPasswdChanges` (`AutoRootsWatcher`), `browseJniErrorsMapByErrno`, `browseListHandlesLargeDirectoriesWithoutLocalRefLeaks` (1,200 entries).

### Backups, GPU, Audio, and Wayland Display (`BackupTest`, `GpuTest`, `AudioTest`, `DisplayTest`)

- `BackupTest` (5 cases): `exportAndImportRoundTripSwapsStorePreservesExclusionsAndRunsGuest` (atomic swap, `/tmp/*` & `/etc/appine/browser` exclusions, `Rootfs.generation++`, guest boot), `failedOrCancelledImportLeavesExistingStoreIntact` (corrupt gzip, x86_64 ELF `WRONG_ARCHITECTURE`, `UNSUPPORTED_DISTRO`, `Cancelled`), `privacyBackupAuthorizationIsIsolatedFromLogsAndRejectsLockedCallbacks` (`EXPORT_LOGS` vs `EXPORT_BACKUP` isolation and locked/stale callbacks), `serviceExportImportLifecycleShutsDownRestartsAndResetsLoginOnImport` (live `TerminalService`, `Notice.toast`, `Settings.login` reset to `auto` on valid import only, `SettingsActivity` backup rows), and `exportHoldsStoreWriteLockAgainstDocumentsProviderReads`.
- `GpuTest` (4 cases, `android/gpu`): `disabledByDefault`, `unsupportedDriver` (`gpuUnsupported=true`), `distributionVenus` (`gpuDistro=alpine|debian`, staged `venus-<distro>.tgz`: `ensureGpuCommand`, Venus+llvmpipe discovery, Venus-only `appine-gpu /tmp/compute`, kill-in-flight + survivor, restart, `reclaimed()` checking zero `vkr-shmem` maps and `venus-retire`/`venus-allocate` threads), `toggleRestartsKernel` (real `SettingsActivity` + `TerminalService`).
- `AudioTest` (3 cases; isolated Alpine stores): `audioDevicesAndCleanShutdown` (offline `/dev/snd/*` incl. `pcmC0D0c`, `/proc/asound/*`, `/sys/class/sound/*`, `/sys/dev/char/116:*`, and `MicrophonePermission`-matched `pcmC0D0c` open check as `nobody`, zero BKL stalls, zero `audio-reconnect` thread leaks), `alpineAlsaPlaybackMixerConcurrentAndKill` (`network=true`, UID 1000 `listener`: `aplay`, `arecord -l`, `amixer` with Android `STREAM_MUSIC` untouched, `speaker-test`, `sox`, concurrent 2-stream mixing, `SIGKILL` slot recovery, `ffmpeg`, stop/restart), and `alpinePulseAudioAlsaSinkPlayback` (`network=true`, `pulseaudio` + `pactl` + `paplay`).
- `DisplayTest` (12 cases; 2 isolated Alpine + 10 live `TerminalService`): `disabledByDefault`, `lazyThreadLifecycleAndProfileEnv` (`appine-wayland` active with lazy zero `appine-gles`, `/run/appine/wayland-0`, `/usr/local/bin/appine-x11`, `profile.sh`, UID 1000 `/run/user/1000`), `toggleRestartsKernel` (real `SettingsActivity` + `TerminalService`), `alpineWestonSimpleShmAndFootRenderPixels` (`network=true`, `PixelCopy` animation/colors, auto-open/close, Terminal<->GUI switch), `alpineFootInputImeExtraKeysAndTouchpad` (`network=true`, hardware keys, `zwp_text_input_v3` Chinese preedit/commit + Backspace, GUI Extra Keys, 1/2/3-finger touchpad + 2-finger scroll, mouse wheel, Direct Touch), `alpineClipboardSwitcherScaleAndPrivacy` (`network=true`, bidirectional UTF-8 clipboard, 100%->200% scale picker, window switcher/closer + `SIGKILL`, Privacy `FLAG_SECURE`/`setSecure`/paused GLES/blocked clipboard), `alpineAppineX11RootfulXwayland` (`network=true`, `appine-x11`, `xsetroot`, dynamic `xrandr` resize), `alpineGtk3AndGtk4AppsPopupsImeClipboard` (`network=true` + `guiHeavy=true`, GTK3 `mousepad` IME/`xdg_popup`/`Ctrl+S`/clipboard + GTK4 `gtk4-demo`), `alpineMpvVideoAndAlsaAudio` (`network=true` + `guiHeavy=true`, `mpv --vo=wlshm --ao=alsa` animated `PixelCopy` + audio), `alpineXwaylandDesktopAndX11Apps` (`network=true` + `guiHeavy=true`, `openbox` + `xclock` + `xterm` XKB + IME ASCII fallback), `alpineFirefoxWayland` (`network=true` + `guiHeavy=true`, `Native.displayPointerAxis` + `Native.displayPointerAxisStop`, right-click `xdg_popup`), `debianFootAndWestonRenderPixels` (`network=true` + `guiDebian=true`).

### Terminal UI, input, rendering, and shell integration

- `TerminalInputTest` (27 cases; shell-free `VtView` in `LicensesActivity` + one live `MainActivity` case): paste safety (trailing-newline strip with `screenshots=true`, unsafe/empty remainders, bracketed-paste mode, stale session-switch clicks, `finishComposingText` and `android.R.id.paste`), IME shadow buffer & composition (`replaceText` diffs, surrogate pairs, Backspace/Enter/extra-key sync, unsafe replacement, gated on API >= 34; plus `setComposingRegion`/selection swipe-to-delete, CJK composition, surrounding-text deletion, `attach(null)` cleanup), Mode 1004 focus & scroll preservation, `VtSession` reset/OSC 7501/9;4/133 ordering/`finishIfRunning`, `MainActivity` OSC 52 re-prompting across tab switch and stop/resume, and `Settings.englishKeyboard` + `EditorInfo.hintLocales`.
- `TerminalResizeTest` (8 cases; isolated stores, shell-free `VtView`): 5 software `Bitmap.sameAs` preview checks + 2 `VtFrame.outputPending` burst/sync-hold checks without `Bitmap.sameAs` + `hardwareRecordingPopulatesAndRecoversAfterDiscard` (`RenderNode` recording and `discardDisplayLists()` recovery).
- `VtShellIntegrationTest` (5 cases; isolated Alpine stores): zsh `RPROMPT` (`k=r`) and multi-line `k=c`, login `ash` `promptClick` after background output, two-phase frame capture (DEC mode 2026 hold + incremental `dirty != DIRTY_FULL`/`rowCount < rows` release, clean-frame `null`, 400-chunk concurrency), cross-distro rc hooks and multi-line `PS1` `k=c`, and `20-wheel.conf`/`doas -s`/overwritten ash `PS1` fallback.
- `ShellTitleTest` (2 cases): bash and ash OSC 2 directory restoration, pipelines/literal controls/history fallback, and ash foreground fallback.
- `TabListTest` (3 cases): recycled row identity, 50-tab bounded/scrollable dropdown, and preserved `EditText` focus.
- `SearchExtraKeysInstrumentedTest` (2 cases): `SearchBarView`/`ExtraKeysView` focus routing and `setEnglishKeyboard` `hintLocales`.

### Browser, file import, diagnostics, privacy, run policy, and licenses

- `BrowserTest` (5 cases): custom `xdg-open`/symlink preservation, TTY-less root/`su` launch/refusal/reload, auth/URL validation + 4–10 s silent-peer timeout, `tmux`/`screen` reattach/nesting (`network=true`), expired queued UI cancellation, and `TerminalLinks.openBrowser` Custom Tab intent.
- `TerminalFilesTest` (10 cases): binary copy + collision numbering, `Documents` notification, publish-after-close and race, partial-copy cleanup, sanitization/escaped homes, `/` or missing home refusal, shell-escaped `clipboardPaths`, `ImportBatch` staging/cancel without blocking `Rootfs.access.write`, and locked `MainActivity` picker retention across `recreate()`.
- `DiagnosticsTest` (6 cases): `PendingLogSave` retention/single-use/owner-finish delete, save-dir isolation from share pruning and `DiagnosticProvider`, `DiagnosticFiles` rotation, own-PID logcat + ZIP entry whitelist, read-only `ACTION_SEND` + `DiagnosticProvider` confinement, locked/stale callback rejection.
- `PrivacyTest` (7 cases): privacy overriding `file_access`, cold/recreated/resumed locked `LicensesActivity` (`INVISIBLE` + `FLAG_SECURE`), `deferNextUnlock`, pause-visible vs stop-invisible, non-exported `NotificationActivity`/`ReportReceiver`, control vs copy `PendingIntent`s, and locked clipboard denial.
- `RunPolicyTest` (6 cases): `keep_awake` migration, `nextRunPolicy`, `GuestActivity` fake-clock idle grace, `ConsoleTracker`/`sessionForKill`, `Notifications.listenEndpoint`, and `Notifications.listenKey` uniqueness + live posting.
- `LicenseTest` (2 cases): `LicenseCatalog` uniqueness/assets/required notices (Appine AGPL, Fuchsia Starnix, libghostty-vt + deps, JetBrains Mono, Alpine bundled packages, Android libraries, rusqlite/SQLite, no proc-macros or Termux) and `LicenseActivity` offline WebView reflow + scroll restoration across `recreate()`.

## Dependencies (inbound / outbound)

### Inbound

- Developer/device runs via `android/build`'s `connectedDebugAndroidTest` task (CI skips instrumentation tests because no KVM emulator is available).

### Outbound

- `android/build` (debug APK with `test-hooks`, bundled `rootfs.tgz`/`doas.apk`/`notices/`, debug network-security config).
- `android/native` and runtime `android/*` modules (`gpu`, `setup`, `service`, `reports`, `settings`, `documents`, `display`, `terminal`, `tabbar`, `keys`, `file-import`, `privacy`, `licenses`, `vt`, `vtcore`, `vtview`, `vtrender`), plus `androidx.test`, JUnit4, `ActivityScenario`, and `WindowInspector`.

## Invariants and gotchas

- Many tests share the app's real store, `settings` prefs, clipboard, or live `TerminalService` (`MachineTest`, `GpuTest.toggleRestartsKernel`, the 10 `withBoundService` `DisplayTest` cases, `BackupTest.serviceExportImportLifecycleShutsDownRestartsAndResetsLoginOnImport`, `PrivacyTest`, `DiagnosticsTest`, `TerminalInputTest.clipboardReadCanAskAgainAfterSwitchAndStop`). Leaving the app store on Debian (as `DisplayTest.debianFootAndWestonRenderPixels` does) breaks `MachineTest`'s Alpine assertions; `TerminalInputTest.withFixture` requires privacy mode off so `LicensesActivity` is unlocked.
- Root logs in with bash on current-build stores and busybox ash on older ones, so `MachineTest` strips OSC/CSI/CR sequences via `plain()`.
- `MachineTest` bug-hook cases require debug `test-hooks` and call `Os.setenv("APPINE_TEST_HOOKS", "1", true)` without unsetting it; `routesComeFromLinkProperties` fails without an active network carrying an IPv4 default gateway; 6 `TerminalInputTest` `replaceText` cases skip below API 34.
- `AudioTest` and `DisplayTest` invoke `Native.bklStall(machine)` 14 times as negative `assertNull` assertions, but no instrumentation test triggers positive `Native.bklStall` stall detection (`harness/cli`), terminal touch/mouse gestures (`android/vtgestures`), real IME/Gboard UI, interactive SAF pickers, real biometric prompts, or persisted URI grants end to end.

## Open questions

None.

## To verify

- Full `connectedDebugAndroidTest` suite (including `network=true`, `guiHeavy=true`, `guiDebian=true`) on physical ARM64 devices (4 KB and 16 KB pages) and physical mobile GPU drivers.
- Real biometric hardware, API 30 diagnostic trace attachments, real vendor IME/CJK keyboards, interactive SAF backup/document pickers, Bluetooth audio route changes / lockscreen playback, and live Android process force-stop + activity restoration.
- Debian `BrowserTest` and static guest browser launcher execution outside Alpine.
