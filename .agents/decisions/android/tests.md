# Android instrumentation (android/tests) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/tests"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)
>
> Decisions on android/tests made before it was split from android/native keep their `android/native` tags and live in `.agents/decisions/android/native.md`: D5, D8, the test portions of D9, D12–D14, D16, D19 and D23–D32.

## Active

### D1: Android instrumentation has its own maintenance boundary

- **What**: android/tests owns instrumentation source and verification entry points, while runtime behavior and build configuration retain their existing owners.
- **Why**: The extracted subsystem needs a focused architecture reference with explicit integration boundaries.
- **Tradeoffs**: Pre-split decisions remain in the parent snapshot and related changes may require several maps.
- **Watch out**: The `2026-12-12` full source-verified refresh (`5980ca1d`) replaced the split-only baseline, though per-class test counts drift quickly and must stay synchronized as suites grow.
- **Source**: 60790c14; 39e55b4b; 5980ca1d

### D2: GPU instrumentation exercises packaged drivers, discovery and worker teardown end to end

- **What**: `GpuTest` exercises packaged Alpine and Debian drivers for compute, mapping lifetime, default Venus-plus-llvmpipe discovery versus Venus-only `appine-gpu`, concurrent clients, allocator and retirement worker exit on peer death, restart and unsupported startup.
- **Why**: Host probes and compute outputs alone cannot establish driver discovery, guest integration or context resource cleanup across exits.
- **Tradeoffs**: Positive cases require capable hardware and fixtures, perform an extra compute run for discovery, and poll thread state while asynchronous cleanup finishes.
- **Watch out**: Fixtures must keep the software driver for discovery checks, thread exit cannot account for vendor-driver allocations, and device coverage depends on tested drivers and page sizes.
- **Source**: 87c7d9db, 9cafc90b, e94c49df

### D3: Alpine OpenRC first-login and upgrade migration have offline instrumentation coverage

- **What**: `MachineTest` and `LicenseTest` test offline failure/retry, starting `osclock` via `rc-service`, cache cleanup, persistent user removal, dependency-only upgrade migrations, interrupted setup with a repair login, isolated one-boot kernels and Alpine license-catalog coverage.
- **Why**: Package presence alone does not prove first-login service startup or upgrade preservation of ownership, configuration and user removal across restarts.
- **Tradeoffs**: Automated checks run offline with `osclock` and synthetic upgrade fixtures rather than live network packages.
- **Watch out**: Docker interoperability needs separate end-to-end verification when Alpine packages change, and custom user package sets can hit different `apk` dependency conflicts.
- **Source**: d0ff9a31, 7e85e8dc

### D4: Unrelated tests disable GPU probing while `GpuTest` verifies the default-off Settings toggle

- **What**: Non-GPU instrumentation tests pass `gpu = false` to `Native.start`, GPU tests pass `gpu = true` with `Native.hasGpu` checks, and `GpuTest.disabledByDefault` and `GpuTest.toggleRestartsKernel` verify Settings dialogs, cancellation, restart, render-node presence/absence and cleanup.
- **Why**: Instrumentation must verify the default-off contract and end-to-end Settings restart flow without paying `:venus` probe overhead in unrelated suites.
- **Tradeoffs**: `toggleRestartsKernel` drives `SettingsActivity` against the real app store and service and requires an unlocked device screen.
- **Watch out**: Coverage ran on Galaxy S23 (API 36), and the unavailable-device summary path was exercised only on probe failure rather than permanently unsupported hardware.
- **Source**: b605a0a3

### D5: Alpine bash startup seeding is tested across new imports and existing regular accounts

- **What**: `MachineTest` verifies `.bashrc` loading, `adduser -D` `/etc/skel` ownership and non-interactive `bash -lc` on new Alpine imports, and tests existing Alpine stores for regular `/bin/bash` accounts (`alice`), homeless accounts (`carol`), symlinked `.profile` (`dave`), `/bin/sh` accounts (`erin`), custom `.bashrc` preservation and deletion persistence.
- **Why**: Both fresh Alpine imports and upgraded stores with pre-existing accounts and dotfiles need on-device regression coverage for ownership, loading and non-shadowing rules.
- **Tradeoffs**: Tests run against isolated temporary stores with bundled bash installed up front rather than driving `TerminalService` across an app upgrade, adding slight runtime.
- **Watch out**: Verified on a 4 KB-page API 36 device (SM-S9110) only; 16 KB-page devices and live `TerminalService` upgrade cold starts remain uncovered.
- **Source**: 9f3e93ed, 125f3d00

### D6: Provider tests cover canonical IDs, root visibility and retired grants

- **What**: Use isolated accounts and documents to exercise invalid homes, noncanonical paths, stale direct and alias grants, a live grant and an unaffected sibling.
- **Why**: Path reuse and missing homes must not broaden access.
- **Tradeoffs**: Framework grant cases require Android instrumentation.
- **Watch out**: Keep an unaffected sibling as a control for overbroad revocation.
- **Source**: 6e9bd7a7, 68b70897

### D7: Terminal input tests synchronize on visible session state

- **What**: Use shared event fixtures to check console ownership, focus, stale paste and clipboard controls, and completion of IME composition.
- **Why**: Delayed UI callbacks can reach another session.
- **Tradeoffs**: Activity and IME interactions need Android instrumentation.
- **Watch out**: Assert both the preedit contents and a single final write to the terminal.
- **Source**: 6f2776f3, 3a90a0ef, d10f2973, 1dab8c16, ae1e05e0

### D8: Import tests observe visibility at stream close and reset

- **What**: Close the source before checking publication, race a competing name, and verify reset and cancellation with only the completed file surviving.
- **Why**: Final contents alone miss early publication and lock contention.
- **Tradeoffs**: The tests coordinate stream and worker events.
- **Watch out**: Callback exceptions retain their identity.
- **Source**: f6a9510b, f495f2cc

### D9: Setup tests cover account edits, interrupted login and fallback cleanup

- **What**: Edit account files in place, retry failed rule refreshes and verify SIGINT, tarball cleanup and JNI errno translation in isolated fixtures.
- **Why**: Successful first login alone misses retry and failure semantics.
- **Tradeoffs**: The tests create or modify a disposable store.
- **Watch out**: Check ordinary errors as well as missing-file behavior.
- **Source**: d5b808e8, 9b179de1

### D10: Import tests control probe completion before rootfs publication

- **What**: Inject completed and pending mirror probes into isolated imports and send ordered status reports through the console pump.
- **Why**: Real network timing cannot deterministically exercise late probe results.
- **Tradeoffs**: Debian coverage needs its tarball and the network-test flag.
- **Watch out**: Simulated throughput verifies selection policy only.
- **Source**: 568b6a48

### D11: Shell integration tests exercise real prompt boundaries

- **What**: Use literal and symlinked directories, multiline zsh prompts, ash background output and doas or overwritten PS1 to check marks, title fallback and input positioning.
- **Why**: Prompt protocols depend on the actual shell output.
- **Tradeoffs**: Fixture coverage depends on shell availability.
- **Watch out**: Check restoration after the command and frame capture across a synchronized-output hold.
- **Source**: 4309ef58, acc5a7a0, 6e0c0f16

### D12: Android service and provider tests observe their external contracts

- **What**: Exercise large JNI directory listings and passwd-driven root changes, and check listen-event JNI rows, address formatting and fallback, distinct notifications and copy intents for remapped ports, and clipboard denial while locked.
- **Why**: Small listings and fixed accounts miss provider regressions, while an intact notification key alone cannot establish that the displayed address or clipboard action is correct.
- **Tradeoffs**: The tests use Android framework state, injected addresses for repeatable selection, and a network channel fixture that mirrors production’s `IMPORTANCE_HIGH`.
- **Watch out**: The identity check does not exercise heads-up display, and emulator results give limited coverage of vendor networks and biometric prompts.
- **Source**: ae1e05e0, 58c1ea37, 118e3d96

### D13: Per-start configuration degradation is verified in JVM unit and isolated-store instrumentation tests

- **What**: `StartConfigTest` (using a file-private `Harness`) tests `prepareStartBridge` and `Rootfs.runSetupStep` for fresh-import abort, independent step degradation, bridge closure on open or config failure and non-`IOException` propagation, while `MachineTest.degradedPerStartConfigAllowsExistingStoreToBoot` exercises symlink-obstructed paths, marker reads, bridge closure and shell boot in an isolated Alpine store with concise local helpers.
- **Why**: Degraded per-start behavior, bridge cleanup, marker obstruction and fresh-import fail-fast semantics need automated verification across both pure-Kotlin orchestration and real rootfs stores.
- **Tradeoffs**: Instrumentation execution requires a device or emulator with pre-fetched `target/` assets while JVM tests cover only pure-Kotlin orchestration, with minor indirection through local test helpers.
- **Watch out**: `MachineTest.degradedPerStartConfigAllowsExistingStoreToBoot` has been compile- and lint-checked only and still needs on-device execution.
- **Source**: 12ac97cf, f7d164db

### D14: Batched per-start preparation adds `FakeStoreAccess` JVM tests and `StartPreparation` checks

- **What**: `MachineTest.degradedPerStartConfigAllowsExistingStoreToBoot` consumes `StartPreparation` and asserts `openRcDone == false`, while three new `StartConfigTest` cases over `FakeStoreAccess` verify unchanged-asset skipping, upgrade rewrites, obstructed `openrc-setup-done` fallback, and fail-fast versus degraded error handling.
- **Why**: Batched `prepareStart` return values, write skipping, upgrade overwrites, and marker fallback behavior require deterministic regression coverage.
- **Tradeoffs**: JVM unit tests mock `StoreAccess` rather than exercising the JNI `withStore` bridge directly.
- **Watch out**: `MachineTest` instrumentation was compile- and lint-checked only and still requires execution on an ARM64 emulator or device.
- **Source**: 641769ab

### D15: `TerminalResizeTest` keeps software pixel checks and adds hardware `RenderNode` recording coverage

- **What**: `TerminalResizeTest` retains its software `sameAs()` preview tests unchanged, lifts `renderer`, `rowNodes`, and `drawHardware` helpers onto `Fixture`, and adds `hardwareRecordingPopulatesAndRecoversAfterDiscard` to test viewport `RenderNode` population and recovery after `discardDisplayLists()`.
- **Why**: Software `Canvas(Bitmap)` draws only exercise `VtRenderer`'s software fallback and leave hardware `RenderNode` recording and discard recovery untested in instrumentation.
- **Tradeoffs**: The hardware test verifies display-list population and recovery rather than GPU-rasterized pixels.
- **Watch out**: The new instrumentation case was compile- and lint-checked only and still requires `connectedDebugAndroidTest` on a device or emulator.
- **Source**: e98ff62c

### D16: Mode 2026 shell-integration tests assert incremental redraws after holds and clean-frame null returns

- **What**: `VtShellIntegrationTest.twoPhaseFrameCaptureHandlesSyncHoldAndConcurrentOutput` asserts `dirty != VtFrame.DIRTY_FULL` and `rowCount < rows` on both `afterHold` and `burstFrame`, requires non-null on full frames, validates returned incremental frames, and explicitly tests the clean-frame `null` fast path.
- **Why**: Text-only visibility assertions would miss full-screen redraw regressions after synchronized-output holds, and unconditional non-null assertions broke once incremental `VtNative.frame(tab, false)` began returning `null` when clean.
- **Tradeoffs**: Assertions run inside the existing test case with negligible overhead while improving coverage of the clean-frame contract.
- **Watch out**: The updated test was compile-checked only and still needs `connectedDebugAndroidTest` on a device or emulator.
- **Source**: 2f321b12, 0dbe5b03

### D17: Package-source tests switch presets on installed Alpine and Debian systems

- **What**: Exercise Alpine preset changes against stale selections, guest edits, symlinks and deleted files in an isolated store, and switch both Debian source URIs after import.
- **Why**: Reading the live files catches accidental overwrites of later guest edits and partial Debian updates.
- **Tradeoffs**: The Debian case requires the pinned rootfs tarball.
- **Watch out**: Correct file contents do not establish that the selected mirror is reachable.
- **Source**: b7f8f58f

### D18: Bash history tests recall a command after abrupt shell death

- **What**: Send `SIGKILL` to Bash in an isolated Alpine store, restart the guest, and execute the command recalled with Up in a fresh login.
- **Why**: A clean shell exit would save history and conceal a lost command.
- **Tradeoffs**: The automated case keeps the Android instrumentation process alive across the guest restart.
- **Watch out**: Android process and activity restoration still need a separate app-level force-stop check.
- **Source**: 35c0736b

### D19: Terminal input tests cover IME shadow-buffer diffing and unsafe replacements

- **What**: `TerminalInputTest` updates `replacementIsDeliveredImmediatelyAndNotReplayedOnFinish` for the mirrored `editable` buffer and adds six cases covering `replaceText` diffs, `setComposingRegion` replacement and undo-commit preedit, selection swipe-to-delete, emoji surrogate pairs, CJK composition after committed text, Backspace/Enter/extra-key sync, and unsafe `replaceText` confirmation without premature deletions.
- **Why**: Shadow-buffered IME diffing, batch edits, code-point deletion, CJK preedit, key synchronization, and unsafe replacement handling require automated regression coverage against the real `VtView` connection and native encoder.
- **Tradeoffs**: Instrumentation drives `InputConnection` directly rather than automating vendor keyboard UIs.
- **Watch out**: Verified on `Pixel_10_Pro_Fold_API_37` and `Pixel_4a_API_34`, leaving physical devices and third-party keyboards outside automated coverage.
- **Source**: 9de434e3

### D20: English keyboard tests check default-off persistence and `EditorInfo.hintLocales`

- **What**: `TerminalInputTest.englishKeyboardSettingControlsHintLocales` (using an isolated `ContextWrapper`) and `SearchExtraKeysInstrumentedTest.englishKeyboardSettingUpdatesSearchFieldHintLocales` verify `Settings` default-off persistence, `EditorInfo.hintLocales` propagation in `VtView` and `SearchBarView`, password-mode coexistence, and the absence of `IME_FLAG_FORCE_ASCII`.
- **Why**: Default English keyboard preference propagation across both input surfaces needs regression coverage without forcing ASCII-only layouts.
- **Tradeoffs**: Tests inspect `EditorInfo.hintLocales` directly rather than driving real IME layouts, and were not executed on a device in that change.
- **Watch out**: Run `connectedDebugAndroidTest` on a device or emulator alongside manual Gboard and CJK IME checks before release.
- **Source**: 30970360

### D21: Backup tests cover atomic swaps, wake locks, round-trip boot, isolation, and toast notices

- **What**: `BackupUnitTest`, `TerminalServiceLifecycleTest`, and five `BackupTest` instrumentation cases exercise atomic store swaps, error mapping, backup wake locks, round-trip guest boot, rollback, Privacy cross-purpose isolation, store-lock exclusion, and `TerminalService.Notice` toast-flag assertions across backup outcomes.
- **Why**: Guest system backup spans JNI fd duplication, atomic filesystem swaps, `Rootfs.access` locking, Privacy isolation, and `TerminalService` lifecycle and toast notices, requiring both fast JVM tests and emulator coverage.
- **Tradeoffs**: Emulator tests use `Uri.fromFile` and local `ParcelFileDescriptor` rather than interactive SAF pickers or biometrics, and the `Notice.toast` update was compile-checked only without re-running on an emulator.
- **Watch out**: Provider-specific SAF quirks, real biometric prompts, and on-device `Toast.LENGTH_LONG` rendering under Privacy mode or activity transitions remain outside automated instrumentation coverage.
- **Source**: 7c8c57c9, 8ec2095f

### D22: `AudioTest` verifies virtual ALSA devices, playback, mixing, PulseAudio, and clean teardown

- **What**: `AudioTest` adds an offline device/teardown case (`audioDevicesAndCleanShutdown`) and `network=true`-gated Alpine ALSA (`alpineAlsaPlaybackMixerConcurrentAndKill`) and PulseAudio (`alpinePulseAudioAlsaSinkPlayback`) suites in isolated Alpine stores as UID 1000 user `listener`.
- **Why**: Physical-device ALSA/AAudio playback (`aplay`, `amixer`, `speaker-test`, `sox`, `ffmpeg`, `pulseaudio`, MMAP/LowLatency, concurrent mixing, `SIGKILL` recovery, and system-volume isolation) requires repeatable instrumentation coverage.
- **Tradeoffs**: Networked suites require `network=true` and ~80 s for Alpine package installation, leaving Bluetooth route-change reconnect, lockscreen playback, Debian, and 16 KiB-page devices to separate verification.
- **Watch out**: Upstream Alpine package updates (`alsa-utils`, `sox`, `ffmpeg`, `pulseaudio`) can alter CLI output strings matched by assertions.
- **Source**: 314b2709

### D23: `DisplayTest` verifies Wayland rendering, input/IME, clipboard, scaling, privacy, and rootful Xwayland end to end

- **What**: `DisplayTest` checks default-off state, lazy `appine-gles` lifecycle, `profile.sh`/`appine-x11` setup, `SettingsActivity` toggles, `PixelCopy` rendering of `weston-simple-shm` and `foot` on Alpine (`network=true`) and Debian (`guiDebian=true`), live `foot` hardware keys/`zwp_text_input_v3` IME/extra keys/touchpad/Direct Touch, bidirectional clipboard/manual scaling/multi-window switcher/Privacy Mode, rootful `Xwayland`, and teardown waiting for `machine == 0L` and thread reclamation.
- **Why**: Real Wayland client rendering, input/IME routing, clipboard/privacy hardening, rootful X11 integration, and 4 KiB/16 KiB-page behavior cannot be established solely by headless Rust or JVM unit tests.
- **Tradeoffs**: Network-gated cases install Alpine/Debian packages on first run, share the app store for live `TerminalService` flows, and drive synthetic Android input events rather than physical peripherals or Gboard UI.
- **Watch out**: `debianFootAndWestonRenderPixels` switches the real app store to Debian (requiring Alpine switch-back afterward), mirror slowness or Alpine `Xwayland` package splits can disrupt runs, and physical mobile GPU drivers remain untested until real-device runs.
- **Source**: de5bb148, 9de424ff, 23a6ba8d

### D24: Heavy desktop `DisplayTest` cases run under `guiHeavy=true` with optional `guestProxy` and `axis_stop` coverage

- **What**: Four `guiHeavy=true` + `network=true` `DisplayTest` cases exercise GTK3 `mousepad`/GTK4 `gtk4-demo`, `mpv`+ALSA, `appine-x11` (`openbox`/`xclock`/`xterm`), and native Wayland Firefox (including atomic `Native.displayPointerAxis` paired with `Native.displayPointerAxisStop`), supported by an optional `guestProxy` runner argument and shared `awaitDisplayActivity`/`closeWindowsAndAwaitExit` helpers.
- **Why**: Real desktop Wayland and X11 workloads need repeatable instrumentation verification—including live Firefox `wl_pointer.axis_stop` handling—without slowing down default `network=true` runs.
- **Tradeoffs**: Heavy regressions are detected only when `guiHeavy=true` is passed, first runs download large Alpine desktop trees, and Firefox `axis_stop` checks acceptance rather than asserting kinetic fling distance.
- **Watch out**: Upstream Alpine 3.24 package renames or renderer default changes (such as GTK4 or Firefox) can break `guiHeavy=true` runs independently of Appine changes, and kinetic scroll distance regressions are not caught by the bitmap-diff check alone.
- **Source**: d61dc77c, 6c2037fc

### D25: `DisplayTest` verifies Alpine `CHROMIUM_USER_FLAGS` export and override preservation

- **What**: `DisplayTest#lazyThreadLifecycleAndProfileEnv` asserts that sourcing `/etc/profile.d/appine.sh` exports `CHROMIUM_USER_FLAGS=--disable-gpu-sandbox` on Alpine and confirms a subshell with `CHROMIUM_USER_FLAGS='--custom'` preserves its pre-set value.
- **Why**: Instrumentation needs to verify both the default Alpine Chromium GPU-sandbox workaround and non-clobbering of user overrides in a real Alpine guest shell.
- **Tradeoffs**: Defers full end-to-end Chromium rendering checks (`DisplayTest#alpineChromiumWayland`) to a later phase rather than bundling them into this config change.
- **Watch out**: The updated `DisplayTest` was compile-checked only (`:app:compileDebugAndroidTestKotlin`) without an attached emulator or device, so runtime execution remains pending.
- **Source**: 0dec6ca9

### D26: `AudioTest` verifies ALSA capture nodes and `RECORD_AUDIO` open gating

- **What**: Extend `AudioTest.audioDevicesAndCleanShutdown` to assert `/dev/snd/pcmC0D0c`, `116:24`, `/proc/asound/card0/pcm0c/*`, and open results (`EACCES` vs. success) matching `MicrophonePermission.granted(context)`, and add `arecord -l` to `alpineAlsaPlaybackMixerConcurrentAndKill`.
- **Why**: Capture device nodes, sysfs/procfs entries, and live `RECORD_AUDIO` open gating require regression coverage alongside playback in `AudioTest`.
- **Tradeoffs**: Offline `AudioTest` adapts to the device's current grant state rather than toggling permissions via shell instrumentation, so end-to-end `arecord` capture still requires a `pm grant` run.
- **Watch out**: The updated `AudioTest` was compile- and lint-checked only (`compileDebugAndroidTestKotlin`, `lintDebug`) and still needs physical-device execution.
- **Source**: 4a106a98
