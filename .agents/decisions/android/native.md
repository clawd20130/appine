# JNI bridge and build (android/native) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/native"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D4 were seeded by hand from the retired design
> doc §11 and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite
> commits.

## Constraint index (compressed active decisions)

> Full text of D11, D17, D18: `git show 5bd37526030bd7d7f70d048c38917b27d83f8c4b:.agents/decisions/android/native.md`

- **D11** — parse_route skips non-ASCII hex fields rather than byte-slicing into a panic, and D15 now turns a JNI panic into a failure result rather than aborting the app (09188ec, 39e55b4b)
- **D17** — takeKills appends cleaned Bug::stubs paths joined by U+001E for service reports, representing only paths observed at death, and MachineTest does not check the field (99b4216 (with android/service D6), 39e55b4b)
- **D18** — Native.bklStall reads the latest watchdog stall without taking the BKL, returns the tab-delimited id/seconds/report/end record or null under guarded!, and its format must stay aligned with TerminalService.reportStall (64a6107 (with android/service D18), 39e55b4b)

> Full text of D7, D13, D14, D21, D22: `git show c4db5db249c93e2e122d88ef60153f67c94a1f62:.agents/decisions/android/native.md`

- **D7** — `com.google.android.material:material:1.14.0` stays a direct version-catalog dependency with AppCompat, `androidx.activity` and CoordinatorLayout transitive, and upgrades must manually review static notices without an allow-list check (55be399; ef7a803; bd580227; d053be24; 39e55b4b)
- **D13** — Fuchsia Starnix's BSD license ships in the static catalog backed by `android/licenses` and checked by `LicenseTest`, so changes to Starnix-derived `tty.rs` code must update the static notice manually (f2d3264; bd580227; d053be24; 39e55b4b)
- **D14** — Static Appine notices and catalog entries use capitalized `Appine` (while asset IDs/paths stay lowercase), and instrumentation asserts `Welcome to Appine` and the `Appine` component lookup (3f04bf5; bd580227; d053be24; 39e55b4b)
- **D21** — Static catalog subtitles keep license names and qualifiers without descriptive suffixes across locales, leaving descriptions and Appine's source URL in details (d35669e1; 20137e4c; bd580227; d053be24; 39e55b4b)
- **D22** — `androidx.preference:preference:1.2.1` is a direct non-KTX catalog dependency whose upgrades must stay compatible with Material/AppCompat and pass notice and lint checks (f8822b8b; 20137e4c; bd580227; d053be24; 39e55b4b)

> Full text of D35: `git show 3ad68857ee83ca9bb227d4d55db8611416ae226b:.agents/decisions/android/native.md`

- **D35** — Native.writeFile uses one JNI symbol and Kotlin zero defaults for optional uid/gid (no Java five-argument overload), and callers must reject negatives before Rust converts to u32 (125f3d00)

> Full text of D2, D3, D8, D9, D10, D16, D19, D20, D23, D27, D29, D30, D31, D32: `git show 1ea0c1ef9d686d7126bec2029fc928d4f6fdfc6b:.agents/decisions/android/native.md`

- **D2** — Debug APKs build `arm64-v8a` with the release profile plus `test-hooks` and `borrow-check` while release APKs use `android-release` without `test-hooks` (checked in `.so`, `android/build` D5), so Rust debug assertions never run on Android (rounds 07 (`07-m5`), 21 (`21-robustness-finish`), 89 (`89-release-borrow-check`); 7b3e57c5)
- **D3** — The APK targets `arm64-v8a` only (minSdk 30, target 37) with `useLegacyPackaging = false` for 16 KB-aligned uncompressed `.so` mapping and `rootfs.tgz` to prevent AAPT unpacking, linking API 30 bionic so newer libc functions fail `dlopen` on older devices (round 07 (`07-m5`); 0709982)
- **D8** — Instrumentation verifies pinned-length download caps (`file:` URLs only), homeless/`/` DocumentsProvider accounts (needing distinct login settings to avoid cached homes), and repeated saved-tab reads before kernel start assuming transcripts are the only `.txt` files in `files/tabs` (544418f, 711b034, d5dbe29; 7c35183)
- **D9** — `Native.kt` and `hosts/android/src/lib.rs` follow a kernel's lifecycle (`MACHINES` opening the kernel section, helpers last) and `MachineTest` groups by app flow, so new JNI functions must be placed in matching order in both files (a546fea, 55d75ac)
- **D10** — `kotlin.compilerOptions.allWarningsAsErrors` and `lint.warningsAsErrors` fail local and CI builds (keeping five external-data lint checks informational), so SDK/AGP/library upgrades or dropped informational issue IDs can surface new build failures (4c1a3ce)
- **D16** — `Native.start` passes `exception_trace: true` for every kernel start so unhandled guest faults reach dmesg bug reports without a UI toggle, and `MachineTest.guestCrashesReachTheKernelLog` expects the `undefined[400000+1000]` mapping layout from `elf()` (7b7f73b)
- **D19** — Prompt-mark instrumentation checks explicit ash B/continuation marks, customized/nested ash, and fresh Alpine bash imports while stripping controls for text checks, so raw-byte assertions must track profile updates and isolated runs need the app stopped to free the store lock (6c5f921, 2b04a43; a809c5a8; 7aa817af; 20137e4c; d053be24; 39e55b4b)
- **D20** — `build.gradle.kts` stays one file (configuration before task classes, which must not capture script-level members) with a libraries-only version catalog (`AGP` separate), `newestFetched` inputs, and static notices replacing `NoticesTask` (D24) (ef7a803; bd580227; d053be24; 39e55b4b)
- **D23** — `Native.guestCpuTime` exposes a guarded guest-only CPU aggregate (-1 when unavailable, conservatively preserving wakefulness) with both-tier/idle/stopped test coverage on an API 34 emulator only, leaving physical hardware and 16 KB pages unverified (1e5de64e; 20137e4c; d053be24; 39e55b4b)
- **D27** — `TerminalInputTest` uses an isolated rootfs, shell-free session (supplied via reflection), and capturing host to verify real IME encoding, confirmation dialogs, and paste handling, leaving real keyboard UI, physical devices, and 16 KB pages unverified (6f5be4da; d053be24; 39e55b4b)
- **D29** — `TerminalFilesTest` runs seven arm64 bundled-rootfs cases covering copies, collisions, sanitization, home confinement, failures, literal shell arguments, and locked-picker retention, leaving cloud/vendor pickers, physical devices, and process interruption unverified (165b5f99; d053be24; 39e55b4b)
- **D30** — Seven isolated view-pixel tests (pre-split, now `android/tests`) verify resize-preview release and detach cleanup via direct layout/draw calls, leaving hardware composition and vendor IME timing unverified (2e73a06a; 39e55b4b)
- **D31** — Isolated bash/ash instrumentation (`ShellTitleTest`, now `android/tests`) and host zsh PTY checks verify PWD restoration, command titles, history fallback, and reload safety, leaving custom prompt frameworks, live upgrades, and other device configurations uncovered (b04ebd4e, 9f9ba8d7; 39e55b4b)
- **D32** — RecyclerView 1.2.1 stays a direct catalog dependency (upgrades must update static notices) with three shell-free title-list tests for identity, 50-tab viewport, and focus (real IME/vendor behavior unproven; owned by `android/build` and `android/tests`) (34348eda; 39e55b4b)

> Full text of D24–D26, D28, D33, D34, D36–D45, D47: `git show 839fb8065ef8b0c81dc127c77a9bee392669f4e5:.agents/decisions/android/native.md`

- **D24** — Static JSON/HTML notices and shared CSS replace `NoticesTask` and the allow-list (with Browser 1.10.0, WebKit 1.18.0, and `LicenseTest`), so dependency and bundled-package updates must sync static notices manually (d0a74e94, bd580227, 0815b3e4; d053be24; 39e55b4b)
- **D25** — Zig builds a static `aarch64-linux-musl` `open-url.c` guest browser client that rereads config per call, bounds network waits to 5 s, and requires acknowledgment (timeout does not prove no launch; Debian and 16 KB-page checks remain open) (8e211142; d053be24; 39e55b4b)
- **D26** — `MainApplication` initializes the separate privacy controller (Biometric 1.1.0) and registers non-exported report targets, with emulator-only coverage leaving real biometrics, vendor windows, persisted grants, and 16 KB-page devices unverified (d0ddf170, f61072f3; d053be24; 39e55b4b)
- **D28** — `MainApplication` installs `Diagnostics` at startup and a non-exported `FileProvider` shares only the scoped archive directory read-only, with API 30 trace attachments, real native-crash/ANR capture, and 16 KB-page devices unverified (c7309c0c; d053be24; 39e55b4b)
- **D33** — `GpuService` runs in a private app-UID `:venus` process probing forward GPU-export and Mali reverse CPU-export coherent BLOB sharing via per-context IPC (physical 16 KiB hardware and vendor coherency still need validation) (87c7d9db, e94c49df)
- **D34** — `Native.start` gates `:venus` probing on its `gpu` flag, records `has_gpu` for `Native.hasGpu`, and `GpuService.connect` binds with `BIND_AUTO_CREATE | BIND_IMPORTANT`, transfers the fd once via `AtomicReference`, awaits `false` binds up to 3 s, and closes/unbinds on failure (b605a0a3)
- **D36** — `redirect_stderr` starts the logging thread while the pipe writer is open and redirects fd 2 only after thread spawn succeeds, avoiding an unread pipe or premature EOF (6f2776f3)
- **D37** — `browseImport` passes Java a borrowed writable fd that wrappers must keep valid and preserves pending Java exceptions if the writer fails (f6a9510b)
- **D38** — JNI snapshots document generations in one read, returns ordered account metadata as longs (consumers must stay aligned with tuple order), and deletes temporary local string refs per array element (68b70897, d5b808e8, ae1e05e0)
- **D39** — `browse_error` maps `ENOENT`/`ENOTDIR`, `EEXIST`, and `EACCES` to distinct Java exceptions (`FileNotFoundException`, `FileAlreadyExistsException`, `AccessDeniedException`) and leaves other failures as `IOException` (9b179de1)
- **D40** — `Native.withStore`/`storeWriteFile`/`storeReadFile` share one short-lived `!Sync` `Store` via thread-local `STORE_SESSIONS` with `StoreSessionGuard`, an `in_use` guard returning `EBADF` on re-entry/cross-thread/post-scope use, and pending-exception preservation (641769ab)
- **D41** — `takeListens` emits tab-delimited guest port, host port, bind IP/dual-stack marker, interface index, and process name in that order, and consumers must split only at the first four tabs (118e3d96)
- **D42** — `readPortMappings` decodes private JNI triples ordered by protocol, phone port, and guest port into Kotlin `PortMapping` records, keeping field order and protocol values synchronized across Rust and Kotlin (46f3f5e5)
- **D43** — `STORE_SESSIONS` carries a local `#[allow(clippy::missing_const_for_thread_local)]` for Rust 1.90 Android Clippy while keeping its `const` initializer (0483e1a0)
- **D44** — Backup JNI uses the `CANCEL_FLAGS` handle table, streams over `F_DUPFD_CLOEXEC`-duplicated SAF fds (`exportRootfs`/`importRootfsFd`), validates stores (`validateBackupStore`), maps errors to `backup:*` `IOException` sentinels, and keeps `BackupProgress.onProgress` in `proguard-rules.pro` (7c8c57c9)
- **D45** — `Native.pollBatch`/`setTrackChangedDirs` batch service polling with `restore_kills` rollback, JNI guards reject negative `uid`/`gid` and return 0 on 0-length `read`, `GpuConnection` checks `transact` and `!closed`, and forward GPU probing routes non-zero UUIDs (`cpu_type < 32`) into `appine_mapper_create` (0dbe5b03)
- **D47** — Rootfs import exposes only file-path `importRootfs` and whole-fd `importRootfsFd` JNI entry points without a byte-range `importRootfsAsset` symbol (fcdbaa3d, a1fcba86)

## Active (full detail)

### D1: Kernels cross JNI as handles into a table
- **What**: Kotlin holds a numeric handle; each call looks up the `Arc<Machine>` in a global table and clones it; `stop` and `shutdown` remove the entry, after which calls find nothing and return sentinels or throw.
- **Why**: The first design passed an `Arc` raw pointer and required Kotlin not to use it after `stop`; on a reset, the main thread closed a console after the worker had already freed the kernel and hung on a freed lock.
- **Tradeoffs**: Every call takes the table lock briefly.
- **Watch out**: Drop the table guard before dropping the last `Arc`, since `Machine`'s drop kills processes and joins threads: bind a removed or replaced entry and drop it after the statement, because a temporary is dropped while the statement's guard is still held.
- **Source**: rounds 07 (`07-m5`), 99 (`99-choose-rootfs`); 7f79758

### D4: Released sources are generated by a script, without running downloaded build code
- **What**: `scripts/release-sources` bundles Appine at clean HEAD, vendored crates, aports/checksum-verified upstream sources for GPL origins found in the rootfs and bundled APK metadata, and libghostty-vt’s published source/dependency tarballs without evaluating downloaded build code.
- **Why**: Under GPLv3/AGPLv3 the APK must come with the complete corresponding source, including statically linked crates, and the bundled busybox, apk-tools and other GPL packages need their sources too; evaluating an APKBUILD's `source=` would mean running downloaded shell code, so the files are found through its `sha512sums` instead.
- **Tradeoffs**: Whether the repository is published or a written offer accompanies the APK is still the user's decision.
- **Watch out**: Gradle chooses the newest fetched artifacts while release-sources follows fetch-rootfs pins, so stale local packages can mismatch the archive; fixed aports assumptions and whole-workspace vendoring remain recorded gaps, and the full archive was not generated for the procps or bubblewrap additions.
- **Source**: rounds 192 (`192-license`), 200 (`200-release-sources`); b38d29c; d9e1f0c (gaps recorded); 172be7c; 7aa817af; 410ef192; 20137e4c; 0815b3e4; d053be24; 39e55b4b

### D5: Runtime JNI is separate from Android packaging and instrumentation
- **What**: android/native owns runtime JNI, kernel handles, application initialization and the guest browser entry point, while build configuration and release packaging belong to android/build and instrumentation source to android/tests.
- **Why**: Separating independently maintained subsystems makes the oversized parent map practical to read and maintain.
- **Tradeoffs**: Cross-boundary work follows child maps, historical decisions keep their original parent tags and stable IDs, and the `2026-12-16` full refresh (`f4140be4`) kept JNI, GPU, audio, and display native backends in one concise map while deferring further splits.
- **Watch out**: The full refresh d9e1f0c recorded open debts: the release build is signed with the debug key and unminified, lib.rs's array loops never delete local references, and the release source bundles have gaps (D4) that matter for AGPL compliance once the APK ships; both risks recorded at the first mapping are fixed (D1, D15); these pre-split qualifications remain discoverable through the child maps and are not resolved by the ownership split; `f4140be4` verified 15 claims with three confirmed bugs and three device-dependent residuals recorded, leaving `audio.rs` and `display.rs` as split candidates if native backends expand further.
- **Source**: 12c4afa, 16ac7a2; d9e1f0c (bug list); ef7a803 (versionName 1.0.0, unrecorded); 67d40c70 (version correction); f61072f3; bd580227; 9c6c51a7; 9015b244, 8a17e4a9, 81f60bef; d053be24; 60790c14; 39e55b4b; f4140be4

### D6: libghostty-vt 1.0.0 is built offline with Zig into every Android library and shipped with its notices and sources
- **What**: `scripts/fetch-ghostty` downloads libghostty-vt-1.0.0.tar.gz and its `-deps` tarball with pinned sha256s and runs no Zig; for Android targets build.rs runs `zig build -Demit-lib-vt -Dcpu=baseline -Doptimize=ReleaseFast --system <src>-deps` (Zig 0.17.0) with a global cache of its own in the source (`.zig-global-cache`), adds the Wuffs C directory found by pkg/wuffs's `build.zig.zon` hash to vt.c's include path, and links libghostty-vt.a, vt.c and the system's libjnigraphics into libappine.so; the notices list libghostty-vt 1.0.0, uucode (with the Unicode and Hoehrmann licences), simdutf, Highway, Wuffs, translate-c 2.0.0, Zig's compiler_rt and JetBrains Mono from copies in `android/licenses`.
- **Why**: libghostty-vt (android/terminal D5) now ships as its own release with a stable C ABI, a signed source tarball and a dependency tarball for offline builds, while the app had built it from the whole Ghostty 1.4.0 release with packages gathered by the build's configure phase; it has to end up in libappine.so with the notices and released sources (D4) covering it, and vt.c decodes Kitty PNGs with the linked Wuffs and copies pixels into Android bitmaps.
- **Tradeoffs**: Every Android build needs Zig 0.17.0, and the first build after an upgrade compiles Zig's own artifacts into the new cache (about 2 min); only sha256s are checked, the signatures by hand; an `APPINE_GHOSTTY_SRC` must be writable; the build relies on Ghostty's internal Wuffs package name, the deps tarball's layout and `wuffs-v0.4.c`; licence copies and versions are kept by hand.
- **Watch out**: A global cache that ever held a package archive (such as `~/.cache/zig`) makes Zig 0.17 panic with "reached unreachable code", so the build must keep its own; an upgrade can change the C API silently, need a newer Zig or add linked components the notices miss (list libghostty-vt.a's objects again); build.rs reruns only on vt.c, the source's `LIB_VERSION` and `build.zig.zon` and its environment variables, not when pkg/wuffs's `.zon` changes; the notices test now expects libghostty-vt and translate-c titles, while shared app state or stale emulator stores can still break login tests.
- **Source**: 394aecf, b38d29c, 8811c32, 172be7c; a1367531; 20137e4c; d053be24; 39e55b4b

### D12: Builds package independent offline Alpine bundles
- **What**: The pinned input inventory selects fetched artifacts (android/build), requiring four bash, seven procps and two bubblewrap/libcap2 assets in independent bundles, with shared ncurses payloads duplicated but attribution counted once and package metadata still driving release-source discovery.
- **Why**: Each offline login bundle needs complete dependencies independent of the selected shell or other installers.
- **Tradeoffs**: Bash adds about 0.86 MB, procps about 0.62 MB and bubblewrap/libcap2 53,886 compressed bytes, while notices are now updated manually.
- **Watch out**: Preserve failure/retry, concurrent offline login, independent-install, user-removal and sandbox tests, with full source-archive and 16 KB-page validation still outstanding.
- **Source**: b014e84; 7aa817af; 410ef192; 20137e4c; bd580227, 0815b3e4; d053be24; 39e55b4b

### D15: Every JNI function catches panics
- **What**: `guarded!(name, [throws env,] fallback, { body })` runs each JNI body in `catch_unwind` with its parameters moved in; a panic logs "internal error in <function>" after the hook's message and returns a failure value (-1 for console I/O and int results, -9 from waitFor, 0 from processes and takePower, null for objects, nothing for unit), and the 17 functions Kotlin declares `@Throws` also throw `IOException` unless an exception is pending; the `VtNative` functions use it without throwing (android/terminal D35).
- **Why**: The JNI layer had no `catch_unwind`, so a panic in an unwrapped kernel-layer method or in the bridge itself aborted the whole app (D5's Watch out, an open question in the map).
- **Tradeoffs**: Kernel state a panic left half done (a poisoned lock, a held BKL) is not repaired, so later calls on that machine may fail or wait; Kotlin callers of non-throwing functions see an ordinary failure (an ended console or process) rather than a kernel-bug report.
- **Watch out**: A new JNI function written without `guarded!` aborts again on a panic, and `return` inside a guarded body returns only from the body.
- **Source**: be72f31

### D46: An in-process NDK AAudio backend handles virtual ALSA playback without post-stop flushing

- **What**: `AndroidAudioBackend` and `AndroidAudioStream` (`hosts/android/src/audio.rs`) use raw NDK `libaaudio` FFI (`AAUDIO_SHARING_MODE_SHARED`, float preferred with `i16` fallback, adaptive `NONE`/`LOW_LATENCY`, lock-free `Arc::new_cyclic` callback, `Box`-owned `CallbackCtx`, and `Condvar`-interruptible reconnect worker), are wired unconditionally in `Native.start`, and stop streams with `AAudioStream_requestStop` alone without calling `AAudioStream_requestFlush`.
- **Why**: Android needs zero-permission in-process mixing of up to 16 guest substreams across route changes without AudioFocus takeover, and calling `AAudioStream_requestFlush` immediately after `requestStop` fails in AAudio's asynchronous `STOPPING` state on physical devices.
- **Tradeoffs**: Maintains raw C FFI against API 26–28 AAudio symbols without grabbing AudioFocus or explicitly flushing legacy output buffers before `STOPPED`.
- **Watch out**: OEM sample-rate conversion, Bluetooth reconnect timing, rapid `DROP`/`PREPARE`/`START` frame tails, and 16 KiB-page hardware still need physical-device validation.
- **Source**: becaa503, 314b2709

### D48: `AndroidDisplay` lazily hosts the GLES Wayland renderer and bridges compositor lifecycle via JNI

- **What**: `AndroidDisplay` (`hosts/android/src/display.rs`) wraps `appine_wayland::WaylandCompositor`, spawns `appine-gles` only during `displayAttachSurface` and joins it synchronously on `displayDetachSurface` and machine shutdown so `EGLSurface`/`ANativeWindow` release before `surfaceDestroyed` returns, falls back to `SIGBUS`-proof `pread` for unsealed `wl_shm` fds, swizzles little-endian BGRA to RGBA in the GLES 3.0 fragment shader, and exposes display lifecycle JNI methods and `DisplayListener`.
- **Why**: Wayland compositing onto an Android `Surface` must incur zero idle GPU overhead, avoid BKL contention, and handle unsealed `wl_shm` pools without installing a process-wide `SIGBUS` handler.
- **Tradeoffs**: Re-entering `DisplayActivity` recreates the EGL context and re-uploads live textures once, while unsealed pools copy into a reusable scratch buffer.
- **Watch out**: Physical Adreno, Mali, and PowerVR drivers may show surface-resize timing or `eglSwapBuffers` quirks not reproduced on SwiftShader emulators, and pixel-upload/VSync mechanics follow D52.
- **Source**: de5bb148

### D49: Display input and IME JNI translate coordinates natively and send atomic X/Y scroll frames with axis stops

- **What**: `AndroidDisplay` converts physical view pixels and deltas to logical Wayland coordinates in `px_to_logical` using `compute_output_config`, exposes guarded pointer, touch, keyboard, and IME JNI methods—including atomic dual-axis `displayPointerAxis(dx, dy, discreteX, discreteY, source, timeMs)` and `displayPointerAxisStop` in matching lifecycle order—and forwards `zwp_text_input_v3` activation via `DisplayListener.onImeState`.
- **Why**: Input translation must use the compositor's authoritative output scale, scroll events need atomic X/Y frames and `wl_pointer.axis_stop` delivery, and IME activation must reach Android without waiting on a 2 s poll timer.
- **Tradeoffs**: Expands `Native.kt`/`lib.rs` (74 `@JvmStatic external` methods) and takes the short `metrics` mutex on pointer/touch calls.
- **Watch out**: Keep all display input JNI handlers lock-short and keep parameter order synchronized across `Native.kt`, `lib.rs`, and `display.rs`.
- **Source**: 9de424ff, 6c2037fc

### D50: Display clipboard JNI bridges host offers and guest clipboard updates through `DisplayListener`

- **What**: `Native.displaySetClipboard` (nullable `String` to clear/revoke host offers) and `DisplayListener.onGuestClipboard(String)` via `DisplayShared::with_listener` bridge host and guest Wayland UTF-8 clipboards.
- **Why**: Guest clipboard updates should reach `TerminalService` immediately over the existing `DisplayListener` channel instead of polling or adding a separate listener class.
- **Tradeoffs**: Guest clipboard text crosses JNI as a UTF-8 `jstring` (bounded to 1 MiB by `core/wayland`) on `appine-clip-rx`.
- **Watch out**: Keep the `onGuestClipboard` JNI signature in `display.rs` aligned with `Native.kt` and `proguard-rules.pro`.
- **Source**: 23a6ba8d

### D51: Auto HiDPI output scaling targets a 540 px minimum logical edge snapped to 0.25 increments

- **What**: `compute_output_config` raises Auto scaling's minimum logical edge from `480.0` to `540.0` and snaps Auto scale down to `0.25` steps (`floor(raw * 4) / 4`, clamped `>= 1.0`), yielding exact `2.0x` on 1080p phones while letting tablets follow native density.
- **Why**: A `480 px` floor caused right-edge toolbar clipping in Firefox and 3x software downsampling overhead on 1080p phones.
- **Tradeoffs**: UI elements render slightly smaller on 1080p phones than at `2.25x`, and `720 px`/`1440 px` screens step down to `1.25x`/`2.5x`.
- **Watch out**: Users wanting larger UI on compact 1080p screens must choose a manual scale override from the floating display toolbar.
- **Source**: d61dc77c

### D52: GLES display compositing uses `eglSwapInterval(0)`, eager pre-VSync `GL_UNPACK_ROW_LENGTH = 0` uploads, 2-slot ping-pong, overdraw culling, and no-op swap skipping

- **What**: `GlRenderer` sets `eglSwapInterval(0)` under `Choreographer` pacing, overrides `request_vsync()` without setting `dirty`, wakes `appine-gles` immediately on `request_frame()` for eager pre-VSync `prepare_snapshot()` and early `finish_frame_upload` buffer release, skips `glDrawArrays`/`eglSwapBuffers` when `PresentedScene` matches `last_presented`, culls occluded layers via `draw_plan_with` with `glInvalidateFramebuffer` on fullscreen-opaque frames, ping-pongs large (`>= 75%` area) updates onto a lazy second texture slot, and always uploads with `GL_UNPACK_ROW_LENGTH = 0` (expanding `>= 75%`-width tight-stride rects horizontally and packing narrow/padded rects into `scratch`).
- **Why**: Post-VSync single-texture `GL_UNPACK_ROW_LENGTH != 0` uploads, `eglSwapInterval(1)` stalls, redundant clears, and callback-only swaps caused multi-frame latency and 8–24 ms upload stalls.
- **Tradeoffs**: Actively full-frame-animating surfaces allocate a second GL texture slot lazily (~10 MiB VRAM at 1104×2340), narrow sub-rects copy briefly into `scratch`, and pacing relies on `Choreographer`/SurfaceFlinger rather than EGL swap interval.
- **Watch out**: Verified on `Pixel_4a_API_34` (`-gpu host`) only; physical Adreno/Mali GPUs and 16 KiB-page devices still need runtime checks for `glInvalidateFramebuffer`, ping-pong VRAM pressure, and real-app pacing.
- **Source**: 5c5ec746, d6fe729e

### D53: Non-SHM `SurfaceBuffer` layers upload through `GlRenderer`'s `scratch` texture path

- **What**: `GlRenderer::upload_layer` reads dimensions and pixels from `SurfaceBuffer`, using the zero-copy mapped path only when `as_shm()` returns `Some` and routing all other buffers (including 1×1 single-pixel buffers) through `scratch` into a sized texture scaled by the layer quad.
- **Why**: `upload_layer` previously assumed every layer backed onto `wl_shm` via `as_shm`, which could not handle `wp_single_pixel_buffer_manager_v1` buffers.
- **Tradeoffs**: A solid single-pixel layer still consumes a texture object and draw call rather than an untextured quad path.
- **Watch out**: Risk is low because non-SHM buffers reuse the existing `scratch` upload path already exercised by unsealed `wl_shm` pools.
- **Source**: 6e03a293

### D54: `appine-gles` drives `wp_presentation` feedback after swaps and rolls back `set_presenting` on spawn failure

- **What**: `AndroidDisplay::attach_surface` enables `set_presenting(true)` (rolling back to `false` after dropping `shared.render` if `appine-gles` thread spawn fails), `stop_renderer` disables it, and the render thread composes on VSync while `presentation_pending()`, calling `frame_presented(snapshot.commit_seq, shown.then(PresentTime::now))` or discarding feedback when no EGL renderer exists.
- **Why**: Only the `appine-gles` render thread knows whether a composed frame reached the screen, and leaving `presenting` enabled after a failed thread spawn would strand queued feedback indefinitely.
- **Tradeoffs**: Unchanged scenes count as presented without a swap using a post-`eglSwapBuffers` timestamp rather than scan-out time, and `presenting` briefly remains true until a spawn failure unwinds.
- **Watch out**: Drivers whose `eglSwapBuffers` returns well before scan-out report timestamps early by up to a frame, and `shared.render` must stay dropped before `set_presenting(false)` to preserve lock ordering.
- **Source**: 380577fb, 2e32f806

### D55: AAudio microphone capture uses shared `VOICE_RECOGNITION` input streams, stops on pause, and checks `RECORD_AUDIO` via JNI

- **What**: `AndroidAudioBackend` opens shared `VOICE_RECOGNITION` AAudio input streams per capture substream (consolidated with playback via `handle_state_rc` and `data_callback`), calls `AAudioStream_requestStop` for capture `pause(true)`, and gates opens on `RECORD_AUDIO` (`EACCES`) through `PermissionBridge` calling `MicrophonePermission.granted()` (installed in `MainApplication.onCreate`, logging JNI lookup/call failures once and falling back to AAudio enforcement).
- **Why**: Guest ALSA capture requires an Android input source across API 30+ that enforces user-granted `RECORD_AUDIO` without a startup prompt, avoids `AAUDIO_ERROR_UNIMPLEMENTED` on input pause, and surfaces broken JNI permission checks.
- **Tradeoffs**: Users must grant `RECORD_AUDIO` in Android settings, capture opens incur a brief JNI attach call, stopping an input stream does not freeze AAudio's internal FIFO like output pause, and distinct JNI failure stages log only once per process.
- **Watch out**: Capture stops in the background without a microphone foreground-service type, `PermissionBridge`/`MicrophonePermission.granted()` signatures and R8 keep rules must stay aligned, and rapid capture `PAUSE(1)`/`PAUSE(0)` plus grant/revoke behavior still need physical-device and release-APK verification.
- **Source**: 8855e4d1, aeab115c, 4a106a98, 8626c734

### D56: Venus emulates linear dma-buf images and exportable buffers over decoder-owned AHBs on qualifying hosts

- **What**: When enabled on a qualifying forward-route host (with `VK_ANDROID_external_memory_android_hardware_buffer`, `VK_KHR_external_memory_fd`, Vulkan 1.2 or 1.1 plus `VK_KHR_image_format_list`, and neither native dma-buf nor DRM modifier extension), the decoder advertises `VK_EXT_external_memory_dma_buf` and `VK_EXT_image_drm_format_modifier` (`DRM_FORMAT_MOD_LINEAR` only for six single-plane formats plus RGBA8/BGRA8 SRGB), backs modifier-list images with AHBs allocated at `vkCreateImage` (`GPU_SAMPLED_IMAGE | CPU_READ_OFTEN | CPU_WRITE_OFTEN` plus usage bits) and exportable buffers with overflow-checked page-rounded BLOB AHBs, answers requirements and plane-0 layouts from those AHBs (keeping all memory types on explicit-modifier UMA imports), validates cross-context image AHB sizes, guards NULL image handles and publish-before-init races, and isolates pure-C pNext/handle translation in `dmabuf.c` and NDK calls in `dmabuf_ahb.c`.
- **Why**: Adreno hosts expose AHB external memory without Linux dma-buf or DRM format modifier extensions, preventing Venus guests from sharing rendered images with a Wayland compositor.
- **Tradeoffs**: The decoder allocates an AHB before memory binding, CPU usage flags may disable compression or cost bandwidth, format features come from optimal tiling, and only single-plane `LINEAR` modifiers are supported.
- **Watch out**: Vendor gralloc implementations may still pick non-linear layouts or incompatible strides, Vulkan 1.1 hosts without `VK_KHR_image_format_list` no longer qualify, and cross-context PRIME/gralloc behavior across Adreno generations still needs physical-device validation.
- **Source**: 38b529d4, a4408022, 9c63d02b

### D57: GPU dma-buf emulation is gated on `Native.start(..., dmabuf)` and disabled end-to-end on reverse-route GPUs

- **What**: `Native.start` accepts `dmabuf: Boolean = false` (active only when `gpu != 0 && dmabuf != 0`, removing `gpu::dmabuf_switch`), `AndroidRenderer` computes `dmabuf = dmabuf && reverse.is_none()` to gate `GPU_OPEN.dmabuf` and `AndroidDisplay::new`, and the decoder/worker disable `appine_dmabuf` whenever `ctx->appine_allocator != NULL`.
- **Why**: Reading `debug.appine.venus.dmabuf` via `__system_property_get` required adb and could silently fail on restricted Android builds, while reverse-route GPUs (such as Mali-G715) spoof `HOST_VISIBLE` onto `gpu_type` and cannot import-and-map worker-allocated AHBs.
- **Tradeoffs**: Automated scripts can no longer toggle dma-buf via `setprop` alone without changing app preferences, and reverse-route GPUs stay on `wl_shm` even when the Settings toggle is enabled.
- **Watch out**: Existing instrumentation callers with fewer `Native.start` arguments rely on Kotlin's default-parameter bridge, and Mali reverse-route runtime verification remains pending on physical hardware.
- **Source**: 38b529d4, 9a7d20f6, a4408022, 9c63d02b

### D58: Emulated SRGB dma-buf images use mutable UNORM host AHB images with explicit view format lists

- **What**: Emulated `R8G8B8A8_SRGB` and `B8G8R8A8_SRGB` images allocate UNORM AHB host images with `VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT` and a `VkImageFormatListCreateInfo` combining UNORM, SRGB, and the guest's view formats (omitted when a mutable guest image supplies no list), and forward image format queries against that UNORM image.
- **Why**: Android hardware buffers have no SRGB formats and Vulkan requires an AHB image's format to match its buffer (`VUID-VkMemoryAllocateInfo-pNext-02387`), yet Wayland WSI prefers `B8G8R8A8_SRGB`.
- **Tradeoffs**: View format lists are capped at 64 entries and the host image's intrinsic format remains UNORM.
- **Watch out**: Operations acting on the image's own format rather than a view (`vkCmdBlitImage`, `vkCmdClearColorImage`) skip sRGB conversion, and drivers may reject or slow mutable AHB images.
- **Source**: 38b529d4

### D59: The `:venus` worker enforces strict per-request fd counts and gates `GPU_CREATE` flags and `GPU_IMPORT` on forward-route dma-buf

- **What**: `worker.c` receives up to two fds into `int in[2]`, closes all received fds and drops the connection on any fd-count mismatch (only `GPU_IMPORT` may carry exactly one fd), forwards `GPU_CREATE` `req.flags` only when `appine_dmabuf == 1 && !appine_allocator` (else `MAPPABLE`), and rejects `GPU_IMPORT` with `ENOTSUP` when disabled, `EIO` on 2 s AHB receive failure, or `EINVAL` on decoder refusal.
- **Why**: Accepting fds from the guest-driven main process requires strict protocol validation (avoiding a 4-byte stack overflow under `-DNDEBUG` on 64-bit) while keeping switch-off and reverse-route blob creation identical to prior behavior.
- **Tradeoffs**: The client collapses import failures other than `ENOMEM` and `ENODEV` into `EIO` for the main process.
- **Watch out**: Keep `worker_test.c` and `client.c` control-message buffer initialization synchronized whenever worker request types or fd-carrying commands change.
- **Source**: f25b5362, a4408022, 9c63d02b

### D60: Shareable PRIME blobs receive their AHB once into `AhbBuffer` and retire decoder resources separately

- **What**: `AndroidContext::create` receives a `SHAREABLE` blob's AHB once into `AhbBuffer` (`appine_gpu_receive_ahb`), maps it via `appine_gpu_map_ahb` only when `MAPPABLE` and coherent, releases the decoder resource separately through `ContextResource` on the retire thread, and exports the AHB to a socket for `appine_gpu_import`, while `MAPPABLE`-only blobs keep the existing single-mapping path.
- **Why**: A shareable blob's AHB must outlive its originating decoder resource while guest dma-buf fds or other contexts reference it, without re-receiving the AHB.
- **Tradeoffs**: Closing the last guest dma-buf file on the kernel thread can unmap the mapper's memory there.
- **Watch out**: Unmapping under the kernel lock has unmeasured latency impact, and a `MAPPABLE | SHAREABLE` blob backed by an image AHB or non-coherent type fails with `EIO` because `mapper.c` maps only BLOB AHBs.
- **Source**: f25b5362

### D61: GLES dma-buf presentation copies each imported `EGLImage` frame into the surface's ping-pong slot texture

- **What**: `display/import.rs` imports each image AHB as an `EGLImage`, tries `GL_TEXTURE_2D` before `GL_TEXTURE_EXTERNAL_OES`, respecifies the image before each frame, and draws it via one FBO pass with an ESSL 1.00 `.bgra` shader into the surface's ping-pong slot texture.
- **Why**: Direct composition of `EGLImage`s would require a second compositing shader path and tie dma-buf lifetimes to presentation rather than reusing the existing BGRA-in-RGBA ping-pong slot convention.
- **Tradeoffs**: Each updated frame still pays one full-size GPU FBO copy pass (avoiding CPU copies), and buffer release waits for the copy fence rather than display presentation.
- **Watch out**: The per-frame GPU copy and image-respecification overhead on Adreno has not yet been measured on hardware.
- **Source**: 1d0f939e

### D62: Display frame-path counters are gated independently on `debug.appine.display.stats`

- **What**: `AndroidDisplay::new` reads `debug.appine.display.stats == "1"` once via `display.rs`'s `property_is_one` to enable periodic `appine-display:` frame-path counter logging independently of the GPU dma-buf setting.
- **Why**: Benchmarking dma-buf presentation against the switch-off `wl_shm` baseline requires identical counters when dma-buf is off without affecting normal runs.
- **Tradeoffs**: Test runs must set and restore a separate debug system property to collect stats.
- **Watch out**: Untrusted apps may be blocked from reading `debug.*` properties on some Android builds, which silently leaves stats disabled.
- **Source**: 1d0f939e, 9a7d20f6, 9c63d02b

### D63: Display dma-buf import reads BLOB AHBs on the CPU while validating single-layer image AHB layouts

- **What**: `AhbPlatform::accepts` and `display/import.rs` require `layers == 1` plus matching format, stride, and size for image AHBs, while accepting BLOB AHBs whose size fits the requested stride and height by skipping `eglCreateImageKHR` and uploading them via `AHardwareBuffer_lock` (or CPU mapping) as `cpu_layers`.
- **Why**: Mesa's PRIME path can blit into linear buffers backed by BLOB AHBs that EGL cannot import as images, so rejecting them would break presentation instead of falling back cleanly.
- **Tradeoffs**: BLOB AHB dma-bufs still incur a CPU copy into textures, tracked under `cpu_layers`.
- **Watch out**: Monitor `cpu_layers` when Mesa takes the linear BLOB fallback path because CPU readback cost scales with frame size and rate.
- **Source**: 1d0f939e, 9c63d02b

### D64: Display dma-buf import polls guest fences non-blockingly with 2 ms retries capped at 100 ms

- **What**: `display/import.rs` polls guest dma-buf fences with timeout 0, retains the previous texture while retrying on 2 ms render-thread wakes for up to 100 ms per layer generation before displaying anyway and logging once, and returns no compositor release fence to the guest.
- **Why**: Venus usually waits for GPU completion before committing, yet a stuck or unsignaled fence must never freeze the `appine-gles` render thread or window.
- **Tradeoffs**: A stuck fence can hold a stale frame for up to 100 ms and triggers 2 ms wake-ups while fences or copies remain in flight.
- **Watch out**: If Venus does not wait before commit on some drivers, frames will arrive late and surface in `fence_waits` counters.
- **Source**: 1d0f939e

### D65: Failed dma-buf export allocations retain a `VK_NULL_HANDLE` error object while non-export failures stay fatal

- **What**: When `vkr_appine_dmabuf_allocate` fails on an allocation with `VkExportMemoryAllocateInfo` (`handleTypes != 0`), it logs the failure and keeps a zombie object with `VK_NULL_HANDLE` and `appine_error` that `vkr_device_memory_export_blob` and bind/commitment/capture-address/sparse-bind/destroy paths refuse or clean up without calling the driver, while non-export failures still omit the object and log.
- **Why**: Mesa's Venus sends `vkAllocateMemory` asynchronously without awaiting a reply, so export callers only observe failure on the subsequent blob creation and then issue `vkFreeMemory`, which would otherwise kill the context on a missing object ID.
- **Tradeoffs**: Asynchronous export callers see `VK_ERROR_OUT_OF_DEVICE_MEMORY` from the blob rather than the driver's exact `VkResult` (logged only), synchronous callers may leak the zombie object until `vkDestroyDevice`, and failed cross-context imports without export still terminate the context on next use.
- **Watch out**: Ensure every new `vkr_device_memory` dispatch path checks `mem->appine_error` before dereferencing or forwarding `VK_NULL_HANDLE` to the host driver.
- **Source**: 68f79735, a4408022

### D66: AHB imports in `vkr_appine_dmabuf_allocate` remap incompatible memory types to an equivalent guest-and-host type on the same heap

- **What**: Whenever an AHB's `memoryTypeBits` excludes the guest's chosen memory type across image, BLOB export, or resource imports in `vkr_appine_dmabuf_allocate`, the decoder queries host memory properties and picks the lowest allowed type matching both guest-view and host flags on the same heap in both.
- **Why**: Drivers such as Adreno 829 restrict BLOB AHBs to a subset of memory types (types 1 and 4 only), and matching only one side's flags could select a type with mismatched host-visible or cached properties.
- **Tradeoffs**: Adds one `vkGetPhysicalDeviceMemoryProperties` query per remap and one `vkGetAndroidHardwareBufferPropertiesANDROID` query per allocation on this path.
- **Watch out**: Drivers whose AHB types have no matching equivalent still fail, and the decoder does not verify the remapped host type against a later buffer's `memoryTypeBits` (`VUID-vkBindBufferMemory-memory-01035`).
- **Source**: 47cd9ae2

### D67: AHB BLOB memory-type filtering initializes queue families first, preserves coherent support, zero-initializes reverse masks, and adds C decoder tests

- **What**: `android-blob.patch` initializes queue families before memory properties, gates `appine_probe_ahb_blob_memory_types()` on `coherent_mask != 0`, filters host-visible types inline only when `ahb_types & coherent_mask` is non-zero (falling back explicitly to `~0u` with `vkr_log` diagnostics), zero-initializes `appine_ahb_blob_memory_types` on the reverse route before UUID matching, adds `ahb_blob_memory_type_scenarios()` in `decoder_test.c`, and compiles `android_blob.c` with `-Wall -Wextra -Werror` in `hosts/android/gpu/tests/run`.
- **Why**: Unconditional filtering could leave zero `HOST_VISIBLE | HOST_COHERENT` types on drivers with disjoint masks, reverse-route UUID mismatches previously left the mask at `~0u`, redundant queue-family queries and missing logs hindered diagnosis, and `android_blob.c` lacked C regression tests and `-Werror` enforcement.
- **Tradeoffs**: Keeping forward-route filtering inline slightly lengthens `vkr_physical_device_init_memory_properties` to minimize `dmabuf.patch` hunk churn, and drivers with disjoint probe masks fall back to unfiltered properties rather than violating the Vulkan spec.
- **Watch out**: Monitor physical Adreno 829 and non-Adreno hardware for drivers whose gralloc-allocated BLOB `memoryTypeBits` differs from Vulkan-exported BLOB `memoryTypeBits` or where temporary `VkDevice` creation adds noticeable startup latency.
- **Source**: a828400f

## Superseded

- ~~A `vt` cargo feature behind the `appine.vt` Gradle property, debug only and off by default, probed by `VtNative.available` (394aecf)~~ → replaced by **D6** in b38d29c (2026-11-04)
- ~~AGP pinned to 9.3.3 so Android Studio 2026.1 can import the project (96d2997)~~ → reverted in f6c6cf5 (2026-11-05) once Android Studio 2026.2.2 supported AGP 9.4.1
- ~~minSdk 29 (D3 in part, round 07)~~ → replaced by **D3** in 0709982 (2026-11-07)
- ~~The Ghostty 1.4.0 source with the Zig packages fetched by a configure run and proxy variables removed (D6, 394aecf, b38d29c), and released sources bundling the Ghostty release with its zig-pkg bundle (D4, b38d29c)~~ → replaced by **D6** and **D4** in 172be7c (2026-11-11)
- ~~build.rs passes the Ghostty source directory's name as `APPINE_GHOSTTY` for the snapshot version (600700b)~~ → replaced by android/terminal **D44** in 172be7c (2026-11-11, recorded under android/terminal)
- ~~Material Components and androidx.core declared inline in build.gradle.kts (D7 in part, 55be399)~~ → replaced by **D7** and **D20** in ef7a803 (2026-11-11)
- ~~NoticesTask generation and license allow-list validation, including D7, D12–D14, D20–D22 qualifications~~ → replaced by **D24** in bd580227 (2026-11-14)
- ~~D5 combined ownership of the newly extracted child modules~~ → replaced by **D5** in 60790c14 (2026-11-15; scope only, inherited implementation decisions remain here)
- ~~The shared --release build for every APK in D2~~ → replaced by **android/build D5** in 7b3e57c5 (2026-11-17), retaining the debug hooks.
- ~~Calling `AAudioStream_requestFlush` immediately after `AAudioStream_requestStop` in `AndroidAudioStream::stop` (becaa503)~~ → replaced by **D46** in 314b2709 (2026-12-12, implicit refinement)
- ~~Strided `GL_UNPACK_ROW_LENGTH` single-texture post-VSync uploads in 5c5ec746 (and initial `GL_UNPACK_ROW_LENGTH` upload path in de5bb148)~~ → replaced by **D52** in d6fe729e (2026-12-14)
- ~~Single-axis `Native.displayPointerAxis` without `wl_pointer.axis_stop` in 9de424ff~~ → replaced by **D49** in 6c2037fc (2026-12-14, implicit refinement)
- ~~Duplicate the APK descriptor and limit reads to the supplied range in `Native.importRootfsAsset` (fcdbaa3d)~~ → replaced by **D47** in a1fcba86 (2026-12-16)
- ~~Checking `RECORD_AUDIO` via `dlopen`/`APermissionManager_checkPermission` (API 31+ only) in 8855e4d1~~ → replaced by **D55** in aeab115c (2026-12-24)
- ~~Reading `debug.appine.venus.dmabuf` once in `Native.start` (38b529d4)~~ → replaced by **D57** in 9a7d20f6 (2026-12-24)
