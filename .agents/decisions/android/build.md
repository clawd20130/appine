# Android build and packaging (android/build) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/build"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)
>
> Decisions on android/build made before it was split from android/native keep their `android/native` tags and live in `.agents/decisions/android/native.md`: D2–D7, D10, D12–D14, D20–D22, D24–D26, D28 and the dependency portion of D32.

## Active

### D1: Android packaging is separate from runtime JNI

- **What**: android/build owns build configuration, dependencies, packaged assets and release sources, while runtime JNI remains in android/native. Distribution signing remains unspecified in the build map.
- **Why**: The extracted subsystem needs a focused architecture reference with explicit integration boundaries.
- **Tradeoffs**: Pre-split decisions remain in the parent snapshot and related changes may require several maps.
- **Watch out**: The `2026-12-16` full source-verified refresh (`f4140be4`) replaced the split-only baseline, leaving one device-test residual under `To verify`.
- **Source**: 60790c14; 39e55b4b, 71790fde; f4140be4

### D2: The manifest explicitly exposes supported app languages

- **What**: The application references locale_config for en, zh-CN, zh-Hant, ko and ja, enabling the Android 13+ picker while Android 11–12 follow the system language.
- **Why**: System language choices must match the translations the app ships.
- **Tradeoffs**: The explicit list and build map require manual synchronization, with UnusedAttribute suppressed for the application declaration.
- **Watch out**: Vendor picker behavior remains unverified and the application-level suppression also covers later unused attributes on that element.
- **Source**: e406fc21, 5bd37526; 39e55b4b

### D3: The exemption request starts with a user tap

- **What**: Declare REQUEST_IGNORE_BATTERY_OPTIMIZATIONS for the package-specific system confirmation opened from the terminal banner.
- **Why**: Android requires the permission declaration for this direct request.
- **Tradeoffs**: The APK carries an additional permission for an optional prompt.
- **Watch out**: The effect on long-running commands still needs physical-device measurement.
- **Source**: 7a931d97

### D4: Both Gradle native build paths resolve the same Zig executable

- **What**: Browser and Cargo tasks use the nonblank local.properties zig.path first, then ZIG, then zig on PATH, through a shared provider.
- **Why**: An IDE Gradle daemon can lack the shell environment that locates Zig.
- **Tradeoffs**: Developers maintain a machine-local override, and direct Cargo invocations still use ZIG or PATH.
- **Watch out**: An invalid nonblank local path must fail without silently selecting a different compiler.
- **Source**: 757b91c8

### D5: Release APKs shrink Java, resources and native code

- **What**: Use R8 and resource shrinking with JNI method and VtSession.on* keep rules, build native release code with full LTO and one codegen unit in android-release, and build debug APKs with release plus test-hooks and borrow-check.
- **Why**: The measured arm64 APK shrank from 27.54 to 16.01 MiB while debug rebuilds kept their faster profile.
- **Tradeoffs**: On the recorded M2 Pro a warm-cache JNI edit took 31.12 s with android-release versus 1.29 s with release.
- **Watch out**: Keep new native callbacks explicitly when they fall outside the pattern, and archive the matching R8 mapping.
- **Source**: 7b3e57c5; f674e98c

### D6: Cargo and Android use the same release version

- **What**: Keep Cargo.toml, Cargo.lock and Gradle aligned at Appine 1.4.0 (`versionCode 6` on Android), and keep local `android/app/release` exports out of Git.
- **Why**: The APK and native packages must identify the same Appine release.
- **Tradeoffs**: Cargo and Gradle still declare versions separately and require manual synchronization.
- **Watch out**: Check both declarations and Cargo.lock when preparing a release so neither drifts out of sync.
- **Source**: 295fbe95, 3a7019eb, 09645b4f, c1ec39df, 85f70179, ad9590ed

### D7: The pinned virglrenderer Venus decoder is verified, patched separately and built with CMake

- **What**: `scripts/fetch-virglrenderer` verifies the pinned virglrenderer 1.3.0 archive and re-extracts after clearing stale directories whenever `src/venus/vkr_renderer.c` is missing, CMake applies `android-blob.patch`, `venus-teardown.patch`, and `dmabuf.patch` as separate ordered inputs while compiling `dmabuf.c` and `dmabuf_ahb.c` into `appine_venus` for debug and release APKs, and static notices and release sources include it.
- **Why**: Debug and release APKs need reproducible Venus builds, independent patch tracking across blob allocation, teardown, and AHB dma-buf emulation, and recovery from partial trees left by `rust-cache` target cleaning.
- **Tradeoffs**: Adds build prerequisites, tracks three ordered patches tied to virglrenderer 1.3.0, and relies on `src/venus/vkr_renderer.c` rather than verifying every extracted file.
- **Watch out**: Upgrading virglrenderer requires refreshing all three patches together alongside attribution and the `vkr_renderer.c` layout check, and a partially corrupted tree containing that file will not trigger re-extraction.
- **Source**: 87c7d9db, e94c49df, 87f1094f, 38b529d4

### D8: New Alpine installs package pinned offline OpenRC packages

- **What**: Pin four Alpine OpenRC packages, share the staged `libcap2` package with bubblewrap, and include their licenses and source origins in the Alpine notice.
- **Why**: First launch must set up OpenRC offline with verifiable packages and matching distribution attribution.
- **Tradeoffs**: The four package downloads add 460,050 bytes to the bundled assets.
- **Watch out**: Package revisions removed from Alpine mirrors require refreshed pins and updated notices.
- **Source**: d0ff9a31

### D9: The Venus renderer target optimizes independently for size

- **What**: Set `-Oz` and `-flto=full` as private compile options on `appine_venus` in `hosts/android/gpu/CMakeLists.txt`.
- **Why**: The Venus decoder can shrink independently of the CPU engine and kernel without penalizing their build flags.
- **Tradeoffs**: Full LTO shifts GPU code generation into the final link.
- **Watch out**: Device performance with the size-optimized renderer has not been measured.
- **Source**: b37ad74a

### D10: Debug APKs coexist with release via a `.debug` ID and soft yellow icon outline

- **What**: Set `applicationIdSuffix = ".debug"` in `buildTypes.debug` (keeping `namespace` at `io.github.mthli.appine`, provider authorities on `${applicationId}` and the shared `Appine` label) and override `ic_foreground_stroke_color` to `#F5DF4D` in debug resources.
- **Why**: Debug builds need a separate package ID and a harmonious visual cue so they can be installed alongside release builds.
- **Tradeoffs**: The softer yellow has slightly less contrast against the white icon body, and Android themed/monochrome icons render without the colored stroke while sharing the `Appine` label.
- **Watch out**: Side-by-side device installation, instrumentation under `io.github.mthli.appine.debug` and launcher icon rendering remain unverified on device.
- **Source**: 1afcffbc, 8ab3b92b

### D11: `libghostty-vt`'s Zig build is isolated from Appine's Git repository

- **What**: `hosts/android/build.rs` clears `GIT_DIR` and `GIT_WORK_TREE` and sets `GIT_CEILING_DIRECTORIES` to the canonical parent of `libghostty-vt`'s source tree when invoking `zig build`.
- **Why**: `libghostty-vt`'s `Config.zig` invokes `git` even under `-Demit-lib-vt`, walking up from `target/ghostty/` into Appine's `.git` and panicking on Appine release tags like `v1.1.0-3`.
- **Tradeoffs**: Relies on standard Git ceiling-directory handling and `fs::canonicalize` succeeding while still allowing an explicit `APPINE_GHOSTTY_SRC` Git checkout to report its own metadata.
- **Watch out**: Future `libghostty-vt` releases that change how `GitVersion.detect` handles `error.GitNotRepository` or require an explicit version flag will need `build.rs` updated.
- **Source**: 166dd6ee

### D12: Offline Alpine assets come from a verified inventory

- **What**: Gradle derives the branch and task inputs from the pinned inventory and verifies every asset before replacing the generated bundle.
- **Why**: A cache can hold several Alpine versions.
- **Tradeoffs**: Inventory changes invalidate the generation task.
- **Watch out**: Each independent bundle needs all its shared libraries.
- **Source**: d10f2973

### D13: Local Android tests use JUnit 4

- **What**: Gradle provides JUnit 4.13.2 to local unit tests.
- **Why**: Pure Kotlin policy tests can run off-device.
- **Tradeoffs**: The dependency belongs to the test configuration.
- **Watch out**: Adding it to the app configuration would affect packaging and notices.
- **Source**: 19e8be6f

### D14: Release sources resolve Alpine packages in main and community

- **What**: The release script uses the first matching APKBUILD in main or community and vendors the complete locked Cargo workspace.
- **Why**: Some shipped Alpine packages originate in community.
- **Tradeoffs**: Community origins require a second lookup.
- **Watch out**: Archive extraction depends on the upstream directory layout.
- **Source**: 5fed6c24

### D15: Address-copy actions use the existing non-exported components

- **What**: Target ordinary notification address copies at `Notifications.ReportReceiver` and authenticated copies at `NotificationActivity`.
- **Why**: Explicit component targets route each copy action through its intended privacy path.
- **Tradeoffs**: The receiver keeps its report-specific name while handling address copies too.
- **Watch out**: Both components must remain non-exported.
- **Source**: 118e3d96

### D16: The manifest declares local-network access for guest connections

- **What**: Declare `ACCESS_LOCAL_NETWORK` in the app manifest for API 37.
- **Why**: Guest sockets use the app’s permissions, and targeting SDK 37 requires this declaration for LAN access.
- **Tradeoffs**: The permission adds a Nearby devices runtime grant.
- **Watch out**: Denying the grant leaves guest LAN connections blocked until the user grants access.
- **Source**: 43a93c0a

### D17: MainActivity handles night-mode changes under the selected terminal theme

- **What**: Keep `uiMode` in `MainActivity`’s `configChanges` so a system night-mode toggle recreates the activity only when the terminal follows the system.
- **Why**: A user who selected a fixed light or dark theme should keep the current activity across system night-mode changes.
- **Tradeoffs**: The activity owns the recreation check.
- **Watch out**: Other `uiMode` changes need their own handling if they should affect the terminal.
- **Source**: 3ddcc3bb

### D18: Build scripts guard Venus and `libghostty-vt` builds with per-file tracking and stamps

- **What**: `hosts/android/build.rs` emits per-file `cargo:rerun-if-changed` across `hosts/android/gpu/` and gates CMake/Ninja/Zig invocations with `.appine-{cmake,zig}-stamp`, while `gpu/CMakeLists.txt` guards Venus source copy/patch and `config.h` writes with SHA-256 stamps.
- **Why**: Editing `vt.c` previously triggered full Venus recopy/repatch and `-Oz -flto=full` plus `zig build` rebuilds because `rerun-if-changed=gpu` watched only the directory inode.
- **Tradeoffs**: Maintains stamp files in `$OUT_DIR` alongside CMake and Zig build outputs.
- **Watch out**: Any new external input outside `gpu/`, `vendor/`, or `LIB_VERSION` must be added to the stamp inputs so incremental builds never go stale.
- **Source**: 0dbe5b03

### D19: `libghostty-vt` is pinned at 1.1.0 with verified tarballs and synchronized notices

- **What**: `scripts/fetch-ghostty` and `hosts/android/build.rs` pin minisign-verified `libghostty-vt` 1.1.0 source/deps SHA-256 digests, and `android/app/src/main/assets/notices/{index.json,ghostty.html}` reflect version 1.1.0.
- **Why**: `libghostty-vt` 1.1.0 delivers resize/reflow crash fixes, prompt/wrapping fixes, and performance improvements while preserving the 1.x C ABI, Zig 0.17.0, and third-party notices.
- **Tradeoffs**: Bumps the terminal snapshot version string from 1.0.0 to 1.1.0 (causing one-time transcript-replay fallback on upgrade) and populates a fresh Zig cache under `target/ghostty/libghostty-vt-1.1.0`.
- **Watch out**: `scripts/fetch-ghostty` still checks only pinned SHA-256s at runtime, and `build.rs` continues relying on `GIT_CEILING_DIRECTORIES` and an isolated `ZIG_GLOBAL_CACHE_DIR` with Zig 0.17.x.
- **Source**: 73fd1427

### D20: `libappine.so` links NDK `libaaudio` directly at API 30

- **What**: `hosts/android/build.rs` links the system NDK `aaudio` library directly into `libappine.so`.
- **Why**: `hosts/android/src/audio.rs` calls NDK `libaaudio` C symbols directly without adding C++ runtimes, third-party crates, or notice entries.
- **Tradeoffs**: Requires Android API 26+, which is already covered by `minSdk = 30`.
- **Watch out**: Any future AAudio symbol referenced by `hosts/android/src/audio.rs` must stay within API 30 NDK stubs.
- **Source**: becaa503

### D21: `android/README.md` is organized as the scannable build, testing, and notice guide

- **What**: `android/README.md` uses grouped overview bullets, structured Building subsections (preserving `#building`), a standalone Testing section with an Emulator proxy subsection, and refreshed open-source license maintenance checklists.
- **Why**: Android setup, test runner flags, ProGuard rules, and notice maintenance needed an accurate, scannable entry point linked from other docs.
- **Tradeoffs**: Adds headings and checklists (166 vs. 113 lines) while delegating deep setup and lifecycle mechanics to `.agents/maps/android/`.
- **Watch out**: Keep tool versions, ProGuard keep rules, instrumentation flags, and license inventories updated alongside future build or test changes.
- **Source**: 94a56b70

### D22: `androidResources.noCompress += "tgz"` avoids outer APK recompression of bundled tarballs

- **What**: Gradle keeps `androidResources.noCompress += "tgz"` solely to store already gzip-compressed `.tgz` assets without outer ZIP recompression rather than to support `AssetManager.openFd`.
- **Why**: Eliminates pointless outer deflate/inflate on the 4 MB Alpine minirootfs tarball without coupling setup to `openFd` repackaging fragility.
- **Tradeoffs**: Adds 12,868 bytes (0.3% of `rootfs.tgz`) to APK size and applies to every `.tgz` asset.
- **Watch out**: Future `.tgz` assets will also be stored uncompressed, though repackaging tools that ignore `noCompress` only forfeit minor build/read savings rather than breaking setup.
- **Source**: fcdbaa3d, a1fcba86

### D23: Wayland display packaging links `appine-wayland` and NDK `EGL`/`GLESv3` and retains explicit `DisplayListener` R8 rules

- **What**: `hosts/android/Cargo.toml` adds workspace `appine-wayland`, `hosts/android/build.rs` links system NDK `EGL` and `GLESv3`, `AndroidManifest.xml` declares non-exported `DisplayActivity`, and `proguard-rules.pro` keeps `Native$DisplayListener` with explicit per-method rules including `onImeState(boolean, int, int, int, int)` and `onGuestClipboard(java.lang.String)`.
- **Why**: Packaging the pure-Rust Wayland compositor and GLES 3.0 renderer requires zero new third-party dependencies or notices while preventing R8 from stripping JNI-invoked `DisplayListener` callbacks.
- **Tradeoffs**: Relies on Android API 30+ system `libEGL.so`/`libGLESv3.so` and requires manual synchronization of per-method `DisplayListener` keep entries.
- **Watch out**: Any callback signature drift between `hosts/android/src/display.rs` and `proguard-rules.pro` breaks release builds silently at runtime and must be re-checked with `assembleRelease`.
- **Source**: de5bb148, 9de424ff, 23a6ba8d

### D24: `DisplayActivity` opens with `stateAlwaysHidden|adjustResize` and is documented in `android/README.md`

- **What**: `AndroidManifest.xml` sets `android:windowSoftInputMode="stateAlwaysHidden|adjustResize"` on `.DisplayActivity`, and `android/README.md` documents `DisplayActivity`, `hosts/android/src/display.rs`, `DisplayListener` ProGuard retention, and `DisplayTest` runner arguments.
- **Why**: Auto-launching `DisplayActivity` from `MainActivity` should open fullscreen instead of leaving the terminal's soft keyboard covering half the screen, while `android/README.md` must stay current with the graphical display stack.
- **Tradeoffs**: Hiding an already-open terminal keyboard takes ~200 ms before the display surface reaches full height, while tapping text fields or the toolbar keyboard button still summons the IME with `adjustResize`.
- **Watch out**: Automated tests capturing the first frame after `DisplayActivity` opens must wait for the IME hide transition to settle before asserting fullscreen height.
- **Source**: d61dc77c

### D25: R8 retains `MicrophonePermission.granted()` explicitly for audio JNI lookups

- **What**: Add `-keep class io.github.mthli.appine.MicrophonePermission { public static boolean granted(); }` in `android/app/proguard-rules.pro`.
- **Why**: Minified release builds must preserve the JNI-invoked `MicrophonePermission.granted()` entry point without keeping the entire class.
- **Tradeoffs**: Any future JNI callbacks added to `MicrophonePermission` must be listed in `proguard-rules.pro` explicitly.
- **Watch out**: Renaming `granted()` or changing its signature without updating `proguard-rules.pro` will silently break JNI lookup in release builds.
- **Source**: aeab115c

## Superseded

- ~~One --release Cargo profile for every APK in android/native D2~~ → replaced by **D5** in 7b3e57c5 (2026-11-17).
- ~~Material Yellow A700 (`#FFD600`) debug icon stroke in 1afcffbc~~ → replaced by **D10** in 8ab3b92b (2026-11-21).
- ~~Choosing APK inputs by the newest version in the cache (android/native D12)~~ → replaced by **D12** in d10f2973 (2026-11-24)
- ~~`libghostty-vt` 1.0.0 pin and notices in android/native D6 (172be7cc)~~ → replaced by **D19** in 73fd1427 (2026-12-12)
- ~~Exclude `tgz` from APK recompression for `AssetManager.openFd` (fcdbaa3d)~~ → replaced by **D22** in a1fcba86 (2026-12-16)
