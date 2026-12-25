# android/build Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/build.md` for the paired decision history (pre-split decisions D2–D7, D10, D12–D14, D20–D22, D24–D26 and D28 stay in `.agents/decisions/android/native.md`).
>
> Verified: 2026-12-16 (full mapping, 10 claims independently verified; 2 refuted counts corrected, 1 device-test residual)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `BuildNativeGuestTask` builds and ELF-verifies 16 KiB-aligned `libappine_native_guest.so` packaged uncompressed in the APK)

## Responsibilities

Configures and packages the Android APK, `libappine.so` (`cargo-ndk`, Zig `libghostty-vt` + Wuffs, CMake/Ninja `virglrenderer` Venus), the freestanding static-PIE ARM64 native guest helper `libappine_native_guest.so` (`BuildNativeGuestTask`), static guest browser launcher (`appine-open-url`), staged Alpine rootfs/package assets, manifest declarations, ProGuard/R8 rules, static open-source notices/licenses (`assets/notices/`, `android/licenses/`), and source-release archives. Root: `hosts/android/{Cargo.toml,build.rs}`, `hosts/android/gpu/CMakeLists.txt`, Android Gradle files/wrapper, `AndroidManifest.xml`, `android/app/src/debug/`, `android/licenses/`, `assets/notices/`, `scripts/fetch-ghostty`, `scripts/fetch-virglrenderer`, `scripts/release-sources`. Runtime JNI/audio/display/`MainApplication` belong to `android/native`; Venus GPU bridge/`GpuService`/C worker and decoder patches (`hosts/android/gpu/` excl. `CMakeLists.txt`) to `android/gpu`; notice UI to `android/licenses`; tests to `android/tests`; fonts to `android/vtrender`; rootfs fetch/scripts to `android/setup`; CI to `harness`.

## Key types

- `CargoNdkTask` (`android/app/build.gradle.kts`) — variant Rust build task (`buildRust<Variant>`) running `cargo ndk -t arm64-v8a --platform 30` with `CARGO_TARGET_DIR=target/android`, AGP's NDK in `ANDROID_NDK_HOME` + `ANDROID_NDK_ROOT`, and resolved `ZIG`; never up-to-date.
- `BuildNativeGuestTask` (`android/app/build.gradle.kts`) — variant task (`buildNativeGuest<Variant>`) compiling `core/kernel/native_guest/{guest.c,guest_asm.S}` with NDK `aarch64-linux-android30-clang` (or `clang.exe --target=aarch64-linux-android30` on Windows) as a Bionic-free static-PIE (`-O2 -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -mno-outline-atomics -fno-jump-tables -fvisibility=hidden -fPIE -pie -Wl,--no-dynamic-linker -Wl,-Bsymbolic -Wl,-z,max-page-size=16384 -Wl,--build-id=none -Wall -Wextra -Werror`) into `generated/native-guest/<variant>/jniLibs/arm64-v8a/libappine_native_guest.so`, then verifying the ELF64 in pure Kotlin (`ET_DYN`, `EM_AARCH64`, no `PT_INTERP`, `>= 1` `PT_LOAD` with `p_align >= 16384`, `PT_DYNAMIC` `DF_1_PIE`, zero `DT_NEEDED`, zero dynamic relocations across `RELA`/`REL`/`RELR`/`JMPREL`/`ANDROID_*`).
- `RootfsAssetTask` (`android/app/build.gradle.kts`) — shared `rootfsAsset` task reading `scripts/fetch-rootfs --assets`, verifying cached SHA-256 digests in `target/rootfs`, and staging `rootfs.tgz`, `doas.apk`, `bash/`, `procps/`, `bubblewrap/`, and `openrc/`.
- `BrowserAssetTask` (`android/app/build.gradle.kts`) — shared `browserAsset` task compiling `hosts/android/open-url.c` with Zig (`aarch64-linux-musl -static -O2 -s`) into generated asset `appine-open-url`; never up-to-date.

## Public entry points

- Gradle (`android/`): `./gradlew assembleDebug lintDebug` (CI default), `testDebugUnitTest`, `assembleRelease`, `connectedDebugAndroidTest` (`-Pandroid.testInstrumentationRunnerArguments.network=true`).
- Rust Android lint: `cargo ndk -t arm64-v8a --platform 30 clippy --release -p appine-android -p appine-kernel -- -D warnings`.
- Source scripts: `scripts/fetch-ghostty [dir]` (default `target/ghostty`), `scripts/fetch-virglrenderer [dir]` (`target/virglrenderer`), `scripts/release-sources [dir]` (`target/release-sources`).

## Data flow / lifecycle

### Toolchain, Zig and Gradle variants

- Gradle 9.9.1 / AGP 9.4.1 (built-in Kotlin, Java 17), `compileSdk = 37`, `minSdk = 30`, `targetSdk = 37`, `ndkVersion = "29.0.14206865"`, `versionCode = 6`, `versionName = "1.4.0"` (matches workspace `Cargo.toml`), strict repositories (`google()`, `mavenCentral()`, `FAIL_ON_PROJECT_REPOS`). `libs.versions.toml` pins AndroidX (`biometric:1.1.0`, `browser:1.10.0`, `core:1.19.1`, `preference:1.2.1`, `recyclerview:1.2.1`, `webkit:1.18.0`), `material:1.14.0`, and test deps (`junit:4.13.2`, `runner:1.7.0`, `ext:junit:1.3.0`). Kotlin `allWarningsAsErrors = true`; lint `warningsAsErrors = true` (ignoring `GradleDependency`, `AndroidGradlePluginVersion`, `OldTargetApi`, `ExpiringTargetSdkVersion`, `OutdatedLibrary`).
- Zig resolves from trimmed non-empty `zig.path` in `android/local.properties`, then `ZIG`, then `PATH`. `BrowserAssetTask` builds `hosts/android/open-url.c` (`-std=c11 -Wall -Wextra -Werror`) into `appine-open-url`.
- `debug` builds `--profile release --features test-hooks,borrow-check` (`applicationIdSuffix = ".debug"`, `127.0.0.1` cleartext network security config, `#F5DF4D` `ic_foreground_stroke_color`). `release` selects Cargo `[profile.android-release]` (`lto = true`, `codegen-units = 1`), `isMinifyEnabled = true`, `isShrinkResources = true`, debug signing, and `proguard-rules.pro` (keeping `io.github.mthli.appine.*` native methods, `VtSession.on*(...)`, `GpuService { *; }`, `GpuConnection.close()`, `MicrophonePermission.granted()`, `BackupProgress.onProgress(long, long, long)`, and `DisplayListener`'s four callbacks).

### Native build (`hosts/android/build.rs`, `gpu/CMakeLists.txt`)

- **Venus (`build_venus`)**: uses NDK's CMake 3.22.1/Ninja (`arm64-v8a`, `ANDROID_PLATFORM=30`, `Release`). `.appine-cmake-stamp` (`ANDROID_NDK_HOME`) + mtime checks gate configure (`CMakeLists.txt`, `*.patch`, `build.rs`, `vkr_renderer.c`) and `cmake --build` (`gpu/` files, `build.ninja`). `CMakeLists.txt` applies `android-blob.patch`, `venus-teardown.patch` and `dmabuf.patch` in order to copies of `vkr_*.{c,h}`, uses SHA-256 `.patch-stamp` over `vkr_*.{c,h}`, patches, and `vkr_device_object.{py,json}`, adds `android_blob.c`, `dmabuf.c`, `dmabuf_ahb.c`, `worker.c`, `client.c`, `probe.c` and `mapper.c`, compiles `-Oz -flto=full -fvisibility=hidden`, and links `static=appine_venus`, `vulkan`, `EGL`, `GLESv3`, `android`, `aaudio`, `log`, `dl`, `m`.
- **`libghostty-vt` & `vt.c`**: requires `target/ghostty/libghostty-vt-1.1.0` (or `APPINE_GHOSTTY_SRC`) + `<src>-deps`. `.appine-zig-stamp` + mtime checks gate `$ZIG build -Demit-lib-vt -Dcpu=baseline -Doptimize=ReleaseFast -Dtarget=aarch64-linux-android --system <deps>` with `ZIG_GLOBAL_CACHE_DIR=<src>/.zig-global-cache` and unset `GIT_DIR`/`GIT_WORK_TREE` + `GIT_CEILING_DIRECTORIES`. Compiles `src/vt.c` (`-std=c11`, Wuffs hash from `pkg/wuffs/build.zig.zon`, checking `wuffs-v0.4.c`) and links `static=ghostty-vt`.

### Packaging, manifest, notices and source releases

- `androidResources.noCompress += "tgz"` skips outer APK recompression of `rootfs.tgz`; `jniLibs.useLegacyPackaging = false` stores 16 KiB-aligned `libappine.so` and `libappine_native_guest.so` uncompressed (the latter launched in-place via `/system/bin/linker64 <apk>!/lib/arm64-v8a/libappine_native_guest.so`). `alpineBranch` sets `BuildConfig.ALPINE_BRANCH` (`v3.24`), and `RootfsAssetTask` verifies 17 cached sources and stages 19 assets (`libncursesw` and `ncurses-terminfo-base` copy into both `bash/` and `procps/`).
- `AndroidManifest.xml` declares permissions (`INTERNET`, `ACCESS_LOCAL_NETWORK`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `WAKE_LOCK`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`, `RECORD_AUDIO`), `<uses-feature android:name="android.hardware.microphone" android:required="false">`, `MainApplication`, `allowBackup="false"`, `localeConfig` (`en`, `zh-CN`, `zh-Hant`, `ko`, `ja`), `MainActivity` (`singleTask`, `adjustResize`), `DisplayActivity` (`singleTop`, `stateAlwaysHidden|adjustResize`, `Theme.Appine.Terminal`), `SettingsActivity`, `LicensesActivity`, `LicenseActivity`, `NotificationActivity`, `Notifications$ReportReceiver`, `DiagnosticProvider`, `Documents` (`MANAGE_DOCUMENTS`, exported), `GpuService` (`process=":venus"`), and `TerminalService` (`foregroundServiceType="specialUse"`).
- `assets/notices/index.json` lists 52 entries (5 full `license` texts, 32 `crate-*` Rust crates, and 15 components incl. Alpine 3.24.3 with 32 packages, virglrenderer 1.3.0, libghostty-vt 1.1.0, Zig 0.17.0, JetBrains Mono 2.304, SQLite 3.53.2) paired with 18 files in `android/licenses/`. `scripts/release-sources` requires clean tracked git state and archives Appine source, `cargo vendor --locked`, `virglrenderer`, `libghostty-vt` + deps, and Alpine 3.24.3 GPL/LGPL sources (SHA-512 verified against `APKBUILD`).

## Dependencies (inbound / outbound)

### Inbound

- `harness` (`.github/workflows/android.yml`), `android/native`, `android/gpu`, `android/vtcore`, `android/setup` (staged assets & `BuildConfig.ALPINE_BRANCH`), `android/licenses`, `android/tests` (`LicenseTest`, debug cleartext config).

### Outbound

- `scripts/fetch-rootfs`, `hosts/android/{open-url.c,src/*}`, `core/{kernel,wayland}`, `core/kernel/native_guest` (`kernel/native`), `cargo-ndk`, NDK `29.0.14206865`/CMake `3.22.1`/Ninja, Zig `0.17.0`, `libghostty-vt` 1.1.0, `virglrenderer` 1.3.0, Alpine `aports`/`distfiles`, Google/Maven Central, host CLI tools (`git`, `cargo vendor`, `python3`, `patch`, `curl`, `tar`, `awk`, `shasum`).

## Invariants and gotchas

- `ZIG_GLOBAL_CACHE_DIR` is isolated to `<src>/.zig-global-cache` because shared package archives in `~/.cache/zig` crash Zig 0.17 `--system`; `build.rs` also clears `GIT_DIR`/`GIT_WORK_TREE` and sets `GIT_CEILING_DIRECTORIES` so `build.zig` ignores Appine's `.git` tags.
- `build.rs` watches `src/vt.c`, `LIB_VERSION`, `build.zig.zon`, `gpu/`, and sorted `gpu/*` via `rerun-if-changed`, plus `APPINE_GHOSTTY_SRC`/`ZIG` via `rerun-if-env-changed`; it assumes Wuffs `.hash` layout in `pkg/wuffs/build.zig.zon` and `release/c/wuffs-v0.4.c`.
- `scripts/fetch-ghostty` verifies runtime SHA-256 digests only; `androidResources.noCompress += "tgz"` applies to all `.tgz` assets (`rootfs.tgz`); `release-sources` parses stdout of `fetch-virglrenderer`, `fetch-ghostty`, and `fetch-rootfs`.

## Open questions

None.

## To verify

- On-device execution of `connectedDebugAndroidTest` (incl. `LicenseTest`) and `assembleRelease` R8 shrinking on 4 KiB / 16 KiB hardware.
