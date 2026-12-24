# android/native Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/native.md` for the paired decision history, including pre-split decisions for `android/build` and `android/tests`.
>
> Verified: 2026-12-16 (full mapping, 15 claims independently verified; 3 confirmed bugs, 3 hardware/device residuals)
>
> Maintained: 2026-12-24 (targeted verification only since the full mapping; latest change: `AndroidAudioStream::pause` stops capture streams via `AAudioStream_requestStop` and `PermissionBridge` logs once on JNI failure)

## Responsibilities

Runtime JNI, app startup, Venus GPU bridge, in-process AAudio playback and microphone capture, lazy EGL/GLES 3.0 Wayland display rendering, and the guest browser client: `Native.kt`, `GpuService.kt`, `MicrophonePermission.kt`, `MainApplication.kt`, `hosts/android/src/{lib,gpu,audio,display}.rs`, `hosts/android/open-url.c`, and C sources/headers/patches in `hosts/android/gpu/`. GPU `CMakeLists.txt`, manifests, Gradle packaging, and generated assets belong to `android/build`; guest shell scripts to `android/setup`; terminal fonts to `android/vtrender`; instrumentation to `android/tests`; terminal shim/JNI to `android/vtcore`, `android/vtview`, `android/vtgestures`, `android/vtrender`.

## Key types

- `MACHINES` (`Mutex<BTreeMap<jlong, RegisteredMachine>>`) — holds `Arc<Machine>`, `has_gpu`, and `display: Option<Arc<AndroidDisplay>>`; `NEXT_HANDLE` starts at 1 (`Relaxed`), `machines()` recovers poisoned locks, `machine()`/`display_of()` clone outside the guard.
- `CANCEL_FLAGS` (`Mutex<BTreeMap<jlong, Arc<AtomicBool>>>`) — backup cancel handles (`NEXT_CANCEL_FLAG` starts at 1; handle 0 is uncancellable, missing nonzero is canceled).
- `STORE_SESSIONS` / `StoreSessionGuard` — thread-local `RefCell<BTreeMap<jlong, ActiveStoreSession>>` scoping synchronous `withStore` callbacks against re-entrancy (`in_use`) and cross-thread/closed use (`EBADF`).
- `AndroidRenderer` / `Channel` / `ProbeRoute` / `AndroidContext` / `AndroidMapping` / `CpuExports` (`gpu.rs`) — Venus IPC channel (`GpuConnection`), forward/reverse `GpuRoute` probe result, refcounted Vulkan/AHB/SHM `Backing`, and reverse allocation queue.
- `AndroidAudioBackend` / `AndroidAudioStream` / `PermissionBridge` / `ReconnectQueue` (`audio.rs`) — NDK `libaaudio` playback and capture backend implementing `appine_kernel::audio::{AudioBackend, AudioStream}` with RT `SharedRing` callback, JNI `MicrophonePermission.granted()` bridge, and background `"audio-reconnect"` worker.
- `AndroidDisplay` / `DisplayShared` / `AndroidDisplaySink` / `GlRenderer` / `SurfaceTex` / `PresentedScene` (`display.rs`) — `DisplayBackend` wrapping `Arc<appine_wayland::Compositor>` with a lazy `"appine-gles"` EGL 1.4 / GLES 3.0 render thread.
- `Native.{DisplayWindow, DisplayListener, BackupProgress, PortMapping, PollBatch}` — Kotlin JNI data/callback types preserved in `proguard-rules.pro`.

## Public entry points

All 74 `@JvmStatic external` methods in `Native.kt` map 1:1 to `Java_io_github_mthli_appine_Native_…` in `hosts/android/src/lib.rs` (3 private, 25 `@Throws(IOException::class)`). Omitted return types mean `Unit`. `GpuService.runWorker` and `VtNative` are counted separately.

### Initialization and rootfs

| Signature | Contract |
| --- | --- |
| `private init(verbose: Boolean)` | Loads `appine`; redirects stderr once if `verbose`; sets `APPINE_LOG=1`. |
| `importRootfs(store: String, tarball: String)` | Imports tar.gz into a new store in an empty dir. |
| `syncRootfs(store: String)` | Syncs store host filesystem before rename. |
| `newCancelFlag(): Long` / `cancelFlag(Long)` / `freeCancelFlag(Long)` | Allocates, signals, and frees a `CANCEL_FLAGS` handle. |
| `exportRootfs(store, fd, cancel, onProgress?)` / `importRootfsFd(...)` | Dups `fd` (`F_DUPFD_CLOEXEC`), streams PAX `.tar.gz`, maps cancel/nospace/malformed errnos to `backup:*` `IOException`s. |
| `validateBackupStore(store: String): String` | Returns `"alpine"` or `"debian"`, else `backup:unsupported_distro` / `wrong_architecture` / `invalid_archive`. |
| `withStore(store: String, action: LongConsumer)` | Opens short-lived `Store` without reaper, binds thread-local handle, preserves Java exceptions. |
| `storeWriteFile(session, path, data, mode, overwrite, uid=0, gid=0)` | Writes on active `withStore` session without WAL sync; rejects negative `uid`/`gid`; preserves owner/mode on rewrite. |
| `storeReadFile(session, path): ByteArray?` | Reads regular file on active `withStore` session (`null` on `ENOENT`, `IOException` on `EBADF`/errors). |
| `writeFile(store, path, data, mode, overwrite, uid=0, gid=0)` / `readFile(store, path)` | One-shot config I/O sharing `storeWriteFile`'s `u32` `uid`/`gid` validation and overwrite semantics. |

### Document browsing and mutation

Paths encode `%`, controls, and invalid UTF-8 as `%XX`; new names are literal UTF-8. Stat fields are tab-separated `d|f`, bytes, ms mtime, decimal `mode & 07777`.

| Signature | Contract |
| --- | --- |
| `browseStat` / `browseGenerations` / `browseList` | Follows symlinks for stat; snapshots ordered path generations; lists encoded child name + stat. |
| `browseOpen` / `browseOpenWrite(store, top, path, truncate, append)` | Transfers adopted regular-file fd (read-only or home-confined read/write). |
| `browseSniff(store, paths): BooleanArray` | Checks first 1,000 paths (4 KiB UTF-8/no-NUL, allowing truncated final char); remainder false. |
| `browseSearch(store, dir, query, limit): Array<String>` | BFS case-insensitive substring search (`SEARCH_BUDGET = 50,000`). |
| `browseImport` / `browseCreate` / `browseRemove` / `browseRename` / `browseMove` / `browseWritten` | Home-confined mutations validating `uid`/`gid` (`u32::try_from`), collision-safe create/import, and post-close guest inotify replay. |

### Machine, consoles and display

| Signature | Contract |
| --- | --- |
| `start(store, tier, gpu, gui=false): Long` | Starts Tier 1 (`tier==1`) or interpreter with unconditional audio and optional GPU/Wayland display; throws `IOException` on failure. |
| `hasGpu(machine)` / `hasGui(machine)` | Lock-free capability availability flags at machine registration. |
| `displaySetListener` / `displayAttachSurface` / `displayDetachSurface` / `displayVsync` / `displaySetScale` | Registers global-ref `DisplayListener`; attaches/detaches `ANativeWindow` (`appine-gles` join); drives VSync and scale overrides (`0f` = Auto). |
| `displayWindows` / `readDisplayWindows` / `displayActivateWindow` / `displayCloseWindow` | Snapshots toplevel metadata (`id`, `title`, `appId`, `active`) and activates/closes toplevels. |
| `displayPointerMotion` / `Delta` / `Button` / `Axis` / `AxisStop` / `SetCursorVisible` | Translates physical pixels/deltas to logical coords, injects pointer motion/buttons, atomic X/Y `wl_pointer.frame`/`axis_stop`, and cursor visibility. |
| `displayTouch` / `displayKey` / `displayImePreedit` / `ImeCommit` / `ImeDeleteSurrounding` / `displaySetClipboard` | Injects `wl_touch`, evdev keycodes + XKB mods, `zwp_text_input_v3` IME (with `wl_keyboard` fallback), and `wl_data_device` clipboard. |
| `boot` / `setRoutes` / `openConsole` / `spawn` / `read` / `write` / `resize` / `closeConsole` / `waitFor` / `consoleCwd` | Boots inittab; installs host routes; manages PTY consoles (`1..65535` clamp, `0` on empty read, `-1` failure). |
| `readPortMappings` / `trimMemory` / `shutdown` / `stop` | Decodes private `portMappings` snapshot; trims DBT/file/VFS caches; orderly `shutdown` vs immediate `stop` (`kill_all`). |

### Service poll records

| Signature | Result |
| --- | --- |
| `takeListens` / `takeKills` / `bklStall` / `takePower` / `processes` / `guestCpuTime` | Individual drains/samples for binds, bug/OOM kills (`restore_kills` rollback on JNI null), watchdog stalls, power, group count, and saturated CPU ns. |
| `loginRuleInputs` / `setTrackChangedDirs` / `takeChangedDirs` | Samples `/etc`, `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/var/lib/appine/admins`; enables/drains changed store dirs. |
| `poll(machine, trackChangedDirs, sampleLoginRules): PollBatch?` | Wraps private `pollBatch` under one BKL hold (`[power, processes, cpuTime]` + `[listens, kills, changedDirs, loginRuleInputs]`); rolls back kills on JNI error; `null` if stopped. |

## Data flow / lifecycle

### Process entry and stderr

`MainApplication.onCreate()` returns early in `"$packageName:venus"`; otherwise sets `GpuService.app`, installs `MicrophonePermission`, calls `Privacy.install` then `Diagnostics.install`. `Native.init` runs `redirect_stderr()` once (`pipe` -> `"stderr-log"` -> `dup2(write_end, 2)` -> close `write_end`; pipe/spawn error leaves fd 2 untouched; logs LF lines without NUL under `"appine"`) and sets `APPINE_LOG=1` when `verbose`.

### Machine lifetime and locking

`start` passes `exception_trace = true`, optional `gpu::renderer`, `AndroidAudioBackend::new(&mut env)`, and optional `AndroidDisplay::new` to `Machine::start_with_devices`; unavailable GPU yields `None` without failing start. `shutdown` clones `Arc<Machine>`, runs `Machine::shutdown(Power::PowerOff, SHUTDOWN_TIMEOUT)` (30 s inittab + SIGTERM + 1 s grace + `kill_all`), then removes from `MACHINES`; `stop` removes first then calls `kill_all`.

Missing handle returns: `openConsole`/`spawn` throw `"the machine is stopped"`; `read`/`write`/`guestCpuTime` return `-1`; `waitFor` `-9`; `hasGpu`/`hasGui` `false`; `takePower`/`processes` `0`; `takeListens`/`takeKills`/`takeChangedDirs` empty `String[]`; `consoleCwd`/`bklStall`/`portMappings`/`loginRuleInputs`/`displayWindows`/`pollBatch` `null`; void calls no-op.

### Store transactions and error propagation

Browse opens a fresh `Store` per call (live kernels commit on open and suspend deferral until close), confines mutations by real path, and calls `browse_changing` (which calls `machine::store_changed` after closing its `Store` even on error). `browseImport` commits detached staging before calling `IntConsumer.accept(int)`, syncs, verifies home inode, and publishes by collision-safe rename; Java exceptions in the writer leave `EIO` cleanup and propagate pending. `browse_error` maps `ENOENT`/`ENOTDIR` -> `FileNotFoundException`, `EEXIST` -> `FileAlreadyExistsException`, `EACCES` -> `AccessDeniedException`, others -> `IOException`.

### Route translation

`parse_route` reads `<hex dst>/<prefix> <hex gw|-> <iface>`, requiring even-length ASCII hex and matching 4/16-byte dst/gw; metrics are 0 (IPv4), 1024 (IPv6 `/0`), or 256 (other IPv6). Empty input installs empty routes; null restores host synthesis; array-conversion errors keep prior routes.

### Renderer binding and capability probe (`gpu.rs`, `GpuService.kt`, `hosts/android/gpu/`)

- `Service::connect` creates a `SOCK_SEQPACKET | SOCK_CLOEXEC` pair (10 s timeouts on app end), passes worker fd to `GpuService.connect` (direct executor, `BIND_AUTO_CREATE | BIND_IMPORTANT`, 3 s wait on `false`, one-way `FIRST_CALL_TRANSACTION` via `AtomicReference.getAndSet(null)` to `"appine-venus"` -> `runWorker`), and issues `GPU_OPEN`.
- `worker.c` runs `appine_gpu_probe_forward` (`ANDROID_BLOB`), falling back to `appine_gpu_probe_reverse` (`CPU_EXPORT_BLOB` for Mali) on `probe.c`'s two-device non-dedicated AHB copy test (5 s fence wait). `gpu.rs` passes `mapper_route` (`Forward` or `Reverse`) to `appine_mapper_create` (verifying UUID and `coherent_types` pre-`vkCreateDevice`), keeps `reverse = None` in forward mode (`CpuExports` runs only in reverse mode), and reads `vkr_get_capset`.

### Commands, shared memory, fences and teardown (`gpu.rs`, `hosts/android/gpu/`)

- Contexts open off-BKL (`VIRTGPU_CONTEXT_INIT`) with a service thread, seqpacket stream, context mutex, `SIGPIPE` blocked, and threaded virglrenderer callbacks. `GPU_SUBMIT` accepts up to 1 MiB in 16 KiB chunks (rings 0–63). `GPU_REVERSE_ALLOCATOR` (5 s timeouts, `"venus-allocate"` thread) allocates coherent pages by Venus memory ID.
- `mapper.c` verifies `F_SEAL_SHRINK | F_SEAL_GROW` for `SHM` and passes gralloc handles over an auxiliary Unix stream socket with a 2 s `SO_RCVTIMEO` (`appine_gpu_map`); `android-blob.patch` exports page-rounded AHB blobs (`<= UINT32_MAX - page_size`); `android_blob.c` performs single-layer height-1 AHB checks; `gpu.rs` verifies a 4096-aligned `backing.base` and `size <= backing.size`. Reverse clears host-visible/coherent/cached flags on all types and assigns the CPU type's bits to the GPU import index.
- `"venus-retire"` polls fence pipe writers indefinitely (`EINTR` retried), sending `GPU_RELEASE` under context lock on mapping drop. Context drop shuts command IPC immediately and queues `Deferred::Disconnect`; `venus-teardown.patch` finalizes `ring_monitor` before ring teardown and preserves `dev->object_mutex`.

### In-process AAudio playback and capture (`audio.rs`)

`open_playback` and `open_capture` share `open_stream`, which lazily spawns `"audio-reconnect"` and eagerly opens `NativeStream` (`SHARED`, `USAGE_MEDIA`, `CONTENT_TYPE_MUSIC`, float preferred with `i16` fallback, adaptive `NONE`/`LOW_LATENCY`); `start()` opens only if `slot.native` is `None`. RT `data_callback` estimates delay and renders from `SharedRing` lock-free; `error_callback` / `AAUDIO_ERROR_DISCONNECTED` retry 5 times (`20..200 ms`, `Condvar`-interruptible) before marking `DISCONNECTED`. `shutdown` joins `"audio-reconnect"` and stops/closes all weak-upgraded streams before freeing `CallbackCtx`.

Capture streams use `AAUDIO_DIRECTION_INPUT` with `AAUDIO_INPUT_PRESET_VOICE_RECOGNITION` (no usage/content type); `data_callback` hands each input burst to `SharedRing::capture_f32` / `capture_i16` with `getFramesWritten - getFramesRead` as the host delay, `pause(true)` calls `AAudioStream_requestStop` (since AAudio input returns `AAUDIO_ERROR_UNIMPLEMENTED` from `requestPause`), and reconnect restarts a capture stream only when it was `RUNNING`. `capture_access` (called by the kernel before a capture slot is taken) returns `ENODEV` after `shutdown` and `EACCES` when `PermissionBridge` calling `MicrophonePermission.granted()` (`Context.checkSelfPermission(RECORD_AUDIO)`, preserved in `proguard-rules.pro`) reports `RECORD_AUDIO` denied across API 30+, logging once; on unexpected JNI failure `PermissionBridge` logs once and lets the open proceed so AAudio's own check decides at `NativeStream::open` (`ENODEV`).

### Lazy EGL/GLES 3.0 Wayland display (`display.rs`)

- `AndroidDisplay::new` wraps `Arc<appine_wayland::Compositor>`. `attach_surface` acquires `ANativeWindow`, computes output scale (Auto snaps `density.clamp(1.0, (min_edge / 540).max(1.0))` down by `0.25`; manual `1.0..=4.0`), and lazily spawns `"appine-gles"`; `detach_surface` / `shutdown` synchronously joins `"appine-gles"` so `EGLSurface`/`ANativeWindow` release before `surfaceDestroyed` returns.
- `AndroidDisplaySink` coalesces `onFrameRequested()` (`frame_requested` `AtomicBool`); `request_frame` wakes `"appine-gles"` immediately for eager pre-VSync `prepare_snapshot` upload (`finish_frame_upload`), while `request_vsync` schedules Choreographer without `dirty` (direct `compositor.on_vsync` when idle).
- `GlRenderer` uses `eglSwapInterval(0)`, skips redundant swaps when `last_presented == Some(scene)`, culls via `draw_plan_with`, uses `glInvalidateFramebuffer` on opaque fullscreen, ping-pongs `>= 75%`-area updates across two texture slots (`SurfaceTex.slots`), uploads `upload_damage_rects` (`>= 75%`-width tight rows zero-copy else `scratch`, with `pread` fallback; single-pixel `SurfaceBuffer`s always go through `scratch`), swizzles BGRA->RGBA, and draws a 16×16 arrow cursor when clients omit one. Input methods convert physical pixels/deltas via `px_to_logical` and forward pointer/axis/touch/key/IME/clipboard events.
- `wp_presentation`: `attach_surface` calls `Compositor::set_presenting(true)` and `stop_renderer` (used by `detach_surface` and `shutdown`) `set_presenting(false)`. A VSync also composes a frame while `presentation_pending()`; `render_snapshot` returns whether the scene is on screen (swapped, or unchanged since `last_presented`), and `"appine-gles"` then calls `frame_presented(snapshot.commit_seq, shown.then(PresentTime::now))`, or `frame_presented(u64::MAX, None)` while it has no EGL renderer.

### Guest browser client (`open-url.c`)

Validates `http://` or `https://` URL `<= 8192` B (excluding `<= 0x20` and `0x7f`) before reading `/etc/appine/browser` (base-10 port `1..65535`, LF, 36-char lowercase UUID, LF, EOF), connects nonblocking IPv4 loopback under one 5 s monotonic deadline, sends `<token>\n<url>\n` (`MSG_NOSIGNAL`), half-closes writes, and reads up to 159 B (`OK\n` -> 0; `ERROR <printable>\n` -> 1; timeout cannot cancel delivered requests).

## Dependencies (inbound / outbound)

### Inbound

- `TerminalService` (`start`, `hasGpu`, `hasGui`, `boot`, `poll`, `bklStall`, `readPortMappings`, `takeKills`, `setRoutes`, `setTrackChangedDirs`, `consoleCwd`, `trimMemory`, `shutdown`, `stop`, `displaySetListener`, cancel flags); `Rootfs`, `Documents`, `TerminalFiles`, `ConsolePty`, `VtSession`, `DisplayActivity`/`DisplayInputView`; `android/vtcore` (`guarded!`, `machine`, `string`, `throw`); `kernel/files` & `kernel/hostmem`; `android/setup` (packages `open-url.c`); `android/tests`.

### Outbound

- `appine_kernel` (`Machine`, `vfs::browse`, `Store`, `audio`, `gpu`, `display`, `bug::host_call`, `SHUTDOWN_TIMEOUT`); `appine_wayland` (`Compositor`, `DisplaySink`, `OutputConfig`, `SceneSnapshot`, `ShmError`); `jni`, `libc`, NDK (`liblog`, `libandroid`, `libEGL`, `libGLESv3`, `libaaudio`, Vulkan/AHB), patched `virglrenderer`; `MainApplication` calls `android/privacy` and `android/reports`; `open-url.c` calls `BrowserBridge` (`android/service`).

## Invariants and gotchas

### Panic boundaries and JNI refs

- `bug::host_call` catches kernel panics (`APPINE_ON_BUG=kill`, or `!cfg!(debug_assertions)` — true in both APK builds); `guarded!` catches JNI panics (throwing `IOException` only on `throws env` calls without a pending exception, returning `-1`/`-9`/`0`/`false`/`null`/`Unit` otherwise). `"venus-allocate"` runs outside `guarded!`.
- `strings`/`string_array`/`set_raw_object_slot` delete temporary local refs; `DisplayShared::with_listener` attaches under `GlobalRef` and clears exceptions; void methods like `writeFile` return silently if arg conversion fails without a pending Java exception.

## Confirmed bugs / technical debt

- `browseSearch` clamps nonpositive limits to 0, but `browse::search` checks the limit after pushing a match (0 yields 1 row; `Documents` passes 200).
- Socket timeouts do not bound fence retirement or driver idle; an unsignaled fence retains mappings and delays disconnect/unbind, and probe cleanup can outlive its client.
- Void JNI methods (e.g. `writeFile`) return silently if arg conversion fails without a pending Java exception.

## Open questions

- Microphone v1 never shows the `RECORD_AUDIO` dialog (a guest `open` has no activity) and records only while Appine is visible: `TerminalService` has no `microphone` foreground-service type, so Android's while-in-use rule is expected to feed silence in the background. Whether to add a foreground-time permission request and the FGS type is deferred.

## To verify

- Both AHB routes, guest `mmap`, and teardown on physical 16 KiB-page hardware (incl. driver stalls and OEM-delayed binds).
- Packaged browser client on Debian and 16 KiB-page Android; AAudio route-change reconnect, background playback, and Debian audio on 16 KiB-page hardware.
- Microphone capture on hardware: `MicrophonePermission.granted()` JNI check across `pm grant`/revoke (incl. R8 release APK), stereo and non-48 kHz `VOICE_RECOGNITION` input, `LOW_LATENCY` input, capture delay accuracy, background silence, and route-change reconnect of input streams.
- `AndroidDisplay` / `appine-gles` on Mali GPUs, physical 16 KiB-page devices, and physical-device scroll/fling feel.
