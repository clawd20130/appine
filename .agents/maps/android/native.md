# android/native Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/native.md` for the paired decision history, including pre-split decisions for `android/build`, `android/tests`, and `android/gpu`.
>
> Verified: 2026-12-24 (full refresh: direct source inspection across retained runtime JNI, audio, display, and import.rs files; 16 adversarial claims independently verified — 14 confirmed, 1 partial and 1 refuted patched)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: CPU-activity-ranked ADPF `:venus` TID selection, packed VSyncPerfTracker pacing, compositor nice -8 boost, and API 36 workload-hint JNI)

## Responsibilities

Runtime JNI, app startup, in-process AAudio playback and microphone capture, lazy EGL/GLES 3.0 Wayland display rendering (including dma-buf `EGLImage`/CPU presentation), and the static guest browser launcher: `Native.kt`, `MicrophonePermission.kt`, `MainApplication.kt`, `hosts/android/src/{lib,audio,display}.rs`, `hosts/android/src/display/{import,perf_tids,surface_reattach,vsync_phase}.rs`, `hosts/android/tests/{perf_tids,surface_reattach,vsync_phase}.rs`, and `hosts/android/open-url.c`. The Venus GPU bridge, `:venus` `GpuService`, and `hosts/android/gpu/` (except `CMakeLists.txt`) belong to `android/gpu`; `hosts/android/gpu/CMakeLists.txt`, `build.rs`, `Cargo.toml`, manifests, Gradle packaging, and notices belong to `android/build`; guest shell scripts to `android/setup`; terminal fonts to `android/vtrender`; instrumentation to `android/tests`; terminal shim/JNI to `android/vtcore`, `android/vtview`, `android/vtgestures`, and `android/vtrender`.

## Key types

- `MACHINES` / `RegisteredMachine` (`lib.rs`) — `Mutex<BTreeMap<jlong, RegisteredMachine>>` (`NEXT_HANDLE` starts at 1, `Relaxed`) storing `Arc<Machine>`, `has_gpu`, and `display: Option<Arc<AndroidDisplay>>`; `machines()` recovers poisoned mutexes, and `machine()`/`display_of()` clone the `Arc` under the `MutexGuard` and release the lock before callers run.
- `CANCEL_FLAGS` (`lib.rs`) — `Mutex<BTreeMap<jlong, Arc<AtomicBool>>>` (`NEXT_CANCEL_FLAG` starts at 1; handle `0` is uncancellable, missing nonzero handles resolve as canceled).
- `STORE_SESSIONS` / `ActiveStoreSession` / `StoreSessionGuard` (`lib.rs`) — thread-local `RefCell<BTreeMap<jlong, ActiveStoreSession>>` (`NEXT_STORE_SESSION` starts at 1) scoping synchronous `withStore` callbacks against re-entrancy (`in_use`) and cross-thread or post-scope use (`EBADF`).
- `AndroidAudioBackend` / `AndroidAudioStream` / `NativeStream` / `CallbackCtx` / `PermissionBridge` / `ReconnectQueue` (`audio.rs`) — NDK `libaaudio` playback and capture backend implementing `appine_kernel::audio::{AudioBackend, AudioStream}` with RT lock-free `SharedRing` callbacks, JNI `MicrophonePermission.granted()` permission checks, and background `"audio-reconnect"` worker.
- `AndroidDisplay` / `DisplayShared` / `RenderOptions` / `RenderState` / `AndroidDisplaySink` / `GlRenderer` / `SurfaceTex` / `PresentedScene` / `NativeWindowHandle` (`display.rs`) — `DisplayBackend` wrapping `Arc<Compositor>` with a lazy `"appine-gles"` EGL 1.4 / GLES 3.0 render thread and coalesced `DisplayListener` callbacks.
- `EglWindowOps` / `reattach_window_surface` (`display/surface_reattach.rs`, verified on Linux hosts by `hosts/android/tests/surface_reattach.rs`) — EGL window-surface recreation state machine enforcing unbind + destroy before creating and binding the replacement surface.
- `VsyncPhaseTracker` / `VsyncPerfTracker` / `VsyncTickOutcome` / `IDLE_VSYNC_KEEPALIVE` (`display/vsync_phase.rs`, verified on Linux hosts by `hosts/android/tests/vsync_phase.rs`) — monotonic hardware VSync counter (`record_vsync`), non-regressing nanosecond presentation timestamp/seq tracker (`next_presentation`), 3-tick idle keepalive state machine (`should_keep_armed`, `reset_keepalive`), and ADPF pacing tracker combining real measured render-thread duration with missed-VSync escalation (pending dma-buf GPU fences or stalled Wayland work), 300 ms input keepalive, and clean idle-cooldown packing into `i64`.
- `CpuSampleTracker` / `select_perf_tids` / `collect_live_perf_tids` / `parse_proc_stat_ticks` (`display/perf_tids.rs`, verified on Linux hosts by `hosts/android/tests/perf_tids.rs`) — `/proc/<venus_pid>/task` scanner filtering zombie/dead tasks, ranking `vkr-ring-*` and `appine-venus` workers by CPU tick delta (up to 4 `:venus` slots after `appine-gles` and `appine-wayland`), and sorting the selected `:venus` tail by TID for stable `setThreads` updates.
- `DmabufImport` / `AhbPlatform` / `FrameStats` / `EglFns` / `Imported` / `Inflight` (`display/import.rs`) — `DmabufPlatform` validator, EGLImage/FBO copy state, guest fence retry tracker, EGL fence sync tracker, and periodic `FramePathStats` logger.
- `Native.{PortMapping, DisplayWindow, DisplayListener, BackupProgress, PollBatch}` (`Native.kt`) — Kotlin JNI data/callback types preserved in `proguard-rules.pro`.

## Public entry points

All 79 `@JvmStatic external` methods in `Native.kt` map 1:1 to `Java_io_github_mthli_appine_Native_…` in `hosts/android/src/lib.rs` (3 private: `init`, `portMappings`, `pollBatch`; 25 `@Throws(IOException::class)`). Omitted return types mean `Unit`. `MicrophonePermission.install`/`granted` (`MicrophonePermission.kt`), `MainApplication.onCreate` (`MainApplication.kt`), `open-url.c`'s `main`, `GpuService.runWorker` (`android/gpu`), and `VtNative` (`android/vtcore`) are separate entry points.

### Initialization and rootfs

| Signature | Contract |
| --- | --- |
| `private init(verbose: Boolean)` | Loads `appine`; redirects stderr to logcat once (`redirect_stderr`); sets `APPINE_LOG=1` when `verbose`. |
| `importRootfs(store: String, tarball: String)` | Imports `.tar.gz` into a new inode store in an empty directory. |
| `syncRootfs(store: String)` | Syncs store host filesystem before atomic rename into place. |
| `newCancelFlag(): Long` / `cancelFlag(Long)` / `freeCancelFlag(Long)` | Allocates, signals, and removes a `CANCEL_FLAGS` handle. |
| `exportRootfs(store, fd, cancel, onProgress?)` / `importRootfsFd(...)` | Dups `fd` (`F_DUPFD_CLOEXEC`), streams PAX `.tar.gz` (`64 KiB` `BufWriter` on export), maps `ECANCELED`/`ENOSPC`/malformed errnos to `backup:*` `IOException`s. |
| `validateBackupStore(store: String): String` | Returns `"alpine"` or `"debian"`, else throws `backup:unsupported_distro` / `backup:wrong_architecture` / `backup:invalid_archive` / `IOException`. |
| `withStore(store: String, action: LongConsumer)` | Opens short-lived `Store` without reaper, binds thread-local handle, preserves pending Java exceptions. |
| `storeWriteFile(session, path, data, mode, overwrite, uid=0, gid=0)` | Writes on active `withStore` session without WAL sync; rejects negative `uid`/`gid` (`u32::try_from`); preserves owner/mode on overwrite. |
| `storeReadFile(session, path): ByteArray?` | Reads regular file on active `withStore` session (`null` on `ENOENT`, `IOException` on `EBADF`/errors). |
| `writeFile(store, path, data, mode, overwrite, uid=0, gid=0)` / `readFile(store, path)` | One-shot config I/O sharing `u32` `uid`/`gid` validation and `ENOENT -> null` semantics. |

### Document browsing and mutation

Paths encode `%`, controls, and invalid UTF-8 as `%XX`; new names are literal UTF-8. Stat strings are `<d|f>\t<bytes>\t<mtime_ms>\t<mode & 07777>`.

| Signature | Contract |
| --- | --- |
| `browseStat` / `browseGenerations` / `browseList` | Follows symlinks for stat; snapshots ordered path generations; lists encoded child name + stat. |
| `browseOpen` / `browseOpenWrite(store, top, path, truncate, append)` | Returns adopted regular-file fd (read-only or home-confined read/write). |
| `browseSniff(store, paths): BooleanArray` | Checks first 1,000 paths (`4 KiB` valid UTF-8 without NUL); remainder false. |
| `browseSearch(store, dir, query, limit): Array<String>` | BFS case-insensitive substring search (`SEARCH_BUDGET = 50,000`). |
| `browseImport` / `browseCreate` / `browseRemove` / `browseRename` / `browseMove` / `browseWritten` | Home-confined mutations validating `uid`/`gid` (`u32::try_from`), collision-safe create/import, and post-close guest inotify replay. |

### Machine, consoles and display

| Signature | Contract |
| --- | --- |
| `isNativeSupported(): Boolean` | Returns `appine_kernel::native_supported()` (whether Tier 3 `libappine_native_guest.so` is supported and discoverable on this host). |
| `start(store, tier, gpu, gui=false, dmabuf=false): Long` | Starts `Tier::Native` (`tier==3` when `native_supported()`, else `Tier::Dbt`), `Tier::DirectArena` (`tier==2` when `direct_arena_supported()`, else `Tier::Dbt`), `Tier::Dbt` (`tier==1`), or `Tier::Interpreter` (`native_guest = None`) with unconditional audio and optional `gpu::renderer` (`android/gpu`) and `AndroidDisplay` (`dmabuf` active only when `gpu` and forward AHB route both hold). |
| `hasGpu(machine)` / `hasGui(machine)` | Capability flags recorded at machine registration (`false` when missing). |
| `displaySetListener` / `displayAttachSurface` / `displayDetachSurface` / `displayVsync` / `displayVsyncNanos` / `displayPerfThreadIds` / `displayPerfNotifyWorkload` / `displaySetScale` / `displaySetRefreshRate` | Registers global-ref `DisplayListener`; attaches/detaches `ANativeWindow` (`appine-gles` join, applying initial `refreshMhz` atomically); drives one-shot `displayVsync` or phase-aligned self-rearming `displayVsyncNanos` (returning packed `VsyncTickOutcome`: keep-armed, idle-cooldown, and work duration ns); returns prioritized `appine-gles`/`appine-wayland`/`:venus` TIDs for `venusPid`; dispatches API 36+ ADPF workload hints (`0` = increase, `1` = reset) via cached `OnceLock` `dlsym` (`APerformanceHint_borrowSessionFromJava` / `notifyWorkload{Increase,Reset}`); updates scale overrides (`<= 0f` = Auto) and live refresh rates (ignoring `<= 0`, clamped `1_000..=1_000_000` mHz). |
| `displayWindows` / `readDisplayWindows` / `displayActivateWindow` / `displayCloseWindow` | Snapshots toplevels (`id\ttitle\tappId\tactive`) and activates or closes positive window IDs. |
| `displayPointerMotion` / `Delta` / `Button` / `Axis` / `AxisStop` / `SetCursorVisible` | Translates physical pixels/deltas via `px_to_logical`, injects pointer events, atomic X/Y `wl_pointer.frame`/`axis_stop`, and cursor visibility. |
| `displayTouch` / `displayKey` / `displayImePreedit` / `ImeCommit` / `ImeDeleteSurrounding` / `displaySetClipboard` | Injects `wl_touch` (actions `0..4`), evdev keys + XKB mods, `zwp_text_input_v3` IME (with `wl_keyboard` fallback), and host clipboard offers. |
| `boot` / `setRoutes` / `openConsole` / `spawn` / `read` / `write` / `resize` / `closeConsole` / `waitFor` / `consoleCwd` | Boots `/etc/inittab`; installs host routes; manages PTY consoles (`1..65535` clamp, `0` on empty/zero-length read, `-1` failure). |
| `readPortMappings` / `trimMemory` / `shutdown` / `stop` | Decodes private `portMappings` triples; trims caches; orderly `shutdown` vs immediate `stop` (`kill_all`). |

### Service poll records and Kotlin/guest entry points

| Entry point | Contract |
| --- | --- |
| `takeListens` / `takeKills` / `bklStall` / `takePower` / `processes` / `guestCpuTime` | Individual drains/samples for binds, bug/OOM kills (`restore_kills` rollback on JNI failure), lock-free watchdog stalls, power (`0..3`), group count, and saturated CPU ns. |
| `loginRuleInputs` / `setTrackChangedDirs` / `takeChangedDirs` | Samples 5 login-rule paths (`20` longs: `ino, size, mtime_ns, ctime_ns`); toggles and drains changed store dirs. |
| `poll(machine, trackChangedDirs, sampleLoginRules): PollBatch?` | Wraps private `pollBatch` under one BKL hold (`[power, processes, cpuTime]` + `[listens, kills, changedDirs, loginRuleInputs]`); rolls back kills on JNI error; `null` if stopped. |
| `MainApplication.onCreate` / `MicrophonePermission.granted` / `open-url.c` `main` | Process startup registration; live `RECORD_AUDIO` permission check; static guest URL launcher. |

## Data flow / lifecycle

### Process entry and stderr

`MainApplication.onCreate()` returns immediately when `getProcessName() == "$packageName:venus"`; otherwise it sets `GpuService.app = this` (`android/gpu`), calls `MicrophonePermission.install(this)`, `Privacy.install(this)`, and `Diagnostics.install(this)`. `Native.init` runs `redirect_stderr()` once (`pipe` -> spawn `"stderr-log"` -> `dup2(write_end, 2)` -> close `write_end`; pipe or spawn failure leaves fd 2 untouched; logs LF-delimited lines without NUL under `"appine"`) and sets `APPINE_LOG=1` when `verbose` is true.

### Machine lifetime and locking

`Native.start` sets `exception_trace = true` (`memory_limit`, `low_port_offset` = `None`, `always_map_low_ports = false`), probes `gpu::renderer(&mut env, gpu && dmabuf)` (`android/gpu`) when `gpu != 0`, constructs `AndroidAudioBackend::new(&mut env)` unconditionally, and constructs `AndroidDisplay::new(&env, dmabuf_active)` when `gui != 0` (`dmabuf_active = renderer.as_ref().is_some_and(|r| r.dmabuf())`). `Machine::start_with_devices` failures throw `IOException`; missing GPU yields `None` without failing start. `shutdown` clones `Arc<Machine>`, calls `Machine::shutdown(Power::PowerOff, SHUTDOWN_TIMEOUT)` off-lock, and removes from `MACHINES` before dropping `RegisteredMachine` outside the mutex; `stop` removes first and then calls `kill_all()`.

Missing handle returns: `openConsole` and `spawn` throw `"the machine is stopped"`; `read`, `write`, and `guestCpuTime` return `-1`; `waitFor` returns `-9`; `hasGpu` and `hasGui` return `false`; `takePower` and `processes` return `0`; `takeListens`, `takeKills` (unless `string_array` OOM returns `null`), and `takeChangedDirs` return empty `String[]`; `consoleCwd`, `bklStall`, `portMappings`, `loginRuleInputs`, `displayWindows`, and `pollBatch` return `null`; void calls no-op.

### Store transactions and error propagation

Browse calls open a fresh `Store` per call (`appine_kernel::browse` / `browse_changing`, committing live kernels and suspending deferral until close) and confine mutations by real path, replaying guest inotify events after store close even on error. `browseImport` commits staging before invoking `IntConsumer.accept(int)`, syncs, verifies home inode, and publishes via collision-safe rename; Java exceptions in the writer leave `EIO` cleanup and propagate pending. `browse_error` maps `ENOENT`/`ENOTDIR` to `FileNotFoundException`, `EEXIST` to `FileAlreadyExistsException`, `EACCES` to `AccessDeniedException`, and others to `IOException`.

### Route translation

`parse_route` parses `<hex dst>/<prefix> <hex gw|-> <iface>`, requiring even-length ASCII hex and matching 4/16-byte dst/gw; metrics are `0` (IPv4), `1024` (IPv6 `/0`), or `256` (other IPv6). Empty input sets empty routes; `null` restores host interface synthesis; array-conversion failure leaves prior routes intact.

### In-process AAudio playback and capture (`audio.rs`)

`open_playback` and `open_capture` call `open_stream`, which lazily spawns `"audio-reconnect"` and opens `NativeStream` (`SHARED`, `PCM_FLOAT` preferred with `PCM_I16` fallback verified via `AAudioStream_getFormat`, `NONE`/`LOW_LATENCY` performance mode). Playback sets `USAGE_MEDIA` and `CONTENT_TYPE_MUSIC`, estimating host delay via `AAudioStream_getTimestamp(CLOCK_MONOTONIC)` or `getFramesPerBurst` and calling `SharedRing::render_playback_{f32,i16}`; `stop()` calls `AAudioStream_requestStop` without flushing.

Capture sets `AAUDIO_DIRECTION_INPUT` and `AAUDIO_INPUT_PRESET_VOICE_RECOGNITION`, passes `getFramesWritten - getFramesRead` as backlog to `SharedRing::capture_{f32,i16}`, stops via `AAudioStream_requestStop` on `pause(true)` (since AAudio input returns `AAUDIO_ERROR_UNIMPLEMENTED` from `requestPause`), and restarts on reconnect only when `ring.state() == RUNNING` (draining playback also restarts, draining capture does not). `capture_access` returns `ENODEV` after `shutdown` and `EACCES` when `PermissionBridge` calling `MicrophonePermission.granted()` (`Context.checkSelfPermission(RECORD_AUDIO)`) returns `false` (logging once); JNI lookup/attach/call errors log once and fall back to AAudio enforcement at `NativeStream::open`. `error_callback` / `AAUDIO_ERROR_DISCONNECTED` queue reconnect across `BACKOFF_MS` (`[20, 40, 80, 120, 200]`), running the first attempt immediately and sleeping `Condvar`-interruptibly for `40, 80, 120, 200 ms` across the 4 subsequent retries (`if attempt > 0`) before `mark_disconnected()`. `shutdown()` stops/joins `"audio-reconnect"` and closes weak-upgraded streams before freeing `CallbackCtx`.

### Lazy EGL/GLES 3.0 Wayland display (`display.rs`)

`AndroidDisplay::new` wraps `Arc<Compositor>` with `RenderOptions { dmabuf, stats: dmabuf || property_is_one(c"debug.appine.display.stats") }`, passing `Some(Arc::new(AhbPlatform))` to `Compositor::new_with_dmabuf` only when `dmabuf` is true (leaving `wl_shm` unchanged when false). `SurfaceMetrics` stores `refresh_mhz` (default `60_000`), updated via `normalize_refresh_mhz` (`1_000..=1_000_000` mHz, ignoring `<= 0`) in `attach_surface` and `set_refresh_rate` and preserved across `attach_surface` and `set_scale` via `OutputConfig::with_refresh_mhz`, while `set_refresh_rate` forwards live changes through `Compositor::set_output_refresh_mhz`. `attach_surface` acquires `ANativeWindow`, configures output scale (`Auto` snaps `density.clamp(1.0, (min_edge / 540).max(1.0))` down to `0.25` increments; manual `1.0..=4.0`) and initial refresh rate, enables `set_presenting(true)` (rolling back to `false` after dropping `shared.render` if thread spawn fails), and lazily spawns `"appine-gles"`. On subsequent attaches, `GlRenderer::update_window` delegates to `surface_reattach::reattach_window_surface`, always unbinding and destroying the previous `EGLSurface` before creating and binding the replacement (even when the `ANativeWindow*` pointer matches across orientation changes) and replacing `self.window` only after destruction. `detach_surface` / `shutdown` call `stop_renderer`, joining `"appine-gles"` synchronously before `set_presenting(false)` so `EGLSurface`/`ANativeWindow` release before `surfaceDestroyed` returns.

`AndroidDisplaySink` coalesces `onFrameRequested()` via `frame_requested` (`AtomicBool`); `request_frame` sets `dirty` and `pending_activity` and wakes `"appine-gles"` immediately for eager pre-VSync `prepare_snapshot` uploads, while `request_vsync` sets `pending_activity` and schedules Choreographer without setting `dirty`. `on_vsync_ns` drains `last_work_duration_ns`, reads `dirty`, `pending_activity`, `needs_present`, `imports_retrying`, `compositor.has_vsync_work()`, and `last_input_ns` (stamped by pointer/touch/key input), drives `VsyncPerfTracker::on_vsync` (advancing `VsyncPhaseTracker::record_vsync()`, keeping Choreographer armed across active frames, recent input, and `IDLE_VSYNC_KEEPALIVE = 3` idle ticks, preserving real measured render duration, escalating missed-VSync streaks on pending dma-buf GPU fences or stalled Wayland work, and signaling one-shot idle cooldown), returns the packed `VsyncTickOutcome`, and stamps `PendingVsync` with `frame_time_ns` and `dispatched_at` (legacy `on_vsync` resets keepalive/perf state and stays one-shot). On idle VSyncs without `dirty`/`needs_present`/`imports_retrying`/`presentation_pending`, `"appine-gles"` flushes completed `poll_inflight()` acks alongside `on_vsync` (or calls `on_vsync` directly) and skips `snapshot`/`glDrawArrays`/`eglSwapBuffers` without publishing ADPF work duration. When presenting, `render_snapshot` uses `eglSwapInterval(0)`, skips swaps when `last_presented == Some(scene)` (unless `force_present`), culls via `draw_plan_with`, calls `glInvalidateFramebuffer` when `opaque_fullscreen`, ping-pongs `>= 75%`-area updates across two `SurfaceTex.slots`, uploads via `upload_rgba_rects_mapped` (`>= 75%`-width tight rows zero-copy else `scratch`, always `GL_UNPACK_ROW_LENGTH = 0`) or `read_rect_bgra` fallback (for unsealed `wl_shm` and non-SHM single-pixel buffers), swizzles BGRA->RGBA in the GLES 3.0 fragment shader, and draws a 16×16 fallback cursor when no client cursor exists. `"appine-gles"` boosts its nice priority to `-8` on startup (and `ensure_wayland_priority` lazily boosts `appine-wayland` to `-8` via `compositor.worker_tid()`), publishes its Linux TID (`gles_tid`, cleared on exit) for `perf_thread_ids(venus_pid)`, accumulates pre-VSync upload and frame dispatch-to-swap duration into `last_work_duration_ns` (`fetch_max` once `!r.imports_retrying()`), and when `presentation_pending()` holds (unless `imports_retrying()` defers it) calls `frame_presented(snapshot.commit_seq, ...)` with `VsyncPhaseTracker::next_presentation` (`PresentTime::from_nanos`, preferring Choreographer `frame_time_ns` over `PresentTime::now()`), or `frame_presented(u64::MAX, None)` when no EGL renderer exists.

### dma-buf presentation (`display/import.rs`)

`AhbPlatform::accepts` inspects the AHB behind a guest `DmaBuf` via `gpu::ahb_of` (`android/gpu`), accepting `AHB_FORMAT_B8G8R8A8` (5) for BGRA formats, `AHB_FORMAT_R8G8B8A8`/`R8G8B8X8` (1/2) for non-BGRA formats (`layers == 1` and `ahb_layout_fits`), and `AHB_FORMAT_BLOB` (0x21) matching `ahb_blob_fits`; refusals log to stderr. `DmabufImport::new` probes EGL/GL extensions (`EGL_ANDROID_get_native_client_buffer`, `EGL_ANDROID_image_native_buffer`, `EGL_KHR_image[_base]`, `GL_OES_EGL_image`, optional `GL_OES_EGL_image_external` and `EGL_KHR_fence_sync`) and FBO completeness, keeping `egl = None` if copy programs or `fbo == 0` fail (missing `EGL_KHR_fence_sync` isolates to `sync = None` without disabling EGLImage import).

Each non-BLOB AHB is imported once (`import_image` skips `AHB_FORMAT_BLOB` directly to CPU upload, tries `GL_TEXTURE_2D` then `GL_TEXTURE_EXTERNAL_OES`, destroys failed images, and caches by `dmabuf.ino()` until `Arc::strong_count == 1`). `upload_dmabuf_layer` skips superseded tokens, advances `generation` on metadata-only commits (`(is_released || is_gpu_reading) && damage_buffer.is_empty()`), polls `fence_pending` in 2 ms `IMPORT_POLL` idle wakes up to 100 ms (`FENCE_TIMEOUT`) before showing anyway and logging once, calls `begin_gpu_read()`, and copies via an FBO pass (unbinding `GL_TEXTURE_2D`, respecifying via `glEGLImageTargetTexture2DOES`, and sampling `(0..u_max, 0..v_max)` with an ESSL 1.00 `.bgra` shader into the layer's slot texture). `fence_copies` creates an `EGL_SYNC_FENCE_KHR` + `glFlush` (`Inflight` keeping acks and `Arc<DmaBuf>`) or falls back to `glFinish`; `poll_inflight` / `finish_imports` retire completed acks (`finish_imports` runs `glFinish` when a surface/context is current, or waits via bounded 1 s `eglClientWaitSyncKHR` per fence when `surface == EGL_NO_SURFACE` after a failed `update_window` reattach; `Drop` and `DmabufImport::destroy` skip GL object deletes when no context is current while still freeing display-owned `EGLImage`s and `EGLSyncKHR`s); `service_imports` retries pending fences on idle wakes and notifies Choreographer once ready. Un-importable/BLOB AHBs fall back to `AHardwareBuffer_lock(CPU_READ_OFTEN)` (unlocking when `lock == 0`) or `buffer.mapping()`, swapping R/B for non-BGRA formats; unreadable buffers still release to avoid stalling the guest. `FrameStats` logs `FramePathStats::log_line` every 5 s (`STATS_WINDOW`).

### Guest browser client (`open-url.c`)

Validates `http://` or `https://` URLs `<= 8192` B without control bytes (`<= 0x20` or `0x7f`) before reading `/etc/appine/browser` (base-10 port `1..65535`, LF, 36-char lowercase UUID, LF, EOF), connects nonblocking IPv4 loopback under one 5 s `CLOCK_MONOTONIC` deadline, writes `<token>\n<url>\n` (`MSG_NOSIGNAL`), half-closes writes, and reads up to 159 B (`OK\n` -> exit 0; printable `ERROR <msg>\n` -> exit 1).

## Dependencies (inbound / outbound)

### Inbound

- `android/service` (`TerminalService` calls `start`, `hasGpu`, `hasGui`, `boot`, `poll`, `bklStall`, `readPortMappings`, `takeKills`, `setRoutes`, `setTrackChangedDirs`, `consoleCwd`, `trimMemory`, `shutdown`, `stop`, `displaySetListener`, cancel flags; `Settings` calls `Native.isNativeSupported` and `Native.readFile`).
- `android/setup` (`Rootfs`), `android/documents` (`Documents`), `android/file-import` (`TerminalFiles`), `android/vt` (`ConsolePty`, `VtSession`), `android/display` (`DisplayActivity`, `DisplayInputView`, `DisplayKeys`), `android/reports` (`Notifications`), `android/settings` (`SettingsActivity`).
- `android/vtcore` (`guarded!`, `machine`, `string`, `throw` in `lib.rs`).
- `android/gpu` (`GpuService.runWorker` invokes `guarded!` from `lib.rs`; `MainApplication.onCreate` sets `GpuService.app`).
- `android/setup` (packages compiled `open-url.c` binary); `android/tests` (`MachineTest`, `NativeExecTest`, `AudioTest`, `BackupTest`, `BrowserTest`, `DisplayTest`, `TerminalFilesTest`, etc.).

### Outbound

- `android/gpu` (`lib.rs` `Native.start` calls `gpu::renderer(&mut env, dmabuf)` and derives `dmabuf_active`; `display/import.rs` calls `gpu::ahb_of(buffer)` to downcast `SharedBuffer` to `AhbBuffer`).
- `appine_kernel` (`Machine`, `MachineOptions`, `HostRoute`, `Power`, `Stdio`, `Tier`, `ExitStatus`, `ListenEvent`, `KillReport`, `KillReason`, `BackupValidationError`, `SHUTDOWN_TIMEOUT`, `direct_arena_supported`, `native_supported`, `vfs::{browse, store::{Stat, Store}}`, `audio`, `dmabuf::DmaBuf`, `display::{DisplayBackend, DisplayConnection}`, rootfs/backup/store/browse wrappers).
- `appine_wayland` (`Compositor`, `DisplaySink`, `DmabufPlatform`, `OutputConfig`, `PresentTime`, `Rect`, `FRect`, `SceneLayer`, `SceneSnapshot`, `DrawPlan`, `ShmError`, `SurfaceBuffer`, `DmaBufBuffer`, `WindowSummary`, `BufferReleaseToken`, `FramePathStats`, `FrameUploads`, `dmabuf::{ahb_blob_fits, ahb_layout_fits, is_bgra_format}`).
- `jni`, `libc`, Android NDK (`liblog`, `libandroid` `ANativeWindow` + `AHardwareBuffer`, `libEGL`, `libGLESv3`, `libaaudio`).
- `MainApplication` calls `android/privacy` (`Privacy.install`) and `android/reports` (`Diagnostics.install`); `open-url.c` connects to `BrowserBridge` (`android/service`).

## Invariants and gotchas

- `guarded!` catches JNI panics via `catch_unwind` (throwing `IOException` only on `throws env` calls with no pending exception; returning `-1`, `-9`, `0`, `false`, `null`, or `()` otherwise). Any new JNI entry point omitting `guarded!` will abort the process on panic; `return` inside `guarded!` exits only the guarded closure.
- Drop `MACHINES` guard before dropping the last `Arc<Machine>` (`shutdown`, `stop`), because `Machine::drop` syncs stores and joins threads. `STORE_SESSIONS` rejects re-entrant or cross-thread session use with `EBADF`.
- `strings`/`string_array`/`set_raw_object_slot` delete temporary local refs; `DisplayShared::with_listener` attaches under `GlobalRef` and clears exceptions; void methods such as `writeFile` return silently if arg conversion fails without a pending Java exception.
- `AndroidDisplay::attach_surface` / `stop_renderer` must release `shared.render` before calling `compositor.set_presenting(...)` to preserve lock ordering, and `stop_renderer` joins `"appine-gles"` synchronously so `eglDestroySurface` precedes `ANativeWindow_release` before `surfaceDestroyed` returns.
- `GlRenderer::update_window` must always unbind and destroy the previous `EGLSurface` before creating the replacement (even for an identical `ANativeWindow*`, because Android's `BufferQueueProducer` permits only one connected EGL producer per window and keeping the old surface preserves stale pre-rotated buffers). Because a failed reattach leaves `self.surface == EGL_NO_SURFACE` with no current context, `finish_imports` must wait on display-owned `EGLSyncKHR` fences rather than relying on `glFinish`.
- `NativeStream` drops `Box::from_raw(ctx_raw)` only after `AAudioStream_close` guarantees all AAudio callbacks have finished; capture `pause(true)` calls `AAudioStream_requestStop` because AAudio input streams return `AAUDIO_ERROR_UNIMPLEMENTED` from `requestPause`.

## Confirmed bugs / technical debt

- `browseSearch` clamps nonpositive limits to `0`, yet `browse::search` checks the limit after pushing a match (`0` yields 1 row; `Documents` passes 200).
- Void JNI methods (e.g., `writeFile`) return silently if arg conversion fails without a pending Java exception.
- dma-buf presentation in `display/import.rs` still copies every new frame on the GPU via an FBO into a slot texture rather than sampling `EGLImage`s directly or handing buffers to SurfaceFlinger, and the compositor attaches no release fence, so release waits for the copy's `EGL_KHR_fence_sync` fence (or `glFinish`).

## Open questions

- Microphone v1 never shows the `RECORD_AUDIO` runtime permission dialog (guest `open` has no foreground activity) and records only while Appine is in the foreground because `TerminalService` has `foregroundServiceType="specialUse"` without `microphone`. Whether to add a foreground-time permission prompt and `microphone` FGS type remains open.

## To verify

- Packaged `open-url.c` browser client on Debian and 16 KiB-page Android; AAudio route-change reconnect, background playback, and Debian audio on 16 KiB-page hardware.
- Microphone capture on physical hardware: `MicrophonePermission.granted()` across `pm grant`/revoke (including R8 release APK), stereo and non-48 kHz `VOICE_RECOGNITION` input, `LOW_LATENCY` input, capture delay accuracy, background silence, and input route-change reconnect.
- `AndroidDisplay` / `appine-gles` on Mali GPUs, physical 16 KiB-page devices, and physical-device scroll/fling feel (`glInvalidateFramebuffer`, ping-pong VRAM pressure, `wp_presentation` swap timing).
- `display/import.rs` dma-buf presentation on Adreno hardware: `eglCreateImageKHR` on format-5 image AHBs (`GL_TEXTURE_2D` vs `GL_TEXTURE_EXTERNAL_OES`), row-0 orientation, `EGL_KHR_fence_sync` availability, per-frame GPU copy cost, and whether Venus sync files are already signaled by commit (`fence_waits`).
