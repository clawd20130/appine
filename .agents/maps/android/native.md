# android/native Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/native.md` for the paired decision history, including pre-split decisions for `android/build` and `android/tests`.
>
> Verified: 2026-12-16 (full mapping, 15 claims independently verified; 3 confirmed bugs, 3 hardware/device residuals)
>
> Maintained: 2026-12-24 (targeted verification only since the full mapping; latest change: with the dma-buf switch on, an AHB that does not allow the guest's memory type is imported with an allowed type of the same flags and heap)

## Responsibilities

Runtime JNI, app startup, Venus GPU bridge, in-process AAudio playback and microphone capture, lazy EGL/GLES 3.0 Wayland display rendering, and the guest browser client: `Native.kt`, `GpuService.kt`, `MicrophonePermission.kt`, `MainApplication.kt`, `hosts/android/src/{lib,gpu,audio,display}.rs`, `hosts/android/src/display/import.rs`, `hosts/android/open-url.c`, and C sources/headers/patches in `hosts/android/gpu/`. GPU `CMakeLists.txt`, manifests, Gradle packaging, and generated assets belong to `android/build`; guest shell scripts to `android/setup`; terminal fonts to `android/vtrender`; instrumentation to `android/tests`; terminal shim/JNI to `android/vtcore`, `android/vtview`, `android/vtgestures`, `android/vtrender`.

## Key types

- `MACHINES` (`Mutex<BTreeMap<jlong, RegisteredMachine>>`) — holds `Arc<Machine>`, `has_gpu`, and `display: Option<Arc<AndroidDisplay>>`; `NEXT_HANDLE` starts at 1 (`Relaxed`), `machines()` recovers poisoned locks, `machine()`/`display_of()` clone outside the guard.
- `CANCEL_FLAGS` (`Mutex<BTreeMap<jlong, Arc<AtomicBool>>>`) — backup cancel handles (`NEXT_CANCEL_FLAG` starts at 1; handle 0 is uncancellable, missing nonzero is canceled).
- `STORE_SESSIONS` / `StoreSessionGuard` — thread-local `RefCell<BTreeMap<jlong, ActiveStoreSession>>` scoping synchronous `withStore` callbacks against re-entrancy (`in_use`) and cross-thread/closed use (`EBADF`).
- `AndroidRenderer` / `Channel` / `ProbeRoute` / `AndroidContext` / `AndroidMapping` / `ContextResource` / `AhbBuffer` / `CpuExports` (`gpu.rs`) — Venus IPC channel (`GpuConnection`), forward/reverse `GpuRoute` probe result, refcounted Vulkan/AHB/SHM `Backing` (also the kernel `Mapping` of a shareable blob), a shareable blob's or import's worker resource (`ContextResource`, `GPU_RELEASE` on drop), the AHB reference a shareable blob keeps for its guest dma-bufs (`AhbBuffer`, the kernel's `SharedBuffer`; `AHardwareBuffer_release` on drop), and reverse allocation queue.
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
| `start(store, tier, gpu, gui=false, dmabuf=false): Long` | Starts Tier 1 (`tier==1`) or interpreter with unconditional audio and optional GPU/Wayland display and dma-buf emulation (active only when `gpu` is also true); throws `IOException` on failure. |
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

`start` passes `exception_trace = true`, optional `gpu::renderer`, `AndroidAudioBackend::new(&mut env)`, and optional `AndroidDisplay::new(env, dmabuf && has_gpu)` to `Machine::start_with_devices`; unavailable GPU yields `None` without failing start. `shutdown` clones `Arc<Machine>`, runs `Machine::shutdown(Power::PowerOff, SHUTDOWN_TIMEOUT)` (30 s inittab + SIGTERM + 1 s grace + `kill_all`), then removes from `MACHINES`; `stop` removes first then calls `kill_all`.

Missing handle returns: `openConsole`/`spawn` throw `"the machine is stopped"`; `read`/`write`/`guestCpuTime` return `-1`; `waitFor` `-9`; `hasGpu`/`hasGui` `false`; `takePower`/`processes` `0`; `takeListens`/`takeKills`/`takeChangedDirs` empty `String[]`; `consoleCwd`/`bklStall`/`portMappings`/`loginRuleInputs`/`displayWindows`/`pollBatch` `null`; void calls no-op.

### Store transactions and error propagation

Browse opens a fresh `Store` per call (live kernels commit on open and suspend deferral until close), confines mutations by real path, and calls `browse_changing` (which calls `machine::store_changed` after closing its `Store` even on error). `browseImport` commits detached staging before calling `IntConsumer.accept(int)`, syncs, verifies home inode, and publishes by collision-safe rename; Java exceptions in the writer leave `EIO` cleanup and propagate pending. `browse_error` maps `ENOENT`/`ENOTDIR` -> `FileNotFoundException`, `EEXIST` -> `FileAlreadyExistsException`, `EACCES` -> `AccessDeniedException`, others -> `IOException`.

### Route translation

`parse_route` reads `<hex dst>/<prefix> <hex gw|-> <iface>`, requiring even-length ASCII hex and matching 4/16-byte dst/gw; metrics are 0 (IPv4), 1024 (IPv6 `/0`), or 256 (other IPv6). Empty input installs empty routes; null restores host synthesis; array-conversion errors keep prior routes.

### Renderer binding and capability probe (`gpu.rs`, `GpuService.kt`, `hosts/android/gpu/`)

- `Service::connect` creates a `SOCK_SEQPACKET | SOCK_CLOEXEC` pair (10 s timeouts on app end), passes worker fd to `GpuService.connect` (direct executor, `BIND_AUTO_CREATE | BIND_IMPORTANT`, 3 s wait on `false`, one-way `FIRST_CALL_TRANSACTION` via `AtomicReference.getAndSet(null)` to `"appine-venus"` -> `runWorker`), and issues `GPU_OPEN` (`probe`, and `dmabuf`: `Service.dmabuf`, the dma-buf switch).
- `worker.c` runs `appine_gpu_probe_forward` (`ANDROID_BLOB`), falling back to `appine_gpu_probe_reverse` (`CPU_EXPORT_BLOB` for Mali) on `probe.c`'s two-device non-dedicated AHB copy test (5 s fence wait). `gpu.rs` passes `mapper_route` (`Forward` or `Reverse`) to `appine_mapper_create` (verifying UUID and `coherent_types` pre-`vkCreateDevice`), keeps `reverse = None` in forward mode (`CpuExports` runs only in reverse mode), and reads `vkr_get_capset`.

### Commands, shared memory, fences and teardown (`gpu.rs`, `hosts/android/gpu/`)

- Contexts open off-BKL (`VIRTGPU_CONTEXT_INIT`) with a service thread, seqpacket stream, context mutex, `SIGPIPE` blocked, and threaded virglrenderer callbacks. `GPU_SUBMIT` accepts up to 1 MiB in 16 KiB chunks (rings 0–63). `GPU_REVERSE_ALLOCATOR` (5 s timeouts, `"venus-allocate"` thread) allocates coherent pages by Venus memory ID.
- `mapper.c` verifies `F_SEAL_SHRINK | F_SEAL_GROW` for `SHM` and passes gralloc handles over an auxiliary Unix stream socket with a 2 s `SO_RCVTIMEO` (`appine_gpu_map`); `android-blob.patch` exports page-rounded AHB blobs (`<= UINT32_MAX - page_size`); `android_blob.c` performs single-layer height-1 AHB checks; `gpu.rs` verifies a 4096-aligned `backing.base` and `size <= backing.size`. Reverse clears host-visible/coherent/cached flags on all types and assigns the CPU type's bits to the GPU import index.
- `"venus-retire"` polls fence pipe writers indefinitely (`EINTR` retried), sending `GPU_RELEASE` under context lock on mapping (`AndroidMapping`) or `ContextResource` drop; `Deferred::Fence` holds the submission's `Resource`s. Context drop shuts command IPC immediately and queues `Deferred::Disconnect`; `venus-teardown.patch` finalizes `ring_monitor` before ring teardown and preserves `dev->object_mutex`.

### dma-buf emulation over AHB (`dmabuf.{c,h}`, `dmabuf_ahb.{c,h}`, `dmabuf.patch`)

- Off by default. `Native.start` receives the `Settings.gpuDmabuf` switch (`dmabuf` parameter, active only when `gpu` is also true) once per machine start and stores it in `Service.dmabuf`; every context's `GPU_OPEN` carries it in `gpu_request.dmabuf` and `worker.c` copies it to `vkr_context.appine_dmabuf`, so toggling **GPU dma-buf** in Settings restarts the kernel and applies it. The worker reads no properties.
- `vkr_physical_device_init_extensions` sets `appine_dmabuf` when `vkr_context.appine_dmabuf == 1` and the host has `VK_ANDROID_external_memory_android_hardware_buffer` but neither `VK_EXT_external_memory_dma_buf` nor `VK_EXT_image_drm_format_modifier`, logs one `appine-venus` line with the received value and whether the host qualifies, then advertises those two (the guest also exposes `VK_KHR_external_memory_fd` once it sees dma-buf); `vkCreateDevice` drops them from the host's extension list again. Every other hook is keyed on `physical_dev->appine_dmabuf`, `image->appine_dmabuf`, `mem->appine_ahb` or `res->appine_ahb`, so with the switch off the decoder takes the same paths as without `dmabuf.patch`. Only `DRM_FORMAT_MOD_LINEAR` is offered, for six single-plane formats plus `R8G8B8A8_SRGB` and `B8G8R8A8_SRGB` on the UNORM AHB formats 1 and 5 (`appine_dmabuf_format`).
- `dmabuf.c` is plain C over the Vulkan headers: before a host call it turns DMA_BUF handle types into AHB and `DRM_FORMAT_MODIFIER` tiling into `OPTIMAL` (removing the modifier structs), restores the guest's chain after it, and translates image, format and external-buffer properties back. An SRGB image's host image takes the UNORM format (VUID-VkMemoryAllocateInfo-pNext-02387) with `MUTABLE_FORMAT` and a `VkImageFormatListCreateInfo` of UNORM, SRGB and the guest's view formats (`srgb_views`, at most 64; a mutable guest image without a list keeps none); image format queries ask the host about that image. `dmabuf_ahb.c` holds the NDK and AHB calls.
- `gpu/tests/run` (host `cc`; `android.yml` runs it) builds `dmabuf_test` against fake host functions, then builds the vkr sources twice against `decoder/fake_host.c` (an Adreno-like driver and fake AHBs): with the two base patches and with `dmabuf.patch` too. `decoder_test` drives both through the dispatch table like a guest; with `GPU_OPEN` `dmabuf` absent, 0 or 2 its output must equal the base build's, with 1 it must differ and pass its own checks (SRGB images, page-rounded export, blob flags, `vkr_context_import_android_resource`, and failed exports: `fake_host_fail_imports` / `fake_host_fail_allocations` make an image's AHB import or a BLOB allocation fail, the blob must fail, and a `vkFreeMemory` encoded as the guest sends it and run through `vkr_context_submit_cmd` must leave the context alive; `fake_host_blob_memory_types` narrows a BLOB's memory types, as on Adreno 829, and the fake driver refuses an AHB import with any other type: the guest's type 0 must be imported as type 1, and with no equivalent type the export must fail as before). Last, `worker/worker_test` runs `worker.c` and `client.c` over a socket pair against stubbed vkr entry points (compiled with `dmabuf.patch`'s headers) and fake AHBs: blob flags reach `vkr_context_create_resource` only with `dmabuf` 1 (else 1), `GPU_IMPORT` hands the received AHB to `vkr_context_import_android_resource` (refused, empty and switch-off imports fail with `EIO`), and an fd on any other request, or `GPU_IMPORT` without one, ends the connection.
- Kernel side (all of it only with the switch on, which reaches the kernel as `Renderer::dmabuf`): `GPU_CREATE` carries the guest's blob flags (`gpu_request.flags`); `worker.c` passes them to `vkr_context_create_resource` only when `vkr_context.appine_dmabuf == 1` and uses `MAPPABLE` otherwise. For a `SHAREABLE` blob `AndroidContext::create` requires a `VIRGL_RESOURCE_FD_OPAQUE` socket, receives its AHB once (`appine_gpu_receive_ahb`) into an `AhbBuffer`, and maps it only if the blob is also `MAPPABLE` (`appine_gpu_map_ahb`: coherent type, BLOB AHB, its own reference); any failure releases the resource (`EIO`). `Context::import` exports the `AhbBuffer`'s AHB to a socket (`appine_export_ahb`) and sends `GPU_IMPORT` with it attached (`appine_gpu_import`); the worker receives the AHB (2 s `SO_RCVTIMEO`), closes the socket and calls `vkr_context_import_android_resource`, refusing with the switch off (`ENOTSUP`, the guest sees `EIO`). Only `GPU_IMPORT` carries an fd: an fd on another request, or none on `GPU_IMPORT`, ends the connection.
- A modifier-list image gets a decoder-owned AHB in `vkCreateImage` (`appine_dmabuf_allocate_image`; usage always includes `GPU_SAMPLED_IMAGE | CPU_{READ,WRITE}_OFTEN`, plus framebuffer/data-buffer/cube/protected bits from the image's usage). Its memory requirements (dedicated, 4096 alignment, the AHB's `allocationSize` rounded up to 4096 because the kernel's `VIRTGPU_RESOURCE_CREATE_BLOB` refuses other sizes, its memory types minus host-visible ones while others remain), plane-0 `vkGetImageSubresourceLayout` (offset 0, `stride * bpp` pitch) and `vkGetImageDrmFormatModifierPropertiesEXT` (LINEAR) come from that AHB. An explicit-modifier image (import) has no AHB until memory is bound and answers from its plane layout; `vkGetDevice*` queries use a short-lived AHB.
- `vkr_appine_dmabuf_allocate` (`vkAllocateMemory`): a dedicated allocation for such an image imports the image's AHB; an exportable DMA_BUF allocation of a buffer gets a page-rounded BLOB AHB; `VkImportMemoryResourceInfoMESA` naming a resource that carries an AHB imports that AHB, after `AHardwareBuffer_describe` matches it against the image (or BLOB). All three go through `VkImportAndroidHardwareBufferInfoANDROID` at the AHB's own `allocationSize` (the guest's may be that rounded up to 4096); the memory keeps one reference (`mem->appine_ahb`). When the AHB's `memoryTypeBits` lack the guest's type (VUID-VkMemoryAllocateInfo-memoryTypeIndex-02385; an Adreno 829 BLOB allows types 1 and 4 only) the import uses the lowest allowed type with the same heap and the same flags, both as the guest sees them and on the host (`appine_dmabuf_import_memory_type`), logs `appine dma-buf: memory N imports its AHB with type H, not the guest's G: flags F, heap I, AHB types M`, and keeps the host type in `mem->memory_type_index` (the blob's `vulkan_info`); the memory types and requirements the guest sees do not change. Without such a type the import fails as before. A failure (`vkr_appine_dmabuf_fail`) logs `appine dma-buf: memory N (export|no export) failed at STEP with VkResult: size S type T; AHB WxH format F stride P size A types M`; an allocation with `VkExportMemoryAllocateInfo` then still gets its object, with `VK_NULL_HANDLE` and `mem->appine_error` set, which `vkr_device_memory_export_blob` refuses and `vkFreeMemory` removes without calling the driver.
- `vkr_device_memory_export_blob` exports such memory like a forward BLOB (`VIRGL_RESOURCE_FD_OPAQUE` socket plus `vulkan_info`), refusing `CROSS_DEVICE`, `MAPPABLE` on a non-coherent type and blobs larger than `allocation_size` rounded up to 4096; the new `vkr_resource` keeps its own reference (`res->appine_ahb`) for imports and `vkGetMemoryResourcePropertiesMESA`. `vkr_context_import_android_resource` adds such a resource for a dma-buf from another context: only a BLOB or a linear AHB in the format table (`appine_dmabuf_ahb_size` from `AHardwareBuffer_describe`, which also gives the resource size) whose size rounded up to 4096 covers the caller's; `GPU_IMPORT` calls it.

### In-process AAudio playback and capture (`audio.rs`)

`open_playback` and `open_capture` share `open_stream`, which lazily spawns `"audio-reconnect"` and eagerly opens `NativeStream` (`SHARED`, `USAGE_MEDIA`, `CONTENT_TYPE_MUSIC`, float preferred with `i16` fallback, adaptive `NONE`/`LOW_LATENCY`); `start()` opens only if `slot.native` is `None`. RT `data_callback` estimates delay and renders from `SharedRing` lock-free; `error_callback` / `AAUDIO_ERROR_DISCONNECTED` retry 5 times (`20..200 ms`, `Condvar`-interruptible) before marking `DISCONNECTED`. `shutdown` joins `"audio-reconnect"` and stops/closes all weak-upgraded streams before freeing `CallbackCtx`.

Capture streams use `AAUDIO_DIRECTION_INPUT` with `AAUDIO_INPUT_PRESET_VOICE_RECOGNITION` (no usage/content type); `data_callback` hands each input burst to `SharedRing::capture_f32` / `capture_i16` with `getFramesWritten - getFramesRead` as the host delay, `pause(true)` calls `AAudioStream_requestStop` (since AAudio input returns `AAUDIO_ERROR_UNIMPLEMENTED` from `requestPause`), and reconnect restarts a capture stream only when it was `RUNNING`. `capture_access` (called by the kernel before a capture slot is taken) returns `ENODEV` after `shutdown` and `EACCES` when `PermissionBridge` calling `MicrophonePermission.granted()` (`Context.checkSelfPermission(RECORD_AUDIO)`, preserved in `proguard-rules.pro`) reports `RECORD_AUDIO` denied across API 30+, logging once; on unexpected JNI failure `PermissionBridge` logs once and lets the open proceed so AAudio's own check decides at `NativeStream::open` (`ENODEV`).

### Lazy EGL/GLES 3.0 Wayland display (`display.rs`)

- `AndroidDisplay::new` wraps `Arc<appine_wayland::Compositor>`. `attach_surface` acquires `ANativeWindow`, computes output scale (Auto snaps `density.clamp(1.0, (min_edge / 540).max(1.0))` down by `0.25`; manual `1.0..=4.0`), and lazily spawns `"appine-gles"`; `detach_surface` / `shutdown` synchronously joins `"appine-gles"` so `EGLSurface`/`ANativeWindow` release before `surfaceDestroyed` returns.
- `AndroidDisplaySink` coalesces `onFrameRequested()` (`frame_requested` `AtomicBool`); `request_frame` wakes `"appine-gles"` immediately for eager pre-VSync `prepare_snapshot` upload (`finish_frame_upload`), while `request_vsync` schedules Choreographer without `dirty` (direct `compositor.on_vsync` when idle).
- `AndroidDisplay::new` reads `debug.appine.display.stats` once (`gpu::property_is_one`) into `RenderOptions { dmabuf, stats }`; with `dmabuf` false the compositor is built without a platform (no `zwp_linux_dmabuf_v1`, so no dma-buf layer can exist), `GlRenderer` has no `DmabufImport`, and the render thread never polls, so the `wl_shm` path is unchanged; with `stats` it also counts uploads and presents (`FrameStats`) and logs `appine-display: frames=N import=N copy=N mixed=N redraw=N import_layers=N copy_layers=N cpu_layers=N upload_bytes=N avoided_bytes=N fence_waits=N import_failures=N secs=S` at most every 5 s.
- dma-buf layers (`display/import.rs`, switch on): `AhbPlatform::accepts` describes the AHB behind the guest's dma-buf (`gpu::ahb_of`, a downcast to `AhbBuffer`) and takes format 5 for AR24/XR24 and formats 1/2 for AB24/XB24 when the guest's stride equals the AHB's and its size fits (`ahb_layout_fits`), and any BLOB AHB (CPU path); refusals are logged. `DmabufImport::new` probes the context once and logs `appine-display: dma-buf import egl_image=0|1 external_oes=0|1 native_fence=0|1 fence_sync=0|1`. Each AHB is imported once (`eglGetNativeClientBufferANDROID`, `eglCreateImageKHR(EGL_NATIVE_BUFFER_ANDROID, EGL_IMAGE_PRESERVED_KHR)`, cached by the dma-buf's inode and dropped when only the cache holds the `DmaBuf`), bound as `GL_TEXTURE_2D` or else `GL_TEXTURE_EXTERNAL_OES`; each new generation is drawn through an FBO with an ESSL 1.00 `.bgra` shader into the layer's ping-pong slot texture (so the main shader and the slot convention stay `wl_shm`'s), with the image respecified before each copy. A layer whose guest fence (`fence_pending`) has not signaled is skipped and retried (2 ms `IMPORT_POLL` waits of the render thread, then a VSync request) for up to 100 ms, then shown anyway (logged once per buffer). `begin_gpu_read` marks the buffer; after the pass an `EGL_KHR_fence_sync` fence plus `glFlush` holds the acks until `eglClientWaitSyncKHR(…, 0)` reports it done (or `glFinish` and an immediate ack without fence sync); `finish_imports` waits and acks all before the renderer goes. Without an image (no extensions, a BLOB, a refused import) the buffer is read through `AHardwareBuffer_lock(CPU_READ_OFTEN)` or its CPU mapping, R/B swapped for AB24/XB24, and uploaded whole; a buffer nothing can read is released anyway and logged once.
- `GlRenderer` uses `eglSwapInterval(0)`, skips redundant swaps when `last_presented == Some(scene)`, culls via `draw_plan_with`, uses `glInvalidateFramebuffer` on opaque fullscreen, ping-pongs `>= 75%`-area updates across two texture slots (`SurfaceTex.slots`), uploads `upload_damage_rects` (`>= 75%`-width tight rows zero-copy else `scratch`, with `pread` fallback; single-pixel `SurfaceBuffer`s always go through `scratch`), swizzles BGRA->RGBA, and draws a 16×16 arrow cursor when clients omit one. Input methods convert physical pixels/deltas via `px_to_logical` and forward pointer/axis/touch/key/IME/clipboard events.
- `wp_presentation`: `attach_surface` calls `Compositor::set_presenting(true)` and `stop_renderer` (used by `detach_surface` and `shutdown`) `set_presenting(false)`. A VSync also composes a frame while `presentation_pending()`; `render_snapshot` returns whether the scene is on screen (swapped, or unchanged since `last_presented`), and `"appine-gles"` then calls `frame_presented(snapshot.commit_seq, shown.then(PresentTime::now))`, or `frame_presented(u64::MAX, None)` while it has no EGL renderer.

### Guest browser client (`open-url.c`)

Validates `http://` or `https://` URL `<= 8192` B (excluding `<= 0x20` and `0x7f`) before reading `/etc/appine/browser` (base-10 port `1..65535`, LF, 36-char lowercase UUID, LF, EOF), connects nonblocking IPv4 loopback under one 5 s monotonic deadline, sends `<token>\n<url>\n` (`MSG_NOSIGNAL`), half-closes writes, and reads up to 159 B (`OK\n` -> 0; `ERROR <printable>\n` -> 1; timeout cannot cancel delivered requests).

## Dependencies (inbound / outbound)

### Inbound

- `TerminalService` (`start`, `hasGpu`, `hasGui`, `boot`, `poll`, `bklStall`, `readPortMappings`, `takeKills`, `setRoutes`, `setTrackChangedDirs`, `consoleCwd`, `trimMemory`, `shutdown`, `stop`, `displaySetListener`, cancel flags); `Rootfs`, `Documents`, `TerminalFiles`, `ConsolePty`, `VtSession`, `DisplayActivity`/`DisplayInputView`; `android/vtcore` (`guarded!`, `machine`, `string`, `throw`); `kernel/files` & `kernel/hostmem`; `android/setup` (packages `open-url.c`); `android/tests`.

### Outbound

- `appine_kernel` (`Machine`, `vfs::browse`, `Store`, `audio`, `gpu`, `display`, `bug::host_call`, `SHUTDOWN_TIMEOUT`); `appine_wayland` (`Compositor`, `DisplaySink`, `OutputConfig`, `SceneSnapshot`, `ShmError`, `SurfaceBuffer`, `DmaBufBuffer`, `DmabufPlatform`, `FramePathStats`, `BufferReleaseToken`); `jni`, `libc`, NDK (`liblog`, `libandroid`, `libEGL`, `libGLESv3`, `libaaudio`, Vulkan/AHB), patched `virglrenderer`; `MainApplication` calls `android/privacy` and `android/reports`; `open-url.c` calls `BrowserBridge` (`android/service`).

## Invariants and gotchas

### Panic boundaries and JNI refs

- `bug::host_call` catches kernel panics (`APPINE_ON_BUG=kill`, or `!cfg!(debug_assertions)` — true in both APK builds); `guarded!` catches JNI panics (throwing `IOException` only on `throws env` calls without a pending exception, returning `-1`/`-9`/`0`/`false`/`null`/`Unit` otherwise). `"venus-allocate"` runs outside `guarded!`.
- `strings`/`string_array`/`set_raw_object_slot` delete temporary local refs; `DisplayShared::with_listener` attaches under `GlobalRef` and clears exceptions; void methods like `writeFile` return silently if arg conversion fails without a pending Java exception.

### dma-buf emulation

- An AHB image is bound before its requirements or layout may be queried (VUID-VkImageMemoryRequirementsInfo2-image-01897, VUID-vkGetImageSubresourceLayout-image-09432) and needs a dedicated allocation, so the decoder answers those queries for emulated images itself and never forwards them; the host never sees `DRM_FORMAT_MODIFIER` tiling while `appine_dmabuf` is set.
- The emulation is keyed on the switch and the host's extensions, not on the AHB route: a host with a native dma-buf extension (and either route) is left alone.
- Mesa's Venus (26.1.6) sends `vkAllocateMemory` and `vkBindImageMemory2` without asking for a reply (`vn_device_memory_alloc_simple`, `vn_BindImageMemory2`), so the guest returns `VK_SUCCESS` whatever the decoder sets in `args->ret`, and an id the decoder never added makes the guest's next command naming it fatal to the context (`vkr_cs_decoder_lookup_object`). For an export the guest learns of a failure only from the blob it creates next (`vn_device_memory_alloc_export`), then frees the memory; hence the failed export's object. A failed allocation without export cannot reach the guest at all (`VN_PERF=no_async_mem_alloc` in the guest makes every allocation wait for its result).
- The host image behind a guest SRGB image is UNORM with SRGB views. Commands that take the image's own format rather than a view's (`vkCmdBlitImage`, `vkCmdClearColorImage`) therefore see UNORM and do no sRGB conversion; copies are unaffected.

## Confirmed bugs / technical debt

- `browseSearch` clamps nonpositive limits to 0, but `browse::search` checks the limit after pushing a match (0 yields 1 row; `Documents` passes 200).
- Socket timeouts do not bound fence retirement or driver idle; an unsignaled fence retains mappings and delays disconnect/unbind, and probe cleanup can outlive its client.
- Void JNI methods (e.g. `writeFile`) return silently if arg conversion fails without a pending Java exception.
- dma-buf presentation still copies on the GPU: each new frame of an imported AHB is drawn into a slot texture, not sampled in place or handed to SurfaceFlinger; the compositor attaches no release fence, so release waits for the copy's EGL fence. The machine mapper maps only BLOB AHBs, so a `MAPPABLE` blob of image memory (a host whose image AHBs offer only host-visible memory types) fails with `EIO`.

## Open questions

- Microphone v1 never shows the `RECORD_AUDIO` dialog (a guest `open` has no activity) and records only while Appine is visible: `TerminalService` has no `microphone` foreground-service type, so Android's while-in-use rule is expected to feed silence in the background. Whether to add a foreground-time permission request and the FGS type is deferred.

## To verify

- Both AHB routes, guest `mmap`, and teardown on physical 16 KiB-page hardware (incl. driver stalls and OEM-delayed binds).
- Packaged browser client on Debian and 16 KiB-page Android; AAudio route-change reconnect, background playback, and Debian audio on 16 KiB-page hardware.
- Microphone capture on hardware: `MicrophonePermission.granted()` JNI check across `pm grant`/revoke (incl. R8 release APK), stereo and non-48 kHz `VOICE_RECOGNITION` input, `LOW_LATENCY` input, capture delay accuracy, background silence, and route-change reconnect of input streams.
- `AndroidDisplay` / `appine-gles` on Mali GPUs, physical 16 KiB-page devices, and physical-device scroll/fling feel.
- dma-buf presentation on Adreno: that `eglCreateImageKHR` takes the decoder's format-5 image AHBs and `glEGLImageTargetTexture2DOES` binds them as `GL_TEXTURE_2D` (else `EXTERNAL_OES`), that the image's row 0 is the guest's first row (the copy keeps memory row order), that `EGL_KHR_fence_sync` is present, the copy's cost per frame, and that Venus's sync files have signaled by commit (`fence_waits`).
- dma-buf emulation on Adreno: seen working on one Adreno 829 phone (Android 17) with the switch on: guest `vulkaninfo` lists the three extensions, es2gears under zink on Venus and a nested KWin present through the EGL import, and the remap above imports the BLOB export that failed before it (guest type 0, AHB types 0x12) as type 1. Still open: other Adreno generations, drivers and gralloc versions; whether gralloc gives a linear layout for every image format and usage (only the formats those clients picked were seen); mutable UNORM AHB images with SRGB views; a guest PRIME re-import and a cross-context import (`GPU_IMPORT`) against the real driver and gralloc; and whether the driver accepts a buffer bound to remapped memory in every case (the decoder does not check the buffer's `memoryTypeBits`).
