# android/gpu Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/gpu.md` for the paired decision history (not yet created; pre-split decisions from before the split are D33, the GpuService portion of D34, the GPU/mapper portion of D45, the decoder/worker/renderer parts of D57, and D56, D58–D60, D65–D67 in `.agents/decisions/android/native.md`).
>
> Verified: 2026-12-24 (split & full refresh: direct source inspection across gpu.rs, hosts/android/gpu/, and GpuService.kt; 14 adversarial claims independently verified — 12 confirmed, 1 partial and 1 refuted patched)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: GpuService GET_PID transaction, refcounted VenusPidRegistry, and URGENT_DISPLAY worker priority)

## Responsibilities

Private `:venus` Android Vulkan/Venus renderer service, host-side AHardwareBuffer memory mapping and blob sharing, virglrenderer decoder patches (`android-blob.patch`, `venus-teardown.patch`, `dmabuf.patch`), linear dma-buf emulation over AHBs, standalone hardware probe, and host C test harness: `hosts/android/src/gpu.rs`, `hosts/android/gpu/` (except `CMakeLists.txt`, including `hosts/android/gpu/tests/`), and `android/app/src/main/java/io/github/mthli/appine/GpuService.kt`. Build rules (`hosts/android/gpu/CMakeLists.txt`), manifest `:venus` process declaration, and R8 keep rules belong to `android/build`; runtime JNI, `MainApplication`, and EGL display presentation (`display/import.rs`) belong to `android/native`; guest Vulkan/PRIME kernel devices belong to `kernel/files` and `kernel/hostmem`; GPU instrumentation (`GpuTest`) belongs to `android/tests`.

## Key types

- `GpuService` / `GpuConnection` / `VenusPidRegistry` (`GpuService.kt`) — non-exported `:venus` `Service` whose `Binder.onTransact` handles `FIRST_CALL_TRANSACTION` (`CONNECT`, spawning `"appine-venus"` at `THREAD_PRIORITY_URGENT_DISPLAY`, loading `appine`, and calling `runWorker(fd)`) and `FIRST_CALL_TRANSACTION + 1` (`GET_PID`, returning `Process.myPid()`). `GpuConnection` transfers the `ParcelFileDescriptor` once via `AtomicReference.getAndSet(null)` (`FLAG_ONEWAY`), releases `ready` (`CountDownLatch`) immediately, then queries `GET_PID` best-effort and registers the `:venus` PID in the synchronized refcounted `VenusPidRegistry` (exposed via `GpuService.venusPid`) under `stateLock`, releasing and unbinding on `close()`, `onNullBinding`, `onBindingDied`, or `onServiceDisconnected`.
- `Service` / `Channel` / `ProbeRoute` / `GpuRoute` (`gpu.rs`, `reverse.h`) — `Service` wraps `JavaVM` and a `GlobalRef` to `GpuService`; `Channel` owns the `SOCK_SEQPACKET | SOCK_CLOEXEC` `OwnedFd`, `GpuConnection` `GlobalRef`, and optional `ProbeRoute::{Forward, Reverse}(GpuRoute { uuid, cpu_type, gpu_type })` (shutting down the socket and closing `GpuConnection` on drop).
- `Mapper` / `AndroidRenderer` (`gpu.rs`) — `Mapper(NonNull<c_void>)` (`Send + Sync`, calls `appine_mapper_destroy` on drop) owns the main-process Vulkan instance/device (`gpu_mapper` in `mapper.c`) with immutable UUID and `coherent_types`; `AndroidRenderer` implements `appine_kernel::gpu::Renderer` with `caps` (`vkr_get_capset`), `reverse: Option<GpuRoute>`, and `dmabuf = dmabuf && reverse.is_none()`.
- `AndroidContext` / `CpuExports` / `Deferred` (`gpu.rs`) — `AndroidContext` implements `appine_kernel::gpu::Context` with command `fd`, context `Mutex<()>`, `mapper`, optional `CpuExports` (`pending: Arc<Mutex<HashMap<u64, Arc<Backing>>>>`, `"venus-allocate"` thread, `socket` shut down on drop), and an `mpsc::Sender<Deferred>` (`Fence`, `Release`, `Disconnect`) drained by `"venus-retire"`.
- `Backing` / `AndroidMapping` / `ContextResource` / `AhbBuffer` / `Created` (`gpu.rs`) — `Backing` owns `appine_gpu_unmap` cleanup and optional `export_fd: Option<OwnedFd>` (`Send + Sync`, `unsafe impl Mapping` implementing `backing_fd()` via `valid_backing_fd`); `AndroidMapping` implements `Mapping + Resource` (delegating `backing_fd()` to `Backing::export_fd`) for `MAPPABLE`-only blobs (sends `Deferred::Release(resource, Some(backing))` on drop); `ContextResource` implements `Resource` for shareable blobs and imported dma-bufs (sends `Deferred::Release(resource, None)` on drop); `AhbBuffer` implements `SharedBuffer` (`Send + Sync`), retaining the AHB (`appine_ahb_release` on drop) and optional `Arc<Backing>` when also `MAPPABLE`, exposed via `gpu::ahb_of`.
- `gpu_op` / `gpu_request` / `gpu_reply` (`transport.h`), `worker` / `pending` (`worker.c`), `appine_allocator` (`android_blob.h`), `gpu_mapper` (`mapper.c`), `appine_ahb_desc` / `appine_dmabuf_image` / `appine_dmabuf_chain` / `appine_dmabuf_alloc` (`dmabuf.h`).

## Public entry points

### Rust and JNI bridge (`gpu.rs`, `GpuService.kt`)

- `gpu::renderer(env: &mut JNIEnv, dmabuf: bool) -> Option<Arc<dyn Renderer>>` — probes `:venus` once (`probe = true, dmabuf = false`), creates `Mapper`, caches capset bytes, and computes `AndroidRenderer.dmabuf`.
- `gpu::ahb_of(buffer: &Arc<dyn SharedBuffer>) -> Option<NonNull<c_void>>` — downcasts `SharedBuffer` to `AhbBuffer` for `android/native` (`display/import.rs`).
- `Java_io_github_mthli_appine_GpuService_runWorker` — JNI entry point on `"appine-venus"`, wrapped in `guarded!` (`lib.rs`, `android/native`), entering `appine_venus_worker(fd)`.
- `GpuService.app` / `GpuService.venusPid` / `GpuService.connect(fd: Int): GpuConnection?` / `GpuConnection.close()` — main-process binding (`BIND_AUTO_CREATE | BIND_IMPORTANT`, 3 s `DELAYED_BIND_MS` fallback wait when `bindService` returns `false`), refcounted active `:venus` PID tracking for ADPF, and cleanup.

### C worker, client, mapper, probe, and dma-buf library (`hosts/android/gpu/`)

- `appine_venus_worker` (`worker.c`), `appine_gpu_{capset,open,reverse_allocator,allocate_export,send_export,submit,create,import,release}` (`client.c`), `appine_mapper_{create,destroy}`, `appine_ahb_extract_dmabuf_fd`, `appine_gpu_export_dmabuf_fd`, and `appine_gpu_{map,unmap,receive_ahb,map_ahb}` (`mapper.c`), `appine_gpu_probe{,_forward,_reverse}` (`probe.c`, `probe.h`), `appine_{request,release,import,send}_blob`, `appine_export_android_blob`, and `appine_probe_ahb_blob_memory_types` (`android_blob.{c,h}`), `appine_dmabuf_*` (`dmabuf.{c,h}`), `appine_ahb_*` / `appine_export_ahb` / `appine_dmabuf_{allocate_image,allocate_buffer,import}` (`dmabuf_ahb.{c,h}`), and `os_{get_option,log_message}` (`android_os.c`).
- `hosts/android/gpu/tests/run` — builds and runs `dmabuf_test`, `decoder_test` (base patches vs `dmabuf.patch` trace comparison + `ahb_blob_memory_type_scenarios` + emulation scenarios), and `worker_test`.

## Data flow / lifecycle

### Service binding and capability probe

`Service::connect` creates a `SOCK_SEQPACKET | SOCK_CLOEXEC` pair (10 s `SO_RCVTIMEO` and `SO_SNDTIMEO` on the app socket), invokes `GpuService.connect` with the worker fd, and issues `GPU_OPEN` via `service.connect(true, false)` on the probe connection (`probe = true, dmabuf = false`) and `self.service.connect(false, self.dmabuf)` on every context connection (`probe = false, dmabuf = self.dmabuf`, where `AndroidRenderer.dmabuf = dmabuf && reverse.is_none()`). `GpuService.connect` binds `:venus` on a direct executor, waits up to 3 s if `bindService` returns `false`, sends the fd once via `FIRST_CALL_TRANSACTION`, and closes/unbinds on failure.

In `:venus`, `appine_venus_worker` blocks `SIGPIPE`, initializes `vkr_renderer_init(VKR_RENDERER_THREAD_SYNC | VKR_RENDERER_ASYNC_FENCE_CB)` once (`pthread_once`), creates a `vkr_context`, and runs `appine_gpu_probe_forward` (`ANDROID_BLOB`) on `GPU_OPEN(probe=1)`. On failure it clears `route` and falls back to `appine_gpu_probe_reverse` (`CPU_EXPORT_BLOB` for Mali) using `probe.c`'s two-device non-dedicated AHB copy test (5 s `vkWaitForFences`, calling `vkDeviceWaitIdle` on timeout). `gpu::renderer` accepts forward routes with non-zero `uuid` and `cpu_type < 32`, constructs `Mapper` (`appine_mapper_create` matching UUID and `coherent_types` pre-`vkCreateDevice` on queue family 0), leaves `reverse = None` on forward GPUs (`CpuExports` runs only on reverse routes), and reads `vkr_get_capset`.

### Contexts, shared memory, fences, and teardown

`AndroidRenderer::open` opens a context `Channel` (`probe = false, dmabuf = self.dmabuf`), starts `CpuExports` (`GPU_REVERSE_ALLOCATOR`, 5 s timeouts, `"venus-allocate"` thread) only when `reverse.is_some()`, and spawns `"venus-retire"`. `worker.c` reads up to `sizeof(struct gpu_request) + GPU_INLINE_CMD` (512 B) and up to 2 fds into `int in[2]`, closing all received fds and dropping the connection on any truncated/malformed packet, pre-`GPU_OPEN` request, or fd-count mismatch (only `GPU_IMPORT` may carry 1 fd; all others carry 0). `GPU_SUBMIT` coalesces small payloads (`0 < size <= GPU_INLINE_CMD`, 512 B) into the `SOCK_SEQPACKET` request datagram, receives larger payloads up to 1 MiB (`GPU_MAX_COMMAND_SIZE`) in 16 KiB (`GPU_CHUNK`) chunks (using a 4 KiB stack buffer before falling back to `malloc`) across rings `0..63`, and creates `pipe2(O_CLOEXEC | O_NONBLOCK)` fence pipes retired by `vkr_context`'s `retire` callback; `"venus-retire"` polls fence pipes indefinitely (`EINTR` retried) before dropping `Vec<Arc<dyn Resource>>` (`Deferred::Fence`) or sending `GPU_RELEASE` (`Deferred::Release`).

`android-blob.patch` enables `VK_ANDROID_external_memory_android_hardware_buffer` in `vkCreateDevice`, chains it onto `vkCreateBuffer`, scans the full `alloc_info->pNext` chain in `vkr_dispatch_vkAllocateMemory` to exclude only dedicated image allocations (`image != VK_NULL_HANDLE`) from `android_blob` (unlinking buffer-only `VkMemoryDedicatedAllocateInfo` nodes before page-aligning `allocationSize` to satisfy `VUID-VkMemoryDedicatedAllocateInfo-buffer-02965`), and moves `vkr_physical_device_init_queue_family_properties` ahead of `vkr_physical_device_init_memory_properties` inside `vkr_dispatch_vkEnumeratePhysicalDevices`:

- Forward route (`allocator == NULL`): `appine_probe_ahb_blob_memory_types` allocates a 1-page `AHARDWAREBUFFER_FORMAT_BLOB` on a short-lived `VkDevice` when `coherent_mask != 0` and a positive-count queue family exists; if `ahb_types & coherent_mask` is non-zero, `HOST_VISIBLE | HOST_COHERENT | HOST_CACHED` are stripped from unsupported types (else `appine_ahb_blob_memory_types = ~0u` with a `vkr_log` diagnostic). `vkr_dispatch_vkAllocateMemory` rejects disallowed BLOB types with `VK_ERROR_OUT_OF_DEVICE_MEMORY` before host allocation, page-rounds `allocationSize` (`<= UINT32_MAX - page`), and exports `VIRGL_RESOURCE_FD_OPAQUE` via `appine_export_android_blob`.
- Reverse route (`allocator != NULL`): `vkr_instance_enumerate_physical_devices` and `vkEnumeratePhysicalDeviceGroups` filter to the probed UUID; `vkr_physical_device_init_memory_properties` clears host flags everywhere, copies `cpu_type`'s flags onto `gpu_type`, and sets `appine_ahb_blob_memory_types = 1u << gpu_type` (0 on UUID mismatch). Ordinary coherent allocations call `appine_request_blob` (`"venus-allocate"` `appine_gpu_allocate_export` + `appine_gpu_send_export`) and `appine_import_blob`, exporting `VIRGL_RESOURCE_OPAQUE_HANDLE`.

`mapper.c` verifies `F_SEAL_SHRINK | F_SEAL_GROW` and `fstat` size (`st_size >= 0 && (uint64_t)st_size == size`) for `VIRGL_RESOURCE_FD_SHM` (duplicating `fd` into `out_fd` via `F_DUPFD_CLOEXEC` when `size` is a non-zero multiple of the host page size), and receives/maps BLOB AHBs (`appine_gpu_receive_ahb` with 2 s `SO_RCVTIMEO`, `appine_gpu_map`, `appine_gpu_map_ahb`), extracting a host-page-aligned `mmap`-able gralloc dma-buf fd into `out_fd` via `appine_ahb_extract_dmabuf_fd` (`AHardwareBuffer_sendHandleToUnixSocket` over a local `SOCK_STREAM` socketpair, closing all fds on EOF or `MSG_CTRUNC` and picking the smallest `mmap`-able fd covering the host-page-rounded length) and via `appine_gpu_export_dmabuf_fd` for `CpuExports` reverse allocations; `gpu.rs` verifies `size <= backing.size` and 4096-byte `base` alignment and validates `export_fd` via `valid_backing_fd` in `Mapping::backing_fd`. `AndroidContext::drop` shuts down command IPC immediately and sends `Deferred::Disconnect`; `venus-teardown.patch` fixes `ring_monitor` locking, finalizes `ring_monitor` before ring teardown in `vkr_context_destroy`, and destroys `dev->object_mutex` after `vkr_device_object_destroy`.

### Shareable PRIME blobs and linear dma-buf emulation

`GPU_CREATE` carries `req.flags`, which `worker.c` forwards only when `appine_dmabuf == 1 && !appine_allocator` (else clamping to `VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE`). For `BLOB_SHAREABLE`, `AndroidContext::shared` requires `VIRGL_RESOURCE_FD_OPAQUE`, receives the AHB once into `AhbBuffer`, maps it via `appine_gpu_map_ahb` only if also `BLOB_MAPPABLE`, and pairs `AhbBuffer` with `ContextResource` so the AHB outlives the worker resource while guest dma-bufs exist. `AndroidContext::import` exports `AhbBuffer` via `appine_export_ahb` and sends `GPU_IMPORT`; `worker.c` rejects with `ENOTSUP` (`client.c` maps non-0/ENOMEM/ENODEV to `EIO`) when `!dmabuf_enabled`, receives the AHB (2 s timeout), and calls `vkr_context_import_android_resource` (BLOBs `0 < size <= align64(ahb_size, 4096)`, linear images `size >= ahb_size`).

In `dmabuf.patch` + `dmabuf.{c,h}` + `dmabuf_ahb.{c,h}`, `vkr_physical_device_init_extensions` enables `appine_dmabuf` only when `ctx->appine_dmabuf == 1 && !ctx->appine_allocator` and the host exposes `VK_ANDROID_external_memory_android_hardware_buffer`, `VK_KHR_external_memory_fd`, Vulkan 1.2 (or 1.1 + `VK_KHR_image_format_list`, enabled in `vkCreateDevice` via `appine_image_format_list`), and neither `VK_EXT_external_memory_dma_buf` nor `VK_EXT_image_drm_format_modifier`. It advertises both emulated extensions (stripped before host `vkCreateDevice`), offering `DRM_FORMAT_MOD_LINEAR` only for six single-plane UNORM/SFLOAT formats plus `R8G8B8A8_SRGB` and `B8G8R8A8_SRGB` (whose host image uses UNORM + `MUTABLE_FORMAT` + up to 64 view formats).

`dmabuf.c` translates `DMA_BUF` handle types and `DRM_FORMAT_MODIFIER` tiling to AHB / `OPTIMAL` in place before host property queries (restoring the guest chain afterwards and rejecting non-modifier `DMA_BUF` images/queries, duplicate `pNext` `sType`s, and invalid plane-0 layouts). Modifier-list images allocate an AHB in `vkCreateImage` (`appine_dmabuf_allocate_image` with `GPU_SAMPLED_IMAGE | CPU_READ_OFTEN | CPU_WRITE_OFTEN` + usage/create flags), answering requirements (dedicated, 4096-aligned, page-rounded size, non-host-visible types preferred) and plane-0 layouts while guarding NULL handles; explicit-modifier images defer AHB binding and expose all memory types; `vkGetDeviceImage*` queries use short-lived AHBs (zeroing output on failure).

`vkr_appine_dmabuf_allocate` classifies `IMAGE`, `IMPORT`, and `BUFFER` allocations (`appine_dmabuf_classify`). When an AHB's `memoryTypeBits` excludes the guest's type, `appine_dmabuf_import_memory_type` selects the lowest allowed type with matching guest-view and host flags and heap in both (logging the fallback at most once per guest memory type index per `:venus` process). Failed allocations with `VkExportMemoryAllocateInfo` (`handleTypes != 0`) retain a `VK_NULL_HANDLE` zombie (`mem->appine_error`, rejected by export/bind/commitment/capture-address/sparse-bind and cleaned on `vkFreeMemory`/`vkr_device_object_destroy`) so the guest sees failure on blob creation rather than fatal lookup errors; non-export failures omit the object. `vkr_device_memory_export_blob` refuses `CROSS_DEVICE`, `MAPPABLE` on non-coherent types, and `blob_size > align64(allocation_size, 4096)`, while `vkr_resource` retains its own `appine_ahb` reference for `VkImportMemoryResourceInfoMESA` and `vkGetMemoryResourcePropertiesMESA`.

### Host C test suite (`hosts/android/gpu/tests/run`)

Runs against `target/virglrenderer/virglrenderer-1.3.0`: builds `dmabuf_test` (`-Wall -Wextra -Werror`) against fake host functions; compiles `decoder_test` twice against `decoder/fake_host.c` (base patches vs `+ dmabuf.patch`, verifying identical trace output for `GPU_OPEN` `dmabuf` absent/`0`/`2`, divergence + SRGB/import/guard/failed-export/remap checks for `1`, and `ahb_blob_memory_type_scenarios` incl. buffer-only vs image-only dedicated allocations on both); and compiles `worker_test` with `dmabuf.patch` headers against stubbed `vkr_*` entry points to verify `GPU_CREATE` flags, `GPU_IMPORT` AHB lifetime/refusals, fd-count disconnect rules, and empty/inline/chunked/malformed `GPU_SUBMIT` packets.

## Dependencies (inbound / outbound)

### Inbound

- `android/native` (`lib.rs` `Native.start` calls `gpu::renderer(&mut env, dmabuf)` and derives `dmabuf_active`; `display/import.rs` calls `gpu::ahb_of(buffer)`; `MainApplication.onCreate()` sets `GpuService.app = this` and returns early in `"$packageName:venus"`).
- `kernel/files` (`core/kernel/src/gpu.rs` consumes `Renderer`, `Context`, `Blob`, `Mapping`, `Resource`, `SharedBuffer`).
- `kernel/hostmem` (`Mm::mmap_gpu` retains `AndroidMapping` / `AhbBuffer` `Backing` mappings).
- `android/build` (`hosts/android/gpu/CMakeLists.txt` patches `virglrenderer` and builds `appine_venus`; `AndroidManifest.xml` declares `GpuService` in `:venus`; `proguard-rules.pro` keeps `GpuService` and `GpuConnection.close`).
- `harness` (`tests/survey/gpu/android/` builds `probe.{c,h}`; `.github/workflows/android.yml` runs `hosts/android/gpu/tests/run` normally and under ASan+UBSan).
- `android/display` (`DisplayActivity` and `DisplayPerfHintSession` read `GpuService.venusPid` for ADPF `:venus` thread selection and GPU workload hints; `DisplayPerfHintTest` exercises `VenusPidRegistry`).
- `android/tests` (`GpuTest`).

### Outbound

- `android/native` (`GpuService.runWorker` invokes `guarded!` from `lib.rs`).
- `appine_kernel` (`Errno`, `gpu::{BLOB_MAPPABLE, BLOB_SHAREABLE, Blob, Context, Mapping, Renderer, Resource, SharedBuffer, valid_backing_fd}`).
- `jni`, `libc`, Android NDK (`libvulkan`, `libandroid` `AHardwareBuffer`, `liblog`), Android `Service`/`Binder`, and pinned `virglrenderer-1.3.0` (fetched by `android/build`).

## Invariants and gotchas

- `android-blob.patch`, `venus-teardown.patch`, and `dmabuf.patch` are applied in order to `virglrenderer-1.3.0` (`CMakeLists.txt`, `tests/run`); patch hunk drift breaks the NDK build.
- `GPU_OPEN` `dmabuf` is gated on both `Settings.gpuDmabuf` (`Native.start(..., dmabuf)`) and `reverse.is_none()` (`ctx->appine_allocator == NULL`), keeping reverse-route GPUs (such as Mali-G715) on `wl_shm` and `CPU_EXPORT_BLOB`.
- Only `GPU_IMPORT` carries an fd (exactly 1); any other fd count or pre-`GPU_OPEN` op drops the worker connection after closing received fds. `worker_test.c`, `client.c`, and `worker.c` must stay aligned on control-message buffer sizes (`2 * sizeof(int)` / `int in[2]`).
- An AHB image must be bound before Vulkan answers requirements or layouts (`VUID-VkImageMemoryRequirementsInfo2-image-01897`, `VUID-vkGetImageSubresourceLayout-image-09432`) and requires dedicated allocation, so `dmabuf.patch` answers those queries itself and never leaks `DRM_FORMAT_MODIFIER` tiling to the host.
- Mesa's Venus (26.1.6) sends `vkAllocateMemory` and `vkBindImageMemory2` without requesting replies (`vn_device_memory_alloc_simple`), so failed `VkExportMemoryAllocateInfo` (`handleTypes != 0`) allocations must keep a `VK_NULL_HANDLE` object with `appine_error` guarded across every `vkr_device_memory` dispatch path; non-export failures cannot report an error synchronously unless `VN_PERF=no_async_mem_alloc` is set in the guest.
- Host SRGB dma-buf images are UNORM with SRGB views (`VUID-VkMemoryAllocateInfo-pNext-02387`); image-level ops (`vkCmdBlitImage`, `vkCmdClearColorImage`) see UNORM and do not perform sRGB conversion.
- Every `AHardwareBuffer` acquired via `appine_gpu_receive_ahb` / `appine_ahb_acquire` / `vkr_context_import_android_resource` must be balanced by `appine_ahb_release` on both success and failure (`tests/run` asserts `live AHBs at exit: 0`).

## Confirmed bugs / technical debt

- Socket timeouts (10 s channel, 5 s allocator, 2 s AHB receive) do not bound fence retirement (`"venus-retire"` polls indefinitely) or `vkDeviceWaitIdle` during teardown: an unsignaled fence retains mappings and delays disconnect/unbind, and probe cleanup can outlive its client.
- `mapper.c` maps only BLOB AHBs (`desc.format == AHARDWAREBUFFER_FORMAT_BLOB`), so a `MAPPABLE | SHAREABLE` blob backed by an image AHB (or non-coherent memory type) fails with `EIO`.

## Open questions

None.

## To verify

- Forward and reverse AHB routes, guest `mmap`, BLOB memory-type probe behavior (`android-blob.patch`), and `venus-teardown.patch` on physical 16 KiB-page hardware (including driver stalls and OEM-delayed `bindService`).
- Linear dma-buf emulation across Adreno generations and non-Adreno drivers/gralloc versions: whether gralloc always yields linear layouts for all 8 supported formats/usages, mutable UNORM images with SRGB views, guest PRIME re-import and cross-context `GPU_IMPORT` against real hardware, and whether remapped AHB memory types (`appine_dmabuf_import_memory_type`) satisfy every subsequent buffer's `memoryTypeBits` (`VUID-vkBindBufferMemory-memory-01035`).
