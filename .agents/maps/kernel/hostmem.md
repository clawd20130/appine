# kernel/hostmem Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/hostmem.md` for the paired decision history (pre-split decisions are D2, D3, D12, D14, D15, D17, D30, D45, D47 and the host-backing parts of D4, D18, D20, D27, D33, D38 in `.agents/decisions/kernel/mm.md`).
>
> Verified: 2026-12-21 (full refresh: 14 claims independently verified — 11 confirmed, 2 partial patched, 1 refuted patched)

## Responsibilities

Owns host virtual memory backing every guest VMA inside the single app host process (`core/kernel/src/mm.rs` `Host backing` section and `Mm::mmap_gpu` retention contract): `HostRegion` lifetime across anonymous, file, `PROT_NONE` reserved (`RESERVED_HOST`), foreign `[vvar]`, and coherent GPU/audio (`gpu::Mapping`) mappings; kernel-wide read-only private file sharing (`FileMaps`) and content-version trust (`content_version`, `WRITABLY_SHARED`, fast-unlink handshake); host commit accounting (`reserve`) and 16 KiB host-page alignment; `SharedMemory` SysV backing; anonymous recycling (`recycled`), per-VMA small private-file fork views (`ForkFileView`), and pre-mapped fork pools (`spare`, `Carved`); BKL-deferred teardown (`Unmapped`, `DEFERRING`, `UNMAPPED`, `UNMAPPING`, `defer_unmaps`, `defer_audio_close`, `release_unmapped`); and host-page-aware write-populate, discard, hole-punch, and sparse copy primitives.

Outside: VMA lifecycle, syscalls, fault policy, and `[vvar]`/`Fill` semantics (`kernel/mm`); fork CoW lending (`kernel/cow`); soft page tables and shootdowns (`kernel/mmu`, `engine/mmu`); resident-memory accounting and OOM (`kernel/oom`); BKL hooks (`kernel/process`); DBT disk-cache persistence (`kernel/dbt-cache`); SysV IPC tables (`kernel/ipc`); host `mmap`/`munmap`/`madvise` wrappers (`hal`); Vulkan/ALSA mappings (`kernel/files`, `android/gpu`, `android/native`).

## Key types

- `HostRegion` — `Arc`-shared owner of one host VA range (`base: NonNull<u8>`, `len: usize`) with `anonymous: Option<bool>` (private anonymous backing and `reserve` commit flag), atomic `[used_start, used_end)` exposed byte-offset hull, `io_write_pins: AtomicU32` (`PinnedIo` unlocked-read guard), `return_to: Option<Weak<ForkFileView>>`, `reserved: bool`, `foreign: bool`, and `gpu: Option<Arc<dyn crate::gpu::Mapping>>`.
- `RESERVED_HOST` — sentinel host base (`0x00f0_0000_0000_0000`, bit 55 set in host kernel half) for unbacked `PROT_NONE` VMA split offset arithmetic; never dereferenced.
- `SharedMemory` — `Clone` wrapper around a page-rounded, always commit-accounted `Arc<HostRegion>` (`Mm::new_anonymous(len, true)`) backing SysV shm segments (`ShmSeg::mem`).
- `FileMaps` / `FileMap` — kernel-wide LRU cache (`Arc<Mutex<Vec<FileMap>>>`, `MAX = 128`) of read-only private file host mappings keyed by `[dev, ino, offset, len, ctime, size]` (or `[snapshot_dev, snapshot_ino, offset, len, 0, snapshot_size]` for verified `BundledLibc` memfd snapshots).
- `ForkFileView` — per-parent-VMA single-slot reusable `MAP_PRIVATE` file view (`offset`, `len`, `idle: Mutex<Option<Arc<HostRegion>>>`) for non-`dontfork`, non-shared (`!share`) private-file VMAs `<= FORK_FILE_VIEW_MAX` (64 KiB, non-FUSE, non-tmpfs, non-snapshot).
- `content::WRITABLY_SHARED` — process-wide `Mutex<Option<HashSet<(u64, u64)>>>` of linked host `(dev, ino)` pairs that received a writable `MAP_SHARED` mapping, paired with `SeqCst` atomics `TRACKED` and `FAST_UNLINKS` (`FastUnlinkGuard`).
- `recycled` (`Cache`) — process-wide `Mutex<Option<Cache>>` pooling zeroed private anonymous ranges by `(len, reserve)` up to `MAX_BYTES` (256 MiB), `MAX_EACH` (32) per key, and `MAX_DISCARD` (2 MiB strict upper bound on aligned discard span).
- `spare` (`Spares`, `NEED_REFILL`) — process-wide `Mutex<Spares>` pre-mapping up to `PER_LEN` (2) `MAP_NORESERVE` anonymous pieces for each of the `LENS` (8) most-recent fork sizes, gated by `NEED_REFILL: AtomicBool` and falling back to `recycled::take(..., false)` then `appine_hal::map_anonymous(..., false)`.
- `Carved` — `BTreeMap<u64, (Arc<HostRegion>, NonNull<u8>)>` mapping small (`<= FORK_PIECE_MAX`, 1 MiB) anonymous child VMA starts at fork to host-page-aligned slices of one `spare::anonymous` allocation.
- `DeferState` / `DEFERRING` / `Unmapped` / `UNMAPPED` / `UNMAPPING` — thread-local `DEFERRING: Cell<DeferState>` (`Off` | `Empty` | `Pending`) lazily initializing `UNMAPPED` (`disk_cache`, `regions`, `anonymous`, `file_views`, `mmus`, `audio_streams`) under the BKL via `with_deferred`, plus global `UNMAPPING: AtomicUsize` byte counter for pending host memory releases (excluding `mmus`, `disk_cache`, `audio_streams`).

## Public entry points

- BKL hooks (`kernel/process`): `defer_unmaps`, `release_unmapped`, `spare::refill`.
- Address-space file cache (`kernel/boot`, `kernel/exec`): `Mm::share_files` (`Machine::spawn_process`, `execve`; `Mm::fork` clones `self.files` directly).
- Cache trim (`kernel/process`): `FileMaps::clear`.
- SysV shm (`kernel/ipc`): `SharedMemory::new`, `SharedMemory::len`.
- File trust, audio teardown & OOM (`kernel/mm`, `kernel/exec`, `kernel/store`, `kernel/files`, `kernel/oom`): `content_version`, `try_enter_fast_unlink`, `forget_writably_shared`, `defer_audio_close`, `UNMAPPING`.
- Internal `mm` / `cow` / `gpu` primitives: `HostRegion::{anonymous, file, reserved, note_used, used_range, has_io_write_pins}`, `FileMaps::{get, insert}`, `spare::{anonymous, anonymous_reserved}`, `recycled::{take, put}`, `return_fork_file_view`, `populate_write_host`, `discard_whole_host_pages`, `discard_file_host`, `discard_host`, `remove_host`, `copy_nonzero_pages`, `Mm::mmap_gpu`.

## Data flow / lifecycle

### HostRegion allocation across VMA kinds

- All guest anonymous memory (private, `MAP_SHARED | MAP_ANONYMOUS`, SysV `SharedMemory`) uses private anonymous host memory (`appine_hal::map_anonymous` or `recycled::take` / `spare`); shared guest VMAs clone `Arc<HostRegion>`.
- In `Mm::map`, private anonymous `PROT_NONE` (non-`MAP_GROWSDOWN`) uses `HostRegion::reserved()` (`base = RESERVED_HOST`, `len = 0`, no host VA) and materializes via `Mm::back_reserved` on `set_protection` (`mmu_prot != 0`) or `write_kernel` (`reserve = false`); `Mm::munmap` skips `graveyard` for `v.reserved()`, and `HostRegion::drop` returns early.
- `Mm::new_anonymous` and `spare::anonymous` initialize `[used_start, used_end)` to `0..len`, whereas oversized stack/heap reservations (`Mm::new_anonymous_reserved`, `spare::anonymous_reserved`) start empty (`len..0`) and widen monotonically via `HostRegion::note_used` in `install_vma`, `place_moved_vma`, `extend_down`, `grow_heap`, and in-place `grow_tail`.
- `Mm::map_vvar` creates a `foreign: true` `HostRegion` (`Backing::Shared`, `prot::READ`, `may_write = false`) for host `[vvar]`; `mremap` expansion/duplication and partial `set_vma_anon_name` splits reject `v.foreign()`, `Mm::write_force` rejects read-only `Backing::Shared`, and `HostRegion::drop` returns early without unmapping or recycling.
- `Mm::mmap_gpu` validates guest-page-rounded `len` (`0 < len <= mapping.size()`), `check_mmap_prot(prot)`, and `PAGE_SIZE` (4 KiB) alignment of `mapping.base()`, wraps `Arc<dyn gpu::Mapping>` (`AndroidMapping` or `audio::SharedRing`) in `HostRegion` (`gpu: Some(mapping)`), inserts `Backing::Shared` (`may_write: true`), and calls `deny_exec`; `mremap` expansion, `advise_ranges`, `next_msync`, `remove`, `discard_with_pagemap`, `populate_step`, `check_lru`, `prefill_file_ptes`, `pin_io`, and `populate` skip or reject `gpu.is_some()`.
- On drop of the last `Arc<HostRegion>` (`Mm::munmap` pins `v.region` in `Mm::graveyard` until `Mm::sync_except` shootdown when `had_pte` is true), `HostRegion::drop` returns early when `self.gpu.is_some()`, dropping `Arc<dyn gpu::Mapping>` inline without `UNMAPPED` deferral or `UNMAPPING` updates (`AndroidMapping::drop` enqueues async release; `SharedRing::drop` calls `appine_hal::unmap` synchronously).

### FileMaps sharing, content trust, and fast-unlink handshake

- `Kernel::file_maps` is shared into new address spaces via `Mm::share_files` (`Machine::spawn_process` in `kernel/boot`, `execve` in `kernel/exec`), while `Mm::fork` (`kernel/cow`) clones `self.files` directly.
- In `Mm::map`, non-`Fill`, non-tmpfs `MAP_PRIVATE` mappings call `content::disk_version` and `content::outside_racy_window` (`ctime + 2s <= now_ns`); read-only mappings (`prot & WRITE == 0`) with trusted `content` (or `prot & EXEC != 0` matching `BundledLibc` SHA-256) query `FileMaps::get`, bumping `used` and setting `v.cow = true`, `may_write = true`.
- On a `FileMaps` miss, `BundledLibc` calls `appine_hal::map_file_read_only` on the permanent `SNAPSHOT` memfd; regular files open an independent `/proc/self/fd/{fd}` handle (dropped right after `mmap` so cached views never pin a store `flock`) and insert into `FileMaps` (evicting min-`used` via `swap_remove` at `MAX = 128`), falling back to uncached `appine_hal::map_file` (`v.cow = false`) if `/proc/self/fd/{fd}` fails.
- `Mm::fork` also shares `v.region` (`v.cow = true`) for read-only non-tmpfs `PrivateFile` VMAs when `!v.region.has_io_write_pins()`; any mutation or private discard (`set_protection` gaining `PROT_WRITE`, `write_kernel`/`write_force`, written `discard_range`) calls `Mm::unshare` -> `copy_private_file` (`new_anonymous` for `v.snapshot`, `appine_hal::map_file` or `ForkFileView` otherwise) and pushes the old `HostRegion` to `Mm::graveyard`.
- `Mm::file_truncated` (`clip_file_mappings`) clears `content`/`disk_content`/`relro_hash`/`ro_prefilled` across matching `(dev, ino)` VMAs and unmaps pages past new EOF (`FileMaps` entries miss naturally because truncation updates `ctime`/`size`); `Mm::refresh_file_extent` splits growing private-file VMAs before `v.cow`/anonymous regions and maps an unshared tail.
- `content::disk_version` rejects `st_nlink == 0` and `WRITABLY_SHARED` `(dev, ino)` entries; `Mm::map` calls `content::writably_shared(fd, dev, ino)` after inserting any non-`Fill` `MAP_SHARED` VMA opened on a writable fd with `st_nlink > 0` (even if `PROT_READ`), acquiring `WRITABLY_SHARED`, incrementing `TRACKED` (`SeqCst`), spinning (64 `spin_loop`s then `yield_now`) until `FAST_UNLINKS == 0`, and re-checking `fstat(fd).st_nlink > 0` before inserting `(dev, ino)`.
- `kernel/store`'s `remove_object` calls `try_enter_fast_unlink()` (`TRACKED == 0`, increments `FAST_UNLINKS` `SeqCst`, re-checks `TRACKED == 0`) to unlink without pinning an `O_PATH` fd or `fstat`; otherwise it pins `O_PATH | O_NOFOLLOW` across `unlink_at` and calls `forget_writably_shared(dev, ino)` to erase `(dev, ino)` and decrement `TRACKED` (`SeqCst`).

### Host commit accounting and 16 KiB host alignment

- Anonymous/shared-anonymous mappings in `Mm::map` and `mremap` pass host `reserve = prot & WRITE != 0 && !noreserve` (`MAP_NORESERVE` omitted iff `reserve == true`), `SharedMemory::new` always passes `reserve = true`, and main stacks, stack chunks, heaps (`new_anonymous_reserved`), `MAP_DROPPABLE`, and `spare`/`Carved` regions always pass `reserve = false`.
- Guest `Vma::accounted` (`backing != Backing::Shared && prot & WRITE != 0 && !noreserve`, sticky on writable `set_protection`) diverges intentionally from host `reserve` on writable non-`MAP_NORESERVE` shared anonymous VMAs (`reserve = true`, `accounted = false`) and RW stacks/heaps (`reserve = false`, `accounted = true`); `Mm::fork` checks `commit_too_big(ram_and_swap())` unless `OVERCOMMIT_MEMORY == 1`.
- On 16 KiB-page hosts (`appine_hal::page_size()`), `appine_hal::map_file_with` rounds `offset` down to host page size (`HostRegion` stores `(base, map_len)` while `Vma::host` holds `base + delta`, recomputed via `offset % page_size()` on `ForkFileView` reuse), `FilePages::page_size()` aligns to `appine_hal::page_size()` for non-tmpfs ordinary private file mappings (`self.tmpfs.is_none()`) whereas tmpfs mappings (`self.tmpfs.is_some()`) use guest `PAGE_SIZE` (4 KiB), `Mm::carve` rounds each piece to host pages, and `recycled::put`, `advise_slice`, `next_msync`, `discard_*`, and `remove_host` align to `appine_hal::page_size()`.

### Recycling, fork pools, and host-page primitives

- `recycled::put` aligns `[used_start, used_end)` outward to host pages; if `host_discard_len < MAX_DISCARD` (2 MiB strict), `CACHE.bytes + len <= 256 MiB`, `list.len() < 32`, and `host_discard_len == 0` or `appine_hal::discard` succeeds, it caches `(len, reserve) -> base`, else calls `appine_hal::unmap`.
- `Mm::fork` packs small (`<= 1 MiB`) non-`dontfork`/non-`growsdown`/non-`reserved`/non-heap anonymous VMAs into one `spare::anonymous` region via `Mm::carve` and backs fork heap/stack reservations via `spare::anonymous_reserved`; `spare::anonymous_with` maintains the 8-size LRU `wanted` list, sets `NEED_REFILL`, and defers evicted stale-size pieces to `UNMAPPED.regions` + `UNMAPPING` (or unmaps after releasing `SPARES` outside the BKL).
- `Mm::fork` attaches `ForkFileView` to eligible `<= 64 KiB` non-shared `PrivateFile` parent VMAs (`fork_view = None` on child); `Mm::copy_private_file` consumes `ForkFileView::idle` (or maps via `appine_hal::map_file`) and attaches `return_to = Some(Weak<ForkFileView>)`, while `return_fork_file_view` calls `appine_hal::discard` and returns a fresh `HostRegion::file` (`return_to: None`) into `idle` if vacant.
- `populate_write_host` touches each host page via relaxed `AtomicU8::fetch_or(0)`; `discard_whole_host_pages` calls `appine_hal::discard` on the maximal host-page interior; `discard_file_host` yields remaining head/tail slices (or whole range on failure) and `discard_host` zeroes them; `remove_host` calls `appine_hal::remove` on whole host pages and zeroes unaligned edges; `copy_nonzero_pages` scans 4 KiB pages via `align_to::<u64>()` (currently called only for `v.snapshot` with `touched = None`).

### BKL-deferred teardown and spare replenishment

- `Bkl::new` calls `defer_unmaps()` (`DEFERRING: Off -> Empty` without touching `UNMAPPED`); while held, `with_deferred` transitions `Empty -> Pending` and lazily initializes `UNMAPPED`: `HostRegion::drop` queues non-reserved/non-foreign/non-gpu regions into `anonymous`, `file_views`, or `regions` (`UNMAPPING += len` `Relaxed`), `spare::anonymous_with` queues evictions into `regions` (+ `UNMAPPING`), `Mm::drop` queues `Mmu` into `mmus` and `DbtDiskCache` via `persist_after_unlock` into `disk_cache`, and `AlsaPcmFile::drop` calls `defer_audio_close` to queue into `audio_streams`.
- Outside the BKL (`DEFERRING == Off`, e.g. `AdviseRange`, `MsyncHost`, `PinnedIo`, failed unlocked `execve` `Mm`), `with_deferred` returns `false` and each caller executes inline (`recycled::put`, `return_fork_file_view` -> `unmap`, `appine_hal::unmap`, `drop(mmu)`, `stream.close()`, `cache.flush_pending()`).
- After releasing the BKL (`k.collect_ipc()` runs first while `DEFERRING` is still active), `Bkl::drop` runs `release_unmapped()` (fast-exiting unless `DEFERRING` was `Pending`) in strict order: (1) drop `mmus`; (2) `recycled::put` on `anonymous`, subtracting `reused` from `UNMAPPING` (`Release`); (3) `return_fork_file_view` on `file_views`, subtracting retained bytes from `UNMAPPING` (`Release`) and appending rejected views to `regions`; (4) sort and coalesce strictly contiguous `regions` into `appine_hal::unmap` calls and subtract from `UNMAPPING` (`Release`); (5) call `AudioStream::close()` on `audio_streams`; (6) call `DbtDiskCache::flush_pending()` on `disk_cache`.
- Immediately after `release_unmapped()`, `Bkl::drop` calls `spare::refill()`, which fast-exits if `!NEED_REFILL.load(Acquire)` and otherwise maps missing `PER_LEN` (2) `MAP_NORESERVE` pieces for `wanted` lengths off-BKL before clearing `NEED_REFILL`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/mm`: allocates/drops `HostRegion` (`reserved`, `anonymous`, `file`, `foreign`, `Mm::mmap_gpu`), queries/inserts `FileMaps`, checks `content_version`/`disk_version` and records `WRITABLY_SHARED`, calls `note_used`, `populate_write_host`, `discard_*`, `remove_host`, and pins `HostRegion` across `Mm::graveyard` and BKL-unlocked ops (`AdviseRange`, `MsyncHost`, `PinnedIo`).
- `kernel/cow`: clones `self.files` in `Mm::fork` (without calling `Mm::share_files`), calls `spare::{anonymous, anonymous_reserved}`, `Mm::new_anonymous`, `discard_host`, `copy_nonzero_pages`, inspects `has_io_write_pins()` before CoW-lending/sharing/discarding, and manages `Carved` and `ForkFileView`.
- `kernel/process`: `Bkl::new` calls `defer_unmaps`; `Bkl::drop` calls `k.collect_ipc`, `release_unmapped`, and `spare::refill`; `Machine::trim_memory` calls `FileMaps::clear`.
- `kernel/boot` / `kernel/exec`: `Machine::spawn_process` and `execve` unlocked image build call `Mm::share_files`; `ExeCache::version` calls `content_version` and `BundledLibc` supplies the `SNAPSHOT` memfd.
- `kernel/oom`: `oom::poll` reads `UNMAPPING` (`Acquire`) before `memory.high` / OOM kill checks; `Mm::release` and `Mm::reclaim_droppable` (in `mm.rs`) inspect `Vma`/`HostRegion` flags and `has_io_write_pins()` and call `discard_host` / `discard_whole_host_pages`.
- `kernel/mmu`: `Mm::drop` defers `Mmu` into `Unmapped::mmus` and `persist_after_unlock` queues `Unmapped::disk_cache`; `Mm::sync_except` drains `Mm::graveyard`.
- `kernel/ipc`: `SharedMemory::{new, len}`.
- `kernel/store`: `remove_object` calls `try_enter_fast_unlink` and `forget_writably_shared`.
- `kernel/fileio` / `kernel/vdso` / `kernel/sysctl` / `kernel/procfs`: `truncating` calls `Mm::file_truncated`; `vdso::from_host` supplies `[vvar]` metadata; `pseudo.rs` exposes `OVERCOMMIT_MEMORY` (`sys/vm/overcommit_memory`) and reads `Region::accounted` for `smaps`.
- `kernel/files` / `android/gpu` / `android/native` / `kernel/dbt-cache`: `RenderFile::mapping` (`AndroidMapping`, `android/gpu`) and `AlsaPcmFile::mapping` (`SharedRing`, `android/native`) supply `Arc<dyn gpu::Mapping>`; `AlsaPcmFile::drop` calls `defer_audio_close`; `dbt_cache` unit tests call `defer_unmaps`/`release_unmapped`.

### Outbound

- `hal`: `map_anonymous`, `map_file`, `map_file_read_only`, `unmap`, `discard`, `remove`, `fstat`, `page_size`, `ram_and_swap`, `private_pages` (plus `std::fs::File::open` on `/proc/self/fd/{fd}`).
- `kernel/files`: retains `Arc<dyn crate::gpu::Mapping>` in `HostRegion::gpu` and invokes `crate::audio::AudioStream::close` in `release_unmapped`.
- `engine/mmu`: drops `Mmu` in `release_unmapped`.
- `kernel/dbt-cache`: calls `DbtDiskCache::flush_pending` at the end of `release_unmapped`.

## Invariants and gotchas

- `RESERVED_HOST` (`0x00f0_0000_0000_0000`, bit 55 set) must never be dereferenced; read/write/residency/coredump/pinning paths must skip `v.reserved()` or call `back_reserved` first.
- `foreign` (`[vvar]`) and `gpu` regions are never unmapped, recycled, or discarded by `HostRegion::drop`, but `v.region.gpu.is_some()` is not filtered out in `resident_in`, `resident_split`, `rss_plan`, `pagemap`, `exact_swap_pages`, or `dump_regions` (unlike `v.foreign()` in all of them except `pagemap`, and `v.reserved()` explicitly in `resident_in`/`pagemap`/`exact_swap_pages` or via `host_len == 0` in `resident_split`/`rss_plan`).
- `HostRegion::drop` skips `UNMAPPED` deferral and `UNMAPPING` when `self.gpu.is_some()`, dropping `Option<Arc<dyn gpu::Mapping>>` inline; when `AlsaPcmFile`'s `AudioStream` is already closed (or unopened), dropping the last `HostRegion` of an `audio::SharedRing` under the BKL invokes `SharedRing::drop` -> `appine_hal::unmap` synchronously under the BKL without updating `UNMAPPING`.
- `Mm::mmap_gpu` checks only 4 KiB (`PAGE_SIZE`) alignment of `mapping.base()`, relying on `advise_ranges`, `next_msync`, `remove`, and `discard_range` skipping `gpu.is_some()` so unaligned host `madvise`/`unmap` calls are avoided on 16 KiB hosts.
- Any path allocating an oversized reservation with an empty hull (`new_anonymous_reserved`, `spare::anonymous_reserved`) or growing into one in place must call `HostRegion::note_used` before exposing pages; `[used_start, used_end)` widens monotonically and never shrinks on partial `munmap`.
- `recycled::put` enforces a strict `< 2 MiB` (`MAX_DISCARD`) host-aligned discard span and unmaps at or above 2 MiB to prevent a Linux 6.18-7.x arm64 minor page-fault livelock when full-PMD `MADV_DONTNEED` reclaims empty PTE tables (including `Mm::carve` batches whose host-page-rounded sum reaches `>= 2 MiB`).
- In `content::writably_shared`, incrementing `TRACKED` and draining `FAST_UNLINKS == 0` (`SeqCst`) must precede `fstat(fd).st_nlink > 0` under `WRITABLY_SHARED`, and `remove_object` must hold an `O_PATH` fd across `unlink_at` + `forget_writably_shared` whenever `try_enter_fast_unlink()` returns `None` to prevent inode-reuse races; writable-fd `MAP_SHARED` maps register even when mapped `PROT_READ` only.
- Paths writing to or discarding a `PrivateFile` VMA (`set_protection`, `write_kernel`, `discard_range`, `refresh_file_extent`) must unshare or split `v.cow` before mutating or `MADV_DONTNEED`-discarding shared `FileMaps` pages; `BundledLibc` keeps its `SNAPSHOT` memfd open process-wide so `(snapshot_dev, snapshot_ino)` is never reused.
- `Unmapped::disk_cache` is a single `Option<Arc<DbtDiskCache>>` slot, assuming at most one `DbtDiskCache` instance flushes per thread BKL hold.
- All guest processes share one host VA space (39-bit / 512 GiB on 4 KiB-page Android GKI), so every backed guest mapping consumes host VA; only `PROT_NONE` reservations and `[vvar]` avoid allocating extra host VA.

## Confirmed bugs / technical debt

- `HostRegion::gpu` mappings (`v.region.gpu.is_some()`) are included in guest RSS, pagemap, and coredump accounting (e.g. via `shmem_like` in `dump_regions`) rather than excluded like `v.foreign()` / `v.reserved()`, and `pagemap` does not filter `v.foreign()`.

## Open questions

- Whether `SharedRing::drop` running `appine_hal::unmap` synchronously under the BKL (when `HostRegion::drop` skips `Unmapped` due to `self.gpu.is_some()`) is an accepted simplification for small audio ring buffers or an unintended deferral gap.

## To verify

- Whether the host Linux kernel commit-accounts the read-write `MAP_PRIVATE` file mappings (`appine_hal::map_file` with `shared = false`) used for private file VMAs that miss `FileMaps`: depends on host kernel rules (`do_mmap` / `security_vm_enough_memory_mm`), not repository code.
- Real 16 KiB-page hardware coverage for `Mm::mmap_gpu` coherent renderer mappings and 16 KiB partial-page discard/re-read paths.
