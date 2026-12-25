# hal Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/hal.md` for the paired decision history.
>
> Verified: 2026-12-16 (full mapping, 10 claims independently verified; 8 confirmed, 2 partial patched, runtime/device residuals)
>
> Maintained: 2026-12-25 (targeted verification only since the full mapping; latest change: added Direct Arena memfd helpers memfd_has_data and zero_memfd_data_pages via lseek_raw)

## Responsibilities

Provides the shared host OS abstraction (`appine-hal`, `libc`-only) beneath `kernel`, `wayland`, and `hosts/cli` (`core/hal/src/{lib.rs,net.rs,net/android_dns.rs}`), alongside direct `libc` use in `kernel` and `wayland` (e.g., `flock`, `preadv`/`pwritev`, `eventfd`). Compiles exclusively on Linux (glibc) and Android (bionic), normalizing host errno (`last_errno` -> `EIO` fallback) for memory mappings/residency, `*at` object-dir file/storage ops, host/thread stats, `ppoll`/futex/epoll waiting (`Event`, `Edges`, `Watch`, `HostEpoll`), clocks/`ClockWatch`/`HostVdso`, host sockets/interfaces/routes/DNS, and CLI terminal helpers (`RawMode`, `sigwinch_notifier`, `stop_notifier`).

## Key types

- Memory/files/stats: `FileMapping` (requested `ptr`, page-aligned `base`/`len` for `unmap`), `FsStats`, `MemoryUsage`, `MemInfo` (16 `/proc/meminfo` byte fields with `sysinfo` fallback).
- Waiting: `Event` (hybrid `SYS_futex` state word + lazy-use `eventfd` `EFD_CLOEXEC | EFD_NONBLOCK`), `Edges` (edge-triggered `EPOLLIN|EPOLLOUT|EPOLLRDHUP|EPOLLET`), `Watch` (level-triggered multi-fd epoll), `HostEpoll` (`EPOLL_CLOEXEC` + 64-slot stack buffer).
- Time/vDSO/CLI: `ClockWatch` (`CLOCK_REALTIME` timerfd at `1 << 40` s with `TFD_TIMER_CANCEL_ON_SET` detecting wall jumps), `HostVdso` (`vdso`/`vvar`), `RawMode` (RAII `cfmakeraw` + `TCSADRAIN`).
- Network/DNS: `TcpAoKeys`, `Received`, `Interface`, `Route`, Android `AndroidResolver` (dynamic `libandroid.so`), `Dispatcher`, and `QueryFd` (cancel-on-drop query fd).

## Public entry points

- Memory: `map_anonymous`, `map_inaccessible`, `map_memfd`, `unmap`, `discard`, `remove`, `advise`, `map_file*`, `populate`, `cachestat`, `resident_pages`, `memfd_resident_pages`, `page_residency`, `touched_pages`, `memfd_touched_pages`, `memfd_has_data`, `zero_memfd_data_pages`, `swapped_pages`, `private_pages`, `has_private_pages`, `pagemap_readable`, `page_size`.
- Files/storage: `open_dir`, `open_at`, `read`/`write`/`pread`/`pwrite`/`fallocate`/`punch_hole`/`lseek`/`copy_file`, `fsync`/`sync_file_range`/`syncfs`/`fadvise`/`msync`/`flock`, `fstat`/`stat_at`/`set_times*`/`chmod_at`/`unlink_at`, `ioctl`, `dup`/`dup_owned`, `pipe_nonblock`, `eventfd_nonblock`, `memfd`, `statvfs`, `raise_fd_limit`/`fd_limit`, `fill_random`.
- Host/threads/time/CLI: `memory_usage`, `host_swap_bytes`, `memory_info`, `ram_and_swap`, `host_{vmstat,swaps,meminfo,cpus}`, `cpu_sysfs*`, `gettid`, `set_thread_*`, `thread_{cpu_clock,system_ns*,ctxt_switches*,activity,ioprio}`, `clock_{gettime,getres}`, `ClockWatch`, `timezone`, `host_vdso`, `adjtimex_query`, `isatty`, `RawMode::enter`, `{sigwinch,stop}_notifier`, `drain`.
- Waiting & net: `Event::*`, `Edges::*`, `Watch::*`, `HostEpoll::*`, `poll`, `socket`/`bind`/`connect`/`listen`/`accept`/`sockname`/`{set,get}sockopt`/`get_{ao_keys,filter}`/`{send,recv}msg*`/`shutdown`/`close`, `interfaces`, `tx_queue_len`, `routes`, `source_for`, `DNS_MAX_INFLIGHT` (128), `submit_dns`, `preload_android_resolver`, `dns_query`, `sockaddr`.

## Data flow / lifecycle

### Memory, descriptors, waiting, time and threads

- File mappings align offsets/lengths to `page_size()`; `mincore` (`resident_in_file` in 64K-page windows; `resident_pages` using a 4096-page stack buffer up to 4096 host pages and 64K-page heap chunks above; `page_residency` full-span) and cached `/proc/self/pagemap` (`OnceLock`; `swapped_pages` using a 512-page stack buffer up to 512 host pages and 64K-page heap chunks above; `page_entries` full-span) propagate residency/swapped/private state across 4 KiB guest pages inside larger host pages (e.g., 16 KiB). `memory_usage` and `host_swap_bytes` share one `OnceLock`-cached `/proc/self/status` fd (`host_swap_bytes` returns `None` if `VmSwap:` is missing or truncated).
- Direct Arena `memfd` backing: `map_memfd` resizes `fd` via `ftruncate` and maps `PROT_READ | PROT_WRITE`, `MAP_SHARED`; `punch_hole` runs `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` with `EINTR` retry; `memfd_resident_pages` queries per-4 KiB-page shmem page-cache residency via `mincore` (intended for RSS/OOM accounting, returning `None` on address overflow or error); `memfd_touched_pages`, `memfd_has_data`, and `unsafe zero_memfd_data_pages` scan `[offset, offset + len)` via `lseek_raw` (`SEEK_DATA`/`SEEK_HOLE` with `EINTR` retry and `ENXIO` termination) so both resident and zRAM-swapped shmem pages are detected or zeroed safely (falling back to conservative `None`/`true`/tail zero-fill on unexpected `lseek` errors or non-monotonic offsets).
- `*at` ops anchor on `O_PATH|O_DIRECTORY|O_CLOEXEC` dirs (`open_at` forces `O_CLOEXEC`); blocking/transfer ops retry `EINTR`; `dup_owned`/`pipe_nonblock`/`eventfd_nonblock` return `OwnedFd`; `memfd` requests `MFD_CLOEXEC|MFD_NOEXEC_SEAL` falling back to `MFD_CLOEXEC` only on `EINVAL`.
- `poll` runs `ppoll` (16-slot stack buffer, zeroed `revents`). `Event` coordinates `SIGNALED`/`FUTEX_WAIT`/`FD_WAIT`/`FD_PINNED`/`FD_DIRTY` via `SeqCst`: `wait` parks in `SYS_futex` without touching eventfd; `poll_with` fast-paths `EVENT_SIGNALED` or sets `FD_WAIT` + `ppoll` (9-slot stack) and drains eventfd; `fd()` pins and mirrors signals. `host_cpus` snapshots `sched_getaffinity` (capped at `min(available_parallelism, 64)`). `adjtimex_query` runs `SYS_adjtimex` on Linux and synthesizes `STA_UNSYNC`/`TIME_ERROR` on Android.

### Networking and DNS

- `socket`/`accept4` force `SOCK_NONBLOCK|SOCK_CLOEXEC`; `sendmsg_iov`/`recvmsg_iov` use 64-slot stack iovecs (`MSG_NOSIGNAL` on sends; skips addr/control setup when unused). `get_ao_keys` caps dumps at 1 MiB; `get_filter` sizes by 8 B instruction count. `interfaces()` walks `getifaddrs`; `routes()` parses `/proc/net/{route,ipv6_route}`.
- On Android, `submit_dns` lazily starts one process-wide `"dns-stub"` thread (`Mutex<Option<Dispatcher>>`, `sync_channel(128)`, `Event::poll_with` over `<= 128` `QueryFd`s with 30 s deadlines, checking `POLLIN|POLLHUP|POLLERR`, canceling via `android_res_cancel` on drop). On Linux, `submit_dns` spawns a `"dns-stub"` thread per query (`dns_query`, UDP/TCP to `<= 3` `/etc/resolv.conf` servers, 3 s deadline each).

## Dependencies (inbound / outbound)

### Inbound

- `core/kernel`, `core/wayland`, `hosts/cli`.

### Outbound

- `libc`, Android `libandroid.so` (dynamic `dlopen`/`dlsym`), host `/proc`, `/sys`, `/etc/resolv.conf`, `std::thread::available_parallelism`.

## Invariants and gotchas

- `hal` is BKL-unaware; Android `submit_dns` holds `WORKER` only to enqueue into `sync_channel(128)` and executes `android_res_*` / callbacks unlocked.
- Calling-thread thread helpers (`gettid`, `set_thread_name`, `*_self`) must execute on the target host thread.
- Host-page results span multiple 4 KiB guest pages; `ioctl`/`{set,get}sockopt`/`sendmsg_iov`/`recvmsg_iov`/memory-unmap ops assume caller invariants (`getsockopt` assumes byte `optlen`, hence `get_filter`/`get_ao_keys`).
- `sigwinch_notifier` and `stop_notifier` use global `AtomicI32` pipe fds (one-shot per process) and preserve `errno`. `Event::poll_with` leaves `EVENT_SIGNALED` set (`android_dns` clears `wake` at loop top).
- `memfd_touched_pages`, `memfd_has_data`, and `zero_memfd_data_pages` mutate `fd`'s file offset (safe for Direct Arena `memfd`s accessed only via `mmap`/`ftruncate`/`fallocate` with explicit offsets) and must be preferred over `mincore`-based `memfd_resident_pages` for `fork`/CoW and slab zeroing because `mincore` reports zRAM-swapped shmem pages as absent.

## Open questions

- Should `host_cpus` prefer big cores when cgroup CPU quota is smaller than the process affinity set?

## To verify

- Android runtime/SELinux/seccomp behavior for `copy_file_range`, `ioprio_set`, `adjtimex`, `/proc` & `/sys` visibility, and `timerfd_create`.
