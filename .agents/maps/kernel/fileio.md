# kernel/fileio Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/fileio.md` for the paired decision history (pre-split decisions live in `.agents/decisions/kernel/files.md` and `.agents/decisions/kernel/vfs.md`).
>
> Verified: 2026-12-20 (full refresh: 15 claims independently verified — 15 confirmed, 0 partial, 0 refuted)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: unlocked large default-mode store `fallocate` with `EOPNOTSUPP` fallback re-validation)

## Responsibilities

In `core/kernel/src/syscall/fs.rs`, `kernel/fileio` owns `write_at`, `clone_range`, the `FICLONE`/`FICLONERANGE`/`FIDEDUPERANGE` ioctl arms, Reading and writing (excluding overlay copy-up, pipe reads/writes, and splice), `lseek`, Cache hints and syncing (including `cachestat`), truncate and fallocate, and shared helpers `check_seals`, `seals_permit`, `remove_privs`, and `truncating`. Overlay copy-up belongs to `kernel/overlay` and pipe I/O/splice to `kernel/pipe`.

## Key types

- `OpenFile` — aliases share `flags`, `pos`, `pos_busy`, and `reads`. `Regular { ino, file, cow }` holds the store inode, host fd, and CoW marker (read-only fd on held object); `retired` retains replaced regular handles for unlocked transfers, `ovl_lower` retains replaced lower handles after copy-up, `path_object` pins `O_PATH` deleted regular backings.
- `IoPath` — backend enum cloned before dropping the `OpenFile` borrow: `Host(i32)` (both `FileKind::Host` and `HostOwned` via `host_raw_fd()`), `Pipe`, `Pty`, `Socket`, `EventFd`, `TimerFd`, `SignalFd`, `Inotify`, `Pagemap`/`Mem` (weak open-time `Mm`), `Kmsg`, `ProcKmsg`, `Loop`, `Fuse`, `FuseDev`, `AlsaControl`, `AlsaPcm`, `AlsaTimer`, and `Local` (store regular, `FuseSnapshot`, other devices, synthetic/proc files). Ordinary store/host transfers release the BKL; local synthetic/snapshot reads and append/tmpfs regular writes hold it.
- `IoFlags { nowait, append }` — per-request flags resolved via `IoFlags::for_write(&file, noappend)` without mutating `OpenFile::flags`. `PosGuard`/`TwoPosGuard` own `pos_busy` (`0` free, `1` held, `2` contended). `IovCursor` tracks `(idx, off, left)`. `IoScratch` takes from thread-local `IO_SCRATCH: Cell<Vec<u8>>` (retaining up to `IO_CHUNK = 64 KiB`, transient above).
- `Kernel::unsharing` — `BTreeSet<Ino>` tracking inodes executing unlocked `Store::unshare` copies; `store::Unshare` and `store::MappingObject` coordinate unshare copies and pinned `mmap` backings.

## Public entry points

- `read`/`write`, `pread`/`pwrite`, `readv`/`writev`, `pvectored` (`preadv*`/`pwritev*`), `lseek`, `sendfile`, `copy_file_range`, `FICLONE`/`FICLONERANGE`/`FIDEDUPERANGE` (`clone_range`). `write_at` provides positioned kernel-buffer writes for core dumps.
- `truncate`, `ftruncate`, `fallocate`, `fadvise64`, `cachestat`, `cache_hint` (`sync_file_range`, `readahead`, `syncfs` fd validation), `fsync` (`fdatasync`), `sync`.
- Internal callers use `read_file`/`write_file`/`*_with`, `vectored`/`vectored_with`, `read_bytes`/`write_bytes`, `write_sync`, `prepare_write`, `make_private`, `reconcile_mapping`, `host_unshared`, `check_seals`, `seals_permit`, `remove_privs`, `truncating`, and `punch_tmpfs_maps`.

## Data flow / lifecycle

### Request validation and position ownership

- `pread`/`pwrite` validate `offset >= 0` (`EINVAL`) before fd lookup. `pvectored` validates `RWF_SUPPORTED` (`EOPNOTSUPP`) before offset (`-1` -> `None`) or fd lookup, supporting `RWF_HIPRI`, `RWF_DSYNC`, `RWF_SYNC`, `RWF_NOWAIT`, `RWF_APPEND`, and `RWF_NOAPPEND` without mutating open flags. `NOWAIT` governs readiness and `pos_busy` (`EAGAIN`), while host disk I/O and FUSE daemon requests can still block.
- `positional` admits `Local`, `Pagemap`, `Mem`, `Kmsg`, `ProcKmsg`, `Loop`, seekable `Fuse`, and regular `Host`/`HostOwned` fds (`ESPIPE` before mode checks if non-seekable and `!O_PATH`; `O_PATH` -> `EBADF`); AIO `seekable` excludes `Kmsg` and `ProcKmsg`.
- `PosGuard` (`lock`, `lock_if`, `lock_positioned`) serializes implicit transfers on `Regular`, `FuseSnapshot`, `Fuse`, and `Proc(Mem)` (`needs_pos_lock`), waking `wake::LOCK` only when contended (`2`). `TwoPosGuard::lock` deduplicates aliased fds (`Rc::ptr_eq`) and acquires both atomically under BKL. `unlocked_io` snapshots/advances implicit `pos` across `cx.unlocked`.
- `verify_read_range` checks `readable()` and `pos + count <= i64::MAX` (`EINVAL`) against unclipped scalar counts or `MAX_COPY`-capped (`0x7fff_f000`) vectored totals. `iovecs` rejects `count > UIO_MAXIOV` (`1024`) or `usize` sum `> isize::MAX` (`EINVAL`).

### Scalar reads and access times

- `read_file_inner` routes `Socket`, `FuseDev`, `SignalFd`, `len == 0`, and `Pipe` early, locks `PosGuard`, checks `verify_read_range`, tries `read_regular_zero_copy` for `Regular` without `memfd_size`, and falls back to `IoScratch` (`8 MiB` step for FUSE, `64 KiB` otherwise; `fill = true` for `Regular`, non-klog `Proc`, `Zero`/`Full`/`Random`/`Loop`, regular `Host`). `give_back` rolls back undelivered bytes only for implicit `Regular`/`Fuse` reads, bounded by actual `pos` movement.
- `file_accessed` skips `O_NOATIME`, `MS_RDONLY`/`MS_NOATIME` mounts, and `NOATIME` inodes; `Store::accessed` updates relatime once per syscall (including nonempty `Regular` EOF reads via `IoScratch`). Positive local/FUSE reads emit `IN_ACCESS`; `note_read` tracks pipe time, read count, and `O_ASYNC` timer wakes.

### Pinned regular-file transfers

- `read_regular_zero_copy` runs `follow_copy_up` per `2 MiB` batch and pins guest buffers via `pin_user_io` (`Mm::pin_io` + `grow_for_limited` retry); when `pinned.len == 0 && (*done == 0 || !pinned.faulted)`, falls back to `IoScratch` so EOF reads into invalid buffers can return `Ok(0)` and touch atime. `write_regular_zero_copy` handles nonempty non-append, non-tmpfs `Regular` writes without a `seals` entry, rechecking `checked_write_flags` and `!seals.contains_key` across batches and after `prepare_write` releases BKL (`write_file_inner` clears `prechecked_flags = None` on fallback).
- `Mm::pin_io` pins `<= 16` contiguous spans (`HostRegion`), capping destination CoW settles at `64 KiB` and holding `HostRegion::io_write_pins` (forcing `Mm::fork` to copy instead of lending), stopping source pins before `first_borrowed_in`, and falling back on `Fill`/`pages`/reserved/foreign/GPU/`write && v.cow`.

### Scalar writes, append, limits and privilege removal

- `write_file_inner` clamps to `MAX_COPY`, checks `positional`/`writable()`, locks `PosGuard`, and runs `fsize_allowed_flags` (rejecting `IMMUTABLE` with `EPERM`, clamping to `RLIMIT_FSIZE`, or sending `SIGXFSZ` + `EFBIG`).
- Append resolution: `regular_append_offset` substitutes `regular_size` (`max(host, memfd_size)`) on positioned `Regular` appends; `append_offset` substitutes `st_size` on explicit-offset `host_regular` `Host`/`HostOwned` writes (`!noappend`). On nonempty vectors with `RWF_NOAPPEND`, `rwf & RWF_APPEND != 0` returns `EINVAL` (even on reads) and `write && O_APPEND` rejects `inode_flags::APPEND` (`EPERM`); FUSE serializes append size query under node `with_io` and clears `O_APPEND` when suppressed.
- `RegularWriteMode::BklHeld` (`write_regular_bkl`) handles append/tmpfs regular writes, copying chunk 0 *before* tmpfs/seal checks (`EFAULT`/`FUSE_RETRY` before `ENOSPC`/`EPERM`), and rechecking `checked_write_flags`/`eff_offset`/`fsize_room_for_write`/`tmpfs_write_room`/`check_write_seals` after `prepare_write` if `cow`. Generic `IoScratch` loops consume `prechecked_flags.take()` on chunk 0 only; `write_local` only rechecks `tmpfs_write_room` (`cow && tmpfs.is_some()`) after `prepare_write`.
- `remove_privs` skips non-`S_IFREG` and fast-paths without a transaction when `!has_setid && !has_file_caps`; without `capable_wrt(st, CAP_FSETID)`, clears `S_ISUID` and clears `S_ISGID` when group-executable (`0o010`) or `!in_group(st.gid)`, while `Store::remove_privs` unconditionally removes `security.capability` when present.

### Device and synthetic byte paths

- `Host`/`HostOwned` (`IoPath::Host`): `pread`/`pwrite` when positioned; `read`/`write` directly when `host_regular`; else `wait_host` polling (`POLLIN`/`POLLOUT`, `PIPE_BUF` write chunks, host `EPIPE` -> `SIGPIPE` + `EPIPE`).
- `AlsaControl` reads `>= 72`-byte events (`write` -> `EINVAL`); `AlsaPcm` writes whole frames (`read` -> `EINVAL`); `AlsaTimer` reads tick events (`write` -> `EINVAL`). `Null`/`Zero`/`Full`/`Random` serve/discard bytes (`Full` write -> `ENOSPC`). `Loop` forwards positioned I/O within device size (`RO` -> `EPERM`, end/unbound -> `ENOSPC`, rundown -> `EIO`).
- `/dev/kmsg` advances `user.seq` *before* checking `r.text.len() > buf.len()` (`EINVAL`, or `EPIPE` on loss); writes (`<= 1024 B`) return full length even when off/ratelimited. `/proc/kmsg` consumes `syslog_read` (`EAGAIN` nonblocking; writes `EIO`).
- `/proc/<pid>/pagemap` checks 8-byte alignment (`EINVAL`) before expired weak `mm` (`Ok(0)`). `/proc/<pid>/mem` checks expired `mm` (`Ok(0)`) first, then runs `read_force`/`write_force` with stack growth.
- `refresh_pseudo` (skipped on 0-byte reads) clears `Entry::Environ` at *any* non-empty offset once weak `mm` expires; at `pos == 0`, reuses fresh snapshots only when `event` counter matches and `!pseudo::gone`, else regenerates with opener `f_cred` and reader namespaces.

### Vector dispatch and `lseek`

- Zero-total vectors return `Ok(0)` right after `positional` and mode checks, skipping byte dispatch (`Socket`, `Kmsg`, `FuseDev`, `EventFd`, `TimerFd`, `SignalFd`, `Alsa*`, `Directory`, etc.).
- `net::rw` passes all socket iovecs (`SOCK_DGRAM` atomicity); `write_gathered` / `read_scattered` chunk `Pty`, `Host` non-regular, `FuseDev`, `EventFd`, `TimerFd`, and `MEMFD_NOEXEC`; `read_signal_records` dequeues one 128-byte record per step, setting `io.nowait = true` after the first.
- `write_sysctl_iov` rejects `euid != 0` (`EPERM`) before copying guest memory for `is_memfd_noexec` and validates up to `MAX_COPY` bytes while retaining `PAGE_SIZE - 1` bytes for `write_proc`. `write_proc` wraps `PseudoNode::NetConf(true, _, b"disable_ipv6", _)` with `net::rtnl_snapshot_ns`/`rtnl_notify_ns`, wakes OOM/timers (`oom.recheck()` + `signal_later`) on `PseudoNode::Cgroup(_, b"memory.max" | b"memory.high", _)`, advances `pos`, clears `fresh`, and emits `IN_MODIFY`.
- `lseek` dispatches FUSE first (`fuse::lseek`, `ESPIPE` on `NONSEEKABLE | STREAM`), supports `SEEK_DATA`/`SEEK_HOLE` on store files (`seek_data_or_hole`, logical memfd tail -> `DATA` `ENXIO`, `HOLE` `offset`), directories (`i64::MAX` store / `0` proc/sys/cgroup), and FUSE snapshots; handles `Host`/`Proc`/`MessageQueue`/`Loop`/`Kmsg`; returns `ESPIPE` on `Pipe`, `Pty`, `Socket`, `Epoll`, `EventFd`, `TimerFd`, `SignalFd`, `Inotify`, `Pidfd`, `SeccompNotify`, `FuseDev`, `FsContext`, `Bpf`, `Render`, `GpuFence`, `AlsaControl`, `AlsaPcm`, and `AlsaTimer`.

### Sendfile, range copies, clone ioctls and unsharing

- `sendfile` checks modes, seekability/`splice_reads`, non-pipe `!O_APPEND`/`splice_writes`/`PROTECTED`, and `verify_read_range`, routing pipes via `splice_into_pipe` (slot reservations + `IoScratch`) and non-pipes via `TwoPosGuard` -> `copy_regular` / `IO_CHUNK` loop with `give_back`.
- `copy_file_range` validates `Regular`/`Fuse`/`FuseSnapshot` kinds, mounts (`EXDEV`), `PROTECTED`, and explicit wrap (`EOVERFLOW`), locks `TwoPosGuard` (including output when both are `regular_fd`), re-runs `copy_file_checks` if `pos.waited`, checks `whole_copy && try_share`, else runs `copy_data` -> `copy_regular` / chunked fallback.
- `copy_regular` calls `follow_copy_up` on input and `prepare_write(cx, output, None)` when `len > 0` (falling back on output `O_APPEND`, same `data_ino`, overlay output without store `ino()`, `seals`, `backing_tmpfs_dev`, or input `memfd_size`), calls `appine_hal::copy_file` unlocked, and treats host `EINVAL | ENOSYS | EOPNOTSUPP | EXDEV | EOVERFLOW` as `None` fallback.
- `FICLONE`/`FICLONERANGE` -> `clone_range` validates mounts (`EXDEV`), non-`Regular` (`EINVAL`), modes/`!O_APPEND`/`PROTECTED`, rejects memfd/overlay/tmpfs (`EOPNOTSUPP`), checks 4 KiB alignment/EOF/overlap/`RLIMIT_FSIZE`, and uses `try_share` (whole file) or `PosGuard` `copy_data`. `FIDEDUPERANGE` checks zero reserved bytes `18..24` (`EINVAL`) and returns `EOPNOTSUPP` on `Regular` (`EISDIR` on dirs).
- `try_share` rejects memfd, overlay, tmpfs, `Kernel::unsharing.contains(&dst)`, `seals` on `dst`, unlinked `src`, `host_writing`, writable non-`cow` `src` opens, and `writably_maps(src_host)` / `maps_file(dst_host)` before `Store::try_share` + best-effort `rehome`.
- `prepare_write` calls `make_private` (`make_private_checked`) on `Regular { cow: true, .. }`: waits on `Kernel::unsharing`, calls `Store::unshare`, copies `keep` unlocked, re-runs `check(cx)`, pre-opens `opens_of` (+ `writer`), calls `finish_unshare` (`EAGAIN` retries; errors call `abandon_unshare`), replaces handles (`OpenFile::retired`), and forgets executables (`rehome_opens` + `check` on no-copy paths). `reconcile_mapping` fails `EBUSY` if `try_borrow_mut` fails on a handle from `opens_of` and reopens stale/`cow` handles via `/proc/self/fd`.

### Truncation, seals, `fallocate`, cache hints and durability

- `truncate` rejects `len < 0`, delegates FUSE, resolves `OpenFd` regular backings (`nameless` fallback), no-ops pseudo files, copies up overlays, and truncates store files (`!memfd` checks `RO`, `ETXTBSY`, leases, seals, `make_private`, `remove_privs`, `truncate_regular`).
- `ftruncate` checks `Regular`, `writable()`, `!PROTECTED`, growth-only `check_fsize`, and `check_seals` *before* breaking leases and `make_private_checked` (FUSE uses `with_io` + `GETATTR` on `fh` when `len > RLIMIT_FSIZE`). `truncate_regular` calls `truncating(cx, host, len)` (skipping mutably borrowed `Mm`s in `change_file_maps`) and wraps `host.set_len(len)` in `display::with_shm_shrink_lock`; on `EFBIG` with `len <= i64::MAX` and `kr.seals.contains_key(&ino)`, sets `vfs.set_memfd_size(ino, len)` and touches mtime. `check_seals`/`seals_permit` enforce `F_SEAL_{WRITE,FUTURE_WRITE,GROW,SHRINK}` using `max(host, memfd_size)`.
- `fallocate` checks mode, `writable()`, inode flags, and FUSE (`0 | KEEP_SIZE | PUNCH_HOLE|KEEP_SIZE`); store/tmpfs rejects `ZERO_RANGE` on tmpfs (`EOPNOTSUPP`), checks `check_fsize`/`check_seals`, reserves tmpfs quota (recounting once on miss), calls `punch_tmpfs_maps` before tmpfs `PUNCH_HOLE`, clips punches to `host_size - offset` when `memfd_size` is set, extends sparse tmpfs allocate via `host.set_len(end)` + `TIME_NOW` (avoiding host `fallocate`), runs large (`>= 64 KiB`) non-tmpfs, unsealed, default-mode (`mode == 0`) store `fallocate` calls outside the BKL via a cloned host fd (falling back to BKL-held on `try_clone` error and re-checking flags/`RLIMIT_FSIZE`/seals plus refreshing file size on `EOPNOTSUPP`), and falls back to `write_all_at` zeros on `appine_hal::fallocate` `EOPNOTSUPP`.
- `fadvise64` validates `0..=5` (`Pipe`/`Socket` -> `ESPIPE`) as a no-op; `readahead` validates readable `Regular` and `offset >= 0`. `sync_file_range` and `fsync` skip unbound or `LO_FLAGS_READ_ONLY` loops (still flushing through `BLKROSET`). `cachestat` normalizes wrapped 64-bit `(off, len)` (`[0; 5]` if `end >> 12 < off >> 12`, or `[off & !4095, +4096)` if `end < off` in one page). `write_sync` syncs `O_DSYNC`/`O_SYNC`/`RWF_DSYNC`/`RWF_SYNC` on `Regular` and `Fuse`. `fsync`/`fdatasync` flush FUSE writeback + `FUSE_FSYNC*`, follow overlay copy-up, skip ephemeral dirs and `Host`/`HostOwned`, flush regular host fds unlocked, skip `durable(cx, false)` when `current_backing && store.is_metadata_durable(ino, data_only)`, and sync store WAL/filesystem on `sync`/`syncfs` (`durable`).

## Dependencies (inbound / outbound)

### Inbound

Syscall dispatch, `kernel/files` (clones, `O_TRUNC`), `coredump` (`write_at`), `kernel/aio` (`has_iter`/`has_fsync`/`seekable`/`*_with`/`write_sync`), `kernel/pipe` (splice), `kernel/overlay` (`rehome`), `kernel/inotify` (`host_unshared`), `kernel/mm` (`make_private`, `reconcile_mapping`, `file_accessed`, `punch_tmpfs_maps`), `kernel/fuse` (`truncating`, `check_fsize`, `file_too_big`), `kernel/loop` (`read_bytes`/`write_bytes`).

### Outbound

`kernel/files` (`FdTable`, `OpenFile`), `kernel/vfs` / `kernel/store` / `kernel/overlay` / `kernel/locks` / `kernel/inotify`, `kernel/unix` / `kernel/loop` (`opens_of`, `sync_range`, `flush_target`), `kernel/mm` (`pin_io`, `file_truncated`, `punch_tmpfs`, `writably_maps`/`maps_file`), `kernel/oom` (`Oom::recheck`), `kernel/net` (`rw`, `rtnl_snapshot_ns`/`rtnl_notify_ns`), `kernel/procfs` (`pseudo`), `kernel/display` (`with_shm_shrink_lock`), `kernel/cred`, `appine_hal`.

## Invariants and gotchas

- Drop `OpenFile` borrows before blocking or `cx.unlocked`; thread `pos_held` across nested helpers; keep `IO_SCRATCH` sliced strictly to populated bytes.
- Run `truncating` before `host.set_len` and `punch_tmpfs_maps` before tmpfs hole punches (`change_file_maps` skips mutably borrowed `Mm`s).
- `write_regular_zero_copy` and `write_regular_bkl` re-validate flags/seals (and `write_regular_bkl` also `eff_offset`/`fsize_room`/`tmpfs_write_room`) after `prepare_write` drops BKL, whereas `write_local` only rechecks `tmpfs_write_room` (`cow && tmpfs.is_some()`).

## Confirmed bugs / technical debt

- On `FileKind::Host`/`HostOwned` regular stdio lacking host `O_APPEND`, `pwritev2(..., -1, RWF_APPEND)` passes `offset = None` through `append_offset` and writes at the current host fd position instead of EOF.
- `try_share` switches `dst` before best-effort `rehome` (skipped busy/failed reopens keep old fds); `opens_of` silently skips mutably borrowed handles.
- Logical memfd tails support descriptor reads and seeks, while writes and mappings still require host-representable backing.
- Store reports ext4 magic with whole-object clone only (partial clones copy; `FIDEDUPERANGE` returns `EOPNOTSUPP`); fallback zeroing in `fallocate` can retain host blocks.

## Open questions

None.
