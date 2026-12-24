# Open files (kernel/files) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/files"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)
>
> Decisions on open files made before kernel/files was split from kernel/vfs keep their `kernel/vfs` tags and live in `.agents/decisions/kernel/vfs.md`: D5, D11, D17, D22, D24, D26, D27, D29, D33, D34, D41, D44, D45, the owner half of D25, the `open_pseudo` half of D19 and the file I/O halves of D36 and D37; the pre-split fd reservation decision is D55.

## Constraint index (compressed active decisions)

> Full text of D2–D19: `git show 7d5944a3fc6525b64094b83529fe0a48b340a51e:.agents/decisions/kernel/files.md`

- **D2** — `StoreOpen` routes magic-link reopens through normal mount, open, and `IN_OPEN` checks (keeping reopened memfds as writers and truncating deleted/memfd fd links via the open handle), path descriptions pin mqueue/FUSE/PTY/FIFO/deleted regular targets across stat and reopen, and `ETXTBSY` counts writable opens held by FUSE mappings (01bfd882; 20137e4c; d053be24; 39e55b4b, d10f2973, f495f2cc, 515ecd7f, 11816722, 30e5002e, f985c1f8, b421eac0)
- **D3** — Regular-file writes take `pos_busy` before checks and apply `RLIMIT_FSIZE` once per call, rollbacks stay bounded by actual movement, `copy_data` returns partial progress, `ftruncate` waits without holding a borrow, and `make_private` rehomes only held or CoW objects (known `lseek` race outside `pos_busy` remains) (01bfd882; 20137e4c; d053be24; 39e55b4b)
- **D4** — `sendfile` requires a seekable, splice-readable input and a splice-writable output unless the output is a pipe via `kernel/pipe`'s predicates, failing unsupported ends (including `/dev/full` with `EINVAL`) before reading and using the chunked fallback for FUSE inputs (01bfd882; 20137e4c; d053be24; 39e55b4b)
- **D5** — All fd replacement paths (including seccomp ADDFD) must close the replaced descriptor through `close_replaced` in the target table and tgid context so locks, mqueue notifications, FUSE flush ownership, and Unix references release properly (01bfd882; 20137e4c; d053be24; 39e55b4b)
- **D6** — `gpu.rs` and `syscall/gpu.rs` implement the virtio-gpu render ioctl subset with per-open context state, guest resource handles, and capability reporting on the open description, leaving PRIME and kernel syncobj ioctls unimplemented (87c7d9db)
- **D7** — `open_pseudo` pins a weak `Mm` on `FileKind::Proc::mm` for both `Entry::Mem` and `Entry::Pagemap` via `group_of_id` (returning EOF once released), and `close`, `close_range`, `dup3`, and `close_replaced` pass `&Rc<RefCell<ThreadGroup>>` to `mqueue_closed` (b51818cf)
- **D8** — `OpenFile::drop` releases `node.mnt()` when distinct from `self.mnt` and `ANY_MOUNT` when `self.tree` is set, and `open_path_with` sets `file.mnt` for `PseudoNode::Mq` opens so detached or anonymous mounts are collected on close (0e02d7cd)
- **D9** — `kept(flags)` preserves `O_ASYNC | O_DIRECT | O_NOATIME | O_DIRECTORY | O_NOFOLLOW` (and `O_PATH | O_DIRECTORY | O_NOFOLLOW` for `O_PATH`), `F_SETFL` registers fasync on `O_ASYNC`, `CLOSE_RANGE_UNSHARE` checks `nr_open` before cloning, and internal callers must mask specific `f.flags` bits instead of checking full equality (ab694aab)
- **D10** — `open_path_with` shares `resolve_create_parent` for `O_CREAT` parent resolution (coupling its error order to `mkdirat`/`mknodat`/`symlinkat`), and store opens on read-only superblocks check filesystem writability before DAC while read-only binds keep their distinct order (3a90a0ef, e6495409)
- **D11** — Seal queries check recorded memfd seals first and otherwise return `F_SEAL_SEAL` for ordinary regular tmpfs files, rejecting attempts to add valid seals with `EPERM` (48f1c17e, f6a8240a)
- **D12** — Store and tmpfs support `O_TMPFILE` with normal parent/owner/ACL checks, unlinked quota tracking, deleted proc-fd display names, and later linking only when created linkable, while overlay and FUSE return `EOPNOTSUPP` (68b70897, 65e10e36, ab417943)
- **D13** — Fd installation, duplication, and accept/`SCM_RIGHTS` reservations enforce the owning process limit and `nr_open`, preserve rounded allocated capacity across closes, and size copied tables from surviving slots (4309ef58, 576501d3, e6495409, 661d5f01)
- **D14** — Final exit descriptor processing walks the table in descriptor order via a borrowed iterator, cloning only handles retained across exit flushing while still giving duplicated descriptions per-descriptor close processing (865d24c1)
- **D15** — `open_by_handle_at` compares the mount's store root with the handle inode's tree root and rejects mismatched, stale, or unlinked targets with `ESTALE` (6fcaff37)
- **D16** — Nonwrite opens of a thread group's own proc `fd` and `fdinfo` directories use the shared live-group permission helper so nondumpable tasks keep access to their own descriptors while staying distinct from `ns` search (36005e07, 3ad68857)
- **D17** — `open_pseudo` gates ptrace-checked procfs opens on `pseudo::pid_exists_in` while permitting unreaped zombie-leader `Mem`/`Pagemap`/`Environ` opens (`mm = None`, EOF), and `EventFd::id` allocates lowest-free IDs from `Kernel::eventfd_ids` released safely via `Weak::upgrade` in `Drop` (b9497c7e)
- **D18** — Store/overlay and FUSE share `open_char_device` and `open_fifo`, `OpenFile::node()` maps `fuse::id_of(ino)` (requiring store inodes `< 2^62`), non-handle FUSE opens pin via `pin_fuse_path()`, and `open_fuse_snapshot`/`encode_fuse_snapshot_stat` serve deleted FUSE `/proc/<pid>/exe` (7b505898, 263e23bc)
- **D19** — Plain `openat(O_CREAT)` without `RESOLVE_*` resolves parents in one walk (falling back for non-`O_EXCL` symlinks), defers `display_path` until success (overrides must set `display_set = true`), and reads guest paths into a 256-byte stack-inline `PathBytes` buffer (99a9b186)

## Active (full detail)

### D1: kernel/files owns fd tables, open descriptions, opening and control

- **What**: kernel/files covers `gpu.rs`, `syscall/gpu.rs`, `audio.rs`, `syscall/audio*`, `fd.rs` except eventfd/timerfd and fast-pipe slots, the Opening, closing, duplicating section of `syscall/fs.rs` (excluding `write_at`, `clone_range`, clone/dedupe ioctl arms, overlay, lock and pipe code) and shared helpers `executing` and `open_for_write`, after splitting data I/O, size changes, syncing and object sharing into `kernel/fileio` and independently refreshing `.agents/maps/kernel/files.md` (`f4140be4`).
- **Why**: `kernel/files.md` reached 79.9% of a single read while combining open-file lifecycle and control with file data I/O, size changes, syncing and object sharing, and later accumulated 28.8% line drift across Linux 6.12, ALSA, display, and host-memfd additions.
- **Tradeoffs**: Changes spanning `OpenFile` fields (`pos_busy`, `cow`, `retired`), `O_TRUNC` or `FICLONE` ioctl dispatch now read both `kernel/files` and `kernel/fileio`, pre-split decisions remain in `.agents/decisions/kernel/files.md` and `.agents/decisions/kernel/vfs.md`, and the `2026-12-16` refresh heavily compacted dispatch tables.
- **Watch out**: Open-file changes must stay aligned with `kernel/fileio` (`OpenFile` borrow-across-BKL-release rules, `O_TRUNC` unsharing/truncation hooks, clone ioctl dispatch), `kernel/vfs` (resolution, mount flags, tmpfs accounting), `kernel/cgroup` (device checks and observation), `kernel/procfs` (synthetic opens), and the one open question recorded in `kernel/files.md`.
- **Source**: ce193253; 20137e4c; cf029f9a; d053be24; 39e55b4b; 4fcd3e13; f4140be4

### D20: Open validates creation flags before path lookup and accepts direct I/O on tmpfs

- **What**: `openat2` and non-`O_PATH` `openat` reject `O_CREAT|O_DIRECTORY` with `EINVAL` before copying the path, and tmpfs accepts `O_DIRECT` on named regular files and `O_TMPFILE` opens.
- **Why**: Linux changed both open-time checks after 6.1.
- **Tradeoffs**: Differential tests against kernels older than 6.6 can still see the earlier tmpfs error.
- **Watch out**: Legacy `openat(O_PATH)` ignores creation flags.
- **Source**: 9123f950

### D21: fcntl can query description identity and named-file creation

- **What**: `F_DUPFD_QUERY` compares open descriptions using the low 32 bits of the argument as the second fd, and `F_CREATED_QUERY` reports whether this description created a named file.
- **Why**: Linux exposes both queries on ordinary and `O_PATH` descriptors.
- **Tradeoffs**: Each `OpenFile` carries a creation bit that duplicates share and independent reopens start with clear.
- **Watch out**: Every named-file creation backend must set the bit on success, while tmpfiles and memfds leave it clear.
- **Source**: 9123f950

### D22: Filesystem contexts have their own open file description kind

- **What**: `fsopen` and `fspick` publish an `O_RDWR`, mode-0600 `FileKind::FsContext` displayed as `anon_inode:[fscontext]`.
- **Why**: Mount configuration needs a descriptor that carries the context and lets callers read its diagnostic log.
- **Tradeoffs**: Every exhaustive `FileKind` match must handle filesystem contexts.
- **Watch out**: An empty log returns `ENODATA`, writes return `EINVAL`, seeks return `ESPIPE`, and the descriptor has no AIO iterator.
- **Source**: fa4ebff0

### D23: File handles can report a 64-bit unique mount ID

- **What**: With `AT_HANDLE_MNT_ID_UNIQUE`, `name_to_handle_at` writes the mount's 64-bit unique ID in little-endian order.
- **Why**: Linux 6.12 lets callers request a mount identifier that survives reuse of the legacy number.
- **Tradeoffs**: The flag determines the size of the mount-ID output, which defaults to four bytes.
- **Watch out**: Callers can combine the unique-ID flag with `AT_HANDLE_FID`.
- **Source**: fa4ebff0

### D24: Pidfds preserve leader and thread identity across exec and TID reuse

- **What**: A leader pidfd follows the verified group to its current leader after a worker execs, while a nonleader pidfd requires the original task at the recorded TID.
- **Why**: Thread-scoped pidfds and namespace ioctls must keep identifying the intended target as tasks exit or take over leadership.
- **Tradeoffs**: Pidfds retain a TID, weak task reference and thread-scope flag, and ioctl dispatch clones the pidfd before releasing the file borrow.
- **Watch out**: Use `leader_group` for leader-only operations, `task` for a live task and `target_pid` for PID-lifetime operations.
- **Source**: b184f51c

### D25: Procfs and epoll ioctl handlers run after releasing the file borrow

- **What**: Dispatch `PROCMAP_QUERY` on maps with the opener's credentials, `PAGEMAP_SCAN` on pagemap with its open-time weak `Mm`, and epoll ioctls with the cloned epoll reference.
- **Why**: Each handler needs its descriptor's state and may access guest memory after dispatch.
- **Tradeoffs**: Dispatch clones the relevant reference before leaving the `OpenFile` borrow.
- **Watch out**: New procfs ioctl arms must release the borrow before calling into `pseudo.rs`.
- **Source**: d72bdef7, 12dc46be, 3dbd72b8

### D26: Memfd execution policy follows the caller's PID namespace

- **What**: After validating flags, `memfd_create` defaults to `MFD_NOEXEC_SEAL` at scopes 1 and 2 and rejects explicit `MFD_EXEC` at scope 2 before copying the name.
- **Why**: Both creation and the first read of an inherited `vm.memfd_noexec` descriptor must see the caller's effective PID-namespace policy.
- **Tradeoffs**: The sysctl descriptor defers content generation until read time.
- **Watch out**: At scope 2 explicit execution yields `EACCES` even with a bad name pointer, and at either restricted scope omitting execution flags yields mode 0666 with `F_SEAL_EXEC`.
- **Source**: c3903020

### D27: Handle opens retain a connected dentry for parent watches

- **What**: `open_by_handle_at` records a connected parent and name when available and passes them to open-event delivery.
- **Why**: Parent-directory watchers otherwise miss opens by handle and the modification caused by `O_TRUNC`.
- **Tradeoffs**: Each handle open adds one indexed dentry lookup.
- **Watch out**: A handle identifies the inode, so a hard-linked file can report any connected alias.
- **Source**: 0483e1a0

### D28: Sysctl open permissions follow the IPC or network namespace

- **What**: `open_pseudo` matches IPC sysctl ownership against the namespace-root UID and GID and grants network sysctl owner access for `CAP_NET_ADMIN` in the network namespace's owning user namespace.
- **Why**: A single sysctl permission rule cannot express both tables' ownership checks.
- **Tradeoffs**: The open path uses `SysctlKind` to select the permission check.
- **Watch out**: Use the pinned network namespace owner when present and the active network namespace owner otherwise.
- **Source**: 3dbd72b8

### D29: Descriptor publication records the opener credentials once

- **What**: Capture `OpenFile::f_cred` when publishing a new fd, including reserved-slot fills, and preserve it across `dup` and `pidfd_getfd`.
- **Why**: `linkat(AT_EMPTY_PATH)` compares the caller's credentials with those of the original opener.
- **Tradeoffs**: Each path that publishes a newly created description through a reserved slot must call `record_opener`.
- **Watch out**: A missing credential record forces the capability check even for the original opener.
- **Source**: 44857822

### D30: `FdTable::next_fd` tracks a lowest-free lower bound and `OpenFile::store_dir` shares directory snapshots

- **What**: Maintain `FdTable::next_fd` as a guaranteed lower bound on the lowest free slot across all install, reserve, close, and copy transitions (clamping to the earliest parent reservation in `copy_slots`), and store shared `Option<StoreDirEntries>` snapshots on `OpenFile` (cleared alongside `entries` on `lseek` to 0).
- **Why**: Scanning linearly from fd 0 on every allocation and cloning `Vec<DirEntry>` into `FileKind::Directory` added hot-path overhead on fd-heavy and directory-heavy workloads.
- **Tradeoffs**: Every future slot-mutating helper on `FdTable` must preserve the `next_fd` lower-bound invariant.
- **Watch out**: Failing to retreat `next_fd` on a close or unreserve path skips lower free slots and breaks POSIX lowest-fd allocation.
- **Source**: 0dbe5b03

### D31: Virtual ALSA playback devices run in-process behind host-agnostic audio backend traits

- **What**: Implement virtual ALSA control, PCM playback, and system timer devices (`116:{0,16,33}`) in `core/kernel/src/audio.rs` (`SharedRing`/`RingState` atomic ring transfer, 16-slot `AudioCard`, software Master volume/mute, control event queues) and `core/kernel/src/syscall/audio/{control,hw_params,pcm,timer}.rs`, keeping all `AudioBackend`/`AudioStream` host calls off the BKL.
- **Why**: Standard Linux audio clients (`aplay`, `mpv`, `ffmpeg`, PulseAudio, PipeWire) expect aarch64 ALSA character-device ioctls and lock-free ring transfer without custom guest plugins.
- **Tradeoffs**: Keeps an in-kernel HW-parameter interval solver and 6-format converter while deferring capture (`pcmC0D0c`) behind an extensible `Direction` model.
- **Watch out**: Real-world `alsa-lib`, `mpv`, PulseAudio, and PipeWire workloads on physical hardware may exercise additional ioctl edge cases or HW-parameter combinations beyond current tests.
- **Source**: becaa503

### D32: ALSA boolean mixer controls enforce strict `0..=1` validation

- **What**: Validate `(0..=1).contains(&v)` for `Master Playback Switch` (`SNDRV_CTL_ELEM_TYPE_BOOLEAN`) in `core/kernel/src/syscall/audio/control.rs` and return `Errno::EINVAL` for out-of-range values.
- **Why**: Linux ALSA `mixer-test` conformance requires boolean controls to reject values outside `0..=1` instead of coercing arbitrary non-zero integers.
- **Tradeoffs**: Non-conforming guest callers writing values such as `2` or `-1` now receive `EINVAL` instead of toggling mute state.
- **Watch out**: Future boolean ALSA controls must apply the same strict `0..=1` range check.
- **Source**: 93db6c92

### D33: `FileKind::HostOwned(OwnedFd)` owns host-bridged `SCM_RIGHTS` descriptors and supports off-BKL pipe writes

- **What**: Add `FileKind::HostOwned(OwnedFd)` and `FileKind::host_raw_fd()` in `fd.rs` to unify shared host-fd handling across `pseudo.rs`, `syscall/fs.rs`, and `syscall/poll.rs`, duplicating via `appine_hal::dup_owned` on `/proc/self/fd` reopen, waiting on `POLLOUT` off-BKL for blocking host pipe writes, and closing the host fd automatically on `OpenFile` drop.
- **Why**: Host-supplied `SCM_RIGHTS` descriptors such as Wayland XKB keymap memfds and clipboard pipes must be owned and closed on drop rather than borrowed like host stdio in `FileKind::Host(i32)`.
- **Tradeoffs**: Adds another `FileKind` variant that all exhaustive matches across `fd.rs`, `stub.rs`, `syscall/mem.rs`, `syscall/fs.rs`, `syscall/poll.rs`, and `pseudo.rs` must handle.
- **Watch out**: Blocking writes on a `HostOwned` host pipe rely on non-blocking host fds (`pipe_nonblock()`) so a full pipe returns `EAGAIN` under the BKL and waits off-BKL rather than stalling the BKL.
- **Source**: 7ed6797e

### D34: `FdTable::pipe_epoch` snapshots fast inet sockets and mirrors `O_NONBLOCK`/`O_ASYNC` flags

- **What**: Extend `is_fast_fd` to `Socket::Inet` with `FastInetFd` (`Weak<FastInet>`) and `FdTable::fast_inets()`, exclude `hup_after.is_some()` pipes from `FastPipeFd`, and invoke `sync_kind_fast_flags` / `OpenFile::sync_fast_flags` at `OpenFile::with_path`, `F_SETFL`, `FIONBIO`, and `FIOASYNC`.
- **Why**: Per-thread BKL-free `Fast` snapshots need consistent visibility of inet socket lifecycle changes and `O_NONBLOCK`/`O_ASYNC` updates without acquiring the BKL on hot socket paths.
- **Tradeoffs**: Inet socket installs and closes now bump `pipe_epoch` and refresh `pipes`, `ttys`, and `inets` together on the next BKL exit, while fds `>= 1024` stay on the BKL path.
- **Watch out**: Any new path mutating `OpenFile::flags` (`O_NONBLOCK` or `O_ASYNC`) must call `OpenFile::sync_fast_flags()`.
- **Source**: a956e6b7

### D35: `memfd_create` allocates RAM-backed host memfds through `Store::create_memfd`

- **What**: Route `memfd_create` through `Store::create_memfd` while preserving `OpenFile::pseudo = true`, `Kernel::seals`, `/proc/self/fd` reopens, and `Opened` tracking so `evict_unlinked_tmpfs` reclaims ephemeral inodes and seals once closed and unmapped.
- **Why**: RAM-backed memfds avoid SQLite and disk I/O while keeping regular-file stat, xattr, `/proc/self/fd`, and seal handling unified with the store.
- **Tradeoffs**: Relies on `evict_unlinked_tmpfs` to reclaim both `EphemeralInode` metadata and `Kernel::seals` entries.
- **Watch out**: Any future memfd creation path bypassing `Opened` registration would skip `EPHEMERAL_CLOSED` reclamation until process exit.
- **Source**: 3a3fe189

### D36: `openat` and `openat2` record read-only regular opens in `Task::last_ro_regular_fd` via `install_opened_fd`

- **What**: Route `openat` and `openat2` through `install_opened_fd` in `syscall/fs.rs` to record `(fd, ino)` in `Task::last_ro_regular_fd` before calling `cx.install_fd` only for read-only (`readable && !writable`), non-pseudo `FileKind::Regular` opens, avoiding extra `Rc::clone` overhead and leaving the hint intact on non-regular or writable opens.
- **Why**: Capturing the hint at `openat`/`openat2` matches glibc opening shared libraries via `O_RDONLY | O_CLOEXEC` right before header inspection and segment reservation without adding overhead to hot `read()` or `fstat()` paths.
- **Tradeoffs**: Shared libraries opened via non-standard paths such as `open_by_handle_at` or `O_RDWR` do not populate `last_ro_regular_fd` and fall back to `find_free`.
- **Watch out**: If a dynamic linker opens an unrelated read-only regular file between opening a `.so` and issuing its `mmap(0x822)` reservation, `last_ro_regular_fd` will point to the later file and miss canonical placement for that library.
- **Source**: 06556564

### D37: Virtual ALSA capture PCM `pcmC0D0c` shares card 0 and direction-parameterized ring and PCM paths

- **What**: Expose capture PCM `/dev/snd/pcmC0D0c` (16 substreams) on virtual card 0 alongside `pcmC0D0p`, sharing `hw_params`/`sw_params` and the control device while adding capture-specific `READI`/`read(2)`, `SYNC_PTR`, overrun/freewheel, drain, `POLLIN`, and mock-backend frame production.
- **Why**: Guest audio recorders, PulseAudio, and PipeWire need a virtual ALSA capture source on card 0 where only playback (`pcmC0D0p`) previously existed.
- **Tradeoffs**: `audio.rs` and `syscall/audio/pcm.rs` thread a `Direction` parameter through shared paths instead of splitting out a separate capture module.
- **Watch out**: Capture latency and overrun behavior depend on AAudio's device-specific input burst size, which has only been measured on a moto X70.
- **Source**: 8855e4d1

### D38: Each shareable Venus blob owns one `Arc<DmaBuf>` shared across PRIME exports, re-imports, and Wayland

- **What**: Create one `Arc<DmaBuf>` (carrying inode, host buffer, fence state, and name) per shareable blob at `RESOURCE_CREATE_BLOB`, open a new `ANON_DEV` file (`O_RDWR` with `DRM_RDWR`, else `O_RDONLY`) on each PRIME export, key `RenderFile::handles` by `DmaBuf` inode so re-imports return the same handle, and forward the same `Arc` in `HostFd::DmaBuf`.
- **Why**: Venus expects re-importing an exported dma-buf to return the same GEM handle and the compositor needs the same underlying host buffer regardless of which exported fd arrives.
- **Tradeoffs**: All open files of a buffer share one `DmaBuf` name and fence state, mirroring Linux's single dma-buf per GEM (unverified against Linux source).
- **Watch out**: Because each PRIME export creates a new open file description, guests comparing descriptions with `kcmp` see distinct files where Linux reuses one `struct file`.
- **Source**: f25b5362

### D39: `Renderer::dmabuf()` gates render-node dma-buf and PRIME ABI per open (default off)

- **What**: Expose `Renderer::dmabuf()` (defaulting to `false` and implemented by `AndroidRenderer` from `Service.dmabuf`), snapshot it once when opening each `RenderFile`, and keep PRIME ioctls at `ENOTTY`, blob flags other than `1` at `EINVAL`, and `DRM_CAP_PRIME` at `0` when off.
- **Why**: The render node must preserve its pre-dma-buf ABI whenever the host switch is disabled without requiring `hosts/cli` changes.
- **Tradeoffs**: The dma-buf switch is scoped per renderer (one per machine) rather than configurable per context.
- **Watch out**: Changing the dma-buf setting requires restarting the kernel and decoder before new opens observe it.
- **Source**: f25b5362

### D40: `SYNC_IOC_FILE_INFO` reports host-fd readiness on `GpuFence` when dma-buf is enabled, and fence-free exports return a signaled pipe

- **What**: When the dma-buf switch is on, handle `SYNC_IOC_FILE_INFO` on `GpuFence` by returning one `virtio_gpu` fence whose status reflects host-fd readability (`EINVAL` on nonzero flags or padding, `ENOTTY` when off), and have `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` return an already-signaled pipe when no fence is pending.
- **Why**: Mesa Venus validates every imported sync file—including those exported from dma-bufs—through libsync's `sync_valid_fd` (`SYNC_IOC_FILE_INFO`).
- **Tradeoffs**: Sync-file metadata is limited to a single fence entry with no timestamps.
- **Watch out**: The `SYNC_IOC_FILE_INFO` struct layout and errnos were written from memory rather than verified directly against Linux kernel source.
- **Source**: f25b5362

### D41: `gpu::ioctl` dispatches directly by `ioc_key(request)` with size-bounded `Arg` and pre-checks handle IDs before blob commands

- **What**: Match directly on `ioc_key(request)` (masking `_IOC_DIR` and `_IOC_SIZE`) in `gpu::ioctl` with a per-arm `Arg::new(arg, request, cmd)` that bounds struct reads and writes to the caller's size and direction, and check `file.next.get().checked_add(1)` for `ENOSPC` before reading or submitting an embedded blob command.
- **Why**: Mesa 26.2 Venus sends grown Linux 7.2 ioctl structs (such as 56-byte `RESOURCE_CREATE_BLOB`), while a separate `COMMANDS` lookup table risked drifting from the dispatch match and `create` previously submitted host commands before checking handle-ID availability.
- **Tradeoffs**: Each match arm must pass its canonical command constant to `Arg::new` and access structs only via `Arg::{get, put}`, and `create` checks handle availability both before submission and at `next_id` after re-acquiring the BKL.
- **Watch out**: New ioctl arms must pass the matching canonical constant to `Arg::new` so direction bits stay accurate, and caller bytes past the kernel's struct remain untouched rather than faulting like `drm_ioctl`.
- **Source**: f910029e, 61afa003

### D42: `RESOURCE_CREATE_BLOB` rounds blob sizes up to whole guest pages while leaving `GETPARAM` unchanged

- **What**: Round requested blob sizes up to whole 4096-byte guest pages in `create` (mirroring Linux's `virtio_gpu_vram_create`) and keep `VIRTGPU_GETPARAM` unchanged.
- **Why**: Mesa 26.2 Venus leaves blob-size page alignment to the kernel, so rejecting non-page-multiple sizes failed starting with the instance ring.
- **Tradeoffs**: The host allocates up to one extra guest page per unaligned blob request, matching Linux and pre-26.2 Venus behavior.
- **Watch out**: Rounding uses the 4096-byte guest page size, so hosts with larger page sizes still reject sizes that are not host-page multiples in `appine_gpu_allocate_export`.
- **Source**: 66d8bcfa

### D43: `RESOURCE_CREATE_BLOB` submits its embedded command on ring 0 before creating the blob

- **What**: When `RESOURCE_CREATE_BLOB` carries a command buffer, submit it to the Venus context on ring 0 without a fence or buffer list before creating the blob, matching Linux.
- **Why**: Mesa 26.2 Venus embeds the wait for a queued memory allocation inside `RESOURCE_CREATE_BLOB` instead of issuing a separate `EXECBUFFER`.
- **Tradeoffs**: Blob creation waits synchronously for the embedded host command to run before allocating the blob.
- **Watch out**: A failing embedded command aborts blob creation with the submit error rather than proceeding as Linux does, though Venus only sends allocation waits that fail on context loss.
- **Source**: 45c96c00

### D44: `AlsaPcmFile` rolls back `PAUSE`/`RESUME` state on backend failure and exposes directional `arrivals()`

- **What**: Transition `ring.state().state` with `compare_exchange` in `SNDRV_PCM_IOCTL_PAUSE` and `SNDRV_PCM_IOCTL_RESUME` (rolling back if off-BKL `s.pause(...)` errors) and replace scalar `wake_gen()` with direction-keyed `AlsaPcmFile::arrivals(&self) -> [u64; 2]`.
- **Why**: Failed host `AudioStream::pause` calls previously left PCM ring state mutated, and edge-triggered pollers needed separate read/write arrival counters for capture versus playback substreams.
- **Tradeoffs**: Trigger and status timestamps are now recorded after the unlocked host `s.pause` succeeds rather than before it.
- **Watch out**: Rollback uses `compare_exchange` so an intervening `DROP` or `DISCONNECTED` transition during the unlocked backend call is preserved rather than overwritten.
- **Source**: 4a106a98

### D45: `SharedRing` and `AlsaPcmFile` share clamped transfer and pause helpers with `Release` `hw_ptr` ordering

- **What**: Extract `SharedRing::{ring_spans, running_extra_delay, finish_hw_update, capture_samples}` (clamping transfers to `buffer_frames` and storing `hw_ptr` with `Release` before state transitions) and `AlsaPcmFile::{ring_for_direction, transition_pause}`, while keeping `pcm_write_loop` and `pcm_read_loop` separate.
- **Why**: Playback and capture paths duplicated ring-span, pause-rollback, and hardware-pointer logic while lacking a `buffer_frames` clamp on public transfer slices.
- **Tradeoffs**: Keeping `pcm_write_loop` and `pcm_read_loop` distinct trades minor loop symmetry for clearer direction-specific ALSA state-machine rules.
- **Watch out**: In `render_playback_inner`, `silence_threshold` zeroing must remain before `hw_ptr.store(..., Release)` so guest readers cannot race with zero-fill.
- **Source**: 8626c734

### D46: Shared `dmabuf` fence-lookup and `gpu::install_fd` helpers centralize fence priority and `EFAULT` rollback

- **What**: Factor out `dmabuf::poll_fence` (shared with `gpu::fence_info`), `DmaBuf::clone_pending(include_read)`, `gpu::install_fd`, `i32_at`, and `gpu_tests` sync/fd helpers while simplifying PRIME `import` and blob-flag checks.
- **Why**: Repeated fence-polling, fence-lookup, and fd-reservation writeback blocks across `dmabuf.rs` and `syscall/gpu.rs` duplicated `EFAULT` rollback and fence-pruning logic.
- **Tradeoffs**: Introduces small internal helper functions in `dmabuf.rs` and `syscall/gpu.rs` to maintain a single implementation of fd reservation rollback and fence pruning.
- **Watch out**: `DmaBuf::clone_pending` must keep write fences blocking both `POLLIN` and `POLLOUT` while read fences block only `POLLOUT` and `DMA_BUF_SYNC_WRITE`.
- **Source**: 9c63d02b

### D47: `VIRTGPU_MAP` and `VIRTGPU_RESOURCE_INFO` use separate ioctl arms with `BlobReq` and test-only `set_next_id` coverage

- **What**: Split `VIRTGPU_MAP` and `VIRTGPU_RESOURCE_INFO` into separate `gpu::ioctl` match arms, consolidate `RESOURCE_CREATE_BLOB` test builders into `BlobReq`, and add `#[cfg(test)] RenderFile::set_next_id` to test `ENOSPC` pre-submit handle exhaustion alongside `_IOR` and `EFAULT` copy-out cleanup.
- **Why**: The merged map/info arm had accumulated four `is_map` branches after `mappable` and per-arm `Arg::new` changes, `gpu_tests.rs` duplicated 48-byte blob struct packing, and the `ENOSPC` pre-submit guard lacked unit test coverage.
- **Tradeoffs**: Exposes a narrow `#[cfg(test)]`-only `RenderFile::set_next_id` setter to exercise `u32::MAX` handle exhaustion directly without opening private fields outside `gpu.rs`.
- **Watch out**: Any future change to `RenderFile::next_id` handle-allocation semantics must stay consistent with `set_next_id` in unit tests.
- **Source**: 61ac6013

## Superseded

- ~~`kernel/files` combined open descriptions, opening, data I/O, lseek, syncing, truncation, fallocate and shared helpers (D1, ce193253)~~ → replaced by **D1** in 4fcd3e13 (2026-11-23)
- ~~Reporting EINVAL when querying seals on an ordinary tmpfs file~~ → replaced by **D11** in f6a8240a (2026-11-24)
- ~~Rejecting `O_DIRECT` on tmpfs regular files, including `O_TMPFILE` opens (kernel/vfs D36)~~ → replaced by **D20** in 9123f950 (2026-11-29)
- ~~Looking up render-node ioctls by type and number in a separate `COMMANDS` array (`f910029e`)~~ → replaced by **D41** in 61afa003 (2026-12-24)
