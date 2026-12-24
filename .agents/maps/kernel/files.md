# kernel/files Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/files.md` for the paired decision history (holds pre-split decisions for `kernel/fileio`; pre-split decisions from `kernel/vfs` are D5, D17, D26, D27, D34, D41, D44, D55, owner half of D25, `open_pseudo` half of D19, and open-check parts of D36).
>
> Verified: 2026-12-16 (full mapping, 12 claims independently verified; 7 confirmed, 3 partial + 2 refuted counts/rules patched, 1 open question)
>
> Maintained: 2026-12-24 (targeted verification only since the full mapping; latest change: render-node ioctl lookup via `ioc_key`/`Arg`, page-rounded `RESOURCE_CREATE_BLOB` sizes, and pre-blob command submission, alongside dma-buf PRIME/sync-file support)

## Responsibilities

Owns open file descriptions (`OpenFile`, `FileKind`), descriptor tables (`FdTable`, `FastInetFd`, `FastTtyFd`), `fcntl`/generic `ioctl` dispatch, path/handle/`O_TMPFILE`/`memfd_create`/magic-link opens, character-device dispatch, virtual DRM render nodes and guest dma-bufs (`gpu.rs`, `dmabuf.rs`, `syscall/gpu.rs`), virtual ALSA audio (`audio.rs`, `syscall/audio/*.rs`), and `executing`/`open_for_write`. Excludes `EventFd`/`TimerFd`/`HostEdges` (`kernel/poll`), fast pipes and `pipe2`/pipe fcntl/FIONREAD (`kernel/pipe`), `write_at`/clone/sync (`kernel/fileio`), `open_overlay` (`kernel/overlay`), and `flock`/leases (`kernel/locks`).

## Key types

- `FdTable` (`fd.rs`) — slot table (`FileRef`, `cloexec`), logical `capacity`, `reserved` fds, `next_fd`, `holds_locks`, `fast_ttys()`, `fast_inets()`.
- `FastInetFd` / `FastTtyFd` (`fd.rs`) — per-thread fast snapshots `< FAST_PIPE_MAX_FD` (1024): `SyncWeak<FastInet>` and writable PTY slave `(SyncWeak<TtyOutput>, watch_bit, born)`.
- `OpenFile` / `FileRef` / `FileKind` (29 variants: `Host`, `HostOwned`, `Regular`, `Directory`, `Path`, `Pipe`, `Device`, `Render`, `GpuFence`, `DmaBuf`, `AlsaControl`/`Pcm`/`Timer`, `Pty`, `Socket`, `Epoll`, `EventFd`, `TimerFd`, `SignalFd`, `Inotify`, `Pidfd`, `MessageQueue`, `SeccompNotify`, `FsContext`, `Bpf`, `Fuse`, `FuseSnapshot`, `FuseDev`, `Proc`) + `StoreDirEntries`, `ProcEvent`, `Pidfd`/`PidfdState`, `FuseSnapshot`, `StoreOpen`, `CreatedNode`.
- `Renderer` / `Context` / `Blob` / `Resource` / `SharedBuffer` / `Mapping` / `RenderFile` / `Gem` (`gpu.rs`, `syscall/gpu.rs`) — Venus render-node traits and per-open context, GEM table (`gems`) and dma-buf-to-handle table (`handles`, by `DmaBuf` inode). `Renderer::dmabuf` is the machine's dma-buf switch (default `false`), read once per render-node open.
- `DmaBuf` (`dmabuf.rs`) — one host buffer (`Arc<dyn SharedBuffer>`) as every guest file of it sees it: inode number from a global counter starting at 2, separate write and read sync-file fence slots (`Mutex<Fences>` with `write_gen`/`read_gen`), and the `SET_NAME` name. Shared by every export, import and Wayland send of the buffer (`HostFd::DmaBuf`).
- `AudioBackend` / `AudioStream` / `SharedRing` / `AudioCard` (`audio.rs`) & `AlsaControlFile` / `AlsaPcmFile` / `AlsaTimerFile` / `HwParams` (`syscall/audio/*.rs`) — virtual card 0 (`/dev/snd/{controlC0,pcmC0D0p,pcmC0D0c,timer}`), 16 playback + 16 capture substreams in per-`Direction` slot tables, lock-free atomic `SharedRing` (`gpu::Mapping`; host `capture_f32`/`capture_i16` produce capture frames).

## Public entry points

- Syscalls: `openat` (56), `openat2` (437), `name_to_handle_at` (264), `open_by_handle_at` (265), `close` (57), `close_range` (436), `dup`/`dup3` (23/24), `fcntl` (25), `ioctl` (29), `memfd_create` (279).
- Internal: `create_exclusive`, `unlink_path`, `close_replaced`, `open_mask`/`device_access`, `open_char_device`, `executing`/`open_for_write`, `FdTable::{with_host_stdio, reserve, fill, unreserve, fast_ttys, fast_inets}`, `OpenFile::sync_fast_flags`.
- Render & ALSA: `gpu::{open, ioctl, dmabuf_ioctl, fence_info}`, `RenderFile::mapping`, `DmaBuf::mapping`, `audio::{open_control, control_*, open_pcm, pcm_*, open_timer, timer_*}`, `AlsaPcmFile::mapping`.

## Data flow / lifecycle

### Fd allocation, fcntl and ioctl

- `install_capped` / `reserve` scan from `max(range.start, next_fd)` up to soft `RLIMIT_NOFILE` (`EMFILE`), doubling capacity from 64 up to rounded `nr_open`. `replace_slot`/`close*` bump `pipe_epoch` on `is_fast_fd` (`Pipe | Pty | Socket::Inet`). `close*`/`dup3`/`close_replaced` notify `locks::closed`, `mqueue_closed`, `fuse::flush*`, `unix::released`; `OpenFile::drop` notifies `vfs::released`, wakes non-Unix sockets, records `tl_sweep::note_inode_released(ino)` (`path_object`, `Regular`, `Path(Node::Store(..))`) or `note_any_inode_released()` (`Path(Node::Overlay(..))`), and wakes `wake::LOCK` if `holds_locks`.
- `O_PATH` allows only `F_DUPFD*`, `F_CREATED_QUERY`, `F_{GET,SET}FD`, `F_GETFL`. `F_SETFL` checks `APPEND`/`O_NOATIME`, syncs `FastInet` (`sync_fast_flags`), registers `fasync`. `F_SETOWN*` stores global target + setter `(ruid, euid)` (`owner_ids`) when `pid != 0`. `F_ADD_SEALS`/`GET_SEALS` use `Kernel::seals` (non-memfd tmpfs fixed `F_SEAL_SEAL`; `F_SEAL_EXEC` adds `SHRINK|GROW|WRITE|FUTURE_WRITE` when executable bits `0o111` are set; `F_SEAL_WRITE` checks `writably_maps` -> `EBUSY`).
- `ioctl` rejects `O_PATH`, routes `'d'` DRM (`gpu::ioctl`), `PAGEMAP_SCAN`, `PROCMAP_QUERY`, `FS_IOC_{GET,SET}FLAGS` (overlay copy-up on set), `FIOCLEX`/`FIONCLEX`/`FIONBIO`/`FIOASYNC`, `FICLONE*`/`FIDEDUPERANGE`, socket owners, regular `FIONREAD`, kind-specific ioctls (`Epoll`, `Pidfd`, `DmaBuf`, `SYNC_IOC_FILE_INFO` on `GpuFence` only with the dma-buf switch, `NsFile`, `Alsa*`, `FuseDev`, `SeccompNotify`, `Pty`, `Socket`, `Device::{Loop*, Random}`, `Inotify`/`Pipe` `FIONREAD`), and 15 `HOST_IOCTLS` on `Host`/`HostOwned`.

### Render-node dma-bufs (`syscall/gpu.rs`, `dmabuf.rs`)

- The dma-buf switch is controlled by Android's **GPU dma-buf** setting (`Settings.gpuDmabuf`, default off; toggling restarts the kernel) and passed into `Native.start`. It reaches the kernel as `Renderer::dmabuf` (`AndroidRenderer` returns the value every `GPU_OPEN` carries; `hosts/cli` keeps the default `false`). Off, the render node is the one before dma-bufs: `RESOURCE_CREATE_BLOB` takes blob flags 1 only, `DRM_CAP_PRIME` reads 0, `PRIME_*` ioctls fall to the stub (`ENOTTY`), `SYNC_IOC_FILE_INFO` on a `GpuFence` is `ENOTTY`, and no `DmaBuf` file can be made (`syscall/gpu_tests.rs` `switch_off_keeps_the_render_node_abi`).
- On: blob flags 1, 2 or 3 (`MAPPABLE`, `SHAREABLE`; `CROSS_DEVICE` never); `DRM_CAP_PRIME` reads 3. A shareable blob's GEM holds a `DmaBuf` of the host's `SharedBuffer` (missing: `EIO`). `PRIME_HANDLE_TO_FD` (flags `O_CLOEXEC | O_RDWR` only) reserves an fd before `copy_result` (unreserving on `EFAULT`) and installs a new open file of that `DmaBuf` (`O_RDWR` with `DRM_RDWR`, else `O_RDONLY`); `ENOENT` for an unknown handle, `EINVAL` for one without a dma-buf. `PRIME_FD_TO_HANDLE` returns the file's existing handle for the `DmaBuf` (`handles`, by inode), else imports it once off-BKL (`Context::import`) and writes the handle before inserting into `handles`/`gems` (re-checking `handles` after `copy_result` for FUSE-fault races so `EFAULT` leaks neither handle nor resource); `EBADF` for a bad or `O_PATH` fd, `EINVAL` for a non-dma-buf. `VIRTGPU_EXECBUFFER` also reserves its fence fd before `copy_result` (and `Arg::put` checks offset overflow). `VIRTGPU_MAP` and render-node `mmap` refuse a GEM without a mapping (`EINVAL`), and `RenderFile::mapping` bounds page-rounded `len` by `gem.size` and `m.size()`.
- `DmaBuf` files: `fstat` (`ANON_DEV`, own inode, mode `0o600`, buffer size), `read`/`write` return `EINVAL`, `lseek` as `dma_buf_llseek` (`(0, SEEK_END)` size, `(0, SEEK_SET)` 0, else `EINVAL`, updating file position `*pos`), `MAP_SHARED` non-exec `mmap` of a mappable buffer at a page offset (`EACCES` for write on `O_RDONLY`; `on_noexec` in `syscall/mem.rs` also covers `DmaBuf`, `Render`, and `AlsaPcm` against `READ_IMPLIES_EXEC`), Linux `dma_buf_poll` readiness in `poll`/`epoll` (`POLLIN|POLLRDNORM` when no write fence is pending; `POLLOUT|POLLWRNORM` when neither write nor read fence is pending, waking waiters via `DmaBuf::wake_object` on fence import), `/proc/<pid>/fd` and maps name `/dmabuf:<name>`, `DMA_BUF_IOCTL_SYNC` (validation only: the mapping is coherent), `SET_NAME` (< 32 bytes), `EXPORT_SYNC_FILE` (reserves fd before `copy_result`; exports a dup of the pending write fence for `DMA_BUF_SYNC_READ`, or pending write then read fence for `WRITE`/`RW`, else an already-signaled pipe fence, as a CLOEXEC `GpuFence`) and `IMPORT_SYNC_FILE` (a `GpuFence` only; `READ` targets the read slot and `WRITE`/`RW` the write slot without letting signaled fences overwrite unsignaled ones). `SYNC_IOC_FILE_INFO` on a `GpuFence` (switch on) reports one `virtio_gpu` fence whose status is the fd's readability (retrying `poll` on `EINTR`): Mesa's `sync_valid_fd` checks every sync file it imports.
- Lifetimes: a GEM holds the context's `Resource` (released at `GEM_CLOSE` unless an `EXECBUFFER` still holds it), its mapping, and the `DmaBuf`; each dma-buf file and Wayland send holds the `DmaBuf`, so the host buffer outlives `GEM_CLOSE` while a file is open; a guest mapping holds only the memory.

### Opening, memfd, magic links, handles and char devices

- `openat2` rejects `O_CREAT|O_DIRECTORY` (`openat` skips `validate_create_flags` when `O_PATH` is set; `openat2` `>= 24` B zero-tail `open_how`, `RESOLVE_CACHED` rejects `O_CREAT|O_TRUNC|O_TMPFILE` -> `EAGAIN`). Both `openat` and `openat2` record read-only (`readable && !writable`) non-pseudo `FileKind::Regular` opens in `Task::last_ro_regular_fd` after `install_fd`. `open_path_with` uses single-walk `O_CREAT` fast path, checks `may_create_in_sticky` on existing targets, and defers `display_path` until success. `open_create_target` creates in mqueue/FUSE/store/overlay (`MAX_SYMLINKS = 40`). `open_tmpfile` supports store/tmpfs (`EOPNOTSUPP` on overlay/FUSE/pseudo post-perms). `memfd_create` enforces `PidNs::memfd_noexec_scope()`, `<= 249` B name (excl. NUL), `Store::create_memfd` (ephemeral inode, `Kernel::seals` cleaned on `evict_unlinked_tmpfs_for_released` / thread-exit/execve `evict_unlinked_tmpfs`).
- `reopen` (`OpenFd`) / `reopen_exe` (`OpenExe`) reopen `MessageQueue`, `Regular` (`clone_or_reopen`), `Pipe`, `FuseSnapshot`, `Host`, `HostOwned` (`dup_owned`); `OpenFd` memfd reopens clear `pseudo = false`. `open_store_with` checks `ELOOP`/`EISDIR`/`EROFS`/`NODEV`/`open_permission`/`bpf::check_device`/`O_NOATIME`/`O_DIRECT`/`ETXTBSY`/`break_leases`/CoW and dispatches `S_IFCHR` to `open_char_device`. `name_to_handle_at`/`open_by_handle_at` use 8 B store handles (unique 64-bit mount ID optional; init `CAP_DAC_READ_SEARCH`).
- `open_char_device` routes `5:0..2` (`ctty`/`ptmx`), `136:*` (`pts`), `226:128` (`Render`), `116:0/16/24/33` (`Alsa*`), `10:229` (`FuseDev`), `1:*` & `10:237` (`Device::from_rdev`). `RenderFile` runs Venus `open`/`create`/`import`/`submit` off-BKL via `cx.unlocked` and installs CLOEXEC `GpuFence` fds; `create` rounds a blob's size up to whole pages as Linux's `virtio_gpu_vram_create` does (the host blob, `RESOURCE_INFO`, dma-bufs and the mmap bound use the rounded size, which must fit a u32) and submits a `RESOURCE_CREATE_BLOB`'s command (a multiple of 4 bytes, at most `MAX_COMMAND`) on ring 0, without fence or buffers, before the create, as Linux's `virtio_gpu_resource_create_blob_ioctl` does. `AlsaPcmFile` (playback or capture by `Direction`) enforces `MAX_PLAYBACK_SUBSTREAMS = MAX_CAPTURE_SUBSTREAMS = 16`, asks `AudioBackend::capture_access` off-BKL before taking a capture slot (`EACCES` on Android without `RECORD_AUDIO`), serves capture through `READI_FRAMES`/`read(2)` (wrong direction `EINVAL`), `HwParams` refine/solve (6 formats, 1–2 ch, 8–192 kHz, 2–16 periods), mmap offset 0, off-BKL `AudioBackend` ops, and `mm::defer_audio_close` on `Drop`. `executing` scans `mm.exe`; `open_for_write` checks FUSE writable opens + non-pseudo writable files.

## Dependencies (inbound / outbound)

### Inbound

- `syscall/mod.rs`, `kernel/{fileio,process,ns,exec,vfs,mount,overlay,locks,pipe,hostmem,procfs,net,unix,poll,inotify,aio,loop,fuse,ipc,cred,signal,boot}`.

### Outbound

- `kernel/{fileio,vfs,inotify,overlay,locks,pipe,loop,fuse,cgroup,procfs,sysctl,sysfs,tty,ipc,poll,net,unix,mm,cred,pidns,signal}`, `appine_hal`.

## Invariants and gotchas

- `open_path_with` must perform no irreversible mutation before a fallible VFS walk that may return `FUSE_RETRY`.
- `OpenFile` pins overlay `Hold`s and lower/retired `File`s until `Drop`; `FdTable::pipe_epoch` bumps on every fast-fd install/replace/close; `sync_fast_flags` tracks `O_NONBLOCK`/`O_ASYNC`.
- `StoreOpen::Reopened` re-checks full open permissions; `/proc/<pid>/fd` memfd reopens clear `pseudo = false`.
- `gpu::ioctl` dispatches directly on `ioc_key(request)` (type and number, masking `_IOC_DIR`/`_IOC_SIZE`) and constructs `Arg::new(arg, request, cmd)` per arm, copying arguments by the caller's `_IOC_SIZE` and direction as `drm_ioctl` does (`Arg`: zero past a shorter struct, bytes past a longer one untouched). Handlers read and write their struct only through `Arg::{get, put}`, not `get`/`put` at its address.
- `RenderFile` and `AlsaPcmFile` run all host backend calls off-BKL (`cx.unlocked` / `defer_audio_close`); `SharedRing` uses atomic byte ops for shared guest/RT access. `Kernel::seals` clears only when `evict_unlinked_tmpfs_for_released` (or thread-exit/execve `evict_unlinked_tmpfs`) reclaims closed unmapped memfd inodes.

## Open questions

- Should `controlC0` expose capture controls (`Capture Volume` / `Capture Switch`, `Capture Channel Map`)? Capture currently has none; PulseAudio and PipeWire fall back to software volume (deferred with the first capture patch).
- Playback `readiness()` reports `0` in `PAUSED`, while Linux `snd_pcm_poll` reports `POLLOUT` when `avail >= avail_min` in `PAUSED` (capture follows Linux). Left unchanged.

- Should `O_TMPFILE` be supported on overlayfs and FUSE directories (`EOPNOTSUPP` after permission checks)?
