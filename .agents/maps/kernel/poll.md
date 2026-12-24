# kernel/poll Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/poll.md` for the paired decision history (timerfd's decisions from before it moved here are D23 and the timerfd halves of D16 and D41 in `.agents/decisions/kernel/vfs.md`).
>
> Verified: 2026-12-16 (full mapping, 12 claims independently verified; 8 confirmed, 4 partial patched, 1 confirmed bug)
>
> Maintained: 2026-12-24 (targeted verification only since the full mapping; latest change: added Linux `dma_buf_poll` readiness, dynamic epoll tracking, and `Waits::owned_host` fence lifetime handling for `FileKind::DmaBuf`)

## Responsibilities

Implements I/O multiplexing in the kernel: shared readiness/arrival generation (`readiness`, `arrivals`, `wake_objects`, `poll_once`, `poll_now`), `ppoll` and `pselect6`, `epoll` (`epoll_create1`, `epoll_ctl`, `epoll_pwait`, `epoll_pwait2`, `EPIOCGPARAMS`/`EPIOCSPARAMS`, `EPOLLET`, nesting `<= 4`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`, `EpollWatches`, `HostEpoll`, `HostEdges`), `eventfd2` (`EventFd`/`EventFdIds`), `timerfd` (`timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `TimerFd`), and signal-driven I/O (`O_ASYNC`, `F_SETOWN*`, `F_SETSIG`, `check_fasync`, `send_to_owner`). Root: `core/kernel/src/syscall/poll.rs`, `core/kernel/src/syscall/timerfd.rs`, `EventFd`/`EventFdIds`/`TimerFd`/`HostEdges` + `OpenFile` poll fields in `fd.rs`, and poll hooks in `syscall/{mod,fast,fs}.rs`.

## Key types

- `Waits` (`syscall/poll.rs`) — blocking wait collector: host fds, `owned_host` (`Vec<(OwnedFd, i16)>` keeping cloned `DmaBuf` fence fds alive across `Waits::wait`), `wake::Object`s, tracked `Epoll` `waiters`, pidfd/signalfd channel flags, earliest `TimerFd` deadline, `edge`/`files` flags, `GatedFile`s for `EPOLLEXCLUSIVE`, `already_ready`.
- `Interest` / `WatchMode` — watched epoll entry (weak `OpenFile`, `file_ptr`, events, data, `armed`, `ET` snapshots `seen`/`drained`/`arrivals`, `origin`/`share`, `fdinfo_id`, `exclusive_order`, slot `epoch`, `in_ready`, `WatchMode::{WakeObjects, HostEpoll, Dynamic}`, `cached_host`).
- `Epoll` / `EpollParams` / `EpollWatches` / `HostPollBatch` — slab of `Interest` slots (`ready_queue`, `dynamic`, lazy `appine_hal::HostEpoll`, `cursor`, `base`, weak `parents`, 8 B busy-poll `EpollParams`, `waiters`), kernel-global subscription maps (`by_object`, `exclusive_objects`, `by_file`, `et_pipes` + 64-bit Bloom `watch_mask` synced to `pipe_watch_cache`), and LT host-fd scan batcher.
- `OpenFile` poll fields / `HostEdges` (`fd.rs`) — `drained: [u64; 2]`, `reads`, `exclusive_claim`, `owner`/`owner_ids`/`sig`, and private edge-triggered `appine_hal::Edges` counter.
- `ExGate` / `GateWaiter` — per-file queue of sleeping `EPOLLEXCLUSIVE` waiters ordered by `exclusive_order`.
- `Fasync` — `O_ASYNC` subscription in `Kernel::fasync` (weak file, fd, `last` mask, `drained`/`reads`/`arrivals`).
- `EventFd` / `EventFdIds` / `TimerFd` (`fd.rs`) — counter/semaphore + `writes`/`reads` generations + lowest-free `id` released on drop; timerfd clock, `Expiry`, `cancel` state, interval, expirations, `fired`.

## Public entry points

- Syscalls (`syscall/mod.rs`): `ppoll` (73), `pselect6` (72), `epoll_create1` (20), `epoll_ctl` (21), `epoll_pwait` (22), `epoll_pwait2` (441), `eventfd2` (19), `timerfd_create` (85), `timerfd_settime` (86), `timerfd_gettime` (87).
- BKL-free fast path (`syscall/fast.rs`): `Fast::ppoll`.
- File dispatch (`syscall/fs.rs`): `IoPath::EventFd`, `IoPath::TimerFd`, `poll::ioctl` (`EPIOCGPARAMS`/`EPIOCSPARAMS`), `poll::register_fasync`.
- Kernel hooks: `poll::drained`, `poll::arrived`, `check_fasync` & `check_exclusive` (timer thread), `send_to_owner` (`lease.rs`), `poll_once`/`wait_aio_polls`/`watch_aio_poll`/`set_temp_mask`/`restore_mask` (`aio.rs`), `Epoll::fdinfo`/`TimerFd::fdinfo` (`pseudo.rs`), `Epoll::target` (`kcmp`), `EpollWatches::notify_objects`.

## Data flow / lifecycle

### Readiness and unified waiting

- `readiness(file)` returns `(known_bits, Option<host_fd>)`: `Host`/`HostOwned`/`GpuFence` return `(0, raw_fd)`; `DmaBuf` implements Linux `dma_buf_poll` (`POLLIN|POLLRDNORM` when no write fence is pending; `POLLOUT|POLLWRNORM` when neither write nor read fence is pending); `Socket` delegates to `net::readiness`; `Pipe` probes `external_sources` and debug-asserts `Pipe::fast_readiness` agreement; `EventFd` emits `POLLIN`/`POLLOUT`; `TimerFd` updates expirations and emits `POLLIN`; `SignalFd` emits `POLLIN`; `Epoll` checks `ready(depth + 1, 1)` (`<= 4`); `Pidfd` reads `poll_state()`; `Alsa*` delegate; `Path` emits `POLLNVAL`; `Pty`/`Inotify`/`MessageQueue`/`SeccompNotify`/`FuseDev` have dedicated arms; `Proc { event }` emits change bits (`mounts` change state cleared by `took_change`, kernfs `ProcEvent` cleared on offset-0 read); `Kmsg` checks unread log; others emit `POLLIN|POLLOUT|POLLRDNORM|POLLWRNORM`.
- `wait_ready` collects host fds into a heap `Vec` for `poll_host_batch` (`SMALL_POLL = 8` sizes stack arrays for per-item `hosts`/`ready` metadata, per-fd fallback on batch error) and constructs `Waits`: tracked `Epoll`s attach O(1 + `#dynamic`) (`ep.waiters`, `ep.host_epoll`, `wake_tracked_count`, `ep.dynamic`); `DmaBuf` registers `DmaBuf::wake_object` and clones any pending blocking fence into `Waits::owned_host` (merged into `host` only inside `Waits::wait`, while `watch_aio_poll` uses a 5 ms timer fallback so no closed raw fd can leak); `AlsaPcm` / AF_UNIX `HostStream` drain their `wake_fd` and recheck readiness; `Pipe` read ends register `external_wait_fds()`; `Waits::wait` joins `ep.waiters`, `Kernel::edge_waiters`, and `ExGate`, waiting via `cx.wait_objects` up to `min(deadline, self.timer)`.

### `ppoll` and `pselect6`

- `ppoll` validates `nfds <= RLIMIT_NOFILE.0`, reads timespec/sigmask (`8` B), runs `wait_ready`, keeps temp sigmask until signal delivery on `EINTR`/`ERESTARTNOHAND`, writes back nonzero remaining timeout (`ERESTARTNOHAND -> EINTR` on fault), and writes `revents`. `Fast::ppoll` runs unlocked when `sigmask == 0`, `nfds <= 64`, `nfds <= nofile_soft`, matching `fast_epoch`/`fd_epoch`, finite timeout `sec <= 1_000_000_000 && nsec < 1_000_000_000`, all fds `FastInetFd` (`poll_allowed()`) or `FastPipeFd` (`fast_readiness`), and either `n > 0` (`nfds > 0`) or zero timeout (checking `cpu.translate(..., WRITE)` for nonzero timeout pointers).
- `pselect6` clamps `nfds` to `FdTable::capacity()`, checks `POLL{IN,OUT,EX}_SET` (`EBADF` on closed fd), masks unrequested `HUP`/`ERR`, and skips host poll on already-`HUP`/`ERR` host fds.

### Epoll, eventfd2, timerfd and O_ASYNC

- `epoll_create1` allows `O_CLOEXEC`; `epoll_ctl` rejects `O_PATH` (`EBADF`), non-pollables (`Regular`, `FsContext`, `FuseSnapshot`, `Directory`, `Device::{Null,Zero,Full,Loop,LoopControl}`, `S_IFREG HostOwned`, non-pollable `Proc` -> `EPERM`), cycles/depth > `MAX_NESTS = 4` (`ELOOP`), and calls `FastInet::mark_epoll()` when adding `Socket::Inet`. Prunes dead `(fd, file_ptr)` slots and updates `EpollWatches`/`HostEpoll`/`parents`; `FileKind::DmaBuf` uses `WatchMode::Dynamic` (`is_dynamic_interest`), `DmaBuf::wake_object`, and `DmaBuf::arrivals` (`[write_gen, write_gen + read_gen]`) for `EPOLLET`. `ready_tracked` drains `host_epoll`, processes `ready_queue` (re-queuing until `reported` for `EFAULT` safety and RR fairness), demotes sockets/pipes gaining `udp_tap`/`external_sources`, and scans `dynamic`. `reported` advances ONESHOT/ET/`exclusive_claim`/`took_change` only after copying each 16 B `epoll_event`. `ExGate` serializes `EPOLLEXCLUSIVE` waiters by `exclusive_order`.
- `eventfd2` (`EFD_SEMAPHORE|O_CLOEXEC|O_NONBLOCK`) allocates lowest-free `id` (`ENOSPC` on `i32::MAX`); reads need `>= 8` B, writes `== 8` B and `!= u64::MAX` (`EINVAL`); AIO `resfd` increments up to `u64::MAX - 1`.
- `timerfd` checks init-ns `CAP_WAKE_ALARM` for alarm clocks, handles `TFD_TIMER_ABSTIME|CANCEL_ON_SET` (`ECANCELED` once on wall-clock jump), advances periodic intervals in `update()`.
- `register_fasync` supports `Pipe`/`Socket`/`Pty`/`Inotify`/`Host`/`HostOwned`; `check_fasync` tracks `drained`/`reads`/`arrivals` and sends default `SIGIO` (`SI_KERNEL`) when `sig == 0` or `sig` with `InfoFields::Poll` when `F_SETSIG` set `sig != 0` (falling back to `SIGIO`/`SI_KERNEL` on `RLIMIT_SIGPENDING`) via `send_to_owner`.

## Dependencies (inbound / outbound)

### Inbound

- `syscall/mod.rs`, `kernel/process` (`Fast::ppoll`, `Kernel` poll/watch/eventfd fields), `kernel/time` (`check_fasync`, `check_exclusive`), `kernel/files` (`fcntl`/`ioctl`/read/write, `OpenFile`), `kernel/pipe` (`arrived`, `fast_readiness`), `kernel/aio`, `kernel/locks` (`send_to_owner`), `kernel/procfs` (`fdinfo`, `EventFd::id`, `kcmp`).

### Outbound

- `kernel/{net,unix,tty,inotify,signal,ipc,cred,fuse,files,vfs,procfs,sysfs,cgroup,time,process}`, `appine_hal` (`poll`, `HostEpoll`, `Edges`, `fstat`).

## Invariants and gotchas

- `readiness` can mutate state (`TimerFd::update`, `Klog::size_unread`, `net::readiness` `udp_tap` drain, `Pipe::probe_external`); scans preserve guest bits alongside host poll results.
- `Interest::new` calls `FastInet::mark_epoll()` so epoll-watched TCP sockets exit `Fast::recvfrom` and call `poll::drained`.
- `Epoll::untrack_slot` checks `file_alive` so dead-slot pruning never removes a reused host fd from `HostEpoll`.
- `epoll_pwait` copies each event to user memory before `Epoll::reported` consumes ET/ONESHOT/claim/change bits.

## Confirmed bugs / technical debt

- Zero-length `write` to an `EventFd` returns `Ok(0)` in `write_file_inner` (`syscall/fs.rs`) without calling `eventfd_write`, whereas Linux returns `EINVAL`.

## Open questions

None.
