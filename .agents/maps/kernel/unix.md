# kernel/unix Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/unix.md` for the paired decision history.
>
> Verified: 2026-12-20 (full refresh: 4 research concerns, 15 claims independently verified — 14 confirmed, 1 partial patched, 0 refuted)
>
> Maintained: 2026-12-23 (targeted verification only since the full refresh; latest change: guest dma-bufs cross the display bridge as `HostFd::DmaBuf`)

## Responsibilities

`kernel/unix` implements in-process `AF_UNIX` IPC sockets (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`) and the host-bridged compositor transport:

- socketpair, abstract and filesystem path binding (`Name::Path(Ino)`, `Name::Abstract`), 20-bit wrapping autobinds, listen backlogs, stream/seqpacket connection handshake, unidirectional/retargetable datagram links, and half/full `shutdown`;
- Linux `skb->truesize` send-buffer accounting (`outq`, `sndbuf`, `(outq + 1) * 4 <= sndbuf`), chunked stream / atomic packet / datagram `holds_back` flow control, zero-copy iovec scattering (`scatter_partial`), reset-vs-EOF ordering, and deadline/signal-aware `block_on`;
- ancillary `SCM_RIGHTS` (`SCM_MAX_FD = 253`), `SCM_CREDENTIALS` (`Ucred` / `PeerPid`), and `SCM_PIDFD` transfer with fault-safe `PendingRights` fd reservation/installation, `SO_PASSCRED`/`SO_PASSPIDFD`/`SO_PEERCRED`/`SO_PEERPIDFD`/`SO_SNDBUF`/`SO_RCVLOWAT`/`SO_ERROR`, `SO_TIMESTAMP`/`SO_TIMESTAMPNS` (old and `_NEW`) receive timestamps, `FIONREAD`/`SIOCOUTQ`, poll/epoll readiness/arrivals, `/proc/net/unix` row formatting, and `unix_gc`-style `Rc` cycle collection;
- the host display bridge (`display.rs`, `Link::{HostListening, HostStream}`) backing `/run/appine/wayland-0`, guest<->host `HostFd::{Memfd, PinnedMemfd, Pipe, DmaBuf}` translation, `ShmGuard` / `with_shm_shrink_lock` truncation serialization, and non-blocking eventfd wait integration.

Root: `core/kernel/src/unix.rs`, `core/kernel/src/syscall/unix.rs`, `core/kernel/src/display.rs`, and `core/kernel/src/syscall/display_tests.rs`. If `kernel/unix` continues growing, `display.rs` + `Link::{HostListening, HostStream}` + the host-bridge helpers in `syscall/unix.rs` + `display_tests.rs` form a clean natural split seam (`kernel/display`).

Outside the module: `syscall::net` shared ABI framing, `MSG_MAX` slicing, `scatter_partial`, `epipe`, `SockOpts`, and `SO_PEERPIDFD` fd installation (`kernel/net`); `FdTable` / `FileKind::HostOwned` (`kernel/fd`); `Pipe::attach_external_source` (`kernel/pipe`); epoll/poll (`kernel/poll`); `pseudo::sockets` (`kernel/procfs`); `Vfs` socket node / bind-mount / tmpfs helpers (`kernel/vfs`); `appine-wayland` `DisplayBackend` / `DisplayConnection` and `ShmPool::access_mapped` (`core/wayland`).

## Key types

- `UnixSocket` (`unix.rs`) — socket state (`ty`, `addr: AddrRef`, `link: Link`, `rx: ChannelRef`, `peer_cred`, `rcvtimeo`, `sndtimeo`, `shut_wr`, `connections`, `embryo`, `net`, `opts: net::SockOpts`, `outq: Rc<SenderState>`, `uid`, `gid`).
- `Link` (`unix.rs`) — `None`, `Listening { backlog, pending, cred }`, `HostListening { backend, cred }`, `Stream { rx, tx, peer_addr }`, `HostStream { conn, peer_addr, shut_rd, shut_wr }`, `Dgram { tx, peer_addr }`.
- `SenderState` (`unix.rs`) — shared sender accounting object held on `UnixSocket::outq` and `Packet::outq` (`addr`, `stream`, `outq`, `sndbuf` init `CAPACITY = 212_992`, `taken` generation counter, `wake_object()`).
- `Channel` / `ChannelRef` (`unix.rs`) — one-way queue (`packets: VecDeque<Packet>`, `bytes`, `pass: Pass { cred, pidfd }`, `eof`, `closed`, `arrivals`, `taken`, `max_qlen`, `peer`, `established`, `reset`).
- `Packet` & `Received` (`unix.rs`) — queued message (`data`, `off`, `fds`, `cred: Ucred`, `from`, `outq`) calling `outq.uncharge()` before emptying `data`; decoded read result.
- `Names` & `Name` (`unix.rs`) — `BTreeMap<Name, Weak<RefCell<Socket>>>` (`Path(Ino)`, `Abstract(net_id, ty, bytes)`), 20-bit wrapping `next_auto` cursor, and `embryos: Vec<Weak<RefCell<Socket>>>`.
- `Ucred` / `PeerPid` (`unix.rs`) — kernel process identity (`tgid` + `Weak<RefCell<ThreadGroup>>` surviving PID reuse and valid for unreaped zombies) and uid/gid (`Ucred::UNSTAMPED` = `0 / u32::MAX`).
- `SendingRights` & `PendingRights` (`unix.rs`) — strong owners of in-flight / copyout-pending `FileRef`s tracked weakly on `Kernel::{unix_sending, unix_receiving}`; unreserve reserved `FdTable` slots and schedule `defer_collect()` on drop.
- `ShmGuard` / `HostFd` / `HostMessage` / `DisplayBackend` / `DisplayConnection` (`display.rs`) — `(st_dev, st_ino)` `SHM_PINS` registry (`SHM_PIN_ACTIVE` atomic fast path) guarding `RwLock<u64>` sizes; `HostFd::{Memfd, PinnedMemfd, Pipe, DmaBuf}` (`DmaBuf` carries the guest dma-buf's `Arc<DmaBuf>`, not a host fd); BKL-safe (`Send + Sync`, leaf-lock-only) backend/connection traits.
- `FileKind::HostOwned(OwnedFd)` (`fd.rs`) — guest file wrapping host fds received over `HostStream`.

## Public entry points

- **Socket syscalls (`syscall/unix.rs`, `syscall/net.rs`)**: `bind`, `listen`, `accept`, `connect`, `socketpair`, `send`, `send_dgram`, `recv`, `recv_into`, `shutdown`, `getname`, `setsockopt`, `getsockopt`, `peer_cred`, `find`.
- **Observers & lifecycle (`unix.rs`, `pseudo.rs`)**: `UnixSocket::{unread, outq, readiness, wake_objects, arrivals, receive_queue, host_listener, connect_host_stream}`, `proc_listing`, `inflight_files`, `try_inflight_files`, `inflight_sockets`, `defer_collect`, `take_deferred`, `collect_deferred`, `released`, `collect`, `is_unix_file`.
- **Display & SHM (`display.rs`, `syscall/unix.rs`)**: `pin_shm_file`, `with_shm_shrink_lock`, `ShmGuard::{refresh_size, tracked_size, read_if_at_least}`, `send_host_stream`, `recv_host_stream`, `block_host_stream`.

## Data flow / lifecycle

### Endpoints, bind, connect, shutdown, and Drop

- `socket`/`socketpair` accept `SOCK_STREAM`, `SOCK_DGRAM`, and `SOCK_SEQPACKET`, initializing `sndbuf = 212_992`. Filesystem `bind` checks parent `MAY_WRITE | MAY_EXEC`, creates `S_IFSOCK` (copying up overlay parents via `create_parent_at`), and inserts `Name::Path(ino)` (`EADDRINUSE` if `Names` holds it); abstract binds key on `(net_id, ty, bytes)`; autobinds scan `next_auto = (next_auto + 1) & 0xfffff` (`00001`..`fffff`). `HostListening` is inserted at boot in `Machine::start_with_devices` -> `Machine::start_kernel` and pinned on `Kernel::display_listener`.
- `listen` enforces `ty != SOCK_DGRAM`, `SOMAXCONN`, and switches `None` to `Listening` (preserving backlog/connections on re-listen).
- `connect`:
  - On `Link::HostListening`: drops the target `Socket` borrow *before* calling `DisplayBackend::accept(uid, gid, tgid)`, then sets client `Link::HostStream` with `INIT` `peer_cred`. (`accept()` on `HostListening` returns `EINVAL`; `SO_ACCEPTCONN` returns `1`.)
  - On in-process `Listening`: nonblocking/full-backlog (`pending.len() > backlog`, ignoring `SOCK_NONBLOCK` during check) waits via `block(cx, nonblock, deadline, &queue)` with all socket/channel borrows dropped before `Cx::wait_objects`; inserts an embryo pair (`embryo = true`, `state = 2`, queued in `k.unix.embryos`), sets `Established` stream endpoints on `accept`, and records `peer_cred` on both sides (`SO_PEERCRED` reflects listener/accepted creds).
  - On `SOCK_DGRAM`: `AF_UNSPEC` disconnects (`set_dgram_link(None)`); connected peers retarget `Link::Dgram { tx, peer_addr }` (`rx.established = true`, `rx.peer` weakly linked for `holds_back` exemption).
- `shutdown` handles `SHUT_RD` (`rx.eof = true`), `SHUT_WR` (`shut_wr = true`, marking peer `rx.eof` on `Stream`, or forwarding `conn.shutdown_dir` on `HostStream`). `UnixSocket::Drop` directly invokes `self.wake()` (because `OpenFile::drop` skips `wake::of(s)` for `Socket::Unix`), clears `established`/`eof`/`closed`, calls `discard()` on `Stream::rx` or `self.rx` (or `conn.close()` on `HostStream`), drops all channel borrows, and triggers `defer_collect()` if `had_fds || had_pending`.

### Truesize, send, receive, and waits

- **Truesize & flow control (`unix.rs`)**:
  - `linear_truesize(head_len) = 256 + (head_len.saturating_add(320)).next_power_of_two()` (`0 B -> 768 B`; `SKB_MAX_LINEAR_DGRAM = 16_064`). Above `16_064`, `packet_truesize` appends 4 KiB paged tail chunks; `stream_truesize` spills pages first (`len.saturating_sub(3776).next_multiple_of(4096)`).
  - `SenderState::has_room()` checks `outq < sndbuf` *before* `charge(len)`, so one final packet/chunk can overshoot `sndbuf`. `SenderState::writable()` requires `(outq + 1) * 4 <= sndbuf`. Stream partial reads decrement `Channel::bytes` (`FIONREAD`) while preserving `outq` until `Packet::drop`; `Channel::read_packet` calls `p.uncharge()` *before* `mem::take(&mut p.data)`.
  - `notify_write_space()` runs on `uncharge()` and `set_sndbuf()` growth, wrapping-incrementing `SenderState::taken` iff `writable()` and requesting wake on `outq.wake_object()`.
- **Send admission (`syscall/unix.rs`)**:
  - `SOCK_STREAM` chunks payloads at `stream_chunk_limit(sndbuf) = (sndbuf >> 1).saturating_sub(64).clamp(1, 36_544)`, attaches `files.take()` to the first chunk, returns partial progress on EOF, or raises `epipe(cx, flags)` (`SIGPIPE` unless `MSG_NOSIGNAL`). `net::rw` slices writes at `MSG_MAX = 1 MiB`, forcing `MSG_NOSIGNAL` after the first slice.
  - `SOCK_SEQPACKET` checks `c.eof || c.closed` *before* `dgram_max_len(sndbuf)` (`sndbuf - 32`), returning `EPIPE` without `SIGPIPE`.
  - `SOCK_DGRAM` rejects `shut_wr` (`EPIPE` without `SIGPIPE`), checks `may_receive_from` (`EPERM`) and `dgram_max_len` (`EMSGSIZE`), and blocks when `!outq.has_room() || c.holds_back(&own_rx)` (`packets.len() > max_qlen` while peer is not connected back to `own_rx`).
- **Receive & waits (`syscall/unix.rs`, `unix.rs`)**:
  - `net::rw` short-circuits zero-length `read`/`readv` before `recv_into`. `recvfrom`/`recvmsg` cap reads at `MSG_MAX = 1 MiB` and return `message.len` when input `MSG_TRUNC` is set.
  - `recv_stream` respects `SO_RCVLOWAT` (`rcvlowat().min(max)`), `MSG_WAITALL`, `MSG_PEEK`, and credential boundary latching (`checked_cred` stops coalescing on `cred` mismatch). `Channel::read_stream_to` scatters `&p.data[p.off..]` via `net::scatter_partial` under `rx.borrow_mut()`: a fault at `len == 0` drops the borrow and returns `Err` (safe for `FUSE_RETRY`) without popping/detaching `fds`; a zero-byte fault on a later packet stops consuming before detaching that packet's `fds`, while a mid-packet partial copy (`Ok(done > 0)`) consumes `done` bytes and detaches `p.fds` before stopping (`!peek`); `peek` keeps scanning `fds` across previewed bytes. On empty progress, preserves `reset` across partial data before `take_reset()` -> `ECONNRESET` or `eof` -> `0`.
  - `recv_packet` (`SOCK_DGRAM` / `SOCK_SEQPACKET`) ignores `SO_RCVLOWAT`/`MSG_WAITALL`, calls `c.take_reset()` before checking `packets.front()`, scatters via `net::scatter` (keeping the packet on `MSG_PEEK` or `FUSE_RETRY`, discarding on other faults), sets `MSG_TRUNC` if `n < r.len`, and handles 0-byte records. With the receiver's `Channel::tstamp.on` it stamps a front packet that has no `Packet::time` yet (queued before the option was set) before reading it, so a peek and the following read report the same time.
  - `block_on` computes `deadline` once, checks `nonblock || now >= deadline` (`EAGAIN`), maps `cx.interrupted()` to `EINTR` (with deadline) or `ERESTARTSYS`, and waits via `Cx::wait_objects`.

### Ancillary rights, display bridge, and `ShmGuard`

- **Ancillary send/receive (`syscall/unix.rs`, `syscall/net.rs`, `kernel.rs`, `fd.rs`)**:
  - `rights` walks 8-byte aligned `cmsghdr` entries, caps `SCM_RIGHTS` at `SCM_MAX_FD = 253` (`EINVAL`), and validates 28-byte `SCM_CREDENTIALS` via `check_creds` (`CAP_SYS_ADMIN` / `CAP_SETUID` / `CAP_SETGID` / caller identity). `SendingRights` pins in-transit files and `Kernel::unix_inflight` tracks queued channels.
  - `SOCK_DGRAM` and `SOCK_SEQPACKET` sends set `Packet::time` (`CLOCK_REALTIME` via `appine_hal::clock_gettime`) when the receiving `Channel::tstamp.on`, as `unix_dgram_sendmsg` calls `__net_timestamp`; stream sends never stamp.
  - `deliver` encodes the `Tstamp::cmsg` timestamp first when the reader passes its `Tstamp` (only `recv_packet` does; stream and `HostStream` reads pass `Tstamp::default()`), then `SCM_CREDENTIALS`, then `SCM_RIGHTS` (`PendingRights` reserving lowest free fds via `Cx::reserve_fd` / `FdTable::grow_for` checking `nr_open` only on expansion, calling `unix::released` on `MSG_CTRUNC` overflow), then `SCM_PIDFD` (valid for zombies via `PeerPid::file`, `always_cloexec = true`). `net::recvmsg` invokes `PendingRights::install` only after `msg_control` copyout succeeds; dropping `PendingRights` on fault/`FUSE_RETRY` unreserves slots and triggers `defer_collect()`.
- **Display bridge (`display.rs`, `syscall/unix.rs`, `pipe.rs`, `poll.rs`)**:
  - `send_host_stream` (`translate_host_fds`) rejects `O_PATH` (`EBADF`), dups `FileKind::Regular` -> `HostFd::PinnedMemfd` and regular `HostOwned` -> `HostFd::Memfd`, pairs writable `FileKind::Pipe` with a non-blocking host pipe attached via `Pipe::attach_external_source` only once `conn.send` drains `host_fds`, passes `FileKind::DmaBuf` as `HostFd::DmaBuf` (the same `Arc`; such files exist only with the GPU's dma-buf switch `debug.appine.venus.dmabuf` on, default off, read when Appine starts a machine), and retries on `EAGAIN` without re-duplicating fds. `recv_host_stream` rejects `MSG_PEEK` (`EOPNOTSUPP`) and wraps received `HostFd`s in `FileKind::HostOwned`, except `HostFd::DmaBuf`, which becomes an `O_RDONLY` `FileKind::DmaBuf` of the same buffer.
  - `block_host_stream` and `poll::Waits` drain `conn.wake_raw_fd()` via `conn.drain_wake()` *before* re-checking `conn.readiness()` prior to sleeping. `UnixSocket::arrivals` delegates to `conn.wake_gen()`; `Machine::kill_all` calls `display.shutdown()` outside the BKL.
  - `pin_shm_file` deduplicates `(st_dev, st_ino)` in `SHM_PINS`; `with_shm_shrink_lock` (called from `truncate_regular`, `Store::truncate`, and `Machine::truncate_host_object`) fast-paths on `SHM_PIN_ACTIVE == 0`, else holds `ShmGuard` write lock across host `set_len` to protect `appine-wayland` `MAP_SHARED` reads.

### Socket options, ioctls, readiness, `/proc/net/unix`, and `unix_gc`

- `unix::setsockopt` stores `SO_PASSCRED` / `SO_PASSPIDFD` directly on `receive_queue().pass` (bypassing `SockOpts::passpidfd`), `SO_RCVTIMEO`/`SO_SNDTIMEO`, the four `SO_TIMESTAMP*` names on `receive_queue().tstamp` (`Tstamp::set` follows `__sock_set_timestamps`: turning one on sets `ns`/`new` from its name, turning any off clears `on` and `ns`; `EINVAL` under 4 bytes), requires `>= 4` bytes before `ENOPROTOOPT` on read-only names (`SO_SNDLOWAT | SO_ACCEPTCONN | SO_PEERCRED | SO_PEERPIDFD`), and delegates `SO_SNDBUF` (cap `212_992` before doubling, floor `4_608`), `SO_SNDBUFFORCE` (init-ns `CAP_NET_ADMIN`, max `2 * (i32::MAX / 2)`), and `SO_RCVLOWAT` (`< 0 -> i32::MAX`, min `1`) to `SockOpts`, propagating `outq.set_sndbuf`.
- `net::getsockopt` intercepts `SO_PEERPIDFD` via `unix::peer_cred(u).ok_or(ENODATA)?.pid.file(cx.kr())?`; `unix::getsockopt` reports `SO_TYPE`/`SO_PROTOCOL`/`SO_DOMAIN`, `SO_ERROR` (`take_reset()` once), `SO_ACCEPTCONN`, `SO_PEERCRED` (`[0; 4]` + `[0xff; 8]` if `None`), the `SO_TIMESTAMP*` flags (`Tstamp::get`, Linux's `sk_getsockopt` formulas), or `SockOpts`.
- `FIONREAD` reads `UnixSocket::unread()` (`EINVAL` on listeners, `rx.bytes` on `Stream`, `conn.unread()` on `HostStream`, front packet length on `Dgram`/`None`); `SIOCOUTQ` reads `outq.outq.get()`. `readiness` combines `rx.readiness(...)`, `outq.writable()`, `!c.holds_back(&own_rx)`, `HostStream` `conn.readiness()` + `shut_rd`/`shut_wr`, or `POLLOUT | POLLWRNORM | POLLHUP` on unconnected stream/seqpacket. `Channel::taken` increments only when `max_qlen.is_some()` on dequeue or non-empty `purge()`.
- `collect_inflight` / `inflight_sockets` gather live queued fds and `k.unix.embryos`; `pseudo::sockets` adds `k.display_listener`; `proc_listing` formats `RefCount = 00000002`, `state = 2` (`embryo`, `ino = 0`), `flags = 0x10000`/`state = 1` (listeners), `state = 3` (streams/established dgrams), and `@` with interior NULs replaced by `@`.
- `collect(k)` loops `collect_once(k)` while garbage was freed, `take_deferred()` flipped true, and `!k.unix_inflight.is_empty()`: `collect_once` prunes `unix_inflight`, selects `UnixSocket` candidates where `Rc::strong_count(f) == n + 1`, subtracts intra-candidate edges across `inboxes(u)`, marks reachability from `remaining > 0`, empties unreachable `inboxes` into `garbage`, and drops `inflight` *before* dropping `garbage`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/net` (socket syscall dispatch, `MSG_MAX` / `scatter_partial` / `put_cmsg` / `epipe`, `SockOpts`, `SO_PEERPIDFD`), `kernel/fileio` (`read`/`write`/`splice_read` on `SOCK_STREAM`, `truncate_regular`, `HostOwned` ops), `kernel/poll` (`readiness`, `wake_objects`, `arrivals`, `HostStream` / `HostOwned` / external pipe waits), `kernel/procfs` (`/proc/net/unix`, `pseudo::sockets`), `kernel/fd` (`OpenFile::drop`, `HostOwned`), `kernel/process` (`task::exit` cleanup, `run_post_syscall_sweeps`), `kernel/vfs` / `kernel/boot` (`Store::truncate`, `truncate_host_object`, `start_kernel`, `kill_all`), `core/wayland` (`DisplayBackend`, `DisplayConnection`, `ShmGuard`).

### Outbound

- `appine_hal` (host fds, pipes, `fstat`), `kernel/net` (`SockOpts`), `kernel/pipe` (`Pipe::attach_external_source`), `kernel/vfs` (`Vfs`, `create_parent_at`, `tmpfs_*`), `kernel/inotify` (`created_events`), `kernel/fd` (`FdTable::{reserve, fill, unreserve}`), `kernel/cred` / `kernel/pidns` / `kernel/process` (`Cred`, `PidNs`, `Cx::wait_objects`), `kernel/syscall` (`tl_sweep::UNIX_DEFERRED`).

## Invariants and gotchas

- All `Socket`/`Channel` borrows (`rx.borrow_mut()`, `target.borrow_mut()`) must drop before `block_on`, `DisplayBackend::accept`, or returning `FUSE_RETRY`; `collect_once` must drop `inflight` before `garbage` so cascading drops can re-borrow channels.
- `OpenFile::drop` skips `wake::of(s)` for `Socket::Unix`; `UnixSocket::Drop` wakes its own objects directly and calls `defer_collect()` after releasing channel borrows. `HostStream` / `poll` must call `conn.drain_wake()` *before* `conn.readiness()` prior to polling `wake_raw_fd()`.
- `DisplayBackend` / `DisplayConnection` are called under the BKL and must use only leaf locks; `SenderState::has_room()` tests `< sndbuf` before charging `truesize`.
- `FdTable::grow_for` enforces `nr_open` only when expanding `capacity`; `PendingRights` keeps reservations across `FUSE_RETRY` and uses `Rc::into_inner` assuming no held snapshot `Rc`s outlive BKL calls.
- `Channel::tstamp` is kept apart from `Pass` on purpose: accept copies `Pass` from the listener (Linux's `sk_scm_recv_flags`) but not the timestamp flags, while `connect_stream` carries the connecting socket's `tstamp` into its new receive channel. Every `Packet` / `Received` literal (including tests in `kernel.rs` and `pseudo.rs`) must set `time`.
- Natural split seam: `display.rs` + `Link::{HostListening, HostStream}` + the host-bridge helpers in `syscall/unix.rs` + `display_tests.rs` can move cleanly into `kernel/display` if `kernel/unix` keeps growing.

## Confirmed bugs / technical debt

- **`recv_host_stream` message loss (`syscall/unix.rs`)**: Dequeues `HostMessage` from `conn.recv()` before `scatter_partial`, permanently dropping `msg.data` and `msg.fds` on `FUSE_RETRY` or `EFAULT` and discarding unread tails on partial copy; `max_fds` also ignores `SCM_CREDENTIALS` / `SCM_PIDFD` control overhead (`MSG_CTRUNC`).
- **`send_dgram` wait-loop staleness (`syscall/unix.rs`)**: `shut_wr`, `may_receive_from`, and the target `rx` are checked only before the `block_on` wait loop, not re-checked after waking.
- **`HostStream` send/sockopt/readiness gaps (`syscall/unix.rs`, `unix.rs`)**: `send_host_stream` drops `files` on `EOPNOTSUPP` without `defer_collect()`; `SO_ERROR` on `HostStream` reads unused `self.rx`; `shut_wr` alone does not mask `POLLOUT` on `HostStream::readiness()`.
- **`UnixSocket::Drop` / `SIOCOUTQ` minor divergences**: `Drop` leaves `peer.rx.established = true` on unidirectional `Link::Dgram` peers (`/proc/net/unix`); `SIOCOUTQ`/`FIONREAD` cast `as i32`, which can wrap if `SO_SNDBUFFORCE` near `i32::MAX` lets `outq` exceed `i32::MAX`.
- **`unix::bind_addr` overlay tmpfs accounting**: Calls `create_parent_at` then whiteout-unaware `tmpfs_reserve`/`tmpfs_created` (`+1` inode check/charge when replacing an overlay whiteout).

## Open questions

None.
