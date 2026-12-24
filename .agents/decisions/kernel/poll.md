# I/O multiplexing (kernel/poll) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/poll"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D6 were seeded by hand from the retired design doc
> §10 and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite
> commits.
>
> timerfd decisions made before timerfd moved from kernel/vfs to kernel/poll keep their `kernel/vfs` tags and live in `.agents/decisions/kernel/vfs.md`: D23 and the timerfd halves of D16 and D41.

## Active

### D1: Guest epoll maintains ready interests with a dynamic scan fallback

- **What**: Use the kernel wait for guest and host readiness, with wake subscriptions and lazy host epoll for tracked interests, a dynamic scan fallback and copyout before reporting an event as consumed.
- **Why**: Scanning every interest raised steady-state wait cost and lost events on copy faults.
- **Tradeoffs**: Registration maintains a slab, subscriptions and weak parent links.
- **Watch out**: Preserve registration masks, report order, nested depth limits and the wake fd, and guard host-fd reuse and shared edges observed by sibling epolls.
- **Source**: design review 2026-10-24 (§10), round 06 (`06-m4`); 5b5ee4b6, 123ddb76, 15347732, 11ed4400

### D2: `EPOLLET` fires on every new arrival, as Linux's wait-queue wakeups do
- **What**: Per-direction data generations (bumped at each event) and drain counts decide when an edge-triggered interest reports again; host sockets get a private edge-triggered host epoll so each host arrival counts.
- **Why**: tokio/mio's waker never reads its eventfd and relies on each write re-reporting; the earlier "not ready → ready" approximation lost the second wakeup and `uv pip install --offline` hung forever (eventfd, pipes, AF_UNIX and TCP all behaved that way on Linux).
- **Tradeoffs**: Every readiness source must maintain generation counters and drains must be detected from syscall results.
- **Watch out**: Leave reported-and-still-ready bits out of waits, or the host poll returns at once and busy-loops.
- **Source**: round 42 (`42-epoll-edges`)

### D3: Nested epolls re-report when inner interests see new events
- **What**: An inner epoll's generation is the sum of its interests' event counts, and an outer edge-triggered interest fires again when it grows.
- **Why**: Linux's `ep_poll_callback` wakes the outer epoll on every inner wakeup, even when the interest is already on the ready list; Appine reported only the first event.
- **Tradeoffs**: Generations only grow; removed interests' shares are kept in a base.
- **Watch out**: Edge-watching an inner epoll must propagate host edge tracking inward.
- **Source**: round 47 (`47-nested-epoll`)

### D4: `EPOLLEXCLUSIVE` reports and wakes only one waiter
- **What**: Each edge is claimed by one epoll, and exclusive waiters sleep on a per-file gate watched by the timer thread, which wakes only the first and also waits until the earliest deadline of the gated timerfds. Exclusive gates select waiters by monotonic registration order.
- **Why**: Several processes waiting on one listening socket were all woken (host poll for TCP, the file-class broadcast for AF_UNIX); Linux wakes only one exclusive waiter.
- **Tradeoffs**: Wakeups go through the timer thread, which then follows every kernel change while gates exist.
- **Watch out**: Gated waiters must still see deadlines and edges of every kind of file.
- **Source**: rounds 42 (`42-epoll-edges`), 48 (`48-exclusive-wakeup`); f5c09f7, 11ed4400, 123ddb76

### D5: Waiters are woken only by changes to the objects they wait on
- **What**: Readiness sources wake their own objects (and the lock channel for locks); poll/epoll waiters register exactly the objects of their files.
- **Why**: Any pipe, socket, eventfd or PTY operation woke every thread parked in poll/epoll (8 idle processes woke 520,000 times; socketpair round trips went from 30 to 56 µs), hurting Go's netpoller, libuv, asyncio and Java NIO.
- **Tradeoffs**: Every module must name precise wake objects.
- **Watch out**: A missing wake request becomes a hang, not just a slowdown.
- **Source**: rounds 49 (`49-targeted-wakeups`), 53 (`53-locks-host-sockets`), 54 (`54-mqueue-fasync`)

### D6: Signal-driven I/O is checked by the timer thread with the same counters
- **What**: `O_ASYNC` files are checked by the timer thread, which sends `SIGIO` or the `F_SETSIG` signal (with band and fd) to the owner when new events appear, using the edge-triggering counters.
- **Why**: `O_ASYNC`, `F_SETOWN*` and `F_SETSIG` used to be recorded only; the timer thread already wakes on kernel changes and polls host sockets.
- **Tradeoffs**: Delivery waits for the timer thread to run.
- **Watch out**: Re-notify when more data arrives on an already-readable file, as Linux does.
- **Source**: rounds 19 (`19-deferred`), 54 (`54-mqueue-fasync`)

### D7: I/O multiplexing is a module of its own, with timerfd
- **What**: kernel/poll covers `syscall/poll.rs` and `syscall/timerfd.rs`: the readiness model, ppoll and pselect6, epoll, eventfd2, timerfd and signal-driven I/O. Poll-related descriptor creation uses the caller's bounded installer.
- **Why**: The retired design doc's multiplexing section described EPOLLET, nesting and exclusive wakeups but not the readiness contract, select semantics or signal-driven I/O permissions, and timerfd, which left kernel/vfs with inotify, AIO and loop devices, is an anonymous readiness file like eventfd.
- **Tradeoffs**: The readiness sources stay in their own modules and are only described here as a contract, and timerfd's clocks, Expiry and worker belong to kernel/time, BKL and generic waits to kernel/process, and ProcEvent producers span kernel/procfs and kernel/cgroup.
- **Watch out**: One confirmed source bug remains tracked in the refreshed `kernel/poll.md` map (zero-length `write` to an `EventFd` returns `Ok(0)` in `write_file_inner` instead of `EINVAL`).
- **Source**: c3df5d3, cc160c1 (bug list since updated by 09188ec, 4e64e74, ce8a9ce, f6a82cc and 5d7b936, and shortened by D4); cf029f9a; 8a17e4a9; d053be24; 39e55b4b, 576501d3; f4140be4

### D8: select waits only for what its sets ask and clamps nfds to Linux's table size
- **What**: nfds is clamped to the allocated fd-table capacity, bits above it are neither read nor written back, only events in an fd's masks end the wait, and all three masks include `POLLNVAL` as native select does. Clamp nfds to allocated table capacity before reading any fd set.
- **Why**: select ended its wait on events it then did not report, and refused nfds values Linux accepts.
- **Tradeoffs**: Closing a high descriptor retains the parent table capacity while a copied table can shrink to fit surviving slots.
- **Watch out**: A hung-up host socket in the except set is no longer polled, so a later event on it is noticed only on another wakeup or the timeout.
- **Source**: 5c179b0, 4309ef58

### D9: poll.rs reads from the syscalls down to the readiness model
- **What**: Shared constants stay at the top, then ppoll and pselect6, epoll, waiting (the exclusive gates in trigger order), signal-driven I/O, the readiness model and data generations, and eventfd last.
- **Why**: The user wanted each Rust file to read in the order its code runs, as the Kotlin code does since a546fea; poll.rs started with the readiness helpers and ended with the syscalls that use them.
- **Tradeoffs**: git blame on the moved lines points at this commit unless read with -M or an ignore-revs file; the readiness model the module docs describe first now comes near the end.
- **Watch out**: Code appended at the end of the file drifts from this order.
- **Source**: d795d07

### D10: epoll_ctl refuses loop devices and filesystem contexts
- **What**: `epoll_ctl` returns `EPERM` for loop devices, loop-control and filesystem contexts opened by `fsopen` or `fspick`, while ordinary poll and select retain their default read and write readiness.
- **Why**: Linux provides no poll operation for these files (kernel/vfs D21).
- **Tradeoffs**: None.
- **Watch out**: New file kinds without a Linux poll operation need the same `epoll_ctl` check in its existing error order.
- **Source**: a26c8b4, c0c517ac

### D11: eventfd reads scatter across iovecs and writes take exactly eight bytes
- **What**: A read can scatter the eight-byte count across iovecs, while each per-iovec write must supply exactly eight bytes (kernel/vfs D22).
- **Why**: Linux accepts a read buffer of at least eight bytes and rejects undersized or oversized writes with `EINVAL`.
- **Tradeoffs**: A zero-length scalar write still returns zero in the shared write path before eventfd can reject it.
- **Watch out**: An oversized read can succeed even though a write of the same size fails.
- **Source**: b295644, 44857822

### D12: Pipe write ends count arrivals, and O_ASYNC registers only files with fasync
- **What**: `Pipe::room` counts reads that make the pipe writable and is the write end's arrival count, and `register_fasync` registers only pipes, sockets, terminals, inotify and host fds. Pipe readiness uses published slots and writer wakeups follow slot release, transfer and successful resize.
- **Why**: Without an arrival count on the write end, a writer draining with a short writev could miss `POLLOUT` under `EPOLLET`, and `O_ASYNC` raised `SIGIO` for file kinds without fasync (every read of a regular file).
- **Tradeoffs**: None.
- **Watch out**: None known.
- **Source**: 5d23297, 25b0f2a0

### D13: Signal-driven I/O signals only processes its setter may signal
- **What**: `OpenFile::owner_ids` keeps the uids of whoever set the owner, and `send_to_owner` sends only to targets whose real or saved uid matches one of them, or to any when the setter's euid is root, checking each process of a group, a thread owner by its own credentials and a process by its main thread's. If a queued real-time notification fails, fall back to ordinary kernel-origin SIGIO.
- **Why**: An unprivileged user could point a file at a root process and kill it with `SIGIO` or an `F_SETSIG` signal.
- **Tradeoffs**: A group owner now scans the thread groups once for members and once more per member for the check.
- **Watch out**: The uids are kernel ids, as Linux's are, and a setter that later changes its own ids keeps the rights it had at `F_SETOWN`, as on Linux.
- **Source**: f6a82cc, d9e1f0c (credentials per thread since 1be1142), 6fcaff37

### D14: epoll and ppoll follow Linux 6.1's error order and write-backs
- **What**: epoll_ctl copies the event first, then checks for `EBADF`, `EPERM`, `EINVAL` and `ELOOP`; epoll_wait checks its buffer with `access_ok` before the epoll fd; an interrupted ppoll writes zero revents back; and a pipe write end without readers reports `POLLOUT` when it has room, plus `POLLERR`.
- **Why**: These differed from 6.1, so the matching gVisor tests had to be skipped.
- **Tradeoffs**: None known.
- **Watch out**: Edge-triggered waiters on reader-less pipes now see `POLLOUT` too.
- **Source**: 5d7b936

### D15: Anonymous fds report exactly their Linux poll bits
- **What**: eventfd reports `POLLIN`/`POLLOUT`, timerfd and signalfd `POLLIN`, and an epoll fd `POLLIN|POLLRDNORM`, as their Linux poll operations do, and epoll.sh checks every anonymous fd kind's mode, poll bits and write result against native (kernel/vfs D41).
- **Why**: eventfd, timerfd and signalfd reported `POLLRDNORM`/`POLLWRNORM`, which `eventfd_poll`, `timerfd_poll` and `signalfd_poll` never set, and an epoll fd lacked the `POLLRDNORM` that `ep_eventpoll_poll` reports, as a native 6.8 run confirmed.
- **Tradeoffs**: A poll asking these fds only for `POLLRDNORM`/`POLLWRNORM` now waits, as on Linux.
- **Watch out**: A nested epoll interest asking only for `POLLRDNORM` now fires on a ready inner epoll and takes the edge-wait path while it is not ready; watch nested-epoll users.
- **Source**: e6bfdf8

### D16: AIO polls wait through the same `Waits` as ppoll and epoll
- **What**: Two helpers over the private `Waits` serve native AIO: `wait_aio_polls` for io_getevents (the polls' files plus the context's object) and `watch_aio_poll` for the timer thread (host fds and timerfd expirations) (kernel/vfs D42).
- **Why**: AIO's waits need the same view of a file's readiness sources (in-process objects, host fds, timerfd deadlines) that ppoll and epoll build with `Waits`.
- **Tradeoffs**: AIO waits inherit everything `Waits` does for nested epolls and exclusive gates, which AIO polls rarely need.
- **Watch out**: `watch_aio_poll` drops `Waits`' gated files, so a poll on an epoll whose interests are all `EPOLLEXCLUSIVE` relies on the timer thread's all-channel wake-ups.
- **Source**: fffe1c1

### D17: `/dev/fuse` is always writable and readable while its connection has requests
- **What**: A `/dev/fuse` file reports writable always, readable while a request or an interrupt for a held request waits, and `POLLERR` when its connection is aborted or unattached, and waits on the connection's reader object (kernel/fuse D1).
- **Why**: FUSE daemons may poll `/dev/fuse`.
- **Tradeoffs**: One wake object per connection wakes every reader on each new request.
- **Watch out**: None known.
- **Source**: c008749

### D18: Changed mountinfo and cgroup2 files report `POLLERR|POLLPRI` until a poll takes the change in
- **What**: Readiness reports procfs's `ProcEvent` files with their Linux base bits plus `POLLERR|POLLPRI` while changed, with their counter as wake object and read arrival, epoll_ctl refuses only the synthetic files `pseudo::pollable` rejects, and `took_change` takes a mount change in when ppoll, pselect6 or epoll reports `POLLPRI` or `POLLERR` for `mounts` or `mountinfo` (kernel/procfs D38).
- **Why**: epoll refused every synthetic file but kmsg and readiness had no notion of a changed file, while gVisor's PollMountInfo expects a mount change reported once and taken in by the report, as Linux's `mounts_poll` records the namespace's event.
- **Tradeoffs**: A poll that does not ask for `POLLPRI` still takes the change in through the `POLLERR` it always reports, as on Linux.
- **Watch out**: A new report path that returns events without calling `took_change` would report a mount change forever.
- **Source**: affb1e2

### D19: GPU output fences signal completion through pollable host descriptors
- **What**: GPU output-fence retirement signals a host descriptor that reuses ordinary poll and epoll readiness instead of implementing kernel syncobjs.
- **Why**: Mesa duplicates output fence fds and waits on them through standard fd polling.
- **Tradeoffs**: Each outstanding output fence consumes host and guest file descriptors.
- **Watch out**: Early close and worker teardown must preserve completion and hangup semantics.
- **Source**: 87c7d9db

### D20: `eventfd2` allocates reusable lowest-free `eventfd-id` values
- **What**: Construct each `EventFd` in `eventfd2` through `EventFd::new(..., &cx.kr().eventfd_ids)` so concurrent instances receive distinct non-negative IDs starting at 0 and recycle freed IDs on close.
- **Why**: Linux procfs `fdinfo` expects each eventfd instance to expose a lowest-free non-negative `eventfd-id`.
- **Tradeoffs**: `eventfd2` returns `ENOSPC` if `i32::MAX` eventfd instances are live at once.
- **Watch out**: None known; existing readiness and epoll semantics remain unchanged.
- **Source**: b9497c7e

### D21: Pidfds distinguish exit from reap in their poll masks

- **What**: A leader pidfd becomes readable (`POLLIN|POLLRDNORM`) after its last thread exits and adds `POLLHUP` on reap, while an auto-reaped non-leader reports all three bits on exit.
- **Why**: A caller can distinguish a running group, an unreaped zombie and a reaped target by polling the same descriptor.
- **Tradeoffs**: Listening on both `wake::CHILD` and `wake::EXITED` causes rescans on unrelated exits.
- **Watch out**: Reap must release the final strong group reference under the BKL so the pidfd observes the transition immediately.
- **Source**: b184f51c

### D22: Busy-poll parameters belong to the epoll instance

- **What**: `EPIOCGPARAMS` and `EPIOCSPARAMS` read and write one zero-initialized eight-byte configuration shared across dup and fork.
- **Why**: Linux exposes the configured budget, timeout and preference through every descriptor for the same epoll instance.
- **Tradeoffs**: The settings support readback only and have no effect on host NAPI or guest scheduling.
- **Watch out**: Drop epoll borrows before guest copies, and reject nonzero padding, timeouts above `S32_MAX` or preferences above one before checking initial-user-namespace `CAP_NET_ADMIN` for budgets above 64.
- **Source**: 12dc46be

### D23: Epoll readies return data directly, small polls stay on the stack, and `EpollWatches` caches exclusive masks

- **What**: Return `Vec<(usize, u32, u64)>` directly from `Epoll::ready` and `HostPollBatch::report`, use `SMALL_POLL = 8` stack buffers and caller-owned `ready` slices in `ppoll`/`pselect6`/`wait_ready`, track `EpollWatches::exclusive_objects` and a cached `watch_mask` synced to `Kernel::pipe_watch_dirty`, and wake `shared.timers` in `poll::arrived` when `ex_gates` or `fasync` are active.
- **Why**: `epoll_pwait` previously borrowed `Epoll` twice with a second `Vec` for `int.data`, `ppoll`/`wait_ready` allocated and cloned per call, and `EpollWatches` lacked per-object `EPOLLEXCLUSIVE` tracking for targeted pipe watch masks.
- **Tradeoffs**: Keeps extra state on `EpollWatches` to track exclusive registrations separately from direct `notify_objects` targets.
- **Watch out**: Keep `exclusive_objects` counts balanced across `EPOLL_CTL_ADD`/`MOD`/`DEL` and `Epoll::drop` so stale Bloom bits do not persist.
- **Source**: 0dbe5b03

### D24: Virtual ALSA devices compute readiness from atomic state with dynamic epoll drain-and-recheck

- **What**: Handle `AlsaControl`, `AlsaPcm`, and `AlsaTimer` in `readiness`, `is_dynamic_interest`, `wake_objects`, `arrivals_with`, and `Waits::add_with_host`, keeping `AlsaPcm` and `AlsaTimer` dynamic in epoll and draining `AlsaPcm`'s host `wake_fd` before re-evaluating readiness into `already_ready`.
- **Why**: ALSA playback signals a host `eventfd` (`POLLIN`) while guest waiters poll for `POLLOUT`/`POLLWRNORM` (or `POLLERR`), so offloading `AlsaPcm` to `HostEpoll` would misreport host `POLLIN` as guest `POLLIN`.
- **Tradeoffs**: `AlsaPcm` and `AlsaTimer` epoll interests scan on the dynamic list rather than using `HostEpoll`.
- **Watch out**: Preserve draining `wake_fd` before re-checking readiness in `Waits::add_with_host` so high-frequency audio callbacks neither busy-loop nor drop edges.
- **Source**: becaa503

### D25: Wayland `HostStream`, `HostOwned` memfds, and external-source pipes integrate with `poll.rs`

- **What**: Wire `Link::HostStream` into `readiness`/`arrivals`/`Waits` (with `wake_raw_fd`, `drain_wake`, and `wake_gen`), reject `epoll_ctl` with `EPERM` on regular `FileKind::HostOwned` memfds (alongside D10), and let `Epoll::ready_tracked` check `is_dynamic_interest` in `WatchMode::WakeObjects` so attaching an external source demotes pre-registered pipe slots to `WatchMode::Dynamic` before `scan_slots`.
- **Why**: Wayland clients multiplex the display socket and clipboard pipes via `ppoll`, `pselect6`, and LT/ET `epoll`, including adding pipe read ends to `epoll` before `sendmsg` attaches a host external source.
- **Tradeoffs**: Pipes with attached external sources move from O(1) `WakeObjects` tracking to dynamic host-fd scanning on `epoll_wait`, and `Waits::add_with_host` rescans immediately if `drain_wake()` drains a pending wakeup.
- **Watch out**: Any regression in `is_dynamic_interest` or `drain_wake()` ordering can lose `EPOLLET` notifications between readiness scanning and host sleep.
- **Source**: 7ed6797e

### D26: Epoll-watched inet sockets opt out of fast `recvfrom`, and debug builds assert pipe fast readiness

- **What**: Call `FastInet::mark_epoll()` in `Interest::new` for `Socket::Inet` targets so epoll-watched sockets always enter BKL `recvfrom` to run `poll::drained`, and assert `Pipe::fast_readiness` equals BKL `poll::readiness` in debug builds.
- **Why**: BKL-free `recvfrom` returning `EAGAIN` skips `poll::drained` needed for `EPOLLET`/`HostEdges` re-arming, and `FastPipe::poll_state` must stay provably consistent with BKL readiness.
- **Tradeoffs**: `mark_epoll()` is sticky for the socket's lifetime even after `EPOLL_CTL_DEL`, while `ppoll`-driven loops stay lock-free.
- **Watch out**: None known beyond the sticky fallback after epoll removal.
- **Source**: a956e6b7

### D27: `AlsaPcm` poll arrivals route by stream direction

- **What**: Delegate `FileKind::AlsaPcm` in `arrivals_with` to `AlsaPcmFile::arrivals()` so capture increments the read slot (`[0]`) and playback increments the write slot (`[1]`).
- **Why**: Hardcoding `AlsaPcm` arrivals to the write slot prevented `EPOLLIN | EPOLLET`, nested epoll, and `FASYNC` from re-arming when new capture frames arrived above `avail_min`.
- **Tradeoffs**: `poll.rs` relies on `AlsaPcmFile::arrivals()` keeping its direction slots aligned with capture and playback readiness polarity.
- **Watch out**: Any future bidirectional PCM file kind will need independent read and write arrival counters rather than one shared `wake_gen`.
- **Source**: 4a106a98

### D28: `watch_aio_poll` wakes immediately on `already_ready`, and `DmaBuf` fence-clone failures fall back to a 5 ms timer

- **What**: Clamp `*timer = Some(Instant::now())` when `waits.already_ready` is set in `watch_aio_poll`, schedule a 5 ms fallback timer in `Waits::add_with_host` if `pending_fence` fails to clone a host fd, and document `Waits::already_ready` accordingly.
- **Why**: Ignoring `already_ready` in `watch_aio_poll` could lose wakeups when a dma-buf fence or ALSA PCM turned ready before sleeping, and dropping a fence-clone error could stall waiters indefinitely.
- **Tradeoffs**: Introduces a 5 ms periodic wake only under host fd-clone failure (`EMFILE`) instead of risking a permanent wait hang.
- **Watch out**: Immediate re-polling on `already_ready` relies on `complete_polls` clearing the ready AIO poll on the next tick, matching `Waits::wait`.
- **Source**: 9c63d02b

## Superseded

- ~~One host probe per fd during an ordinary level-triggered epoll scan under D1~~ → replaced by **D1** in 123ddb76 (2026-11-17).
- ~~Scanning all epoll interests on every wait and rotating exclusive gate waiters~~ → replaced by **D1** and **D4** in 11ed4400 (2026-11-25)
