# kernel/ipc Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/ipc.md` for the paired decision history.
>
> Verified: 2026-12-12 (full refresh: direct source inspection of `ipc.rs`, `syscall/ipc.rs`, `syscall/mqueue.rs`, and call sites; 11 adversarial claims independently verified — 10 confirmed and 1 partial, corrected below)
>
> Maintained: 2026-12-25 (targeted verification only since the full mapping; latest change: `shmget` allocates via `SharedMemory::new_with_arena(size, direct_arena)` so Tier 2 segments use `memfd` backing)

## Responsibilities

`kernel/ipc` implements per-IPC-namespace System V IPC objects and POSIX message queues and their syscalls:

- per-namespace object tables (`Ipc`): SysV message queues, semaphore sets with `SEM_UNDO` records, shared memory segments, POSIX message-queue names, and namespace IPC/mqueue limits;
- SysV ids, `ipc_perm` permission checks, and asm-generic 64-bit `*_ds`/`*info` layouts;
- the 12 SysV syscalls, including blocking waits, exit/unshare/setns undo, and deferred shm destruction;
- the six `mq_*` syscalls, `MessageQueue` (priority order, blocking, notification, `RLIMIT_MSGQUEUE` capacity charging), and the helpers reused by the mqueue filesystem;
- `/proc/sysvipc/{msg,sem,shm}` listings and the storage behind `kernel.msg*`, `kernel.sem`, `kernel.shm*`, and `fs.mqueue.*`.

Root: `core/kernel/src/ipc.rs`, `core/kernel/src/syscall/ipc.rs`, `core/kernel/src/syscall/mqueue.rs`.

Outside the module: IPC namespace creation/entry/collection (`IpcNs`, `Kernel::ipcs`, `new_ipc_ns`, `collect_ipc`, `Kernel::mq_usage`, `kernel/ns` and `kernel/process`); host shared memory (`SharedMemory`, `kernel/hostmem`) and shm VMAs (`attach_shm`, `detach_shm`, `shm_attachments`, `below_min_addr`, `check_memlock_future`, `kernel/mm`); mqueue filesystem node views and `/proc/sysvipc` files (`kernel/procfs`); IPC/mqueue sysctl plumbing (`kernel/sysctl`); mqueue mounts and generic file syscalls (`kernel/vfs`, `kernel/files`, `kernel/fileio`); poll/epoll dispatch (`kernel/poll`); signal delivery (`kernel/signal`); `SIGEV_THREAD` netlink sockets (`kernel/netlink`); wall-clock `Expiry` (`kernel/time`); credentials (`kernel/cred`).

## Key types

### SysV objects

- `Ipc` — one IPC namespace's state: `msg`, `sem`, `shm` tables; `undo: BTreeMap<(u64, i32), Vec<i32>>` keyed by `(undo_id, semid)`; `tunables`; POSIX `mqueues` (name -> `Rc<RefCell<MessageQueue>>`), `mq_limits`, and `mq_dir`. `Kernel::ipcs` stores `(Weak<IpcNs>, Ipc)` per namespace id.
- `SemUndo { id }` — shared `SEM_UNDO` list identity (`Rc<SemUndo>` on `TaskState::sem_undo`, allocated from a monotonic atomic counter).
- `Table<T>` — slots of `Option<(Perm, T)>` with per-slot `u16` sequence numbers; id is `seq * 32768 + index` (`IPCMNI = 32768`), sequence wrapping modulo `i32::MAX / IPCMNI` (65535).
- `Perm` — `ipc_perm`: `key`, `uid`/`gid`, `cuid`/`cgid`, `mode` (low 9 permission bits plus `SHM_DEST` `0o1000` and `SHM_LOCKED` `0o2000`), `seq`.
- `Tunables` — `msgmax` (8192), `msgmnb` (16384), `msgmni` (32000), `sem` (`[semmsl=32000, semmns=1_024_000_000, semopm=500, semmni=32000]`), `shmmax`/`shmall` (`u64::MAX - (1 << 24)`), `shmmni` (4096). `write` accepts non-negative integers up to `INT_MAX` for Linux's int sysctls (`msgmax`, `msgmnb`, `sem[0..3]`), up to `IPCMNI` for `*mni` (`msgmni`, `sem[3]`, `shmmni`), and any `u64` for `shmmax`/`shmall`. `limits` holds `SEMVMX = 32767`, `SEMAEM = 32767`, `SHMMIN = 1`.
- `MsgQueue` / `Msg` — `VecDeque<Msg>` (`mtype`, `text`), `qbytes`, `cbytes`, `stime`/`rtime`/`ctime`, `lspid`/`lrpid`.
- `SemSet` / `SemOp` — `vals`, `pids`, `ncnt`/`zcnt`, `otime`/`ctime`; `SemOp` mirrors `struct sembuf`.
- `ShmSeg` — `SharedMemory`, `size`, `atime`/`dtime`/`ctime`, `cpid`/`lpid`; attachment count is computed dynamically. `ShmKey = (u64, i32)` pairs `(ipc_ns_id, shmid)` on VMAs.

### POSIX message queues

- `MessageQueue` — `_charge: QueueCharge`, global monotonic `ino`, `ns` (IPC namespace id), `uid`/`gid`/`mode`, nanosecond times, `maxmsg`, `msgsize`, priority-ordered `messages: VecDeque<(u32, Vec<u8>)>`, optional `Notify`, blocked `receivers` count, and `sent`/`received` arrival counters for `EPOLLET`. Wrapped in `FileKind::MessageQueue`.
- `QueueCharge` / `MqUsage` — RAII quota reservation (`Rc<RefCell<BTreeMap<(u64, u32), u64>>>` on `Kernel::mq_usage`, shared across IPC namespaces) charging `(user_ns.id, ruid)` and ancestor user namespaces' `(parent.id, ns.owner)` until the queue drops.
- `Notify` — `Signal { owner, sig, value }`, `None { owner }` (`SIGEV_NONE`), or `Socket { owner, sock: Weak<RefCell<Socket>>, cookie: [u8; 32] }` (`SIGEV_THREAD`), where `owner` is `Registrant { tgid, group: Weak<RefCell<ThreadGroup>> }`.
- `Limits` (`MqLimits`) — `queues_max` (256, `i32::MIN..=i32::MAX`), `msg_max` (10, `1..=65536`), `msgsize_max` (8192, `128..=16 MiB`), `msg_default` (10, `1..=65536`), `msgsize_default` (8192, `128..=16 MiB`).
- `MqDir` — namespace mqueue root directory: owner (namespace creator), mode `01777`, nanosecond times; `stat` reports size `(2 + queues) * 20` (`DIRENT_SIZE = 20`, queue `FILENT_SIZE = 80`).

## Public entry points

- SysV syscalls (all under BKL, none on fast path): `msgget`, `msgctl`, `msgrcv`, `msgsnd`, `semget`, `semctl`, `semtimedop`, `semop` (`semtimedop` with timeout 0), `shmget`, `shmctl`, `shmat`, `shmdt`.
- mqueue syscalls: `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr`.
- mqueue filesystem hooks (`syscall/fs.rs`, `pseudo.rs`): `new_queue`, `insert_queue`, `remove_queue`, `find` (`mqueue_find`), `MessageQueue::{status, stat, touch_read, set_mode, set_owner, set_times}`, `MqDir::{new, stat}`.
- Poll/epoll: `MessageQueue::{readiness, arrivals}`; the queue `Rc` is the wake object.
- Process, fd, and namespace hooks: `ipc::exit` (task/group exit), `ipc::leave_undo` (`unshare`/`setns`), `Ipc::exit`, `ipc::reap_shm`, `ipc::nattch`, `mqueue::closed` (fd close and fd-table drop).
- procfs / sysctl: `Tunables::{read, write}`, `Limits::{get, set}`, `ipc::proc_listing`.

## Data flow / lifecycle

### Namespaces

- Boot creates the initial namespace's `Ipc`; `clone`/`unshare` with `CLONE_NEWIPC` creates a fresh one (default `Tunables` and `Limits`, empty tables, `MqDir` owned by creator's `fsuid`/`fsgid`). `clone` with both `CLONE_NEWIPC` and `CLONE_SYSVSEM` is `EINVAL`.
- Every syscall uses the calling task's IPC namespace. Dropping the last strong `IpcNs` (held by tasks, mqueue mounts, nsfs files/bind mounts, and pinned IPC sysctl nodes) sets `Kernel::ipc_dead`. `Kernel::collect_ipc` (O(1) no-op unless `ipc_dead` is set) runs at end-of-syscall sweeps, `task::exit`, and `Bkl::drop` before deferred host unmaps. Existing shm VMAs keep their `SharedMemory` and open queue fds keep their `MessageQueue` after namespace collection; unopen named queues drop with the namespace and immediately release their `QueueCharge` from `Kernel::mq_usage`.

### Ids, permissions, and listings

- `Table::get_or_create` follows `ipcget`: non-`IPC_PRIVATE` keys look up an existing entry first (`IPC_CREAT|IPC_EXCL` -> `EEXIST`, then object-specific check, then `Perm::check` -> `EACCES`); missing key without `IPC_CREAT` -> `ENOENT`. Creation checks `len() >= max` (`ENOSPC`) before running `create()`, sets `uid`/`cuid` = `cred.euid`, `gid`/`cgid` = `cred.egid`, `mode = flags & 0o777`, and assigns the lowest free slot while advancing that slot's sequence. Stale ids fail with `EINVAL`, turned into `EIDRM` by waiting loops that have already slept once.
- `Perm::check` matches `cred.euid` against `cuid`/`uid`, else `cred.in_group` (`fsgid` and supplementary groups) against `cgid`/`gid`, else other; `CAP_IPC_OWNER` over `IpcNs.owner` bypasses. `may_change` (`IPC_SET`, `IPC_RMID`) accepts `cred.euid` matching `cuid`/`uid` or `CAP_SYS_ADMIN` over `IpcNs.owner`; `SHM_LOCK`/`SHM_UNLOCK` accept `cred.euid` matching `cuid`/`uid` or `CAP_IPC_LOCK` over `IpcNs.owner`. Raising `qbytes` above `msgmnb` checks `CAP_SYS_RESOURCE` in the initial user namespace. `Perm::set` maps `uid`/`gid` via caller's user namespace (`EINVAL` if unmapped) and updates only the low 9 mode bits.
- `*ctl` calls strip `IPC_64`. `IPC_STAT` and `*_STAT`/`*_STAT_ANY` encode 64-bit layouts with IDs mapped into the caller's user namespace and PIDs into its pid namespace; `*_STAT`/`*_STAT_ANY` look up by slot index and return the full id (`*_STAT_ANY` skips read permission). `IPC_INFO`/`*_INFO` return `max_index()` (0 if empty). `/proc/sysvipc/{msg,sem,shm}` (`proc_listing`) translates IDs into the reader's user namespace, PIDs into the reader's pid namespace (0 when invisible), and preserves `SHM_DEST | SHM_LOCKED` in shm `perms`.

### SysV message queues

- `msgsnd`: rejects `id < 0`, `size as i64 < 0`, `size > msgmax`, or `mtype < 1` (`EINVAL`); allocates the text buffer fallibly via `ipc::zeroed` (`ENOMEM`); fits when `cbytes + len <= qbytes` and `msgs.len() < qbytes`; otherwise `EAGAIN` with `IPC_NOWAIT` or waits.
- `msgrcv`: rejects `id < 0` or `size as i64 < 0` (`EINVAL`), and `MSG_COPY` (`ENOSYS`). `mtype == 0` takes the first message; `mtype > 0` the first matching `mtype` (or non-matching with `MSG_EXCEPT`); `mtype < 0` the first with the lowest `mtype <= mtype.saturating_neg()`. Oversized messages return `E2BIG` unless `MSG_NOERROR` truncates. Empty match returns `ENOMSG` with `IPC_NOWAIT`, else waits. The message is dequeued before copying `mtype` and text to user space via `copy_result` (which retries across FUSE page fills; a terminal fault loses that message).
- Both waits return `ERESTARTNOHAND` on interruption.

### Semaphores

- `semget`: requires `0 <= nsems <= semmsl` (`EINVAL`); existing set with `nsems > vals.len()` is `EINVAL`; new set checks `sem.len() < semmni` (`ENOSPC`), `nsems > 0` (`EINVAL`), `used_sems + nsems <= semmns` (`ENOSPC`), and allocates `SemSet` fallibly (`ENOMEM`).
- `semtimedop`: truncates `nsops` to `u32` (`>= 1` and `id >= 0`, else `EINVAL`; `> semopm` -> `E2BIG`), reads ops into a fallibly allocated buffer (`ENOMEM`), converts a relative timeout once to a monotonic `Instant`, rejects out-of-range semaphore numbers (`EFBIG`), checks `WRITE` if any `op != 0` else `READ`. `SemSet::apply` validates on cloned values and undo adjustments and commits atomically (`ERANGE` above `SEMVMX` or outside `-SEMAEM - 1..=SEMAEM`, i.e. `-32768..=32767`). Zero-valued undo entries are pruned. A blocking op increments `ncnt` or `zcnt` while sleeping, returns `EAGAIN` on `IPC_NOWAIT` or expired deadline, and returns `EINTR` (never restarted) on a signal.
- `semctl`: `GETVAL`/`GETPID`/`GETNCNT`/`GETZCNT`/`GETALL` need `READ`; `SETVAL` validates `0..=SEMVMX` (`ERANGE`) before lookup, checks `WRITE`, updates value/pid/ctime, clears that semaphore's undo across all undo lists, and wakes; `SETALL` checks `WRITE`, reads `u16` values, rejects `> SEMVMX` (`ERANGE`), updates all values/pids/ctime, clears all undo for the set, and wakes; `IPC_RMID` drops the set and its undo records.

### Shared memory

- `shmget`: calls `reap_shm` first; existing smaller segment is `EINVAL`; new segment checks `shmmni` (`ENOSPC`), `SHMMIN..=shmmax` and `!SHM_HUGETLB` (`EINVAL`), and `used_pages + pages <= shmall` (`ENOSPC`, 4 KiB pages), allocating page-rounded `SharedMemory::new_with_arena(size, cx.kr().tier.uses_direct_arena())` (`memfd`-backed on 4 KiB hosts under Tier 2 so attached processes can mirror it into their Direct Arena).
- `shmat`: aligns `addr` (`SHM_RND` rounds down to `PAGE_SIZE`; unaligned without `SHM_RND` or `addr == 0 && SHM_REMAP` — including after `SHM_RND` rounding to 0 — returns `EINVAL`), enforces `vm.mmap_min_addr` for non-zero `addr` (`below_min_addr` -> `EPERM`), checks `READ`/`WRITE`/`EXEC` from `SHM_RDONLY`/`SHM_EXEC`, enforces `MCL_FUTURE` (`mm.lock_future` -> `check_memlock_future`), attaches via `Mm::attach_shm` tagged with `ShmKey`, and updates `atime`/`lpid`.
- `shmdt`: requires page-aligned `addr` (`EINVAL`), detaches via `Mm::detach_shm`, updates `dtime`/`lpid` in the attach-time namespace if still live, and runs `reap_shm`.
- `nattch` counts distinct attach bases per distinct `Mm` across all live tasks (including zero-old-length `mremap` duplicates).
- `shmctl`: runs `reap_shm` at entry. `IPC_RMID` sets `SHM_DEST`, sets `key = IPC_PRIVATE`, and removes immediately if `nattch == 0`; otherwise `reap_shm` (also called from `shmget`, `shmdt`, `munmap`, `mremap`, `MAP_FIXED` `mmap`, `execve`, and task exit) removes it when the last attachment ends. `shmat` does not reject `SHM_DEST` while still attached. `SHM_LOCK`/`SHM_UNLOCK` only toggle `SHM_LOCKED`.

### SysV wake-ups, exit, and namespace changes

- Every SysV mutation that can unblock a waiter (`msgsnd`, `msgrcv`, `msgctl IPC_SET`, `Table::remove`, `SemSet::apply`, `SETVAL`, `SETALL`, `Ipc::exit`) calls `request_wake()`, waking waiters on every channel; SysV wait loops call `Cx::wait(deadline, &mut [])` with no wake objects and re-check lookup and permissions on every wake, with no FIFO ordering or directed handoff.
- `TaskState::sem_undo` holds `Rc<SemUndo>`: `clone` shares it iff `CLONE_SYSVSEM` is set, else creates a fresh `SemUndo`.
- `ipc::leave_undo` (`unshare(CLONE_SYSVSEM | CLONE_NEWIPC)` and IPC `setns`) installs a fresh `SemUndo` and applies `Ipc::exit` in the current IPC namespace only if `Rc::strong_count == 1`.
- Thread exit runs `ipc::exit` across every namespace in `Kernel::ipcs` (clamping values to `0..=SEMVMX`, recording `tgid` in `pids`, updating `otime`, and waking) only when the exiting task was the last sharer (`Rc::strong_count == 1`).

### POSIX message queues

- `QueueCharge::reserve` computes `maxmsg * msgsize + maxmsg * 48 + min(maxmsg, 32768) * 48` (`EOVERFLOW` on overflow) and charges `(cred.user_ns.id, cred.ruid)` against the caller's soft `RLIMIT_MSGQUEUE` capped at `i64::MAX`, then walks each ancestor user namespace charging `(parent.id, ns.owner)` against `ns.mq_max` capped at `i64::MAX` (`EMFILE` on overrun). The charge lives on `MessageQueue._charge` until the queue's name and all references (including `O_PATH` descriptors) drop.
- `mq_open`: strips at most one leading `/`; rejects `len > 255` (`ENAMETOOLONG`), empty (`ENOENT`), or containing `/` or `.`/`..` (`EACCES`); rejects `O_ACCMODE == 3` (`EINVAL`); checks `MAY_EXEC` on `mq_dir`. An existing queue returns `EEXIST` on `O_CREAT|O_EXCL`, else checks DAC read/write permission. Creating a new queue checks `MAY_WRITE|MAY_EXEC` on `mq_dir`, validates `attr` (`1..=msg_max` and `1..=msgsize_max`, or `1..=65536` and `1..=16 MiB` with `CAP_SYS_RESOURCE`, else `EINVAL`), calls `new_queue` (checks `mqueues.len() >= queues_max as u32` -> `ENOSPC` without `CAP_SYS_RESOURCE`, caps defaults by `msg_max`/`msgsize_max`, sets owner `fsuid`/`fsgid` and `mode = (perm & !umask) & 0o777`), marks `OpenFile::pseudo = true`, installs a close-on-exec fd before `insert_queue` (which touches `mq_dir`'s times even when opening an existing queue).
- Through a mounted mqueue filesystem, the same `MessageQueue` objects are created by `open(O_CREAT)`, unlinked by `unlink`, read as a status line (`QSIZE`, `NOTIFY`, `SIGNO`, `NOTIFY_PID`), and modified by `chmod` (`set_mode` masks `perm & 0o7777`), `chown`, and `utimensat`; writes return `EINVAL`.
- `mq_timedsend`: checks `!O_RDONLY` (`EBADF`), `prio < 32768` (`EINVAL`), `len <= msgsize` (`EMSGSIZE`); inserts before the first message of strictly lower priority; on a full queue returns `EAGAIN` (`O_NONBLOCK`), `ETIMEDOUT` (deadline passed), or `ERESTARTSYS` (interrupted, restarting with the same absolute deadline), else sleeps on the queue's wake object (`wake::FILE`). If the queue was empty and `receivers == 0`, the registration fires once: `SIGEV_SIGNAL` sends `SI_MESGQ` to the live registrant `ThreadGroup` with `si_pid`/`si_uid` translated via the registrant's current pid/user namespace; `SIGEV_THREAD` enqueues the 32-byte cookie marked `NOTIFY_WOKENUP` on the netlink socket via `NetlinkSocket::enqueue` (respecting `SO_RCVBUF`/`ENOBUFS`); `SIGEV_NONE` does nothing.
- `mq_timedreceive`: checks `!O_WRONLY` (`EBADF`), `len >= msgsize` (`EMSGSIZE`); pops the front message, wakes the queue's wake object, and copies payload and optional priority out via `copy_result`. On an empty queue, returns `EAGAIN`/`ETIMEDOUT`/`ERESTARTSYS` or sleeps while counted in `receivers`. Both send and receive deadlines use `itimer::Expiry::new(0, t, true)` (`CLOCK_REALTIME`), which re-evaluates on host realtime clock jumps via `itimer::clock_jumped`.
- `mq_notify`: validates `sigevent` (`SIGEV_NONE`/`SIGEV_SIGNAL`/`SIGEV_THREAD`) before checking the fd; `NULL` cancels the caller's own registration (sending `NOTIFY_REMOVED` if `SIGEV_THREAD`) and calls `touch_read`. `SIGEV_THREAD` takes a netlink socket fd (`ENOTSOCK` for non-socket, `EINVAL` for non-netlink) and 32-byte cookie. `Registrant` pins a weak `ThreadGroup`, so a live registrant makes any new registration `EBUSY` while an exited registrant (even with shared `CLONE_FILES` and later tgid reuse) neither blocks nor receives notifications. A registration ends when it fires, is cancelled, is replaced after registrant exit, or when its `ThreadGroup` closes any descriptor of the queue (`mqueue::closed` on `close`, `dup3`, `close_range`, close-on-exec, seccomp `ADDFD` replace, or fd-table drop); ending without firing sends `NOTIFY_REMOVED` for `SIGEV_THREAD`.
- `mq_getsetattr`: validates `new` (`flags as u32 & !O_NONBLOCK != 0` -> `EINVAL`) before writing `old`, updates only `O_NONBLOCK` on the open file, and calls `touch_read` when `new != 0`.
- `mq_unlink` / `remove_queue`: checks `MAY_EXEC`, `ENOENT`, `MAY_WRITE|MAY_EXEC` on `mq_dir`, enforces sticky-bit ownership (`fsuid == q.uid`, `fsuid == dir.uid`, or `CAP_FOWNER`, else `EPERM`) only when `mq_dir` has `S_ISVTX`, removes the name, and touches `mq_dir`; open fds retain the queue.

## Dependencies (inbound / outbound)

### Inbound

- Syscall dispatcher (`syscall/mod.rs`).
- `kernel/process`: task/group exit (`ipc::exit`), `TaskState::sem_undo` sharing on `clone`.
- `kernel/ns`: `unshare` and `setns` (`ipc::leave_undo`), namespace creation (`MqDir::new`, default `Tunables` and `Limits`).
- `kernel/mm` and `kernel/exec`: `ipc::reap_shm` on `munmap`, `mremap`, `MAP_FIXED` `mmap`, `execve`, and task exit.
- `kernel/vfs`, `kernel/files`, `kernel/fileio`: mqueue filesystem open/create/unlink/read/lseek/stat/chmod/chown/utimensat and `mqueue::closed` at every fd close path.
- `kernel/procfs`: `/proc/sysvipc/*` (`proc_listing`), mqueue node views (`find`, `MqDir`, `MessageQueue::stat`); `kernel/sysctl`: `Tunables::{read, write}`, `Limits::{get, set}`.
- `kernel/poll`: `MessageQueue::{readiness, arrivals}` and wake object.

### Outbound

- `kernel/hostmem` (`SharedMemory::new_with_arena`), `kernel/mm` (`attach_shm`, `detach_shm`, `shm_attachments`, `below_min_addr`, `check_memlock_future`, guest reads/writes).
- `kernel/process`: `Cx::ipc`/`ipc_mut`, `Cx::wait`/`wait_objects`, `request_wake`, `request_wake_object`, `interrupted`, `pid_seen_by`, `PidNs::vnr`.
- `kernel/time`: `itimer::Expiry` (absolute `CLOCK_REALTIME` mqueue timeouts).
- `kernel/cred`: `capable`, `ns_capable`, `capable_wrt`, `permission`, `in_group`, id mapping, umask.
- `kernel/signal`: `send_to_group` with `SigInfo`.
- `kernel/netlink`: `NetlinkSocket::enqueue` for `SIGEV_THREAD` cookies.
- `kernel/files`: fd tables and `OpenFile`; `kernel/tty`: `wall_ns`; `appine_hal`: `clock_gettime(0)`.

## Invariants and gotchas

- Slot reuse is lowest-index-first (wrapping sequence every 65535 reuses), so consecutive ids differ from Linux's cyclic allocation (create, remove, create gives `32768` rather than `1`).
- `Kernel::ipc(ns)` / `ipc_mut(ns)` panics if `ns` was collected; callers are safe because the running task holds its `IpcNs` (and `shmdt` guards its attach-time `ns` with `k.ipcs.get_mut`).
- SysV waiters wake on every `request_wake()` and re-run lookup and permission checks, so `IPC_SET` mid-wait can end a blocked `semop` with `EACCES`, and waiters have no fairness order.
- After dequeue, `msgrcv` and `mq_timedreceive` retry copies locally via `copy_result` across FUSE page fills; a terminal copy fault loses the dequeued message while later messages stay queued.
- `Table::get_or_create` checks `msgmni`/`semmni`/`shmmni` (`ENOSPC`) before `create` checks `nsems == 0` or shm size/`SHM_HUGETLB` (`EINVAL`).
- `shmmni` counts `SHM_DEST` segments until their last attachment ends; `mq_open` does not count unlinked-but-open queues toward `queues_max`, and those queues still report `nlink == 1`.
- `mq_open` sets `OpenFile::pseudo = true` (shared with memfds), so callers checking `file.pseudo` must pair it with `FileKind`.
- `Perm::check` uses `cred.in_group`, which checks `fsgid` and supplementary groups rather than `egid` separately if `setfsgid` diverges from `egid`.
- `mq_notify` `SIGEV_SIGNAL` translates `si_uid` through the registrant's current user namespace rather than the user namespace captured at registration time.
- `mq_getsetattr` casts `mq_flags` (`i64`) to `u32` before testing `& !O_NONBLOCK`, ignoring bits 32–63.
- `mqueue::find` scans `ipc.mqueues` linearly by inode number.

## Open questions

- Is the `wake::ALL` broadcast (`request_wake()`) for SysV waits meant to stay?

## To verify

- Upstream Linux 6.12 behavior compared against above (cyclic id allocation, `ns_capable` in IPC checks, `semmns`/`shmall` `ENOSPC`, `mqueue_flush_file`, `NOTIFY_REMOVED`, `wq_sleep` restarts, `mq_getsetattr` 64-bit `mq_flags`, `in_egroup_p` vs `fsgid`) comes from upstream knowledge; no Linux source checkout is in the repository.
