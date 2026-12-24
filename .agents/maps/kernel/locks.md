# kernel/locks Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/locks.md` for the paired decision history (decisions from before the split are D12, D43 and the lock-range half of D25 in `.agents/decisions/kernel/vfs.md`).
>
> Verified: 2026-12-12 (full source-verified refresh across locks.rs, syscall/lease.rs, syscall/fs.rs and fd.rs; 9 confirmed, 1 partial applied)
>
> Maintained: 2026-12-12 (targeted verification only since the full mapping; latest change: Locks::deadlock traverses only POSIX owners and inspects all conflicting POSIX holders)

## Responsibilities

`kernel/locks` implements in-process advisory file locking and file leases (modeled on Linux's `fs/locks.c`):

- whole-file `flock(2)` locks owned by open file descriptions;
- byte-range POSIX (`F_GETLK`/`F_SETLK`/`F_SETLKW`) and OFD (`F_OFD_GETLK`/`F_OFD_SETLK`/`F_OFD_SETLKW`) record locks in a shared table, with splitting, merging, blocking waits, and POSIX deadlock detection;
- regular-file leases (`F_SETLEASE`/`F_GETLEASE`) and lease breaks on conflicting opens and truncations;
- `/proc/locks` and `/proc/<pid>/fdinfo/<n>` `lock:` listings.

Root: `core/kernel/src/locks.rs`, `core/kernel/src/syscall/lease.rs`, and in `core/kernel/src/syscall/fs.rs` `flock`, `record_lock`, and the `fcntl` lock/lease dispatch arms.

Outside the module: `OpenFile::lock_ino`, `OpenFile::holds_locks`, `FdTable::holds_locks`, open file and fd-table drop wake-ups, close paths, and open-time `break_leases` (`kernel/files`); truncation-time `break_leases` (`kernel/fileio`); `F_SETOWN`/`F_SETSIG` owner state and `send_to_owner` delivery (`kernel/files`, `kernel/poll`, `kernel/signal`); `/proc/locks` and fdinfo callers (`kernel/procfs`); `/proc/sys/fs/lease-break-time` (`kernel/sysctl`).

## Key types

- `LockKey` — unified key space across `Flocks` and `Locks`: `Node(Ino)` (store inode, overlay node key, FUSE node key, or store/overlay PTY device inode), `Pipe(Ino)` (pipefs inode), `Socket(Ino)` (sockfs inode), and `Devpts(u64, Ino)` (devpts instance id + `PtsPtmx`/`Pts` inode). `O_PATH` descriptors and lock-key-less kinds (such as eventfd, epoll, timerfd, signalfd) yield `None`.
- `Flocks` — `by_key: BTreeMap<LockKey, Vec<FlockHolder>>`, `waiters: Vec<FlockWaiter>`, and `sweep_at: usize` (dead weak holders swept when `by_key.len() >= sweep_at.max(256)`).
- `FlockHolder` / `FlockWaiter` — hold a weak `OpenFile`, `exclusive: bool`, `pid: Tid` (setter's tgid), and (for holders) shared acquisition `seq: u64` (waiters also carry `tid` and `key`).
- `Owner` — `Posix(Weak<RefCell<FdTable>>)` or `Ofd(Weak<RefCell<OpenFile>>)`.
- `Lock` — byte range `[start, end)` (`u64::MAX` means to EOF and beyond), `owner: Owner`, `file: Weak<RefCell<OpenFile>>` (the taking open file, Linux's `fl_file`), `pid: Tid` (tgid for POSIX, `-1` for OFD), `write: bool`, and `seq: u64`.
- `Locks` — `by_key: BTreeMap<LockKey, Vec<Lock>>`, `sweep_at: usize`, and `waiters: Vec<Waiter>` (blocked `F_SETLKW`/`F_OFD_SETLKW` requests keyed by `tid`, `key`, `req`).
- `Lease` — registered in `Kernel::leases: BTreeMap<Ino, Vec<Lease>>`; holds weak `OpenFile`, setting `fd`, `ty` (`F_RDLCK`/`F_WRLCK`), `breaking: Option<(i16, Instant)>` (target downgrade type and deadline), setter's `pid` (tgid), and `seq` (both `pid` and `seq` survive in-place type changes).
- `NEXT_SEQ: AtomicU64` — monotonic acquisition counter shared by `Flocks`, `Locks`, and `Lease` so `/proc/locks` lists all lock types newest first.

## Public entry points

- Syscalls: `flock` (#32); `fcntl` commands `F_GETLK`, `F_SETLK`, `F_SETLKW`, `F_OFD_GETLK`, `F_OFD_SETLK`, `F_OFD_SETLKW`, `F_SETLEASE`, `F_GETLEASE`.
- Kernel-internal: `locks::closed` (called from `close`, `close_range`, `dup3`, `execve` cloexec, and seccomp `ADDFD` replacement); `lease::break_leases` (called on opens and `truncate`/`ftruncate`); `locks::proc_locks` and `locks::fd_locks` (called by `kernel/procfs`).

## Data flow / lifecycle

### Lock keys and isolation

- All locks and leases are in-process (host `flock` is used only by `kernel/store` internally). `flock` and POSIX/OFD record locks live in separate tables and never conflict with each other.
- `LockKey::of` returns `None` for `O_PATH` fds, then checks `OpenFile::lock_ino()` (overlay node key so locks survive copy-up; FUSE node key, never contacting the FUSE daemon; or store inode, so bind mounts share locks). Otherwise anonymous pipes key on `Pipe(pipe.ino)` (shared by both ends), sockets on `Socket(pseudo::socket_ino)`, PTYs opened via a store/overlay device node on `Node(end.lock_ino)`, and direct devpts PTYs on `Devpts(tty.fs, ino)` so independent opens of ptmx or the same slave conflict. Named FIFOs retain their filesystem `Node` key.
- `lease::key_of` keys regular files on `overlay::key` when opened through an overlay (surviving copy-up) or the store inode otherwise; all non-regular files and FUSE files return `None` (`F_SETLEASE` -> `EINVAL`, `F_GETLEASE` -> `F_UNLCK`).

### `flock(2)`

- Rejects `O_PATH` descriptors with `EBADF`. If `LockKey::of` is `None`, returns `Ok(0)` immediately. Otherwise validates `op & !LOCK_NB` against `LOCK_SH`/`LOCK_EX`/`LOCK_UN` (`EINVAL`).
- Each `OpenFile` owns at most one flock (shared across `dup` and `fork`). Re-acquiring the same mode is a no-op preserving `seq`. Converting between shared and exclusive drops the previous mode and calls `request_wake_locks()` before checking conflicts, so a failed `LOCK_NB` conversion releases the prior lock and returns `EAGAIN`.
- Blocking requests register a `FlockWaiter` on `k.flocks`, sleep on `wake::LOCK`, return `ERESTARTSYS` on signal interruption, and unconditionally clear the waiter when the loop ends. Unlocking or dropping the last `OpenFile` reference (`OpenFile::holds_locks`) wakes lock waiters.

### POSIX and OFD record locks

- `record_lock` validates in order: OFD commands require `l_pid == 0` (`EINVAL`); `l_type` must be `F_RDLCK`, `F_WRLCK`, or (for set commands) `F_UNLCK` (`EINVAL`); `whence` must be `SEEK_SET`/`SEEK_CUR`/`SEEK_END` (`EINVAL`); setting a read/write lock requires a readable/writable fd (`EBADF`). Files without a `LockKey` report `F_UNLCK` on `GETLK` and succeed silently on set.
- `SEEK_END` uses `regular_size` for `FileKind::Regular` and `0` for other kinds. Range conversion follows `flock64_to_posix_lock`: base or `base + l_start` past `i64::MAX` is `EOVERFLOW`, negative start is `EINVAL`, `l_len == 0` extends to `u64::MAX`, positive `l_len` past `i64::MAX` is `EOVERFLOW`, and negative `l_len` covers `[start + l_len, start)` (`EINVAL` if below `0`).
- POSIX locks (`Owner::Posix`) belong to the `FdTable` (recording `tgid` and setting `fds.holds_locks`); OFD locks (`Owner::Ofd`) belong to the `OpenFile` (recording `pid = -1` and setting `file.holds_locks`). Both share `Locks::by_key` and conflict with each other across distinct owners when either is a write lock and ranges overlap.
- `Locks::set` merges overlapping/adjacent same-owner same-type ranges (inheriting the first merged lock's `file` and `seq`), splits differing-type or unlocked ranges, keeps entries sorted by `start`, sweeps dead owners as the table grows, and calls `request_wake_locks()`.
- `F_GETLK`/`F_OFD_GETLK` returns the first conflicting lock (translating positive `l_pid` through `cx.pid_out`), or overwrites only `l_type = F_UNLCK` when none conflicts.
- `F_SETLKW`/`F_OFD_SETLKW` runs `Locks::deadlock` for POSIX requests only (`EDEADLK`; DFS over POSIX `waiters` via all conflicting live `Owner::Posix` locks, excluding `Owner::Ofd`), registers a `Waiter`, and waits on `wake::LOCK` (`ERESTARTSYS` on signal), clearing its waiter entry on acquisition, deadlock, or error.
- Closing any non-`O_PATH` fd in an `FdTable` calls `locks::closed` (which short-circuits when `by_key` is empty and exits early once `by_key` empties) to drop all POSIX locks of that table on those keys. Cloning/unsharing an `FdTable` (`fork`, `clone` without `CLONE_FILES`, `unshare`, or `execve`/`CLOSE_RANGE_UNSHARE` when the table is shared with `Rc::strong_count > 2`) creates a new table with `holds_locks = false`, leaving POSIX locks with the old table (an unshared `execve` keeps its table and POSIX locks). Dropping the last `FdTable` or `OpenFile` reference wakes `wake::LOCK` when `holds_locks` is true.

### Leases

- `F_SETLEASE` calls `follow_copy_up` first, rejects non-regular/FUSE files (`EINVAL`) and invalid types (`EINVAL`), and checks `cred.fsuid == st.uid || cred.capable(CAP_LEASE)` (`EACCES`). `F_UNLCK` removes the caller's lease (returning `EAGAIN` if none is held on that `OpenFile`) and wakes `wake::LOCK`.
- `F_RDLCK` fails with `EAGAIN` if this file is writable, any other open file on `ino` is writable, this lease is being broken to `F_UNLCK`, or another file holds `F_WRLCK`. `F_WRLCK` fails with `EAGAIN` if any other open file or lease exists on `ino`.
- Updating an existing lease in place keeps `pid` and `seq`, updates `ty` and `fd`, clears `breaking` when `arg <= target`, and wakes `wake::LOCK`; creating a new lease sets `file.holds_locks`. Both create and in-place update assign `(F_OWNER_PID, tgid)` as `file.owner` if no owner is set (`lease_setup`). `F_GETLEASE` returns the break target while breaking, else the active type, else `F_UNLCK`.
- `lease::break_leases(cx, ino, write, nonblock, own)` runs on conflicting opens and truncations (`own` excludes the truncating `OpenFile`'s own lease; write breaks all leases to `F_UNLCK`, read breaks `F_WRLCK` to `F_RDLCK`). Newly broken leases get deadline `now + lease_break_time` (default 45 s, clamped to `KTIME_MAX`) and deliver `SIGIO` (`SigInfo::kernel()`) or `F_SETSIG` (`POLL_MSG` with `band = 0x441`, `si_fd = lease.fd`) via `poll::send_to_owner`; already-breaking leases escalate their target via `max` without re-signaling. Nonblocking callers get `EAGAIN`; blocking callers wait on `wake::LOCK` (`ERESTARTSYS` on signal) until holders yield or the deadline forces downgrade/removal.
- `F_NOTIFY` (dnotify) is unimplemented and falls through `fcntl` to `Stub::Fcntl` (`EINVAL`).

### `/proc/locks` and fdinfo listings

- `locks::proc_locks` collects live flocks, POSIX/OFD locks, and leases via `shown(k, None)`, attaches blocked `FlockWaiter`s and `Waiter`s under their first conflicting live lock, and sorts holders newest-first by `seq`. Format matches `lock_get_status` (`FLOCK  ADVISORY  `, `POSIX  ADVISORY  `, `OFDLCK ADVISORY  `, `LEASE  ACTIVE    `/`LEASE  BREAKING  `, type `READ`/`WRITE`/`UNLCK` using break target for breaking leases, pid or `-1`, `major:minor:ino`, inclusive range or `EOF`).
- Entries whose `shown_id` is `None` (for example an unmounted FUSE instance) are omitted without advancing the line number. Entries whose pid is invisible in the reader's pid namespace still consume a line number and hide both the holder and its `->` waiters; visible holders omit only invisible waiters. In the initial pid namespace (`level == 0`), recorded pids are shown as-is; OFD locks (`-1`) are always visible.
- `locks::fd_locks` queries `shown(k, Some(key))` (per-inode order: flock, POSIX/OFD, lease; no waiters), keeps locks taken through `file` (`fl_file`) and matching `fds` for POSIX locks, numbers them from 1 (`lock:\t{n}: ...`), and prints `0` for pids invisible in a non-initial namespace.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/files`: `fcntl` dispatch, all close paths (`locks::closed`), open-time `break_leases`, `OpenFile`/`FdTable` drop wake-ups.
- `kernel/fileio`: `truncate`/`ftruncate` calls to `break_leases`.
- `kernel/procfs`: `locks::proc_locks` (`/proc/locks`) and `locks::fd_locks` (`fdinfo`).
- `kernel/sysctl`: `/proc/sys/fs/lease-break-time`.

### Outbound

- `kernel/files`: `FdTable`, `OpenFile`, `OpenFile::lock_ino`, `OpenFile::holds_locks`, `FdTable::holds_locks`, `owner`/`owner_ids`/`sig`, `syscall::dev_ino`.
- `kernel/vfs`, `kernel/overlay`, `kernel/fuse`: `Vfs::dev_of`, `overlay::key`/`shown_ino`, `fuse::key`/`get`, `follow_copy_up`, `regular_size`.
- `kernel/procfs`: `pseudo::ino_of`, `pseudo::socket_ino`.
- `kernel/process`: `Cx::wait_on`, `wake::LOCK`, `request_wake_locks`, `Kernel::open_files`.
- `kernel/poll` / `kernel/signal`: `poll::send_to_owner`, `Signal`, `SigInfo`.
- `kernel/cred`: `CAP_LEASE`, `fsuid`; `kernel/ns`: `PidNs::vnr`, `cx.pid_out`; `kernel/time`: `KTIME_MAX`.

## Invariants and gotchas

- Locks and leases are strictly in-process per kernel; neither the host nor other kernels observe them.
- `lease::break_leases` may release the BKL while holding a looked-up overlay node; opens and truncations pin the overlay node with `overlay::Hold::new(o)` across `break_leases`, sit outside `kernel/overlay`'s `waits_on_files_only` sweep constraint, and break leases before copy-up.
- `flock` checks `LockKey::of` before validating `op`, so an invalid `op` on a lock-key-less fd (such as an eventfd) returns `0` instead of `EINVAL`.

## Open questions

None.
