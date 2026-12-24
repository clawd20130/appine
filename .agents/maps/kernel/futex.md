# kernel/futex Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/futex.md` for the paired decision history (decisions from before the split are D26, D44 and the futex halves of D32, D33 and D37 in `.agents/decisions/kernel/process.md`).
>
> Verified: 2026-12-12 (full source-verified refresh across futex.rs, syscall/misc.rs, syscall/fast.rs, mm.rs and task.rs; 10/10 adversarial claims confirmed)

## Responsibilities

`kernel/futex` implements classic futexes, Linux 6.12 futex2 syscalls, PI futexes without priority inheritance, and thread-exit robust-list cleanup:

- futex key derivation for private, shared anonymous, and shared file memory;
- the sharded waiter queue shared between the BKL syscall path and the BKL-free fast path;
- classic `futex` commands (wait, wake, bitset, requeue, compare-requeue, `FUTEX_WAKE_OP`, PI lock/trylock/unlock) and Linux 6.12 futex2 (`futex_waitv`, `futex_wake`, `futex_wait`, `futex_requeue`);
- PI lock ownership hand-over when an owner exits or replaces its address space in `execve`;
- `set_robust_list`/`get_robust_list`, `exit_robust_list`, and `clear_child_tid` wake-ups.

Root: `core/kernel/src/futex.rs`; the futex and robust-list handlers in `core/kernel/src/syscall/misc.rs` (`futex`, `wake_count`, `futex_wake_op`, `futex_wait_inner`, `futex_lock_pi`, `futex_unlock_pi`, `futex_wake`, `futex_wait`, `futex_requeue`, `futex_waitv`, `futex_key`, `set_robust_list`, `get_robust_list`); and the fast-path `futex` handler in `core/kernel/src/syscall/fast.rs`.

Outside the module: the BKL, `Cx::wait_alone`, `Restart::Futex`, and fast-path sleep/deadline hand-over (`kernel/process`); `Expiry` and time-namespace clock conversion (`kernel/time`, `kernel/ns`); `Mm::futex_key`, `Mm::shared_maps`, and `Mm::translate` (`kernel/mm`); `Mm::cow_break` (`kernel/cow`); `Mm::fault_in` (`kernel/mmu`); thread exit and `execve` callers (`kernel/process`, `kernel/exec`); unimplemented-command stub accounting (`kernel/signal`); and fault-injection traps (`kernel/bug`).

## Key types

- `futex::Key` — `Private { mm, addr, shared }`, `Host(usize)`, or `File { dev, ino, offset }`.
- `Futexes` — sharded waiter table holding `next_id: AtomicU64`, a global `pi_count: AtomicUsize` (letting `pi_owners_exited` return lock-free when zero), and `BUCKETS` (256) cache-line-aligned (`#[repr(align(64))]`) `Bucket`s, each with `entries: Mutex<Vec<Entry>>` and a per-bucket `pi_count: AtomicUsize`.
- `Entry` — one queued waiter: `(id, key, bitset, event: Arc<Event>, slot: Arc<WaiterSlot>, pi: Option<PiWaiter>)`.
- `WaiterSlot` / `Waiter` — shared atomic state between a queued `Entry` and its waiting thread: `woken: AtomicBool` (set with `Release` in `Entry::wake` before `signal_later`, checked with `Acquire` via `Waiter::is_woken()`) and `bucket: AtomicUsize` (updated with `Release` under both source and destination bucket locks during cross-bucket requeues).
- `Enqueued<'s, I: AsRef<[Waiter]>>` — RAII guard over one or more queued waiters. On single-waiter `leave()`, skips locking any bucket when `is_woken()` is already true; on multi-waiter `leave()`, removes still-queued entries and returns the lowest woken index; `Drop` cleans up any still-queued waiters on panic unwind so no ghost entry leaks.
- `BucketGuard<'a>` — single-bucket lock guard exposing compound PI operations (`first_pi`, `has_pi`, `enqueue_pi`, `hand_over`, `pi_heads`).
- `TwoBuckets<'a>` — canonical ascending-order lock guard (`Same` or `Distinct`) for two-key operations (`requeue_if`, `wake_op`).
- `PiWaiter` — `{ tid: Tid, addr: u64 }` identifying a thread blocked in `FUTEX_LOCK_PI`/`LOCK_PI2` and the lock word's guest address in its address space.
- `WaitvEntry` — validated 24-byte `struct futex_waitv` entry (`val: u32`, `uaddr: u64`, `private: bool`).

## Public entry points

- Syscalls: `futex` (#98; also handled on the fast path), `set_robust_list` (#99), `get_robust_list` (#100), `futex_waitv` (#449), `futex_wake` (#454), `futex_wait` (#455), `futex_requeue` (#456).
- Kernel-internal: `futex::exit_robust_list` (called from `task::release_mm` on exit and `execve`), `futex::pi_owners_exited` (called on thread exit after task removal and from `execve` with `released_tid = Some(tid)`), `futex::writable_word`, `Shared::futexes`.

## Data flow / lifecycle

### Keys and bucket locking

- `futex_key` requires 4-byte alignment (`EINVAL` otherwise) and delegates to `Mm::futex_key` (`EFAULT` on `None`).
- With `private == true` (`FUTEX_PRIVATE_FLAG` or `FUTEX2_PRIVATE`), `Mm::futex_key` only checks `addr + 4 <= 1 << VA_BITS` and returns `Key::Private { mm, addr, shared: false }` regardless of whether the page is mapped or backed by a shared VMA.
- With `private == false`, `Mm::futex_key` requires a readable mapping (`translate(addr, READ)`): shared file VMAs map to `Key::File { dev, ino, offset }`, shared anonymous VMAs (including SysV shm) map to `Key::Host(host_addr)`, and private VMAs map to `Key::Private { mm, addr, shared: true }`. Because `shared` is part of `Key::Private`, private and non-private operations on the same private address never meet.
- Waiters hash to 256 buckets (`bucket_index`). Multi-bucket operations (`requeue_if`, `wake_op`, `enqueue_many_if`) acquire distinct bucket locks in strictly ascending bucket-index order. `Futexes::remove` resolves a waiter's current bucket with a retry loop (`lock_waiter_bucket`) in case a concurrent requeue migrated `WaiterSlot::bucket`, short-circuiting lock-free if `is_woken()`.

### Classic `futex` commands

- The command is `op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME)`. `futex` first consumes any handed-over fast-path deadline (`cx.t.fast_sleep.take()`). If `timeout != 0`, no early deadline was handed over, and the command is `WAIT`, `LOCK_PI`, `LOCK_PI2`, `WAIT_BITSET`, or `WAIT_REQUEUE_PI`, it reads and validates the `timespec` first (`EFAULT`/`EINVAL`). Next, `FUTEX_CLOCK_REALTIME` with any command other than `WAIT_BITSET`, `WAIT_REQUEUE_PI`, or `LOCK_PI2` returns `ENOSYS`.
- Supported commands: `WAIT`, `WAKE`, `REQUEUE`, `CMP_REQUEUE`, `WAKE_OP`, `WAIT_BITSET`, `WAKE_BITSET`, `LOCK_PI`, `LOCK_PI2`, `TRYLOCK_PI`, `UNLOCK_PI`. Unsupported commands (including `WAIT_REQUEUE_PI`, `CMP_REQUEUE_PI`, and `FUTEX_FD`) record `Stub::Futex(cmd)` and return `ENOSYS`.
- `WAIT` (relative `CLOCK_MONOTONIC` timeout) and `WAIT_BITSET` (absolute `CLOCK_MONOTONIC`, or `CLOCK_REALTIME` with `FUTEX_CLOCK_REALTIME`) reject a zero bitset (`EINVAL`), compare the word and enqueue atomically under the bucket lock (`EAGAIN` on mismatch even if the deadline has already passed), fire `Trap::FutexWait`, and park on `Cx::wait_alone`. A concurrent wake wins over timeout (`ETIMEDOUT`) or signal interruption via `Enqueued::leave`. Interrupted timed classic waits return `ERESTART_RESTARTBLOCK` and store `Restart::Futex`; untimed waits return `ERESTARTSYS`.
- `WAKE` and `WAKE_BITSET` reject a zero bitset (`EINVAL`) and wake up to `wake_count(val)` non-PI matching waiters in FIFO order (`wake_count` treats `val as i32 <= 0` as `1`).
- `REQUEUE` and `CMP_REQUEUE` reject negative `val` or `timeout as u32` (`EINVAL`), wake/move none for `0`, check `*uaddr == val3` under both bucket locks for `CMP_REQUEUE` (`EAGAIN` on mismatch), wake up to `val` waiters on `key`, and move up to `timeout as u32` remaining non-PI waiters to `key2` while preserving each waiter's bitset and FIFO order (including tail-append when both keys hash to the same bucket). The return value is `woken + moved`.
- `WAKE_OP` (`futex_wake_op`) decodes 12-bit sign-extended `oparg` and `cmparg` (turning `oparg` into `1 << (oparg & 31)` when `FUTEX_OP_OPARG_SHIFT` is set), locks both buckets, obtains `writable_word(&mm, uaddr2)` (`EFAULT` if unwritable), atomically applies SET/ADD/OR/ANDN/XOR via `SeqCst` `fetch_update` (unknown op -> `ENOSYS` before changing the word), compares the old value with EQ/NE/LT/LE/GT/GE (unknown comparison -> `ENOSYS` after changing the word), wakes up to `wake_count(nr)` on `key`, and on match wakes up to `wake_count(nr2)` on `key2`.

### Linux 6.12 futex2 syscalls

- `FUTEX2_VALID_MASK = 0x83`: only `FUTEX2_SIZE_U32` (`0x02`), optionally ORed with `FUTEX2_PRIVATE` (`0x80`), is accepted; all other sizes and flags (including `FUTEX2_NUMA` and `FUTEX2_MPOL`) return `EINVAL`. Values and masks must fit in `u32` (`EINVAL` otherwise). Futex2 waiters share the same keys and 256 buckets as classic waiters.
- `futex_wake` validates flags, u32 mask, nonzero bitset (`EINVAL`), and key even when `nr == 0`. `futex2_wake_count` returns `0` for `nr == 0`, `1` for `nr < 0`, and `nr as u32` for `nr > 0`.
- `futex_wait` validates flags, u32 `val`, and u32 `mask`, reads any non-null absolute `CLOCK_MONOTONIC`/`CLOCK_REALTIME` deadline (a null timeout ignores `clock`), then rejects a zero bitset (`EINVAL`). Both timed and untimed interruptions return `ERESTARTSYS` (no restart block).
- `futex_requeue` requires `flags == 0`, non-null `waiters`, two valid 24-byte `struct futex_waitv` entries (zero 4-byte reserved tail) with matching `private` flags, and nonnegative `nr_wake` / `nr_requeue`. Under both bucket locks it compares `src.uaddr` against `src.val` even when both counts are zero (`EAGAIN` on mismatch), wakes up to `nr_wake`, and moves up to `nr_requeue` while preserving bitsets.
- `futex_waitv` requires `flags == 0`, non-null `waiters`, and `1 <= nr <= 128` (`FUTEX_WAITV_MAX`), reads any optional absolute deadline, validates every entry before resolving any key, locks all unique buckets in strictly ascending index order (`enqueue_many_if`), checks every value (`EAGAIN` on mismatch), and parks on `Cx::wait_alone`. It returns the lowest woken entry index (a concurrent wake wins over `ETIMEDOUT` or `ERESTARTSYS`).

### PI futexes and owner death

- PI commands run on the BKL path only and do not implement priority inheritance (waiters are served FIFO). The lock word holds the owner's tid as seen in its own pid namespace (`FUTEX_TID_MASK = 0x3fff_ffff`), `FUTEX_WAITERS` (`0x8000_0000`), and `FUTEX_OWNER_DIED` (`0x4000_0000`). Plain wakes and requeues skip PI waiters.
- `LOCK_PI` uses an absolute `CLOCK_REALTIME` deadline; `LOCK_PI2` uses `CLOCK_MONOTONIC` unless `FUTEX_CLOCK_REALTIME` is set; `TRYLOCK_PI` ignores `timeout`.
- Under the bucket lock, `futex_lock_pi` obtains `writable_word` (`EFAULT` if unwritable): if the word's owner equals the caller's namespace tid it returns `EDEADLK`; if owner is `0` it CAS-claims the word with `(cur & FUTEX_OWNER_DIED) | me` plus `FUTEX_WAITERS` when `bucket.has_pi(key, None)` is true; otherwise it CAS-sets `FUTEX_WAITERS`, verifies the owner exists in the caller's pid namespace and `k.tasks` (`ESRCH` if not), returns `EAGAIN` for `TRYLOCK_PI`, or enqueues a `PiWaiter` (incrementing both bucket and global `pi_count`) and waits (`ERESTARTNOINTR` on signal, `ETIMEDOUT` on expiry; concurrent hand-over wins via `Enqueued::leave`).
- `futex_unlock_pi` requires the caller's namespace tid to match the word (`EPERM`), hands ownership to `bucket.first_pi(key)` by CAS-writing `FUTEX_WAITERS | waiter_vnr` and waking that waiter via `hand_over`, or clears the word to `0` when no live first waiter exists.
- On thread exit (after task-table removal, `released_tid = None`) and `execve` (after `release_mm`, `released_tid = Some(tid)`), `pi_owners_exited` returns immediately if global `pi_count == 0`, otherwise skips buckets with `bucket.pi_count == 0` and inspects each key's head PI waiter (`pi_heads`): when `owner == 0` or the owner no longer maps to a live task other than `released_tid`, it CAS-writes `FUTEX_OWNER_DIED | me | FUTEX_WAITERS` and calls `hand_over`. Waiters whose `res`/`mm` cannot be borrowed or whose word is unwritable are skipped.

### Robust lists and `clear_child_tid`

- `set_robust_list` accepts only `len == 24` (`EINVAL` otherwise). `get_robust_list` returns the caller's pair for `pid == 0`, `(0, 0)` for built-in `INIT` (requiring `ruid == 0` or `CAP_SYS_PTRACE`), or another task's pair (`ESRCH` if missing, requiring matching `ruid` or `CAP_SYS_PTRACE` over the target's user namespace).
- `task::release_mm` (on thread exit and `execve`) runs `exit_robust_list`, walking up to `ROBUST_LIST_LIMIT` (2048) entries from `head` (skipping `pending` during the walk and handling `pending` last; bit 0 marks a PI entry; an unreadable `next` pointer returns early before processing `pending`). For each entry, `owner_died` checks 4-byte alignment, fetches `writable_word`, handles an already-unlocked non-PI `pending` word (`cur == 0`) by waking one shared waiter directly, otherwise CAS-sets `(cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED` when `cur & FUTEX_TID_MASK == tid` and wakes one shared waiter if `!pi && cur & FUTEX_WAITERS != 0`.
- Immediately after `exit_robust_list`, if `clear_child_tid != 0` and `mm.shared_with_others()`, `release_mm` writes four zero bytes and wakes one shared waiter on `mm.futex_key(addr, false)`.

### BKL-free fast path

- `Fast::dispatch` enters `syscall::fast::futex` for syscall #98 whenever `FUTEX_PRIVATE_FLAG` is set (skipping the `shared_maps` read lock) or `!self.in_shared_map(uaddr)`.
- The fast path handles only `WAIT`, `WAKE`, `WAIT_BITSET`, and `WAKE_BITSET` with nonzero bitset, 4-byte-aligned `uaddr`, `FUTEX_CLOCK_REALTIME` only on `WAIT_BITSET`, and a writable page in the soft-MMU (`cpu.translate(uaddr, prot::WRITE)`); read-only mappings, borrowed CoW pages, and all other commands/errors fall back to the BKL path.
- Fast wakes call `Shared::futexes().wake(...)` and `flush_signals()` immediately. Fast waits construct `Key::Private { mm, addr, shared: op & FUTEX_PRIVATE_FLAG == 0 }`, compare via `SeqCst` `AtomicU32` and enqueue under the bucket lock, trap `Trap::FutexWait`, sleep on the task's event, and call `waiting.leave()`: dequeued returns `Ok(0)`; timed out returns `Err(ETIMEDOUT)`; interrupted stores the computed `deadline` in `task.state.fast_sleep` and returns `None` so BKL `misc::futex` re-checks the word and handles signals without re-reading the guest `timespec`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process`: syscall dispatch (#98, #99, #100, #449, #454–#456), fast-path dispatch, and thread-exit calls (`release_mm` -> `exit_robust_list`/`clear_child_tid`, plus `pi_owners_exited`).
- `kernel/exec`: `execve` calls `release_mm` and `pi_owners_exited(..., Some(tid))`.

### Outbound

- `kernel/process`: `Shared::futexes`, `Cx::wait_alone`, `signal_later`/`flush_signals`, `Restart::Futex`, `TaskState::fast_sleep`, `Task::event`, `Task::robust_list`, and `k.tasks`.
- `kernel/time`: `Expiry`, `read_timespec`, `expiry_in_ns`, `to_host_clock`.
- `kernel/mm`: `Mm::futex_key`, `Mm::shared_maps`, `Mm::translate`, `Mm::read`/`write`; `kernel/cow`: `Mm::cow_break`; `kernel/mmu`: `Mm::fault_in`.
- `kernel/ns`: `PidNs::vnr`/`find` for PI owner tids and `exit_robust_list` tid.
- `kernel/cred`: `CAP_SYS_PTRACE` checks in `get_robust_list`.
- `kernel/signal`: `stub::hit(Stub::Futex(cmd))`; `kernel/bug`: `bug::trap(Trap::FutexWait, ...)`.

## Invariants and gotchas

- Lock order is always BKL, then futex bucket locks in strictly ascending bucket-index order; never the reverse. Any cross-bucket move (`move_entries`) must update `WaiterSlot::bucket` with `Release` while holding both source and destination bucket locks.
- `Entry::wake` must store `slot.woken = true` (`Release`) before scheduling `signal_later`, so a woken thread's `Enqueued::leave` can return without re-locking any bucket and never lose a race with timeout or signal interruption.
- Every kernel write to a guest futex word (`WAKE_OP`, `LOCK_PI`/`TRYLOCK_PI`/`UNLOCK_PI`, `exit_robust_list`, `pi_owners_exited`) must go through `writable_word`, which calls `cow_break` or `fault_in` before dereferencing, because `Mm::translate` does neither.
- `Fast::dispatch` skipping `in_shared_map` when `FUTEX_PRIVATE_FLAG` is set relies on `Mm::futex_key` always returning `Key::Private { mm, addr, shared: false }` for private operations even inside shared mappings.
- `futex_lock_pi` sets `FUTEX_WAITERS` on the word before validating that the owner exists, so an `ESRCH` failure leaves `FUTEX_WAITERS` set; similarly `futex_wake_op` returns `ENOSYS` for an invalid comparison operator only after modifying `*uaddr2`.

## Confirmed bugs / technical debt

- PI futexes are partial: no priority is inherited (waiters are served FIFO and owners are not boosted); `FUTEX_WAIT_REQUEUE_PI` and `FUTEX_CMP_REQUEUE_PI` return `ENOSYS` (glibc since 2.25 and musl do not use them).

## Open questions

None.
