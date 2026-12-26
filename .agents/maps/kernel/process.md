# kernel/process Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/process.md` for the paired decision history (also holds pre-split decisions on execve, namespaces, futexes, time, boot, and bug containment / BKL watchdog).
>
> Verified: 2026-12-16 (full mapping, 15 claims independently verified; 2 confirmed bugs, 1 open question, external Linux 6.1/6.12 comparison residuals)
>
> Maintained: 2026-12-27 (targeted verification only since the full mapping; latest change: native 4-slice inline I/O staging hooks on Task, Cx uaccess/wait/unlocked, and syscall::dispatch flush/EFAULT propagation)

## Responsibilities

`kernel/process` runs guest threads and processes 1:1 on host pthreads inside the app's single host process: task/group lifecycle (`clone`/`clone3`, run loop, exit, reparenting, reaping, `wait4`/`waitid`, pgrps/sessions, pidfds, `kcmp`), the BKL and borrow checking (`cell::RefCell`), syscall dispatch and sweeps, the BKL-free fast path (`syscall::fast`), unified wait/wake-up, host `Machine` stats/signals/waits/host-truncation sync, host-thread scheduling (`syscall/sched.rs`), and process-wide calls in `syscall/misc.rs` (CPU accounting, rusage/rlimits, `prctl`, `personality`, host/domain names, `sysinfo`, `getcpu`, `getrandom`).

Root: `core/kernel/src/{task,process,cell}.rs`, `kernel.rs` (except `kernel/boot`'s `INIT`, `kernel/time`'s `stop_checks`/`resume_checks`, `kernel/bug`'s `Hold*`/`Entry`/`Doing`/`doing`/`done`, `kernel/pipe`'s fast-pipe sync/gate and watch mask), `machine.rs` (except `kernel/boot` lifecycle, `kernel/time`'s `timers`, `kernel/bug`'s `take_kills`/`stall`), `syscall/proc.rs` (except execve/unshare), `syscall/fast.rs` (except futex and pipe), `syscall/sched.rs`, `syscall/mod.rs` dispatcher (except `kernel/signal`'s restart/ENOSYS, `kernel/time` time helpers, `kernel/bug`'s `TEST_SYSCALL`), and `syscall/misc.rs`'s process-wide calls (excluding `kernel/time`, `kernel/boot`, `kernel/signal`, `kernel/futex`, `kernel/ns`; `membarrier`/`umask`/cap-seccomp prctls live in `kernel/mmu`/`kernel/vfs`/`kernel/cred`).

## Key types

### Tasks and processes

- `Task` — per-thread state: `tid` (`Cell<Tid>`, updated on non-leader execve), `serial`/`tgid`/`start_ticks`/`cred`, signals + `saved_sigmask`, lifecycle/stop/exit/vfork/`no_new_privs`, `syscall` (`SYSCALLS` seq+nr), CPU/ctxt bases + `host_tid`, scheduling/uclamp/timerslack/affinity, `robust_list`, ptrace/seccomp (+ `seccomp_on`/`seccomp_allow`), `last_ro_regular_fd` (`Cell<Option<(i32, u64)>>` hint for glibc canonical `mmap` reservations), `native_exec: Cell<bool>`, `native: RefCell<Option<NativeThread>>`, `native_inline_path` / `native_last_stat_out` / `native_last_stat_ovl_mnt` (per-RPC native inline-path and stat-cache capture buffers), `native_inline_active` / `native_inline_io` (lazily allocated host-owned 4-slice inline I/O staging buffers for native syscalls), `event`/`sleeping`, `pid_ns_children`/`ns` (`NsProxy`), `TaskRes` (procfs `mm`/`fds`/`fs`), private `TaskState` (`group`, `vfs`, `altstack`, `clear_child_tid`, `vfork_done`, `restart`, `fast_sleep`, `sem_undo`), and `FsContext` (`root`, `cwd`, `umask`, `mnt_ns`).
- `TaskSync` — 64 B-aligned lock-free `in_guest`, engine `Kicker`, atomic `KernelEntry` (nr or `u64::MAX`, x0–x5, sp, pc for `/proc/<pid>/syscall`; set on sleeping fast syscalls/BKL exits, skipped on non-sleeping fast syscalls), and `native_host_ids: AtomicU64` packing `(host_pid << 32) | host_tid` atomically (`set_native_ids`, `clear_native_ids`, `native_ids`, `kick_native`).
- `ThreadGroup` — per-process state: `tgid`/`ppid`/`parent_thread`/`pgid`/`sid`, live `threads` (leader-first), `children` (incl. zombies), exit/leader metadata (`exit_signal`, `leader_exit`, `leader_serial`, `leader_no_new_privs`), stop/freeze flags, security/mm (`dumpable*`, `oom_score_adj*`, `personality`/`execed`/`thp_disable`/`coredump_filter`/`core`), own/child CPU + `maxrss_kb`, `child_subreaper`, `rlimits` (stack 8 MiB/unlim, core 0/unlim, nofile 1024/4096, memlock 8 MiB, nproc `threads_max/2`, sigpending 16384, msgqueue 819200, nice/rtprio 0, rest unlim), `pid_ns`, `cgroup`, tracers/`leader_seccomp`, `native_proc: Option<Arc<NativeProc>>` (BKL-owned mirror for reparenting and user-ns map updates), `aio`, `ctty`/`tty_old_pgrp`, `exe`, timers, `serial`.
- `Signal`, `ExitStatus` (`Exited` | `Signaled`), `Tier` (`Interpreter` | `Dbt` | `DirectArena` | `Native`; `uses_dbt()` true for `Dbt | DirectArena | Native`, `uses_direct_arena()`, `uses_native()`), `RunOptions` (incl. `native_guest: Option<PathBuf>`)/`RunReport`/`RunError`, `CpuTime`, `Rusage`, `task::pool` (`<= 8` idle host threads, 5 s linger; BKL-queued jobs wake on BKL release).

### Global state, locking, waiting and the fast path

- `Kernel` — BKL globals: `tasks`, `groups`, `pid_nss`, `held_reapers`, `waiters`, `tier`, `native_guest: Option<Arc<HelperLaunch>>`, limits (`pid_max`/`next_tid`/`threads_max`/`nr_open`/`mount_max`/`pipe_max_size`), `watched`, `init_ns`, `ipcs`/`ipc_dead`, `net_nss`, `cgroups`, `epoll_watches`, `pipe_watch_cache` + `pipe_watch_dirty`, `unsharing`, `host_routes`, `kills` (`kernel/bug`), `seals`, `audio`/`display`/`display_listener`, `dbt_cache`/`dbt_quiescent`/`code_groups`/`direct_arenas: RefCell<ArenaOwners>`, shared `fast` epoch/`ovl_stat: Arc<OverlayStatCache>`/`consoles_out`/`console_meta_epoch`/`shutting_down_flag`, subsystem tables.
- `Shared` — BKL `Mutex<Kernel>`, `Hold`/spinners/`stall` (`kernel/bug`), `fast` epoch, `ovl_stat: Arc<OverlayStatCache>` (`ovl_mutation_guard` returning RAII `OvlMutationGuard`), `consoles_out`, `console_meta_epoch`, `shutting_down`, sharded `FutexesRef`, `timers`, `dns_answers`, `checks_idle`.
- `Bkl` (`Drop` runs release hooks), `Relock`, `Cx` (kernel-entry context), `cell::RefCell` (borrow-checked in debug / `borrow-check`), `HostPoll` (`{ listens, kills, power, processes, cpu_time_ns, changed_dirs, stats }`).
- `wake`: channels `FILE`/`OTHER`/`CHILD`/`WATCHED`/`EXITED`/`LOCK`/`SIGNAL` (+ `OBJECTS`); `Waiter` = `(Arc<Event>, interest, Wanted)` where `Wanted` is `Any | Inline([Object; 2], u8) | Many(Box<[Object]>)`.
- `fast::Fast` — per-thread no-BKL snapshot: `epoch`, `fd_epoch`, `ro_reg_epoch`, `traced`, `paths` (`Cached`, root/cwd inos, `eaccess_cred`/`access_cred`), `ovl` (`OvlPaths`: `host_writers`, `root_mnt`/`root_ovl`/`cwd_ovl`, full real/effective/fs UIDs/GIDs, sorted `groups`, effective + access caps for init-ns native overlay roots), `tid`, `pgid`, `nofile_soft`, translated `ns_tgid`/`ns_ppid`/`ns_tid`/`uid`/`euid`/`gid`/`egid`, `FastPipeFd`/`FastTtyFd`/`FastInetFd`/`FastRoReg`, `cpu_clock`, `mm` id, `shared_maps`, `vdso` `(addr, svc)`, time-ns offsets.
- `fast::OverlayStatCache` / `OvlWritableMapHold` / `OvlStatKey` / `OvlStatVal` / `NativeFastOut` — generation-invalidated BKL-free cache (`state: AtomicU64` packing `(epoch << 20) | active_mutators`, paired with per-store `HostWriterState` and `TmpfsWritableState` for pinned overlay tmpfs layers; `RwLock` over `paths` and `fstats`, capped at `8192` entries each). `OvlWritableMapHold` keeps `OverlayStatCache` (and `HostWriterState` for persistent store) bypassed across writable `MAP_SHARED` VMA / native `hold_id` lifetimes.

## Public entry points

### Syscalls

- Lifecycle: `clone` (220), `clone3` (435), `exit` (93), `exit_group` (94), `set_tid_address` (96), `wait4` (260), `waitid` (95), `setsid` (157), `setpgid` (154), `getpgid` (155), `getsid` (156), `getpid`/`getppid`/`gettid` (172/173/178), `pidfd_open`/`getfd` (434/438), `kcmp` (272).
- Scheduling: `getpriority`/`setpriority` (141/140), `ioprio_set`/`get` (30/31), `sched_setparam`/`getparam` (118/121), `sched_setscheduler`/`getscheduler` (119/120), `sched_setaffinity`/`getaffinity` (122/123), `sched_yield` (124), `sched_get_priority_max`/`min` (125/126), `sched_rr_get_interval` (127), `sched_setattr`/`getattr` (274/275).
- Misc: `times` (153), `getrusage` (165), `getrlimit`/`setrlimit`/`prlimit64` (163/164/261), `prctl` (167: name, pdeathsig, child_subreaper, dumpable, no_new_privs, timerslack, timing, thp_disable, speculation_ctrl, MDWE, AUXV, memory merge, anon VMA naming; `PR_SET_MDWE` sticky per-mm; `PR_GET_AUXV` bounded copy returning full len; 3 arm64 shadow-stack prctls return `EINVAL` without stub hit), `personality` (92), `sethostname`/`setdomainname` (161/162), `getcpu` (168), `sysinfo` (179), `getrandom` (278).

### Internal and host entry points

- Core API: `task::{start, release_mm, current}`, `process::{finish_group, finish_reported, tracer_released}`, `Shared::{lock, fast_changed}`, `Kernel::{open_files, open_files_matching, fast_changed, console_meta_changed}`, `block`/`block_for`, `Cx::{wait*, unlocked, install_fd, reserve_fd, grow_stack*}`, `request_wake*`, `signal_later`/`flush_signals`, `syscall::{dispatch, copy_result, retry_user_pages, tl_sweep}`, `sched::{host_started, inherit, inherit_ioprio}`.
- Host `Machine`: `poll`, `processes`, `cpu_time_ns`, `rootfs_stats`, `dbt_stats`, `signal`, `wait`/`try_wait`/`wait_or_power`, `set_routes`, `trim_memory`, `sync`, `port_mappings`, `take_listens`, `restore_kills`, `set_track_changed_dirs`, `take_changed_dirs`, console ops (`open`/`read*`/`write`/`resize`/`close`/`foreground*`/`cwd`/`password_input`), `store_changed`, `truncate_host_object`.
- Sysctls/procfs: `threads-max`, `pid_max`, `ns_last_pid`, `/proc/<pid>/task/<tid>/children`, `/proc/<pid>/stat`, `/proc/<pid>/syscall`.

## Data flow / lifecycle

### Tasks and host threads

- Guest threads run 1:1 on host pthreads (`<= 8` idle in `task::pool`, 5 s linger; `<= 8` spare `Cpu`s). `thread_main` wraps `run` in `catch_unwind` (calling `kernel::done()`; uncaught panics abort). Under BKL at start, `run` sets `CURRENT`, records `clock`/`cpu_base`/`host_tid`/`ctxt_base`, calls `sched::host_started` (applying nice, ioprio with reuse reset, cgroup-clamped affinity), resolves `CodeSpace` + `DiskLoads`, builds `Fast`, then runs `load_disk` + `Dbt::attach` unlocked.
- `Machine::cpu_time_ns` sums `Kernel.cpu.total_ns` and live tasks' `cpu_ns` under BKL (excludes UI/timer CPU). `Machine::rootfs_stats` resolves under one BKL (`Offline::HostStat`, keeping mount expiry): `Some(Stat)` for store/overlay, `None` for `ENOENT`/`ENOTDIR`, `EOPNOTSUPP` for guest-only nodes.
- `Machine::poll` drains `changed_dirs` (or disables/clears when false), optionally runs `sample_rootfs_stats`, samples `live_processes` + `guest_cpu_time_ns`, and drains `listens`/`kills`/`power` last so VFS panics do not lose events; `Machine::restore_kills` prepends drained kills back on JNI failure. `Machine::trim_memory` snapshots live `DbtSpace`s under BKL and calls `DbtDiskCache::persist_live_spaces_for_trim` off-BKL before `trim_dbt_pool()` and `native::clear_exec_cache()`, clearing `file_maps`/`vfs` and syncing the store. `truncate_host_object` locks matching-store kernels in `RUNNING` order across scoped threads, runs `Mm::file_truncated` + `Mm::sync_except(None)`, and calls `display::with_shm_shrink_lock(file, 0, || file.set_len(0))` before unlock.

### clone and clone3

- `alloc_tid`: sequential `< pid_max` (default `4 << 20`, writable `pid_max_min()..=PID_MAX`), wrapping to `RESERVED_PIDS` (300, or `INIT + 1`); `ns_last_pid` clamps to `(INIT + 1)..=pid_max`. `choose_pid` validates `clone3` `set_tid` levels (`1..pid_max`, 1 for empty child pidns, `CAP_SYS_ADMIN`/`CAP_CHECKPOINT_RESTORE` in level owner, `EEXIST` if taken).
- `clone` uses low 32 flag bits (`CLONE_PIDFD | CLONE_PARENT_SETTID` -> `EINVAL`). `clone3`: `64 <= size <= PAGE_SIZE` (`EINVAL` < 64, `E2BIG` > page or non-zero past 88 B), rejecting unknown flags, `CLONE_DETACHED`, `exit_signal > 64` or with `CLONE_THREAD`/`CLONE_PARENT`, `CLONE_SIGHAND | CLONE_CLEAR_SIGHAND`, mismatched `stack`/`stack_size`, `set_tid_size > MAX_PID_NS_LEVEL`, `CLONE_PIDFD | CLONE_PARENT_SETTID` if `pidfd == ptid`, bad `CLONE_INTO_CGROUP` (`< 88` `EINVAL`, non-cgroup2 `EBADF`). Invalid flag combos give `EINVAL` (`CLONE_INTO_CGROUP | CLONE_THREAD` cross-cgroup -> `EOPNOTSUPP`).
- Limits: `RLIMIT_NPROC` counts live tasks/kernel `ruid` across user namespaces (`ruid == 0`, `CAP_SYS_RESOURCE`, `CAP_SYS_ADMIN` exempt); `threads_max` binds all (`EAGAIN`; `20..=0x3fffffff`); cgroup `pids.max`/freezer checked pre-`choose_pid`. `Machine::spawn` skips limits.
- `mm` is shared (`CLONE_VM`), forked via `native::execute_fork` off-BKL when parent is native (copying native metadata via `Mm::fork_native`, setting `g.native_proc` and `NativeThread::new_fork_child`, and skipping `vdso_syscalls()`), or quiesced/forked (`kernel/cow`); `fds`/`fs` shared or copied (`nr_open` cap). For native `CLONE_VM`, `do_clone` allocates a child slot on the parent's `NativeProc` (`NativeThread::new_clone_child(..., shared_tg = !thread)`), sets `task.native_exec = true` and `sync.set_native_ids(host_pid, 0)`, and stages `ACT_CLONE_THREAD` (aborting via `native::abort_unstarted_clone_child` if ptrace stops/kills before staging; `CLONE_VFORK` waits inside `native::run_loop`). Child inherits regs (`x[0] = 0`), opt stack/TLS, `sigmask`, `comm`, `cred`, sched/uclamp/timerslack/ioprio/affinity, `no_new_privs`, `seccomp`, ptrace options (`CLONE_VM` w/o `CLONE_VFORK` clears `altstack`).
- `register_pid` installs CLOEXEC `pidfd` (`PIDFD_THREAD` on `CLONE_PIDFD | CLONE_THREAD`), calls `task::start` (joins `group.threads`, `mm.add_user`, `k.groups`/`k.tasks`, `cgroup::task_changed`; releases pid/pidfd on fail). Ptrace reports `PTRACE_EVENT_FORK`/`VFORK`/`CLONE`. `CLONE_VFORK` calls `cgroup::enter_frozen`, waits via `wait_alone` until `vfork_done`/`killed`, clears `Task::frozen` unless group freezing, reports `PTRACE_EVENT_VFORK_DONE`; child keeps `Task::vfork` until `release_mm`.

### Run loop

- Native dispatch: when `task.native_exec.get()` is true at startup or at the top of `task::run`, `run` clears `in_guest`, drops any attached `Dbt`, and enters `native::run_loop`: `NativeExit::Exit` breaks to `task::exit`, while `NativeExit::ToDbt` refreshes `generations`/`Fast` and attaches `Dbt` via `space_of` (`Tier::Dbt | Tier::DirectArena | Tier::Native`). Space-change and `Flow::Exec` re-attach skip when `task.native_exec.get()`.
- Entering guest (`!in_guest`): `shared.resume_checks()`, `entry.leave()`, `in_guest = true` (`Relaxed`), `fence(SeqCst)`, `Relaxed` generation loads (`space -> tlb -> code`), re-attaching `Dbt` via `space_of` on `space` change (`Tier::Dbt | Tier::Native` -> `mm.code_space`, `Tier::DirectArena` -> `mm.code_space_with_arenas(..., Some(&mut k.direct_arenas.borrow_mut()))`), `cpu.tlb_flush()` on `tlb` change, invalidating `CodeLog::since` ranges or flushing `Dbt` on `code` change. Non-sleeping fast syscalls stay `in_guest`, polling `generations.code` when `dbt.is_some()` (TLB/space changes kick `cpu->pending`).
- Execution: `PTRACE_SINGLESTEP` clears `arena_step_once` and runs `Cpu::step` (`clear_exclusive()` + `ptrace::step_done`); else if `arena_step_once` is set (cleared immediately, and also cleared on `Flow::Exec`), runs one instruction via `cpu.step()` (Tier 0 soft-MMU, resuming Tier 1 on `None`); else `Dbt::run` (unless `hw_breakpoints_active()`) or `Cpu::run`.
- `Exit::Svc` tries `Fast::syscall` under `bug::catch`: `InGuest` continues; `LeftGuest` clears `in_guest` and re-enters header; `Fallback` sets `KernelEntry` (unless set by fast sleep), clears `in_guest` (`Release`), marks `kernel::doing`, locks BKL, calls `handle`.
- `handle` handles `killed`, `ivau_page` (`invalidate_code` takes page 0 directly), `Svc` (clears `fast_sleep` after), `Kick`, `Undefined` (`SIGILL`), `Breakpoint`/`Watchpoint`/`HwBreakpoint` (`SIGTRAP`), `Alignment`/`StackAlignment` (`SIGBUS`), `HostFault` (aborts the host process with an internal-error diagnostic when `!bug::contain()`, else `bug::kill`), and `Page` faults (`cow_break`, `translate`, `try_fault_in`, FUSE `fill`, past-EOF `SIGBUS`, `grow_stack`, else `SIGSEGV`/`SIGBUS` with synthesized ESR; every recovered non-`Exec` fault path — excluding `EINTR` from FUSE `fill` — calls `ensure_arena_mirrored(addr, need)` and sets `arena_step_once = true` on `ArenaMirrorOutcome::Unmirrorable`). `Flow::Exec` refreshes `generations` and re-attaches `Dbt`; `Flow::Exit` runs `ptrace::exit` + `flush_at_exit`; `Flow::Continue` propagates `arena_step_once` and drains `take_disk_loads()` -> off-BKL `load_disk`; `Fast::refresh` checks each handled exit.

### Syscall dispatch and sweeps

- Under BKL: saves `orig_x0`, `cx.grow_stack_to(sp)`, `ptrace::syscall_start`/`syscall_entry` (`NO_SYSCALL` pre-sets `ENOSYS`), `seccomp::check` (`Run`/`Skip`/`Restart`/`Exit`). Translates pid args (`NO_PID = 0x3fff_ffff`), starts FUSE token, prefaults buffers into FUSE maps, enters `InSyscall`, and wraps potentially FS-mutating syscalls in RAII `Shared::ovl_mutation_guard` (`OvlMutationGuard`, skipped only when `should_skip_ovl_invalidate` holds via `fast::is_non_fs_mutating_syscall` or non-overlay non-Store-backing fd/munmap checks; `fchmod`/`fchown` skip only node-less, pseudo, or unpinned-tmpfs fds). `read_path_buf` reuses `Task::native_inline_path` on untraced non-seccomp native syscalls.
- Handler retries `FUSE_RETRY` up to `16384`× (`EIO` past limit), invalidating native inline I/O before each retry and serving `mm::take_wanted()` via `fuse::fill` or `vfs::fuse::serve` (`ExecOpens`). `exit`/`exit_group`/`rt_sigreturn` return before sweeps/`Mm::sync`. Failed exec closes `exec_opens`.
- `post_syscall_sweeps` checks `tl_sweep` (`FUSE_RELEASED`/`UNIX_DEFERRED`/`VFS_RELEASED`/`EPHEMERAL_CLOSED`/`INODE_RELEASED`, with `INODE_RELEASED` recording up to 16 specific inodes or `Any` in `ReleasedInos` only when `EVICTABLE_INODES != 0`), `Vfs::has_sweep_work`, `Kernel::ipc_dead`, `cgroups.has_pending`, `fuse::SWEEP`, `mm::has_unmapped_fills` in one branch; when dirty, runs: (1) `fuse::flush_released`, (2) `unix::collect_deferred`, (3) `fuse::sweep`, (4) `mount::collect_released` (detached mounts, and when `check_ephemeral`, `ReleasedInos`, or `has_inode_sweep()`, unlinked tmpfs, store releases, ephemeral memfds with `Kernel::seals` cleanup, closed sparse memfd sizes), (5) `collect_ipc`, (6) `mount::sweep_overlays`, (7) `cgroup::notify_changes`.
- Drops `InSyscall`; exec runs `mm.sync` then `exec_done`; normal syscalls translate result pids, call `poll::drained` on `EAGAIN`/short I/O, propagate sticky `native_inline_io` flush faults and flush staged inline writes before any stop/signal/PC-or-SP redirect, write `x[0]`, run `mm.sync` if `needs_sync()`, then `syscall_exit`, `syscall_stepped`, `signal::deliver`. `copy_result`/`retry_user_pages` handle cold FUSE output pages post-consumption; `Cx::{read_user,write_user,write_user_partial,wait_for,unlocked}` enforce strict write-ordering, sticky `EFAULT` propagation, and BKL-release/blocking invalidation over `Task::native_inline_io`.

### Exit, reparenting and reaping

- `begin_exit` is idempotent before `PTRACE_EVENT_EXIT`; last live thread sets `g.exiting` + `g.single_exit = true`.
- `task::exit` scopes its entire BKL-held cleanup inside one block (taking `task.native` inside the BKL so every BKL-owned `Rc` including `vfs` and `CURRENT` drops before `k` unlocks, then dropping the `Send` `NativeThread` outside the BKL so any final `NativeProc::drop` `waitpid` never blocks under BKL). Under BKL: core regs, `dbt_stats`, `cpu_self`, `leader_exit` + `leader_serial`, last-thread `sample_rss`, `release_mm` (for non-native `Mm`, runs robust list and shared-mm `clear_child_tid` futex wake; native threads handle `clear_child_tid` in helper `ACT_EXIT_THREAD`; always completes `vfork_done` (`Arc<AtomicBool>`) + `Task::vfork = false` + `signal_later`, `mm.remove_user`; panic salvage completes `vfork_done`/`remove_user`), `ptrace::tracee_exited`, `seccomp::exited`. If `mm.has_fills()`, `flush_mappings` flushes FUSE off-BKL. Removes from `k.tasks`, `release_pid`, `futex::pi_owners_exited`, `ipc::reap_shm`, `g.threads`, `cgroup::task_changed`.
- Non-last thread hands `parent_thread == tid` children to `alive_thread`, sends `pdeathsig`, retargets signals, participates in group stop, releases `sem_undo` if last sharer.
- Last thread runs `finish_group`: clears `g.native_proc = None` so zombies do not pin helper processes; (1) release `aio`; (2) if pidns init, set `ns.dead` + `SIGKILL` members; reparent children to nearest `child_subreaper` in same pidns level, else live pidns init, else `INIT` (`exit_signal = SIGCHLD`, updating `cg.native_proc.update_ppid(new_vppid)` for reparented native children, `fast_changed` on live `ppid` change, `INIT` reaps zombies, `exit_tracer` deduplication, else `hand_to_parent`); (3) `pdeathsig`; (4) `sem_undo`; (5) `release_ctty`. Pidns init with live members defers `finish_reported` via `hold_reaper` until all others are reaped.
- `finish_reported` (6–9): updates `k.watched`, calls `ptrace::group_finished` (else `hand_to_parent`), `ptrace::tracer_exited`, `SIGHUP`+`SIGCONT` to newly orphaned stopped pgrps, wakes `wake::CHILD` (+ `wake::WATCHED`). `hand_to_parent` reaps immediately for `INIT`, explicit `SIG_IGN`, or `SA_NOCLDWAIT`. Final cleanup: `mqueue_closed`, resets `task.ns = k.init_ns`, drops `(group, task)`, `fuse::flush_released`, `unix::collect`, `collect_unused`, `collect_ipc`, `cgroup::prune_removed` + `notify_changes`, wakes `wake::EXITED`, clears `CURRENT`.
- `wait4`/`waitid` (`pid == i32::MIN` -> `ESRCH`) support `P_PIDFD` (leader pidfds only), `WNOWAIT`, `__WNOTHREAD`, `exit_tracer` holds, `tracees`, and `trace_exits`. `pidfd_open` (`PIDFD_THREAD = O_EXCL`) and `pidfd_getfd`; non-leader execve takes leader identity and retires its thread pidfd.

### The BKL

- `Shared::lock` tries `try_lock`, else `<= (host_cpus / 2).clamp(1, 4)` spinners spin `<= 30 us` on cache-line-isolated `Hold::held`, else `Mutex::lock`. `Bkl::new` closes fast-pipe admission, waits for entrants, updates `HoldInfo`, sets TLS `HELD`, calls `mm::defer_unmaps()`.
- `Cx::unlocked` asserts 0 borrows (`cell::assert_none_held`), sets `sleeping`, drops BKL, runs `Send` closure under `Relock`. `Bkl::drop`: (1) `tty::has_closed()` -> `hang_up_closed`; (2) `ipc_dead` -> `collect_ipc`; (3) `flush_wakeups` (direct wake on panic); (4) stores `pipe_watch_mask()`, reopens admission, clears `held`/unlocks/`HELD`, calls `pool::notify_pending()`, `flush_signals()`, `mm::release_unmapped()`, `mm::spare::refill()`.

### Fast path (`syscall::fast`)

- Unlocked when `!traced`, `ivau_page == 0`, `!syscall_traced`, `!stepping`, and seccomp allows (`!seccomp_on`, `vdso::clock_stub_at`, or `seccomp::always_allowed`):
  - `futex`: `WAIT`/`WAKE`/`WAIT_BITSET`/`WAKE_BITSET` (`FUTEX_PRIVATE_FLAG` skips `shared_maps`; timed early wake passes `Expiry` via `fast_sleep`).
  - `pipe_io` (`read`/`write` on anon pipe) and `tty_write`/`tty_writev` (`<= 8` iovecs, `<= 4096` B) on fg PTY slave (`fast_epoch`/`fd_epoch` match, `!pipe_watched`, `FastPipeGate`, `host_wake` post-gate; hashed Bloom bits isolate watched epoll objects).
  - `ppoll` (`nfds <= 64`, no `sigmask`, `Fast::inets`/`Fast::pipes`, zero-timeout `hal::poll`), `recvfrom` (`SOCK_STREAM`, `len > 0`, `addr == 0`, `flags & !MSG_DONTWAIT == 0`, zero-timeout `POLLIN` -> `EAGAIN`), `getpeername` (`SOCK_STREAM`, `sockname == ENOTCONN`).
  - `nanosleep`/`clock_nanosleep` (`REALTIME`/`MONOTONIC`/`BOOTTIME`, `0 | TIMER_ABSTIME`, `fast_sleep` on early wake), `clock_gettime`/`clock_getres`/`gettimeofday`, `sched_yield`, ID queries (`172..=178`).
  - `newfstatat`/`statx`/`readlinkat`/`faccessat`/`faccessat2`: gated by `fast_epoch` and `Paths` (`ROOT_MOUNT`, `Cached::usable`, `cred.in_init_user_ns()`). Rebuilt under BKL on `fast_changed()` (which also invalidates `ovl_stat`).
  - Native inline fast path (`Fast::native_syscall`): serves `newfstatat`/`statx`/`readlinkat`/`faccessat`/`faccessat2` and read-only `fstat` (`FastRoReg` gated by `ro_reg_epoch`) without the BKL on both persistent `ROOT_MOUNT` (`Cached::stat_ino` / `Cached::{stat,readlink,access}`) and OverlayFS container roots (`OverlayStatCache` keyed by `OvlStatKey` excluding volatile/unnormalized paths and child user namespaces, populated post-BKL via `record_native_stat_cache` only when `Vfs::walk_in` reported `pure_ovl`).

### Waiting and waking

- Host-fd waits use `Event::poll_with` (`ppoll`); fd-less waits use `Event::wait` (`FUTEX_WAIT_PRIVATE`). `block_for` asserts 0 borrows, registers `(event, interest, Wanted)` (updating `pipe_watch_dirty` on `wake::FILE` + `affects_pipe_watch_mask()`), drops BKL, waits/polls, relocks, clears `Event`, deregisters. `PENDING` buffers wakes per thread (ignored if `HELD == 0`) and flushes at `Bkl::drop`. `/proc/<pid>/stat` reads `Task::asleep()` (`sleeping && !event.is_signaled()` -> `S` else `R`).

### Scheduling, accounting and misc calls

- Nice (raised floor `-4`; `SCHED_IDLE` -> 19), affinity (`<= 64` CPUs, cgroup-clamped), and ioprio (`CLONE_IO` shared; RT -> host BE) apply to host threads; RT policies (`FIFO`/`RR`/`DEADLINE`) record only. `SCHED_RESET_ON_FORK` resets RT children and `uclamp`.
- `SCHED_EXT` has range `0..=0` (`EINVAL` in `sched_setscheduler`/`sched_setattr`). `set_policy` enforces target soft `RLIMIT_RTPRIO`, `RLIMIT_NICE` leaving `SCHED_IDLE`, and forbids clearing `SCHED_RESET_ON_FORK`; `set_deadline` checks init-ns `CAP_SYS_NICE` and `1024 <= runtime <= deadline <= period`; `sched_setattr` (`48..=4096` B, `KEEP_POLICY`/`KEEP_PARAMS`, `uclamp`) validates `set_policy(..., false)` before `setpriority` without committing partial state. `sched_rr_get_interval`: 100 ms `SCHED_RR`, else 0.
- `getrusage` throttles RSS to 10 ms (`sample_rss_at_exec` skips fresh `!execed` mincore); `times`; `prlimit` (`NOFILE` hard `<= nr_open`); `sethostname`/`setdomainname` (`0..=64` B, UTS `CAP_SYS_ADMIN`); `getcpu`; `sysinfo`; `getrandom` (`64 KiB` chunks); `kcmp` (`may_ptrace` both tids).

## Dependencies (inbound / outbound)

### Inbound

- `syscall/mod.rs`, `kernel/{boot,time,bug,signal,ptrace,procfs,mmu,dbt-cache,native,mount,exec,ns,poll,tty,files,fileio,futex,ipc,locks,net,unix,aio,inotify,cgroup,cred}`, CLI/Android hosts (`Machine`, `HostPoll`).

### Outbound

- `engine`, `engine/{dbt,mmu}`, `kernel/{mm,cow,hostmem,mmu,dbt-cache,native,oom,bug,exec,ns,futex,time,boot,vfs,mount,fuse,cred,cgroup,ipc,aio,signal,ptrace,vdso,poll,tty,unix,display,procfs,inotify}`, `appine_hal`, `std`.

## Invariants and gotchas

- Lock order: BKL -> futex bucket lock(s) (ascending); never reverse. `truncate_host_object` locks distinct kernels in `RUNNING` order on separate host threads.
- Touch/clone/drop `Rc`/`RefCell` objects (incl. `CURRENT` at exit) only under BKL; hold zero `cell::RefCell` borrows across `block_for` or `Cx::unlocked`.
- Wake-ups fire post-BKL and `Event`s are level-triggered (waiters must loop); `note_wake` ignores `HELD == 0`.
- `Task` leaves `Kernel::tasks` and `Mm` users under BKL before freeing `Cpu`; `begin_exit` / `exit_started` prevent duplicate `PTRACE_EVENT_EXIT`.
- Fast path must never touch guest memory after clearing `in_guest`; single-stepped tasks fall back. Mutators of creds, tids, live `ppid`, `RLIMIT_NOFILE`, mounts/cwd/root, `pgid`/`sid`, or `uid_map`/`gid_map` must call `fast_changed()`.
- `invalidate_code` accepts page 0 directly; `FUSE_RETRY` handlers must not mutate irreversibly before final walk; sweep producers must set their dirty flag; `InSyscall` drops before stops.
- Clear `Task::vfork` with `vfork_done`, clear `leader_serial`/`leader_no_new_privs` with `leader_exit` on non-leader execve, and keep `sched_setattr`'s `setpriority` independent of uncommitted `t.sched`.

## Confirmed bugs / technical debt

- `kcmp(KCMP_SYSVSEM)` hardcodes `(0, 0)` instead of comparing `TaskState::sem_undo`.
- `syscall::sched::target` returns `Ok(None)` for zombies/leader-exited processes and `cred_of(None)` returns `Cred::root()`, causing `sched_setscheduler`/`setparam`/`setattr`/`setaffinity` on a non-root user's own zombie/leader-exited process to fail `EPERM` (and affinity to fall back to `online_cpus()` instead of the cgroup mask).

## Open questions

- Is counting `RLIMIT_NPROC` by kernel `ruid` across user namespaces intended?

## To verify

- Linux 6.1/6.12 comparisons from external kernel source (`eligible_child`, `copy_process` exit signals, `zap_pid_ns_processes`, `sched_setattr` keep/uclamp flags, `INIT_RLIMITS`).
