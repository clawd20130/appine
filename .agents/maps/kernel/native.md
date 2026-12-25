# kernel/native Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/native.md` for the paired decision history (not yet created).
>
> Verified: 2026-12-26 (full mapping: direct source inspection of `core/kernel/src/native.rs`, `core/kernel/native_guest/{guest.c,guest_asm.S,protocol.h}`, and integration call sites)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `NativeThread`/`PendingAction` compile-time `Send` with `Arc<AtomicBool>` `vfork_done` and BKL-scoped `task::exit` drop)

## Responsibilities

`kernel/native` implements Appine's Tier 3 ARM64 Native Execution Backend: running unmodified AArch64 Linux binaries natively inside a freestanding, Bionic-free static-PIE helper process (`libappine_native_guest.so`) below `256 GiB` while reusing `core/kernel` for VFS, file descriptors, pipes, sockets, signals, process tree, and `/proc`. It owns helper discovery and launching (including in-place APK launch via `/system/bin/linker64`), bounded helper-process pooling with automatic Tier 1 DBT fallback, ELF bootstrap over an `SCM_RIGHTS` control socket, shared-memory spin-then-futex RPC, IP-filtered stacked `seccomp-bpf`, load-time Fast-SVC `.text` trampoline rewriting and immutable ID caching, helper-local memory/futex/clock syscalls, native `clone`/`vfork`/`fork`, zero-copy fd/GPU/ALSA mapping handshakes, cross-process guest uaccess (`process_vm_readv`/`process_vm_writev`), and filtered `/proc/<pid>/maps` rendering.

Root: `core/kernel/src/native.rs`, `core/kernel/native_guest/{guest.c,guest_asm.S,protocol.h}`.

Outside the module: `Machine::start`/`spawn` Tier 3 wiring (`kernel/boot`), `Tier::Native`/`ThreadGroup::native_proc`/`Task::{native_exec,native}`/`TaskSync::native_host_ids`/run-loop switching (`kernel/process`), `Prepared::plan_native_with_page_size`/`build_native_stack`/`execve` takeover (`kernel/exec`), `Mm::{native_pid,native_maps}`/uaccess/mmap/munmap routing (`kernel/mm`), `Mapping::backing_fd` (`kernel/files`, `android/gpu`), `/proc/{cpuinfo,<pid>/maps,<pid>/*_map}` hooks (`kernel/procfs`), native signal delivery/frame VA checks (`kernel/signal`), APK helper build/verification (`android/build`), and CLI/Android Tier 3 tests (`harness/cli`, `android/tests`).

## Key types

### Rust host side (`core/kernel/src/native.rs`)

- `NativeMode` — `Disabled | Always | Auto` parsed from guest `envp` (falling back to host `APPINE_NATIVE_EXEC`, default `Auto`); `fast_svc_enabled` similarly resolves `APPINE_NATIVE_FAST_SVC` (default `true`), and `max_native_procs` resolves `APPINE_NATIVE_MAX_PROCS` (default `16`, `0` = unlimited).
- `HelperLaunch` — `Direct { exe }` (extracted or host-filesystem executable) or `AndroidLinker { linker, target }` (`/system/bin/linker64 <apk>!/lib/<abi>/libappine_native_guest.so` for `jniLibs.useLegacyPackaging = false`).
- `ProcReservation` — RAII CAS reservation against `ACTIVE_PROCS`; committing transfers ownership to `NativeProc`, while dropping uncommitted releases the slot.
- `ShmMapping` / `SlotRef<'a>` — host `memfd` (`appine-native-shm`) mapping of `NativeShm` (`NativeShmHeader` 64 B + `128` × `NativeSlot` 1024 B) accessed via raw field projections (`addr_of!`/`addr_of_mut!`) to avoid aliased `&mut` references during concurrent helper access.
- `NativeProc` — `Arc`-shared helper process handle (`host_pid`, `direct_child`, `max_procs`, `reaped`, `clean_exit`, `exit_status`, `active_threads`, `shm`, `ctrl_op: Mutex<OwnedFd>` serializing `SCM_RIGHTS` handshakes, `id_state: Mutex<IdCacheState>`, `slot_alloc: Mutex<[bool; 128]>`). `Drop` decrements `ACTIVE_PROCS`, `SIGKILL`s unless `!direct_child && clean_exit`, and `waitpid`s direct children.
- `NativeThread` — per-thread handle in `Task::native` (`proc`, `slot_idx`, `shared_tg`, `counted_exit`, `reset_slot_on_drop`, `pending_fork_resume`, `in_rpc`, `pending_action: Option<PendingAction>`).
- `PendingAction` — deferred helper action staged by syscall handlers (`MapFd`, `MapAnon`, `CloneThread`) and executed by `run_loop` after releasing the BKL.
- `SpawnedNative` / `NativeExit` — bootstrap output returned by `spawn_and_load` (`proc`, `host_pid`, `host_tid`, `entry`, `sp`, layout ranges, `auxv`); run-loop exit outcome (`Exit | ToDbt`).

### C/ASM helper side (`core/kernel/native_guest/`)

- `NativeShmHeader` (64 B) / `NativeSlot` (1024 B) / `BootHello` (48 B) / `BootMsg` (56 B) (`protocol.h`) — wire-ABI structs verified with `_Static_assert` on both sides (`NATIVE_SHM_MAGIC = 0x41504E56` `"APNV"`, `NATIVE_SHM_VERSION = 1`, `NATIVE_MAX_SLOTS = 128`).
- `ThreadCtx` (`guest.c`) — lives at offset `0` of each thread's `256 KiB`-aligned sigaltstack (`[0..4096)` outside registered `[4096..256 KiB)` `sigaltstack`, recovered via `sp & ~0x3ffff`): `slot_idx`, `ready_flag`, `alive_tid` (+8, cleared by host `set_tid_address` on exit), `guest_tid`, `pending_kick`, `fault_recover_pc` (+24, used by `safe_copy_from_guest`/`safe_store_u32_guest`), `start_regs: GuestStartRegs` (800 B), and `fast_frame: FastSvcFrame` (832 B at +1024).
- `FastIsland` / `FastSvcIslandHdr` (`guest.c`) — up to `FAST_ISLAND_CAP = 128` seqlock-protected trampoline islands mapped within `+/-64 MiB` of patched ELF executable segments; `TrackedVa` (`TRACKED_VA_CAP = 512`, `VA_FLAG_{TRACKED,PINNED,SHARED}`) tracks kernel-labeled, pinned GPU/ALSA, and `MAP_SHARED` ranges; `FreeVa` (`FREE_VA_CAP = 256`) coalesces freed guest VA ranges.

## Public entry points

- Public crate export (`core/kernel/src/lib.rs`): `native_supported()` (`native::is_supported()`) — `cfg!(target_arch = "aarch64") && Dbt::is_supported() && resolve_helper_launch(None).is_some()`.
- Kernel-internal API (`native.rs`): `host_page_size`, `host_hwcap`, `host_hwcap2`, `resolve_helper_launch`, `reserve_for_exec`, `fast_svc_enabled`, `should_scan_fast_svc_lib`, `spawn_and_load`, `execute_fork`, `abort_unstarted_clone_child`, `run_loop`, `kick_thread`, `vm_read`, `vm_write`, `vm_read_cstr`, `vm_read_cstr_into`, `read_proc_maps`, `NativeProc::{set_ids, update_ppid, update_creds, disable_id_cache, host_pid}`, `NativeThread::{new_main, new_fork_child, new_clone_child, alloc_child_slot, stage_map_fd, stage_map_anon, stage_clone_thread, finish_for_exec_into_proc, has_pending_action}`.
- Assembly/helper entry points (`guest_asm.S`, `guest.c`): `_start` -> `guest_helper_main`, `enter_guest_initial`, `host_clone_thread`, `host_rt_sigreturn`, `host_sigreturn_frame` (called by `jump_guest_regs`), `safe_copy_from_guest`, `safe_store_u32_guest`, `native_fast_svc_entry` -> `fast_svc_dispatch`, `guest_sigret_stub_{start,end}`, `fast_svc_{island_dispatch,stub_template}_{start,end}`.

## Data flow / lifecycle

### Admission, helper discovery, and bootstrap

- `reserve_for_exec` activates only when `tier.uses_native()`, `helper` is resolved, `NativeMode` permits the target (`Always`, or `Auto` and `is_auto_eligible(exe_path)` excluding lightweight shells, coreutils, and system/container/desktop plumbing daemons), the task is neither ptrace-traced nor seccomp-enabled, and `ProcReservation::try_acquire(max_procs)` succeeds. Any failure falls back seamlessly to Tier 1 DBT.
- `resolve_helper_launch(override_path)` validates only the explicit override when supplied (no fallback); otherwise uses `dladdr` on `helper_path_anchor` to locate sibling `libappine_native_guest.so` beside `libappine.so`, returning `AndroidLinker` when the path contains `!/` or ends in `.apk` (checking APK `R_OK` and `/system/bin/linker64` `X_OK`) or `Direct` (`X_OK`).
- `spawn_and_load` runs off-BKL: plans segments via `Prepared::plan_native_with_page_size(host_page_size())` (enforcing `< 256 GiB` layout and host-page alignment/RELRO rules), creates `ShmMapping` (initializing `slots[0].state = SLOT_IDLE`, `slots[1..128] = SLOT_FREE`) and a `SOCK_SEQPACKET | SOCK_CLOEXEC` control pair, and dispatches `fork()` + async-signal-safe `dup2` (`fd 3` SHM, `fd 4` ctrl) + `close_range(5..)` + `execve` on a lazily started persistent `"native-spawner"` OS thread so `PR_SET_PDEATHSIG(SIGKILL)` binds to a process-lifetime host thread.
- In `guest_helper_main`: parses host auxv (`AT_PAGESZ`, `AT_HWCAP`, `AT_HWCAP2`, `AT_SYSINFO_EHDR`), sets `g_has_sme`, closes fds `>= 5`, aborts (exit 119/120) if helper/stack/vDSO/SHM land below `256 GiB`, unmaps `[64 KiB, 256 GiB)`, sets `PR_SET_PDEATHSIG(SIGKILL)` and `PR_SET_PTRACER(PR_SET_PTRACER_ANY)`, maps SHM, and sends `BootHello`.
- Host validates `BootHello`, caches real host `AT_HWCAP` and `AT_HWCAP2` (masking `BTI`/`MTE`/`MTE3`, preserving `SME1`), sends `BOOT_CMD_MAP_SEG` for every main/interpreter `PT_LOAD` (memfd fallback when no host `File`; setting `BOOT_GO_FLAG_FAST_SVC` on interpreter segments, static binaries without `PT_INTERP`, and dynamically linked main segments `<= 4 MiB`), `BOOT_CMD_MAP_STACK` (`[STACK_TOP - 8 MiB, STACK_TOP)`), builds and `vm_write`s the initial stack with real host `AT_HWCAP*`, `AT_PAGESZ = host_page`, and host `AT_SYSINFO_EHDR`, and sends `BOOT_CMD_GO`.
- On `BOOT_CMD_GO`, the helper maps the 1-page RX guest `rt_sigreturn` stub at `SIGRET_STUB_VA` (`0x3f_f800_0000`), runs deferred Fast-SVC `.text` patching on queued executable `PT_LOAD` segments (`MAX_BOOT_SEGS = 64`), flushes I-cache and applies final cumulative page permissions, allocates slot 0's `256 KiB`-aligned sigaltstack, resets all `linker64`-inherited signal handlers/masks, installs `SIGCHLD` (`SIG_IGN | SA_NOCLDWAIT`), `SIGSYS`, `SIGUSR2`, and synchronous fault handlers (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGTRAP`), installs the 6-instruction `seccomp-bpf` filter (`arch == AUDIT_ARCH_AARCH64 && (ip >> 32) >= 0x40 -> ALLOW`, else `SECCOMP_RET_TRAP`, with `SECCOMP_FILTER_FLAG_TSYNC`), acks `BOOT_CMD_GO`, and jumps via `enter_guest_initial`.

### Fast-SVC rewriting and helper-local fast syscalls

- `patch_elf_exec_segment` (when `g_fast_svc_enabled`) scans ELF64 LE AArch64 `SHT_PROGBITS | SHF_EXECINSTR` sections (`e_shnum <= 256`) for `svc #0` (`0xd4000001`), skipping sites immediately preceded by `mov x8/w8, #imm` for `exit`, `exit_group`, `rt_sigreturn`, `munmap`, `clone`, or `clone3` (up to `MAX_PATCH_SITES = 2048`). It maps an anonymous RW island within `+/-64 MiB` (`map_near_locked`, avoiding `brk`, `g_sigret_va`, and existing islands), verifies `+/-128 MiB` ARM64 branch range for every site before mutating code, rewrites each `svc #0` to `b stub_i`, flushes I-cache, `mprotect`s the island RX, and publishes it under the slot's seqlock.
- `native_fast_svc_entry` handles `getpid..getegid` (`172..177`) and single-threaded `gettid` (`178` when `g_ever_multithreaded == 0`) directly from `g_shm->hdr.ids` when `id_valid != 0` with zero `NZCV` clobber. Otherwise it resolves `ThreadCtx` (direct `g_altstacks[0]` when single-threaded, else host `SYS_gettid` + `g_tid_hint[tid & 255]` + scan), saves guest GPRs/NZCV/TPIDR/FPCR/FPSR into `tctx->fast_frame` (outside the sigaltstack), switches SP to the host altstack, runs `smstop sm` if `g_has_sme && SVCR.SM == 1`, saves `q0..q31`, and calls `fast_svc_dispatch`. Normal returns restore registers and return to the stub epilogue (`b S+4`); redirected returns (signals, `sigreturn`, `vfork` parent, or stack-overlapping `munmap`) exit via `jump_guest_regs` (host `SYS_rt_sigreturn` on a synthetic `k_rt_sigframe`).
- `try_local_syscall` (shared by `fast_svc_dispatch` and `sigsys_handler`) executes without cross-process RPC: cached IDs (`172..178`, using `tctx->guest_tid` for multi-threaded `gettid`), `futex` (VA-checked; `-EINTR` triggers `RPC_KICK` with `ERESTARTSYS` restart on unbounded `FUTEX_WAIT`/`WAIT_BITSET`), anonymous `mmap` (using `FreeVa` coalescing + top-down cursor in `[64 GiB, 220 GiB)`, reporting overwritten `VA_FLAG_TRACKED` ranges back to the kernel), `munmap` (cleaning up islands and deferring to kernel RPC if any `VA_FLAG_TRACKED` range was hit), `mprotect` (with Android 17 SELinux `PROT_EXEC` `-EACCES` copy-to-anon fallback using `safe_copy_from_guest`, skipped if `VA_FLAG_SHARED | VA_FLAG_PINNED | g_shared_va_overflow`), `brk` (`[g_brk_start, 64 GiB)`), `mremap` (strictly `< 256 GiB`, refusing to move `VA_FLAG_PINNED`, reporting overwritten/shrunk tracked ranges), `madvise`, `clock_gettime`/`clock_getres`/`gettimeofday`, `sched_yield`, `nanosleep`/`clock_nanosleep` (`-EINTR -> RPC_KICK`), `rseq` (`-ENOSYS`), and `prctl(PR_SME_GET_VL | PR_SVE_GET_VL)`.

### Shared-memory RPC loop, signals, faults, and memory mappings

- Helper `rpc_exchange` and host `wait_slot_req` pair `SLOT_REQ_READY`/`SLOT_RESP_READY` with `CNTVCT_EL0` time-bounded adaptive spinning on AArch64 (`40 us` active, dropping to `5 us` for blocking syscalls, `RPC_VFORK_WAIT`, or after waking from `FUTEX_WAIT`; `2000`-iteration fallback on non-AArch64) before `SeqCst`-ordered `FUTEX_WAIT`/`FUTEX_WAKE` (`wait_slot_req` polls with a 2 ms timeout while awaiting a cloned child's `host_tid`, then 200 ms with liveness/`waitpid(WNOHANG)` checks).
- `run_loop` handles `RPC_SYSCALL` (`syscall::dispatch`, refreshing `update_creds` or calling `disable_id_cache` on multi-threaded cred/ns syscalls `143..=152 | 97 | 268`), `RPC_KICK` (`signal::deliver` with optional `ERESTARTSYS` rewind), and `RPC_FAULT` (`signal::show_unhandled` + `signal::force` + `signal::deliver`). Async kicks arrive via `tgkill(SIGUSR2)`: if `pc >= 256 GiB` or inside an active Fast-SVC island (`pc_in_fast_island`), `sigusr2_handler` sets `tctx->pending_kick` and returns (interrupting blocking host futex/sleep without corrupting trampoline scratch registers); otherwise it enters `RPC_KICK` immediately.
- `PendingAction::MapFd` holds `proc.ctrl_op` across `send_ctrl_fds` (`dup_for_map` reopens `/proc/self/fd/<fd>` `O_RDONLY` for read-only/write-sealed `MAP_SHARED`) -> `ACT_MAP_FD` (always setting `MAP_FD_FLAG_ACK_VA`, plus `MAP_FD_FLAG_PINNED | MAP_FD_FLAG_NO_REWRITE` for GPU/ALSA mappings and `MAP_FD_FLAG_NO_REWRITE` for non-libc/ld-linux shared libraries per `should_scan_fast_svc_lib`) -> `wait_slot_req(RPC_MAP_DONE)`, then calls `finish_deferred_reply` to record `mm.native_record_map` and deliver any deferred signals. Private `PROT_EXEC` file maps in `ACT_MAP_FD` map anonymous RW, `pread_all`, patch Fast-SVC unless `MAP_FD_FLAG_NO_REWRITE`, flush I-cache, and `mprotect` to work around Android 17 SELinux restrictions on `app_data_file`.
- `PendingAction::MapAnon` replies `ACT_MAP_ANON`; `ACT_DELIVER_SIG`/`ACT_SIGRETURN` push full `CpuState` into the slot for `jump_guest_regs` or `ucontext` restore; `ACT_EXIT_THREAD` clears `clear_child_tid` via `safe_store_u32_guest` + host `FUTEX_WAKE` and sets `SLOT_FREE` before `SYS_exit`; `ACT_EXIT_GROUP` runs `SYS_exit_group`.

### Native `clone`, `vfork`, `fork`, `execve`, and `/proc/<pid>/maps`

- `CLONE_VM` (`pthread_create` and `vfork`): `do_clone` allocates a slot (`alloc_slot` waits for `SLOT_FREE`), constructs `NativeThread::new_clone_child(proc, child_slot, shared_tg = !thread)` (calling `acquire_shared_tg` so `hdr.id_valid` stays `0` while distinct guest thread groups share one helper), and stages `PendingAction::CloneThread`. The helper spawns a real host thread via `host_clone_thread` on a `256 KiB`-aligned altstack (`clone_child_entry` sets `alive_tid`/`g_tid_hint`/`set_tid_address`/`slot.host_tid`, copies `start_regs` into `fast_frame.regs`, unblocks signals, wakes parent, and enters `jump_guest_regs`). For `CLONE_VFORK`, the helper enters `RPC_VFORK_WAIT` (forcing `jump_guest_regs` on resume so parent never reads a child-clobbered guest stub frame), and `run_loop` blocks under BKL until `vfork_done` before calling `finish_deferred_reply`.
- Non-`CLONE_VM` `fork`: `execute_fork` (off-BKL) acquires a `ProcReservation`, creates child SHM + control socketpair, and holds `proc.ctrl_op` across `send_ctrl_fds` -> `ACT_FORK_PROC` -> parent `RPC_FORK_DONE`. The helper locks `g_mem_lock` + `g_ctrl_lock`, calls `SYS_clone(SIGCHLD)` for hardware CoW, and in the child clears `PR_SET_PDEATHSIG`, switches fds 3/4 to child SHM/ctrl, unmaps parent SHM and other threads' altstacks, resets `g_ever_multithreaded = 0` and slot 0, and posts `RPC_FORK_DONE` (which the child Rust thread drains via `pending_fork_resume`, populating `child_proc.set_ids` and replying `ACT_RESUME(0)`).
- `execve` / exit: `NativeThread::finish_for_exec_into_proc` replies `ACT_EXIT_GROUP` (when last non-`shared_tg` thread) or `ACT_EXIT_THREAD` and returns `Arc<NativeProc>` so the caller drops it off-BKL; `task::exit` similarly takes `Task::native` inside the BKL scope and drops the `Send` `NativeThread` only after unlocking (guaranteeing all BKL-owned `Rc`s drop before BKL release).
- `read_proc_maps` filters host `/proc/<host_pid>/maps` to `< GUEST_VA_LIMIT`, excises `SIGRET_STUB_VA..SIGRET_STUB_VA + host_page` (even when merged with adjacent VMAs), overlays `mm.native_maps` guest paths/inodes/offsets, and masks host offset/dev/ino/paths on unlabeled VMAs.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/boot` (`Machine::start_kernel` helper discovery, `Machine::spawn` native launch and fallback).
- `kernel/process` (`task::run` loop handoff, `task::exit`/`release_mm`, `TaskSync` native IDs/kicks, `ThreadGroup::native_proc` reparenting, `do_clone`).
- `kernel/exec` (`execve`/`execveat` reservation, off-BKL `spawn_and_load`, `finish_for_exec_into_proc`).
- `kernel/mm` (`vm_read*`/`vm_write` uaccess, `mmap`/`munmap` staging and `host_page_size`).
- `kernel/procfs` (`read_proc_maps`, `host_hwcap*`, `write_id_map` cred cache sync).
- `kernel/signal` (`SIGRET_STUB_VA`, `GUEST_VA_LIMIT`, `NativeThread::has_pending_action`, `TaskSync::kick_native`).
- `android/native` (`Native.isNativeSupported` / `Native.start` via `appine_kernel::native_supported`) and `android/build` (`BuildNativeGuestTask` compiles `core/kernel/native_guest/`).

### Outbound

- `kernel/{process,exec,mm,signal,ptrace,bug,cgroup}`, `engine` (`Cpu`, `CpuState`, `Dbt::is_supported`, `PAGE_SIZE`, `guest_hwcap*`), `hal` (`page_size`, `memfd`, `pwrite`, `fill_random`, `Event`), `libc`, Linux host `seccomp`/`process_vm_{readv,writev}`/`futex`/`clone`/`rt_sigreturn`/`/proc/<pid>/maps`, and Android `/system/bin/linker64`.

## Invariants and gotchas

- Helper code, initial stack, host vDSO, SHM, and all altstacks must map `>= 256 GiB` (`NATIVE_GUEST_VA_LIMIT`); the 6-instruction seccomp BPF filter allows syscalls solely by `arch == AUDIT_ARCH_AARCH64 && (ip >> 32) >= 0x40`, so any helper address below `256 GiB` causes infinite `SIGSYS` recursion.
- `libappine_native_guest.so` must have zero dynamic relocations, zero `DT_NEEDED`, no `PT_INTERP`, `DF_1_PIE`, and `16 KiB` `PT_LOAD` alignment (enforced by `BuildNativeGuestTask::verifyNativeGuestElf`) so `/system/bin/linker64` maps it cleanly without Bionic or `TPIDR_EL0` conflicts.
- `ShmMapping::create` must initialize `slots[0].state = SLOT_IDLE` before the SHM fd is ever sent to a helper, and `NativeProc::new_with_reservation` must not overwrite it (otherwise a forked child helper posting `RPC_FORK_DONE` early is clobbered and deadlocks).
- `proc.ctrl_op` must stay locked across the entire `send_ctrl_fds -> wake_guest_slot -> wait_slot_req` handshake for `ACT_MAP_FD` and `ACT_FORK_PROC` so concurrent threads never interleave `SCM_RIGHTS` FDs.
- `NativeProc::drop` may block in `waitpid` on direct helper children and must always run outside the BKL; `NativeThread` (and `PendingAction`, using `Arc<AtomicBool>` for `vfork_done`) is compile-time asserted `Send` so off-BKL drops can never touch a BKL-bound `Rc` or `RefCell`; non-direct forked helpers with `clean_exit == true` skip `SIGKILL` on drop to avoid killing a reused host PID.
- `ThreadCtx::fast_frame` sits at offset `1024..1856` inside `[0..4096)` (outside the registered `[4096..256 KiB)` `sigaltstack`) so async `SIGUSR2` delivery on the altstack cannot corrupt an in-progress Fast-SVC save/restore or cloned child's `start_regs`.
- `vm_read*`/`vm_write` and `signal::{setup_frame, restore_frame}` strictly enforce `< GUEST_VA_LIMIT` so a guest cannot read/write helper memory or jump above `256 GiB` to bypass seccomp.
- Helper-local `clock_gettime`/`gettimeofday` and host vDSO bypass guest time-namespace offsets (`vdso_syscalls` is skipped for native `Mm`); ptrace tracees and seccomp-active tasks stay in Tier 1 DBT; unpopulated FUSE `Fill` `mmap` returns `ENODEV`; overflowing `TRACKED_VA_CAP` (512) with shared/pinned entries sets `g_shared_va_overflow` and permanently disables `handle_mprotect`'s private copy-to-anon fallback for that helper process.

## Open questions

None.

## To verify

- On-device Android 17 `untrusted_app` (`targetSdk=37`) execution of `NativeExecTest` on 4 KiB and 16 KiB hardware: in-place `/system/bin/linker64 <apk>!/lib/arm64-v8a/libappine_native_guest.so` launch, SELinux `PROT_EXEC` copy-to-anon fallback on `app_data_file`, SME1 `smstop sm` on SME hardware, and zero-copy Venus GPU / ALSA `ACT_MAP_FD` mappings.
