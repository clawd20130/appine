# kernel/boot Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/boot.md` for the paired decision history.
>
> Verified: 2026-12-17 (full refresh: 12 claims independently verified — 12 confirmed, 0 partial, 0 refuted)
>
> Maintained: 2026-12-26 (targeted verification only since the full refresh; latest change: `MachineOptions::native_guest`, `Tier::Native` helper resolution in `start_kernel`, and native spawn with DBT fallback in `Machine::spawn`)

## Responsibilities

`kernel/boot` owns the host-driven kernel lifecycle: starting a machine and its built-in PID 1,
spawning host-started programs, running inittab's boot and shutdown plans, handling power
requests, and tearing the machine down.

Root: `core/kernel/src/inittab.rs`; in `machine.rs`, `MachineOptions`, `Stdio`, the
`Machine` owner and `SHUTDOWN_TIMEOUT`, `Machine::start`/`start_with_renderer`/
`start_with_devices`/`start_kernel`, `boot`, `spawn`/`spawn_process`, `shutdown`, `inittab`,
`run_init_process`, `kill_all`, `take_power`, `Drop for Machine`, and `run`; `reboot` in
`syscall/misc.rs`; and the `INIT` constant in `kernel.rs`. Boot/power fields (`init_handlers`,
`power`, `stopping`, `shutting_down`) sit on `kernel/process`'s `Kernel`, whose process tables also
remain there.

Outside the module: task creation and execution, general exit/reaping (including orphan
adoption), the BKL, host wait helpers, process statistics, and the remaining `Machine` methods
(`kernel/process`); bug containment, kill reports, and the BKL watchdog (`kernel/bug`); the timer
thread's work (`kernel/time`); the ELF loader (`kernel/exec`); signal syscall dispatch and
permission checks (`kernel/signal`); guest pid namespace creation (`kernel/ns`); console and
terminal bridge behaviour (`kernel/tty`).

## Key types

- `Machine` owns one `Shared` kernel, the `timers` thread handle, and the `Watchdog`; dropping it
  ends all guest processes, flushes caches/store, closes consoles, and joins/stops those workers.
- `MachineOptions` supplies `tier`, `native_guest: Option<PathBuf>`, `rootfs`, `memory_limit`,
  `low_port_offset`, `always_map_low_ports`, and `exception_trace`; `Stdio` chooses `Host` stdio
  or `Console(id)`.
- `inittab::Entry` (`runlevels`, `action`, `process`); `inittab::Power` (`Reboot`, `Halt`,
  `PowerOff`); `inittab::LOG` (`/var/log/boot.log`) and `inittab::ENV`.
- Virtual init is the `INIT` (`1`) thread group with no guest thread; `Kernel::init_handlers`
  enables its power requests, `power` holds the first pending request, `stopping` interrupts
  boot, and `shutting_down` stops the timer loop.
- `SHUTDOWN_TIMEOUT` is the host `run` wrapper's 30 s budget for inittab shutdown commands.

## Public entry points

- `Machine::start`, `Machine::start_with_renderer`, `Machine::start_with_devices`, `Machine::boot`,
  `Machine::spawn`, `Machine::shutdown`, `Machine::kill_all`, `Machine::take_power`, `Drop for
  Machine`.
- `machine::run` — CLI kernel runner using `RunOptions`, returning `RunReport`/`RunError` and
  invoking `kernel/tty` and `kernel/process` APIs.
- `inittab::{parse, boot_plan, shutdown_plan, program, script}`, `Power::from_signal`.
- `syscall::misc::reboot` — validates arguments and capabilities (`CAP_SYS_BOOT`, magics, CAD
  toggles only).

## Data flow / lifecycle

### Machine start and host spawn

- `Machine::start_with_devices` forwards optional GPU renderer, `AudioBackend`, and
  `DisplayBackend`; `start_with_renderer` passes GPU only and `start` passes none.
- `start_kernel` runs under `bug::host_call`: installs the panic hook (`bug::install_panic_hook`),
  rejects `Tier::Dbt` / `Tier::DirectArena` / `Tier::Native` with `RunError::TierUnavailable` when
  `!Dbt::is_supported()`, `!direct_arena::is_supported()` (for `Tier::DirectArena`), or
  `native::resolve_helper_launch(options.native_guest.as_deref())` returns `None` (for
  `Tier::Native`) before opening the store, opens `Vfs::open_with_devices(dir, gpu, audio,
  display)`, raises the host fd limit, and installs the engine fault guard when `bug::contain()`
  is enabled.
- Under the BKL, startup installs the store's deferred-commit waker (`shared.timers.signal()`),
  `guard_with_bkl(shared.id())`, `Kernel::native_guest` (`Option<Arc<HelperLaunch>>`),
  `Kernel::dbt_cache` (`DbtDiskCache::new(dbt_cache_dir)` when `options.tier.uses_dbt()` and `vfs`
  is present), `AudioCard::new`, `oom.limit`, `portmap` options, `debug.exception-trace = 1` if
  `options.exception_trace` (Android sets it on; CLI `run` leaves it off), and the `INIT` group
  (`tgid = 1, ppid = 0`).
- When a `DisplayBackend` is attached with a store having `display_socket_ino()`, startup registers
  a `Link::HostListening` AF_UNIX socket at `/run/appine/wayland-0` (`Ucred` of `INIT`) in
  `Kernel::unix` and retains it in `Kernel::display_listener` alongside `Kernel::display`.
- When `rootfs` is set, startup registers `(canonical_dir, Weak<Shared>)` in `RUNNING` (pruning
  dead entries), then spawns the `"timers"` thread and starts `Watchdog::start(&shared)`.
- `Machine::spawn` (`spawn_process`) reads the executable via `Offline::Boot` (`Cred::root()`) from
  VFS or host FS, runs `loader::prepare`, allocates `tid`, and checks `native::reserve_for_exec`
  when `k.tier.uses_native()`. If reserved, it drops the BKL to run `native::spawn_and_load`
  (building a native `Mm` with `set_native`, `[stack]` label, `group.native_proc`,
  `NativeThread::new_main`, `task.native_exec = true`, and `task.sync.set_native_ids`), falling
  back to `loader::load_prepared` (DBT/interpreter) if `spawn_and_load` fails or native execution
  is not reserved. It rejects `image.doomed`, labels VMAs and `mm.exe`, creates the `ThreadGroup`
  in `k.pid_ns_of(INIT)` with `ExeFile`, attaches `Stdio::Host` or `Stdio::Console(id)` (installing
  slave fds `0..3` under `group.nofile()`), creates `Cpu` and `TaskState`, and calls `task::start`.
  On error, it detaches any newly attached console, drops any reserved `Arc<NativeProc>` after
  releasing the BKL (so `waitpid` never blocks under BKL), and leaves nothing registered; otherwise
  it appends `tid` to `INIT`'s `children`, increments `k.forks`, and inserts `(tid, None)` into
  `k.watched`. Host launches bypass `RLIMIT_NPROC` and `threads-max`.

### PID 1, boot and shutdown

- Virtual PID 1 has no guest thread; host-spawned processes are its children, it adopts orphans,
  and its direct children are never zombies.
- `Machine::boot` sets `init_handlers = true`, reads `/etc/inittab` from the store under BKL
  (`Empty` if missing/non-store), and executes `inittab::boot_plan`: `sysinit` (waited), `boot` and
  `bootwait` in file order (only `bootwait` waited), then `wait` (waited) and `once` (unwaited) for
  the `initdefault` runlevel (default `2`). Commands run as `/bin/sh -c` with `/dev/null` stdin and
  output redirected to `/var/log/boot.log` (truncated on the first command that runs, or emptied if
  none ran; `/dev/null` if `/var/log` is absent). Entries whose leading absolute program path does
  not resolve in VFS are skipped; `respawn` and `askfirst` never run; `k.stopping` stops a boot
  in progress.
- `Machine::shutdown` sets `k.stopping = true`; if `init_handlers` is true, it runs `shutdown`
  entries plus `wait`/`once` entries matching runlevel `0` (halt/poweroff) or `6` (reboot) within a
  single caller deadline (`SHUTDOWN_TIMEOUT = 30 s`, breaking once expired). It then sends
  `SIGTERM` (`SI_USER` from `INIT`) to all live groups, waits up to 1 s on `wake::ALL` for
  `k.tasks.is_empty()`, and calls `kill_all`. Android always requests `PowerOff`.
- Once `init_handlers` is true, `kill(1, SIGTERM|SIGUSR1|SIGUSR2)` by a sender permitted to signal
  root records the first `Power::{Reboot, Halt, PowerOff}` in `k.power` and wakes `wake::WATCHED`;
  unauthorized senders get `EPERM`; other signals to PID 1 are ignored, broadcasts skip it, and
  `rt_sigqueueinfo(1, ...)` returns `ESRCH`.
- `reboot(2)` requires `CAP_SYS_BOOT` and valid Linux reboot magics; only `CMD_CAD_ON`/`CMD_CAD_OFF`
  succeed (`0`), other recognized reboot commands return `EPERM`, and unknown commands return
  `EINVAL`.

### CLI run and teardown

- `machine::run` starts `Machine` (`exception_trace: false`), optionally opens a console, runs
  `boot` if `options.init`, spawns the target program, and starts `terminal::bridge` if consoled.
  With `RunOptions::stop`, a scoped thread polls the stop pipe: the first host signal forwards to
  `machine.signal(pid, sig)`, and another arriving `>= 1 s` later calls `machine.kill_all()`.
- With `options.init`, program exit or a guest power request (`wait_or_power`) runs `shutdown`
  (reboot requests also end the run) and `wait(pid)`; without `init`, `wait(pid)` is followed by
  `kill_all`. The terminal bridge thread is joined before returning `RunReport`.
- `kill_all` sets `k.stopping = true`, invokes `signal::group_exit` with `SIGKILL` on every live
  group, waits for `k.tasks.is_empty()`, and calls `AudioCard::shutdown()` and
  `DisplayBackend::shutdown()` outside the BKL.
- `Drop for Machine` runs `kill_all()`, calls `DbtDiskCache::wait_background_loads()` and
  `DbtDiskCache::flush_pending()` if `k.dbt_cache` is set, calls `sync()`, sets `k.shutting_down =
  true`, calls `k.close_all_consoles()` and `request_wake()`, joins `timers`, and stops `watchdog`
  last.

## Dependencies (inbound / outbound)

### Inbound

- `android/native`, `android/service`, and `harness/cli`: `Machine::start*`, `boot`, `spawn`,
  `shutdown`, `kill_all`, `take_power`, and `machine::run`.
- `kernel/signal`: signals to virtual PID 1 record `Power` requests on `Kernel`.
- `kernel/process`: reparenting falls back to `INIT` and reaps its children directly.

### Outbound

- `kernel/process`: `Kernel`/`Shared`, BKL, `pid_ns_of`, `Task`/`ThreadGroup`/`ExeFile`,
  `task::start`, wait channels, and `close_all_consoles`.
- `kernel/bug`: `bug::{host_call, install_panic_hook, contain}` and `Watchdog`.
- `kernel/time`: `machine::timers` worker lifetime; `kernel/exec`: `loader::{prepare,
  load_prepared}`, `read_executable`, `interp_label`, `label_image`; `kernel/native`:
  `resolve_helper_launch`, `reserve_for_exec`, `fast_svc_enabled`, `spawn_and_load`,
  `NativeThread::new_main`, `STACK_TOP`/`STACK_SIZE`; `kernel/tty`: `terminal::{attach, detach}`,
  `Winsize`, `terminal::bridge`.
- `kernel/signal`: `SigHandlers`, `SigInfo`, `signal::{send_to_group, group_exit}`.
- `kernel/vfs` / `kernel/store`: `Vfs::open_with_devices`, `Offline::Boot`, store waker,
  inittab/boot.log reads and writes, final `sync`.
- `kernel/dbt-cache`: `DbtDiskCache::{new, wait_background_loads, flush_pending}`.
- `kernel/oom`, `kernel/net`, `kernel/unix`, `kernel/files`: `oom::default_limit`, `PortMap`
  options, `UnixSocket::host_listener`, `AudioCard`, `FdTable::with_host_stdio`.
- `engine`, `engine/dbt`, `hal`: `install_fault_guard`, `Dbt::is_supported`, `Cpu`,
  `appine_hal::{raise_fd_limit, Event, poll, read}`.

## Invariants and gotchas

- `INIT` (PID 1) has no guest program or threads; a child pid namespace's init is a separate guest
  process.
- `Machine::spawn_process` assigns `k.pid_ns_of(INIT)` so host-launched sessions share PID 1's PID
  namespace (including `vm.memfd_noexec`), and registers the child on `INIT` and `k.watched` only
  after `task::start` succeeds, detaching the console on error.
- `kill_all` shuts down `AudioCard` and `DisplayBackend` outside the BKL after all guest threads
  have exited; `Drop for Machine` finishes `DbtDiskCache` background loads and pending writes before
  `sync()`, closes consoles before joining `timers`, and stops `Watchdog` last.
- `inittab` and `run_init_process` path checks hold the BKL because guest processes may still be
  running during boot or shutdown.

## Open questions

- Is it intended that Android always shuts down as poweroff (runlevel 6 entries never run)?
