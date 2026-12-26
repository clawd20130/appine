# harness/cli Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/harness/cli.md` for the paired decision history (pre-split decisions D5, D6, D9, D11, D15, D20, D21, D25, D28, D32, D35 and the guest-test portions of D36, D40 and D41 stay in `.agents/decisions/harness.md`).
>
> Verified: 2026-12-16 (full mapping, 10 claims independently verified; 9 confirmed, 1 partial patched)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `guest.rs` adds Tier 3 `SIGSEGV` `SA_NODEFER` fault-exit test with invalid `clear_child_tid`)

## Responsibilities

Owns `hosts/cli/` and `tests/guest/`: `appine-run` CLI frontend (flag parsing, `--import`/`--export`, raw terminal/`SIGWINCH`/stop signaling, optional Android interactive-shell DNS preload, exit/Tier-1 `--stats`), 58 guest test sources (`tests/guest/*.{S,c,h}`), and 8 aarch64-Linux cargo integration suites (`audio`, `bench`, `display`, `gpu`, `guest`, `rootfs`, `wayland`, `wayland_apps`).

## Key types

- `RunOptions`, `Terminal`, `RunReport`, `RunError`, `ExitStatus`, `DbtStats`, `Tier` — kernel launch/exit/stats types from `appine_kernel`.
- `Interactive` (`hosts/cli/tests/rootfs.rs`) — PTY-backed `appine-run --pty /bin/sh -i` test driver (`appine$ `, 30 s deadlines, kill-on-drop).
- `PacedNullAudioBackend` / `PacedNullStream` (`audio.rs`) — wall-clock-paced test `AudioBackend` verifying playback/capture stream lifecycle, permission gating, frame count, and peak amplitude.
- `TestDisplayBackend` / `TestDisplayConn` (`display.rs`) — mock `DisplayBackend` testing `HostFd` (`PinnedMemfd`, `Memfd`, `Pipe`) and `eventfd` wakes.
- `Live`, `FakeRenderer`, `FakeContext`, `FakeResource`, `FakeBuffer`, `Memory` (`gpu.rs`) — mock `Renderer`/`Context`/`SharedBuffer`/`Mapping` counting live resources and buffers across `Machine` teardown.
- `TestSink`, `ConsoleCapture`, `GuestProc`, `WaylandSession` (`wayland.rs`, `wayland_apps.rs`) — headless `appine_wayland::Compositor` E2E harnesses.

## Public entry points

- Binary `appine-run [options] [--] <program> [args...]`, `--rootfs <dir> --import <tar.gz>`, `--rootfs <dir> --export <tar.gz>` (`--tier 0|1|2|3`, `--native-guest <path>` valid only with `--tier 3`, `--env`, `--pty`/`--no-pty`, `--memory-limit`, `--low-port-offset`, `--always-map-low-ports`, `--init`, `--stats`, `-h`/`--help`, `--version` printing AGPLv3+ notice).
- Tests (`cargo test -p appine-run`): 1 unit test in `hosts/cli/src/main.rs` plus 8 `linux`/`aarch64`-gated suites (`audio` 5, `bench` 1, `display` 2, `gpu` 2, `guest` 54, `rootfs` 75, `wayland` 1, `wayland_apps` 4).

## Data flow / lifecycle

### CLI execution (`hosts/cli/src/main.rs`)

- Option parsing stops at `--`, non-UTF-8, or non-`-` arg (`--opt=val` allowed; flags reject `=value` with exit 2). `--import`/`--export` are mutually exclusive and require `--rootfs` (`import_rootfs` + `sync_store`; `export_rootfs` unlinking target on error).
- Enables PTY via `pty.unwrap_or(isatty(0) && isatty(1))`, entering `RawMode::enter(0)` if stdin tty, setting window fd (`1` else `0`), installing `sigwinch_notifier` + `stop_notifier`, and on Android launching `"dns-preload"` (`preload_android_resolver`) for interactive shells (`sh|ash|bash|dash|zsh|ksh|fish` unless `APPINE_PRELOAD_ANDROID_DNS=0`).
- Runs `appine_kernel::run`, drops `RawMode`, joins `"dns-preload"`, prints `--stats` (`DbtStats` labeled `tier 1`, `tier 2`, or `tier 3 (dbt fallback)` incl. `fast_loops`/`traces`) to stderr, and exits (`NotFound`/`ENOENT` -> 127, `Rootfs` -> 1, other `RunError` -> 126 with `--native-guest` path noted on `TierUnavailable`, `Signaled` -> `128 + sig`).

### Cargo integration suites (`hosts/cli/tests/*.rs`)

- `guest.rs` (54): compiles `tests/guest/*.S` (`cc -nostdlib -static -no-pie`) and `*.c` (`musl-gcc -static -O2 -Wall -Wextra -Werror -pthread`), testing Tier 0/1/3 flags (`--native-guest` validation, `tier3_native_exec_runs_below_256gib_with_getpid_and_fork`, `tier3_native_fork_with_concurrent_tracked_unmap_preserves_child_maps`, and `tier3_native_fault_exit_with_invalid_clear_child_tid_preserves_parent` sharing `compile_freestanding_pie`/`build_native_guest_helper` to build `core/kernel/native_guest/{guest.c,guest_asm.S}` with `$CC`/`cc`/`clang` and verify `< 256 GiB` execution, `getpid`/`getppid`, native `fork`+`wait`, concurrent `ExecMemfdCache`/tracked-unmap fork ordering, `SA_NODEFER` `fault_recover_pc` survival on `CLONE_VM` child faults, and `APPINE_NATIVE_EXEC=0` DBT fallback), ELF/faults, `churn`/`posix`/`threads`/`net*`/`jit` (`DC CVAP`/`DC CVADP` faults), stdio, `store_relatime`, `overlay_*`, `ptrace_fuse`, `fuse_mm_fixes`, and debug-assertion hooks (`bugs`, `clockjump`, `sockfilter`, `bkl_watchdog_*`, `bkl_stall_reaches_the_host`).
- `rootfs.rs` (75): shares an imported Alpine store covering busybox, `uname` (`6.12.0-appine`), coredumps, `waits`/`tiocsti`/`linux612`/sysctls/`dmesg`/`ioprio`/`traffic`/`reflink`/`crashlog`, `Machine` multi-console/password/`--init`/low-ports/OOM/`browse_changing` + `hostclone`, backup `--export`/`--import`, Tier 1 code-cache sharing, PTY `Interactive`, and `APPINE_NETWORK_TESTS=1`.
- `audio.rs` (5), `display.rs` (2), `gpu.rs` (2: `prime_is_absent_with_the_dmabuf_switch_off`, `prime_and_dma_bufs_with_the_dmabuf_switch_on`, compiling `tests/guest/prime.c` statically with `musl-gcc` on Tier 0 and Tier 1 against `Machine::start_with_devices` with `FakeRenderer`'s `dmabuf` switch off/on and asserting zero kills and zero leaked `Live::resources`/`Live::buffers`), `wayland.rs` (1), `wayland_apps.rs` (4, `APPINE_REQUIRE_WAYLAND_APPS=1` for `weston-simple-shm`, `wl-copy`/`wl-paste`, `foot`, and rootful `Xwayland` with embedded `appine-x11.sh`), and `bench.rs` (1, comparing `appine_bench::PROGRAMS` across native/Tier 0/1).

## Dependencies (inbound / outbound)

### Inbound

- `.github/workflows/{ci,full}.yml`, `scripts/{difftest,ltp,survey}`.

### Outbound

- `appine-kernel`, `appine-hal`, `appine-bench` (dev), `appine-wayland` (dev), `core/kernel/native_guest` (`kernel/native`), `android/app/src/main/assets/appine-x11.sh`, `android/setup` (minirootfs), host `cc`/`clang`/`musl-gcc`/`tar`/`script`.

## Invariants and gotchas

- `default = ["borrow-check"]` enables borrow checking in release `appine-run` builds used by difftest/LTP/surveys.
- Missing `musl-gcc` / rootfs skips tests unless `APPINE_REQUIRE_MUSL=1` / `APPINE_REQUIRE_ROOTFS=1`; `wayland_apps` requires `APPINE_REQUIRE_WAYLAND_APPS=1`; networked tests require `APPINE_NETWORK_TESTS=1`; debug hook tests return silently without `debug_assertions`.
- Parallel guest/audio/display/gpu/wayland compiles write to PID+counter temp paths and atomically rename before execution; `ConsoleCapture::drop` closes console before joining reader thread to avoid unwind deadlocks.

## Open questions

- Should `--import` install `stop_notifier` handlers?

## To verify

- `always_map = true` IPv6 low-port checks inside `scripts/dev` containers lacking IPv6, and Android-only `"dns-preload"` / `APPINE_PRELOAD_ANDROID_DNS=0` behavior.
