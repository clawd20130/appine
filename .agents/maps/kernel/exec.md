# kernel/exec Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/exec.md` for the paired decision history (decisions from before the split are D7, D17, D31, D41, D43, D46 and D51 in `.agents/decisions/kernel/process.md`).
>
> Verified: 2026-12-16 (full mapping, 10 claims independently verified; 4 confirmed, 6 partial patched)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `NativeElfPlan`/`build_native_stack` host-page/RELRO validation and Tier 3 `execve` spawn/fallback/teardown)

## Responsibilities

Implements `execve`/`execveat` (Linux 6.1 `fs/exec.c` / `binfmt_elf.c` with Linux 6.7 `elf_load` order) and `loader::load` for `Machine::spawn`: resolving/opening targets (paths, `AT_EMPTY_PATH`, `/proc/<pid>/{fd,exe}`), bounded argument reading, nested `#!` scripts (max depth 5), `ETXTBSY` + inotify `ExecOpens` tracking across FUSE retries, set-id/fcaps transitions, off-BKL AArch64 ELF loading (`Image::doomed` post-point-of-no-return), segment/vDSO/stack/auxv placement, point-of-no-return takeover/commit (`kill_other_threads`, `ExeFile`, `mm_user_ns`, `vdso_syscalls`, `inherited_mdwe`, `memory_merge`), `ExeCache`, and `Executable::ephemeral` / `BundledLibc` SHA-256 memop verification. Root: `core/kernel/src/loader.rs`, `exec*` in `syscall/proc.rs`, `exec_done` in `syscall/mod.rs`, and `ExeFile`/open helpers in `process.rs`.

## Key types

- `loader::Executable` — opened binary (`head: Arc<[u8]>` 4096 B or full bytes, `len`, `file`, `ephemeral: bool` skipping `kernel/dbt-cache` persistence).
- `loader::ExeCache` — 32-entry `Mutex` LRU cache keyed by store inode and `(st_dev, st_ino, ctime, size)` version (`forget`, `clear`).
- `loader::{Args, Prepared, Image, LoadError, NativeLoadSeg, NativeElfPlan, NativeStackImage}` — startup bounds/IDs (`stack_limit`, pre-clamp `arg_limit`), BKL-to-unlocked handoff (`Prepared::plan_native_with_page_size` validates `< 256 GiB` native layout, `MMAP_FLOOR` 64 GiB main limit, `INTERP_BASE` 224 GiB, sorted boundary-page-only `PT_LOAD` overlaps, and `host_page > 4 KiB` `(vaddr ^ offset) % host_page == 0` and `PT_GNU_RELRO` alignment via `Elf::relros`; `build_native_stack` builds initial stack bytes in a host `Vec<u8>`), load result (`entry`, `sp`, `main`, `interp`, `doomed`), and errno mapping (`load_error`).
- `loader::BundledLibc` — verified FIPS 180-4 SHA-256 `OnceLock` snapshot (`memfd` `appine-bundled-libc`) + parsed `(file_offset, kind)` memops for pinned Alpine 3.24.3 `ld-musl-aarch64.so.1` (723,480 B), with `memop_cache()` caching up to 256 `(st_dev, st_ino, ctime, size)` verification results (cleared on overflow).
- `process::ExeFile` — `mm->exe_file` (`path`, `node`, `dentry`, `host`, `ovl` + `Hold`, `fuse: Option<FuseExe>`), reporting its mount on `Drop`.

## Public entry points

- Syscalls: `execve` (221), `execveat` (281) via `syscall::dispatch` + `exec_done`.
- Loader/helpers (`loader`, `syscall::proc`): `prepare`, `load_prepared`, `Prepared::plan_native_with_page_size`, `build_native_stack`, `#[cfg(test)] load` / `load_with_arena`, `arg_limit`, `Executable::{open, ephemeral, from_bytes}`, `ExeCache::{open, forget, clear}`, `bundled_libc`, `BundledLibc::{snapshot_id, size, map, register}`, `canonical_library_key`, `canonical_library_reserve_key`, `interp_label`, `label_image`.

## Data flow / lifecycle

### Target resolution, shebangs, credentials and `prepare`

- `execveat` allows `AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW` (`EINVAL`); empty `argv` becomes `[""]`. `read_strings` enforces pre-clamp `arg_limit(RLIMIT_STACK)` (`clamp(limit/4, 128 KiB, 6 MiB)`) and `< 128 KiB` per string (`E2BIG`).
- Targets resolve by path, `AT_EMPTY_PATH` fd, `OpenFd`, or `OpenExe`. Regular check, exec perms, `MS_NOEXEC`, `MS_NOSUID` (plus `!conn_ns.is_ancestor_of(&cred.user_ns)` on FUSE), and `ETXTBSY` (`open_for_write`) run via `open_exec` + `ExecOpens` (reused across FUSE retries). `#!` scripts (`SHEBANG_MAX = 256`, `MAX_INTERP_DEPTH = 5`; `O_CLOEXEC` `dirfd` exec by fd returns `ENOENT` for any relative-to-`dirfd` or `AT_EMPTY_PATH` target) stay open until `opens.close()` closes them in reverse order after `load_prepared` and `drop(interp_open)`. Store/overlay binaries use `ExeCache`; tmpfs/memfd/ephemeral/FUSE binaries set `Executable::ephemeral()`.
- `S_ISUID`/`S_ISGID | 0o010` apply when `!no_new_privs && !nosuid` and both file uid/gid map in `cred.user_ns`; `file_caps` reads store `security.capability` or FUSE caps. Unsafe execs (`ptraced` w/o `CAP_SYS_PTRACE` or shared `fs`) and `no_new_privs` suppress gains. `loader::prepare` validates 64-bit LE AArch64 `ET_EXEC`/`ET_DYN` ELF, reads `PT_INTERP` (`ELIBBAD` on bad interp; `read_interp` tracks `interp_unreadable`), detects `NT_GO_BUILDID`, counts `PT_GNU_PROPERTY`.

### Off-BKL load and point of no return

- Before unlocking, `exec` checks `native::reserve_for_exec(tier, native_guest, &envp, &exe, Some(cx.task))` and `native::fast_svc_enabled(&envp)`. Inside `cx.unlocked`, if reserved, it attempts `native::spawn_and_load` (building a native `Mm` with `set_native` and `[stack]` metadata), logging and falling back to DBT `load_prepared` on any `LoadError`. Otherwise `cx.unlocked` allocates `Mm::new()` (shared `file_maps`) and runs `load_prepared(..., direct_arena)` (with `direct_arena = k.tier.uses_direct_arena()`, also called by `Machine::spawn_process`; `load` and `load_with_arena` are `#[cfg(test)]` wrappers): calls `mm.enable_direct_arena_layout()` when `direct_arena && direct_arena::host_page_eligible() && fits_direct_arena(prepared)`, where `fits_direct_arena` checks against `direct_limit = STACK_TOP_DIRECT - STACK_SIZE` (`32 GiB - 8 MiB`) that `exe` with its Direct Arena bias (`ET_DYN_BASE_DIRECT - lo` for `ET_DYN` with `lo <= ET_DYN_BASE_DIRECT`, else `0` for `ET_EXEC` or high-base `ET_DYN`) satisfies `bias + hi <= direct_limit` and that any `PT_INTERP` parses and satisfies `ihi <= direct_limit && ihi.saturating_sub(ilo) <= direct_limit`. Next `load_prepared` sets layout (`clamped stack_limit`), clears `memops`, marks `Image::doomed()` on post-commit structural/mapping errors (`filesz > memsz`, misaligned, `>= TASK_SIZE`, `end > mm.stack_top() - STACK_SIZE`, wrong interp `e_type`/empty interp segments/`find_free` fail, or ELF mapping fail; `[vvar]`/vDSO/`build_stack` errors fail with `LoadError::{Memory, ArgumentsTooLong}`), places `ET_DYN` main at `mm.et_dyn_base()` (`0x5555_5555_0000` default or `ET_DYN_BASE_DIRECT` = `2 GiB` in Direct Arena layout) when `exe.span().0 <= mm.et_dyn_base()` (else bias 0), `PT_INTERP` (`ET_DYN` prefers `Mm::find_canonical_free` keyed by `NT_GNU_BUILD_ID` or header fallback when `addr >= lo`, else `find_free`), `[vvar]`, and vDSO. `canonical_library_key` and `canonical_library_reserve_key` share `canonical_elf_cache` (`(dev, ino, ctime, mtime, size) -> Option<CanonicalElf>` with `key`/`span`/`max_align`, cap 1024) via a single 4 KiB `pread` fast path to supply canonical slot keys for direct `Mm::map` loads and glibc `ld-linux-aarch64` `span + max_align` (or `span + max_align - PAGE_SIZE`, `PAGE_SIZE < max_align <= LEAF_SPAN`) reservations.
- `Elf::map_segment` passes `FileSource::Ephemeral` when `exe.ephemeral` (clearing `vma.disk_content` so `kernel/dbt-cache` skips persistence), zeroes final page tail, maps `.bss`, selects `dbt_regs` (`Go`/`Default`/`APPINE_DBT_REGS`), prunes memops, sets `brk`, and builds `AT_RANDOM` + args/env + auxv stack anchored at `mm.stack_top()`. Relocking checks `killed` (`EINTR`, dropping any `spawned.proc` off-BKL), labels VMAs (`label_image` uses `mm.native_record_map` when `mm.is_native()`), installs `mm.exe`/`keep_interp_open`, calls `opens.close()`, and patches `vdso_syscalls` for nonzero `time_for_children` offsets when `!mm.is_native()`.
- Commit runs `kill_other_threads` (sets `t.killed` and wakes siblings directly + unlocked wait + `tgid` takeover if non-leader, clearing `leader_*`; drops `spawned.proc` off-BKL on failure), enters `time_for_children` (`fast_changed`), unshares/closes `O_CLOEXEC` fds (`locks::closed`, `mqueue_closed`, `fuse::flush_all`, `unix::released`, `evict_unlinked_tmpfs`), swaps `ExeFile`, sets `dumpable`/`mm_user_ns`/personality/`new_cred`/rlimits, clears timers & `aio`, resets `sighand` handlers (preserving pending signals/`sigmask`), terminates any previous `NativeThread` via `finish_for_exec_into_proc` (dropping the old `Arc<NativeProc>` off-BKL after commit) and installs the new `group.native_proc`/`NativeThread::new_main`/`native_exec`/`sync.set_native_ids` (or clears them when switching to DBT), swaps `mm` (`flush_mappings`, `pi_owners_exited`, inherits `inherited_mdwe` unless `PR_MDWE_NO_INHERIT` + `memory_merge`, `ipc::reap_shm`), resets `altstack`/`saved_sigmask`/`last_ro_regular_fd`/`restart`/`comm`, calls `sync.kick_native()` if interrupted, and `force_fatal(SIGSEGV)` if `doomed` (`exec_done` flushes ptrace hw slots and suppresses `PTRACE_EVENT_EXEC` when doomed).

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process` (`syscall::dispatch`, `exec_done`), `kernel/boot` (`Machine::spawn`), `kernel/native` (`plan_native_with_page_size`, `build_native_stack`), `kernel/procfs`, `kernel/mm` (`bundled_libc`).

### Outbound

- `kernel/{process,mm,mmu,dbt-cache,native,cred,ns,vdso,signal,ptrace,inotify,vfs,mount,overlay,fuse,files,locks,aio,ipc,unix,futex}`, `engine` (`guest_hwcap*`), `engine/dbt` (`DbtRegs`, `DbtMemop`).

## Invariants and gotchas

- Zero process mutations may happen before `kill_other_threads` (FUSE retries restart cleanly while `ExecOpens` deduplicates open notifications).
- `Executable::ephemeral` MUST pass `FileSource::Ephemeral` so `Mm::map` drops `vma.disk_content` and ephemeral code never enters persistent `kernel/dbt-cache`.
- `BundledLibc` validates exact byte length (`723_480`) + FIPS 180-4 SHA-256 into an immutable `memfd` snapshot (`snapshot = true`), ignoring paths/symbols/build-IDs.
- `Mm::inherited_mdwe()` preserves MDWE unless `PR_MDWE_NO_INHERIT` is set (clearing it on `execve`), while `Mm::memory_merge` is always inherited; `Machine::spawn` fails with `LoadError::Malformed` on `Image::doomed`.

## Open questions

None.
