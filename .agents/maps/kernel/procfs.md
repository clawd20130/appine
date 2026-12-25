# kernel/procfs Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/procfs.md` for the paired decision history (pre-split decisions on cgroups/device BPF, `/proc/sys` sysctls and sysfs live there too).
>
> Verified: 2026-12-20 (full refresh: 15 claims independently verified — 11 confirmed, 3 partial patched, 1 refuted phrasing patched)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: native `/proc/<pid>/maps` delegation, host `hwcap*` in `/proc/cpuinfo`, and `uid_map`/`gid_map` Fast-SVC ID cache sync)

## Responsibilities

`kernel/procfs` provides the synthetic filesystem core and non-sysctl/non-sysfs views, generated live from kernel state with nothing stored:

- procfs: per-process and per-thread trees, system-wide files (incl. conditional `/proc/asound/*`), `/proc/sysvipc`, and `/proc/<pid>/net`;
- devpts instances, nodes, owners and modes; nsfs nodes; and mqueue filesystem nodes;
- the shared synthetic-node framework (`PseudoNode`, `View`, `Offline`, `FileKind::Proc` snapshot/regeneration, `ProcEvent` poll wiring, and missing-path accounting) used by `kernel/sysctl` and `kernel/sysfs`;
- the cgroup2 node adapter (lookup, metadata, directory listing, and dispatch to `kernel/cgroup`, plus `/proc/cgroups` and `/proc/<pid>/cgroup`).

Root: `core/kernel/src/pseudo.rs`, except `kernel/sysctl`'s `/proc/sys` tables/variants/handlers and `kernel/sysfs`'s sysfs tables/variants/section.

Outside the module: `/proc/sys` sysctls (`kernel/sysctl`); `/sys` (`kernel/sysfs`); cgroup policy and device BPF (`kernel/cgroup`); `Pseudo` trait, walker, mounts, mountinfo order, and magic-link resolution (`kernel/vfs`, `kernel/mount`); open/read/write/lseek dispatch (`kernel/files`, `kernel/fileio`); maps/`mem` semantics (`kernel/mm`, `kernel/ptrace`); smaps/pagemap/Rss/OOM (`kernel/oom`); id maps/namespaces (`kernel/ns`); `children`/state/entry record (`kernel/process`); `/proc/kmsg`/`/proc/version`/ABI stubs (`kernel/signal`); PTYs (`kernel/tty`); `/proc/net` backends (`kernel/net`, `kernel/route`, `kernel/netns`, `kernel/unix`); IPC (`kernel/ipc`); locks (`kernel/locks`).

## Key types

- `PseudoNode` — synthetic node variants: devpts (`PtsRoot(dev)`, `Pts(dev, n)`, `PtsPtmx(dev)`), procfs (`ProcRoot`, `Global`, `SelfLink`, `ThreadSelf`, `Static(path)` for `/proc/sysvipc` + `kernel/sysctl`, `Asound(&'static [u8])`, `AsoundSub(Direction, u8, &'static [u8])`, `Pid(ProcId, tid)`, `Entry(ProcId, tid, Entry)`, `Net(ProcId, tid, name, PinnedNet)`, `Fd(ProcId, tid, fd)`, `OpenFd(ProcId, tid, fd)`, `OpenExe(ProcId)`, `FdInfo(ProcId, tid, fd)`, `Ns(ProcId, tid, NsKind)`, `NsFile(NsKind, id)`, `kernel/sysctl`'s `NetConf`/`NetSysctl`, `kernel/sysfs`'s `Sys*`), `Cgroup(id, name, generation)` (empty `name` with generation `0` is a directory), and mqueue (`MqRoot(ipc_id)`, `Mq(ipc_id, ino)`). Process-scoped variants carry `ProcId { pid, serial }`, pinning each handle to one `ThreadGroup::serial` across pid reuse.
- Tables: `GLOBALS` (15), `ENTRIES` (34), `TASK_ENTRIES` (31), `NsKind::ALL` (10), `PROC_NET` (18), `ASOUND_STATIC` (13), `ASOUND_SUB_FILES` (4), and `sysvipc/` entries in `STATIC`.
- `View` / `Offline` — read-only BKL kernel view for `(tid, tgid)` with optional opener `cred` and `opening` flag (`Pseudo` impl); `Offline::Boot` serves empty synthetic roots at startup/host spawns, and `Offline::HostStat` rejects synthetic lookups (`EOPNOTSUPP`).
- `FileKind::Proc` / `ProcEvent` — open synthetic file (`mnt`, `node`, `data`, `fresh`, weak `mm`, `ns`, `klog`, `opener`, `event: ProcEvent { counter, seen, generated, mounts }`).
- `PtsOptions` (`BOOT`: `gid=5, mode=0620, ptmxmode=0666`) stored per devpts mount device in `Vfs`, plus owner/mode/times on `Tty`.

## Public entry points

- `Pseudo for View`: `lookup`, `missing`, `parent`, `name`, `kind`, `readlink`, `follow`, `follow_dentry`, `magic`, `protected_symlinks`, `searched`; `Pseudo for Offline`.
- `pseudo::stat`, `allows_own_proc_dir`, `node_ino`, `ino_of`, `fs_of`, `readdir`, `content`, `writable`, `unwritable_error`, `open_unwritable`, `unreadable`, `pollable`, `poll_event`, `has_iter`, `write`, `read_pagemap`, `access_mem`, `pagemap_scan`, `procmap_query`, `describe`, `sockets`, `socket_ino`, `pty`, `group_of`, `group_of_id`, `pid_exists_in`, `gone`, `comm_str`, `mark_deleted`, `uptime_ns`.

## Data flow / lifecycle

### Instances, lookup, metadata, and missing-path accounting

- Each procfs mount is a new instance with its own device; non-initial pidns mounts pin that `PidNs` by device (so bind mounts share it). `FsContextFile` validates `hidepid`/`subset`/`gid` at `fsconfig` time while `mount(2)` ignores procfs data; lookup/readdir do not enforce `hidepid` or `subset`.
- `/proc` lookup tries `self`, `thread-self`, `asound` (only when `k.audio.is_some()`: `version`, `cards`, `devices`, `pcm`, `timers`, `Appine -> card0`, `card0/id`, `card0/pcm0{p,c}/info`, `pcm0{p,c}/sub0..15/{info,status,hw_params,sw_params}`), top-level `STATIC` (`sys/`, `sysvipc/`), `GLOBALS`, then `pid_ns(mnt).find(n)` via `group_of` (matching `tgid` or any live `tid`: `/proc/<tid>` views that thread's `status`/`comm`/`cwd`/`fd/` while `stat` sums group CPU and `task/` lists the group, vanishing on thread exit). Readdir lists in that order, then visible groups sorted by `vnr` (zombies included, worker threads omitted). `self`/`thread-self` `readlink` return `ENOENT` when invisible in the mount's `PidNs`. Numeric names (`parse_num`) allow 1..=10 ASCII digits without leading zeros and `<= i32::MAX`.
- `/proc/<pid>` exposes 33 `ENTRIES` (no `children`); `task/<tid>` exposes 31 `TASK_ENTRIES` (no `task`, `coredump_filter`, `timens_offsets`, plus `children` and `pagemap`). `task/<n>` resolves live threads or an exited leader (`leader_exit`, listed first). Once reaped, pinned `ProcId` handles fail lookups/listings (`ENOENT`) and offset-0 reads (`ESRCH`).
- Inodes: `node_ino` returns `id` for `NsFile`, else `ino_of` (`1` for roots, `2` for `PtsPtmx`, `n+3` for `Pts`, `ino` for `Mq`, `DefaultHasher | 1` elsewhere, mixing `ProcId::serial`).
- Modes/owners/stat: dirs `0555` (sysfs/cgroup/`PtsRoot` `0755`, `fd`/`fdinfo`/`ns` `0500`); `fd/<n>` `0500`/`0300`/`0700`/`0`; symlinks `0777`; `mem` `0600`; `syscall`/`pagemap`/`auxv`/`environ`/`kmsg` `0400`; other writable `0644`; other regular `0444`; `Pts`/`PtsPtmx` from `Tty`/`PtsOptions`. `Pid`/`Entry`/`Fd`/`FdInfo`/`Ns` use `dump_owner` (target `euid/egid` if `dumpable`, else mapped root `0, 0`), while `Net` and `OpenFd`/`OpenExe` default to `(0, 0)`. `st_blksize` is `1024` for `Fs::Proc | Fs::Pts` (via `node_stat`), devpts/node-less `Pty` masters (`end.pin` or `dev_ino.is_none()`), and non-`dev_ino` `Pty` slaves (`4096` for `NsFile`, `/dev/ptmx` with `dev_ino`, and other synthetic filesystems). `nlink` is `2` (`2 + thread_count` for `task/` incl. `leader_exit`, `1` non-dirs); sizes `0` except sysfs/cgroup regular files (`4096`).
- `View::missing_path`: records `/dev/<name>` only when `mnt == DEV_MOUNT && mount_root == Some(DEV_MOUNT)`; suppresses numeric names in `ProcRoot` via `numbered(b"")`, records fixed `/proc`, `/proc/asound/*` (`sub<n>` normalized), `/proc/sys` (`kernel/sysctl`), `/proc/sysvipc`, live `Pid`/`Ns`, live `Net` (skipping zombie `Entry::Net`), and sysfs (`kernel/sysfs`), while skipping `Overlay`, `Fuse`, `Cgroup`, `Fd`, `FdInfo`, `Pts*`, `Mq*`, `Open*`, `NsFile`, and `Task`.

### Opening, reading, writing, and change polling

- `open_pseudo`: checks `O_TRUNC` -> `MAY_WRITE`; rejects `NsFile` write intent (`EPERM`) before DAC; routes `/proc/sys` to `SysctlKind::permission`; exempts `OpenFd`/`OpenExe` and own live `fd/`/`fdinfo/` via `allows_own_proc_dir` (and `View::lookup`/`readdir`/`follow`/`readlink` enforce `View::may_read` on `Fd`/`FdInfo`/`Ns`/`Exe`/`Cwd`/`Root`). `Mem`/`Pagemap`/`Environ`/`Auxv`/`SmapsRollup` require `pid_exists_in` + live task (`ESRCH` on exited leader) before `may_ptrace_fs` (`EACCES`), whereas `Maps`/`Smaps` skip the live-task check so zombies open them. `Setgroups` writes need `CAP_SYS_ADMIN`; `Pts*` check `MS_NODEV` and cgroup device BPF; `O_DIRECT` -> `EINVAL`; dirs require `O_RDONLY` (`EISDIR`). Non-writable non-`Cgroup` nodes check `open_unwritable`: `/proc/sys` rejects `O_TRUNC` too (`EACCES`); `unwritable_error` entries allow open and fail writes (`EIO` for `Global`/`sysvipc`/`Asound*`, `EACCES` for `netstat`/`snmp`/`sockstat`/`sockstat6`, `EINVAL` for other `Entry`/`FdInfo`); `Net`/`Sys*` allow `O_RDONLY | O_TRUNC` and reject write access (`EACCES`). `Cgroup` skips `!writable` at open; RO cgroup writes fail with `EINVAL` on non-root cgroups (or `EPERM` on `ROOT` / cgroup-ns root due to nsdelegate checks).
- Snapshots & reads: `unreadable` (`drop_caches`, write-only cgroups) stores empty/`fresh = true` (`EINVAL` on read); `Syscall` and `MEMFD_NOEXEC` defer (`fresh = false`); `NetConf` swallows open error into `fresh = false`. Direct paths bypass `refresh_pseudo`: `Pagemap` checks 8-byte alignment (`EINVAL`) before expired weak `mm` (`0`), `Mem` checks expired `mm` (`0`) then `mm.read_force`, `/proc/kmsg` reads `Klog::syslog_read`, `NsFile` returns `EINVAL`. `read_bytes_inner` skips `refresh_pseudo` on 0-byte reads (leaving `ProcEvent::seen` untouched). For `Environ`, `refresh_pseudo` clears `data` at *any* non-empty read once weak `mm` expires. Otherwise at `pos == 0`, reuses snapshot only if `fresh`, `counter` unchanged, and `!pseudo::gone`; else regenerates with opener `f_cred` and current reader namespaces. `lseek` uses `data.len()` without regeneration; a first non-zero read leaves `fresh = true`.
- Writes (`pseudo::write`): `Mem` bypasses via `mm.write_force`; `uid_map`/`gid_map` (`pos == 0`, `< 4096`; after updating user-ns maps, refreshes `proc.update_creds` for single-threaded native processes in that namespace or calls `proc.disable_id_cache` for multi-threaded ones via `ThreadGroup::native_proc`), `setgroups` (`pos == 0`), cgroups, `MEMFD_NOEXEC`, and advancing sysctls advance `pos`; `timens_offsets` (`pos == 0`, `< 4096`), `comm` (`<= 15 B`), `oom_score_adj` (`<= 12 B`), `coredump_filter`, and `Unsigned`/`Ipv6Fixup` sysctls leave `pos` unchanged.
- Polling (`ProcEvent`): `pollable` admits `Global`, `/proc/sys`, `sysvipc`, `Asound*`, `Net`, `Mounts`/`MountInfo`, `Sys*` (except root/dirs? non-dir/dir tables), and `Cgroup` (others `EPERM`, except `/proc/kmsg`). `Entry::{Mounts, MountInfo}` (`mounts_events_of(ns_id)`) and `UtsSysctl` set `mounts = true` (`seen = counter` at open, advancing `seen` to `counter.get()` on `POLLPRI | POLLERR` delivery in `took_change`); kernfs (`Cgroup` files, `Sys*` files) sets `mounts = false` (`seen = 0` so `POLLPRI | POLLERR` fires before first read, updating `seen` to `counter.get()` on non-empty offset-0 `refresh_pseudo`).

### Per-process files

- `syscall` checks `pid_exists_in` + exited non-leader `ESRCH`, then `may_read_as` with *current reader* creds (`EPERM`), emitting `running\n`, register dump, or `-1 0x0 0x0\n`. `oom_score` (`0..=2000`) delegates to `oom::proc_score`; `oom_score_adj` (`-1000..=1000`) applies across process/thread dirs.
- `stat`: 52 fields (`comm` raw, state `Z`/`t`/`T`/`S`/`R`, `t.cpu()`/`leader_exit`/`g.cpu()`, `starttime` + boottime offset, layout fields via `may_read` else `1, 1, 0..`, pending masks, exit signal). `status`: escapes `\n`/`\` in `Name:`, translates IDs, `FDSize` (`FdTable::capacity()`, `0` if `task == None`), `Groups:` (unconditionally emits a trailing space before `\n`, including empty `Groups:\t \n`), `NStgid`.., `NoNewPrivs` (falls back to `g.leader_no_new_privs`), `Seccomp` (see confirmed bug), `Vm*`/`Rss*` (only when `task.is_some()`), `Cpus_allowed`/`Cpus_allowed_list`. `statm` formats 7 page counts.
- `maps`/`smaps`/`smaps_rollup` escape `\n` as `\012`, emit `08:01` and `vm_flags` (`mg`/`ac`/`nr`/`dp`/`sl`), count anon dirty, file clean, CoW `Pss`, `KSM: 0`, `Swap: 0` (for native processes where `mm.native_pid()` is `Some(host_pid)`, `maps` delegates directly to `native::read_proc_maps(host_pid, &mm)`). `PROCMAP_QUERY` requires live task (`ESRCH`) and `may_read_as(..., opener)` (`EACCES`), propagating `FUSE_RETRY` for GNU build ID. `PAGEMAP_SCAN` scans open-time `Weak<Mm>` (`CHECK_WPASYNC` -> `EPERM`, `WP_MATCHING` skips VMAs, `PAGE_IS_WRITTEN` bug). `cmdline`/`environ` cap at 1 MiB; `comm` writes only same `tgid`; `limits`/`coredump_filter`/`cgroup` follow `ThreadGroup`.
- `fd/` and `fdinfo/` under `task/<tid>/` use `tid`'s own `FdTable` (even after `unshare(CLONE_FILES)` or non-`CLONE_FILES` `clone`), with `..` returning to `task/<tid>`. `Host` and `HostOwned` share `host_raw_fd()` in `View::kind(OpenFd)` (`fstat` `st_mode & S_IFMT`), `describe` (host `/proc/self/fd/{fd}` or `host:[{fd}]`), and `fdinfo` (`fstat` `st_ino`). `O_TMPFILE` retains ` (deleted)` after `linkat`. `O_PATH` deleted reopen of `OpenFd` populates `OpenFile::path_object`, preserving `st_ino`, `stat`, and reopens across source close. `fdinfo` formats `pos`/`flags`/`mnt_id`/`ino`, `fd_locks`, `EventFd` (`eventfd-count`, `eventfd-id`), `Inotify` (`wd`/`f_handle`), `Pidfd` (`Pid`/`NSpid`, `-1` when retired), `Epoll` (`tfd`), `TimerFd` (5 fields), `SignalFd`.
- `exe` appends ` (deleted)` on removed store/overlay/FUSE paths (`View::readlink` checks `vfs.fuse().get(f.id).is_some()`, while `View::follow` also checks `!n.unlinked` before `Node::Fuse` vs `OpenExe`); `OpenExe` pins deleted binaries and overlay mounts. `mounts`/`mountinfo` fail open with `EINVAL` on zombies/exited leaders and format `fuse.<subtype>`, `shared`/`master`/`unbindable`, and `Vfs::sb_flags` (`ro`/`rw`, `sync`, `dirsync`, `mand`, `lazytime`).
- Zombies and `leader_exit` both yield `View::task == None` (no worker fallback on `/proc/<pid>`): `mem`/`pagemap`/`environ`/`auxv`/`smaps_rollup`/`timens_offsets` -> `ESRCH`, `mounts`/`mountinfo` -> `EINVAL`, `maps`/`smaps`/`cmdline` -> EOF, `fd/`/`fdinfo/`/`net/` -> empty `readdir`/`ENOENT` lookup, `cwd`/`root`/`exe`/`ns/*` -> `ENOENT`, `stat`/`status` -> `Z` (`task/<pid>` retains exited leader's `comm`/CPU).

### System-wide files, `/proc/<pid>/net`, `devpts`, `nsfs`, `mqueue`

- `version`: `6.12.0-appine ... #1 SMP PREEMPT appine`. `meminfo`: 19 lines (16 `host_meminfo()` fields + zero `Zswap`, `Zswapped`, `SecPageTables`), unclamped to cgroup limits. `vmstat`: `host_vmstat()` else 16 synthesized lines. `sysinfo(2)`: host memory + guest boottime/loads/`tasks.len()`. `cpuinfo`: `host_cpus()` blocks with `BogoMIPS: 100.00` and 64-entry arm64 `HWCAP2_NAMES` through `poe` (using `native::host_hwcap()` / `host_hwcap2()` when the reading thread has `task.native_exec.get()`, else `appine_engine::guest_hwcap*()`). `stat`: guest CPU ticks + derived idle, `procs_running`, `forks`, `btime` recomputed per open/offset-0 re-read, `0` `intr`/`ctxt`/`softirq` (total + 10 zeros). `uptime`/`loadavg`/`filesystems`/`cmdline`/`cgroups`/`swaps`/`locks` expose guest/host counterparts.
- `/proc/<pid>/net/*` (`PROC_NET`): lookup pins live task's `NetNs` into `PseudoNode::Net(..., PinnedNet)` (`gone() == false` keeps opened/looked-up fds working after leader exit, while zombie lookup returns `ENOENT` and empty `readdir`). `sockets(k)` gathers unique `FdTable` sockets, `unix::inflight_sockets(k)`, and `Kernel::display_listener`, mapping `uid()` for the reader; host counters and routes appear only in init netns (`host_net.is_none()`). `snmp` reflects `ip_forward`; `arp` is header-only.
- `devpts`: `Fs::Pts` stores `PtsOptions` per device (`remount` never changes them; `Vfs::collect` removes `mounts.devpts` on last unmount, reverting to `BOOT`). `ptmx` allocates lowest free `< max` (`ENOSPC`). Path `chmod`/`chown`/`utimensat` update `Tty` on `PseudoNode::Pts` (`PtsRoot`/`PtsPtmx` fail with `EACCES`), and `fchmod`/`fchown`/`futimens`/`utimensat(NULL)` update non-`dev_ino` slave `FileKind::Pty` (`EBADF` on `PtsRoot`/`PtsPtmx`).
- `nsfs`: `Ns` -> `NsFile(kind, id)` (`mode 0444`, `(0, 0)`, `ino = id`, `st_dev = Fs::Nsfs.dev() = 0x4`, `NSFS_MAGIC = 0x6e73_6673`, `st_blksize = 4096`), rejecting write intent (`EPERM`) before DAC and `local_read` (`EINVAL`).
- `mqueue`: `MqRoot`/`Mq` delegate stat and `chmod`/`chown`/`utimensat` to `ipc.mq_dir` / `MessageQueue`.

## Dependencies (inbound / outbound)

### Inbound

`kernel/files`, `kernel/fileio`, `kernel/vfs`, `kernel/mount`, `kernel/ns`, `kernel/poll`, `machine` (`Offline`), `kernel/signal` (`mark_deleted`), `kernel/net`, `kernel/sysctl`, `kernel/sysfs`.

### Outbound

`kernel/sysctl`, `kernel/sysfs`, `kernel/cgroup`, `kernel/process`, `kernel/cred`, `kernel/ns`, `kernel/mm`, `kernel/native`, `kernel/oom`, `kernel/tty`, `kernel/net`, `kernel/route`, `kernel/netns`, `kernel/unix`, `kernel/ipc`, `kernel/seccomp`, `kernel/signal`, `kernel/locks`, `kernel/mount`, `kernel/audio`, `kernel/display` (`Kernel::display_listener`), `appine_hal`, `appine_engine`.

## Invariants and gotchas

- `PseudoNode::Cgroup(id, name, generation)` checks `(name, generation)` in `gone` (`ENODEV`), and `View::lookup` must call `Cgroups::file_looked_up` for directory inotify watches.
- `Entry::Syscall` enforces `may_read_as` with current reader creds (`EPERM`), while other offset-0 regenerations use opener `f_cred` (`EACCES`).
- `KernelEntry` behind `syscall` uses atomics without a sequence lock, so a concurrently running thread can mix fields.
- Missing dynamic directories must be excluded in `missing_path` to avoid false stub counts (`kernel/sysctl` and `kernel/sysfs` share this path).

## Confirmed bugs / technical debt

- `pid_status` reads `task.as_ref()` for `Seccomp`/`Seccomp_filters` without consulting `ThreadGroup::leader_seccomp`, reporting `0` for zombie processes and exited leaders (unlike `NoNewPrivs` / `leader_no_new_privs`).
- `PAGEMAP_SCAN` unconditionally sets `PAGE_IS_WRITTEN` on every mapped page; untouched 2 MiB PMD anon mappings on Linux can report zero categories.
- `View::follow_fd` has no match arm for `FileKind::{AlsaControl, AlsaPcm, AlsaTimer}`, falling through to `OpenFd` where `View::kind` returns `S_IFREG` instead of `S_IFCHR` (and `reopen` returns `ENXIO`).
- Procfs ignores `hidepid`/`subset` mount options, lacks `/proc/{zoneinfo,pressure/*,kallsyms}`, and ordinary procfs entries lack inotify events.

## Open questions

- Should procfs honour `hidepid`/`subset`?
- Should `meminfo`/`sysinfo` clamp to cgroup `memory.max`?
