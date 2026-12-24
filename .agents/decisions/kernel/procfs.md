# Synthetic filesystems (kernel/procfs) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/procfs"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D8 were seeded by hand from the retired design
> doc §8.2 and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite
> commits.

## Constraint index (compressed active decisions)

> Full text of D2, D3, D6–D8, D10–D15, D17–D24, D26, D27 and D29: `git show 260512d530d136e70f10564e248f7db876f07062:.claude/decisions/kernel/procfs.md`

- **D2** — Every procfs mount is a new instance with its own device and the mounter's pid namespace and every devpts mount has its own terminals and options, while sysfs and cgroup2 share the boot instance; procfs mount options (`hidepid`, `subset`) are ignored, and a terminal must report its own instance's device consistently for ttyname (rounds 105, 167)
- **D3** — `/proc/meminfo` and `sysinfo` copy the host's memory figures with the real limit in cgroup `memory.max`, and the guest sees the host process's CPUs with a uniform synthesized topology, so programs sizing themselves from meminfo alone see more than the OOM killer allows, and `/proc/cpuinfo`, sysfs, `/proc/stat` and `sched_getaffinity` must agree on the CPU count (rounds 39, 46, 58, 68)
- **D6** — bpf(2) supports only `BPF_PROG_TYPE_CGROUP_DEVICE` programs (load, attach, detach, query, get-fd-by-id, info) with a verifier and errors after 6.1 and an interpreter, loading needing `CAP_NET_ADMIN` or `CAP_SYS_ADMIN` besides `bpf_capable()`, so runc and crun can attach their device filters while maps, links and every other program type are unavailable (round 166; 5d7b936)
- **D7** — devpts terminals keep their own owner, group, mode and times, changeable with chown, chmod and utimensat for sshd's `pty_setowner`, defaulting from the instance's mount options and gone with the terminal (rounds 64, 167)
- **D8** — `/proc/net` links to `self/net` and each `/proc/<pid>/net` shows the target's network namespace (counters and routes are real only in the initial one), while `/proc/sys/net` follows the reader's (round 96)
- **D10** — `/proc/stat`'s btime is recomputed in nanoseconds on every read as realtime minus the uptime with the reader's boottime offset, so it stays stable and follows the time namespace and host clock steps, though it can still be one second off when the boot instant's fraction falls between the two clock reads (eb3bc8b)
- **D11** — smaps' VmFlags show `dc` and `wf` in Linux's bit order for kernel/mm D19's fork advice (e020977)
- **D12** — Any thread id resolves under `/proc` through `group_of` (by group id or the task's tgid), so `/proc/<tid>` shows the thread with its group's Tgid and stat sums the group, and code outside procfs that treats a pid node's id as a thread-group id can still miss threads (173da76)
- **D13** — pseudo.rs, cgroup.rs, bpf.rs and syscall/bpf.rs read in the order their code runs, code appended at a file's end drifts from that order, and syscall/mqueue.rs is now kernel/ipc's (a63a7b4; registry since 4140c75)
- **D14** — Loop devices appear as plain directories under `/sys/block/` with dev, removable, ro, size, `queue/*` and, while bound, `loop/*` from `Loops::sysfs_read`, with no `/sys/dev/block` or uevents, so ioctl_loop05 and udev-style lookups still fail (a26c8b4)
- **D15** — `/proc/sys/vm/mmap_min_addr` is a global sysctl written with `CAP_SYS_RAWIO`, VmStk comes from grows-down VMAs, mapped file names print newlines as `\012`, and `/proc/<pid>/mem` grows stacks within the accessor's `RLIMIT_STACK`, while VmData, VmExe and VmLib stay approximate (e03c0cc)
- **D17** — An exited main thread shows as Z through `ThreadGroup::leader_exit` (kernel/process D21) until the process is reaped, with exe `ENOENT`, mounts and mountinfo `EINVAL`, mem and pagemap opens failing with `ESRCH` (D51) and task-needing entries behaving as for a zombie, so nothing may reach a live thread's state through the process directory after its leader exits (79a60cf, 70c1bc6, 5d23297, f4ad3cf3)
- **D18** — `/proc/vmstat` copies the host's file through hal (D13 there), or a 16-line fallback with zero event counters, which phones are likely to show since Android may refuse the file to apps (60921b2)
- **D19** — `comm_of` returns bytes, and comm, stat and status are built as byte vectors with status escaping the name as Linux does, while log lines elsewhere still show names lossily (6591eb6)
- **D20** — status prints RssAnon, RssFile and RssShmem from kernel/mm's `resident_split` (D26 there) with VmRSS as their sum, while statm and stat use `resident_pages` and can differ slightly (566da95)
- **D21** — `/proc/sys/fs/mount-max` reads and sets the kernel-wide mount limit (1 to `INT_MAX`, else `EINVAL`), and mounts and mountinfo are generated through `Vfs::mounts_from` (kernel/vfs D30) rather than a rescan per mount (0a4712e)
- **D22** — `/proc/sys/user/max_*_namespaces` read and write the caller's own user-namespace limits (0 to `INT_MAX`), open for reading to anyone and for writing to holders of `CAP_SYS_RESOURCE` in their namespace whoever owns the files (kernel/process D28), with the namespace taken at read time rather than from the opener (6d05aa9)
- **D23** — `may_read` gates lookup and listing of `/proc/<pid>/fd` and fdinfo and following fd links, numeric names accept only plain digits up to `i32::MAX`, and fd links take their modes from the open mode, so other users' descriptors give `EACCES` as on Linux (5d23297, 5d7b936)
- **D24** — cgroup files show ids in the reader's pid namespace through a `vnr` closure (0 for invisible processes), and writes to a removed cgroup fail with `ENODEV` (5d23297)
- **D26** — `cgroup.procs` migrations check the common ancestor with the opener's credentials and `CLONE_INTO_CGROUP` checks the target and the common ancestor with the caller's, after `cgroup_procs_write_permission` and `cgroup_css_set_fork`, so non-root runtimes placing children into root-owned cgroups get `EACCES` (b43ff37)
- **D27** — status's Cpus_allowed_list lists the online CPUs in the thread's affinity mask, with still no Cpus_allowed mask line (5d7b936)
- **D29** — `/sys/module/overlay/parameters/` holds read-only files with 6.1's Kconfig defaults so that containerd and BuildKit add `index=off` and `redirect_dir=off`, though `redirect_always_follow` says Y while lower-layer redirects are not followed (450fb00)

> Full text of D30–D31, D33–D37 and D41–D47: `git show 7d5944a3fc6525b64094b83529fe0a48b340a51e:.agents/decisions/kernel/procfs.md`

- **D30** — Process and thread directories expose `oom_score` and writable `oom_score_adj`, `/proc/swaps` mirrors host swap (or header-only), `/proc/locks` lists locks in the instance's pid namespace, and `fdinfo` appends `lock:` lines after `ino:` for held locks (39ea702)
- **D31** — `View::missing` counts absent names under fixed procfs, `/proc/sys`, `/proc/sysvipc`, process/thread (`net/`, `ns/`), sysfs, CPU/interface/loop and boot `/dev` trees as unimplemented paths with numeric/dynamic placeholders, so new dynamic directories must be excluded in `missing_path` (kernel/signal D24) (99b4216)
- **D33** — `mountinfo` and `mounts` report `fuse.<subtype>` with instance options (`user_id`, `group_id`, `default_permissions`, `allow_other`, `max_read`) and `/proc/filesystems` lists `nodev fuse` (omitting `fuseblk`/`fusectl`) (kernel/fuse D1) (c008749)
- **D34** — `/proc/<pid>/stat` exposes address-space layout fields (`start_code`..`env_end`) only when `View::may_read` passes with filesystem credentials, otherwise reporting `1, 1, 0` and zeros (6d9a9e8)
- **D35** — `MountLine` emits `shared:N`, `master:N` and `unbindable` propagation fields after mount options in `mountinfo` (never `propagate_from`) (kernel/vfs D6) (970cf6a)
- **D36** — Overlay `/proc/<pid>/exe` appends `" (deleted)"` once unlinked and follows `Node::Overlay` while linked or pinned regular `OpenFd` backing after removal (until the overlay instance is collected), so `OpenExe` consumers must handle overlay targets (9590431, 30e5002e, f985c1f8)
- **D37** — Cgroup directories retain `mkdir`'s umask-masked mode (fixed at creation) and enforce search permissions via `View::searched`/`searched_attrs` on lookup, `chdir` and `chroot` (kernel/vfs D50) (f5c09f7)
- **D41** — `subtree_control` rejects tokens without a single-byte `+`/`-` prefix and quota-only `cpu.max` writes retain the existing period or default to `100000` (45be9fae; 20137e4c; d053be24; 39e55b4b)
- **D42** — Synthetic sysfs conditionally exposes the platform DRM render-node hierarchy, subsystem link and uevent when a GPU renderer is enabled, matching device numbers with kernel/vfs D57 (87c7d9db)
- **D43** — Process-scoped proc nodes carry `(pid, serial)` to prevent PID-reuse retargeting, `/proc/net/snmp` reflects `ip_forward`, dynamic cgroup visibility is rechecked on access, and host sampling of unsupported synthetic children returns `EOPNOTSUPP` (zombie-leader `net/*` fallback superseded by D48) (b51818cf, 2609ab43, 3a90a0ef, d5b808e8)
- **D44** — Proc memory I/O uses one forced pagewise loop on a pinned `Mm`, releasing the `Mm` borrow across unlocked FUSE page fills while preserving stack growth and short counts at holes (25b0f2a0, 865d24c1)
- **D45** — Per-thread proc metadata reflects task `no_new_privs`, CPU mask and start ticks (with saved fallback for exited leaders), allows Linux-style `comm` writes, and sets dumpability-aware modes/owners on `fdinfo`, `ns` and devpts directories while keeping nsfs objects distinct from proc `ns` links (71790fde, 014c5dfd, 3e95c96a)
- **D46** — Pseudo writes return consumed length and resulting file position separately (honoring offset-zero checks) and attach namespace-scoped mount-event counters to pollable descriptions without notifying on anonymous or propagation-only changes (68130f74, 4e279fa9, 6fcaff37)
- **D47** — Procfs checks live process identity and dumpability, pins `environ`'s `Mm` at open, and enforces mode-based search on mqueue and other groups' `fd`, `fdinfo` and `ns` directories (retaining mode `0500` and search-only exemption on `ns`) (65e10e36, 36005e07, 3ad68857)

## Active (full detail)

### D1: Synthetic files are generated from kernel state when opened, like seq_file
- **What**: Nothing is stored; opening a procfs, sysfs or cgroup file generates its whole content (`syscall` at its first read instead, D40), later reads use that snapshot, and a read from offset 0 generates it again. Initialize optional synthetic stat fields through the empty Stat default.
- **Why**: Linux's seq_file gives the same effect for a file read in one go, and generating from live kernel structures keeps every file consistent with the kernel layer without bookkeeping.
- **Tradeoffs**: Large files are generated in full per open; of the files that change, only mounts, mountinfo and four cgroup2 files notify pollers (D38).
- **Watch out**: Regeneration uses the opener's credentials (D25) but the current reader's namespaces.
- **Source**: design review 2026-10-24 (§8.2); f6a82cc, affb1e2; f1212d8 (`syscall`), 68b70897

### D4: The root cgroup looks like a docker container's root
- **What**: `/proc/<pid>/cgroup` paths are relative to the reader's cgroup-namespace root, the root offers cpuset, cpu, memory and pids, and only `cgroup.procs`, `cgroup.threads` and `cgroup.subtree_control` are writable there; `memory.max`/`memory.current` at the root are the OOM killer's limit and measurement.
- **Why**: JVMs and Node.js recognise cgroup v2 and size heaps from it ("No metrics available" before); dockerd, podman, runc, crun and systemd then needed a real hierarchy with migration, built after Linux 6.1's `kernel/cgroup/cgroup.c`.
- **Tradeoffs**: Threaded cgroups remain unsupported, while the controller-generation and delegated metadata policy now lives in kernel/cgroup.
- **Watch out**: Mounts of cgroup2 are rooted at the caller's cgroup-namespace root.
- **Source**: rounds 58 (`58-cgroup`), 159 (`159-cgroup2-rw-mount`), 163 (`163-cgroup-tree`); b43ff37, affb1e2

### D5: Only pids, memory, freeze, kill and the device filter are enforced
- **What**: `pids.max` stops fork and thread creation, `memory.max` is enforced by the OOM killer's periodic check (and immediately when lowered) against a `memory.current` that counts what the members share once (kernel/mm's `Usage`, kernel/mm D44), `cgroup.freeze` stops threads transparently and counts a parent waiting for its vfork child as frozen (`Task::frozen`), `cgroup.kill` kills the subtree; other limits are format-checked and stored.
- **Why**: These are what `docker run --pids-limit`/`--memory`, podman's equivalents, `docker pause` and systemd's `TasksMax=`/`MemoryMax=` write. Host threads' scheduling is not under Appine's control, so `cpu.max`, `cpu.weight` and `cpuset.cpus` have nothing to act on.
- **Tradeoffs**: `memory.max` can be exceeded by tens of MB before the check notices; `memory.current` is no longer the plain sum of the members' VmRSS; `memory.high`/`low`/`min` and swap limits do nothing.
- **Watch out**: Freezing must not look like a stop signal: parents and wait must not see it, and interrupted syscalls restart after thaw; `Task::frozen` also means waiting for a vfork child, so a new reader must not take it for a freezer stop.
- **Source**: rounds 164 (`164-cgroup-limits`), 165 (`165-cgroup-freeze`); b593172, 1d3d559

### D9: kernel/procfs owns the synthetic-node framework, procfs, devpts/nsfs/mqueue and cgroup2 adapters
- **What**: kernel/procfs owns the shared synthetic-node framework (`View`, `FileKind::Proc`, missing-path accounting), per-process and system-wide procfs, `/proc/sysvipc`, `/proc/<pid>/net`, devpts, nsfs, mqueue nodes and cgroup2 adapters, while cgroup policy and device BPF belong to `kernel/cgroup`, `/proc/sys` to `kernel/sysctl` and `/sys` to `kernel/sysfs`.
- **Why**: `kernel/procfs.md` reached 38,953 B (84.5% of one read) while combining general procfs and devpts/nsfs/mqueue views with `/proc/sys` sysctls and `/sys`.
- **Tradeoffs**: `pseudo.rs` is partitioned across three modules by variant/table/section, pre-split `kernel/cgroup`, `kernel/sysctl` and `kernel/sysfs` decisions remain here under their original tags, and tracing belongs to `kernel/ptrace`.
- **Watch out**: Shared `View`, `stat`, `readdir`, `open_unwritable`, `pollable` and `missing_path` changes must stay synchronized across `kernel/procfs`, `kernel/sysctl` and `kernel/sysfs`, and open map bugs remain (per-thread fd views showing the leader's table, `task/<tid>` main-thread credential checks, `pagemap` following tid, non-advancing writes, partial change notifications, reader-namespace regeneration and missing `zoneinfo`/`pressure`/`kallsyms`).
- **Source**: c5236a1 (bug list since updated by 173da76, 4e64e74, 70c1bc6, 5d23297, f6a82cc, b43ff37, 5d7b936, 2aca260, 6d9a9e8, f5c09f7, affb1e2 and b593172; map fully refreshed in f1212d8); 45be9fae; 20137e4c; cf029f9a; d053be24; 60790c14; 39e55b4b; e0719858

### D16: Common sysctls exist, and root can write the read-only ones
- **What**: 40 recorded sysctls with 6.1's ranges are kept in `Kernel::sysctls`, with kernel.modprobe, kernel.tainted and vm.overcommit_memory (kernel/mm D24) handled on their own and kptr_restrict, drop_caches and mmap_rnd_bits given Linux's permissions; debug.exception-trace starts at arm64's 0 and is read through `recorded_value` by kernel/signal's unhandled-exception reports (kernel/signal D23), and writing 2 or 3 to drop_caches requests a FUSE node sweep while the host keeps the page cache (kernel/fuse D2).
- **Why**: Setup scripts write these sysctls and checkers read them, and `sysctl -p` and `sysctl -w` failed where Linux succeeds because the files were missing or read-only for root; exception-trace had x86's default of 1 where arm64 Linux 6.1 starts at 0, and drop_caches is the one way to make Linux forget unused FUSE inodes on demand.
- **Tradeoffs**: Apart from debug.exception-trace and drop_caches the recorded values change nothing, and randomize_va_space starts at 0, true of Appine's fixed layout, where Linux starts at 2.
- **Watch out**: Programs that read a recorded value back may act as if the setting applied, and `recorded_value` panics on a path missing from the table, so kernel/signal's `EXCEPTION_TRACE` must stay equal to its path there.
- **Source**: 42d2ffe, 7b7f73b, 3957a03

### D25: Write opens of read-only procfs files follow each file kind, and contents keep the opener's credentials
- **What**: Root may open read-only system-wide proc files and `/proc/sysvipc` for writing and their writes fail with `EIO` (`EINVAL` for per-process and fdinfo files), `/proc/<pid>/net`'s seq files and sysfs refuse only a write mode, `/proc/sys` refuses `O_TRUNC` too and namespace files are `EPERM`, while `FileKind::Proc` keeps the opener's credentials and regeneration builds its view with them, namespaces still coming from the current reader.
- **Why**: Linux lets root open read-only procfs files for writing (std::fstream and fopen "r+" on `/proc/cpuinfo` or status) and keeps the opener's credentials (`f_cred`) for regenerated content, while Appine refused the open and regenerated with the reader's credentials.
- **Tradeoffs**: One more `Rc<Cred>` per open procfs file, and `/proc/sys` values regenerated through a passed descriptor still follow the reader's network and IPC namespaces.
- **Watch out**: The per-kind errors were observed on native 6.8 and attributed to 6.1, and cgroup files keep their own rule (read-only ones open for root), which may not match `kernfs_fop_open`.
- **Source**: f6a82cc

### D28: `/proc/sys` opens by `test_perm`, and net sysctls belong to the network namespace's owner
- **What**: Opening a `/proc/sys` node uses `test_perm`'s bits (owner bits for euid 0, group bits for group 0; user/max_* keeps D22's rule), net.* sysctls are owned by root of the user namespace that owns the network namespace (`net_ctl_set_ownership`) and give the owner bits to holders of `CAP_NET_ADMIN` over it, ping_group_range shows its kernel group ids in the reader's namespace (65534 when unmapped, kernel/netns D14), and `/proc/stat`'s softirq line has the total and Linux's 10 per-type counts (all 0).
- **Why**: Root of a user namespace could not write the sysctls of a network namespace it owns, `CAP_DAC_OVERRIDE` wrongly opened `/proc/sys`, and BuildKit refused `/proc/stat`'s one-number softirq line, failing every docker build.
- **Tradeoffs**: `/proc/sys` now ignores capabilities other than `CAP_NET_ADMIN` on net.*, which can refuse callers that used to pass through `CAP_DAC_OVERRIDE`, as on Linux.
- **Watch out**: Sysctls that need their own capability checks rely on the write path's checks, and a node classified by path prefix (`sys/net/`) must stay accurate as nodes are added.
- **Source**: 2aca260

### D32: `/proc/cpuinfo` names all 64 Linux 6.12 arm64 HWCAP2 bits
- **What**: Decode each advertised HWCAP2 bit with its Linux 6.12 feature name, through `poe` at bit 63.
- **Why**: The 6.1 table ended at `ecv`, so a guest could receive an HWCAP2 bit that had no name in cpuinfo.
- **Tradeoffs**: The engine still masks unsupported features, so extending the table alone adds no guest capabilities.
- **Watch out**: Use a 64-bit mask for the high bits and keep post-6.12 HWCAP3 and HWCAP4 outside this ABI.
- **Source**: 16364c0, c3903020

### D38: Mounts, mountinfo and four cgroup2 files report changes to poll and inotify
- **What**: Open files carry an fd::ProcEvent counter and read snapshot, pseudo::pollable admits the supported procfs, sysfs and cgroup2 files, Vfs::mount_events counts mount changes, and cgroup::notify_changes compares dirty observations of cgroup.events, memory.events, memory.events.local and pids.events, updating poll counters before IN_MODIFY and regenerating stale contents at the next read from offset zero (kernel/vfs D51, kernel/cgroup D2–D3).
- **Why**: These files could not be epoll'ed and never reported a change, so mount monitors and cgroup event watchers (OOM reporting, freezer state) never woke.
- **Tradeoffs**: One mount counter serves every namespace, so any mount or propagation-type change marks every mountinfo reader; cgroup changes are seen at the next syscall, thread exit, freezer stop or timer pass, so a change undone in between is missed; other synthetic files still report no inotify events.
- **Watch out**: `notify_changes` regenerates the observed files after every BKL syscall while anything observes them, a process scan for cgroup.events, and a new place that changes a cgroup outside those points delays its notification until the next one.
- **Source**: affb1e2; 0f5c5132, b65799c8

### D39: Per-thread entries show the thread's credentials, and the reader is the reading thread
- **What**: status ids and the owners of per-process entries come from the thread under `task/<tid>` or the main thread (`Kernel::cred_of`, kernel/cred D1), the reader's credentials are the reading thread's, `may_read`'s access checks use the directory pid's (the main thread's) credentials except `syscall`'s (D40), and socket owners in `/proc/net` use the holding thread's fsuid.
- **Why**: `/proc/<pid>/task/<tid>` showed and was owned by the process's credentials, and the reader's credentials were the process's, which per-thread credentials made wrong.
- **Tradeoffs**: None known.
- **Watch out**: With per-thread credentials a thread's owners and the main thread's access checks can disagree, recorded as a bug in the map.
- **Source**: 1be1142; f1212d8 (access checks corrected)

### D40: `/proc/<pid>/syscall` follows `proc_pid_syscall`, generated at its first read
- **What**: `Entry::Syscall` (mode 0400) in the process and thread directories generates nothing at open and builds its content at the first read, so `/proc/self/syscall` shows the read itself, printing `running` for a live thread in state R other than the reader, the number with x0 to x5, sp and pc for one in the kernel (kernel/process D55), a negative number with sp and pc outside a syscall, `-1 0x0 0x0` for an exited main thread and `ESRCH` once another thread has gone, after a ptrace access check of that thread with the reader's own credentials (`may_read_as`, `EPERM`), as lock_trace does.
- **Why**: The hang dump (harness D39) needs Linux's file, which Appine lacked.
- **Tradeoffs**: With no Yama, any reader passing the ptrace check reads another process's file where Linux's ptrace_scope 1 limits it to ancestors, and the record is a snapshot whose registers can be a moment old.
- **Watch out**: Only `syscall` checks the target thread itself; the other per-thread checks use the main thread's credentials (D39).
- **Source**: f1212d8

### D48: Procfs aligns task `pagemap`, zombie `net/*`, single-record net errors, `eventfd-id`, and `FDSize` with Linux 6.1

- **What**: Expose `Entry::Pagemap` in `TASK_ENTRIES`, pin `PinnedNet` onto `PseudoNode::Net` from a live named task (returning empty `readdir` and `ENOENT` on zombie leaders while keeping pre-opened `net/*` fds readable), return `EACCES` on writes to `netstat`/`snmp`/`sockstat`/`sockstat6`, emit `eventfd-id` in `fdinfo`, and report `FdTable::capacity()` for `status` `FDSize`.
- **Why**: Five confirmed Linux 6.1 ABI mismatches remained across per-thread `pagemap`, zombie leader `mem`/`pagemap`/`net`, single-record net write errors, eventfd `fdinfo`, and `FDSize`.
- **Tradeoffs**: An open `net/*` file keeps its lookup-time network namespace alive after leader exit (D51 covers zombie memory-file opens under Linux 6.12).
- **Watch out**: Callers relying on the old zombie-leader `/proc/<pid>/net/*` fallback now receive `ENOENT` and must inspect a live worker thread or pre-open the file before leader exit.
- **Source**: b9497c7e, f4ad3cf3

### D49: Pidfd fdinfo follows the target TID through exit and reap

- **What**: `Pid` and `NSpid` report the pidfd target's TID relative to the proc mount, or zero when the mount cannot see it.
- **Why**: A thread pidfd identifies an individual thread, and Linux keeps a zombie leader's PID visible until reap.
- **Tradeoffs**: Readers must distinguish a leader that has exited from a reaped leader or an exited non-leader, both of which report `-1` in the two fields.
- **Watch out**: Look up nested PID namespaces by the thread-group ID and translate the target TID at each level.
- **Source**: b184f51c

### D50: `PROCMAP_QUERY` shares VMA identity with maps and smaps

- **What**: Query joined VMAs by address, permissions and backing using the same inode and name as maps and smaps, and emit smaps flags `gd`, `ac`, `nr`, `dp` and `sl` in Linux bit order.
- **Why**: Linux 6.12 readers can query a mapping directly and distinguish droppable and sealed mappings in smaps.
- **Tradeoffs**: GNU build-ID lookup covers only offset-zero ELF64 mappings and examines at most 256 program headers within the VMA.
- **Watch out**: Each query requires a live task (`ESRCH`) and ptrace read access with the opener's credentials (`EACCES`).
- **Source**: d72bdef7

### D51: Opening a zombie's memory files follows Linux 6.12

- **What**: Require a live named task before the ptrace check for `mem`, `pagemap`, `environ`, `auxv` and `smaps_rollup`, returning `ESRCH` even under `task/<leader>` when workers survive.
- **Why**: The guest now advertises `6.12.0-appine` in `/proc/version`, and Linux 6.12 returns `ESRCH` when the named task has lost its address space.
- **Tradeoffs**: A new open of those five files fails on a zombie, while `maps`, `smaps` and `cmdline` still open and read EOF.
- **Watch out**: Already-open `mem`, `pagemap` and `environ` descriptors can read the original address space while a worker shares it and return EOF once it is freed.
- **Source**: f4ad3cf3

### D52: `PAGEMAP_SCAN` batches page ranges and procfs exposes Linux 6.12 memory counters

- **What**: Scan the address space captured at open in chunks of 512 pages, coalesce matching pages by returned category, copy up to 128 regions per batch and report the resume address in `walk_end`.
- **Why**: To match the 6.12 memory interfaces, procfs also marks mergeable VMAs with `mg` and reports zero for KSM in both smaps views and for `Zswap`, `Zswapped` and `SecPageTables` in meminfo.
- **Tradeoffs**: Without asynchronous write protection, `PM_SCAN_WP_MATCHING` skips all mappings, `PM_SCAN_CHECK_WPASYNC` returns `EPERM` at the first mapping, and every mapped page reports `PAGE_IS_WRITTEN` even where Linux can return no categories.
- **Watch out**: Release the target `Mm` borrow before copying results so self-scans and retries on cold FUSE output pages can access the caller's memory.
- **Source**: 3dbd72b8

### D53: Synthetic `/proc/asound/*` exposes virtual ALSA card 0 and live playback substreams

- **What**: Add `PseudoNode::{Asound, AsoundSub}`, `ASOUND_STATIC`, and live playback substream snapshot formatting (`card0/pcm0p/sub0..15/{info,status,hw_params,sw_params}`) in `core/kernel/src/pseudo.rs` gated on `k.audio.is_some()`.
- **Why**: `aplay -l`, `alsa-lib`, PulseAudio, and PipeWire read `/proc/asound/*` to discover sound cards, PCM devices, timers, and active substream state.
- **Tradeoffs**: Emits static card 0 (`Appine`) metadata and live playback substreams while omitting capture substreams (`pcm0c`) until capture support is added.
- **Watch out**: Validate audio daemons parsing non-standard fields under `/proc/asound/card0/pcm0p/subN/*` on real Alpine and Debian roots.
- **Source**: becaa503

### D54: `/proc/<pid>/status` `Groups:` unconditionally emits a trailing space before newline

- **What**: Stream translated supplementary GIDs directly into `/proc/<pid>/status` and unconditionally append `" \n"` (yielding `Groups:\t \n` when empty and `Groups:\t10 1000 \n` when non-empty).
- **Why**: Linux `fs/proc/array.c` always emits a trailing space on `Groups:`, and strict parsers such as Crashpad reject lines without it.
- **Tradeoffs**: Alters the exact byte output of `Groups:` relative to earlier Appine releases while leaving whitespace-splitting callers unaffected.
- **Watch out**: External scripts asserting exact string equality against the old non-Linux `Groups:` line without a trailing space will need updating.
- **Source**: 581032d8

### D55: `/proc/asound` PCM and substream `info` views share `format_asound_pcm_info`

- **What**: Extract `format_asound_pcm_info` in `pseudo.rs` to format both `/proc/asound/card0/pcm0{p,c}/info` and `sub<n>/info`, and replace the iterator lookup in `asound_pcm_direction` with a direct two-arm `match`.
- **Why**: Both PCM and substream `info` views previously duplicated the same multi-line format template, and `asound_pcm_direction` scanned a two-element array.
- **Tradeoffs**: Adds one small internal formatting helper in `pseudo.rs`.
- **Watch out**: Guard against formatting drift across playback and capture `info` views through the existing audio procfs and guest ALSA tests.
- **Source**: 8626c734

## Superseded

- ~~Regenerated content uses the current reader's credentials, not the opener's (D1 in part, §8.2)~~ → replaced by **D25** in f6a82cc (2026-11-08)
- ~~No common-ancestor permission check on cgroup migration (D4 in part, round 163)~~ → replaced by **D26** in b43ff37 (2026-11-08)
- ~~Recorded sysctls change nothing, and debug.exception-trace starts at x86's 1 (D16 in part, 42d2ffe)~~ → replaced by **D16** in 7b7f73b (2026-11-08); drop_caches acts since 3957a03 (2026-11-09, no SUPERSEDES declared)
- ~~Synthetic files that change do not notify pollers, mountinfo and `cgroup.events` included (D1's and D4's tradeoffs, §8.2, rounds 58, 163)~~ → narrowed by **D38** in affb1e2 (2026-11-09, no SUPERSEDES declared): mounts, mountinfo and four cgroup2 files report
- ~~`memory.current` counts shared pages once per process (D5's tradeoff, round 164)~~ → replaced by **D5** in 1d3d559 (2026-11-10, no SUPERSEDES declared)
- ~~`may_read`'s access checks go by the target thread (D39 in part, 1be1142)~~ → corrected in f1212d8 (2026-11-11): they use the main thread's credentials (a bug in the map), and only **D40**'s `syscall` checks the thread
- ~~D9 combined ownership of procfs, cgroup policy and device BPF~~ → replaced by **D9** in cf029f9a (2026-11-14)
- ~~Comparing every observed cgroup file at every checkpoint under D38~~ → replaced by **kernel/cgroup D2** in 0f5c5132 (2026-11-17), preserving poll and inotify delivery.
- ~~D9 combined ownership of /proc/sys sysctls and sysfs in kernel/procfs (cf029f9a)~~ → replaced by **D9**, kernel/sysctl **D1** and kernel/sysfs **D1** in e0719858 (2026-11-22).
- ~~Returning ENOENT when reopening an unlinked overlay executable~~ → replaced by **D36** in f985c1f8 (2026-11-25)
- ~~Preserving `ThreadGroup::leader_net` and falling back through live threads or `init_ns` for zombie leader `/proc/<pid>/net/*` lookups (D43 in part, 2609ab43)~~ → replaced by **D48** in b9497c7e (2026-11-26)
- ~~Zombie leader `mem` and `pagemap` opens failing with `ESRCH` (D17 in part, 79a60cf)~~ → replaced by **D48** in b9497c7e (2026-11-26, no SUPERSEDES declared)
- ~~Zombie `mem` and `pagemap` opens succeed and read EOF (D17 and D48 in part)~~ → replaced by **D51** in f4ad3cf3 (2026-11-29)
- ~~The arm64 HWCAP2 name table ends at Linux 6.1's `ecv` (D32)~~ → replaced by **D32** in c3903020 (2026-11-29)
