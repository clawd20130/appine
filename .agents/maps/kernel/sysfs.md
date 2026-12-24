# kernel/sysfs Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/sysfs.md` for the paired decision history (decisions from before the split are D14, D29, D42 and the sysfs parts of D2, D3, D9, D25 and D31 in `.agents/decisions/kernel/procfs.md`).
>
> Verified: 2026-12-12 (full source-verified refresh across pseudo.rs sysfs tables/handlers and hal host_cpus; 9 confirmed, 1 partial applied, 1 bug recorded)
>
> Maintained: 2026-12-23 (targeted verification only since the full mapping; latest change: SYS_AUDIO adds the capture PCM class/sound/pcmC0D0c and /sys/dev/char/116:24)

## Responsibilities

`kernel/sysfs` implements the synthetic `/sys` filesystem tree inside `core/kernel/src/pseudo.rs`:

- CPU topology and host-copied `cache/` and `cpufreq/` attributes under `/sys/devices/system/cpu/`;
- per-network-namespace `/sys/class/net/<if>/` interface, bridge (`bridge/`, `brif/`), and port
  (`brport/`) views;
- `/sys/block/loop<n>/` loop-device attributes, `/sys/block/sda/` (`sda1/`) synthetic rootfs
  backing block attributes, and `/sys/dev/block/<major>:<minor>` symlinks;
- `/sys/module/overlay/parameters/` defaults, `/sys/kernel/sched_ext/{state,enable_seq}`, the
  `/sys/fs/cgroup/` mount point, and conditional platform DRM render-node (`SYS_GPU`) and ALSA
  sound (`SYS_AUDIO`) discovery paths sharing `SYS_PLATFORM`.

Root: in `core/kernel/src/pseudo.rs`, `SYS_PLATFORM`, `SYS_GPU`, `SYS_AUDIO`, `ROOT_BLOCK_DEV`, `ROOT_PART_START`, `SYS_STATIC`,
`SYS_NET_DIR`, `SYS_BLOCK_DIR`, `SYS_DEV_BLOCK_DIR`, `BLOCK_FILES`, `NET_FILES`, `BRIDGE_FILES`,
`PORT_FILES`, `SYS_CPU_DIR`, `CPU_FILES`, `HOST_CPU_FILES`, `CGROUP_POINT`,
`PseudoNode::{SysRoot, Sys, SysCpu, SysNet, SysBrif, SysBlock, SysDevBlock}`, the `sysfs` section
(`root_dev_block_target`, `root_block_file`, `net_file`, `cpu_file`, `cpu_list`, `cpu_mask`,
`host_cpu_file`, `parse_cpu_list`, `parse_cpu_mask`, `cpu_list_of`, `cpu_mask_of`, `cpu_mask_for`,
`HOST_CPU_PRESENT`, `host_cpu_has`, `host_cpu`), and the sysfs arms of `View` (`sys_net_ns`,
`bridge_roles`, `parent`, `name`, `lookup`, `kind`, `readlink`, `missing_path`), `stat`, `fs_of`,
`readdir`, `node_ino`, `ino_of`, `open_unwritable`, `pollable`, `poll_event`, `has_iter`, and
`content`.

Outside the module: shared `Pseudo`/`View`/`FileKind::Proc` snapshot and `ProcEvent` machinery
(`kernel/procfs`); sysfs mounting, per-netns device allocation, and single-instance rules
(`kernel/mount`, `kernel/vfs`); open/read dispatch (`kernel/files`, `kernel/fileio`); loop-device
state (`kernel/loop`); network interface/bridge/port views and counters (`kernel/net`,
`kernel/netns`); the cgroup2 tree mounted at `fs/cgroup/` (`kernel/cgroup`); guest MIDR (`engine`);
host CPU and `tx_queue_len` probes (`hal`).

## Key types

- `PseudoNode` sysfs variants:
  - `SysRoot` (`/sys`);
  - `Sys(&'static [u8])` (static path from `SYS_STATIC`, `SYS_PLATFORM`, `SYS_GPU`, or `SYS_AUDIO`);
  - `SysCpu(u32, &'static [u8])` (`cpu<n>` or subpath in `CPU_FILES` / `HOST_CPU_FILES`);
  - `SysNet(u32, &'static [u8])` (interface index in mount's netns + subpath in `NET_FILES` /
    `BRIDGE_FILES` / `PORT_FILES`);
  - `SysBrif(u32, u32)` (`<bridge>/brif/<port>` symlink by `(bridge_ifindex, port_ifindex)`);
  - `SysBlock(u32, &'static [u8])` (`loop<n>` or subpath in `BLOCK_FILES`);
  - `SysDevBlock(u32, u32)` (`/sys/dev/block/<major>:<minor>` symlink for `7:<n>`, `8:0`, `8:1`).
- `CGROUP_POINT` — `pub(crate) const PseudoNode::Sys(b"fs/cgroup/")`.
- Fixed tables: `SYS_STATIC` (53 paths), `SYS_PLATFORM` (3 shared parent directories conditional on
  `k.gpu.is_some() || k.audio.is_some()`), `SYS_GPU` (6 paths, conditional on `k.gpu.is_some()`),
  `SYS_AUDIO` (conditional on `k.audio.is_some()`),
  `BLOCK_FILES` (23), `NET_FILES` (36), `BRIDGE_FILES` (10), `PORT_FILES` (4), `CPU_FILES` (19),
  and `HOST_CPU_FILES` (68, sorted for binary search).
- `HOST_CPU_PRESENT` — process-wide `OnceLock<Box<[[AtomicU8; 68]]>>` caching tri-state
  (`UNKNOWN = 0`, `ABSENT = 1`, `PRESENT = 2`) host sysfs readability per `(guest CPU,
  HOST_CPU_FILES index)`.

## Public entry points

- `pseudo::CGROUP_POINT` (mounted by `kernel/mount` for cgroup2).
- `View::sys_net_ns` (resolves a sysfs mount's network namespace).
- Sysfs dispatch arms inside `kernel/procfs`'s `View`, `stat`, `fs_of`, `readdir`, `node_ino`,
  `ino_of`, `open_unwritable`, `pollable`, `poll_event`, `has_iter`, and `content`.

## Data flow / lifecycle

### Static tree, GPU paths, and kernfs semantics

- `SYS_STATIC` provides `block/` (`sda/` and `sda/sda1/`), `class/net/`, `dev/block/`,
  `devices/system/cpu/` (`online`, `possible`, `present`, `offline`), the empty `fs/cgroup/` mount
  point, `kernel/sched_ext/{state,enable_seq}` (`disabled\n` and `0\n`), and
  `module/overlay/parameters/` (`redirect_max` = `256\n`; `check_copy_up`, `index`, `metacopy`,
  `nfs_export`, `redirect_always_follow`, `redirect_dir`, `xino_auto` all `N\n`).
- When `k.gpu.is_some() || k.audio.is_some()`, `SYS_PLATFORM` adds shared `bus/`, `bus/platform/`,
  and `dev/char/` directories once without duplicate `readdir` entries.
- When `k.gpu.is_some()`, `SYS_GPU` adds `dev/char/226:128/device/`
  (`drm/renderD128/`, symlink `subsystem -> /sys/bus/platform`, and `uevent` reporting
  `OF_FULLNAME=/appine-gpu`, `OF_COMPATIBLE_N=1`, `OF_COMPATIBLE_0=virtio,mmio`) so `libdrm`
  discovers `/dev/dri/renderD128`.
- When `k.audio.is_some()`, `SYS_AUDIO` adds `class/sound/{card0,controlC0,pcmC0D0c,pcmC0D0p,timer}/*`
  (`id`, `number`, `dev`, `uevent`, `device`/`subsystem` symlinks) and
  `dev/char/116:{0,16,24,33}` symlinks to `/sys/class/sound/{controlC0,pcmC0D0p,pcmC0D0c,timer}` so
  `alsa-lib`, PulseAudio, and PipeWire discover card 0 without `udevd`.
- Metadata (`stat`): directories are `0755`, symlinks `0777`, regular files `0444` with reported
  `size = 4096` and `blocks = Some(0)` (`st_blksize` 4096), owned by `(0, 0)`. `SysRoot` has inode
  `1`; all other sysfs nodes hash to `ino_of(node) | 1`.
- Access and I/O semantics: sysfs is read-only (`open_unwritable` rejects write access modes with
  `EACCES` while permitting `O_TRUNC` alone, matching `kernfs_fop_open`). Every sysfs file node
  (`Sys`, `SysCpu`, `SysNet`, `SysBlock`) is `pollable` with a constant `ProcEvent::kernfs(1)`
  (reporting `POLLERR | POLLPRI` in addition to `POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM` until
  first read from offset 0) and returns `true` from `has_iter` (allowing native AIO).
- Mounting (`kernel/mount` / `kernel/vfs`): one sysfs superblock per network namespace (`Vfs::sys_dev`,
  reusing the boot device in the initial netns), tagged at mount time with the mounter's network
  namespace (`View::sys_net_ns`, falling back to `k.init_ns.net`).
- Missing-path tracking (`missing_path`): records absent lookups under `SysRoot`, fixed `Sys(path)`,
  `SysCpu`, `SysNet` (except `brif/`), and `SysBlock`, while excluding dynamic directories
  (`class/net/`, `block/`, `dev/block/`, `brif/`, and `cpu<digits>` under `devices/system/cpu/`).

### CPUs

- Guest CPU count (`cpus()`) equals `appine_hal::host_cpus().len()`: a one-time snapshot of the host
  process's `sched_getaffinity` mask capped at `available_parallelism().min(64)`. Guest CPU `i` maps
  to host CPU `host_cpus()[i]`.
- Under `/sys/devices/system/cpu/`, `online`, `possible`, and `present` format `0..cpus()` via
  `cpu_list`, and `offline` reads `\n`.
- Each `cpu<n>/` synthesizes `online` (`1\n`), `regs/identification/midr_el1` (from
  `appine_engine::guest_midr()`) and `revidr_el1` (`0x0000000000000000\n`), and `topology/`
  (`cluster_id` = `-1`, `core_id` = `n`, `physical_package_id` = `0`, single-CPU
  `cluster_cpus`/`core_cpus`/`thread_siblings` masks/lists, all-CPU `core_siblings`/`package_cpus`
  masks/lists).
- `cache/index{0..3}/` and `cpufreq/` entries from `HOST_CPU_FILES` appear only when `host_cpu_has`
  reports them present and readable via `appine_hal::cpu_sysfs_readable` (cached once per
  `(guest CPU, index)` in `HOST_CPU_PRESENT`). `host_cpu_file` reads the host file and translates
  host CPU indices to guest CPU indices (dropping non-guest CPUs) in `shared_cpu_list`,
  `shared_cpu_map`, `affected_cpus`, and `related_cpus`, returning other files verbatim.

### Network interfaces, bridges, and ports

- `/sys/class/net/` reflects `View::sys_net_ns(mnt)`: lookups, existence checks, naming, and
  `SysBrif` `readlink` use targeted `netdev` helpers (`interface_index_by_name`, `has_interface`,
  `interface_name_by_index`), preserving raw byte port names in `../../<port>/brport` symlinks.
- Every interface exposes `NET_FILES`; `View::lookup` and `readdir` gate `BRIDGE_FILES` (10,
  including `brif/` listing ports where `v.master == Some(bridge_index)`) on bridges
  (`Kind::Bridge`) and `PORT_FILES` (4) on bridge ports (`v.master.is_some()`) via `bridge_roles`.
- Virtual devices (`netdev::views`) report Ethernet `type` `1`, `addr_len` `6`, broadcast
  `ff:ff:ff:ff:ff:ff`, `flags & !STATE_FLAGS` (stripping `IFF_RUNNING`/`LOWER_UP`/`DORMANT`/`ECHO`),
  `iflink` = peer index or self, `operstate` (`unknown`/`lowerlayerdown`/`up`/`down`), `carrier`
  (`EINVAL` when `!IFF_UP`), `tx_queue_len` from `v.txqlen`, fixed bridge defaults (`stp_state` `0`,
  `bridge_id`/`root_id` `8000.<mac>`, etc.), port defaults (`path_cost` `2`, `priority` `32`,
  `state` from `v.port_state`), and zero `statistics/*`.
- Any removed interface (virtual or base) falls through `netdev::base` and returns `ENODEV`. Live
  base/host interfaces report `type` `772` for loopback else `1`, `carrier` (`EINVAL` when
  `!IFF_UP`, else `IFF_RUNNING != 0`), and `flags & !STATE_FLAGS`. On base/host interfaces, only
  the initial network namespace (`ns.host_net.is_none()`) reads `k.traffic` counters
  (`rx_bytes`/`rx_packets`/`tx_bytes`/`tx_packets`) and `appine_hal::net::tx_queue_len` (default
  `1000`); non-initial namespaces report zero counters and `tx_queue_len` `1000`.

### Block devices (`sda` and `loop<n>`)

- Synthetic rootfs disk/partition derived from `ROOT_BLOCK_DEV = split_rdev(ROOT_DEV)` (`8:1`) and
  `ROOT_PART_START = 2048`: `/sys/block/sda/` (`dev` `8:0`, `removable` `0`, `ro` `0`, `size` =
  `part_sectors + 2048`, `uevent` with `DEVNAME=sda`/`DEVTYPE=disk`, and `queue/*` constants) and
  `/sys/block/sda/sda1/` (`dev` `8:1`, `partition` `1`, `ro` `0`, `start` `2048`, `size` =
  `(blocks * block_size) >> 9` from `Store::fs_stats`, `uevent` with `DEVNAME=sda1`,
  `DEVTYPE=partition`, `PARTN=1`).
- `/sys/block/loop<n>/` enumerates `k.loops.numbers()` with `BLOCK_FILES` filtered by
  `Loops::sysfs_exists(n, path)` (`loop/` appears only while bound). `uevent` is synthesized as
  `MAJOR=7 / MINOR=<n> / DEVNAME=loop<n> / DEVTYPE=disk`; all other files read from
  `Loops::sysfs_read`, which returns `EISDIR` for directory paths (`""`, `"queue/"`, `"loop/"`) and
  `ENOENT` when the device or attribute is absent (removed or unbound), matching `uevent`.
  `pseudo::gone` also treats absent non-directory `SysBlock` nodes as gone so even the first
  offset-0 read on an already-open stale fd returns `ENOENT`.
- `/sys/dev/block/` exposes `SysDevBlock(major, minor)` symlinks: `7:<n> -> ../../block/loop<n>` for
  every existing loop device (bound or unbound), `8:0 -> ../../block/sda`, and
  `8:1 -> ../../block/sda/sda1`. Lookup, `readlink`, and `SysBlock` file reads re-check existence.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/procfs`: dispatches sysfs lookup, `stat`, `fs_of`, `readdir`, `node_ino`, `ino_of`,
  `open_unwritable`, `pollable`, `poll_event`, `has_iter`, `missing_path`, and `content`.
- `kernel/mount`: mounts `/sys` and mounts cgroup2 on `pseudo::CGROUP_POINT`.
- `kernel/files` / `kernel/fileio`: open and read sysfs files via `open_pseudo`.

### Outbound

- `kernel/procfs`: shared `View`, `FileKind::Proc`, `ProcEvent::kernfs`, `tree_*` helpers, and
  missing-path stub recording.
- `kernel/vfs` / `kernel/store`: `ROOT_DEV`, `Vfs::sys_net_ns`, `Store::fs_stats`.
- `kernel/loop`: `Loops::{numbers, sysfs_exists, sysfs_read}`.
- `kernel/net` / `kernel/netns`: `Traffic::get`, `net::operstate`, `netdev::{interfaces, views,
  base, interface_index_by_name, has_interface, interface_name_by_index}`.
- `engine`: `appine_engine::guest_midr`.
- `hal`: `host_cpus`, `cpu_sysfs`, `cpu_sysfs_readable`, `net::tx_queue_len`.

## Invariants and gotchas

- `cpus()` must stay consistent with `/proc/cpuinfo`, `/proc/stat`, `status`, `sched_getaffinity`,
  and cgroup `cpuset`.
- `SYS_GPU`'s device number (`226:128`) must match `/dev/dri/renderD128` and `SYS_AUDIO`'s device
  numbers (`116:{0,16,24,33}`) must match `/dev/snd/{controlC0,pcmC0D0p,pcmC0D0c,timer}` (`kernel/vfs`,
  `kernel/files`), while `SYS_STATIC` supplies `dev/` and `SYS_PLATFORM` supplies `bus/`,
  `bus/platform/`, and `dev/char/` without duplication.
- `HOST_CPU_FILES` must stay strictly lexicographically sorted because `host_cpu_has` indexes
  `HOST_CPU_PRESENT` via `HOST_CPU_FILES.binary_search(&path)`.
- Dynamic directories (`class/net/`, `block/`, `dev/block/`, `brif/`, and `cpu<digits>` under
  `devices/system/cpu/`) must remain excluded in `missing_path` so probing absent dynamic names does
  not inflate unimplemented-path counts.
- `ROOT_BLOCK_DEV` is derived from `ROOT_DEV` (`0x801`); `sda` / `sda1` live only in sysfs with no
  corresponding `/dev/sda` or `/dev/sda1` block nodes.

## Confirmed bugs / technical debt

- **Fidelity gaps:** `/sys/class/net/<if>`, `/sys/block/loop<n>`, and `/sys/block/sda` are plain
  directories rather than symlinks into `/sys/devices/`; no `/dev/sda` or `/dev/sda1` block device
  nodes exist despite `/sys/dev/block/8:{0,1}` advertising them; other modules, `firmware/`,
  `power/`, and NUMA nodes are absent.
- **Static host CPU sysfs visibility cache:** `HOST_CPU_PRESENT` caches `cpu_sysfs_readable` for the
  lifetime of the host process, so hot-plugged host CPUs whose `cpufreq/` attributes appear or
  disappear at runtime retain their first-probed visibility until restart.

## Open questions

- None recorded.
