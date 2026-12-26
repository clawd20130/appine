# kernel/vfs Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/vfs.md` for the paired decision history (also holds pre-split decisions on mounts, inotify, AIO, loops, timerfd, overlayfs, locks, pipes, xattrs, open files, and file I/O).
>
> Verified: 2026-12-16 (full mapping, 15 claims independently verified; 7 confirmed bugs)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `Cached::stat_ino`, `Vfs::resolve_tracking_overlay` pure-overlay walk tracking, and `Vfs::accessed -> bool` cache invalidation)

## Responsibilities

Path resolution, mount-flag checks, tmpfs instances/accounting, `/dev` setup, `/run/appine/wayland-0` socket creation, and metadata/dir/namespace syscalls: `core/kernel/src/vfs/{mod,dev}.rs` (excl. mount table and overlay methods), `syscall/fs.rs` (`getdents64`, Metadata, stat, Changing the namespace, chmod/chown/utimensat, Paths, tmpfs accounting, shared helpers), and tmpfs options in `syscall/mount.rs`. Open/ioctl is `kernel/files`; I/O/size/seek is `kernel/fileio`; locks, pipes, loops, mounts, overlay, xattrs, inotify, and FUSE are separate modules.

## Key types

- `Node::{Store, Pseudo, Overlay, Fuse}` pairs `MountId` with store `Ino`, `PseudoNode`, `OvlId`, or `FuseId` (`Node::ino` returns `Some` only for `Store`). `Dentry = (Node, Vec<u8>)`; `WalkDentry` adds `unlinked`.
- `FsContext` holds `root`, `cwd`, `umask`, `MntNs`. `Vfs` owns `Store`, mounts/namespaces, `Cached`, `ExeCache`, `Overlays`, `Fuses`, per-ns `ns_events`, `removed_dirs`, `memfd_sizes`, `tmpfs_file_ranges`, `anon` attrs, `sweep_bits` (`VFS_*`), and `display_socket_ino`.
- `Pseudo` supplies lookup, kind, parent/name, readlink, magic jumps/dentries, `protected_symlinks`, `missing`, and `searched` (`View` live, `Offline` boot/host). `Cached` snapshots `store::Meta`, `store_points`, `usable`, `root_readonly`, `root_noexec` (`CachedCred` drives `can_search`/`check_dac`); `Pending` has 64 inline slots; `WalkPending` has 32 stack slots + `overflow`/symlink `bufs`.
- `Tmpfs` holds ephemeral `root`, `TmpfsParams`, `used`, `changed`, and `unlinked` (`UnlinkedTmpfs`); `TmpfsFileRanges` tracks `allocated`/`data` `PageRuns`; `TmpfsMapping` handles fault/punch; `TmpfsOptions` parses mount/remount options.
- `Attrs::{Store, Overlay, Pts, Anon, Mq, MqDir, Cgroup, Fuse}` routes mutable metadata; `AnonTarget::{Pipe, Socket}` backs `AnonAttrs`; `Device` models `/dev` char/loop devices.

## Public entry points

- Resolution: `Vfs::{resolve, resolve_tracking_overlay, walk, resolve_mountpoint, walk_resolve, walk_resolve_open, resolve_parent, resolve_parent_with, resolve_parent_open, found_path, path_of, reach, mounts_from}`, `Cached::{stat, stat_ino, readlink, access}`, `start_dir`, `lookup_at`, `create_parent_at`, `may_create`, `display_path`, `normalize`.
- Syscalls: `newfstatat`, `fstat`, `statx`, `statfs`/`fstatfs`, `faccessat`/`faccessat2`, `fchmod`/`fchmodat`/`fchmodat2`, `fchown`/`fchownat`, `utimensat`, `getdents64`, `readlinkat`, `getcwd`, `chdir`/`fchdir`, `chroot`, `umask`, `mkdirat`, `mknodat`, `symlinkat`, `linkat`, `unlinkat`, `renameat2`.
- Internal/boot/tmpfs: `Vfs::{open, open_with_devices}` (`open_with_gpu` in tests), `display_socket_ino`, `dev::{ensure_dev_nodes, populate, populate_gpu, populate_audio, populate_display, open}`, `write_file*`, `read_file`, `file_stat`, `dev_ino`, `file_inode_flags`, `file_accessed`, `Vfs::{accessed, readonly, sb_readonly*, sb_flags, set_sb_flags, has_sweep_work, anon_attrs, pipe_io_time, new_tmpfs, new_fuse, add_fuse_mount, fuse_child, fuse_permission, released}`, tmpfs accounting hooks (`TmpfsMapping`, `tmpfs_*`, `seek_data_or_hole`), `evict_unlinked_tmpfs`.

## Data flow / lifecycle

### Path lookup and search

`start_dir` rejects empty input before `dirfd` (`ENOENT`). Absolutes start at `root`; relatives use `cwd` (`AT_FDCWD`) or `dirfd`'s dir (`EBADF`/`ENOTDIR`). `lookup_at_or_fd` with empty path + `AT_EMPTY_PATH` takes `cwd` or fd node (`EBADF` if none). `read_path_buf` reads into 256 B stack `PathBytes` (heap fallback `<= PATH_MAX - 1`).

`walk_resolve` / `walk_resolve_open` runs `walk_in` in one `Store::snapshot` via `WalkPending` (skipping final `Dentry` when `!want_found`, returning `links == 0`). Trailing `/` forces final-link follow and searchable dir. Components (`<= 255` B `ENAMETOOLONG`, dir `ENOTDIR`) fuse `may_search` for `Store`/`Overlay` via `check_dir_search` (`Store::with_stat`). `.` keeps `found`; `..` clears it, stops at `root`, climbs stacked mounts (`dotdot`), checks `store_below` (`ENOENT` outside bind subtree), and enters top mount via `mounted` (`Mounts::children`: O(1) childless, `partition_point` scan, hash index for stacks `> 8`). Normal walks clear `MNT_EXPIRE`; `resolve_mountpoint` keeps it.

`searches_all` skips search on `Store`/`Overlay`/`Pseudo` for init-ns `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`; `View::searched` handles `Cgroup` dirs, `MqRoot`, and other-group live proc `fd`/`fdinfo`/`ns` (`faccessat` mirrors via `allows_own_proc_dir`). `chdir`/`fchdir`/`chroot` check `searched_attrs` or FUSE `may_chdir` (`chroot` needs caller-ns `CAP_SYS_CHROOT`). FUSE checks `Conn::allows`, `default_permissions` (or `0o111` exec), and batches plain misses into `Query::LookupWalk` (`FUSE_RETRY` retries up to 16,384×). Lookup `ENOENT` calls `Pseudo::missing`.

### Symlinks and scoped walks

- 41st symlink -> `ELOOP` (`MAX_SYMLINKS = 40`). Trailing store link in sticky world-writable store dir (incl. `link/`) hits `fs.protected_symlinks` (`EACCES` unless `fsuid == link.uid || dir.uid == link.uid`). Next check `RESOLVE_NO_SYMLINKS` and mount `NOSYMFOLLOW` (`ELOOP`). Proc `follow` checks `may_read` before magic flags; `Pseudo::magic` (`Fd`, `Ns`, `Root`, `Cwd`, `Exe`; not `self`/`thread-self`) enforces `NO_MAGICLINKS`, `NO_XDEV`, and `BENEATH|IN_ROOT` (`EXDEV`). `follow_fd` keeps overlay nodes (`OpenFd` on open walks for unlinked upper regulars), linked store regulars/devices, dirs, `Path`, `Proc`, and slave PTYs; deleted regulars/memfds use `OpenFd`.
- `BENEATH` rejects `/` input/targets and leading `..` (`EXDEV`); `IN_ROOT` anchors `/` at `dirfd`; `NO_XDEV` rejects mount crossings and absolute symlinks unless `root_set` holds on link dir's mount. `openat2` validates `open_how` (`< 24` `EINVAL`, `> 4096` or nonzero tail `E2BIG`), `RESOLVE_CACHED` + `O_CREAT|O_TRUNC|O_TMPFILE_BIT` (`EAGAIN`) pre-path-copy. `open_path_with` fast-paths `res == 0` non-`O_PATH` `O_CREAT` (no `O_TMPFILE_BIT`, no trailing `/`, and leaf != `.`/`..`) via `resolve_parent_open` (direct create on missing store leaf; 1-component `walk_resolve_open` on non-symlink/`O_EXCL` store leaf; full walk otherwise). `open_create_target` rejects trailing `/` or dots (`EISDIR`), creates mqueues, rejects writable cgroups (`EACCES`), delegates FUSE, and follows dangling symlinks with fresh 40-link count.

### Path reconstruction and no-BKL `Cached` resolver

- `reach_in` climbs parents and mount attachments toward `root` (`found_path`, `path_of`, `reach`, `mounts_from` wrap in `Store::snapshot`). `getcwd` prepends `(unreachable)` on disconnected roots, fails `ENOENT` on removed dirs, checks `ERANGE`; `path_of`/`found_path` append ` (deleted)` via `removed_dirs`/overlay/FUSE linkage. `display_path` fast-paths `Rc::from(path)` when `no_links && found.is_some()` under `Node::Store(_, ROOT)` and clean canonical abs path. `readlinkat` checks signed `size > 0` (`EINVAL`), handles empty path on `dirfd`, truncates to `size`.
- `Fast::new` enables `Paths` when `root` is in attached `ROOT_MOUNT` (`usable`, no `NOSYMFOLLOW`) and `cred.in_init_user_ns()` (relatives need `AT_FDCWD` + `cwd` in `ROOT_MOUNT`). `Cached::{stat, stat_ino, readlink, access}` use `store::Meta::reader` + `root_readonly`/`root_noexec` (checking `ROOT_MOUNT` `usable`, `AT_FDCWD` + `cwd` for relatives; `stat_ino` skips `nlink == 0` and `STATX` flags for BKL-free read-only `fstat`). `Cached::walk` checks `CachedCred::can_search` per dir (falling back on non-owner ACLs or `0o010` xor `0o001`). Missing/stale reader, miss, `> 64` steps, any `store_points` inode (incl. `ROOT` after `pivot_root`), sticky world-writable trailing links, or `IMMUTABLE|APPEND|NODUMP` on `stat`/`statx` return `None`. `Cached::access` handles non-root `in_init_user_ns` via `CachedCred::check_dac` (`root_noexec`, `IMMUTABLE`, `root_readonly`), falling back on non-owner extended ACLs, `CAP_DAC_OVERRIDE` non-exec `X_OK` ACL, or any group-dependent mode (`group_ok != other_ok`). `mounts_changed_ns` rebuilds `Cached` and wakes non-anon ns counters. `Vfs::resolve_tracking_overlay` tracks `pure_ovl` monotonically inside `walk_in` so native `faccessat`/`readlinkat`/`newfstatat`/`statx` populate `OverlayStatCache` only when every resolved step stayed inside the root `Node::Overlay` mount.

### Mount flags and atime

- `Vfs::readonly` combines mount `MS_RDONLY` and superblock `RDONLY`. `open_store_with` checks `O_TRUNC`/RO-sb write (`EROFS`) before DAC, RO bind over writable sb after DAC + `O_NOATIME`. `open_overlay` checks `readonly` early; memfd reopen and `FS_IOC_SETFLAGS` on memfd skip `readonly`. `NODEV` blocks char/block opens; `NOEXEC` blocks exec (exempting memfds) and executable regular `mmap` (`EPERM` now, `EACCES` on `mprotect`); `NOSUID` suppresses set-id/caps. `file_accessed` / `Vfs::accessed` respect `O_NOATIME`, `RDONLY`, `NOATIME`, `NODIRATIME` (dirs only), `RELATIME`, returning `bool` so callers (`file_accessed`, `getdents64`, `exec`) invalidate `OverlayStatCache` when guest atime actually updates. `statfs_flags` encodes `ST_VALID`, mount flags, and sb `RDONLY|SYNCHRONOUS|MANDLOCK`.

### Tmpfs instances, options, accounting and eviction

- `boot_tmpfs`/`new_tmpfs` allocate a self-parented dir via `Store::create_ephemeral_dir` with fresh `dev` (`new_tmpfs` starts `(0, 1)`; `boot_tmpfs` uncounted). Boot mounts (`RELATIME`): `/dev` (0755, `nosuid`), `/dev/shm` (01777, `nosuid,nodev`), `/run` (0755, `nosuid,nodev`, 20% RAM pages, `800 << 10` inodes).
- `parse_tmpfs` accepts `size=`, `nr_blocks=`, `nr_inodes=`, `mode=`, `uid=`/`gid=` (caller user ns), `inode32`/`inode64`, `noswap` (init-ns `CAP_SYS_ADMIN`, fixed at mount), `huge=`, `mpol=`, and generic sb flags; defaults `01777`, `fsuid`/`fsgid`, `inode64`, half RAM (`0` unlimited). Non-bind remount validates options before admin/RO checks, evicts unlinked tmpfs, recounts, and rejects unlimited->finite or `< used` (`EINVAL`).
- `count_tmpfs` counts 1 inode per root/entry (incl. hard links), pages once per distinct regular or `>= 128` B symlink, plus `unlinked`. `TmpfsFileRanges` tracks `allocated` and `data` `PageRuns`; `tmpfs_missing` merges `allocated` with `FIEMAP`/`SEEK_DATA`; `seek_data_or_hole` merges host extents with `data`. `TmpfsMapping::fault_range` maps ahead across host data at 0 charge, admits `demand` + contiguous `data` in holes without double-charging `allocated`, reserves host blocks via `FALLOC_FL_KEEP_SIZE` on `shared_write`, and publishes mtime before writable PTEs.
- `tmpfs_victim` snapshots pages and opens last-linked regulars before removal; `tmpfs_removed` parks live `file_in_use` regulars in `Tmpfs::unlinked` via `tmpfs_unlinked_live` (setting presence bit `VFS_UNLINKED_TMPFS` and incrementing `EVICTABLE_INODES` without arming `VFS_INODE_SWEEP`, keeping 1 inode + pages charged; `Drop for Vfs` decrements active presence bits). `VFS_UNLINKED_TMPFS` and `VFS_MEMFD_SIZES` are presence bits outside `VFS_SWEEP_WORK`, while edge bit `VFS_INODE_SWEEP` triggers full sweeps on retries or direct calls. `evict_unlinked_tmpfs` / `evict_unlinked_tmpfs_for_released` / `evict_unlinked_tmpfs_refresh` run at `post_syscall_sweeps` (`EPHEMERAL_CLOSED`, per-inode `ReleasedInos`, or `has_inode_sweep()`), thread exit, tmpfs `statfs`, and non-bind remount: when narrowed by `ReleasedInos::Some`, they intersect released inodes against `tmpfs.unlinked`/`pending_release`/`linkable_tmpfiles`/`memfd_sizes` in O(1), then `dead_store_inodes` scans `Rc::as_ptr`-deduplicated `FdTable`s + `Mm`s (`Mm::visit_mapped_inos` with `[min_ino, max_ino]` range guard over sorted `CandidateInos`, exiting early once all candidates are proven live), `unix` inflight, `loop` backings, and live `exe`s (re-arming `VFS_INODE_SWEEP`/`SWEEP_INODE_DIRTY` on borrow conflict), drops dead unlinked regulars (refreshing live tmpfs host block charges only on `statfs` and remount), and when `check_ephemeral` drains `inotify::take_closed_ephemeral` + `Store::mapped_ephemeral_releases()` (releasing unused ephemeral memfds and cleaning `Kernel::seals` entries, or deferring live ones). Also sweeps `pending_releases`, linkable `O_TMPFILE`s (`tmpfs_take_unlinked` transfers 0-cost on first `linkat`), and `memfd_sizes`.

### Stat, access, inode flags and mutable metadata

- `stat_at` resolves + stats in one `Store::snapshot` (`AT_EMPTY_PATH` uses `file_stat_attrs` + `mnt_id`); `owner_out` maps `uid`/`gid` (`65534` overflow). `encode_statx_attrs` sets `STATX_BASIC_STATS`, `STATX_MNT_ID_UNIQUE` vs `STATX_MNT_ID`, `STATX_BTIME`, and store/overlay `IMMUTABLE|APPEND|NODUMP`. `statfs_of`/`fstatfs` cover store/tmpfs/overlay/FUSE/synthetic (`MQUEUE_MAGIC`, `PIPEFS_MAGIC`, `NSFS_MAGIC`).
- `faccessat`/`faccessat2` validate flags pre-path-copy; use `for_access()` without `AT_EACCESS`. FUSE checks `access_noexec`, `fuse::access` (even `F_OK`), then `readonly`; non-FUSE checks `noexec`, `IMMUTABLE` on `W_OK`, sysctl/own-proc/DAC, then `readonly`.
- `fileattr_ioctl` (`FS_IOC_GETFLAGS`/`SETFLAGS`) exposes `IMMUTABLE|APPEND|NODUMP|NOATIME`; `SET` checks `readonly` (except memfd), owner/`CAP_FOWNER`, init-ns `CAP_LINUX_IMMUTABLE`, copies up overlay, and calls `set_flags_open`. `IMMUTABLE`/`APPEND` block writes, truncates, `fallocate`, mutations, `O_APPEND` clearing, `RWF_NOAPPEND`, and shared writable `mmap`.
- `Attrs::{of, of_chmod, of_fd, at, at_with}` route `fchmod*`, `fchown*`, and `utimensat` across `Store`, `Overlay` (copy-up), `Pts`, `Anon` (`Vfs::anon` + `anon_pipe_target` fast-time flush), `Mq`/`MqDir`, `Cgroup` (`pseudo::gone` -> `ENODEV`), and `Fuse`.

### Creating, removing, renaming and `getdents64`

- `resolve_create_parent`, `prepare_create_dir`, `may_create*`, `create_in` (atomic whiteout replace, ACL inheritance, opaque dir mark), `may_create_in_sticky` (`protected_regular`/`protected_fifos`), `cgroup_mkdir`/`unlink`, `mknodat` (`CAP_MKNOD` + device BPF except 0:0 whiteouts), `symlinkat` (empty target `ENOENT`), `unlinkat` (`Store::remove_checked`), `linkat` (`LOOKUP_LINKAT_EMPTY`, `protected_hardlinks`, tmpfile link), `renameat2` (`may_rename`, `not_mount_point`, `detach_points`, `inotify::renamed`), and `rename_synthetic`.
- `getdents64` fills FUSE dirs pre-borrow, rejects `O_PATH`/non-dir/unlinked store dirs, calls `Vfs::accessed` outside `Store::snapshot`, caches `OpenFile::store_dir` (`StoreDirEntries` sharing `Store::readdir`'s `Arc<[DirEntry]>`) or `entries` until `lseek(0)`, encodes 8-B-aligned entries via `IoScratch::take`, walks `d_reclen` headers on partial faults, and emits `IN_ACCESS`.

### Boot devices and host helpers

- `Vfs::open_with_devices(dir, gpu, audio, display)` opens `Store` (cleaning legacy `dev/shm`, `run` when sole user) and runs `boot_mount_points` (single read snapshot probing `/proc`, `/dev`, `/sys`, `/run`, `dev_nodes_present`, `needs_resolv_conf`). Missing skeleton calls `dev::ensure_dev_nodes` + `dev::populate` (`null`/`zero`/`full`/`random`/`urandom`/`tty`/`ptmx`/`fuse`, `kmsg`, `console`, gid 6 `loop-control` & `loop0`–`loop7`, stdio symlinks, `pts`/`shm`/`mqueue`).
- `DEV_MOUNT` failure falls back unless `gpu` or `audio` is enabled (`ENODEV`); `populate_gpu` creates `/dev/dri/renderD128` (226:128, 0666), `populate_audio` creates `/dev/snd/{controlC0,pcmC0D0p,pcmC0D0c,timer}` (116:{0,16,24,33}, 0666). `display` requires `RUN_MOUNT` (`ENODEV` if `/run` missing, else `boot_tmpfs` error) and `populate_display` creates `/run/appine/wayland-0` (`S_IFSOCK | 0666`), storing `display_socket_ino`. `open_char_device` dispatches by `rdev` (`5:0/1/2`, `226:128`, `116:0/16/24/33`, `fuse`, `136:N`, `Device::from_rdev`, else `ENXIO` + stub hit).
- Host `write_file`/`write_file_owned`/`read_file` validate abs non-NUL non-`..` paths, never follow symlinks, cache object stat on write, and boot seeds `/etc/resolv.conf` (`nameserver 127.0.0.53\n`, 0644) if `/etc` exists.

## Dependencies (inbound / outbound)

### Inbound

- Dispatcher (`post_syscall_sweeps`, `read_path_buf`), `kernel/{files, fileio, exec, mm, process, mount, overlay, xattr, unix, loop, audio, gpu}` (lookup, metadata, mount policy, tmpfs, `Cached`, `display_socket_ino`), `kernel/{procfs, poll, locks}` (`dev_ino`, identities, `Pseudo`, `mount_events_of`), `kernel/{boot, store-host}` (devices, config, `Offline`).

### Outbound

- `kernel/{store, mount, overlay, fuse, files, procfs, sysfs, sysctl, ipc, tty, cgroup, cred, xattr, inotify, signal, bug}`, `appine_hal`; eviction scans `Mm`s, `ExeFile`s, `unix` inflight, `loop` backings, `inotify` opens, and `Kernel::seals`.

## Invariants and gotchas

- Preserve reached `MountId` for scope, `..`, `EXDEV`, and stat; absolute lookup and `..` at `root` never lift it; `is_store_point` compares ns + entry.
- A `Node` alone pins neither FUSE entries nor overlay orphans (`O_PATH` pins FUSE; cwds, mounts, watches join sweeps). Keep overlay `Hold`s across BKL releases; keep node-holding waits out of `waits_on_files_only`; drop `RefCell` borrows before waits/BKL release.
- Propagate `FUSE_RETRY` before irreversible mutations; report overlay inotify by overlay key; check tmpfs quota before mutation, charge after success, transfer tmpfile charge on first link; sync `rebuild_cached`/`fast_changed` with `ROOT_MOUNT`/`ROOT_DEV`/cred edits and `sweep_bits` with pending sweeps.

## Confirmed bugs / technical debt

- `Attrs::of_fd` matches node-less devpts slaves and `MessageQueue` fds before `O_PATH` (`EBADF`) and mount `readonly` checks (`fchmod`/`fchown`/NULL-path `utimensat` can pass where path forms return `EROFS`).
- `file_in_use`/`dead_store_inodes` omit AIO `PendingPoll`, and unlink-time `file_in_use` treats unborrowable `OpenFile`s as unused, letting live unlinked tmpfs regulars lose quota charges early.
- Removed tmpfs dirs/FIFOs/devices stay in the ephemeral store until collection; `used_store_dirs` misses `SCM_RIGHTS` dir fds, bind roots, and overlay dirs; `dead_store_inodes` omits ordinary dir/FIFO/device descriptions.
- `RESOLVE_CACHED` can do store I/O or FUSE lookups; `statx` lacks `STATX_DIOALIGN`.
- File-mount traversal (`mounted`) matches a node regardless of link name (same-mount hard links enter mount), while `is_store_point` distinguishes `Mount::at`.
- Host punch `EOPNOTSUPP` zero-fills extents, leaving host blocks charged after `tmpfs_forget_pages`; dynamic boot `/dev/loop<n>` changes in `loopdev.rs` bypass tmpfs accounting/`changed` flags until fresh count.
- Without `Vfs`, anon mode/time mutations lack shared storage (pipe `fstat` falls back to `0600`, root, 0 times; socket ownership persists on socket).

## Open questions

None.
