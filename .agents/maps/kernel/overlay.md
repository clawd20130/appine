# kernel/overlay Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/overlay.md` for the paired decision history (pre-split overlay decisions remain in `.agents/decisions/kernel/vfs.md`).
>
> Verified: 2026-12-20 (full refresh: 4 research concerns, 15 claims independently verified — 12 confirmed, 3 partial patched, 0 refuted)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: overlay mount and unmount collection synchronize pinned tmpfs devices with `OverlayStatCache`)

## Responsibilities

`kernel/overlay` implements an in-process overlay filesystem (`Node::Overlay(MountId, OvlId)`) layered over `kernel/vfs`'s SQLite-backed `Store` and tmpfs instances, providing:

- overlay superblock creation (`mount(2)` and `fsopen`/`fsconfig`/`fsmount`), mount-option parsing/validation/display, layer pinning (`work/work` scratch directory reset, lower overlap checks), and `MS_RDONLY` enforcement when `upperdir` is absent;
- merged directory lookup with whiteouts (`S_IFCHR` 0:0), `opaque=y` cutoff, `impure=y` markers, and persistent (`ORIGIN_V1`) or ephemeral (`ORIGIN_EPHEMERAL_V1`) origin-handle validation and caching across layers;
- copy-up (`CopyUp::{All, Copied, NoData}`) with backing host-object sharing (`Store::try_share`), writable-mmap / host-writer / tmpfs-range isolation guards, lazy `follow_copy_up` and `rehome` descriptor migration, private overlay xattr isolation, and upper tmpfs quota/page accounting;
- overlay-aware `stat`/`statx`/`getdents64`/`statfs`, open/exec pinning (`Hold`, `OpenFile::ovl`, `ExeFile::ovl`), metadata/xattr/ACL/ioctl updates, creation/hardlink/AF_UNIX socket bind, unlink/rename whiteout creation, mount-point detachment, upper-then-overlay inotify event emission, and post-syscall orphan reclamation / LRU dentry eviction.

Root: `core/kernel/src/vfs/overlay.rs`, overlay hooks in `core/kernel/src/vfs/mod.rs` (`new_overlay`, `overlay_*`, `mapped_tmpfs_dev`, `tmpfs_copy_*`, `detach_overlay_point`, `is_point_in`, `sweep_overlays`, `collect`), and overlay syscall paths in `core/kernel/src/syscall/fs.rs`, `core/kernel/src/syscall/xattr.rs`, `core/kernel/src/syscall/mount.rs` (`overlay_layers`), and `core/kernel/src/syscall/mount/context.rs`.

Outside the module: `Store`, SQLite persistence, host object sharing/unsharing, and `HOST_WRITERS` (`kernel/vfs`); tmpfs lifecycle and page/inode quota storage (`kernel/vfs`, `kernel/fileio`); mount namespace tree management and `post_syscall_sweeps` (`kernel/vfs`, `kernel/syscall`); `OpenFile`/`FdTable` (`kernel/fd`); `ExeFile` (`kernel/process`); `Inotify`/`Opened`/`Watches` (`kernel/inotify`); `Mm::writably_maps` (`kernel/mm`).

## Key types

- `Node::Overlay(MountId, OvlId)` (`vfs/mod.rs`) — VFS node for an overlay dentry; `Node::ino()` returns `None` (`OvlNode::real()` yields backing store `Ino`, `Overlays::shown_ino()` yields displayed `st_ino`).
- `OvlId = u64` (`vfs/overlay.rs`) — monotonically allocated, never-reused node identifier; `overlay::key` / `of_key` reserve top bits `10` (`(1 << 63) | id`) in inode-keyed lock/lease/inotify tables.
- `Overlays` (`vfs/overlay.rs`) — VFS-owned overlay registry (`instances: HashMap<u64, Instance>` keyed by device number and shared across bind mounts, `nodes: HashMap<OvlId, OvlNode>`, `next`, `clock`, `orphans`, adaptive `sweep_at` / `nodes_sweep_at`, and `sweep_bits` mirrored to `VFS_OVERLAY_SWEEP`).
- `Instance` (`vfs/overlay.rs`) — per-superblock state (`upper: Option<Ino>`, `lower_roots: Vec<Ino>`, `mounter: (u32, u32)`, `pins: Vec<u64>` of tmpfs devices with upper first, `options: Options`) plus private xattr caches (`origins: RefCell<HashMap<Ino, CachedOrigin>>` storing `Absent | Invalid | Valid(Ino)`, `impure`, `opaque`) that survive `OvlNode` LRU sweeps.
- `OvlNode` (`vfs/overlay.rs`) — dentry node (`dev`, `parent` where root's parent is itself, `name`, `upper`, `lower: Vec<Ino>`, `origin`, `children`, LRU `seen` clock, `touched: Cell<u64>`). `real()` returns `upper.or(lower.first().copied()).unwrap_or(0)`; `merged()` holds when `lower.len() + usize::from(upper.is_some()) > 1`.
- `Options` / `UuidMode` / `Verity` (`vfs/overlay.rs`) — parsed mount configuration (`lower`, `data`, `upperdir`, `workdir`, `redirect_dir`, `default_permissions`, `index`, `nfs_export`, `xino`, `metacopy`, `uuid`, `verity`, `volatile`, `userxattr`; `MAX_STACK = 500`).
- `Hold(OvlId)` & `HELD` (`vfs/overlay.rs`) — process-wide refcount guard preventing `Overlays::sweep` from reclaiming `OvlId` while held by open descriptors, `ExeFile::ovl`, or BKL-releasing operations.
- `CopyUp` (`vfs/overlay.rs`) — `All` (share backing host file when safe), `Copied` (mandatory byte copy), or `NoData` (empty regular upper for `O_TRUNC` / `truncate(..., 0)`).
- `OpenFile::ovl`, `ovl_holds`, `ovl_lower` (`fd.rs`) & `ExeFile::ovl` (`process.rs`) — fd/executable overlay pins and retained lower host handle across `follow_copy_up`.
- `OverlayTmpfsOp` & `CreateParent` (`syscall/fs.rs`) — deferred tmpfs accounting around `remove`/`rename` and AF_UNIX overlay parent creation.

## Public entry points

- **Mount / options (`vfs/overlay.rs`, `syscall/mount.rs`, `vfs/mod.rs`)**: `Options::{parse, parse_with_pinned_paths, validate_layers, show}`, `FsContextFile::{option, set_layer}`, `overlay_layers`, `reconfigure_super`, `Vfs::new_overlay`, `Vfs::{sb_flags, sb_readonly, readonly, sb_options}`, `Overlays::{add_instance, remove_instance, pinned}`.
- **Lookup / stat / readdir (`vfs/overlay.rs`, `vfs/mod.rs`, `syscall/fs.rs`)**: `Overlays::{lookup, readdir, stat, shown_ino, real_of, linked}`, `Vfs::{lookup, overlay_stat, overlay_child, overlay_readdir, overlay_prefix}`, `node_stat`, `getdents64`, `statfs_of`.
- **Copy-up / open / follow (`vfs/overlay.rs`, `syscall/fs.rs`, `syscall/mem.rs`, `syscall/lease.rs`)**: `Overlays::{upper_of, mark_origin_parent}`, `Instance::mark_impure`, `copy_up`, `follow_copy_up`, `open_overlay`, `executing_overlay`, `rehome`, `overlay_upper_charged`, `Vfs::{overlay_upper, mapped_tmpfs_dev, tmpfs_copy_pages, tmpfs_copy_mapped_data, tmpfs_pages}`.
- **Mutations & metadata (`syscall/fs.rs`, `syscall/xattr.rs`, `syscall/unix.rs`)**: `open_create_target`, `mkdirat`, `mknodat`, `symlinkat`, `link_overlay`, `unlink_overlay`, `rename_overlay`, `truncate`, `fsync`, `fileattr_ioctl`, `Attrs::Overlay` (`chmod`/`chown`/`utimensat`), `setxattr`/`getxattr`/`listxattr`/`removexattr`/`change_acl`, `create_parent_at`, `unix::{bind_addr, find}`, `Vfs::{overlay_remove, overlay_rename, is_point_in, detach_overlay_point}`.
- **Sweep & teardown (`vfs/overlay.rs`, `syscall/mount.rs`, `syscall/mod.rs`)**: `post_syscall_sweeps`, `sweep_overlays`, `waits_on_files_only`, `Overlays::{wants_sweep, sweep, orphan}`, `Vfs::{sweep_overlays, collect}`.

## Data flow / lifecycle

### Option parsing and mount setup

- `Options::parse_with_pinned_paths` splits unescaped commas (`split_escaped`) taking the last scalar value (`override_creds` or unknown keys -> `EINVAL`; `verity=on|require` -> `EOPNOTSUPP`). `lowerdir=` (`split_lowerdir`) splits on unescaped `:`, starts data-only layers after `::`, forbids regular layers after data-only layers, and caps combined depth below `MAX_STACK = 500`. `lowerdir+` / `datadir+` (`append_layer`) consume pinned `LayerPaths` from `fsconfig` (preserving literal colons) and forbid mixing with `lowerdir=`. Missing `upperdir` clears `workdir`/`index`/`volatile`; `metacopy`/`redirect_dir`/`nfs_export`/`index`/`userxattr` conflicts return `EINVAL`.
- `Options::validate_layers` is invoked separately by `overlay_layers` (allowing incremental `fsconfig` option entry) to enforce `>= 1` regular lower, `>= 2` combined layers when lower-only, and `metacopy=on` when `data` is non-empty. `Options::show` octal-escapes special chars via `escape_option`, omitting `xino` and `verity`.
- `overlay_layers` resolves writable `upper`, same-mount disjoint `work` (`!under`), and `Node::Store` directories (`check_mnt`, `!has_locked_children`) for all `lower` and `data` layers (`Node::Overlay` layers are rejected with `EINVAL`), pins tmpfs devices in order (`upper, work, lower, data`), rejects any `lower` or `data` layer `under` `upper` or `work` (`ELOOP`), and recreates `work/work` with mode `0` and `(fsuid, fsgid)` outside tmpfs quota accounting. In `create_mount`, `plan_attach` runs before `overlay_layers` for path mounts (`fsconfig(CMD_CREATE)` creates an anonymous mount attached later), and `ovl_stat().sync_pinned_tmpfs(vfs.overlay().pinned())` runs right after `Vfs::new_overlay`. `Vfs::new_overlay` constructs root `OvlNode` with all `lower` roots attached without checking root `opaque=y`. Lower-only superblocks include `MS_RDONLY` in `Vfs::sb_flags` and reject non-readonly `reconfigure_super` with `EROFS`.

### Merged lookup, whiteouts, opacity, and origin handles

- `Overlays::lookup` probes `d.upper` first: a whiteout (`S_IFCHR && rdev == 0`) yields `ENOENT`; otherwise `instance.origin` resolves/caches any origin handle and `stop = !st.is_dir() || opaque(c)` stops descent on non-directories or `<prefix>opaque == "y"` (`PrivateXattr::Opaque`, cached in `instance.opaque`). If `!stop`, it scans `d.lower` topmost-first, breaking on whiteout, pushing at most one non-directory when `upper.is_none() && lower.is_empty()`, and stopping after any `opaque` directory.
- Hits in `d.children` refresh `upper`/`lower`/`origin`/`seen`; misses allocate monotonic `OvlId` via `add_node` (triggering `VFS_OVERLAY_SWEEP` when `nodes.len() > nodes_sweep_at.max(16384)`). Every `node`/`node_mut`/`add_node` call stamps `touched = SYSCALLS`, whereas `real_of`, `linked`, and `sweep` read `nodes` without updating `touched`.
- Origin handles write `ORIGIN_V1` (`"OVL\x01"`, 12 B) for persistent lowers or `ORIGIN_EPHEMERAL_V1` (`"OVL\x02"`, 28 B carrying `Store::ephemeral_id()`) for ephemeral lowers. `decode_origin` rejects `lower == 0`, `lower == upper`, or `lower > upper` when persistence matches (catching `lower >= upper` across equal-ephemerality inodes). `Instance::validate_origin` verifies `st.kind() == kind`, `st.is_dir() || st.nlink == 1`, and `store.parent` ascent to `lower_roots`, caching `Absent`/`Invalid`/`Valid(Ino)` in `instance.origins`.
- `Overlays::stat` sets `st.nlink = 1` on merged directories and `st.ino = n.origin` when present, while `node_stat` / `file_stat_attrs` use `real()` for `tmpfs_stat_blocks`, `inode_flags`, and `btime_ns`. `Overlays::readdir` checks `instance.impure` on `d.upper`, merges `d.upper` then `d.lower` into a name-sorted `BTreeMap`, suppresses whiteouts, and resolves `shown_ino` via `d.children` or `instance.origin` when impure/cold. `getdents64` prepends `.` and `..`; `statfs_of` reports `OVERLAYFS_SUPER_MAGIC` using `vfs.store().fs_stats()` even when `upper` is a quota-limited tmpfs.

### Copy-up, backing isolation, and tmpfs accounting

- **Admission & isolation (`copy_up`, `rehome`, `follow_copy_up`)**:
  - Snapshots `overlay_uncopied_chain` beforehand when `inotify::active(k)`.
  - For regular files with `CopyUp::All`, checks `mm.writably_maps(host.dev, host.ino)` across `k.tasks` and `vfs.store().host_writing(lower)`: if either holds, downgrades to `CopyUp::Copied` (`share = false`).
  - Calls `overlay_upper_charged(vfs, o, actual)`, then emits upper-layer `IN_CREATE` events via `overlay_copy_up_events`. When `share` remained true and writable `cow: false` open descriptions exist on `lower`, calls `rehome` to reopen them read-only while held (`OpenFile::retired`, `cow = writable && held`, clearing executable cache). Existing overlay fds lazily migrate on I/O, `lseek`, `stat`, `fsync`, `mmap`, and `F_SETLEASE` via `follow_copy_up`, retaining the replaced lower handle in `OpenFile::ovl_lower`. `fsync` catches `ENOENT` from `follow_copy_up` and syncs the retained `fd` via `durable(cx, false)` (WAL sync).
- **Recursive transaction (`Overlays::upper_of`)**:
  - Recursively copies missing parents first (one `store.transaction` per ancestor) and sets `record_origin = st.is_dir() || st.nlink == 1`.
  - In a `store.transaction`, creates the upper inode, populates regular files via `Store::try_share` (returning `Ok(false)` -> byte copy on ephemeral endpoints, linkable `O_TMPFILE` `dst`, or `flock` `EWOULDBLOCK`) or `copy_object` (`NoData` stays empty), copies non-private xattrs and `st.flags`, writes `Origin`, calls `Instance::mark_impure(s, dir)` (which deletes `dir` from `instance.impure` inside the transaction before `upper_of` inserts `true` post-commit), and restores timestamps.
  - Updates `n.upper`, `n.origin`, clears `n.lower` only for non-directories (directories retain `n.lower`), and sets `instance.opaque` (`upper -> false`) for directories.
- **Tmpfs accounting (`overlay_upper_charged`, `mapped_tmpfs_dev`)**:
  - `overlay_upper_tmpfs_dev` inspects `*inst.pins.first()` when `upper` walks to a detached store root. `mapped_tmpfs_dev` resolves `parent.upper`/`parent.lower` layer directories, `tmpfs.unlinked`, or store root for overlay `mmap`s.
  - When `upper` is on tmpfs, `overlay_upper_charged` overrides `CopyUp::All` -> `Copied` if `vfs.tmpfs_copy_pages` finds `tmpfs_file_ranges` (counting non-hole pages in `0..st.size` via `file.data` + `seek_holes`, excluding unwritten `KEEP_SIZE` reservations), runs `vfs.tmpfs_check` **before** `vfs.overlay_upper`, clones `r.data` runs via `vfs.tmpfs_copy_mapped_data` when `!NoData`, and calls `vfs.tmpfs_charge` **after** `overlay_upper`.

### Open, metadata, creation, removal, rename, and inotify ordering

- **`open_overlay` & `ExeFile::ovl`**: Takes `Hold` on self (and optional parent dir) before BKL release. Writable/truncating `S_IFREG` opens run `check_overlay_write` (`EROFS` -> `open_permission` -> `O_NOATIME` -> `O_DIRECTORY` -> `executing_overlay` `ETXTBSY`), break leases on `overlay::key(o)`, and call `copy_up` (`NoData` if `O_TRUNC`, else `All`). `open_path_with` sets `OpenFile::ovl`, `OpenFile::mnt`, `Hold` (self + parent), giving `Node::Overlay` precedence in `OpenFile::node` and keying locks/leases on `overlay::key(o)`. `execve` populates `ExeFile::ovl` (`node = None`); `/proc/<pid>/exe` and `/proc/<pid>/fd/<n>` preserve overlay identity (falling back to `OpenExe`/`OpenFd` when unlinked).
- **Metadata & xattrs**: `truncate`, `fileattr_ioctl` (`FS_IOC_SETFLAGS`), `Attrs::Overlay` (`chmod`/`chown`/`utimensat`), `setxattr`, `removexattr`, and `change_acl` validate all permissions, capabilities (`CAP_LINUX_IMMUTABLE`, `FileCaps::valid_xattr` + `CAP_SETFCAP` + `xattr_to_store` before `copy_up`), and lower `ACL_ACCESS` presence before copying up (`CopyUp::NoData` on `truncate(..., 0)`, else `CopyUp::All`). `listxattr` strips `ovl.is_private_xattr`, and `readable_ino` rejects the active private prefix (`user.overlay.*` when `userxattr == true`, `trusted.overlay.*` when `false`) with `EOPNOTSUPP`.
- **Create, link, AF_UNIX bind**: `may_create_overlay` checks `MAY_EXEC`, `has_child`, `EROFS`, `may_add_name`; `mknodat` blocks explicit `0:0` whiteouts (`EPERM`). `prepare_create_dir` / `create_parent_at` run `check_overlay_create_tmpfs` (whiteout-aware) and `create_dir` (`overlay_upper_charged`). `create_in` atomically unlinks any upper whiteout and sets `<prefix>opaque = y` on new directories replacing a whiteout (`tmpfs_reserve_name`/`tmpfs_created_name` charge 0 inodes on whiteout replacement). `link_overlay` copies up source (`All`) and marks `impure` when the source has an origin. `open_tmpfile` returns `EOPNOTSUPP`.
- **Unlink, rename & mount detachment**: `unlink_overlay` and `rename_overlay` validate `is_point_in` (`EBUSY`), snapshot/apply `OverlayTmpfsOp`, copy up moving files/exchange peers, write mounter-owned whiteouts when `lower_has` exists (forbidding moving non-empty-lower directories with `EXDEV`), update `impure`/`opaque`, call `forget_upper` on `rmdir || nlink == 0`, push removed/overwritten `OvlId`s via `orphan`, and run `Vfs::detach_overlay_point` (marking `root_gone` and detaching child mounts while setting `VFS_COLLECT_PENDING`).
- **Inotify ordering**: Every mutating hook (`open_events` create, `copy_up`, `created_events`, `link_overlay`, `unlink_overlay`, `rename_overlay`, `Attrs` `event_dentry`/`event_fd`) emits upper-store notifications (`IN_CREATE`, `IN_ATTRIB`, `IN_DELETE`, `IN_MOVED_*`, `unlinked`/`renamed`/`deleted`) *before* `overlay::key(o)` notifications. Open/I/O/`truncate`/`ftruncate` and copied destination parents in `create_dir` notify only the overlay key (`Opened` holds one inode key).

### Post-syscall sweep, LRU eviction, and instance teardown

- `post_syscall_sweeps` runs `collect_released` (invoking `Vfs::collect`), `collect_ipc`, and `sweep_overlays` before `InSyscall` drops (syscalls `exit`, `exit_group`, `rt_sigreturn` bypass `post_syscall_sweeps`).
- `sweep_overlays` skips if `!wants_sweep()`, skips `cx.task` when computing `oldest` across other BKL-active tasks whose syscall fails `!waits_on_files_only(nr)`, gathers `keep` from tasks' `fs.{root, cwd}`, `vfs.mount_nodes()` (attached + detached mounts), and `k.inotify.watched()` (`overlay::of_key`), and defers cleanly if any `res`, `fs`, or `k.inotify` is already mutably borrowed.
- `Overlays::sweep`:
  - **Orphan phase**: Retains orphan subtrees touching `keep`, `Hold::snapshot()`, or `removed_at >= oldest`, deleting unreferenced subtrees from `nodes` and doubling `sweep_at`.
  - **LRU phase** (when `nodes.len() > NODES_MAX = 16384`): Pins `keep`, `held`, surviving `orphans`, instance roots, `n.touched >= oldest`, their ancestors, and surviving-orphan descendants, then evicts unpinned leaves sorted by `(n.seen, id)` down to `NODES_TARGET = 12288`, setting `nodes_sweep_at = 16384.max(live + max(live / 4, 4096))`.
- **Instance teardown**: `Vfs::collect` scans both `mounts.list` and `&mounts.detached`, removes unreferenced overlay instances via `Overlays::remove_instance(dev)` (`nodes` and `orphans` pruned by `dev`), and unions `ovl.pinned()` from surviving instances into live tmpfs `dev`s before deleting tmpfs instances (`collect_now` then calls `ovl_stat().sync_pinned_tmpfs(vfs.overlay().pinned())`). `task::exit` runs `collect_unused` (`Vfs::collect`), without running `sweep_overlays`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/vfs` (`vfs/mod.rs` lookup, mount creation/remount/detach, `mapped_tmpfs_dev`, `tmpfs_copy_*`, `Vfs::collect`), `kernel/fileio` (open, copy-up, I/O, fsync, stat, getdents64, truncate, chmod/chown/utimensat, mkdir/mknod/symlink/link/unlink/rename, tmpfs accounting), `kernel/xattr` (xattrs and ACLs), `kernel/unix` (`bind_addr` / `find`), `kernel/mm` (`mmap_file` `follow_copy_up` and `mapped_tmpfs_dev`), `kernel/locks` (`F_SETLEASE` `follow_copy_up`), `kernel/process` (`ExeFile::ovl`), `kernel/procfs` (`/proc/<pid>/{exe,fd}`, `mountinfo`, `statmount`, `/sys/module/overlay/parameters`).

### Outbound

- `kernel/vfs` (`Store` metadata/xattrs/transactions/`try_share`/`host_writing`/`copy_object`/`ephemeral_id`, `Mount`, `tmpfs_*`, `VFS_OVERLAY_SWEEP`/`VFS_COLLECT_PENDING`), `kernel/inotify` (`active`, `dir_event`, `path_event`, `unlinked`, `renamed`, `deleted`, `watched`), `kernel/mm` (`Mm::writably_maps`), `kernel/fd` (`OpenFile`), `kernel/process` (`SYSCALLS`, `InSyscall`), `kernel/cred` (`Cred`).

## Invariants and gotchas

- `Node::ino()` is `None` for `Node::Overlay`; `OvlNode::real()` addresses store state/flags/blocks/btime, while `shown_ino()` / `Overlays::stat()` expose origin-translated `st_ino`.
- `Instance` private xattr caches (`origins`, `impure`, `opaque`) outlive `OvlNode` LRU sweeps and drop only on `forget_upper` or `remove_instance`.
- `Instance::mark_impure` evicts `dir` from `instance.impure` inside `store.transaction` and re-inserts `true` only after commit so rollbacks cannot leave stale `true`; conversely, multi-ancestor `upper_of` commits one `store.transaction` per ancestor while `overlay_upper_charged` posts `tmpfs_charge` only once at the end.
- `Hold` lives in global `HELD`, so identical `OvlId`s (unlikely since `OvlId` never reuses) across `Kernel` instances share hold counts.
- `node()`/`node_mut()` bump `touched` (`SYSCALLS`) without altering `seen` (LRU), while `real_of`/`linked`/`sweep` read `nodes` without bumping `touched`.
- `Options::parse` accepts `redirect_dir`, `index`, `nfs_export`, `xino`, `metacopy`, and `data` layers (`datadir+` / `::`), and `overlay_layers` pins `data` tmpfs devices, yet `OvlNode` lookup/readdir ignore `data` layers, `redirect`, and `metacopy`, and `/sys/module/overlay/parameters/redirect_always_follow` always reports `N`.
- `create_mount` runs `plan_attach` before `overlay_layers`, and `work/work` resets without `tmpfs_check`/`tmpfs_charge`.

## Confirmed bugs / technical debt

- **Direct lower-inode reopen via `/proc/<pid>/fd/<n>` (`syscall/fs.rs` `reopen`)**: Reopening an `O_RDONLY` or `O_PATH` overlay fd (`f.ovl.is_some()`) with write flags or `O_TRUNC` checks `check_overlay_write` against `f.regular_backing()` and reopens the host object with write access via `open_store_with` without calling `copy_up` or `follow_copy_up`, mutating/truncating the lower-layer store inode directly.
- **`Overlays::sweep` intermediate-child pin gap (`vfs/overlay.rs`)**: Surviving-orphan descendant pinning pushes `child` only when `pinned.insert(child)` succeeds; if an intermediate directory is already in `pinned` (e.g. via `touched >= oldest`), descent stops and deeper unpinned leaves remain evictable under the surviving orphan.
- **`waits_on_files_only` allowlist gaps (`syscall/mount.rs`)**: Blocking syscalls omitted from the closed allowlist (e.g. `futex_wait` 455, `preadv2` 286, `pwritev2` 287) pin `oldest` while blocked without BKL and stall overlay node eviction.
- **Rename edge-case divergences (`syscall/fs.rs`, `vfs/overlay.rs`)**: `rename_overlay`/`Overlays::rename` accept distinct hard links with matching `real()` before `RENAME_NOREPLACE` (`0` instead of `EEXIST`), copy up lower regular files before checking `RENAME_NOREPLACE`/`ENOTDIR`/`EISDIR`/`ENOTEMPTY`/`EXDEV`, and OR source/dest trailing slashes while checking only `!src_st.is_dir()` (letting `RENAME_EXCHANGE` swap a directory `src` with a non-directory `dst` carrying a trailing `/`).
- **Other deviations**:
  - `getdents64` checks removed-directory `ENOENT` only on `Node::Store`, not `Node::Overlay` (`!linked`), and skips `vfs.accessed` on overlay directories.
  - `statfs_of` always returns `vfs.store().fs_stats()` for overlays even when `upper` is a quota-limited tmpfs.
  - `unix::bind_addr` calls `create_parent_at` then whiteout-unaware `tmpfs_reserve`/`tmpfs_created` (`+1` inode check/charge on whiteout replacement).
  - `overlay_layers` checks `under(lower, upper|work)` (`ELOOP`) but not reverse `under(upper|work, lower|data)`, and `work/work` recreation skips tmpfs quota accounting.
  - `Vfs::new_overlay` omits root-layer `opaque=y` checks.
  - `setxattr`/`removexattr` check `XATTR_CREATE`/`XATTR_REPLACE`/`ENODATA` after `copy_up`, and `copy_up` runs `rehome` when `try_share` or `overlay_upper_charged` falls back from `All` to `Copied`.

## Open questions

None.
