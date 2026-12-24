# kernel/xattr Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/xattr.md` for the paired decision history (decisions from before the split are D38 and D50 in `.agents/decisions/kernel/vfs.md`).
>
> Verified: 2026-12-12 (full source-verified refresh across syscall/xattr.rs, vfs/acl.rs and cred.rs; 10/10 adversarial claims confirmed, 1 bug recorded)
>
> Maintained: 2026-12-12 (targeted verification only since the full mapping; latest change: CAP_SETFCAP enforcement in permission and pre-copy-up validation for security.capability)

## Responsibilities

`kernel/xattr` implements the Linux 6.12 extended attribute syscalls (`setxattr`, `getxattr`, `listxattr`, `removexattr` and their `l*`/`f*` forms) and POSIX ACL wire/policy primitives:

- namespace prefix validation, length/size limits, and per-namespace access rules (`permission`);
- `system.posix_acl_access` and `system.posix_acl_default`: binary encoding/decoding, entry-order validation, mode projection, non-owner DAC evaluation, default inheritance, kernel-ID storage, and per-reader user-namespace translation;
- `security.capability` write validation, `CAP_SETFCAP` checks, and v2/v3 namespaced conversion;
- routing across store, overlay, FUSE, and synthetic (`Node::Pseudo`) filesystems plus `IN_ATTRIB` notification.

Root: `core/kernel/src/syscall/xattr.rs` and `core/kernel/src/vfs/acl.rs`.

Outside the module: SQLite/tmpfs xattr storage, cached ACLs, and `chmod` mode-to-ACL sync (`kernel/store`); overlay private xattrs and copy-up (`kernel/overlay`); FUSE xattr permission and daemon RPCs (`kernel/fuse`); `FileCaps` encoding/checks and DAC callers (`kernel/cred`); path resolution, mount read-only checks, and `backing_tmpfs_dev` (`kernel/vfs`); fd lookup (`kernel/files`); `IN_ATTRIB` helpers (`kernel/inotify`, `kernel/vfs`). Linux 6.13 `*xattrat` syscalls (#463–#466) are intentionally not implemented.

## Key types

- `Target` — `Path(u64, bool)` (guest path pointer and whether to follow the final symlink) or `Fd(i32)` (`O_PATH` fails with `EBADF`; non-filesystem descriptors fail with `EOPNOTSUPP`).
- `AclEntry` — `(u16, u16, u32)` representing `(tag, perm, id)` for `ACL_USER_OBJ` (`0x01`), `ACL_USER` (`0x02`), `ACL_GROUP_OBJ` (`0x04`), `ACL_GROUP` (`0x08`), `ACL_MASK` (`0x10`), and `ACL_OTHER` (`0x20`), with `ACL_UNDEFINED_ID = u32::MAX` for non-named entries.
- `ACL_ACCESS` (`"system.posix_acl_access"`) and `ACL_DEFAULT` (`"system.posix_acl_default"`).

## Public entry points

- Syscalls (dispatched from `syscall/mod.rs`): `setxattr` (#5), `lsetxattr` (#6), `fsetxattr` (#7), `getxattr` (#8), `lgetxattr` (#9), `fgetxattr` (#10), `listxattr` (#11), `llistxattr` (#12), `flistxattr` (#13), `removexattr` (#14), `lremovexattr` (#15), `fremovexattr` (#16).
- ACL helpers (`crate::vfs::acl`): `acl_entries`, `acl_valid`, `acl_encode`, `mode_bits`, `apply_mode`, `extended`, `allows`, and `inherit`.

## Data flow / lifecycle

### Name, size, flag, and permission rules

- `setxattr` rejects flags outside `XATTR_CREATE` (`1`) | `XATTR_REPLACE` (`2`) with `EINVAL` before reading the name. `read_name` reads a NUL-terminated string up to `XATTR_NAME_MAX` (255): empty or overlong names return `ERANGE`; names not starting with `security.`, `system.`, `trusted.`, or `user.` return `EOPNOTSUPP`. Values larger than `XATTR_SIZE_MAX` (64 KiB) return `E2BIG` on write.
- `reply` returns the full length when `size == 0` without touching the user buffer, `ERANGE` when `0 < size < data.len()`, and otherwise writes `data` and returns `data.len()`.
- `permission` (store/overlay writes after `EROFS` — before copy-up on overlay in `setxattr`, and before and after copy-up in `removexattr` — plus store/overlay/pseudo reads):
  - writes and removals reject inodes carrying `inode_flags::PROTECTED` (`FS_IMMUTABLE_FL` or `FS_APPEND_FL`) with `EPERM` (reads, listings, and internal store copy-up/ACL inheritance are unaffected);
  - `trusted.*` requires initial-namespace `CAP_SYS_ADMIN` (`cred.capable`): without it writes fail with `EPERM`, reads return `ENODATA`, and `listxattr` hides `trusted.*` names;
  - `user.*` is restricted to regular files and directories (else `EPERM` on write, `ENODATA` on read), requires `cred.owns(st)` to write on a sticky directory (`EPERM`), and requires `MAY_WRITE` or `MAY_READ` via `cred.permission`;
  - `security.capability` writes and removals require `cred.capable_wrt(&st, CAP_SETFCAP)` (`EPERM`); other `security.*` writes require `CAP_SYS_ADMIN` (`EPERM`); reads are unrestricted;
  - `system.*` writes require `cred.owns(st)` (owner or `CAP_FOWNER`, `EPERM`); reads are unrestricted.

### POSIX ACLs

- On store and overlay nodes, `system.*` supports only `ACL_ACCESS` and `ACL_DEFAULT` (other `system.*` names return `EOPNOTSUPP`). `acl_entries` requires a 4-byte little-endian version `2` header (`< 4` bytes -> `EINVAL`, other versions -> `EOPNOTSUPP`) and a multiple of 8 bytes of known-tag entries (`EINVAL` otherwise), normalizing base/mask IDs to `u32::MAX`. `acl_valid` requires permissions within `0..=7` and exact tag order `ACL_USER_OBJ` (1), `ACL_USER` (0+), `ACL_GROUP_OBJ` (1), `ACL_GROUP` (0+), `ACL_MASK` (required iff named entries exist, optional otherwise), `ACL_OTHER` (1).
- `change_acl` ignores `XATTR_CREATE` and `XATTR_REPLACE` and checks in order: read-only mount (`EROFS`), `inode_flags::PROTECTED` (`EPERM`), `is_acl` (`EOPNOTSUPP`), `acl_from_user` (treating both a zero-length slice and a 4-byte header-only v2 value as removal `None`, and translating named user/group IDs to kernel IDs with `EINVAL` for unmapped IDs), non-store/non-overlay node (`EOPNOTSUPP`), symlink (`EOPNOTSUPP`), `ACL_DEFAULT` on non-directory (`EACCES` on set; immediate `Ok(0)` no-op without ownership check, copy-up, or `IN_ATTRIB` on remove), `cred.owns` (`EPERM`), and `acl_valid` (`EINVAL`).
- On a lower-only overlay inode, removing an ACL when `clear_sgid` is false first probes `store.get_xattr(real, name)` so a missing lower ACL returns `ENODATA` without copying up; when an access-ACL removal must clear `S_ISGID`, it copies up first.
- Inside one `store.transaction`: `update_mode` is true for `ACL_ACCESS` whenever setting an ACL or removing one on tmpfs or overlay (direct ext4 store removals preserve mode). Setting an access ACL projects `mode_bits` (using `ACL_MASK` as the group class when present, else `ACL_GROUP_OBJ`) into `0o777`; `clear_sgid` strips `S_ISGID` when `update_mode` is true and the caller is neither in `st.gid` nor `CAP_FSETID`-capable over the inode. For `ACL_ACCESS`, only `acl::extended` entries (containing `ACL_USER`, `ACL_GROUP`, or `ACL_MASK`) are stored; base-only access ACLs and removals call `remove_xattr` (converting `ENODATA` to `touch_ctime` on tmpfs when mode did not change, or `Ok(())` otherwise), while default ACLs are stored as-is.
- `getxattr` rejects `system.*` on symlinks (`EOPNOTSUPP`) and translates stored kernel IDs in `ACL_USER`/`ACL_GROUP` entries into the reader's user namespace (`u32::MAX` / `-1` if unmapped).
- `acl::allows` evaluates non-owner access for `kernel/cred`: checks `ACL_USER` first (masked by the inode's group class bits), then matching `ACL_GROUP_OBJ`/`ACL_GROUP` entries (masked; any single matching group granting all requested bits suffices), then `ACL_OTHER` only if no group matched.
- `acl::inherit` installs a parent directory's `default_acl` inside the creation transaction for file creation, `O_TMPFILE`, `mkdir`, `mknod`, and `AF_UNIX` `bind`: directories copy `ACL_DEFAULT`, all created inodes intersect `default` with the requested mode via `apply_mode(..., inherit: true)`, update mode bits, and store `ACL_ACCESS` only if extended. `Store` also calls `apply_mode(..., inherit: false)` on `chmod` and legacy-store reads.

### `security.capability`

- On `setxattr`, after checking `inode_flags::PROTECTED` (`EPERM`), non-empty values first pass `FileCaps::valid_xattr` (a 20-byte v2 or 24-byte v3 header checking revision under `VFS_CAP_REVISION_MASK`, else `EINVAL` before `CAP_SETFCAP` and before overlay copy-up). `permission` then enforces `cred.capable_wrt(&st, CAP_SETFCAP)` (`EPERM`) for both empty and non-empty writes (and before overlay copy-up). For non-empty values, `FileCaps::xattr_to_store` keeps v2 as-is when the writer holds `CAP_SETFCAP` in the initial user namespace, and otherwise stores v3 with the kernel ID of uid 0 (for v2) or the supplied rootid (for v3), returning `EINVAL` if unmapped (also before overlay copy-up). A zero-length write by a caller holding `CAP_SETFCAP` over the inode skips header conversion and is stored empty, causing later reads to fail with `EINVAL`.
- On `removexattr`, `permission` enforces `cred.capable_wrt(&st, CAP_SETFCAP)` (`EPERM`) before overlay copy-up.
- On `getxattr`, `FileCaps::xattr_for_reader` returns v3 with the mapped rootid when the stored root maps to a nonzero UID in the reader's user namespace, v2 when `cred.root_owns(root)`, `EOVERFLOW` otherwise, or `EINVAL` if stored bytes are neither valid v2 nor v3.

### Filesystem routing and notifications

- Overlay: `readable_ino` reads `ovl.node(o).real()` and rejects private overlay xattrs (`is_private_xattr`) with `EOPNOTSUPP`; `listxattr` filters them out. `setxattr` checks `EROFS`, resolves `real` via `readable_ino`, rejects `PROTECTED` inodes (`EPERM`), validates non-empty `security.capability` headers (`valid_xattr`), checks `permission` on `real`, converts non-empty `security.capability` via `xattr_to_store`, and only then runs `copy_up(..., CopyUp::All)`. `writable_ino` (used by `removexattr` and `change_acl`) checks `EROFS`, rejects private overlay xattrs (`EOPNOTSUPP`), checks `permission` on `real`, and runs `copy_up(..., CopyUp::All)` before modifying the upper inode.
- FUSE: `getxattr` checks `fuse::xattr_permission(..., false)` and clamps `size` to 64 KiB; `listxattr` checks `vfs.fuse_permission(..., 0)`, clamps `size` to 64 KiB, and forwards the daemon's raw list without filtering `trusted.*`. `fuse_change` checks `EROFS` and `fuse::xattr_permission(..., true)`, translates empty/header-only v2 POSIX ACL writes to `FUSE_REMOVEXATTR` and nonempty ACL writes to `FUSE_SETXATTR` with zero flags, passes `security.capability` raw to the daemon, and emits `IN_ATTRIB` under `fuse::key(id)`.
- Synthetic (`Node::Pseudo`): `getxattr` rejects `system.*` with `EOPNOTSUPP`, runs `permission(..., false)`, then returns `ENODATA` for kernfs nodes (`Fs::Sys`, `Fs::Cgroup`) and `EOPNOTSUPP` for procfs, devpts, nsfs, and mqueue. `listxattr` returns empty (`0`). Writes and removals check `EROFS` first and otherwise return `EOPNOTSUPP`.
- Successful store, overlay, and FUSE changes call `attrib` to emit `IN_ATTRIB` (skipped for the non-directory default-ACL removal no-op).

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process`: syscall dispatcher invokes `setxattr`, `getxattr`, `listxattr`, `removexattr`.
- `kernel/store`: `store.rs` decodes/caches `access_acl`/`default_acl`, syncs mode via `apply_mode`, and invokes `acl::inherit`.
- `kernel/store-host`: `import.rs` validates/normalizes imported ACLs.
- `kernel/cred`: `cred.rs` calls `acl::allows` for non-owner DAC checks and skips umask when parent `default_acl` is present.
- `kernel/vfs`, `kernel/files`, `kernel/unix`: pass parent `default_acl` on file/dir/node/socket creation.

### Outbound

- `kernel/store`: `attrs`, `get_xattr`, `set_xattr`, `list_xattr`, `remove_xattr`, `set_mode`, `touch_ctime`, `transaction`.
- `kernel/vfs`: `lookup_at`, `readonly`, `backing_tmpfs_dev`, `attrib_at`, `attrib_fd`.
- `kernel/overlay`: `is_private_xattr`, `node().real()`, `copy_up`.
- `kernel/fuse`: `fuse::xattr_permission`, `fuse::set_xattr`, `vfs::fuse::getxattr`, `vfs.fuse_permission`, `vfs::fuse::key`.
- `kernel/procfs`: `pseudo::stat`, `pseudo::fs_of`.
- `kernel/cred`: `Cred`, `FileCaps`, `cap::*`, `uid_in`/`gid_in`, `user_ns` ID maps.
- `kernel/inotify`: `inotify::active`.

## Invariants and gotchas

- Stored ACLs and v3 `security.capability` values always contain kernel IDs; every read converts them for the reader's user namespace, so internal copies (such as overlay copy-up or backup export) must copy the raw stored form.
- `change_acl` checks `backing_tmpfs_dev` to match Linux 6.12's ext4 vs tmpfs/overlay mode, SGID, and ctime semantics; any future filesystem backing store nodes must stay aligned with that distinction.
- For `listxattr` on non-FUSE targets, `node_of` is currently resolved twice (once checking for `Node::Fuse`, once in the `match` below).

## Confirmed bugs / technical debt

- FUSE `security.capability` is not namespaced: `fuse_change` forwards `security.capability` bytes unchanged to the FUSE daemon rather than running `cap_convert_nscap` first.

## Open questions

None.
