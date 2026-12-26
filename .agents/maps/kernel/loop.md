# kernel/loop Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/loop.md` for the paired decision history (decisions from before the split are D21 in `.agents/decisions/kernel/vfs.md`).
>
> Verified: 2026-12-16 (full mapping, 10 claims independently verified; 9 confirmed, 1 partial patched)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `add_node` invalidates `OverlayStatCache` when creating `/dev/loop<N>`)

## Responsibilities

Implements `/dev/loop-control` (10:237) and `/dev/loop<N>` (block 7:N, the kernel's sole block devices) in `core/kernel/src/syscall/loopdev.rs`: boot (`loop0`–`loop7`) and dynamic device creation/removal with `/dev` node management, opener counting and `O_EXCL` claims, backing binding/reconfiguration/swapping, `LOOP_CLR_FD` autoclear + single-opener rundown, uncached I/O/seek/fsync/`sync_file_range` forwarding, block/loop ioctls, and `/sys/block/loop<N>/` attribute rendering.

## Key types

- `loopdev::Loops` (`Kernel::loops`) — `BTreeMap<u32, LoopRef>` keyed by minor + global `seq: Rc<Cell<u64>>` `diskseq` counter.
- `loopdev::Loop` (`LoopRef = Rc<RefCell<Loop>>`) — `number`, `backing: Option<FileRef>`, `rundown: bool`, `offset`, `sizelimit`, `size`, `flags`, `file_name`, `block_size`, `soft_block`, `read_only` (`BLKROSET`), `disk_ro`, `read_ahead` (pages, default 32), `rotational`, `seq`, `seq_gen`, `opens`, `claimed`.
- `loopdev::LoopOpen` — stored in `FileKind::Device::block`; `Drop` runs `lo_release` (decrements `opens`, clears `claimed` if `excl`, unbinds via `Loop::clear` when `opens == 0 && backing.is_some() && LO_FLAGS_AUTOCLEAR`).
- `loopdev::Info` — internal codec for `loop_info` (160 B) and `loop_info64` (232 B).

## Public entry points

- Open/I/O (`syscall/{fs,fuse}.rs`): `loopdev::open`, `ioctl`, `control_ioctl`, `read`, `write`, `seek`, `flush_target`, `sync_range`.
- Lifecycle/mounts/sysfs (`kernel.rs`, `pseudo.rs`, `syscall/{fs,mount}.rs`): `Loops::{new, numbers, sysfs_exists, sysfs_read, backing_files, try_backing_files}`.

## Data flow / lifecycle

### Device management, opening and binding

- `Loops::new()` seeds `loop0`..`loop7` (`LOOP_MIN_COUNT = 8`), `seq` 1..=8. `/dev/loop-control`: `LOOP_CTL_ADD` validates `< 2^20` (`EINVAL`), non-existing (`EEXIST`), or `< 0 -> lowest_unused()` and creates `/dev/loop<N>` (calling `invalidate_ovl_stat()` when `add_node` succeeds); `LOOP_CTL_REMOVE` rejects `< 0`/`ENODEV`/`EBUSY` (`backing.is_some() || opens > 0`) and unlinks matching `S_IFBLK` `7:N`; `LOOP_CTL_GET_FREE` returns lowest unbound or allocates.
- `loopdev::open`: rejects non-`LOOP_MAJOR` (`stub::hit` + `ENXIO`) or `>= MAX_DEVICES` (`ENXIO`); auto-creates missing devices; rejects `rundown` (`ENXIO`) and `excl && claimed` (`EBUSY`); computes `soft_block` on first open (`<= 4096` power of 2 dividing `size`); bumps `opens` and `claimed |= excl`.
- While `rundown`: `LOOP_SET_FD`/`LOOP_CONFIGURE` return `EBUSY`, `LOOP_{CLR,CHANGE}_FD`/`*{SET,GET}_STATUS*`/`SET_{CAPACITY,DIRECT_IO,BLOCK_SIZE}` return `ENXIO`, `BLKZEROOUT` returns `EIO`.
- `LOOP_SET_FD`/`LOOP_CONFIGURE`: check non-`O_PATH` backing (`EBADF`), `!excl && claimed` (`EBUSY`), unbound (`EBUSY`), valid backing (`Regular` or cycle-free bound `Loop`), `CONFIGURE_SETTABLE`, power-of-2 `block_size` (`512..=4096`), no encryption, `offset`/`sizelimit <= i64::MAX` (`EOVERFLOW`), strip `DIRECT_IO`, set `LO_FLAGS_READ_ONLY` + `disk_ro` if `!file_writable || !writable`, clear `rotational`, compute sector-aligned `size`, advance `seq`.
- `LOOP_CLR_FD` sets `AUTOCLEAR` and `rundown = opens == 1`; `Loop::clear` runs on last `LoopOpen::drop` (drops `backing` outside `RefCell` borrow; `disk_ro`/`read_only` persist). `LOOP_CHANGE_FD` swaps backing of a `LO_FLAGS_READ_ONLY` device with matching `device_size`.

### Block ioctls, I/O, seek, sync and sysfs

- Loop/block ioctls cover `LOOP_{SET,GET}_STATUS{,64}`, `LOOP_SET_{CAPACITY,DIRECT_IO,BLOCK_SIZE}`, `HDIO_GETGEO` (`EINVAL` on 0 else `ENOTTY`), `BLKPG` (`EFAULT` pre-check on 24 B arg), `BLK{,F}RA{GET,SET}`, `BLKGETSIZE{,64}`, `BLKBSZ{GET,SET}`, `BLKFLSBUF`, `BLKRO{GET,SET}`, `BLK{,SEC}DISCARD` (`EOPNOTSUPP`), `BLKZEROOUT` (`fs::write_bytes`), `BLKGETDISKSEQ`, `BLK{SSZ,PBSZ}GET`, `BLK{IOMIN,IOOPT,ALIGNOFF,DISCARDZEROES,GETZONESZ,GETNRZONES}`, `BLKSECTGET` (`2560`), `BLKROTATIONAL`, `BLKRRPART`, zoned/trace (`ENOTTY`), `IOC_PR_*` (`EOPNOTSUPP`).
- `read`/`write` fail `EIO` during `rundown`; `read` zero-fills past shrunk EOF; `write` enforces `read_only()`, returns `ENOSPC` unbound/past-EOF, maps error/`0`-write -> `EIO`; both forward to `fs::{read,write}_bytes` at `l.offset + pos`. `seek` validates `0..=size`. `flush_target` returns `backing` if `flags & LO_FLAGS_READ_ONLY == 0`; `sync_range` unrolls stacked loops to `Regular` and clamps to `size` (`<= i64::MAX`).
- `pseudo.rs` + `Loops::sysfs_read` serve `/sys/block/loop<N>/` (`loop/` shown only when bound), `/sys/dev/block/7:<N>`, `uevent`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel.rs`, `syscall/{fs,fuse,mount}.rs`, `kernel/procfs` (`pseudo.rs`).

### Outbound

- `kernel/{files,fileio,vfs,store,cred,signal}` (`syscall/poll.rs` rejects `Device::Loop`/`LoopControl` with `EPERM`).

## Invariants and gotchas

- `flush_target` and `sync_range` test `l.flags & LO_FLAGS_READ_ONLY == 0` rather than `l.read_only()` (`BLKROSET` still allows flushes/syncs while blocking `write`).
- `LoopOpen::drop` releases its `RefCell` borrow before dropping `backing`, avoiding re-entrancy panics on stacked loops.
- `Loop::backing` pins backing mounts/inodes without an open guest fd, so `mount.rs` and `fs.rs` scan `backing_files()`/`try_backing_files()`.
- `disk_ro` and `read_only` persist across `Loop::clear()` (unbind). Epoll refuses `Loop`/`LoopControl` (`EPERM`); `IoPath::Loop` skips `IoPath::Local`.

## Open questions

None.
