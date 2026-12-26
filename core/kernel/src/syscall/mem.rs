//! Memory syscalls (the kernel/mm map; process_mrelease: the kernel/oom map).

use std::os::fd::AsRawFd;
use std::rc::Rc;

use appine_engine::{PAGE_SIZE, VA_BITS, prot};

use super::SysResult;
use crate::cred::cap;
use crate::errno::Errno;
use crate::fd::{FileKind, OpenFile};
use crate::kernel::Cx;
use crate::mm::{FileSource, Fill, Mm, MsyncStep, MsyncTarget, PopulateStep, PopulateWalk, flags};
use crate::vfs::dev::Device;
use crate::vfs::ms;

const PROT_MASK: u32 = prot::READ | prot::WRITE | prot::EXEC;
/// `PROT_GROWSDOWN`, `PROT_GROWSUP`: mmap ignores them as Linux does; mprotect with
/// `PROT_GROWSDOWN` extends the range to the bottom of a grows-down mapping ([`Mm::protect`]).
///
/// [`Mm::protect`]: crate::mm::Mm::protect
const PROT_GROWS: u32 = 0x0100_0000 | 0x0200_0000;

const MAP_SHARED_VALIDATE: u32 = 0x03;
/// Flags MAP_SHARED_VALIDATE recognises (Linux's `LEGACY_MAP_MASK` plus `MAP_FIXED_NOREPLACE`,
/// `MAP_UNINITIALIZED`, and the page-size bits of MAP_HUGETLB).
const MAP_VALIDATE_KNOWN: u32 = flags::MAP_TYPE
    | flags::MAP_FIXED
    | flags::MAP_ANONYMOUS
    | 0x0100 // MAP_GROWSDOWN
    | flags::MAP_DENYWRITE
    | 0x1000 // MAP_EXECUTABLE
    | 0x2000 // MAP_LOCKED
    | 0x4000 // MAP_NORESERVE
    | 0x8000 // MAP_POPULATE
    | 0x1_0000 // MAP_NONBLOCK
    | 0x2_0000 // MAP_STACK
    | flags::MAP_HUGETLB
    | flags::MAP_FIXED_NOREPLACE
    | 0x400_0000 // MAP_UNINITIALIZED
    | 0xfc00_0000; // page-size bits above MAP_HUGE_SHIFT
const F_SEAL_WRITE: u32 = 0x8;
const F_SEAL_FUTURE_WRITE: u32 = 0x10;
const MADV_NORMAL: i32 = 0;
const MADV_RANDOM: i32 = 1;
const MADV_SEQUENTIAL: i32 = 2;
const MADV_WILLNEED: i32 = 3;
const MADV_DONTNEED: i32 = 4;
const MADV_REMOVE: i32 = 9;
const MADV_DONTFORK: i32 = 10;
const MADV_DOFORK: i32 = 11;
const MADV_FREE: i32 = 8;
const MADV_DONTDUMP: i32 = 16;
const MADV_DODUMP: i32 = 17;
const MADV_WIPEONFORK: i32 = 18;
const MADV_KEEPONFORK: i32 = 19;
const MADV_COLD: i32 = 20;
const MADV_PAGEOUT: i32 = 21;
const MADV_POPULATE_READ: i32 = 22;
const MADV_POPULATE_WRITE: i32 = 23;
const MADV_DONTNEED_LOCKED: i32 = 24;
const MCL_CURRENT: u32 = 1;
const MCL_FUTURE: u32 = 2;
const MCL_ONFAULT: u32 = 4;

/// Matches glibc `ld-linux-aarch64`'s aligned segment reservation
/// `mmap(NULL, span + p_align, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_DENYWRITE, -1, 0)`
/// issued right after opening and inspecting a shared library via `openat`/`openat2`.
fn canonical_reserve_key(
    cx: &Cx<'_>,
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    kind: u32,
) -> Option<u64> {
    if addr != 0
        || prot != 0
        || kind != flags::MAP_PRIVATE
        || flags & (flags::MAP_ANONYMOUS | flags::MAP_DENYWRITE)
            != (flags::MAP_ANONYMOUS | flags::MAP_DENYWRITE)
        || flags & (flags::MAP_FIXED | flags::MAP_FIXED_NOREPLACE) != 0
    {
        return None;
    }
    let aligned_len = len
        .checked_next_multiple_of(PAGE_SIZE)
        .filter(|&l| l != 0)?;
    let (fd, expected_ino) = cx.task.last_ro_regular_fd.take()?;
    let file = cx.fds().get(fd).ok()?;
    let f = file.borrow();
    if f.pseudo || !f.readable() || f.writable() || on_noexec(cx, &f) {
        return None;
    }
    let FileKind::Regular {
        file: host, ino, ..
    } = &f.kind
    else {
        return None;
    };
    if *ino != expected_ino {
        return None;
    }
    if let Ok(vfs) = cx.vfs()
        && f.node()
            .and_then(|n| vfs.mapped_tmpfs_dev(&n, *ino))
            .is_some()
    {
        return None;
    }
    Mm::canonical_reserve_key_for_fd(host.as_raw_fd(), aligned_len)
}

pub(super) fn mmap(
    cx: &mut Cx<'_>,
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    fd: i32,
    offset: u64,
) -> SysResult {
    // arm64's PROT_BTI and PROT_MTE are rejected here too: the guest does not see those features
    if prot & !(PROT_MASK | PROT_GROWS) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut prot = prot & PROT_MASK;
    // READ_IMPLIES_EXEC: a readable mapping is executable too, unless it is a file on a noexec
    // mount (do_mmap)
    let implies_exec = prot & prot::READ != 0
        && read_implies_exec(cx)
        && !(prot & prot::WRITE != 0 && cx.mm().mdwe_refuse_exec_gain());
    let page_size = if cx.task.native_exec.get() {
        crate::native::host_page_size()
    } else {
        PAGE_SIZE
    };
    if !offset.is_multiple_of(page_size) {
        return Err(Errno::EINVAL);
    }
    let kind = match flags & flags::MAP_TYPE {
        // MAP_SHARED_VALIDATE requires every flag to be recognised (MAP_SYNC works only on DAX
        // files)
        MAP_SHARED_VALIDATE if flags & !MAP_VALIDATE_KNOWN != 0 => {
            return Err(Errno::EOPNOTSUPP);
        }
        MAP_SHARED_VALIDATE => flags::MAP_SHARED,
        flags::MAP_DROPPABLE if flags::valid_droppable(flags) => flags::MAP_DROPPABLE,
        k @ (flags::MAP_SHARED | flags::MAP_PRIVATE) => k,
        _ => return Err(Errno::EINVAL),
    };
    let mut flags = (flags & !flags::MAP_TYPE) | kind;
    // Shared anonymous memory cannot grow down
    let growsdown = flags & flags::MAP_GROWSDOWN != 0;
    if growsdown && flags & flags::MAP_ANONYMOUS != 0 && kind == flags::MAP_SHARED {
        return Err(Errno::EINVAL);
    }
    // A shared mapping of /dev/zero opened read-only: no write permission, now or later
    let mut deny_write = false;
    // The path and inode shown for a file mapping in /proc/<pid>/maps, and the mount it came from
    let mut label = None;
    let mut file_mnt = None;
    let mut deny_exec = false;
    let low =
        flags & (flags::MAP_FIXED | flags::MAP_FIXED_NOREPLACE) != 0 && below_min_addr(cx, addr);
    // FUSE mappings share a sparse host file populated on demand (crate::mm::Fill).
    let mut gpu_mapping = None;
    let mut fuse_fill = None;
    let mut mapping_object = None;
    let mut accessed = None;
    let mut ovl_map_hold_kind: Option<Option<u64>> = None;
    let mut file_source = None;
    let mut allow_exec_cache = false;
    let file = if flags & flags::MAP_ANONYMOUS != 0 {
        if low && len != 0 {
            return Err(Errno::EPERM);
        }
        if implies_exec {
            prot |= prot::EXEC;
        }
        None
    } else {
        let file = cx.fds().get(fd)?;
        // Linux checks the fd first (EBADF), then the length (EINVAL), the address (EPERM), and
        // the file's permissions (EACCES) last
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        if low {
            return Err(Errno::EPERM);
        }
        if implies_exec && !on_noexec(cx, &file.borrow()) {
            prot |= prot::EXEC;
        }
        // Check access before asking the daemon for attributes.
        let shared = kind == flags::MAP_SHARED;
        let shared_write = shared && prot & prot::WRITE != 0;
        let refused = shared_write && !file.borrow().writable()
            || on_noexec(cx, &file.borrow()) && prot & prot::EXEC != 0;
        fuse_fill = super::fuse::map_fill(cx, &file, shared, refused)?;
        let mut f = file.borrow();
        match &f.kind {
            FileKind::Regular { .. } => {
                use crate::vfs::store::inode_flags;
                if !f.readable() {
                    return Err(Errno::EACCES);
                }
                if shared_write && !f.writable() {
                    return Err(Errno::EACCES);
                }
                // Files on a noexec mount cannot be mapped executable, now or later (Linux's
                // do_mmap clears VM_MAYEXEC)
                if on_noexec(cx, &f) {
                    if prot & prot::EXEC != 0 {
                        return Err(Errno::EPERM);
                    }
                    deny_exec = true;
                }
                // An overlay file opened before copy-up maps its copied-up upper object
                // (Linux 6.1's `ovl_mmap` calling `ovl_realfile`).
                if f.ovl.is_some() {
                    drop(f);
                    super::fs::follow_copy_up(cx, &file)?;
                    f = file.borrow();
                }
                let FileKind::Regular {
                    file: host, ino, ..
                } = &f.kind
                else {
                    return Err(Errno::EBADF);
                };
                label = Some((f.path.clone(), *ino));
                if !f.pseudo {
                    file_mnt = Some(f.mnt);
                }
                let inode_flags = super::fs::file_inode_flags(cx, &f)?;
                if shared && f.writable() && inode_flags & inode_flags::APPEND != 0 {
                    return Err(Errno::EACCES);
                }
                // A memfd sealed against writes cannot have a writable shared mapping, now or later
                let seals = cx.kr().seals.get(ino).copied().unwrap_or(0);
                let sealed = seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0;
                if shared_write && (sealed || inode_flags & inode_flags::IMMUTABLE != 0) {
                    return Err(Errno::EPERM);
                }
                let protected = inode_flags & inode_flags::PROTECTED != 0;
                let may_write = f.writable() && !(shared && (sealed || protected));
                let mut fd = host.as_raw_fd();
                let vfs = cx.vfs()?;
                let ino = *ino;
                let tmpfs_dev = f.node().and_then(|n| vfs.mapped_tmpfs_dev(&n, ino));
                if shared && may_write && !f.pseudo {
                    ovl_map_hold_kind = Some(tmpfs_dev);
                }
                let clean_store_ro = !f.pseudo
                    && !f.writable()
                    && tmpfs_dev.is_none()
                    && vfs.store().can_reuse_readonly_mapping_fd(ino);
                allow_exec_cache = clean_store_ro;
                // Reuse the open read-only fd directly for clean private PROT_EXEC store segments
                // that copy into a sealed ExecMemfdCache (or fall back to anonymous pread_all in
                // the helper and close the fd immediately); direct store-backed VMAs still go
                // through `mapping_object` (which reconciles and pins the backing).
                let reuse_native_ro = cx.task.native_exec.get()
                    && !shared
                    && clean_store_ro
                    && (prot & prot::EXEC) != 0
                    && len
                        .checked_next_multiple_of(page_size)
                        .is_some_and(|a| a > 0 && a <= crate::native::EXEC_CACHE_MAX_SEG_BYTES)
                    && !crate::native::memfd_exec_blocked()
                    && !crate::native::should_scan_fast_svc_lib(f.path.as_deref());
                if !f.pseudo && !reuse_native_ro {
                    drop(f);
                    let writable = shared && may_write;
                    mapping_object = loop {
                        match vfs.store().mapping_object(ino, writable) {
                            Err(Errno::EAGAIN) => super::fs::make_private(cx, ino, None)?,
                            result => break result?,
                        }
                    };
                    if let Some(object) = &mapping_object {
                        if object.reconcile {
                            super::fs::reconcile_mapping(cx.kr(), ino, &object.file)?;
                        }
                        fd = object.file.as_raw_fd();
                        file_source = Some(FileSource::PinnedStore);
                    } else {
                        f = file.borrow();
                        let FileKind::Regular { file: object, .. } = &f.kind else {
                            return Err(Errno::EBADF);
                        };
                        fd = object.as_raw_fd();
                    }
                } else {
                    drop(f);
                }
                if let Some(dev) = tmpfs_dev {
                    let mapping = crate::vfs::TmpfsMapping::new(vfs, dev, ino, fd)?;
                    file_source = Some(FileSource::Tmpfs(mapping));
                }
                accessed = Some(file.clone());
                Some((fd, offset, may_write))
            }
            FileKind::FuseSnapshot(s) => {
                if !f.readable() || shared_write {
                    return Err(Errno::EACCES);
                }
                if on_noexec(cx, &f) {
                    if prot & prot::EXEC != 0 {
                        return Err(Errno::EPERM);
                    }
                    deny_exec = true;
                }
                label = Some((f.path.clone(), crate::vfs::fuse::key(s.id)));
                file_mnt = Some(f.mnt);
                allow_exec_cache = true;
                Some((s.file.as_raw_fd(), offset, false))
            }
            FileKind::HostOwned(owned) => {
                let raw = owned.as_raw_fd();
                let st = appine_hal::fstat(raw).map_err(Errno)?;
                if st.st_mode & crate::vfs::store::mode::S_IFMT != crate::vfs::store::mode::S_IFREG
                {
                    return Err(Errno::ENODEV);
                }
                if !f.readable() || shared_write && !f.writable() {
                    return Err(Errno::EACCES);
                }
                label = Some((f.path.clone(), st.st_ino));
                allow_exec_cache = false;
                Some((raw, offset, f.writable()))
            }
            FileKind::Render { .. } | FileKind::DmaBuf(_) | FileKind::AlsaPcm { .. } => {
                if !f.readable() || (shared_write && !f.writable()) {
                    return Err(Errno::EACCES);
                }
                if !shared || prot & prot::EXEC != 0 || growsdown {
                    return Err(Errno::EINVAL);
                }
                let (mapping, map_label, set_mnt) = match &f.kind {
                    FileKind::Render { ino, file } => (
                        file.mapping(offset, len)?,
                        (f.path.clone(), *ino),
                        !f.pseudo,
                    ),
                    FileKind::DmaBuf(dmabuf) => (
                        dmabuf.mapping(offset, len)?,
                        (Some(dmabuf.path().into()), dmabuf.ino()),
                        false,
                    ),
                    FileKind::AlsaPcm { ino, file } => (
                        file.mapping(offset, len)?,
                        (f.path.clone(), *ino),
                        !f.pseudo,
                    ),
                    _ => unreachable!(),
                };
                gpu_mapping = Some(mapping);
                label = Some(map_label);
                if set_mnt {
                    file_mnt = Some(f.mnt);
                }
                deny_write = !f.writable();
                None
            }
            // /dev/zero: a private mapping is anonymous memory, a shared one is shared anonymous
            // memory
            FileKind::Device {
                dev: Device::Zero, ..
            } => {
                if !f.readable() {
                    return Err(Errno::EACCES);
                }
                if shared && !f.writable() {
                    if prot & prot::WRITE != 0 {
                        return Err(Errno::EACCES);
                    }
                    deny_write = true;
                }
                flags |= flags::MAP_ANONYMOUS;
                None
            }
            FileKind::Fuse(h) => {
                if !f.readable() || shared_write && !f.writable() {
                    return Err(Errno::EACCES);
                }
                if on_noexec(cx, &f) {
                    if prot & prot::EXEC != 0 {
                        return Err(Errno::EPERM);
                    }
                    deny_exec = true;
                }
                let Some(fill) = &fuse_fill else {
                    return Err(Errno::EIO);
                };
                let ino = cx.vfs()?.fuse().get(h.id).map_or(0, |n| n.attr.ino);
                label = Some((f.path.clone(), ino));
                file_mnt = Some(f.mnt);
                Some((fill.fd(), offset, f.writable()))
            }
            FileKind::Path(_) => return Err(Errno::EBADF),
            _ => return Err(Errno::ENODEV),
        }
    };
    if let Some(aligned) = len.checked_next_multiple_of(page_size).filter(|&l| l != 0) {
        cx.mm().check_mmap_prot(prot)?;
        let map_locked = flags & flags::MAP_LOCKED != 0;
        if map_locked && cx.memlock_limit() == 0 {
            // Linux 6.1 `do_mmap`: MAP_LOCKED checks `can_do_mlock` before `mlock_future_check`.
            return Err(Errno::EPERM);
        }
        if map_locked || cx.mm().lock_future && kind != flags::MAP_DROPPABLE {
            check_memlock_future(cx, aligned)?;
        }
    }
    if cx.task.native_exec.get() {
        // Unpopulated FUSE fill FDs rely on soft-MMU demand paging and must not be handed raw
        // to the native helper.
        if fuse_fill.is_some() {
            return Err(Errno::ENODEV);
        }
        let fixed_overlaps_pinned = (flags & flags::MAP_FIXED) != 0
            && (flags & flags::MAP_FIXED_NOREPLACE) == 0
            && len
                .checked_next_multiple_of(page_size)
                .is_some_and(|aligned| cx.mm().native_has_pinned_overlap(addr, aligned));
        let mut nb = cx.task.native.borrow_mut();
        if let Some(nt) = nb.as_mut() {
            let shared_map = kind == flags::MAP_SHARED;
            let label_owned = label.map(|(name, ino)| (name.map(|n| n.to_vec()), ino));
            if let Some(mapping) = gpu_mapping {
                let (host_fd, off) = mapping.backing_fd().ok_or(Errno::ENODEV)?;
                let readonly_only = shared_map && deny_write;
                nt.stage_map_fd(crate::native::MapFdArgs {
                    host_fd,
                    readonly_only,
                    addr,
                    len,
                    prot,
                    flags,
                    offset: off,
                    label: label_owned,
                    pinned: Some(mapping),
                    ovl_hold_id: 0,
                    scan_fast_svc: false,
                    fixed_overlaps_pinned: true,
                    allow_exec_cache: false,
                })?;
            } else if let Some((host_fd, off, may_write)) = file {
                let readonly_only = shared_map && (!may_write || deny_write);
                let ovl_hold_id = (!deny_write)
                    .then_some(ovl_map_hold_kind)
                    .flatten()
                    .map(|tmpfs_dev| {
                        let host_writers = tmpfs_dev
                            .is_none()
                            .then(|| cx.vfs().ok().map(|v| v.store().host_writer_state().clone()))
                            .flatten();
                        let hold = std::sync::Arc::new(
                            crate::syscall::fast::OvlWritableMapHold::for_regular(
                                cx.shared.ovl_stat_arc(),
                                host_writers,
                                tmpfs_dev,
                            ),
                        );
                        cx.mm_mut().native_alloc_ovl_hold(hold)
                    })
                    .unwrap_or(0);
                let scan_fast_svc = (prot & prot::EXEC) != 0
                    && !shared_map
                    && crate::native::should_scan_fast_svc_lib(
                        label_owned.as_ref().and_then(|(n, _)| n.as_deref()),
                    );
                if let Err(err) = nt.stage_map_fd(crate::native::MapFdArgs {
                    host_fd,
                    readonly_only,
                    addr,
                    len,
                    prot,
                    flags,
                    offset: off,
                    label: label_owned,
                    pinned: None,
                    ovl_hold_id,
                    scan_fast_svc,
                    fixed_overlaps_pinned,
                    allow_exec_cache,
                }) {
                    if ovl_hold_id != 0 {
                        cx.mm_mut().native_release_ovl_hold(ovl_hold_id);
                    }
                    return Err(err);
                }
            } else if shared_map && deny_write {
                // Read-only MAP_SHARED of /dev/zero: back with a sparse read-only memfd so
                // helper-local mprotect(PROT_WRITE) cannot escalate VM_MAYWRITE.
                let aligned = len
                    .checked_next_multiple_of(page_size)
                    .ok_or(Errno::ENOMEM)?;
                let mfd = appine_hal::memfd(c"appine-native-ro-zero").map_err(Errno)?;
                libc::off_t::try_from(aligned).map_err(|_| Errno::ENOMEM)?;
                mfd.set_len(aligned)
                    .map_err(|e| Errno(e.raw_os_error().unwrap_or(libc::ENOMEM)))?;
                nt.stage_map_fd(crate::native::MapFdArgs {
                    host_fd: mfd.as_raw_fd(),
                    readonly_only: true,
                    addr,
                    len,
                    prot,
                    flags: flags & !flags::MAP_ANONYMOUS,
                    offset: 0,
                    label: label_owned,
                    pinned: None,
                    ovl_hold_id: 0,
                    scan_fast_svc: false,
                    fixed_overlaps_pinned,
                    allow_exec_cache: false,
                })?;
            } else {
                nt.stage_map_anon(addr, len, prot, flags);
            }
            drop(nb);
            drop(mapping_object);
            if let Some(file) = accessed {
                super::fs::file_accessed(cx, &file.borrow());
            }
            return Ok(0);
        }
    }
    let start = if let Some(mapping) = gpu_mapping {
        cx.mm_mut().mmap_gpu(addr, len, prot, flags, mapping)?
    } else if let Some(fill) = &fuse_fill {
        cx.mm_mut()
            .mmap_fill(addr, len, prot, flags, (fill.clone(), offset))?
    } else {
        let reserve_key = file
            .is_none()
            .then(|| canonical_reserve_key(cx, addr, len, prot, flags, kind))
            .flatten();
        cx.mm_mut().map_with_canonical_key(
            addr,
            len,
            prot,
            flags,
            file,
            file_source,
            reserve_key,
        )?
    };
    drop(mapping_object);
    if let Some(file) = accessed {
        super::fs::file_accessed(cx, &file.borrow());
    }
    // MAP_FIXED may have replaced a segment's last attachment
    if flags & flags::MAP_FIXED != 0 {
        crate::ipc::reap_shm(cx.k());
    }
    if let Some((name, ino)) = label {
        cx.mm_mut().label(start, len, name, ino);
    }
    if let Some(mnt) = file_mnt {
        cx.mm_mut().set_mnt(start, len, mnt);
    }
    if deny_write {
        cx.mm_mut().deny_write(start, len);
    } else if let Some(tmpfs_dev) = ovl_map_hold_kind {
        let host_writers = tmpfs_dev
            .is_none()
            .then(|| cx.vfs().ok().map(|v| v.store().host_writer_state().clone()))
            .flatten();
        let hold = std::sync::Arc::new(crate::syscall::fast::OvlWritableMapHold::for_regular(
            cx.shared.ovl_stat_arc(),
            host_writers,
            tmpfs_dev,
        ));
        cx.mm_mut().set_ovl_writable(start, len, hold);
    }
    if deny_exec {
        cx.mm_mut().deny_exec(start, len);
    }
    if flags & flags::MAP_LOCKED != 0 {
        cx.mm_mut().set_locked(start, len, true)?;
    }
    // MAP_POPULATE (not with MAP_NONBLOCK), MAP_LOCKED and mlockall(MCL_FUTURE) all bring the
    // pages into memory
    const MAP_POPULATE: u32 = 0x8000;
    const MAP_NONBLOCK: u32 = 0x10000;
    let populate = flags & (MAP_POPULATE | MAP_NONBLOCK) == MAP_POPULATE
        || flags & flags::MAP_LOCKED != 0
        || kind != flags::MAP_DROPPABLE && cx.mm().lock_future && !cx.mm().lock_onfault;
    if populate {
        let _ = populate_range(cx, start, len, false);
    }
    Ok(start)
}

pub(super) fn mremap(
    cx: &mut Cx<'_>,
    old: u64,
    old_len: u64,
    new_len: u64,
    flags: u32,
    new_addr: u64,
    native_seq: u64,
) -> SysResult {
    // `Mm::insert_vma`, `Mm::move_range` and `Mm::munmap` keep `shared_maps` updated before any
    // moved or newly installed writable shared PTEs become visible to the no-BKL futex path.
    const MREMAP_MAYMOVE: u32 = 1;
    const MREMAP_FIXED: u32 = 2;
    const MREMAP_DONTUNMAP: u32 = 4;
    if cx.task.native_exec.get() {
        let host_page = crate::native::host_page_size();
        let old_aligned = old_len
            .checked_next_multiple_of(host_page)
            .ok_or(Errno::EINVAL)?;
        let new_aligned = new_len
            .checked_next_multiple_of(host_page)
            .filter(|&l| l != 0)
            .ok_or(Errno::EINVAL)?;
        cx.mm_mut()
            .native_mremap(old, old_aligned, new_aligned, flags, new_addr, native_seq);
        return Ok(new_addr);
    }
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0
        || flags & MREMAP_FIXED != 0 && flags & MREMAP_MAYMOVE == 0
        || flags & MREMAP_DONTUNMAP != 0 && (flags & MREMAP_MAYMOVE == 0 || old_len != new_len)
    {
        return Err(Errno::EINVAL);
    }
    let fixed = (flags & MREMAP_FIXED != 0).then_some(new_addr);
    if fixed.is_some_and(|a| below_min_addr(cx, a)) {
        return Err(Errno::EPERM);
    }
    if flags & MREMAP_DONTUNMAP != 0 {
        let (new, refill) = cx.mm_mut().mremap_dontunmap(old, old_len, fixed)?;
        // MREMAP_FIXED may have unmapped a destroyed SysV segment's last attachment
        crate::ipc::reap_shm(cx.k());
        // Refill from the moved mapping's retained description, even after unlink.
        for mut r in refill {
            let mut mm = cx.mm_mut();
            match &r.file {
                Some(f) => {
                    let flags = flags::MAP_PRIVATE | flags::MAP_FIXED;
                    let src = Some((f.as_raw_fd(), r.offset, false));
                    let file_source = r
                        .tmpfs
                        .take()
                        .map(FileSource::Tmpfs)
                        .or(r.ephemeral.then_some(FileSource::Ephemeral));
                    mm.map(r.start, r.len, r.prot, flags, src, file_source)?;
                    mm.label(r.start, r.len, r.name.take(), r.ino);
                    if let Some(mnt) = r.mnt {
                        mm.set_mnt(r.start, r.len, mnt);
                    }
                }
                None => mm.map_anonymous(r.start, r.len, r.prot)?,
            }
            mm.apply_refill_flags(&r);
        }
        return Ok(new);
    }
    let memlock = cx.memlock_limit();
    let r = cx.mm_mut().mremap_limited(
        old,
        old_len,
        new_len,
        flags & MREMAP_MAYMOVE != 0,
        fixed,
        memlock,
    );
    // A shrunk or replaced segment attachment may have been the last one
    crate::ipc::reap_shm(cx.k());
    if let Ok(dst) = r
        && let (Some(ol), Some(nl)) = (
            old_len.checked_next_multiple_of(PAGE_SIZE),
            new_len.checked_next_multiple_of(PAGE_SIZE),
        )
        && nl > ol
        && {
            let mm = cx.mm();
            !mm.lock_onfault && mm.is_locked_at(dst + ol)
        }
    {
        let _ = populate_range(cx, dst + ol, nl - ol, false);
    }
    r
}

pub(super) fn brk(cx: &mut Cx<'_>, new: u64) -> SysResult {
    let exec = read_implies_exec(cx);
    let memlock = cx.memlock_limit();
    let (old, cur, populate) = {
        let mut mm = cx.mm_mut();
        let old = mm.brk_current();
        let cur = mm.brk_limited(new, exec, memlock);
        (old, cur, mm.lock_future && !mm.lock_onfault)
    };
    if populate
        && cur > old
        && let (Some(start), Some(end)) = (
            old.checked_next_multiple_of(PAGE_SIZE),
            cur.checked_next_multiple_of(PAGE_SIZE),
        )
        && end > start
    {
        let _ = populate_range(cx, start, end - start, false);
    }
    Ok(cur)
}

/// Reads pieces of private file mappings from their files again after `MADV_DONTNEED`
/// ([`Mm::discard_range`](crate::mm::Mm::discard_range)): zeros past the end of the file, and zeros for all of
/// a piece whose file can no longer be opened (deleted and reclaimed).
fn reread(cx: &mut Cx<'_>, rereads: Vec<crate::mm::Reread>) -> Result<(), Errno> {
    if rereads.is_empty() {
        return Ok(());
    }
    let vfs = cx.vfs()?;
    for r in rereads {
        let mut buf = vec![0u8; r.len as usize];
        if let Some(f) = (r.ino != 0)
            .then(|| vfs.store().open_object(r.ino, false).ok())
            .flatten()
        {
            let mut at = 0;
            while at < buf.len() {
                match appine_hal::pread(f.as_raw_fd(), &mut buf[at..], r.offset + at as u64) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => at += n,
                }
            }
        }
        cx.mm_mut().fill_private(r.addr, &buf);
    }
    Ok(())
}

/// remap_file_pages: deprecated, and emulated with mmap as on Linux since 4.0
/// ([`Mm::remap_file_pages`]). `prot` must be 0, and of `flags` only `MAP_NONBLOCK` is looked
/// at.
///
/// [`Mm::remap_file_pages`]: crate::mm::Mm::remap_file_pages
pub(super) fn remap_file_pages(
    cx: &mut Cx<'_>,
    start: u64,
    size: u64,
    prot: u64,
    pgoff: u64,
    flags: u32,
) -> SysResult {
    const MAP_NONBLOCK: u32 = 0x10000;
    if prot != 0 {
        return Err(Errno::EINVAL);
    }
    let start = start & !(PAGE_SIZE - 1);
    let size = size & !(PAGE_SIZE - 1);
    let offset = pgoff
        .checked_add(size / PAGE_SIZE)
        .and(pgoff.checked_mul(PAGE_SIZE))
        .ok_or(Errno::EINVAL)?;
    cx.mm_mut().remap_file_pages(start, size, offset)?;
    if flags & MAP_NONBLOCK == 0 {
        let _ = populate_range(cx, start, size, false);
    }
    Ok(0)
}

pub(super) fn mprotect(cx: &mut Cx<'_>, addr: u64, len: u64, prot: u32) -> SysResult {
    if prot & !(PROT_MASK | PROT_GROWS) != 0 || prot & PROT_GROWS == PROT_GROWS {
        return Err(Errno::EINVAL);
    }
    let implies_exec = read_implies_exec(cx);
    cx.mm_mut()
        .protect(addr, len, prot & PROT_MASK, prot & PROT_GROWS, implies_exec)
        .map(|()| 0)
}

/// The calling process has personality(2)'s `READ_IMPLIES_EXEC`: readable memory it maps
/// (mmap, mprotect, brk) is executable too where it may be.
pub(super) fn read_implies_exec(cx: &Cx<'_>) -> bool {
    cx.t.group.borrow().personality & crate::process::READ_IMPLIES_EXEC != 0
}

/// The open file is on a noexec mount (Linux's `path_noexec`) or is a non-executable device/buffer
/// file (dma-buf, render node, ALSA PCM): it can never be mapped executable, so
/// `READ_IMPLIES_EXEC` must not inject `PROT_EXEC`.
fn on_noexec(cx: &Cx<'_>, f: &OpenFile) -> bool {
    matches!(
        f.kind,
        FileKind::DmaBuf(_) | FileKind::Render { .. } | FileKind::AlsaPcm { .. }
    ) || f
        .node()
        .and_then(|n| cx.vfs().ok()?.mount_flags(&n))
        .is_some_and(|m| m & ms::NOEXEC != 0)
}

/// Whether mapping at `addr` is refused: below `vm.mmap_min_addr` without `CAP_SYS_RAWIO`
/// (Linux's cap_mmap_addr, EPERM).
pub(super) fn below_min_addr(cx: &Cx<'_>, addr: u64) -> bool {
    use std::sync::atomic::Ordering;
    addr < crate::mm::MMAP_MIN_ADDR.load(Ordering::Relaxed) && !cx.cred().capable(cap::SYS_RAWIO)
}

pub(super) fn madvise(cx: &mut Cx<'_>, addr: u64, len: u64, advice: i32) -> SysResult {
    if !addr.is_multiple_of(PAGE_SIZE) {
        return Err(Errno::EINVAL);
    }
    let len = len
        .checked_next_multiple_of(PAGE_SIZE)
        .filter(|&l| addr.checked_add(l).is_some())
        .ok_or(Errno::EINVAL)?;
    // No KSM, transparent huge pages or memory fault injection (MERGEABLE, HUGEPAGE, COLLAPSE,
    // HWPOISON and so on)
    if !matches!(advice, 0..=4 | 8..=11 | 16..=24) {
        crate::stub::hit(cx, crate::stub::Stub::Madvise(advice));
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    match advice {
        MADV_REMOVE => {
            let plan = cx.mm_mut().remove(addr, len);
            for r in plan.tmpfs {
                super::fs::punch_tmpfs_maps(cx, r.mapping.ino, r.offset, r.offset + r.len);
                r.mapping.punch(r.offset, r.len)?;
            }
            for (fill, start, end) in plan.fuse {
                super::fuse::remove_mapped(cx, &fill, start, end)?;
            }
            plan.result.map(|()| 0)
        }
        // After DONTNEED / DONTNEED_LOCKED anonymous memory must read back as 0, and private file
        // mappings as the file. DONTNEED_LOCKED also discards mlock'd ranges without unlocking.
        MADV_DONTNEED | MADV_DONTNEED_LOCKED => {
            let (rereads, res) =
                cx.mm_mut()
                    .discard_range(addr, len, advice == MADV_DONTNEED_LOCKED);
            reread(cx, rereads)?;
            res.map(|()| 0)
        }
        MADV_FREE => cx.mm().check_free(addr, len).map(|()| 0),
        MADV_COLD | MADV_PAGEOUT => cx.mm().check_lru(addr, len).map(|()| 0),
        MADV_WIPEONFORK | MADV_KEEPONFORK => cx
            .mm_mut()
            .set_wipeonfork(addr, len, advice == MADV_WIPEONFORK)
            .map(|()| 0),
        MADV_DONTFORK | MADV_DOFORK => cx
            .mm_mut()
            .set_dontfork(addr, len, advice == MADV_DONTFORK)
            .map(|()| 0),
        // Whether it is written to core files (crate::coredump)
        MADV_DONTDUMP | MADV_DODUMP => cx
            .mm_mut()
            .set_dontdump(addr, len, advice == MADV_DONTDUMP)
            .map(|()| 0),
        MADV_POPULATE_READ | MADV_POPULATE_WRITE => {
            madvise_populate(cx, addr, len, advice == MADV_POPULATE_WRITE)
        }
        // Forward readahead/access-pattern hints to the host outside the BKL so host readahead
        // never stalls other guest threads, and prefill soft PTEs for read-only file mappings.
        MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED => {
            let willneed = advice == MADV_WILLNEED;
            let (ranges, res) = {
                let mm = cx.mm();
                if willneed {
                    mm.prefill_file_ptes(addr, len);
                }
                let ranges = mm.advise_ranges(addr, len, !willneed);
                let res = mm.check_mapped(addr, len);
                (ranges, res)
            };
            if !ranges.is_empty() {
                cx.unlocked(move || {
                    for range in ranges {
                        range.apply(advice);
                    }
                });
            }
            if willneed && cx.mm().has_fills() {
                willneed_fuse(cx, addr, addr.saturating_add(len));
            }
            res.map(|()| 0)
        }
        _ => unreachable!("advice validated above"),
    }
}

/// Drives a resumable FUSE `Fill` cursor walk across `[start, end)`, fetching cold pages outside
/// the BKL. With `strict`, daemon read errors return `ENOMEM` (`EINTR` on kill); otherwise errors
/// skip the remainder of that VMA.
fn fill_vma_range(
    cx: &mut Cx<'_>,
    start: u64,
    end: u64,
    strict: bool,
    mut next: impl FnMut(&Mm, &mut u64, u64) -> Result<Option<(Rc<Fill>, u64, u64)>, Errno>,
) -> Result<(), Errno> {
    let mut cursor = start;
    let mut retries = 0;
    while cursor < end {
        let prev = cursor;
        let Some((fill, fpage, vma_stop)) = next(&cx.mm(), &mut cursor, end)? else {
            break;
        };
        if cursor > prev {
            retries = 0;
        } else {
            retries += 1;
            if retries > super::FUSE_RETRIES {
                if strict {
                    return Err(Errno::ENOMEM);
                }
                cursor = vma_stop;
                retries = 0;
                continue;
            }
        }
        if let Err(e) = super::fuse::fill(cx, (fill, fpage)) {
            if strict {
                return Err(if e == Errno::EINTR {
                    Errno::EINTR
                } else {
                    Errno::ENOMEM
                });
            }
            cursor = vma_stop;
            retries = 0;
        }
    }
    Ok(())
}

/// Advisory FUSE demand-readahead for `madvise(MADV_WILLNEED)`: fetches missing `Fill` pages in
/// `[addr, end)` outside the BKL without surfacing daemon I/O errors (still returning `ENOMEM`
/// from the caller if any unmapped gap existed).
fn willneed_fuse(cx: &mut Cx<'_>, addr: u64, end: u64) {
    let _ = fill_vma_range(cx, addr, end, false, |mm, cursor, end| {
        Ok(mm
            .next_unread_fill(*cursor, end)
            .map(|(page, stop, fill, fpage)| {
                *cursor = page;
                (fill, fpage, stop)
            }))
    });
}

/// Populates `[start, start + len)` for `mlock`, `mlock2`, `mlockall`, `MAP_POPULATE`/`MAP_LOCKED`,
/// and `remap_file_pages`, fetching cold FUSE `Fill` pages outside the BKL. With `fail_on_none`
/// (`mlock`/`mlock2`), `PROT_NONE` and FUSE daemon read errors stop and return `ENOMEM` (`EINTR`
/// on kill); otherwise (`mlockall`, `MAP_POPULATE`, `remap_file_pages`), errors are ignored.
fn populate_range(cx: &mut Cx<'_>, start: u64, len: u64, fail_on_none: bool) -> Result<(), Errno> {
    fill_vma_range(
        cx,
        start,
        start.saturating_add(len),
        fail_on_none,
        |mm, cursor, end| mm.populate_mlock_step(cursor, end, fail_on_none),
    )
}

/// Synchronous prefaulting (Linux 6.1's `madvise_populate`): validates permissions (`EINVAL`) and
/// backing extents (`EFAULT`), faults host/tmpfs/FUSE pages, breaks CoW on write, and reports
/// skipped unmapped gaps as `ENOMEM` at the end.
fn madvise_populate(cx: &mut Cx<'_>, addr: u64, len: u64, write: bool) -> SysResult {
    let mut walk = PopulateWalk::new(addr, len);
    let mut retries = 0;
    loop {
        let prev = walk.cursor;
        let step = cx.mm_mut().populate_step(&mut walk, write)?;
        match step {
            PopulateStep::Done => break,
            PopulateStep::Advise(range) => {
                retries = 0;
                cx.unlocked(move || range.apply(MADV_WILLNEED));
            }
            PopulateStep::Fill(fill, page) => {
                if walk.cursor > prev {
                    retries = 0;
                } else {
                    retries += 1;
                    if retries > super::FUSE_RETRIES {
                        return Err(Errno::EFAULT);
                    }
                }
                match super::fuse::fill(cx, (fill, page)) {
                    Ok(()) => {}
                    Err(Errno::EINTR) => return Err(Errno::EINTR),
                    Err(_) => return Err(Errno::EFAULT),
                }
            }
        }
    }
    if walk.has_gap {
        return Err(Errno::ENOMEM);
    }
    Ok(0)
}

/// mlock, munlock, mlock2: records which mappings are locked (host memory is never swapped out
/// anywhere the guest could notice) and checks the range and `RLIMIT_MEMLOCK`. As on Linux,
/// locking brings the pages into memory, except with `MLOCK_ONFAULT`.
pub(super) fn mlock(cx: &mut Cx<'_>, addr: u64, len: u64, flags: u32, lock: bool) -> SysResult {
    const MLOCK_ONFAULT: u32 = 1;
    if flags & !MLOCK_ONFAULT != 0 {
        return Err(Errno::EINVAL);
    }
    // Linux's do_mlock and munlock: the length is page-aligned with wrapping arithmetic; after the
    // RLIMIT_MEMLOCK check, a range that wraps past the end of the address space is EINVAL and an
    // empty one succeeds
    let start = addr & !(PAGE_SIZE - 1);
    let span = len
        .wrapping_add(addr & (PAGE_SIZE - 1))
        .wrapping_add(PAGE_SIZE - 1)
        & !(PAGE_SIZE - 1);
    if lock {
        let already = cx.mm().locked_in(start, span);
        check_memlock(cx, span - already)?;
    }
    let end = start.wrapping_add(span);
    if end < start {
        return Err(Errno::EINVAL);
    }
    if end == start {
        return Ok(0);
    }
    cx.mm_mut().set_locked(start, span, lock)?;
    if lock && flags & MLOCK_ONFAULT == 0 {
        populate_range(cx, start, span, true)?;
    }
    Ok(0)
}

pub(super) fn mlockall(cx: &mut Cx<'_>, flags: u32) -> SysResult {
    if flags == 0
        || flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0
        || flags & (MCL_CURRENT | MCL_FUTURE) == 0
    {
        return Err(Errno::EINVAL);
    }
    if flags & MCL_CURRENT != 0 {
        let mm = cx.mm();
        let more = mm.size() - mm.locked_bytes();
        drop(mm);
        check_memlock(cx, more)?;
        cx.mm_mut().set_all_locked(true);
        if flags & MCL_ONFAULT == 0 {
            let _ = populate_range(cx, 0, u64::MAX, false);
        }
    } else if cx.memlock_limit() == 0 {
        return Err(Errno::EPERM);
    }
    let mut mm = cx.mm_mut();
    mm.lock_future = flags & MCL_FUTURE != 0;
    mm.lock_onfault = flags & MCL_ONFAULT != 0;
    Ok(0)
}

pub(super) fn munlockall(cx: &mut Cx<'_>) -> SysResult {
    let mut mm = cx.mm_mut();
    mm.set_all_locked(false);
    mm.lock_future = false;
    mm.lock_onfault = false;
    Ok(0)
}

/// Without `CAP_IPC_LOCK`, locked memory may not exceed `RLIMIT_MEMLOCK` (nothing can be locked
/// when it is 0). `more` is the bytes newly locked by this call.
fn check_memlock(cx: &Cx<'_>, more: u64) -> Result<(), Errno> {
    let limit = cx.memlock_limit();
    if limit == 0 {
        return Err(Errno::EPERM);
    }
    if !cx.mm().can_lock(more, limit) {
        return Err(Errno::ENOMEM);
    }
    Ok(())
}

/// Linux 6.1's `mlock_future_check`: without `CAP_IPC_LOCK`, locking `more` additional bytes for
/// future mappings (`MCL_FUTURE`, `MAP_LOCKED`, `shmat`) fails with `EAGAIN` when exceeding
/// `RLIMIT_MEMLOCK`.
pub(super) fn check_memlock_future(cx: &Cx<'_>, more: u64) -> Result<(), Errno> {
    if !cx.mm().can_lock(more, cx.memlock_limit()) {
        return Err(Errno::EAGAIN);
    }
    Ok(())
}

/// msync of shared files waits for the host object or the FUSE daemon.
/// Walks VMAs in `[addr, end)` like Linux 6.1's `msync`: skips unmapped gaps (returning `ENOMEM`
/// at the end), stops immediately with `EBUSY` on a locked VMA under `MS_INVALIDATE`, and syncs
/// each shared file VMA in turn with the BKL released.
pub(super) fn msync(cx: &mut Cx<'_>, addr: u64, len: u64, flags: u32) -> SysResult {
    const MS_ASYNC: u32 = 1;
    const MS_INVALIDATE: u32 = 2;
    const MS_SYNC: u32 = 4;
    if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC
        || !addr.is_multiple_of(PAGE_SIZE)
    {
        return Err(Errno::EINVAL);
    }
    let len = len
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Errno::ENOMEM)?;
    let end = addr.checked_add(len).ok_or(Errno::ENOMEM)?;
    if end == addr {
        return Ok(0);
    }
    let sync = flags & MS_SYNC != 0;
    let invalidate = flags & MS_INVALIDATE != 0;
    let mut cursor = addr;
    let mut unmapped = false;
    while cursor < end {
        let step = cx.mm().next_msync(cursor, end, sync);
        match step {
            MsyncStep::Unmapped => return Err(Errno::ENOMEM),
            MsyncStep::Vma {
                start,
                stop,
                locked,
                target,
            } => {
                if start > cursor {
                    unmapped = true;
                }
                // Locked pages cannot be invalidated (`EBUSY` takes precedence over earlier gaps).
                if invalidate && locked {
                    return Err(Errno::EBUSY);
                }
                // A shared file mapping is the host's shared mapping of the object itself: MS_SYNC
                // leaves the write-back to the host and waits with the BKL released.
                if let Some(target) = target {
                    match target {
                        MsyncTarget::Fuse(fill, fstart, fend) => {
                            super::fuse::sync_mapping(cx, &fill, fstart, fend)?;
                        }
                        MsyncTarget::Host(host) => {
                            cx.unlocked(move || host.sync())?;
                        }
                    }
                }
                cursor = stop;
            }
        }
    }
    if unmapped {
        return Err(Errno::ENOMEM);
    }
    Ok(0)
}

pub(super) fn mseal(cx: &mut Cx<'_>, addr: u64, len: u64, flags: u32) -> SysResult {
    if flags != 0 || !addr.is_multiple_of(PAGE_SIZE) {
        return Err(Errno::EINVAL);
    }
    let len = len
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Errno::EINVAL)?;
    let end = addr.checked_add(len).ok_or(Errno::EINVAL)?;
    if len == 0 {
        return Ok(0);
    }
    if end > 1 << VA_BITS {
        return Err(Errno::ENOMEM);
    }
    cx.mm_mut().mseal(addr, len).map(|()| 0)
}

pub(super) fn munmap_native(cx: &mut Cx<'_>, addr: u64, len: u64, native_seq: u64) -> SysResult {
    let aligned = len
        .checked_next_multiple_of(crate::native::host_page_size())
        .ok_or(Errno::EINVAL)?;
    cx.mm_mut().native_unmap_up_to(addr, aligned, native_seq);
    Ok(0)
}

pub(super) fn munmap(cx: &mut Cx<'_>, addr: u64, len: u64) -> SysResult {
    if cx.task.native_exec.get() {
        return munmap_native(cx, addr, len, 0);
    }
    cx.mm_mut().munmap(addr, len)?;
    // A segment marked for removal goes with its last attachment, whatever detaches it
    crate::ipc::reap_shm(cx.k());
    Ok(0)
}

/// mincore: reports whether each page is resident, by host memory.
/// Matches Linux 6.1's `mincore`: walks contiguous mapped VMAs from `addr` in chunks of at most
/// `PAGE_SIZE` pages, writing each chunk to `vec` (without growing the stack) before advancing,
/// and stops on the first unmapped page (`ENOMEM`) or write fault (`EFAULT`).
pub(super) fn mincore(cx: &mut Cx<'_>, addr: u64, len: u64, vec: u64) -> SysResult {
    if !addr.is_multiple_of(PAGE_SIZE) {
        return Err(Errno::EINVAL);
    }
    let end = len
        .checked_next_multiple_of(PAGE_SIZE)
        .and_then(|l| addr.checked_add(l))
        .filter(|&e| e <= 1 << VA_BITS)
        .ok_or(Errno::ENOMEM)?;
    let pages = (end - addr) / PAGE_SIZE;
    if vec.checked_add(pages).is_none_or(|e| e > 1 << VA_BITS) {
        return Err(Errno::EFAULT);
    }
    let mut cursor = addr;
    let mut out_addr = vec;
    let mut buf = Vec::new();
    while cursor < end {
        let next = cx.mm().residency_chunk(cursor, end, &mut buf)?;
        cx.mm()
            .write(crate::uaccess::UserSlice::new(out_addr, buf.len()), &buf)?;
        out_addr += buf.len() as u64;
        cursor = next;
    }
    Ok(0)
}

/// process_mrelease (Linux 6.1's `mm/oom_kill.c`): frees the private memory of a process that is
/// exiting before its threads have all gone (lmkd and earlyoom call it right after SIGKILL). Flags
/// are `EINVAL`; anything but a pidfd is `EBADF` (a `/proc/<pid>` directory too, unlike
/// pidfd_send_signal); a non-leader thread pidfd or a process with no thread holding its address space (zombie or
/// reaped) is `ESRCH` (`find_lock_task_mm`); unless it is exiting as a whole (exit_group, a fatal
/// signal, or its last thread's exit) and writing no core file, and so is every other process
/// sharing its address space (`task_will_free_mem`), `EINVAL`.
pub(super) fn process_mrelease(cx: &mut Cx<'_>, pidfd: i32, flags: u32) -> SysResult {
    use std::rc::Rc;
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let file = cx.fds().get(pidfd)?;
    let group = match &file.borrow().kind {
        FileKind::Pidfd(p) => p.leader_group(cx.kr()).ok_or(Errno::ESRCH)?,
        _ => return Err(Errno::EBADF),
    };
    let k = cx.kr();
    let mm_of = |g: &crate::process::ThreadGroup| {
        g.threads
            .iter()
            .find_map(|t| k.tasks.get(t))
            .map(|t| t.res.borrow().mm.clone())
    };
    let mm = mm_of(&group.borrow()).ok_or(Errno::ESRCH)?;
    let dying = |g: &crate::process::ThreadGroup| will_free_mem(k, g);
    if !dying(&group.borrow()) {
        return Err(Errno::EINVAL);
    }
    let mut sharers = Vec::new();
    for g in k.groups.values() {
        if Rc::ptr_eq(g, &group) {
            continue;
        }
        let other = g.borrow();
        if mm_of(&other).is_some_and(|m| Rc::ptr_eq(&m, &mm)) {
            if !dying(&other) {
                return Err(Errno::EINVAL);
            }
            sharers.push(g.clone());
        }
    }
    // No thread holds an address space borrowed across a BKL release, and the caller's own (the
    // target when another of its threads called exit_group) is not borrowed here: checked rather
    // than assumed. Sample peak resident memory (ru_maxrss of each exiting process's wait) before
    // the memory goes.
    if let Ok(mut m) = mm.try_borrow_mut() {
        for g in std::iter::once(&group).chain(&sharers) {
            g.borrow_mut().sample_rss(&m);
        }
        m.release();
    }
    Ok(0)
}

/// Linux 6.1's `task_will_free_mem`: true when the thread group is not writing a core file and
/// either group exit has started (by `exit_group`, `SIGKILL`, fatal signal delivery, OOM kill,
/// or a non-coredumping fatal signal pending for an unblocked, untraced thread as Linux's
/// `complete_signal` sets `SIGNAL_GROUP_EXIT` on send), or it is a single-thread group (no
/// zombie leader and only one thread) whose thread has entered `exit(2)`.
fn will_free_mem(k: &crate::kernel::Kernel, g: &crate::process::ThreadGroup) -> bool {
    if g.core.is_some() {
        return false;
    }
    crate::oom::will_free_mem(k, g) || has_fatal_pending(k, g)
}

/// Whether `g` has a pending non-coredumping fatal signal that Linux 6.1's `complete_signal`
/// turns into `SIGNAL_GROUP_EXIT` immediately when sent: default action is terminate (not
/// ignored, stop, continue, or coredump), the process is not an unkillable pid-namespace init,
/// and a live, untraced thread does not block it.
fn has_fatal_pending(k: &crate::kernel::Kernel, g: &crate::process::ThreadGroup) -> bool {
    let unkillable = g.pid_ns.level > 0 && g.pid_ns.reaper.get() == Some(g.tgid) && !g.killable;
    if unkillable {
        return false;
    }
    let sighand = g.sighand.borrow();
    let is_fatal_no_core = |sig: crate::process::Signal| {
        sighand.get(sig).handler == crate::signal::SigAction::DEFAULT
            && !sig.ignored_by_default()
            && !sig.is_stop()
            && sig != crate::process::Signal::CONT
            && !crate::coredump::dumps_core(sig)
    };
    let group_pending = g.pending.set();
    for tid in &g.threads {
        let Some(t) = k.tasks.get(tid) else {
            continue;
        };
        if t.trace.borrow().tracer.is_some() {
            continue;
        }
        let mut bits = (group_pending | t.pending.borrow().set()) & !t.sigmask.get();
        while bits != 0 {
            let bit = bits.trailing_zeros();
            bits &= bits - 1;
            if let Some(sig) = crate::process::Signal::new(bit as i32 + 1)
                && is_fatal_no_core(sig)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::unix::tests::with_test_cx;

    const ANON: u32 = flags::MAP_ANONYMOUS | flags::MAP_PRIVATE;
    const RW: u32 = prot::READ | prot::WRITE;
    const RX: u32 = prot::READ | prot::EXEC;

    #[test]
    fn mseal_validates_alignment_size_and_task_bounds() {
        with_test_cx(|cx, _| {
            let limit = 1 << VA_BITS;
            assert_eq!(mseal(cx, 0, 0, 1), Err(Errno::EINVAL));
            assert_eq!(mseal(cx, 1, 0, 0), Err(Errno::EINVAL));
            assert_eq!(mseal(cx, limit, 0, 0), Ok(0));
            assert_eq!(mseal(cx, limit, 1, 0), Err(Errno::ENOMEM));
            assert_eq!(mseal(cx, 0, u64::MAX, 0), Err(Errno::EINVAL));
            assert_eq!(
                mseal(cx, u64::MAX - PAGE_SIZE + 1, 1, 0),
                Err(Errno::EINVAL)
            );
            let a = mmap(cx, 0, 2 * PAGE_SIZE, RW, ANON, -1, 0).unwrap();
            assert_eq!(mseal(cx, a, 1, 0), Ok(0));
            assert_eq!(cx.mm_mut().munmap(a, PAGE_SIZE), Err(Errno::EPERM));
            assert_eq!(cx.mm_mut().munmap(a + PAGE_SIZE, PAGE_SIZE), Ok(()));
        });
    }

    #[test]
    fn linux_612_rejects_guard_advice() {
        const MADV_GUARD_INSTALL: i32 = 102;
        const MADV_GUARD_REMOVE: i32 = 103;
        with_test_cx(|cx, _| {
            let a = mmap(cx, 0, PAGE_SIZE, RW, ANON, -1, 0).unwrap();
            for advice in [MADV_GUARD_INSTALL, MADV_GUARD_REMOVE] {
                assert_eq!(madvise(cx, a, PAGE_SIZE, advice), Err(Errno::EINVAL));
            }
        });
    }

    #[test]
    fn mdwe_checks_mmap_and_each_mprotect_transition() {
        with_test_cx(|cx, _| {
            cx.mm_mut().mdwe = crate::mm::mdwe::REFUSE_EXEC_GAIN;
            assert_eq!(
                mmap(cx, 0, PAGE_SIZE, RW | prot::EXEC, ANON, -1, 0),
                Err(Errno::EACCES)
            );
            for (initial, next, result) in [
                (RX, RX, Ok(0)),
                (RX, prot::EXEC, Ok(0)),
                (prot::EXEC, prot::READ, Ok(0)),
                (prot::EXEC, RW | prot::EXEC, Err(Errno::EACCES)),
                (prot::READ, RX, Err(Errno::EACCES)),
                (RW, RX, Err(Errno::EACCES)),
                (0, prot::EXEC, Err(Errno::EACCES)),
            ] {
                let a = mmap(cx, 0, PAGE_SIZE, initial, ANON, -1, 0).unwrap();
                assert_eq!(mprotect(cx, a, PAGE_SIZE, next), result);
            }
            cx.t.group.borrow_mut().personality |= crate::process::READ_IMPLIES_EXEC;
            let a = mmap(cx, 0, PAGE_SIZE, RW, ANON, -1, 0).unwrap();
            let r = cx
                .mm()
                .regions()
                .into_iter()
                .find(|r| (r.start..r.end).contains(&a))
                .unwrap();
            assert_eq!(r.prot, RW);
        });
    }

    #[test]
    fn droppable_mmap_validates_flags_and_skips_future_locking() {
        crate::syscall::fs::tests::with_guest(1000, |cx, _, _| {
            let drop = flags::MAP_DROPPABLE;
            let anon = drop | flags::MAP_ANONYMOUS;
            for invalid in [
                drop,
                anon | flags::MAP_PRIVATE,
                anon | flags::MAP_SHARED,
                anon | MAP_SHARED_VALIDATE,
                anon | flags::MAP_LOCKED,
                anon | flags::MAP_GROWSDOWN,
                anon | flags::MAP_HUGETLB,
            ] {
                assert_eq!(
                    mmap(cx, 0, PAGE_SIZE, RW, invalid, -1, 0),
                    Err(Errno::EINVAL)
                );
            }
            cx.t.group.borrow_mut().rlimits[crate::process::RLIMIT_MEMLOCK as usize].0 = PAGE_SIZE;
            mlockall(cx, MCL_FUTURE).unwrap();
            assert_eq!(
                mmap(cx, 0, 2 * PAGE_SIZE, RW, ANON, -1, 0),
                Err(Errno::EAGAIN)
            );
            let a = mmap(cx, 0, 2 * PAGE_SIZE, RW, anon, -1, 0).unwrap();
            assert!(!cx.mm().is_locked_at(a));
            assert_eq!(cx.mm().locked_bytes(), 0);
        });
    }

    #[test]
    fn process_mrelease_samples_rss_for_all_mm_sharers() {
        use crate::fd::{FileKind, OpenFile, Pidfd, oflags};
        use crate::process::ExitStatus;
        use std::rc::Rc;

        crate::syscall::fs::tests::with_guest(0, |cx, _, _| {
            let (p1, _, _cpu1) = crate::pseudo::tests::add_task(cx.k(), 30, 0, true, b"");
            let (p2, _, _cpu2) = crate::pseudo::tests::add_task(cx.k(), 31, 0, true, b"");

            let g1 = cx.kr().groups[&p1.pid].clone();
            let g2 = cx.kr().groups[&p2.pid].clone();
            let shared_mm = cx.kr().tasks[&p1.pid].res.borrow().mm.clone();
            // Share one Mm across both thread groups (as with CLONE_VM).
            cx.kr().tasks[&p2.pid].res.borrow_mut().mm = shared_mm.clone();

            let base = shared_mm
                .borrow_mut()
                .mmap(0, 16 * PAGE_SIZE, RW, ANON, None)
                .unwrap();
            shared_mm
                .borrow_mut()
                .write_kernel(base, &vec![0x5au8; 16 * PAGE_SIZE as usize])
                .unwrap();

            g1.borrow_mut().maxrss_kb = 0;
            g2.borrow_mut().maxrss_kb = 0;
            g1.borrow_mut().exiting = Some(ExitStatus::Exited(0));
            g2.borrow_mut().exiting = Some(ExitStatus::Exited(0));

            let pidfd = OpenFile::new(
                FileKind::Pidfd(Pidfd::process(p1.pid, Rc::downgrade(&g1), None)),
                oflags::O_RDWR,
            );
            let fd = cx.fds_mut().install(pidfd, false, 0..64).unwrap();

            assert_eq!(process_mrelease(cx, fd, 0), Ok(0));
            assert!(g1.borrow().maxrss_kb >= 64);
            assert!(g2.borrow().maxrss_kb >= 64);
            assert_eq!(g1.borrow().maxrss_kb, g2.borrow().maxrss_kb);
        });
    }

    #[test]
    fn glibc_aligned_library_reserve_places_in_canonical_slot() {
        use crate::fd::oflags;
        use crate::mm::{CANONICAL_LIB_END, CANONICAL_LIB_START, LEAF_SPAN};
        use std::io::Write;

        const AT_FDCWD: i32 = -100;
        const ALIGN_64K: u64 = 0x1_0000;
        const GLIBC_RESERVE_FLAGS: u32 =
            flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_DENYWRITE;
        const GLIBC_OVERLAY_FLAGS: u32 =
            flags::MAP_PRIVATE | flags::MAP_FIXED | flags::MAP_DENYWRITE;

        let (so_bytes, so_span) =
            crate::mm::tests::make_test_so_aligned(Some(&[0x55; 20]), true, true, ALIGN_64K);
        // Simulate glibc passing an unaligned raw maplength (`allocend`) + p_align.
        let raw_reserve_len = (so_span - 0x200) + ALIGN_64K;

        let open_store_so = |cx: &mut Cx<'_>, scratch: u64, name: &[u8], open_flags: u32| {
            let (_, mut f) = cx
                .vfs()
                .unwrap()
                .store()
                .create_file(crate::vfs::store::ROOT, name, 0o755, 0, 0)
                .unwrap();
            f.write_all(&so_bytes).unwrap();
            let mut path = Vec::with_capacity(name.len() + 2);
            path.push(b'/');
            path.extend_from_slice(name);
            path.push(0);
            cx.mm_mut().write_kernel(scratch, &path).unwrap();
            crate::syscall::fs::openat(cx, AT_FDCWD, scratch, open_flags, 0).unwrap() as i32
        };

        let run_load = |extra_anon_mmaps: usize, close_before_reserve: bool| {
            let mut result = 0u64;
            crate::syscall::fs::tests::with_guest(0, |cx, scratch, _| {
                for _ in 0..extra_anon_mmaps {
                    mmap(cx, 0, LEAF_SPAN, RW, ANON, -1, 0).unwrap();
                }
                let fd = open_store_so(
                    cx,
                    scratch,
                    b"libglibc.so",
                    oflags::O_RDONLY | oflags::O_CLOEXEC,
                );
                // Intervening anonymous RW allocation (as glibc ld.so's internal malloc does
                // between openat/fstat and _dl_map_segments) must not disturb the hint.
                mmap(cx, 0, 2 * PAGE_SIZE, RW, ANON, -1, 0).unwrap();
                if close_before_reserve {
                    crate::syscall::fs::close(cx, fd).unwrap();
                }
                let base = mmap(cx, 0, raw_reserve_len, 0, GLIBC_RESERVE_FLAGS, -1, 0).unwrap();
                if !close_before_reserve {
                    assert_eq!(base % LEAF_SPAN, 0);
                    let mapped = mmap(
                        cx,
                        base,
                        so_span - 0x200,
                        prot::READ,
                        GLIBC_OVERLAY_FLAGS,
                        fd,
                        0,
                    )
                    .unwrap();
                    assert_eq!(mapped, base);
                    crate::syscall::fs::close(cx, fd).unwrap();
                }
                result = base;
            });
            result
        };

        let base_a = run_load(0, false);
        let base_b = run_load(5, false);
        assert_eq!(base_a, base_b);
        assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&base_a));
        assert_eq!(base_a % LEAF_SPAN, 0);

        // Closing the library fd before the reservation must NOT hit the canonical window.
        assert!(run_load(0, true) >= CANONICAL_LIB_END);

        // A second reservation without a fresh openat must NOT reuse the consumed hint.
        crate::syscall::fs::tests::with_guest(0, |cx, scratch, _| {
            let fd = open_store_so(cx, scratch, b"libonce.so", oflags::O_RDONLY);
            let first = mmap(cx, 0, raw_reserve_len, 0, GLIBC_RESERVE_FLAGS, -1, 0).unwrap();
            let second = mmap(cx, 0, raw_reserve_len, 0, GLIBC_RESERVE_FLAGS, -1, 0).unwrap();
            assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&first));
            assert!(second >= CANONICAL_LIB_END);
            crate::syscall::fs::close(cx, fd).unwrap();
        });
    }
}
