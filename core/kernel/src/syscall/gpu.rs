//! The arm64 DRM render-node ABI used by Mesa Venus, and the guest dma-bufs and sync files it
//! hands out when the renderer's dma-buf switch is on. No guest pointer crosses the host
//! interface.
use std::cell::Cell;
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::rc::Rc;
use std::sync::Arc;

use appine_engine::PAGE_SIZE;

use super::{SysResult, get, put};
use crate::cell::RefCell;
use crate::dmabuf::{DmaBuf, NAME_LEN, SYNC_RW, host_errno, poll_fence};
use crate::errno::Errno;
use crate::fd::{FileKind, OpenFile, oflags};
use crate::gpu::{BLOB_MAPPABLE, BLOB_SHAREABLE, Context, Mapping, Renderer, Resource};
use crate::kernel::Cx;
use crate::uaccess::UserSlice;

const DRM_VERSION: u32 = 0xc0406400;
const DRM_GET_CAP: u32 = 0xc010640c;
const DRM_GEM_CLOSE: u32 = 0x40086409;
const DRM_PRIME_HANDLE_TO_FD: u32 = 0xc00c642d;
const DRM_PRIME_FD_TO_HANDLE: u32 = 0xc00c642e;
const VIRTGPU_GETPARAM: u32 = 0xc0106443;
const VIRTGPU_GET_CAPS: u32 = 0xc0186449;
const VIRTGPU_CONTEXT_INIT: u32 = 0xc010644b;
const VIRTGPU_RESOURCE_CREATE_BLOB: u32 = 0xc030644a;
const VIRTGPU_MAP: u32 = 0xc0106441;
const VIRTGPU_RESOURCE_INFO: u32 = 0xc0106445;
const VIRTGPU_EXECBUFFER: u32 = 0xc0406442;

/// `_IOC_DIR` and `_IOC_SIZE`; the rest of a command is its type and number.
const IOC_DIR_SIZE_MASK: u32 = 0xc000_0000 | 0x3fff_0000;
/// `_IOC_WRITE`: the argument is copied in.
const IOC_IN: u32 = 1 << 30;
/// `_IOC_READ`: the argument is copied back out.
const IOC_OUT: u32 = 2 << 30;

/// Type and number of an ioctl command, ignoring `_IOC_DIR` and `_IOC_SIZE`. As in Linux's
/// `drm_ioctl`, render-node commands match on this key alone and copy arguments by the caller's
/// size ([`Arg`]), so newer uapi structs (such as Mesa 26.2's 56-byte RESOURCE_CREATE_BLOB) and
/// older ones (such as the 40-byte EXECBUFFER before Linux 6.6's syncobjs) share the same arm.
const fn ioc_key(cmd: u32) -> u32 {
    cmd & !IOC_DIR_SIZE_MASK
}

/// DRM_CAP_PRIME's DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT.
const PRIME_IMPORT_EXPORT: u64 = 3;

const DMA_BUF_IOCTL_SYNC: u32 = 0x40086200;
const DMA_BUF_SET_NAME_A: u32 = 0x40046201;
const DMA_BUF_SET_NAME_B: u32 = 0x40086201;
const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u32 = 0xc0086202;
const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u32 = 0x40086203;
const DMA_BUF_SYNC_END: u64 = 4;
/// `SYNC_IOC_FILE_INFO`: libsync's `sync_valid_fd`, which Mesa's Venus calls on every sync file
/// it imports.
pub(super) const SYNC_IOC_FILE_INFO: u32 = 0xc0383e04;

const VENUS: u32 = 4;
const MAX_COMMAND: usize = 1 << 20;
/// Stack buffer size for small command streams (matches `GPU_INLINE_CMD` in `transport.h`).
pub(super) const STACK_CMD_LEN: usize = 512;
/// Stack buffer capacity for small GEM handle lists (16 u32 handles = 64 bytes).
pub(super) const STACK_HANDLES: usize = 16;

/// A GEM handle: one context's resource for a blob it created or a dma-buf it imported.
struct Gem {
    resource: Arc<dyn Resource>,
    mapping: Option<Arc<dyn Mapping>>,
    size: u64,
    /// Present if the blob is shareable or imported.
    dmabuf: Option<Arc<DmaBuf>>,
}

pub(crate) struct RenderFile {
    renderer: Arc<dyn Renderer>,
    /// The renderer's dma-buf switch: PRIME, shareable blobs and sync files.
    dmabuf: bool,
    context: RefCell<Option<Arc<dyn Context>>>,
    initializing: Cell<bool>,
    rings: Cell<u32>,
    next: Cell<u32>,
    gems: RefCell<BTreeMap<u32, Gem>>,
    /// The handle of each dma-buf (by inode) with a GEM here: importing it again gives the same
    /// handle, which Mesa's `virtgpu_bo_create_from_dma_buf` relies on.
    handles: RefCell<BTreeMap<u64, u32>>,
}

pub(super) fn open(cx: &Cx<'_>) -> Result<Rc<RenderFile>, Errno> {
    let renderer = cx.kr().gpu.clone().ok_or(Errno::ENXIO)?;
    Ok(Rc::new(RenderFile {
        dmabuf: renderer.dmabuf(),
        renderer,
        context: RefCell::new(None),
        initializing: Cell::new(false),
        rings: Cell::new(0),
        next: Cell::new(1),
        gems: RefCell::new(BTreeMap::new()),
        handles: RefCell::new(BTreeMap::new()),
    }))
}

impl RenderFile {
    fn context(&self) -> Result<Arc<dyn Context>, Errno> {
        self.context.borrow().clone().ok_or(Errno::EINVAL)
    }

    fn next_id(&self) -> Result<u32, Errno> {
        let id = self.next.get();
        self.next.set(id.checked_add(1).ok_or(Errno::ENOSPC)?);
        Ok(id)
    }

    #[cfg(test)]
    pub(super) fn set_next_id(&self, next: u32) {
        self.next.set(next);
    }

    pub(crate) fn mapping(&self, offset: u64, len: u64) -> Result<Arc<dyn Mapping>, Errno> {
        // Each handle has a distinct 4 GiB mmap-offset range. Blob sizes fit in a u32.
        if offset as u32 != 0 {
            return Err(Errno::EINVAL);
        }
        let aligned = len
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::EINVAL)?;
        self.gems
            .borrow()
            .get(&((offset >> 32) as u32))
            .and_then(|gem| {
                let m = gem.mapping.as_ref()?;
                (aligned <= gem.size && aligned <= m.size() as u64).then(|| m.clone())
            })
            .ok_or(Errno::EINVAL)
    }
}

fn u32_at(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap())
}
fn i32_at(bytes: &[u8], i: usize) -> i32 {
    i32::from_le_bytes(bytes[i..i + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
}

/// Reserves an fd slot, writes it back to user space via `write_fd` (unreserving on fault so no
/// fd slot or `kind` resource leaks), and installs the new open file description.
fn install_fd(
    cx: &mut Cx<'_>,
    kind: FileKind,
    flags: u32,
    cloexec: bool,
    mut write_fd: impl FnMut(&Cx<'_>, i32) -> Result<(), Errno>,
) -> Result<(), Errno> {
    // Ensure the user FD write lands synchronously before filling the FD table.
    cx.invalidate_native_inline_io()?;
    let fd = cx.reserve_fd()?;
    if let Err(e) = super::copy_result(cx, |cx| write_fd(cx, fd)) {
        cx.fds_mut().unreserve(fd);
        return Err(e);
    }
    let f = OpenFile::new(kind, flags);
    cx.record_opener(&f);
    cx.fds_mut().fill(fd, f, cloexec);
    Ok(())
}

/// A command's argument as `drm_ioctl` hands it to the driver: the caller's struct up to the size
/// in the caller's command, zero past that, and written back only up to that size. Nothing is
/// copied in, or out, unless both the caller's command and this kernel's have that direction.
/// The caller's bytes past this kernel's struct are not touched, where `drm_ioctl` copies them in
/// and back out unchanged (and fails if it cannot).
struct Arg {
    addr: u64,
    copy_in: usize,
    copy_out: usize,
}

impl Arg {
    fn new(addr: u64, request: u32, cmd: u32) -> Self {
        let size = (request >> 16 & 0x3fff) as usize;
        let copied = |dir: u32| if request & cmd & dir != 0 { size } else { 0 };
        Arg {
            addr,
            copy_in: copied(IOC_IN),
            copy_out: copied(IOC_OUT),
        }
    }

    fn get<const N: usize>(&self, cx: &Cx<'_>) -> Result<[u8; N], Errno> {
        let mut b = [0u8; N];
        let n = N.min(self.copy_in);
        cx.read_user(UserSlice::new(self.addr, n), &mut b[..n])?;
        Ok(b)
    }

    /// Writes `bytes` at `offset` in the struct, cut at the end of the caller's.
    fn put<const N: usize>(&self, cx: &Cx<'_>, offset: usize, bytes: [u8; N]) -> Result<(), Errno> {
        let n = N.min(self.copy_out.saturating_sub(offset));
        if n == 0 {
            return Ok(());
        }
        let addr = self.addr.checked_add(offset as u64).ok_or(Errno::EFAULT)?;
        cx.write_user(UserSlice::new(addr, n), &bytes[..n])
    }
}

fn version(cx: &Cx<'_>, arg: &Arg) -> SysResult {
    let mut v: [u8; 64] = arg.get(cx)?;
    v[..12].fill(0);
    v[4..8].copy_from_slice(&1u32.to_le_bytes());
    for (i, text) in [(16, &b"virtio_gpu"[..]), (32, b"0"), (48, b"Virtio GPU")] {
        let len = u64_at(&v, i).min(text.len() as u64) as usize;
        let dest = u64_at(&v, i + 8);
        if dest != 0 && len != 0 {
            cx.write_user(UserSlice::new(dest, len), &text[..len])?;
        }
        v[i..i + 8].copy_from_slice(&(text.len() as u64).to_le_bytes());
    }
    arg.put(cx, 0, v)?;
    Ok(0)
}

fn init(cx: &mut Cx<'_>, file: &RenderFile, arg: &Arg) -> SysResult {
    if file.initializing.get() || file.context.borrow().is_some() {
        return Err(Errno::EBUSY);
    }
    let req: [u8; 16] = arg.get(cx)?;
    let count = u32_at(&req, 0);
    if count > 3 || u32_at(&req, 4) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut capset = false;
    let mut rings = 1;
    let mut seen = 0;
    for i in 0..count {
        let ptr = u64_at(&req, 8)
            .checked_add(16 * i as u64)
            .ok_or(Errno::EFAULT)?;
        let param: [u8; 16] = get(cx, ptr)?;
        let (key, val) = (u64_at(&param, 0), u64_at(&param, 8));
        match (key, val) {
            (1, 4) => capset = true,
            (2, 1..=64) => rings = val as u32,
            (3, 0) => (),
            _ => return Err(Errno::EINVAL),
        }
        if seen & (1 << key) != 0 {
            return Err(Errno::EINVAL);
        }
        seen |= 1 << key;
    }
    if !capset {
        return Err(Errno::EINVAL);
    }
    let renderer = file.renderer.clone();
    file.initializing.set(true);
    let result = cx.unlocked(move || renderer.open());
    file.initializing.set(false);
    *file.context.borrow_mut() = Some(result?);
    file.rings.set(rings);
    Ok(0)
}

fn read_user_small<'a, const N: usize>(
    cx: &Cx<'_>,
    addr: u64,
    len: usize,
    stack: &'a mut [u8; N],
    heap: &'a mut Vec<u8>,
) -> Result<&'a [u8], Errno> {
    let dst: &mut [u8] = if len <= N {
        &mut stack[..len]
    } else {
        heap.resize(len, 0);
        heap.as_mut_slice()
    };
    if len != 0 {
        cx.read_user(UserSlice::new(addr, len), dst)?;
    }
    Ok(dst)
}

fn create(cx: &mut Cx<'_>, file: &RenderFile, arg: &Arg) -> SysResult {
    let mut req: [u8; 48] = arg.get(cx)?;
    let flags = u32_at(&req, 4);
    // Whole pages, as Linux's virtio_gpu_vram_create rounds the size: the host blob,
    // RESOURCE_INFO, dma-bufs and mmap see the rounded size, and the caller's struct keeps
    // its own.
    let size = u64_at(&req, 16)
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Errno::EINVAL)?;
    let len = u32_at(&req, 28) as usize;
    let blob = u64_at(&req, 40);
    // MAPPABLE alone unless the dma-buf switch is on; CROSS_DEVICE never.
    let allowed = if file.dmabuf {
        BLOB_MAPPABLE | BLOB_SHAREABLE
    } else {
        BLOB_MAPPABLE
    };
    if u32_at(&req, 0) != 2
        || flags == 0
        || flags & !allowed != 0
        || size == 0
        || size > u32::MAX as u64
        || u32_at(&req, 24) != 0
        || len > MAX_COMMAND
        || !len.is_multiple_of(4)
    {
        return Err(Errno::EINVAL);
    }
    let ctx = file.context()?;
    // Fail early if handle space is exhausted, before submitting any embedded command.
    file.next.get().checked_add(1).ok_or(Errno::ENOSPC)?;
    // Linux's virtio_gpu_resource_create_blob_ioctl submits the command to the context ahead of
    // the create, without a fence or buffers. Venus puts there the wait for the ring that
    // allocates the blob's memory.
    if len != 0 {
        let mut stack_cmd = [0u8; STACK_CMD_LEN];
        let mut heap_cmd = Vec::new();
        let command = read_user_small(cx, u64_at(&req, 32), len, &mut stack_cmd, &mut heap_cmd)?;
        cx.unlocked(|| ctx.submit(0, command, false, Vec::new()))?;
    }
    let id = file.next_id()?;
    let made = cx.unlocked(|| ctx.create(id, blob, size, flags))?;
    // Dropping `made` on an error releases the resource.
    let mapping = match made.mapping {
        Some(m) if flags & BLOB_MAPPABLE != 0 => Some(m),
        None if flags & BLOB_MAPPABLE == 0 => None,
        _ => return Err(Errno::EIO),
    };
    let dmabuf = match made.shared {
        Some(b) if flags & BLOB_SHAREABLE != 0 => Some(DmaBuf::new(b)),
        None if flags & BLOB_SHAREABLE == 0 => None,
        _ => return Err(Errno::EIO),
    };
    req[8..12].copy_from_slice(&id.to_le_bytes());
    req[12..16].copy_from_slice(&id.to_le_bytes());
    cx.invalidate_native_inline_io()?;
    super::copy_result(cx, |cx| arg.put(cx, 0, req))?;
    if let Some(d) = &dmabuf {
        file.handles.borrow_mut().insert(d.ino(), id);
    }
    let gem = Gem {
        resource: made.resource,
        mapping,
        size,
        dmabuf,
    };
    file.gems.borrow_mut().insert(id, gem);
    Ok(0)
}

fn submit(cx: &mut Cx<'_>, file: &RenderFile, arg: &Arg) -> SysResult {
    let req: [u8; 64] = arg.get(cx)?;
    let flags = u32_at(&req, 0);
    let len = u32_at(&req, 4) as usize;
    let handles = u32_at(&req, 24) as usize;
    let ring = if flags & 4 != 0 { u32_at(&req, 32) } else { 0 };
    if flags & !6 != 0
        || ring >= file.rings.get()
        || len > MAX_COMMAND
        || !len.is_multiple_of(4)
        || handles > 16384
        || u64_at(&req, 40) != 0
    {
        return Err(Errno::EINVAL);
    }
    let mut stack_cmd = [0u8; STACK_CMD_LEN];
    let mut heap_cmd = Vec::new();
    let command = read_user_small(cx, u64_at(&req, 8), len, &mut stack_cmd, &mut heap_cmd)?;
    let mut stack_ids = [0u8; STACK_HANDLES * 4];
    let mut heap_ids = Vec::new();
    let ids = read_user_small(
        cx,
        u64_at(&req, 16),
        handles * 4,
        &mut stack_ids,
        &mut heap_ids,
    )?;
    let buffers = if handles == 0 {
        Vec::new()
    } else {
        let gems = file.gems.borrow();
        let mut buffers = Vec::with_capacity(handles);
        for id in ids.chunks_exact(4) {
            let gem = gems.get(&u32_at(id, 0)).ok_or(Errno::ENOENT)?;
            buffers.push(gem.resource.clone());
        }
        buffers
    };
    let ctx = file.context()?;
    let fence = cx.unlocked(|| ctx.submit(ring, command, flags & 2 != 0, buffers))?;
    if let Some(fence) = fence {
        install_fd(
            cx,
            FileKind::GpuFence(fence),
            oflags::O_RDONLY,
            true,
            |cx, fd| arg.put(cx, 28, fd.to_le_bytes()),
        )?;
    }
    Ok(0)
}

/// DRM_IOCTL_PRIME_HANDLE_TO_FD: a new open file description of the handle's dma-buf.
fn export(cx: &mut Cx<'_>, file: &RenderFile, arg: &Arg) -> SysResult {
    let mut req: [u8; 12] = arg.get(cx)?;
    let flags = u32_at(&req, 4);
    if flags & !(oflags::O_CLOEXEC | oflags::O_RDWR) != 0 {
        return Err(Errno::EINVAL);
    }
    let dmabuf = {
        let gems = file.gems.borrow();
        let gem = gems.get(&u32_at(&req, 0)).ok_or(Errno::ENOENT)?;
        gem.dmabuf.clone().ok_or(Errno::EINVAL)?
    };
    install_fd(
        cx,
        FileKind::DmaBuf(dmabuf),
        flags & oflags::O_RDWR,
        flags & oflags::O_CLOEXEC != 0,
        |cx, fd| {
            req[8..12].copy_from_slice(&fd.to_le_bytes());
            arg.put(cx, 0, req)
        },
    )?;
    Ok(0)
}

/// DRM_IOCTL_PRIME_FD_TO_HANDLE: the file's handle for a dma-buf, imported into its context
/// the first time.
fn import(cx: &mut Cx<'_>, file: &RenderFile, arg: &Arg) -> SysResult {
    let mut req: [u8; 12] = arg.get(cx)?;
    let write_handle = |cx: &mut Cx<'_>, req: &mut [u8; 12], handle: u32| {
        cx.invalidate_native_inline_io()?;
        req[..4].copy_from_slice(&handle.to_le_bytes());
        super::copy_result(cx, |cx| arg.put(cx, 0, *req))
    };
    let dmabuf = {
        let f = cx.fds().get(i32_at(&req, 8))?;
        let f = f.borrow();
        match &f.kind {
            _ if f.flags & oflags::O_PATH != 0 => return Err(Errno::EBADF),
            FileKind::DmaBuf(d) => d.clone(),
            _ => return Err(Errno::EINVAL),
        }
    };
    if let Some(handle) = file.handles.borrow().get(&dmabuf.ino()).copied() {
        write_handle(cx, &mut req, handle)?;
        return Ok(0);
    }
    let ctx = file.context()?;
    let id = file.next_id()?;
    let buffer = dmabuf.buffer().clone();
    let pending = cx.unlocked(|| ctx.import(id, &buffer))?;
    // Write the handle before publishing it in `handles`/`gems`, so an EFAULT drops `pending`
    // without leaking a GEM handle or host resource. Re-check after `copy_result`, which may
    // drop the BKL on a FUSE page fault while another thread imports the same dma-buf.
    loop {
        if let Some(handle) = file.handles.borrow().get(&dmabuf.ino()).copied() {
            drop(pending);
            write_handle(cx, &mut req, handle)?;
            return Ok(0);
        }
        write_handle(cx, &mut req, id)?;
        if file.handles.borrow().contains_key(&dmabuf.ino()) {
            continue;
        }
        file.handles.borrow_mut().insert(dmabuf.ino(), id);
        let gem = Gem {
            resource: pending,
            mapping: buffer.mapping(),
            size: dmabuf.size(),
            dmabuf: Some(dmabuf),
        };
        file.gems.borrow_mut().insert(id, gem);
        return Ok(0);
    }
}

pub(super) fn ioctl(cx: &mut Cx<'_>, file: &RenderFile, request: u32, arg: u64) -> SysResult {
    let arg = |cmd| Arg::new(arg, request, cmd);
    match ioc_key(request) {
        k if k == ioc_key(DRM_VERSION) => version(cx, &arg(DRM_VERSION)),
        // DRM_IOCTL_GET_CAP: PRIME only with the dma-buf switch; kernel syncobjs never.
        k if k == ioc_key(DRM_GET_CAP) => {
            let arg = arg(DRM_GET_CAP);
            let req: [u8; 16] = arg.get(cx)?;
            let value = match u64_at(&req, 0) {
                5 if file.dmabuf => PRIME_IMPORT_EXPORT,
                5 | 0x13 | 0x14 => 0,
                _ => return Err(Errno::EINVAL),
            };
            arg.put(cx, 8, value.to_le_bytes())?;
            Ok(0)
        }
        k if k == ioc_key(VIRTGPU_GETPARAM) => {
            let arg = arg(VIRTGPU_GETPARAM);
            let req: [u8; 16] = arg.get(cx)?;
            let value: u32 = match u64_at(&req, 0) {
                1..=4 | 6 => 1,
                5 | 8 | 9 => 0,
                7 => 1 << VENUS,
                _ => return Err(Errno::EINVAL),
            };
            put(cx, u64_at(&req, 8), value.to_le_bytes())?;
            Ok(0)
        }
        k if k == ioc_key(VIRTGPU_GET_CAPS) => {
            let arg = arg(VIRTGPU_GET_CAPS);
            let req: [u8; 24] = arg.get(cx)?;
            if u32_at(&req, 0) != VENUS || u32_at(&req, 4) != 0 {
                return Err(Errno::EINVAL);
            }
            let caps = file.renderer.capset();
            let len = caps.len().min(u32_at(&req, 16) as usize);
            cx.write_user(UserSlice::new(u64_at(&req, 8), len), &caps[..len])?;
            Ok(0)
        }
        k if k == ioc_key(VIRTGPU_CONTEXT_INIT) => init(cx, file, &arg(VIRTGPU_CONTEXT_INIT)),
        k if k == ioc_key(VIRTGPU_RESOURCE_CREATE_BLOB) => {
            create(cx, file, &arg(VIRTGPU_RESOURCE_CREATE_BLOB))
        }
        k if k == ioc_key(VIRTGPU_MAP) => {
            let arg = arg(VIRTGPU_MAP);
            let mut req: [u8; 16] = arg.get(cx)?;
            let id = u32_at(&req, 8);
            let mappable = file
                .gems
                .borrow()
                .get(&id)
                .ok_or(Errno::ENOENT)?
                .mapping
                .is_some();
            if !mappable {
                return Err(Errno::EINVAL);
            }
            req[..8].copy_from_slice(&((id as u64) << 32).to_le_bytes());
            arg.put(cx, 0, req)?;
            Ok(0)
        }
        k if k == ioc_key(VIRTGPU_RESOURCE_INFO) => {
            let arg = arg(VIRTGPU_RESOURCE_INFO);
            let mut req: [u8; 16] = arg.get(cx)?;
            let id = u32_at(&req, 0);
            let size = file.gems.borrow().get(&id).ok_or(Errno::ENOENT)?.size;
            req[4..8].copy_from_slice(&id.to_le_bytes());
            req[8..12].copy_from_slice(&(size as u32).to_le_bytes());
            req[12..].copy_from_slice(&2u32.to_le_bytes());
            arg.put(cx, 0, req)?;
            Ok(0)
        }
        k if k == ioc_key(VIRTGPU_EXECBUFFER) => submit(cx, file, &arg(VIRTGPU_EXECBUFFER)),
        // The resource is released once no EXECBUFFER in flight or mmap holds it; a dma-buf
        // keeps the host buffer.
        k if k == ioc_key(DRM_GEM_CLOSE) => {
            let arg = arg(DRM_GEM_CLOSE);
            let req: [u8; 8] = arg.get(cx)?;
            let id = u32_at(&req, 0);
            let gem = file.gems.borrow_mut().remove(&id).ok_or(Errno::ENOENT)?;
            if let Some(d) = &gem.dmabuf {
                file.handles.borrow_mut().remove(&d.ino());
            }
            Ok(0)
        }
        k if k == ioc_key(DRM_PRIME_HANDLE_TO_FD) && file.dmabuf => {
            export(cx, file, &arg(DRM_PRIME_HANDLE_TO_FD))
        }
        k if k == ioc_key(DRM_PRIME_FD_TO_HANDLE) && file.dmabuf => {
            import(cx, file, &arg(DRM_PRIME_FD_TO_HANDLE))
        }
        _ => {
            crate::stub::ioctl(cx, request, "virtio_gpu");
            Err(Errno::ENOTTY)
        }
    }
}

/// The ioctls of a guest dma-buf file (`dma_buf_ioctl`).
pub(super) fn dmabuf_ioctl(cx: &mut Cx<'_>, dmabuf: &DmaBuf, cmd: u32, arg: u64) -> SysResult {
    match cmd {
        // The mappings are coherent (mapper.c maps only host-coherent memory types).
        DMA_BUF_IOCTL_SYNC => {
            let flags = u64::from_le_bytes(get(cx, arg)?);
            let rw = flags & u64::from(SYNC_RW);
            if flags & !(u64::from(SYNC_RW) | DMA_BUF_SYNC_END) != 0 || rw == 0 {
                return Err(Errno::EINVAL);
            }
            Ok(0)
        }
        DMA_BUF_SET_NAME_A | DMA_BUF_SET_NAME_B => {
            let name = super::copy_result(cx, |cx| cx.mm().read_cstr(arg, NAME_LEN - 1));
            dmabuf.set_name(name.map_err(|e| match e {
                Errno::ENAMETOOLONG => Errno::EINVAL,
                e => e,
            })?);
            Ok(0)
        }
        // A pending fence for the requested direction, or one already signaled.
        DMA_BUF_IOCTL_EXPORT_SYNC_FILE => {
            let mut req: [u8; 8] = get(cx, arg)?;
            let flags = u32_at(&req, 0);
            sync_flags(flags)?;
            let fence = match dmabuf.export_fence(flags)? {
                Some(fence) => fence,
                None => signaled()?,
            };
            install_fd(
                cx,
                FileKind::GpuFence(fence),
                oflags::O_RDONLY,
                true,
                |cx, fd| {
                    req[4..8].copy_from_slice(&fd.to_le_bytes());
                    put(cx, arg, req)
                },
            )?;
            Ok(0)
        }
        DMA_BUF_IOCTL_IMPORT_SYNC_FILE => {
            let req: [u8; 8] = get(cx, arg)?;
            let flags = u32_at(&req, 0);
            sync_flags(flags)?;
            let fd = i32_at(&req, 4);
            // `sync_file_get_fence`: a bad fd is no sync file either.
            let file = cx.fds().get(fd).map_err(|_| Errno::EINVAL)?;
            let fence = match &file.borrow().kind {
                FileKind::GpuFence(fence) => fence.try_clone().map_err(host_errno)?,
                _ => return Err(Errno::EINVAL),
            };
            if dmabuf.import_fence(flags, fence) {
                crate::kernel::request_wake_object(dmabuf.wake_object());
            }
            Ok(0)
        }
        _ => {
            crate::stub::ioctl(cx, cmd, "dma-buf");
            Err(Errno::ENOTTY)
        }
    }
}

/// `dma_buf_{export,import}_sync_file`'s flags: a non-empty subset of DMA_BUF_SYNC_RW.
fn sync_flags(flags: u32) -> Result<(), Errno> {
    if flags & !SYNC_RW != 0 || flags == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// A fence that has already signaled: readable, as a retired worker fence is.
fn signaled() -> Result<OwnedFd, Errno> {
    let (read, write) = appine_hal::pipe_nonblock().map_err(Errno)?;
    appine_hal::write(write.as_raw_fd(), b"1").map_err(Errno)?;
    Ok(read)
}

/// SYNC_IOC_FILE_INFO on a GPU fence, which holds one fence: `struct sync_file_info`, and
/// `struct sync_fence_info` too when the caller has room for it.
pub(crate) fn fence_info(cx: &mut Cx<'_>, fence: i32, arg: u64) -> SysResult {
    let mut info: [u8; 56] = get(cx, arg)?;
    if u32_at(&info, 36) != 0 || u32_at(&info, 44) != 0 {
        return Err(Errno::EINVAL);
    }
    let ready = poll_fence(fence)?;
    let status = i32::from(ready);
    if u32_at(&info, 40) != 0 {
        let mut one = [0u8; 80];
        one[..10].copy_from_slice(b"virtio_gpu");
        one[32..42].copy_from_slice(b"virtio_gpu");
        one[64..68].copy_from_slice(&status.to_le_bytes());
        let dest = u64_at(&info, 48);
        super::copy_result(cx, |cx| {
            cx.write_user(UserSlice::new(dest, one.len()), &one)
        })?;
    }
    info[..32].fill(0);
    info[..10].copy_from_slice(b"virtio_gpu");
    info[32..36].copy_from_slice(&status.to_le_bytes());
    info[40..44].copy_from_slice(&1u32.to_le_bytes());
    super::copy_result(cx, |cx| put(cx, arg, info))?;
    Ok(0)
}
