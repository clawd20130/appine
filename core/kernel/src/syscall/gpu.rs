//! The arm64 DRM render-node ABI used by Mesa Venus. No guest pointer crosses the host interface.
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use super::{SysResult, get, put};
use crate::cell::RefCell;
use crate::errno::Errno;
use crate::fd::{FileKind, OpenFile, oflags};
use crate::gpu::{Context, Mapping, Renderer};
use crate::kernel::Cx;
use crate::uaccess::UserSlice;

const DRM_VERSION: u32 = 0xc0406400;
const DRM_GET_CAP: u32 = 0xc010640c;
const DRM_GEM_CLOSE: u32 = 0x40086409;
const VIRTGPU_GETPARAM: u32 = 0xc0106443;
const VIRTGPU_GET_CAPS: u32 = 0xc0186449;
const VIRTGPU_CONTEXT_INIT: u32 = 0xc010644b;
const VIRTGPU_RESOURCE_CREATE_BLOB: u32 = 0xc030644a;
const VIRTGPU_MAP: u32 = 0xc0106441;
const VIRTGPU_RESOURCE_INFO: u32 = 0xc0106445;
const VIRTGPU_EXECBUFFER: u32 = 0xc0406442;

/// The commands above. As in Linux's `drm_ioctl`, a command is found by its type and number
/// alone, and its argument is copied by the caller's size ([`Arg`]). uapi structs grow at the
/// end, so a guest built with newer headers passes a larger struct (Mesa 26.2's
/// RESOURCE_CREATE_BLOB has the blob_hints and pad2 of Linux 7.2), and an older one a smaller
/// struct (EXECBUFFER before Linux 6.6's syncobjs).
const COMMANDS: [u32; 10] = [
    DRM_VERSION,
    DRM_GET_CAP,
    DRM_GEM_CLOSE,
    VIRTGPU_GETPARAM,
    VIRTGPU_GET_CAPS,
    VIRTGPU_CONTEXT_INIT,
    VIRTGPU_RESOURCE_CREATE_BLOB,
    VIRTGPU_MAP,
    VIRTGPU_RESOURCE_INFO,
    VIRTGPU_EXECBUFFER,
];
/// `_IOC_DIR` and `_IOC_SIZE`; the rest of a command is its type and number.
const IOC_DIR_SIZE_MASK: u32 = 0xc000_0000 | 0x3fff_0000;
/// `_IOC_WRITE`: the argument is copied in.
const IOC_IN: u32 = 1 << 30;
/// `_IOC_READ`: the argument is copied back out.
const IOC_OUT: u32 = 2 << 30;

const VENUS: u32 = 4;
const MAX_COMMAND: usize = 1 << 20;

pub(crate) struct RenderFile {
    renderer: Arc<dyn Renderer>,
    context: RefCell<Option<Arc<dyn Context>>>,
    initializing: Cell<bool>,
    rings: Cell<u32>,
    next: Cell<u32>,
    buffers: RefCell<BTreeMap<u32, Arc<dyn Mapping>>>,
}

pub(super) fn open(cx: &Cx<'_>) -> Result<Rc<RenderFile>, Errno> {
    Ok(Rc::new(RenderFile {
        renderer: cx.kr().gpu.clone().ok_or(Errno::ENXIO)?,
        context: RefCell::new(None),
        initializing: Cell::new(false),
        rings: Cell::new(0),
        next: Cell::new(1),
        buffers: RefCell::new(BTreeMap::new()),
    }))
}

impl RenderFile {
    fn context(&self) -> Result<Arc<dyn Context>, Errno> {
        self.context.borrow().clone().ok_or(Errno::EINVAL)
    }

    pub(crate) fn mapping(&self, offset: u64, len: u64) -> Result<Arc<dyn Mapping>, Errno> {
        // Each handle has a distinct 4 GiB mmap-offset range. Blob sizes fit in a u32.
        if offset as u32 != 0 {
            return Err(Errno::EINVAL);
        }
        self.buffers
            .borrow()
            .get(&((offset >> 32) as u32))
            .filter(|b| len <= b.size() as u64)
            .cloned()
            .ok_or(Errno::EINVAL)
    }
}

fn u32_at(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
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

fn create(cx: &mut Cx<'_>, file: &RenderFile, arg: &Arg) -> SysResult {
    let mut req: [u8; 48] = arg.get(cx)?;
    let size = u64_at(&req, 16);
    let blob = u64_at(&req, 40);
    if u32_at(&req, 0) != 2
        || u32_at(&req, 4) != 1
        || size == 0
        || size > u32::MAX as u64
        || size & 4095 != 0
        || u64_at(&req, 24) != 0
        || u64_at(&req, 32) != 0
    {
        return Err(Errno::EINVAL);
    }
    let ctx = file.context()?;
    let id = file.next.get();
    file.next.set(id.checked_add(1).ok_or(Errno::ENOSPC)?);
    let mapped = cx.unlocked(|| ctx.create(id, blob, size))?;
    req[8..12].copy_from_slice(&id.to_le_bytes());
    req[12..16].copy_from_slice(&id.to_le_bytes());
    super::copy_result(cx, |cx| arg.put(cx, 0, req))?;
    file.buffers.borrow_mut().insert(id, mapped);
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
    let mut command = vec![0; len];
    if len != 0 {
        cx.read_user(UserSlice::new(u64_at(&req, 8), len), &mut command)?;
    }
    let mut ids = vec![0; handles * 4];
    if handles != 0 {
        cx.read_user(UserSlice::new(u64_at(&req, 16), ids.len()), &mut ids)?;
    }
    let buffers = ids
        .chunks_exact(4)
        .map(|id| {
            file.buffers
                .borrow()
                .get(&u32_at(id, 0))
                .cloned()
                .ok_or(Errno::ENOENT)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ctx = file.context()?;
    let fence = cx.unlocked(|| ctx.submit(ring, &command, flags & 2 != 0, buffers))?;
    if let Some(fence) = fence {
        let f = OpenFile::new(FileKind::GpuFence(fence), oflags::O_RDONLY);
        let fd = cx.install_fd(f, true)?;
        if let Err(e) = super::copy_result(cx, |cx| arg.put(cx, 28, fd.to_le_bytes())) {
            cx.fds_mut().close(fd)?;
            return Err(e);
        }
    }
    Ok(0)
}

pub(super) fn ioctl(cx: &mut Cx<'_>, file: &RenderFile, request: u32, arg: u64) -> SysResult {
    let cmd = COMMANDS
        .into_iter()
        .find(|c| c & !IOC_DIR_SIZE_MASK == request & !IOC_DIR_SIZE_MASK)
        .unwrap_or(request);
    let arg = Arg::new(arg, request, cmd);
    match cmd {
        DRM_VERSION => version(cx, &arg),
        // DRM_IOCTL_GET_CAP: PRIME import/export and kernel syncobjs are unavailable.
        DRM_GET_CAP => {
            let req: [u8; 16] = arg.get(cx)?;
            match u64_at(&req, 0) {
                5 | 0x13 | 0x14 => arg.put(cx, 8, 0u64.to_le_bytes())?,
                _ => return Err(Errno::EINVAL),
            }
            Ok(0)
        }
        VIRTGPU_GETPARAM => {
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
        VIRTGPU_GET_CAPS => {
            let req: [u8; 24] = arg.get(cx)?;
            if u32_at(&req, 0) != VENUS || u32_at(&req, 4) != 0 {
                return Err(Errno::EINVAL);
            }
            let caps = file.renderer.capset();
            let len = caps.len().min(u32_at(&req, 16) as usize);
            cx.write_user(UserSlice::new(u64_at(&req, 8), len), &caps[..len])?;
            Ok(0)
        }
        VIRTGPU_CONTEXT_INIT => init(cx, file, &arg),
        VIRTGPU_RESOURCE_CREATE_BLOB => create(cx, file, &arg),
        VIRTGPU_MAP | VIRTGPU_RESOURCE_INFO => {
            let mut req: [u8; 16] = arg.get(cx)?;
            let id = u32_at(&req, if cmd == VIRTGPU_MAP { 8 } else { 0 });
            let buffers = file.buffers.borrow();
            let mapping = buffers.get(&id).ok_or(Errno::ENOENT)?;
            if cmd == VIRTGPU_MAP {
                req[..8].copy_from_slice(&((id as u64) << 32).to_le_bytes());
            } else {
                req[4..8].copy_from_slice(&id.to_le_bytes());
                req[8..12].copy_from_slice(&(mapping.size() as u32).to_le_bytes());
                req[12..].copy_from_slice(&2u32.to_le_bytes());
            }
            drop(buffers);
            arg.put(cx, 0, req)?;
            Ok(0)
        }
        VIRTGPU_EXECBUFFER => submit(cx, file, &arg),
        DRM_GEM_CLOSE => {
            let req: [u8; 8] = arg.get(cx)?;
            let id = u32_at(&req, 0);
            file.buffers.borrow_mut().remove(&id).ok_or(Errno::ENOENT)?;
            Ok(0)
        }
        _ => {
            crate::stub::ioctl(cx, request, "virtio_gpu");
            Err(Errno::ENOTTY)
        }
    }
}
