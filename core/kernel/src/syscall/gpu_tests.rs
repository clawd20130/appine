//! Unit tests for the render node against a fake renderer: `drm_ioctl`-style size/direction
//! dispatch, blob creation (page rounding and embedded commands), dma-buf support (shareable
//! blobs, PRIME, guest dma-bufs and their sync files), and the ABI with the dma-buf switch off.

use std::any::Any;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::{fs, get, mem, poll, put, unix};
use crate::errno::Errno;
use crate::fd::{FileKind, OpenFile, oflags};
use crate::gpu::{
    BLOB_MAPPABLE, BLOB_SHAREABLE, Blob, Context, Mapping, Renderer, Resource, SharedBuffer,
};
use crate::kernel::{Cx, Kernel, Shared};
use crate::mm::flags::{MAP_PRIVATE, MAP_SHARED};
use crate::task::Task;
use crate::uaccess::UserSlice;
use crate::vfs::store::Store;
use crate::vfs::{Vfs, dev};
use appine_engine::prot::{READ, WRITE};

const DRM_GET_CAP: u32 = 0xc010640c;
const DRM_GEM_CLOSE: u32 = 0x40086409;
const DRM_PRIME_HANDLE_TO_FD: u32 = 0xc00c642d;
const DRM_PRIME_FD_TO_HANDLE: u32 = 0xc00c642e;
const VIRTGPU_GETPARAM: u32 = 0xc0106443;
const VIRTGPU_CONTEXT_INIT: u32 = 0xc010644b;
const VIRTGPU_RESOURCE_CREATE_BLOB: u32 = 0xc030644a;
const VIRTGPU_MAP: u32 = 0xc0106441;
const VIRTGPU_RESOURCE_INFO: u32 = 0xc0106445;
/// DRM_IOCTL_VIRTGPU_WAIT, which the render node does not implement.
const VIRTGPU_WAIT: u32 = 0xc0086448;
const VIRTGPU_EXECBUFFER: u32 = 0xc0406442;
const DMA_BUF_IOCTL_SYNC: u32 = 0x40086200;
const DMA_BUF_SET_NAME_B: u32 = 0x40086201;
const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u32 = 0xc0086202;
const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u32 = 0x40086203;
const SYNC_IOC_FILE_INFO: u32 = 0xc0383e04;
const DRM_CLOEXEC: u32 = oflags::O_CLOEXEC;
const DRM_RDWR: u32 = oflags::O_RDWR;
const SEEK_SET: u32 = 0;
const SEEK_CUR: u32 = 1;
const SEEK_END: u32 = 2;
const MAX_COMMAND: u32 = 1 << 20;
const PAGE: u64 = 4096;
const SYNC_READ: u32 = 1;
const SYNC_WRITE: u32 = 2;
const SYNC_RW: u32 = SYNC_READ | SYNC_WRITE;
const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLRDNORM: i16 = 0x040;
const POLLWRNORM: i16 = 0x100;
const EPOLL_CTL_ADD: u32 = 1;
const EPOLL_CTL_MOD: u32 = 3;
const EPOLLET: u32 = 1 << 31;

/// What the fake host was asked to do, in order.
#[derive(Clone, Debug, PartialEq)]
enum Call {
    /// Resource id, blob id, size.
    Create(u32, u64, u64),
    /// Ring, command, whether a fence was asked for, number of buffers.
    Submit(u32, Vec<u8>, bool, usize),
}

/// What the fake host was asked to do, and what it still holds.
#[derive(Default)]
struct Log {
    /// The flags of each create.
    created: Mutex<Vec<u32>>,
    /// Create and submit calls in the order they reached the host.
    calls: Mutex<Vec<Call>>,
    imports: AtomicUsize,
    live_resources: AtomicUsize,
    live_buffers: AtomicUsize,
    /// Resource ids in the order they were released.
    released: Mutex<Vec<u32>>,
    /// The host refuses to share blobs (a decoder export failure).
    no_share: AtomicBool,
    /// The host fails `submit` with `EIO`.
    fail_submit: AtomicBool,
    /// Minimum host mapping size (to simulate 16 KiB host mappings larger than a 4 KiB blob).
    min_mapping_size: AtomicUsize,
}

/// Anonymous host memory standing in for a mapped AHB.
struct Memory {
    base: NonNull<u8>,
    len: usize,
}
unsafe impl Send for Memory {}
unsafe impl Sync for Memory {}
// SAFETY: page-aligned anonymous memory, unmapped only on drop.
unsafe impl Mapping for Memory {
    fn base(&self) -> NonNull<u8> {
        self.base
    }
    fn size(&self) -> usize {
        self.len
    }
}
impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: mapped by appine_hal::map_anonymous in `Memory::new`.
        unsafe { appine_hal::unmap(self.base, self.len) };
    }
}
impl Memory {
    fn new(len: usize) -> Arc<Self> {
        let base = appine_hal::map_anonymous(len, false).unwrap();
        Arc::new(Memory { base, len })
    }
}

struct FakeResource {
    id: u32,
    log: Arc<Log>,
}
impl Resource for FakeResource {}
impl Drop for FakeResource {
    fn drop(&mut self) {
        self.log.live_resources.fetch_sub(1, Ordering::SeqCst);
        self.log.released.lock().unwrap().push(self.id);
    }
}

fn resource(id: u32, log: &Arc<Log>) -> Arc<dyn Resource> {
    log.live_resources.fetch_add(1, Ordering::SeqCst);
    Arc::new(FakeResource {
        id,
        log: log.clone(),
    })
}

pub(super) struct FakeBuffer {
    size: u64,
    mapping: Option<Arc<Memory>>,
    log: Arc<Log>,
}
impl SharedBuffer for FakeBuffer {
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> Option<Arc<dyn Mapping>> {
        self.mapping.clone().map(|m| m as Arc<dyn Mapping>)
    }
}
impl Drop for FakeBuffer {
    fn drop(&mut self) {
        self.log.live_buffers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A host buffer for tests that need one without a renderer.
pub(super) fn fake_buffer(size: u64) -> Arc<dyn SharedBuffer> {
    let log = Arc::new(Log::default());
    log.live_buffers.fetch_add(1, Ordering::SeqCst);
    Arc::new(FakeBuffer {
        size,
        mapping: None,
        log,
    })
}

/// A submission not yet retired: the resources it holds and its fence's write end.
type InFlight = (Vec<Arc<dyn Resource>>, OwnedFd);

struct FakeContext {
    log: Arc<Log>,
    in_flight: Mutex<Vec<InFlight>>,
}

impl FakeContext {
    /// Completes every submission: its fences become readable and its resources are let go.
    fn retire(&self) {
        for (_, fence) in self.in_flight.lock().unwrap().drain(..) {
            // EPIPE once the guest closed the fence or asked for none.
            let _ = appine_hal::write(fence.as_raw_fd(), b"1");
        }
    }

    /// Completes the oldest in-flight submission, returning `true` if one existed.
    fn retire_one(&self) -> bool {
        let mut q = self.in_flight.lock().unwrap();
        if q.is_empty() {
            return false;
        }
        let (_, fence) = q.remove(0);
        let _ = appine_hal::write(fence.as_raw_fd(), b"1");
        true
    }
}

impl Context for FakeContext {
    fn create(&self, id: u32, blob: u64, size: u64, flags: u32) -> Result<Blob, Errno> {
        self.log.created.lock().unwrap().push(flags);
        self.log
            .calls
            .lock()
            .unwrap()
            .push(Call::Create(id, blob, size));
        let map_len = (size as usize).max(self.log.min_mapping_size.load(Ordering::SeqCst));
        let memory = (flags & BLOB_MAPPABLE != 0).then(|| Memory::new(map_len));
        let share = flags & BLOB_SHAREABLE != 0 && !self.log.no_share.load(Ordering::SeqCst);
        let shared = share.then(|| {
            self.log.live_buffers.fetch_add(1, Ordering::SeqCst);
            Arc::new(FakeBuffer {
                size,
                mapping: memory.clone(),
                log: self.log.clone(),
            }) as Arc<dyn SharedBuffer>
        });
        Ok(Blob {
            resource: resource(id, &self.log),
            mapping: memory.map(|m| m as Arc<dyn Mapping>),
            shared,
        })
    }

    fn import(&self, id: u32, buffer: &Arc<dyn SharedBuffer>) -> Result<Arc<dyn Resource>, Errno> {
        let buffer: &dyn Any = &**buffer;
        buffer.downcast_ref::<FakeBuffer>().ok_or(Errno::EINVAL)?;
        self.log.imports.fetch_add(1, Ordering::SeqCst);
        Ok(resource(id, &self.log))
    }

    fn submit(
        &self,
        ring: u32,
        command: &[u8],
        fence: bool,
        buffers: Vec<Arc<dyn Resource>>,
    ) -> Result<Option<OwnedFd>, Errno> {
        self.log.calls.lock().unwrap().push(Call::Submit(
            ring,
            command.to_vec(),
            fence,
            buffers.len(),
        ));
        if self.log.fail_submit.load(Ordering::SeqCst) {
            return Err(Errno::EIO);
        }
        let (read, write) = appine_hal::pipe_nonblock().map_err(Errno)?;
        self.in_flight.lock().unwrap().push((buffers, write));
        Ok(fence.then_some(read))
    }
}

struct FakeRenderer {
    dmabuf: bool,
    log: Arc<Log>,
    contexts: Mutex<Vec<Arc<FakeContext>>>,
}

impl Renderer for FakeRenderer {
    fn capset(&self) -> &[u8] {
        &[]
    }
    fn open(&self) -> Result<Arc<dyn Context>, Errno> {
        let ctx = Arc::new(FakeContext {
            log: self.log.clone(),
            in_flight: Mutex::new(Vec::new()),
        });
        self.contexts.lock().unwrap().push(ctx.clone());
        Ok(ctx)
    }
    fn dmabuf(&self) -> bool {
        self.dmabuf
    }
}

/// Guest processes, each with its own fd table and 1 MiB of scratch memory, on one kernel with
/// the fake renderer and a render node.
struct Guests {
    shared: Option<Arc<Shared>>,
    tasks: Vec<(Rc<Task>, u64)>,
    cpus: Vec<appine_engine::Cpu>,
    renderer: Arc<FakeRenderer>,
    dir: PathBuf,
}

impl Guests {
    fn new(dmabuf: bool, count: usize) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "appine-gpu-{}-{}-{}",
            std::process::id(),
            crate::tty::wall_ns(),
            crate::vfs::new_ns_id()
        ));
        {
            let store = Store::create(&dir).unwrap();
            dev::ensure_dev_nodes(&store).unwrap();
        }
        let renderer = Arc::new(FakeRenderer {
            dmabuf,
            log: Arc::new(Log::default()),
            contexts: Mutex::new(Vec::new()),
        });
        let mut kernel = Kernel::new(crate::process::Tier::Interpreter);
        kernel.vfs = Some(Rc::new(
            Vfs::open_with_devices(&dir, true, false, false).unwrap(),
        ));
        kernel.gpu = Some(renderer.clone());
        let mut tasks = Vec::new();
        let mut cpus = Vec::new();
        for i in 0..count {
            let (proc, _, cpu) =
                crate::pseudo::tests::add_task(&mut kernel, 20 + i as i32, 1000, true, b"\0");
            cpus.push(cpu);
            let task = kernel.tasks[&proc.pid].clone();
            let io = {
                let mm = task.res.borrow().mm.clone();
                mm.borrow_mut()
                    .map(
                        0,
                        1 << 20,
                        READ | WRITE,
                        MAP_PRIVATE | crate::mm::flags::MAP_ANONYMOUS,
                        None,
                        None,
                    )
                    .unwrap()
            };
            tasks.push((task, io));
        }
        Guests {
            shared: Some(Arc::new(Shared::new(kernel))),
            tasks,
            cpus,
            renderer,
            dir,
        }
    }

    /// Runs `f` as guest `i`, with its scratch memory.
    fn run<R>(&self, i: usize, f: impl FnOnce(&mut Cx<'_>, u64) -> R) -> R {
        let shared = self.shared.as_ref().unwrap();
        let (task, io) = &self.tasks[i];
        let k = shared.lock();
        let mut state = task.state.borrow_mut();
        f(&mut Cx::new(shared, k, task, &mut state), *io)
    }

    fn log(&self) -> &Log {
        &self.renderer.log
    }

    /// The context of the `i`th render node file a guest initialized.
    fn context(&self, i: usize) -> Arc<FakeContext> {
        self.renderer.contexts.lock().unwrap()[i].clone()
    }
}

impl Drop for Guests {
    fn drop(&mut self) {
        self.tasks.clear();
        self.cpus.clear();
        self.shared.take();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn with_guest(dmabuf: bool, run: impl FnOnce(&mut Cx<'_>, u64, &Guests)) {
    let guests = Guests::new(dmabuf, 1);
    guests.run(0, |cx, io| run(cx, io, &guests));
}

fn write(cx: &Cx<'_>, addr: u64, bytes: &[u8]) {
    cx.write_user(UserSlice::new(addr, bytes.len()), bytes)
        .unwrap();
}

fn read<const N: usize>(cx: &Cx<'_>, addr: u64) -> [u8; N] {
    get(cx, addr).unwrap()
}

fn u32_at(cx: &Cx<'_>, addr: u64) -> u32 {
    u32::from_le_bytes(read(cx, addr))
}

fn u64_at(cx: &Cx<'_>, addr: u64) -> u64 {
    u64::from_le_bytes(read(cx, addr))
}

/// Opens the render node and creates its Venus context.
fn open_render(cx: &mut Cx<'_>, io: u64) -> i32 {
    fs::tests::write_cstr(cx, io, b"/dev/dri/renderD128");
    let fd = fs::openat(cx, fs::AT_FDCWD, io, oflags::O_RDWR, 0).unwrap() as i32;
    // One drm_virtgpu_context_set_param: CAPSET_ID = Venus.
    let mut param = [0u8; 16];
    param[..8].copy_from_slice(&1u64.to_le_bytes());
    param[8..].copy_from_slice(&4u64.to_le_bytes());
    write(cx, io + 64, &param);
    let mut init = [0u8; 16];
    init[..4].copy_from_slice(&1u32.to_le_bytes());
    init[8..].copy_from_slice(&(io + 64).to_le_bytes());
    write(cx, io, &init);
    fs::ioctl(cx, fd, VIRTGPU_CONTEXT_INIT, io).unwrap();
    fd
}

/// Builder for a 48-byte `drm_virtgpu_resource_create_blob` request (host-3D, mappable, one page,
/// blob id 7 by default).
struct BlobReq {
    flags: u32,
    size: u64,
    pad: u32,
    cmd_size: u32,
    cmd: u64,
    blob_id: u64,
}

impl Default for BlobReq {
    fn default() -> Self {
        Self {
            flags: BLOB_MAPPABLE,
            size: PAGE,
            pad: 0,
            cmd_size: 0,
            cmd: 0,
            blob_id: 7,
        }
    }
}

impl BlobReq {
    fn bytes(&self) -> [u8; 48] {
        let mut req = [0u8; 48];
        req[..4].copy_from_slice(&2u32.to_le_bytes());
        req[4..8].copy_from_slice(&self.flags.to_le_bytes());
        req[16..24].copy_from_slice(&self.size.to_le_bytes());
        req[24..28].copy_from_slice(&self.pad.to_le_bytes());
        req[28..32].copy_from_slice(&self.cmd_size.to_le_bytes());
        req[32..40].copy_from_slice(&self.cmd.to_le_bytes());
        req[40..48].copy_from_slice(&self.blob_id.to_le_bytes());
        req
    }

    fn send(&self, cx: &mut Cx<'_>, io: u64, render: i32) -> (Result<u64, Errno>, Vec<u8>) {
        write(cx, io, &self.bytes());
        let result = fs::ioctl(cx, render, VIRTGPU_RESOURCE_CREATE_BLOB, io);
        (result, guest_bytes(cx, io, 48))
    }
}

/// RESOURCE_CREATE_BLOB of a host-3D blob: its GEM handle.
fn create(cx: &mut Cx<'_>, io: u64, render: i32, flags: u32, size: u64) -> Result<u32, Errno> {
    let (res, out) = BlobReq {
        flags,
        size,
        ..Default::default()
    }
    .send(cx, io, render);
    res?;
    let handle = u32_in(&out, 8);
    assert_eq!(u32_in(&out, 12), handle, "res_handle is the GEM handle");
    Ok(handle)
}

fn export(cx: &mut Cx<'_>, io: u64, render: i32, handle: u32, flags: u32) -> Result<i32, Errno> {
    let mut req = [0u8; 12];
    req[..4].copy_from_slice(&handle.to_le_bytes());
    req[4..8].copy_from_slice(&flags.to_le_bytes());
    req[8..].copy_from_slice(&(-1i32).to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, render, DRM_PRIME_HANDLE_TO_FD, io)?;
    Ok(u32_at(cx, io + 8) as i32)
}

fn import(cx: &mut Cx<'_>, io: u64, render: i32, fd: i32) -> Result<u32, Errno> {
    let mut req = [0u8; 12];
    req[8..].copy_from_slice(&fd.to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, render, DRM_PRIME_FD_TO_HANDLE, io)?;
    Ok(u32_at(cx, io))
}

fn gem_close(cx: &mut Cx<'_>, io: u64, render: i32, handle: u32) -> Result<u64, Errno> {
    put(cx, io, (handle as u64).to_le_bytes()).unwrap();
    fs::ioctl(cx, render, DRM_GEM_CLOSE, io)
}

/// RESOURCE_INFO: (res_handle, size, blob_mem).
fn info(cx: &mut Cx<'_>, io: u64, render: i32, handle: u32) -> (u32, u32, u32) {
    let mut req = [0u8; 16];
    req[..4].copy_from_slice(&handle.to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, render, VIRTGPU_RESOURCE_INFO, io).unwrap();
    (u32_at(cx, io + 4), u32_at(cx, io + 8), u32_at(cx, io + 12))
}

fn map_offset(cx: &mut Cx<'_>, io: u64, render: i32, handle: u32) -> Result<u64, Errno> {
    let mut req = [0u8; 16];
    req[8..12].copy_from_slice(&handle.to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, render, VIRTGPU_MAP, io)?;
    Ok(u64_at(cx, io))
}

fn get_cap(cx: &mut Cx<'_>, io: u64, render: i32, cap: u64) -> Result<u64, Errno> {
    write(cx, io, &[cap.to_le_bytes(), [0xff; 8]].concat());
    fs::ioctl(cx, render, DRM_GET_CAP, io)?;
    Ok(u64_at(cx, io + 8))
}

fn getparam(cx: &mut Cx<'_>, io: u64, render: i32, param: u64) -> Result<u32, Errno> {
    write(
        cx,
        io,
        &[param.to_le_bytes(), (io + 32).to_le_bytes()].concat(),
    );
    put(cx, io + 32, [0xff; 4]).unwrap();
    fs::ioctl(cx, render, VIRTGPU_GETPARAM, io)?;
    Ok(u32_at(cx, io + 32))
}

/// EXECBUFFER of an empty command naming `handles`: the out fence's fd if `fence`.
fn execbuffer(cx: &mut Cx<'_>, io: u64, render: i32, handles: &[u32], fence: bool) -> Option<i32> {
    let ids: Vec<u8> = handles.iter().flat_map(|h| h.to_le_bytes()).collect();
    write(cx, io + 128, &ids);
    let mut req = [0u8; 64];
    req[..4].copy_from_slice(&(if fence { 2u32 } else { 0 }).to_le_bytes());
    req[16..24].copy_from_slice(&(io + 128).to_le_bytes());
    req[24..28].copy_from_slice(&(handles.len() as u32).to_le_bytes());
    req[28..32].copy_from_slice(&(-1i32).to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, render, VIRTGPU_EXECBUFFER, io).unwrap();
    fence.then(|| u32_at(cx, io + 28) as i32)
}

/// (st_ino, st_size, st_mode, st_dev) of an fd.
fn stat(cx: &mut Cx<'_>, io: u64, fd: i32) -> (u64, u64, u32, u64) {
    fs::fstat(cx, fd, io).unwrap();
    (
        u64_at(cx, io + 8),
        u64_at(cx, io + 48),
        u32_at(cx, io + 16),
        u64_at(cx, io),
    )
}

fn sync_file(
    cx: &mut Cx<'_>,
    io: u64,
    dmabuf: i32,
    cmd: u32,
    flags: u32,
    fd: i32,
) -> Result<i32, Errno> {
    let mut req = [0u8; 8];
    req[..4].copy_from_slice(&flags.to_le_bytes());
    req[4..].copy_from_slice(&fd.to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, dmabuf, cmd, io)?;
    Ok(u32_at(cx, io + 4) as i32)
}

/// SYNC_IOC_FILE_INFO with room for `fences` sync_fence_infos: (status, num_fences).
fn fence_info(cx: &mut Cx<'_>, io: u64, fd: i32, fences: u32) -> Result<(i32, u32), Errno> {
    let mut info = [0u8; 56];
    info[40..44].copy_from_slice(&fences.to_le_bytes());
    info[48..56].copy_from_slice(&(io + 256).to_le_bytes());
    write(cx, io, &info);
    fs::ioctl(cx, fd, SYNC_IOC_FILE_INFO, io)?;
    Ok((u32_at(cx, io + 32) as i32, u32_at(cx, io + 40)))
}

fn readable(cx: &Cx<'_>, fd: i32) -> bool {
    let file = cx.fds().get(fd).unwrap();
    let raw = match &file.borrow().kind {
        FileKind::GpuFence(fence) => fence.as_raw_fd(),
        _ => panic!("not a GPU fence"),
    };
    let mut p = [(raw, 1i16, 0i16)];
    appine_hal::poll(&mut p, Some(std::time::Duration::ZERO)).unwrap() == 1 && p[0].2 & 1 != 0
}

fn guest_bytes(cx: &Cx<'_>, addr: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    cx.mm().read(UserSlice::new(addr, len), &mut buf).unwrap();
    buf
}

/// The render node without the switch answers exactly as before dma-bufs: the same caps and
/// params, MAPPABLE blobs only, PRIME and sync-file ioctls unknown.
#[test]
fn switch_off_keeps_the_render_node_abi() {
    for dmabuf in [false, true] {
        with_guest(dmabuf, |cx, io, guests| {
            let render = open_render(cx, io);
            let prime = if dmabuf { 3 } else { 0 };
            assert_eq!(get_cap(cx, io, render, 5), Ok(prime), "DRM_CAP_PRIME");
            assert_eq!(get_cap(cx, io, render, 0x13), Ok(0));
            assert_eq!(get_cap(cx, io, render, 0x14), Ok(0));
            assert_eq!(get_cap(cx, io, render, 1), Err(Errno::EINVAL));
            let params: Vec<_> = (1..=10).map(|p| getparam(cx, io, render, p)).collect();
            let mut expected: Vec<_> = [1, 1, 1, 1, 0, 1, 16, 0, 0].map(Ok).to_vec();
            expected.push(Err(Errno::EINVAL));
            assert_eq!(params, expected);

            let accepted: Vec<u32> = (0..8)
                .filter(|&f| create(cx, io, render, f, PAGE).is_ok())
                .collect();
            assert_eq!(accepted, if dmabuf { vec![1, 2, 3] } else { vec![1] });
            assert_eq!(*guests.log().created.lock().unwrap(), accepted);

            let handle = 1;
            let exported = export(cx, io, render, handle, DRM_CLOEXEC | DRM_RDWR);
            let imported = import(cx, io, render, render);
            if dmabuf {
                // Handle 1 is MAPPABLE only; the render node is no dma-buf.
                assert_eq!(exported, Err(Errno::EINVAL));
                assert_eq!(imported, Err(Errno::EINVAL));
            } else {
                assert_eq!(exported, Err(Errno::ENOTTY));
                assert_eq!(imported, Err(Errno::ENOTTY));
            }
            // An EXECBUFFER fence is no sync file without the switch.
            let fence = execbuffer(cx, io, render, &[handle], true).unwrap();
            let fence_ioctl = fence_info(cx, io, fence, 0);
            if dmabuf {
                assert_eq!(fence_ioctl, Ok((0, 1)));
            } else {
                assert_eq!(fence_ioctl, Err(Errno::ENOTTY));
            }
        });
    }
}

#[test]
fn blob_flags_and_refused_shares() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        for flags in [0, 4, 5, 6, 7, 8, 0x80] {
            assert_eq!(
                create(cx, io, render, flags, PAGE),
                Err(Errno::EINVAL),
                "{flags}"
            );
        }
        assert!(guests.log().created.lock().unwrap().is_empty());
        // A host that cannot share the blob fails it, and the resource is released.
        guests.log().no_share.store(true, Ordering::SeqCst);
        assert_eq!(
            create(cx, io, render, BLOB_SHAREABLE, PAGE),
            Err(Errno::EIO)
        );
        assert_eq!(guests.log().live_resources.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn prime_export_makes_dma_buf_files_of_one_buffer() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let size = 3 * PAGE;
        let shared = create(cx, io, render, BLOB_SHAREABLE, size).unwrap();
        let plain = create(cx, io, render, BLOB_MAPPABLE, size).unwrap();

        let a = export(cx, io, render, shared, DRM_CLOEXEC | DRM_RDWR).unwrap();
        let b = export(cx, io, render, shared, 0).unwrap();
        assert_ne!(a, b);
        assert_eq!(cx.fds().cloexec(a), Ok(true));
        assert_eq!(cx.fds().cloexec(b), Ok(false));
        let (ino, st_size, st_mode, _) = stat(cx, io, a);
        assert!(ino >= 2);
        assert_eq!(st_size, size);
        assert_eq!(st_mode, 0o600);
        assert_eq!(stat(cx, io, b).0, ino, "one inode per buffer");
        let access = |cx: &Cx<'_>, fd: i32| cx.fds().get(fd).unwrap().borrow().flags & 3;
        assert_eq!(access(cx, a), oflags::O_RDWR);
        assert_eq!(access(cx, b), oflags::O_RDONLY);

        assert_eq!(export(cx, io, render, plain, 0), Err(Errno::EINVAL));
        assert_eq!(export(cx, io, render, 99, 0), Err(Errno::ENOENT));
        assert_eq!(
            export(cx, io, render, shared, oflags::O_NONBLOCK),
            Err(Errno::EINVAL)
        );

        // /proc/self/fd shows the dma-buf filesystem's name, with the name set on the buffer.
        let link = |cx: &mut Cx<'_>, fd: i32| {
            fs::tests::write_cstr(cx, io, format!("/proc/self/fd/{fd}").as_bytes());
            let n = fs::readlinkat(cx, fs::AT_FDCWD, io, io + 512, 64).unwrap() as usize;
            guest_bytes(cx, io + 512, n)
        };
        assert_eq!(link(cx, a), b"/dmabuf:");
        // The argument is the string itself.
        fs::tests::write_cstr(cx, io + 64, b"venus");
        fs::ioctl(cx, b, DMA_BUF_SET_NAME_B, io + 64).unwrap();
        assert_eq!(link(cx, a), b"/dmabuf:venus");
        fs::tests::write_cstr(cx, io + 64, &[b'n'; 32]);
        assert_eq!(
            fs::ioctl(cx, b, DMA_BUF_SET_NAME_B, io + 64),
            Err(Errno::EINVAL)
        );
        assert_eq!(link(cx, a), b"/dmabuf:venus");
        assert_eq!(
            fs::ioctl(cx, a, 0x6200 | 0xc0080000 | 0x7f, io),
            Err(Errno::ENOTTY)
        );
        assert_eq!(guests.log().live_buffers.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn prime_import_reuses_one_handle_per_file() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let other = open_render(cx, io);
        let size = 2 * PAGE;
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, size).unwrap();
        let fd = export(cx, io, render, handle, DRM_CLOEXEC | DRM_RDWR).unwrap();
        let again = export(cx, io, render, handle, DRM_CLOEXEC).unwrap();
        // The exporter's own file and its other dma-buf files: the original handle.
        assert_eq!(import(cx, io, render, fd), Ok(handle));
        assert_eq!(import(cx, io, render, again), Ok(handle));
        assert_eq!(guests.log().imports.load(Ordering::SeqCst), 0);

        // Another file imports the buffer once and keeps the handle.
        let theirs = import(cx, io, other, fd).unwrap();
        assert_eq!(import(cx, io, other, again), Ok(theirs));
        assert_eq!(guests.log().imports.load(Ordering::SeqCst), 1);
        assert_eq!(info(cx, io, other, theirs), (theirs, size as u32, 2));
        // The import maps the exporter's memory.
        let offset = map_offset(cx, io, other, theirs).unwrap();
        assert_eq!(offset, (theirs as u64) << 32);

        // Errors: a bad fd, an O_PATH fd, a file that is no dma-buf.
        assert_eq!(import(cx, io, other, 1000), Err(Errno::EBADF));
        fs::tests::write_cstr(cx, io + 64, b"/");
        let path = fs::openat(cx, fs::AT_FDCWD, io + 64, oflags::O_PATH, 0).unwrap() as i32;
        assert_eq!(import(cx, io, other, path), Err(Errno::EBADF));
        assert_eq!(import(cx, io, other, render), Err(Errno::EINVAL));

        // After GEM_CLOSE the file imports it anew.
        gem_close(cx, io, other, theirs).unwrap();
        assert_eq!(gem_close(cx, io, other, theirs), Err(Errno::ENOENT));
        let anew = import(cx, io, other, fd).unwrap();
        assert_ne!(anew, theirs);
        assert_eq!(guests.log().imports.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn dma_buf_lseek_reports_only_the_size() {
    with_guest(true, |cx, io, _| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE, 5 * PAGE).unwrap();
        let fd = export(cx, io, render, handle, 0).unwrap();
        assert_eq!(fs::lseek(cx, fd, 0, SEEK_END), Ok(5 * PAGE));
        assert_eq!(cx.fds().get(fd).unwrap().borrow().pos, 5 * PAGE);
        assert_eq!(fs::lseek(cx, fd, 0, SEEK_SET), Ok(0));
        assert_eq!(fs::lseek(cx, fd, 0, SEEK_CUR), Err(Errno::EINVAL));
        assert_eq!(fs::lseek(cx, fd, 1, SEEK_SET), Err(Errno::EINVAL));
        assert_eq!(fs::lseek(cx, fd, -1, SEEK_END), Err(Errno::EINVAL));
        assert_eq!(cx.fds().get(fd).unwrap().borrow().pos, 0);
    });
}

#[test]
fn dma_buf_mmap_shares_the_blob_memory() {
    with_guest(true, |cx, io, _| {
        let render = open_render(cx, io);
        let len = 2 * PAGE;
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, len).unwrap();
        let offset = map_offset(cx, io, render, handle).unwrap();
        let gem = mem::mmap(cx, 0, len, READ | WRITE, MAP_SHARED, render, offset).unwrap();
        write(cx, gem, b"first page");
        write(cx, gem + PAGE, b"second page");

        let rw = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let whole = mem::mmap(cx, 0, len, READ | WRITE, MAP_SHARED, rw, 0).unwrap();
        assert_eq!(guest_bytes(cx, whole, 10), b"first page");
        let second = mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, rw, PAGE).unwrap();
        assert_eq!(guest_bytes(cx, second, 11), b"second page");
        write(cx, whole, b"FIRST");
        assert_eq!(guest_bytes(cx, gem, 5), b"FIRST");
        // Past the end, private, executable.
        assert_eq!(
            mem::mmap(cx, 0, len, READ, MAP_SHARED, rw, PAGE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mem::mmap(cx, 0, PAGE, READ, MAP_PRIVATE, rw, 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mem::mmap(
                cx,
                0,
                PAGE,
                READ | appine_engine::prot::EXEC,
                MAP_SHARED,
                rw,
                0
            ),
            Err(Errno::EINVAL)
        );
        // A read-only export maps only for reading.
        let ro = export(cx, io, render, handle, 0).unwrap();
        assert_eq!(
            mem::mmap(cx, 0, PAGE, READ | WRITE, MAP_SHARED, ro, 0),
            Err(Errno::EACCES)
        );
        let read_only = mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, ro, 0).unwrap();
        assert_eq!(guest_bytes(cx, read_only, 5), b"FIRST");
        assert_eq!(
            mem::mprotect(cx, read_only, PAGE, READ | WRITE),
            Err(Errno::EACCES)
        );

        // A shareable blob that is not mappable maps neither way.
        let dark = create(cx, io, render, BLOB_SHAREABLE, len).unwrap();
        assert_eq!(map_offset(cx, io, render, dark), Err(Errno::EINVAL));
        assert_eq!(
            mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, render, (dark as u64) << 32),
            Err(Errno::EINVAL)
        );
        let dark_fd = export(cx, io, render, dark, DRM_RDWR).unwrap();
        assert_eq!(
            mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, dark_fd, 0),
            Err(Errno::EINVAL)
        );
    });
}

#[test]
fn dma_buf_sync_validates_flags() {
    with_guest(true, |cx, io, _| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, PAGE).unwrap();
        let fd = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let sync = |cx: &mut Cx<'_>, flags: u64| {
            put(cx, io, flags.to_le_bytes()).unwrap();
            fs::ioctl(cx, fd, DMA_BUF_IOCTL_SYNC, io)
        };
        for ok in [1, 2, 3, 5, 6, 7] {
            assert_eq!(sync(cx, ok), Ok(0), "{ok}");
        }
        for bad in [0, 4, 8, 9, 1 << 32] {
            assert_eq!(sync(cx, bad), Err(Errno::EINVAL), "{bad}");
        }
    });
}

#[test]
fn dma_buf_sync_files_export_and_import_fences() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        let fd = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let other = export(cx, io, render, handle, 0).unwrap();

        // Nothing attached: a fence already signaled.
        let ready = sync_file(cx, io, fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, 1, -1).unwrap();
        assert!(matches!(
            cx.fds().get(ready).unwrap().borrow().kind,
            FileKind::GpuFence(_)
        ));
        assert_eq!(cx.fds().cloexec(ready), Ok(true));
        assert!(readable(cx, ready));
        assert_eq!(fence_info(cx, io, ready, 0), Ok((1, 1)));
        assert_eq!(fence_info(cx, io, ready, 1), Ok((1, 1)));
        assert_eq!(&guest_bytes(cx, io + 256, 10), b"virtio_gpu");
        assert_eq!(u32_at(cx, io + 256 + 64), 1);
        assert_eq!(&guest_bytes(cx, io, 10), b"virtio_gpu");

        // A pending EXECBUFFER fence attached through one file is exported through another.
        let pending = execbuffer(cx, io, render, &[handle], true).unwrap();
        assert!(!readable(cx, pending));
        assert_eq!(fence_info(cx, io, pending, 0), Ok((0, 1)));
        assert_eq!(
            sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, 2, pending),
            Ok(pending)
        );
        let out = sync_file(cx, io, other, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, 3, -1).unwrap();
        assert!(!readable(cx, out));
        guests.context(0).retire();
        assert!(readable(cx, out));
        assert_eq!(fence_info(cx, io, out, 0), Ok((1, 1)));

        // Flags and fds.
        for flags in [0, 4, 7] {
            assert_eq!(
                sync_file(cx, io, fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, flags, -1),
                Err(Errno::EINVAL)
            );
            assert_eq!(
                sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, flags, out),
                Err(Errno::EINVAL)
            );
        }
        assert_eq!(
            sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, 2, render),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, 2, 1000),
            Err(Errno::EINVAL)
        );
        // sync_file_info's flags and pad must be zero.
        let mut info = [0u8; 56];
        info[36] = 1;
        write(cx, io, &info);
        assert_eq!(
            fs::ioctl(cx, out, SYNC_IOC_FILE_INFO, io),
            Err(Errno::EINVAL)
        );
        // Only a GPU fence is a sync file.
        assert_eq!(fence_info(cx, io, fd, 0), Err(Errno::ENOTTY));
    });
}

#[test]
fn buffers_outlive_handles_and_submissions_hold_resources() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let log = guests.log();
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, PAGE).unwrap();
        let fd = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let mapped = mem::mmap(cx, 0, PAGE, READ | WRITE, MAP_SHARED, fd, 0).unwrap();
        write(cx, mapped, b"kept");

        // In flight: GEM_CLOSE leaves the resource to the submission.
        execbuffer(cx, io, render, &[handle], false);
        gem_close(cx, io, render, handle).unwrap();
        assert_eq!(log.live_resources.load(Ordering::SeqCst), 1);
        guests.context(0).retire();
        assert_eq!(log.live_resources.load(Ordering::SeqCst), 0);
        assert_eq!(*log.released.lock().unwrap(), [handle]);

        // The dma-buf file keeps the buffer; its mapping keeps only the memory.
        assert_eq!(log.live_buffers.load(Ordering::SeqCst), 1);
        assert_eq!(guest_bytes(cx, mapped, 4), b"kept");
        fs::close(cx, fd).unwrap();
        assert_eq!(log.live_buffers.load(Ordering::SeqCst), 0);
        assert_eq!(guest_bytes(cx, mapped, 4), b"kept");
        mem::munmap(cx, mapped, PAGE).unwrap();

        // Without a dma-buf, GEM_CLOSE releases the resource and the buffer together.
        let handle = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        assert_eq!(log.live_buffers.load(Ordering::SeqCst), 1);
        gem_close(cx, io, render, handle).unwrap();
        assert_eq!(log.live_resources.load(Ordering::SeqCst), 0);
        assert_eq!(log.live_buffers.load(Ordering::SeqCst), 0);

        // An imported handle: closing it releases the importer's resource only.
        let handle = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        let fd = export(cx, io, render, handle, 0).unwrap();
        let other = open_render(cx, io);
        let theirs = import(cx, io, other, fd).unwrap();
        assert_eq!(log.live_resources.load(Ordering::SeqCst), 2);
        fs::close(cx, fd).unwrap();
        gem_close(cx, io, render, handle).unwrap();
        assert_eq!(log.live_resources.load(Ordering::SeqCst), 1);
        assert_eq!(
            log.live_buffers.load(Ordering::SeqCst),
            1,
            "the import holds it"
        );
        fs::close(cx, other).unwrap();
        assert_eq!(log.live_resources.load(Ordering::SeqCst), 0);
        assert_eq!(log.live_buffers.load(Ordering::SeqCst), 0);
        let _ = theirs;
    });
}

/// A dma-buf passed between two guest processes is the same buffer, and the receiver's render
/// node imports it.
#[test]
fn scm_rights_passes_dma_bufs_between_processes() {
    fn socket(cx: &Cx<'_>, fd: i32) -> super::SocketRef {
        let file = cx.fds().get(fd).unwrap();
        match &file.borrow().kind {
            FileKind::Socket(s) => s.clone(),
            _ => panic!("not a socket"),
        }
    }
    let guests = Guests::new(true, 2);
    let mut peer = None;
    let ino = guests.run(0, |cx, io| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE, 4 * PAGE).unwrap();
        let fd = export(cx, io, render, handle, DRM_CLOEXEC | DRM_RDWR).unwrap();
        let unix_stream = (crate::net::AF_UNIX, crate::net::SOCK_STREAM as u32);
        super::net::socketpair(cx, unix_stream.0, unix_stream.1, 0, io).unwrap();
        let pair = [u32_at(cx, io) as i32, u32_at(cx, io + 4) as i32];
        peer = Some(cx.fds().get(pair[1]).unwrap());
        // One SCM_RIGHTS cmsghdr: len, SOL_SOCKET, SCM_RIGHTS, the fd, padding.
        let mut control = 20u64.to_le_bytes().to_vec();
        control.extend_from_slice(&1i32.to_le_bytes());
        control.extend_from_slice(&1i32.to_le_bytes());
        control.extend_from_slice(&fd.to_le_bytes());
        control.extend_from_slice(&[0; 4]);
        let mine = socket(cx, pair[0]);
        assert_eq!(unix::send(cx, &mine, true, b"buf", &[], &control, 0), Ok(3));
        stat(cx, io, fd).0
    });
    guests.run(1, |cx, io| {
        let sockfd = cx.install_fd(peer.take().unwrap(), false).unwrap();
        let theirs = socket(cx, sockfd);
        let msg = unix::recv(cx, &theirs, true, 16, 64, 0).unwrap();
        assert_eq!(msg.data, b"buf");
        let received = i32::from_le_bytes(msg.control[16..20].try_into().unwrap());
        msg.rights.unwrap().install(&mut cx.fds_mut(), true);
        let (their_ino, size, _, _) = stat(cx, io, received);
        assert_eq!((their_ino, size), (ino, 4 * PAGE));
        let render = open_render(cx, io);
        let handle = import(cx, io, render, received).unwrap();
        assert_eq!(info(cx, io, render, handle).1, 4 * PAGE as u32);
        assert_eq!(import(cx, io, render, received), Ok(handle));
    });
    assert_eq!(guests.log().imports.load(Ordering::SeqCst), 1);
}

/// What a guest file shares with the display bridge: the buffer, not a host fd.
pub(super) fn dma_buf_file(buffer: Arc<dyn SharedBuffer>, flags: u32) -> crate::fd::FileRef {
    OpenFile::new(FileKind::DmaBuf(crate::dmabuf::DmaBuf::new(buffer)), flags)
}

fn dmabuf_of(cx: &Cx<'_>, fd: i32) -> Arc<crate::dmabuf::DmaBuf> {
    match &cx.fds().get(fd).unwrap().borrow().kind {
        FileKind::DmaBuf(d) => d.clone(),
        _ => panic!("expected DmaBuf"),
    }
}

fn export_sync_status(cx: &mut Cx<'_>, io: u64, fd: i32, flags: u32) -> i32 {
    let ex = sync_file(cx, io, fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, flags, -1).unwrap();
    let (status, count) = fence_info(cx, io, ex, 0).unwrap();
    assert_eq!(count, 1, "flags={flags}");
    fs::close(cx, ex).unwrap();
    status
}

fn next_free_fd(cx: &mut Cx<'_>) -> i32 {
    let fd = cx.reserve_fd().unwrap();
    cx.fds_mut().unreserve(fd);
    fd
}

fn write_ro(cx: &mut Cx<'_>, ro: u64, bytes: &[u8]) {
    mem::mprotect(cx, ro, PAGE, READ | WRITE).unwrap();
    write(cx, ro, bytes);
    mem::mprotect(cx, ro, PAGE, READ).unwrap();
}

/// Non-blocking `ppoll` on one fd with `events` and a `timeout_ms` millisecond timeout.
fn ppoll_one(cx: &mut Cx<'_>, io: u64, fd: i32, events: i16, timeout_ms: i64) -> (u64, i16) {
    let mut pfd = [0u8; 8];
    pfd[..4].copy_from_slice(&fd.to_le_bytes());
    pfd[4..6].copy_from_slice(&events.to_le_bytes());
    write(cx, io, &pfd);
    let mut ts = [0u8; 16];
    let secs = timeout_ms / 1000;
    let nsecs = (timeout_ms % 1000) * 1_000_000;
    ts[..8].copy_from_slice(&secs.to_le_bytes());
    ts[8..16].copy_from_slice(&nsecs.to_le_bytes());
    write(cx, io + 16, &ts);
    let n = poll::ppoll(cx, io, 1, io + 16, 0, 0).unwrap();
    let revents = i16::from_le_bytes(read(cx, io + 6));
    (n, revents)
}

fn epoll_ctl_event(cx: &mut Cx<'_>, io: u64, ep: i32, op: u32, fd: i32, events: u32, data: u64) {
    let mut ev = [0u8; 16];
    ev[..4].copy_from_slice(&events.to_le_bytes());
    ev[8..16].copy_from_slice(&data.to_le_bytes());
    write(cx, io, &ev);
    poll::epoll_ctl(cx, ep, op, fd, io).unwrap();
}

fn epoll_wait_one(cx: &mut Cx<'_>, io: u64, ep: i32, timeout_ms: i32) -> Option<(u32, u64)> {
    let n = poll::epoll_pwait(cx, ep, io, 1, poll::deadline_ms(timeout_ms), 0, 0).unwrap();
    if n == 0 {
        return None;
    }
    assert_eq!(n, 1);
    Some((u32_at(cx, io), u64_at(cx, io + 8)))
}

#[test]
fn dma_buf_tracks_write_and_read_fences_separately() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        let fd = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let dmabuf = dmabuf_of(cx, fd);

        // 1. Unsignaled write fence blocks READ, WRITE, RW exports and DmaBuf::fence().
        let wf = execbuffer(cx, io, render, &[handle], true).unwrap();
        assert_eq!(
            sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_WRITE, wf),
            Ok(wf)
        );
        assert!(dmabuf.fence().unwrap().is_some());
        for flags in [SYNC_READ, SYNC_WRITE, SYNC_RW] {
            assert_eq!(export_sync_status(cx, io, fd, flags), 0, "flags={flags}");
        }

        // 2. Importing a READ fence or an already-signaled WRITE fence must NOT clobber the
        //    unsignaled write fence.
        let rf = execbuffer(cx, io, render, &[handle], true).unwrap();
        assert_eq!(
            sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_READ, rf),
            Ok(rf)
        );
        let other_h = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        let other_db = export(cx, io, render, other_h, 0).unwrap();
        let ready = sync_file(
            cx,
            io,
            other_db,
            DMA_BUF_IOCTL_EXPORT_SYNC_FILE,
            SYNC_READ,
            -1,
        )
        .unwrap();
        assert_eq!(fence_info(cx, io, ready, 0), Ok((1, 1)));
        assert_eq!(
            sync_file(
                cx,
                io,
                fd,
                DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
                SYNC_WRITE,
                ready
            ),
            Ok(ready)
        );
        // Write fence is still pending.
        assert_eq!(export_sync_status(cx, io, fd, SYNC_READ), 0);

        // 3. Retire ONLY the write fence; the read fence remains pending.
        assert!(guests.context(0).retire_one());
        // READ export (and compositor DmaBuf::fence()) only wait on write fences -> signaled now.
        assert!(dmabuf.fence().unwrap().is_none());
        assert_eq!(export_sync_status(cx, io, fd, SYNC_READ), 1);
        // WRITE and RW exports still see the unsignaled read fence.
        for flags in [SYNC_WRITE, SYNC_RW] {
            assert_eq!(export_sync_status(cx, io, fd, flags), 0, "flags={flags}");
        }

        // Importing a signaled READ fence must not clobber the pending read fence.
        assert_eq!(
            sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_READ, ready),
            Ok(ready)
        );
        assert_eq!(export_sync_status(cx, io, fd, SYNC_WRITE), 0);

        // 4. Retire the read fence: all exports are now signaled.
        assert!(guests.context(0).retire_one());
        for flags in [SYNC_READ, SYNC_WRITE, SYNC_RW] {
            assert_eq!(export_sync_status(cx, io, fd, flags), 1, "flags={flags}");
        }
    });
}

#[test]
fn dma_buf_ppoll_and_epoll_follow_write_and_read_fences() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        let fd = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let all = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;

        // No fence: immediately readable and writable.
        assert_eq!(ppoll_one(cx, io, fd, all, 0), (1, all));

        let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
        epoll_ctl_event(cx, io, ep, EPOLL_CTL_ADD, fd, all as u32, 42);
        assert_eq!(epoll_wait_one(cx, io, ep, 0), Some((all as u32, 42)));

        // Unsignaled write fence: neither readable nor writable.
        let wf = execbuffer(cx, io, render, &[handle], true).unwrap();
        sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_WRITE, wf).unwrap();
        assert_eq!(ppoll_one(cx, io, fd, all, 0), (0, 0));
        assert_eq!(epoll_wait_one(cx, io, ep, 0), None);

        // Also attach an unsignaled read fence.
        let rf = execbuffer(cx, io, render, &[handle], true).unwrap();
        sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_READ, rf).unwrap();
        assert_eq!(ppoll_one(cx, io, fd, all, 0), (0, 0));
        assert_eq!(epoll_wait_one(cx, io, ep, 0), None);

        // Retire write fence while read fence stays pending:
        // POLLIN|POLLRDNORM is ready, POLLOUT|POLLWRNORM is still blocked!
        assert!(guests.context(0).retire_one());
        assert_eq!(ppoll_one(cx, io, fd, all, 0), (1, POLLIN | POLLRDNORM));
        assert_eq!(ppoll_one(cx, io, fd, POLLOUT | POLLWRNORM, 0), (0, 0));
        assert_eq!(
            epoll_wait_one(cx, io, ep, 0),
            Some(((POLLIN | POLLRDNORM) as u32, 42))
        );
        epoll_ctl_event(
            cx,
            io,
            ep,
            EPOLL_CTL_MOD,
            fd,
            (POLLOUT | POLLWRNORM) as u32,
            43,
        );
        assert_eq!(epoll_wait_one(cx, io, ep, 0), None);

        // Retire read fence on a background thread while epoll_pwait is blocked on POLLOUT!
        let ctx = guests.context(0);
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            assert!(ctx.retire_one());
        });
        assert_eq!(
            epoll_wait_one(cx, io, ep, 2000),
            Some(((POLLOUT | POLLWRNORM) as u32, 43))
        );
        t.join().unwrap();

        // Now test blocking ppoll woken by a background thread signaling a write fence, even if
        // another thread replaces the fence slot (dropping DmaBuf's OwnedFd) while sleeping.
        let dmabuf = dmabuf_of(cx, fd);
        let wf2 = execbuffer(cx, io, render, &[handle], true).unwrap();
        sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_WRITE, wf2).unwrap();
        let ctx = guests.context(0);
        let dmabuf_bg = dmabuf.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            // Replace the write slot with a fresh unsignaled pipe so DmaBuf drops the original
            // OwnedFd while ppoll is sleeping on its cloned OwnedFd, then signal both.
            let (new_r, new_w) = appine_hal::pipe_nonblock().unwrap();
            dmabuf_bg.set_fence(new_r);
            assert!(ctx.retire_one());
            appine_hal::write(new_w.as_raw_fd(), b"1").unwrap();
        });
        assert_eq!(
            ppoll_one(cx, io, fd, POLLIN | POLLRDNORM, 2000),
            (1, POLLIN | POLLRDNORM)
        );
        t.join().unwrap();

        // Edge-triggered epoll on DmaBuf: fires once when ready, silent until new fence signals.
        epoll_ctl_event(cx, io, ep, EPOLL_CTL_MOD, fd, (POLLIN as u32) | EPOLLET, 44);
        assert_eq!(epoll_wait_one(cx, io, ep, 0), Some((POLLIN as u32, 44)));
        assert_eq!(epoll_wait_one(cx, io, ep, 0), None);
        let wf3 = execbuffer(cx, io, render, &[handle], true).unwrap();
        sync_file(cx, io, fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, SYNC_WRITE, wf3).unwrap();
        assert_eq!(epoll_wait_one(cx, io, ep, 0), None);
        assert!(guests.context(0).retire_one());
        assert_eq!(epoll_wait_one(cx, io, ep, 0), Some((POLLIN as u32, 44)));
        assert_eq!(epoll_wait_one(cx, io, ep, 0), None);
    });
}

#[test]
fn prime_import_and_fd_returning_ioctls_do_not_leak_on_efault() {
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let other = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, PAGE).unwrap();
        let dmabuf_fd = export(cx, io, render, handle, DRM_CLOEXEC | DRM_RDWR).unwrap();

        // Allocate a page we can populate and then make read-only via mprotect.
        let ro = mem::mmap(
            cx,
            0,
            PAGE,
            READ | WRITE,
            MAP_PRIVATE | crate::mm::flags::MAP_ANONYMOUS,
            -1,
            0,
        )
        .unwrap();

        // 1. DRM_IOCTL_PRIME_FD_TO_HANDLE on a read-only mapping must fail with EFAULT without
        //    leaking a GEM handle or host Resource.
        let mut import_req = [0u8; 12];
        import_req[8..].copy_from_slice(&dmabuf_fd.to_le_bytes());
        write_ro(cx, ro, &import_req);
        let before_resources = guests.log().live_resources.load(Ordering::SeqCst);
        assert_eq!(
            fs::ioctl(cx, other, DRM_PRIME_FD_TO_HANDLE, ro),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            guests.log().live_resources.load(Ordering::SeqCst),
            before_resources,
            "host resource must be dropped on EFAULT"
        );
        // A valid import afterwards still imports cleanly and produces a usable handle.
        let imported = import(cx, io, other, dmabuf_fd).unwrap();
        assert_eq!(info(cx, io, other, imported).1, PAGE as u32);
        assert_eq!(
            guests.log().live_resources.load(Ordering::SeqCst),
            before_resources + 1
        );

        // 2. DRM_IOCTL_PRIME_HANDLE_TO_FD on a read-only mapping must not leak an fd slot.
        let mut export_req = [0u8; 12];
        export_req[..4].copy_from_slice(&handle.to_le_bytes());
        export_req[4..8].copy_from_slice(&DRM_CLOEXEC.to_le_bytes());
        write_ro(cx, ro, &export_req);
        let next_fd = next_free_fd(cx);
        assert_eq!(
            fs::ioctl(cx, render, DRM_PRIME_HANDLE_TO_FD, ro),
            Err(Errno::EFAULT)
        );
        assert_eq!(cx.fds().get(next_fd).err(), Some(Errno::EBADF));
        assert_eq!(
            next_free_fd(cx),
            next_fd,
            "reserved fd slot must be released on EFAULT"
        );

        // 3. DMA_BUF_IOCTL_EXPORT_SYNC_FILE on a read-only mapping must not leak an fd slot.
        let mut sync_req = [0u8; 8];
        sync_req[..4].copy_from_slice(&SYNC_READ.to_le_bytes());
        sync_req[4..].copy_from_slice(&(-1i32).to_le_bytes());
        write_ro(cx, ro, &sync_req);
        assert_eq!(
            fs::ioctl(cx, dmabuf_fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, ro),
            Err(Errno::EFAULT)
        );
        assert_eq!(next_free_fd(cx), next_fd);

        // 4. VIRTGPU_EXECBUFFER with out-fence on a read-only mapping must not leak an fd slot.
        let mut exec_req = [0u8; 64];
        exec_req[..4].copy_from_slice(&2u32.to_le_bytes());
        exec_req[28..32].copy_from_slice(&(-1i32).to_le_bytes());
        write_ro(cx, ro, &exec_req);
        assert_eq!(
            fs::ioctl(cx, render, VIRTGPU_EXECBUFFER, ro),
            Err(Errno::EFAULT)
        );
        assert_eq!(next_free_fd(cx), next_fd);

        // 5. VIRTGPU_RESOURCE_CREATE_BLOB on a read-only mapping must not leak a host resource or
        //    shared buffer.
        let create_req = BlobReq {
            flags: BLOB_SHAREABLE | BLOB_MAPPABLE,
            ..Default::default()
        }
        .bytes();
        write_ro(cx, ro, &create_req);
        let before_resources = guests.log().live_resources.load(Ordering::SeqCst);
        let before_buffers = guests.log().live_buffers.load(Ordering::SeqCst);
        assert_eq!(
            fs::ioctl(cx, render, VIRTGPU_RESOURCE_CREATE_BLOB, ro),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            guests.log().live_resources.load(Ordering::SeqCst),
            before_resources
        );
        assert_eq!(
            guests.log().live_buffers.load(Ordering::SeqCst),
            before_buffers
        );
    });
}

#[test]
fn dma_buf_and_render_boundary_checks() {
    with_guest(true, |cx, io, guests| {
        // Simulate a host mapping larger than the guest blob size (e.g. 16 KiB page alignment).
        guests
            .log()
            .min_mapping_size
            .store(4 * PAGE as usize, Ordering::SeqCst);
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, PAGE).unwrap();
        let offset = map_offset(cx, io, render, handle).unwrap();

        // RenderFile::mapping must bound page-rounded len by gem.size, not just m.size().
        assert_eq!(
            mem::mmap(cx, 0, 2 * PAGE, READ | WRITE, MAP_SHARED, render, offset),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mem::mmap(cx, 0, PAGE + 1, READ | WRITE, MAP_SHARED, render, offset),
            Err(Errno::EINVAL)
        );
        assert!(mem::mmap(cx, 0, PAGE, READ | WRITE, MAP_SHARED, render, offset).is_ok());

        // READ_IMPLIES_EXEC personality must not inject PROT_EXEC and fail mmap on DmaBuf/Render.
        let rw = export(cx, io, render, handle, DRM_RDWR).unwrap();
        let ro = export(cx, io, render, handle, 0).unwrap();
        cx.t.group.borrow_mut().personality |= crate::process::READ_IMPLIES_EXEC;
        assert!(mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, rw, 0).is_ok());
        assert!(mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, ro, 0).is_ok());
        assert!(mem::mmap(cx, 0, PAGE, READ, MAP_SHARED, render, offset).is_ok());
        // Explicit PROT_EXEC is still rejected with EINVAL.
        assert_eq!(
            mem::mmap(
                cx,
                0,
                PAGE,
                READ | appine_engine::prot::EXEC,
                MAP_SHARED,
                rw,
                0
            ),
            Err(Errno::EINVAL)
        );

        // read/write on DmaBuf return EINVAL (and write on O_RDONLY returns EBADF).
        assert_eq!(fs::read(cx, rw, io, 16), Err(Errno::EINVAL));
        assert_eq!(fs::write(cx, rw, io, 16), Err(Errno::EINVAL));
        assert_eq!(fs::read(cx, ro, io, 16), Err(Errno::EINVAL));
        assert_eq!(fs::write(cx, ro, io, 16), Err(Errno::EBADF));
    });
}

fn u32_in(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap())
}

fn u64_in(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
}

/// `cmd` with another `_IOC_SIZE`.
fn sized(cmd: u32, size: u32) -> u32 {
    (cmd & !0x3fff_0000) | (size << 16)
}

/// Mesa 26.2's RESOURCE_CREATE_BLOB has the 56-byte struct of Linux 7.2's uapi, which appended
/// blob_hints and pad2. The kernel finds the command by its number and reads the 48 bytes it
/// knows, as a kernel before 7.2 does: the blob and the handles are the same as with the 48-byte
/// command, and the 8 bytes past them are left as they were.
#[test]
fn create_blob_takes_a_larger_struct_like_a_kernel_without_its_new_fields() {
    let mut out = Vec::new();
    for size in [48, 56] {
        with_guest(false, |cx, io, guests| {
            let render = open_render(cx, io);
            let mut req = [0xa5; 56];
            req[..48].copy_from_slice(&BlobReq::default().bytes());
            write(cx, io, &req);
            let cmd = sized(VIRTGPU_RESOURCE_CREATE_BLOB, size);
            assert_eq!(fs::ioctl(cx, render, cmd, io), Ok(0), "{size} bytes");
            out.push(guest_bytes(cx, io, 56));
            assert_eq!(
                *guests.log().calls.lock().unwrap(),
                [Call::Create(1, 7, PAGE)],
                "{size} bytes"
            );
        });
    }
    assert_eq!(out[1], out[0]);
    assert_eq!((u32_in(&out[1], 8), u32_in(&out[1], 12)), (1, 1));
    assert_eq!(out[1][48..], [0xa5; 8]);
}

/// A struct shorter than the kernel's reads as zero past its end, and nothing is written past it
/// (drm_ioctl copies the caller's size into a zeroed struct and back out): a 40-byte
/// RESOURCE_CREATE_BLOB, which stops before blob_id, creates blob 0 though the guest memory after
/// it holds 7, and an EXECBUFFER of the 40-byte layout from before syncobjs does not see the
/// nonzero bytes after it. Without `_IOC_READ` in the caller's command nothing is copied back;
/// without `_IOC_WRITE` nothing is copied in.
#[test]
fn shorter_structs_read_as_zero_past_their_end() {
    with_guest(false, |cx, io, guests| {
        let render = open_render(cx, io);
        let default_blob = BlobReq::default().bytes();
        write(cx, io, &default_blob);
        let cmd = sized(VIRTGPU_RESOURCE_CREATE_BLOB, 40);
        assert_eq!(fs::ioctl(cx, render, cmd, io), Ok(0));
        let out = guest_bytes(cx, io, 48);
        assert_eq!((u32_in(&out, 8), u32_in(&out, 12)), (1, 1));
        assert_eq!(out[40..], 7u64.to_le_bytes());

        // _IOW: the kernel reads the struct but does not copy it back.
        write(cx, io, &default_blob);
        let write_only = VIRTGPU_RESOURCE_CREATE_BLOB & !0x8000_0000;
        assert_eq!(fs::ioctl(cx, render, write_only, io), Ok(0));
        assert_eq!(guest_bytes(cx, io, 48), default_blob);

        // _IOR: without _IOC_WRITE the kernel reads zeros, so blob_mem != 2 -> EINVAL.
        let read_only = VIRTGPU_RESOURCE_CREATE_BLOB & !0x4000_0000;
        assert_eq!(fs::ioctl(cx, render, read_only, io), Err(Errno::EINVAL));
        assert_eq!(guest_bytes(cx, io, 48), default_blob);

        let mut req = [0xff; 64];
        req[..40].fill(0);
        req[28..32].copy_from_slice(&(-1i32).to_le_bytes());
        write(cx, io, &req);
        let cmd = sized(VIRTGPU_EXECBUFFER, 40);
        assert_eq!(fs::ioctl(cx, render, cmd, io), Ok(0));
        assert_eq!(guest_bytes(cx, io + 40, 24), [0xff; 24]);

        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [
                Call::Create(1, 0, PAGE),
                Call::Create(2, 7, PAGE),
                Call::Submit(0, Vec::new(), false, 0),
            ]
        );
    });
}

/// Only the type and number select a command: another type, or a number the render node does
/// not implement, is ENOTTY whatever the size, and touches nothing. PRIME ioctls follow the same
/// size lookup when dma-buf is on and stay ENOTTY regardless of size when it is off.
#[test]
fn unknown_types_and_numbers_stay_enotty() {
    with_guest(false, |cx, io, guests| {
        let render = open_render(cx, io);
        let default_blob = BlobReq::default().bytes();
        write(cx, io, &default_blob);
        for cmd in [
            // Type 'e' with RESOURCE_CREATE_BLOB's number, at both sizes.
            0xc030654a,
            0xc038654a,
            VIRTGPU_WAIT,
            sized(VIRTGPU_WAIT, 48),
            // No virtio-gpu command has number 0x4c.
            0xc030644c,
            // PRIME is disabled when the dma-buf switch is off, at any size.
            sized(DRM_PRIME_HANDLE_TO_FD, 16),
            sized(DRM_PRIME_FD_TO_HANDLE, 16),
        ] {
            assert_eq!(
                fs::ioctl(cx, render, cmd, io),
                Err(Errno::ENOTTY),
                "{cmd:#x}"
            );
        }
        assert_eq!(guest_bytes(cx, io, 48), default_blob);
        assert!(guests.log().calls.lock().unwrap().is_empty());
    });

    with_guest(true, |cx, io, _guests| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE, PAGE).unwrap();
        let mut req = [0xa5; 16];
        req[..4].copy_from_slice(&handle.to_le_bytes());
        req[4..8].copy_from_slice(&DRM_CLOEXEC.to_le_bytes());
        req[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        write(cx, io, &req);
        assert_eq!(
            fs::ioctl(cx, render, sized(DRM_PRIME_HANDLE_TO_FD, 16), io),
            Ok(0)
        );
        let exported = guest_bytes(cx, io, 16);
        let dmabuf_fd = u32_in(&exported, 8) as i32;
        assert!(dmabuf_fd >= 0);
        assert_eq!(exported[12..], [0xa5; 4]);

        let mut import_req = [0x5a; 16];
        import_req[..8].fill(0);
        import_req[8..12].copy_from_slice(&dmabuf_fd.to_le_bytes());
        write(cx, io, &import_req);
        assert_eq!(
            fs::ioctl(cx, render, sized(DRM_PRIME_FD_TO_HANDLE, 16), io),
            Ok(0)
        );
        let imported = guest_bytes(cx, io, 16);
        assert_eq!(u32_in(&imported, 0), handle);
        assert_eq!(imported[12..], [0x5a; 4]);
    });
}

/// Mesa 26.2's Venus no longer rounds blob sizes itself: it leaves that to the kernel unless
/// VIRTGPU_PARAM_BLOB_ALIGNMENT names an alignment, and asks for its instance ring at the ring's
/// own size, 192 + 128 KiB + 4 bytes. Linux rounds the blob up to whole pages: the host blob,
/// RESOURCE_INFO, dma-bufs and the bound on mmap use the rounded size, and the caller's struct
/// keeps its own. Venus then maps the ring at its own size.
#[test]
fn create_blob_rounds_the_size_up_to_whole_pages() {
    const RING: u64 = 192 + (128 << 10) + 4;
    const ROUNDED: u64 = 33 * PAGE;
    with_guest(false, |cx, io, guests| {
        let render = open_render(cx, io);
        let (result, out) = BlobReq {
            size: RING,
            blob_id: 0,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Ok(0));
        let handle = u32_in(&out, 8);
        assert_eq!((handle, u64_in(&out, 16)), (1, RING));

        // res_handle, size, blob_mem (HOST3D)
        assert_eq!(info(cx, io, render, handle), (handle, ROUNDED as u32, 2));

        let offset = map_offset(cx, io, render, handle).unwrap();
        let ring = mem::mmap(cx, 0, RING, READ | WRITE, MAP_SHARED, render, offset).unwrap();
        // The ring's last word, the seqno Venus keeps after the buffer.
        write(cx, ring + RING - 4, &[1, 2, 3, 4]);
        assert_eq!(guest_bytes(cx, ring + RING - 4, 4), [1, 2, 3, 4]);
        // Past the rounded size there is nothing to map.
        let whole = mem::mmap(cx, 0, ROUNDED, READ, MAP_SHARED, render, offset);
        assert!(whole.is_ok());
        let more = mem::mmap(cx, 0, ROUNDED + 1, READ, MAP_SHARED, render, offset);
        assert_eq!(more, Err(Errno::EINVAL));

        // One byte is one page.
        let (result, _) = BlobReq {
            size: 1,
            blob_id: 0,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Ok(0));

        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [Call::Create(1, 0, ROUNDED), Call::Create(2, 0, PAGE)]
        );
    });

    // Shareable blobs also expose the page-rounded size through RESOURCE_INFO, fstat and lseek.
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        let handle = create(cx, io, render, BLOB_SHAREABLE | BLOB_MAPPABLE, PAGE + 1).unwrap();
        assert_eq!(info(cx, io, render, handle), (handle, (2 * PAGE) as u32, 2));
        let dmabuf_fd = export(cx, io, render, handle, DRM_CLOEXEC).unwrap();
        assert_eq!(stat(cx, io, dmabuf_fd).1, 2 * PAGE);
        assert_eq!(fs::lseek(cx, dmabuf_fd, 0, SEEK_END), Ok(2 * PAGE));
        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [Call::Create(1, 7, 2 * PAGE)]
        );
    });
}

/// The size limits apply to the rounded size: an empty blob, one that only rounding takes past
/// this kernel's u32 limit, a larger one, and one whose rounding overflows are EINVAL, and the
/// host is asked for nothing.
#[test]
fn create_blob_rejects_empty_and_oversized_blobs() {
    with_guest(false, |cx, io, guests| {
        let render = open_render(cx, io);
        for size in [0, u32::MAX as u64 - PAGE + 2, 1 << 40, u64::MAX] {
            let (result, out) = BlobReq {
                size,
                blob_id: 0,
                ..Default::default()
            }
            .send(cx, io, render);
            assert_eq!(result, Err(Errno::EINVAL), "{size:#x}");
            assert_eq!(u64_in(&out, 8), 0, "{size:#x}: no handles written");
        }
        assert!(guests.log().calls.lock().unwrap().is_empty());
    });
}

/// Mesa 26.2's Venus creates the blob of a VkDeviceMemory whose allocation may still be queued
/// on its ring with a command in the create: a 24-byte vkWaitRingSeqnoMESA. Linux sends the
/// command to the context ahead of the create, so the host has the memory when it makes the
/// blob: no fence, no buffers. A command pointer without a size is ignored, as on Linux.
#[test]
fn create_blob_runs_its_command_before_the_blob() {
    let command: Vec<u8> = (1..=24).collect();
    with_guest(false, |cx, io, guests| {
        let render = open_render(cx, io);
        write(cx, io + 256, &command);
        let (result, out) = BlobReq {
            cmd_size: 24,
            cmd: io + 256,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Ok(0));
        assert_eq!((u32_in(&out, 8), u32_in(&out, 12)), (1, 1));

        let (result, _) = BlobReq {
            cmd: io + 256,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Ok(0));

        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [
                Call::Submit(0, command.clone(), false, 0),
                Call::Create(1, 7, PAGE),
                Call::Create(2, 7, PAGE),
            ]
        );
    });

    // Shareable blobs (e.g. dma-buf exports) also submit their embedded command before create.
    with_guest(true, |cx, io, guests| {
        let render = open_render(cx, io);
        write(cx, io + 256, &command);
        let (result, out) = BlobReq {
            flags: BLOB_SHAREABLE,
            cmd_size: 24,
            cmd: io + 256,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Ok(0));
        assert_eq!((u32_in(&out, 8), u32_in(&out, 12)), (1, 1));
        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [Call::Submit(0, command, false, 0), Call::Create(1, 7, PAGE)]
        );
    });
}

/// A command whose size is not a multiple of 4 or is larger than an EXECBUFFER's, a nonzero pad,
/// an uninitialized context, exhausted handle space, or a command the kernel cannot read fails
/// before anything reaches the host; a host submit failure aborts before creating the blob.
#[test]
fn create_blob_rejects_bad_commands() {
    with_guest(false, |cx, io, guests| {
        // Without CONTEXT_INIT, even an unreadable command pointer returns EINVAL before read.
        fs::tests::write_cstr(cx, io, b"/dev/dri/renderD128");
        let uninit = fs::openat(cx, fs::AT_FDCWD, io, oflags::O_RDWR, 0).unwrap() as i32;
        let (result, _) = BlobReq {
            cmd_size: 8,
            cmd: 16,
            ..Default::default()
        }
        .send(cx, io, uninit);
        assert_eq!(result, Err(Errno::EINVAL));

        let render = open_render(cx, io);
        write(cx, io + 256, &[0; 8]);
        for (pad, cmd_size) in [(0, 6), (0, MAX_COMMAND + 4), (1, 0), (1, 8)] {
            let (result, out) = BlobReq {
                pad,
                cmd_size,
                cmd: io + 256,
                ..Default::default()
            }
            .send(cx, io, render);
            assert_eq!(result, Err(Errno::EINVAL), "pad {pad}, cmd_size {cmd_size}");
            assert_eq!(u32_in(&out, 8), 0);
        }
        // In the unmapped first page.
        let (result, out) = BlobReq {
            cmd_size: 8,
            cmd: 16,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Err(Errno::EFAULT));
        assert_eq!(u32_in(&out, 8), 0);

        // Exhausted handle space fails with ENOSPC before reading or submitting the command.
        let render_file = match &cx.fds().get(render).unwrap().borrow().kind {
            FileKind::Render { file, .. } => file.clone(),
            _ => panic!("expected Render"),
        };
        render_file.set_next_id(u32::MAX);
        let (result, out) = BlobReq {
            cmd_size: 8,
            cmd: io + 256,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Err(Errno::ENOSPC));
        assert_eq!(u32_in(&out, 8), 0);
        render_file.set_next_id(1);
        assert!(guests.log().calls.lock().unwrap().is_empty());

        // Host submit failure prevents blob creation.
        guests.log().fail_submit.store(true, Ordering::SeqCst);
        let (result, out) = BlobReq {
            cmd_size: 8,
            cmd: io + 256,
            ..Default::default()
        }
        .send(cx, io, render);
        assert_eq!(result, Err(Errno::EIO));
        assert_eq!(u32_in(&out, 8), 0);
        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [Call::Submit(0, vec![0; 8], false, 0)]
        );
    });
}

/// `read_user_small` uses stack buffers up to `STACK_CMD_LEN` bytes for commands and
/// `STACK_HANDLES` entries for handle lists, falling back to heap allocations past either boundary.
#[test]
fn submit_and_create_handle_stack_and_heap_sized_payloads() {
    use super::gpu::{STACK_CMD_LEN, STACK_HANDLES};

    let pattern = |len: usize, seed: u8| -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i * 13) as u8))
            .collect()
    };
    with_guest(false, |cx, io, guests| {
        let render = open_render(cx, io);

        // RESOURCE_CREATE_BLOB embedded commands at the stack boundary and heap fallback.
        let cmd_stack = pattern(STACK_CMD_LEN, 0x11);
        let cmd_heap = pattern(STACK_CMD_LEN + 4, 0x55);
        write(cx, io + 256, &cmd_stack);
        assert_eq!(
            BlobReq {
                cmd_size: cmd_stack.len() as u32,
                cmd: io + 256,
                ..Default::default()
            }
            .send(cx, io, render)
            .0,
            Ok(0)
        );
        write(cx, io + 256, &cmd_heap);
        assert_eq!(
            BlobReq {
                cmd_size: cmd_heap.len() as u32,
                cmd: io + 256,
                ..Default::default()
            }
            .send(cx, io, render)
            .0,
            Ok(0)
        );

        // Create STACK_HANDLES + 1 GEM handles to test both stack boundary and heap fallback.
        let heap_handles = STACK_HANDLES + 1;
        let mut handles = Vec::with_capacity(heap_handles);
        for _ in 0..heap_handles {
            handles.push(create(cx, io, render, BLOB_MAPPABLE, PAGE).unwrap());
        }
        guests.log().calls.lock().unwrap().clear();

        let submit_cmd = |cx: &mut Cx<'_>, cmd: &[u8], bo_handles: &[u32]| {
            let cmd_addr = io + 256;
            let ids_addr = cmd_addr + (STACK_CMD_LEN + 4 + 64) as u64;
            if !cmd.is_empty() {
                write(cx, cmd_addr, cmd);
            }
            if !bo_handles.is_empty() {
                let ids: Vec<u8> = bo_handles.iter().flat_map(|h| h.to_le_bytes()).collect();
                write(cx, ids_addr, &ids);
            }
            let mut req = [0u8; 64];
            req[4..8].copy_from_slice(&(cmd.len() as u32).to_le_bytes());
            req[8..16].copy_from_slice(&cmd_addr.to_le_bytes());
            req[16..24].copy_from_slice(&ids_addr.to_le_bytes());
            req[24..28].copy_from_slice(&(bo_handles.len() as u32).to_le_bytes());
            write(cx, io, &req);
            fs::ioctl(cx, render, VIRTGPU_EXECBUFFER, io).unwrap();
        };

        submit_cmd(cx, &[], &[]);
        submit_cmd(cx, &cmd_stack, &handles[..STACK_HANDLES]);
        submit_cmd(cx, &cmd_heap, &handles[..heap_handles]);

        assert_eq!(
            *guests.log().calls.lock().unwrap(),
            [
                Call::Submit(0, Vec::new(), false, 0),
                Call::Submit(0, cmd_stack, false, STACK_HANDLES),
                Call::Submit(0, cmd_heap, false, heap_handles),
            ]
        );

        // Close all handles and confirm the heap-sized submission retains them until retired.
        for &h in &handles {
            gem_close(cx, io, render, h).unwrap();
        }
        assert_eq!(
            guests.log().live_resources.load(Ordering::SeqCst),
            heap_handles + 2
        );
        guests.context(0).retire();
        assert_eq!(guests.log().live_resources.load(Ordering::SeqCst), 2);
    });
}
