//! Unit tests for the render node's dma-buf support (shareable blobs, PRIME, guest dma-bufs and
//! their sync files) against a fake renderer, and for the render node's ABI with the dma-buf
//! switch off.

use std::any::Any;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::{fs, get, mem, put, unix};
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
const PAGE: u64 = 4096;

/// What the fake host was asked to do, and what it still holds.
#[derive(Default)]
struct Log {
    /// The flags of each create.
    created: Mutex<Vec<u32>>,
    imports: AtomicUsize,
    live_resources: AtomicUsize,
    live_buffers: AtomicUsize,
    /// Resource ids in the order they were released.
    released: Mutex<Vec<u32>>,
    /// The host refuses to share blobs (a decoder export failure).
    no_share: AtomicBool,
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
}

impl Context for FakeContext {
    fn create(&self, id: u32, _blob: u64, size: u64, flags: u32) -> Result<Blob, Errno> {
        self.log.created.lock().unwrap().push(flags);
        let memory = (flags & BLOB_MAPPABLE != 0).then(|| Memory::new(size as usize));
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
        _ring: u32,
        _command: &[u8],
        fence: bool,
        buffers: Vec<Arc<dyn Resource>>,
    ) -> Result<Option<OwnedFd>, Errno> {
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

/// RESOURCE_CREATE_BLOB of a host-3D blob: its GEM handle.
fn create(cx: &mut Cx<'_>, io: u64, render: i32, flags: u32, size: u64) -> Result<u32, Errno> {
    let mut req = [0u8; 48];
    req[..4].copy_from_slice(&2u32.to_le_bytes());
    req[4..8].copy_from_slice(&flags.to_le_bytes());
    req[16..24].copy_from_slice(&size.to_le_bytes());
    req[40..48].copy_from_slice(&7u64.to_le_bytes());
    write(cx, io, &req);
    fs::ioctl(cx, render, VIRTGPU_RESOURCE_CREATE_BLOB, io)?;
    let handle = u32_at(cx, io + 8);
    assert_eq!(u32_at(cx, io + 12), handle, "res_handle is the GEM handle");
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
