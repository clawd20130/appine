//! Unit tests for the render node's blob sizes against a fake renderer: a size is rounded up to
//! whole pages, as Linux's `virtio_gpu_vram_create` rounds it.

use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use super::{fs, mem};
use crate::errno::Errno;
use crate::fd::oflags;
use crate::gpu::{Context, Mapping, Renderer};
use crate::kernel::{Cx, Kernel, Shared};
use crate::mm::flags::{MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED};
use crate::uaccess::UserSlice;
use crate::vfs::store::Store;
use crate::vfs::{Vfs, dev};
use appine_engine::prot::{READ, WRITE};

const VIRTGPU_CONTEXT_INIT: u32 = 0xc010644b;
const VIRTGPU_RESOURCE_CREATE_BLOB: u32 = 0xc030644a;
const VIRTGPU_MAP: u32 = 0xc0106441;
const VIRTGPU_RESOURCE_INFO: u32 = 0xc0106445;
const PAGE: u64 = 4096;

/// The fake host's record of each create: (resource id, blob id, size).
type Created = Arc<Mutex<Vec<(u32, u64, u64)>>>;

/// Anonymous host memory standing in for a mapped blob.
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
        // SAFETY: mapped by appine_hal::map_anonymous in `FakeContext::create`.
        unsafe { appine_hal::unmap(self.base, self.len) };
    }
}

struct FakeContext {
    created: Created,
}

impl Context for FakeContext {
    fn create(&self, resource: u32, blob: u64, size: u64) -> Result<Arc<dyn Mapping>, Errno> {
        self.created.lock().unwrap().push((resource, blob, size));
        let len = size as usize;
        let base = appine_hal::map_anonymous(len, false).unwrap();
        Ok(Arc::new(Memory { base, len }))
    }

    fn submit(
        &self,
        _ring: u32,
        _command: &[u8],
        _fence: bool,
        _buffers: Vec<Arc<dyn Mapping>>,
    ) -> Result<Option<OwnedFd>, Errno> {
        Ok(None)
    }
}

struct FakeRenderer {
    created: Created,
}

impl Renderer for FakeRenderer {
    fn capset(&self) -> &[u8] {
        &[]
    }
    fn open(&self) -> Result<Arc<dyn Context>, Errno> {
        Ok(Arc::new(FakeContext {
            created: self.created.clone(),
        }))
    }
}

/// Runs `run` as a guest with 1 MiB of scratch memory and the render node open with its Venus
/// context, on a kernel with the fake renderer. Returns what the host was asked to create.
fn with_render(run: impl FnOnce(&mut Cx<'_>, u64, i32)) -> Vec<(u32, u64, u64)> {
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
    let created = Created::default();
    let mut kernel = Kernel::new(crate::process::Tier::Interpreter);
    kernel.vfs = Some(Rc::new(
        Vfs::open_with_devices(&dir, true, false, false).unwrap(),
    ));
    kernel.gpu = Some(Arc::new(FakeRenderer {
        created: created.clone(),
    }));
    let (proc, _, _cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 1000, true, b"\0");
    let io = {
        let task = kernel.tasks[&proc.pid].clone();
        let mm = task.res.borrow().mm.clone();
        mm.borrow_mut()
            .map(
                0,
                1 << 20,
                READ | WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                None,
                None,
            )
            .unwrap()
    };
    let shared = Arc::new(Shared::new(kernel));
    {
        let k = shared.lock();
        let task = k.tasks[&proc.pid].clone();
        let mut state = task.state.borrow_mut();
        let cx = &mut Cx::new(&shared, k, &task, &mut state);
        let render = open_render(cx, io);
        run(cx, io, render);
    }
    drop(shared);
    let _ = std::fs::remove_dir_all(&dir);
    created.lock().unwrap().clone()
}

fn write(cx: &Cx<'_>, addr: u64, bytes: &[u8]) {
    cx.write_user(UserSlice::new(addr, bytes.len()), bytes)
        .unwrap();
}

fn guest_bytes(cx: &Cx<'_>, addr: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    cx.read_user(UserSlice::new(addr, len), &mut buf).unwrap();
    buf
}

fn u32_at(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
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

/// RESOURCE_CREATE_BLOB of a mappable host-3D blob of `size` bytes with blob id 0, the way Venus
/// creates its shared memory: the result and the struct as the kernel left it.
fn create(cx: &mut Cx<'_>, io: u64, render: i32, size: u64) -> (Result<u64, Errno>, Vec<u8>) {
    let mut req = [0u8; 48];
    req[..4].copy_from_slice(&2u32.to_le_bytes());
    req[4..8].copy_from_slice(&1u32.to_le_bytes());
    req[16..24].copy_from_slice(&size.to_le_bytes());
    write(cx, io, &req);
    let result = fs::ioctl(cx, render, VIRTGPU_RESOURCE_CREATE_BLOB, io);
    (result, guest_bytes(cx, io, 48))
}

/// Mesa 26.2's Venus no longer rounds blob sizes itself: it leaves that to the kernel unless
/// VIRTGPU_PARAM_BLOB_ALIGNMENT names an alignment, and asks for its instance ring at the ring's
/// own size, 192 + 128 KiB + 4 bytes. Linux rounds the blob up to whole pages: the host blob,
/// RESOURCE_INFO and the bound on mmap use the rounded size, and the caller's struct keeps its
/// own. Venus then maps the ring at its own size.
#[test]
fn create_blob_rounds_the_size_up_to_whole_pages() {
    const RING: u64 = 192 + (128 << 10) + 4;
    const ROUNDED: u64 = 33 * PAGE;
    let created = with_render(|cx, io, render| {
        let (result, out) = create(cx, io, render, RING);
        assert_eq!(result, Ok(0));
        let handle = u32_at(&out, 8);
        assert_eq!((handle, u64_at(&out, 16)), (1, RING));

        let mut info = [0u8; 16];
        info[..4].copy_from_slice(&handle.to_le_bytes());
        write(cx, io, &info);
        assert_eq!(fs::ioctl(cx, render, VIRTGPU_RESOURCE_INFO, io), Ok(0));
        let info = guest_bytes(cx, io, 16);
        // res_handle, size, blob_mem (HOST3D)
        let reported = (u32_at(&info, 4), u32_at(&info, 8), u32_at(&info, 12));
        assert_eq!(reported, (handle, ROUNDED as u32, 2));

        let mut map = [0u8; 16];
        map[8..12].copy_from_slice(&handle.to_le_bytes());
        write(cx, io, &map);
        assert_eq!(fs::ioctl(cx, render, VIRTGPU_MAP, io), Ok(0));
        let offset = u64_at(&guest_bytes(cx, io, 8), 0);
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
        let (result, _) = create(cx, io, render, 1);
        assert_eq!(result, Ok(0));
    });
    assert_eq!(created, [(1, 0, ROUNDED), (2, 0, PAGE)]);
}

/// The size limits apply to the rounded size: an empty blob, one that only rounding takes past
/// this kernel's u32 limit, a larger one, and one whose rounding overflows are EINVAL, and the
/// host is asked for nothing.
#[test]
fn create_blob_rejects_empty_and_oversized_blobs() {
    let created = with_render(|cx, io, render| {
        for size in [0, u32::MAX as u64 - PAGE + 2, 1 << 40, u64::MAX] {
            let (result, out) = create(cx, io, render, size);
            assert_eq!(result, Err(Errno::EINVAL), "{size:#x}");
            assert_eq!(u64_at(&out, 8), 0, "{size:#x}: no handles written");
        }
    });
    assert!(created.is_empty());
}
