//! Unit tests for the render node's ioctl argument copies against a fake renderer: structs larger
//! or smaller than this kernel's are copied the way Linux's `drm_ioctl` copies them.

use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use super::fs;
use crate::errno::Errno;
use crate::fd::oflags;
use crate::gpu::{Context, Mapping, Renderer};
use crate::kernel::{Cx, Kernel, Shared};
use crate::mm::flags::{MAP_ANONYMOUS, MAP_PRIVATE};
use crate::uaccess::UserSlice;
use crate::vfs::store::Store;
use crate::vfs::{Vfs, dev};
use appine_engine::prot::{READ, WRITE};

const VIRTGPU_CONTEXT_INIT: u32 = 0xc010644b;
const VIRTGPU_RESOURCE_CREATE_BLOB: u32 = 0xc030644a;
const VIRTGPU_EXECBUFFER: u32 = 0xc0406442;
/// DRM_IOCTL_VIRTGPU_WAIT, which the render node does not implement.
const VIRTGPU_WAIT: u32 = 0xc0086448;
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

/// `cmd` with another `_IOC_SIZE`.
fn sized(cmd: u32, size: u32) -> u32 {
    (cmd & !0x3fff_0000) | (size << 16)
}

/// The 48 bytes of a drm_virtgpu_resource_create_blob for a mappable host-3D blob of one page
/// with blob id 7.
fn blob() -> [u8; 48] {
    let mut req = [0u8; 48];
    req[..4].copy_from_slice(&2u32.to_le_bytes());
    req[4..8].copy_from_slice(&1u32.to_le_bytes());
    req[16..24].copy_from_slice(&PAGE.to_le_bytes());
    req[40..48].copy_from_slice(&7u64.to_le_bytes());
    req
}

/// Mesa 26.2's RESOURCE_CREATE_BLOB has the 56-byte struct of Linux 7.2's uapi, which appended
/// blob_hints and pad2. The kernel finds the command by its number and reads the 48 bytes it
/// knows, as a kernel before 7.2 does: the blob and the handles are the same as with the 48-byte
/// command, and the 8 bytes past them are left as they were.
#[test]
fn create_blob_takes_a_larger_struct_like_a_kernel_without_its_new_fields() {
    let mut out = Vec::new();
    for size in [48, 56] {
        let created = with_render(|cx, io, render| {
            let mut req = [0xa5; 56];
            req[..48].copy_from_slice(&blob());
            write(cx, io, &req);
            let cmd = sized(VIRTGPU_RESOURCE_CREATE_BLOB, size);
            assert_eq!(fs::ioctl(cx, render, cmd, io), Ok(0), "{size} bytes");
            out.push(guest_bytes(cx, io, 56));
        });
        assert_eq!(created, [(1, 7, PAGE)], "{size} bytes");
    }
    assert_eq!(out[1], out[0]);
    assert_eq!((u32_at(&out[1], 8), u32_at(&out[1], 12)), (1, 1));
    assert_eq!(out[1][48..], [0xa5; 8]);
}

/// A struct shorter than the kernel's reads as zero past its end, and nothing is written past it
/// (drm_ioctl copies the caller's size into a zeroed struct and back out): a 40-byte
/// RESOURCE_CREATE_BLOB, which stops before blob_id, creates blob 0 though the guest memory after
/// it holds 7, and an EXECBUFFER of the 40-byte layout from before syncobjs does not see the
/// nonzero bytes after it. Without `_IOC_READ` in the caller's command nothing is copied back.
#[test]
fn shorter_structs_read_as_zero_past_their_end() {
    let created = with_render(|cx, io, render| {
        write(cx, io, &blob());
        let cmd = sized(VIRTGPU_RESOURCE_CREATE_BLOB, 40);
        assert_eq!(fs::ioctl(cx, render, cmd, io), Ok(0));
        let out = guest_bytes(cx, io, 48);
        assert_eq!((u32_at(&out, 8), u32_at(&out, 12)), (1, 1));
        assert_eq!(out[40..], 7u64.to_le_bytes());

        // _IOW: the kernel reads the struct but does not copy it back.
        write(cx, io, &blob());
        let write_only = VIRTGPU_RESOURCE_CREATE_BLOB & !0x8000_0000;
        assert_eq!(fs::ioctl(cx, render, write_only, io), Ok(0));
        assert_eq!(guest_bytes(cx, io, 48), blob());

        let mut req = [0xff; 64];
        req[..40].fill(0);
        req[28..32].copy_from_slice(&(-1i32).to_le_bytes());
        write(cx, io, &req);
        let cmd = sized(VIRTGPU_EXECBUFFER, 40);
        assert_eq!(fs::ioctl(cx, render, cmd, io), Ok(0));
        assert_eq!(guest_bytes(cx, io + 40, 24), [0xff; 24]);
    });
    assert_eq!(created, [(1, 0, PAGE), (2, 7, PAGE)]);
}

/// Only the type and number select a command: another type, or a number the render node does
/// not implement, is ENOTTY whatever the size, and touches nothing.
#[test]
fn unknown_types_and_numbers_stay_enotty() {
    let created = with_render(|cx, io, render| {
        write(cx, io, &blob());
        for cmd in [
            // Type 'e' with RESOURCE_CREATE_BLOB's number, at both sizes.
            0xc030654a,
            0xc038654a,
            VIRTGPU_WAIT,
            sized(VIRTGPU_WAIT, 48),
            // No virtio-gpu command has number 0x4c.
            0xc030644c,
        ] {
            assert_eq!(
                fs::ioctl(cx, render, cmd, io),
                Err(Errno::ENOTTY),
                "{cmd:#x}"
            );
        }
        assert_eq!(guest_bytes(cx, io, 48), blob());
    });
    assert!(created.is_empty());
}
