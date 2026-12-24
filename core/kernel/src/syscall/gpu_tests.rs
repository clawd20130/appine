//! Unit tests for RESOURCE_CREATE_BLOB's command against a fake renderer: the command reaches the
//! context before the blob is created, as Linux's `virtio_gpu_resource_create_blob_ioctl` sends it.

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
const MAX_COMMAND: u32 = 1 << 20;
const PAGE: u64 = 4096;

/// What the fake host was asked to do, in order.
#[derive(Debug, PartialEq)]
enum Call {
    /// Resource id, blob id, size.
    Create(u32, u64, u64),
    /// Ring, command, whether a fence was asked for, number of buffers.
    Submit(u32, Vec<u8>, bool, usize),
}
type Calls = Arc<Mutex<Vec<Call>>>;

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
    calls: Calls,
}

impl Context for FakeContext {
    fn create(&self, resource: u32, blob: u64, size: u64) -> Result<Arc<dyn Mapping>, Errno> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Create(resource, blob, size));
        let len = size as usize;
        let base = appine_hal::map_anonymous(len, false).unwrap();
        Ok(Arc::new(Memory { base, len }))
    }

    fn submit(
        &self,
        ring: u32,
        command: &[u8],
        fence: bool,
        buffers: Vec<Arc<dyn Mapping>>,
    ) -> Result<Option<OwnedFd>, Errno> {
        let call = Call::Submit(ring, command.to_vec(), fence, buffers.len());
        self.calls.lock().unwrap().push(call);
        Ok(None)
    }
}

struct FakeRenderer {
    calls: Calls,
}

impl Renderer for FakeRenderer {
    fn capset(&self) -> &[u8] {
        &[]
    }
    fn open(&self) -> Result<Arc<dyn Context>, Errno> {
        Ok(Arc::new(FakeContext {
            calls: self.calls.clone(),
        }))
    }
}

/// Runs `run` as a guest with 1 MiB of scratch memory and the render node open with its Venus
/// context, on a kernel with the fake renderer. Returns what the host was asked to do.
fn with_render(run: impl FnOnce(&mut Cx<'_>, u64, i32)) -> Vec<Call> {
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
    let calls = Calls::default();
    let mut kernel = Kernel::new(crate::process::Tier::Interpreter);
    kernel.vfs = Some(Rc::new(
        Vfs::open_with_devices(&dir, true, false, false).unwrap(),
    ));
    kernel.gpu = Some(Arc::new(FakeRenderer {
        calls: calls.clone(),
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
    std::mem::take(&mut *calls.lock().unwrap())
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

/// RESOURCE_CREATE_BLOB at `io` of a mappable host-3D page with blob id 7 and the given pad,
/// cmd_size and cmd: the result and the struct as the kernel left it.
fn create(
    cx: &mut Cx<'_>,
    io: u64,
    render: i32,
    pad: u32,
    cmd_size: u32,
    cmd: u64,
) -> (Result<u64, Errno>, Vec<u8>) {
    let mut req = [0u8; 48];
    req[..4].copy_from_slice(&2u32.to_le_bytes());
    req[4..8].copy_from_slice(&1u32.to_le_bytes());
    req[16..24].copy_from_slice(&PAGE.to_le_bytes());
    req[24..28].copy_from_slice(&pad.to_le_bytes());
    req[28..32].copy_from_slice(&cmd_size.to_le_bytes());
    req[32..40].copy_from_slice(&cmd.to_le_bytes());
    req[40..48].copy_from_slice(&7u64.to_le_bytes());
    write(cx, io, &req);
    let result = fs::ioctl(cx, render, VIRTGPU_RESOURCE_CREATE_BLOB, io);
    (result, guest_bytes(cx, io, 48))
}

/// Mesa 26.2's Venus creates the blob of a VkDeviceMemory whose allocation may still be queued
/// on its ring with a command in the create: a 24-byte vkWaitRingSeqnoMESA. Linux sends the
/// command to the context ahead of the create, so the host has the memory when it makes the
/// blob: no fence, no buffers. A command pointer without a size is ignored, as on Linux.
#[test]
fn create_blob_runs_its_command_before_the_blob() {
    let command: Vec<u8> = (1..=24).collect();
    let calls = with_render(|cx, io, render| {
        write(cx, io + 256, &command);
        let (result, out) = create(cx, io, render, 0, 24, io + 256);
        assert_eq!(result, Ok(0));
        assert_eq!((u32_at(&out, 8), u32_at(&out, 12)), (1, 1));

        let (result, _) = create(cx, io, render, 0, 0, io + 256);
        assert_eq!(result, Ok(0));
    });
    assert_eq!(
        calls,
        [
            Call::Submit(0, command, false, 0),
            Call::Create(1, 7, PAGE),
            Call::Create(2, 7, PAGE),
        ]
    );
}

/// A command whose size is not a multiple of 4 or is larger than an EXECBUFFER's, a nonzero pad,
/// or a command the kernel cannot read fails before anything reaches the host.
#[test]
fn create_blob_rejects_bad_commands() {
    let calls = with_render(|cx, io, render| {
        write(cx, io + 256, &[0; 8]);
        for (pad, cmd_size) in [(0, 6), (0, MAX_COMMAND + 4), (1, 0), (1, 8)] {
            let (result, out) = create(cx, io, render, pad, cmd_size, io + 256);
            assert_eq!(result, Err(Errno::EINVAL), "pad {pad}, cmd_size {cmd_size}");
            assert_eq!(u32_at(&out, 8), 0);
        }
        // In the unmapped first page.
        let (result, out) = create(cx, io, render, 0, 8, 16);
        assert_eq!(result, Err(Errno::EFAULT));
        assert_eq!(u32_at(&out, 8), 0);
    });
    assert!(calls.is_empty());
}
