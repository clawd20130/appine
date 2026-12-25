//! Android Hardware Buffer mapping and private Venus worker connections.
use std::any::Any;
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::{self, NonNull};
use std::sync::{Arc, Mutex, mpsc};

use appine_kernel::errno::Errno;
use appine_kernel::gpu::{
    BLOB_MAPPABLE, BLOB_SHAREABLE, Blob, Context, Mapping, Renderer, Resource, SharedBuffer,
    valid_backing_fd,
};
use jni::objects::{GlobalRef, JClass, JValue};
use jni::{JNIEnv, JavaVM};

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct GpuRoute {
    uuid: [u8; 16],
    cpu_type: u32,
    gpu_type: u32,
}

unsafe extern "C" {
    fn appine_gpu_capset(caps: *mut u8) -> usize;
    fn appine_venus_worker(fd: i32);
    fn appine_gpu_open(fd: i32, probe: i32, dmabuf: i32, route: *mut GpuRoute) -> i32;
    fn appine_gpu_reverse_allocator(fd: i32, route: *const GpuRoute) -> i32;
    fn appine_gpu_allocate_export(
        mapper: *mut c_void,
        route: *const GpuRoute,
        size: u64,
        memory: *mut u64,
    ) -> *mut u8;
    fn appine_gpu_send_export(mapper: *mut c_void, memory: u64, fd: i32) -> i32;
    fn appine_gpu_submit(fd: i32, ring: u32, cmd: *const u8, len: usize, fence: *mut i32) -> i32;
    fn appine_gpu_create(
        fd: i32,
        id: u32,
        blob: u64,
        size: u64,
        flags: u32,
        kind: *mut i32,
        uuid: *mut u8,
        index: *mut u32,
        allocation: *mut u64,
        handle: *mut i32,
    ) -> i32;
    fn appine_gpu_import(fd: i32, id: u32, size: u64, ahb: i32) -> i32;
    fn appine_gpu_release(fd: i32, resource: u32);
    fn appine_mapper_create(route: *const GpuRoute) -> *mut c_void;
    fn appine_mapper_destroy(mapper: *mut c_void);
    fn appine_gpu_map(
        mapper: *mut c_void,
        fd: i32,
        blob: u64,
        size: u64,
        kind: i32,
        uuid: *const u8,
        index: u32,
        allocation: u64,
        memory: *mut u64,
        out_fd: *mut i32,
    ) -> *mut u8;
    fn appine_gpu_unmap(mapper: *mut c_void, memory: u64, base: *mut u8, size: usize);
    fn appine_gpu_receive_ahb(fd: i32) -> *mut c_void;
    fn appine_gpu_map_ahb(
        mapper: *mut c_void,
        buffer: *mut c_void,
        size: u64,
        uuid: *const u8,
        index: u32,
        allocation: u64,
        memory: *mut u64,
        out_fd: *mut i32,
    ) -> *mut u8;
    fn appine_gpu_export_dmabuf_fd(mapper: *mut c_void, memory: u64, size: u64) -> i32;
    fn appine_export_ahb(buffer: *mut c_void) -> i32;
    fn appine_ahb_release(buffer: *mut c_void);
}

/// `VIRGL_RESOURCE_FD_OPAQUE`: the blob's handle is a socket carrying its AHB.
const FD_OPAQUE: i32 = 1;

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_mthli_appine_GpuService_runWorker(
    _: JNIEnv,
    _: JClass,
    fd: i32,
) {
    // The Binder transaction transfers ownership of this fd to the sole worker.
    guarded!("GpuService.runWorker", (), {
        unsafe { appine_venus_worker(fd) }
    })
}

struct Service {
    vm: JavaVM,
    class: GlobalRef,
}

#[derive(Clone, Copy)]
enum ProbeRoute {
    Forward(GpuRoute),
    Reverse(GpuRoute),
}

struct Channel {
    fd: OwnedFd,
    service: Arc<Service>,
    connection: GlobalRef,
    probe: Option<ProbeRoute>,
}

impl Service {
    fn connect(self: &Arc<Self>, probe: bool, dmabuf: bool) -> Result<Channel, Errno> {
        let mut pair = [-1; 2];
        // SAFETY: socketpair initializes both slots on success and transfers ownership.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        } < 0
        {
            return Err(Errno::EMFILE);
        }
        let [fd, worker] = pair.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        let timeout = libc::timeval {
            tv_sec: 10,
            tv_usec: 0,
        };
        for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            if unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&raw const timeout).cast(),
                    size_of_val(&timeout) as _,
                )
            } != 0
            {
                return Err(Errno::EIO);
            }
        }
        let mut env = self.vm.attach_current_thread().map_err(|_| Errno::EIO)?;
        let class: &JClass = self.class.as_obj().into();
        let connection = env
            .call_static_method(
                class,
                "connect",
                "(I)Lio/github/mthli/appine/GpuConnection;",
                &[JValue::Int(worker.as_raw_fd())],
            )
            .and_then(|v| v.l())
            .and_then(|v| env.new_global_ref(v));
        drop(worker);
        let connection = connection.map_err(|_| {
            let _ = env.exception_clear();
            Errno::ENODEV
        })?;
        if connection.as_obj().is_null() {
            return Err(Errno::ENODEV);
        }
        let mut channel = Channel {
            fd,
            connection,
            service: self.clone(),
            probe: None,
        };
        let mut route = GpuRoute::default();
        let dmabuf = i32::from(dmabuf);
        match unsafe {
            appine_gpu_open(channel.fd.as_raw_fd(), i32::from(probe), dmabuf, &mut route)
        } {
            0 if probe && route.uuid != [0; 16] && route.cpu_type < 32 => {
                channel.probe = Some(ProbeRoute::Forward(route));
            }
            0 => (),
            1 if probe => channel.probe = Some(ProbeRoute::Reverse(route)),
            _ => return Err(Errno::ENODEV),
        }
        Ok(channel)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        unsafe {
            libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR);
        }
        if let Ok(mut env) = self.service.vm.attach_current_thread()
            && env
                .call_method(&self.connection, "close", "()V", &[])
                .is_err()
        {
            let _ = env.exception_clear();
        }
    }
}

struct Mapper(NonNull<c_void>);
// The mapper's instance/device and UUID are immutable. Vulkan permits independent
// memory objects to be allocated, mapped and destroyed from different threads.
unsafe impl Send for Mapper {}
unsafe impl Sync for Mapper {}
impl Drop for Mapper {
    fn drop(&mut self) {
        unsafe {
            appine_mapper_destroy(self.0.as_ptr());
        }
    }
}

struct AndroidRenderer {
    service: Arc<Service>,
    mapper: Arc<Mapper>,
    caps: Vec<u8>,
    reverse: Option<GpuRoute>,
    /// Effective dma-buf emulation switch: requires the user setting and the forward AHB route.
    dmabuf: bool,
}

/// The AHB behind a guest dma-buf's buffer, which the display imports; `None` for a buffer
/// that is not this renderer's. It lives as long as the buffer.
pub(super) fn ahb_of(buffer: &Arc<dyn SharedBuffer>) -> Option<NonNull<c_void>> {
    let buffer: &dyn Any = &**buffer;
    buffer.downcast_ref::<AhbBuffer>().map(|b| b.ahb)
}

pub(super) fn renderer(env: &mut JNIEnv, dmabuf: bool) -> Option<Arc<dyn Renderer>> {
    let class = env.find_class("io/github/mthli/appine/GpuService").ok()?;
    let service = Arc::new(Service {
        vm: env.get_java_vm().ok()?,
        class: env.new_global_ref(class).ok()?,
    });
    // The probe runs in the private renderer process. The socket deadline also
    // bounds a driver stall during probe cleanup.
    let probe = service.connect(true, false).ok()?.probe;
    let (mapper_route, reverse) = match probe {
        Some(ProbeRoute::Forward(route)) => (Some(route), None),
        Some(ProbeRoute::Reverse(route)) => (Some(route), Some(route)),
        None => (None, None),
    };
    let mapper = Arc::new(Mapper(NonNull::new(unsafe {
        appine_mapper_create(mapper_route.as_ref().map_or(ptr::null(), ptr::from_ref))
    })?));
    let mut caps = vec![0; unsafe { appine_gpu_capset(ptr::null_mut()) }];
    unsafe {
        appine_gpu_capset(caps.as_mut_ptr());
    }
    Some(Arc::new(AndroidRenderer {
        service,
        mapper,
        caps,
        dmabuf: dmabuf && reverse.is_none(),
        reverse,
    }))
}

impl Renderer for AndroidRenderer {
    fn capset(&self) -> &[u8] {
        &self.caps
    }
    fn dmabuf(&self) -> bool {
        self.dmabuf
    }
    fn open(&self) -> Result<Arc<dyn Context>, Errno> {
        let channel = self.service.connect(false, self.dmabuf)?;
        let fd = channel.fd.try_clone().map_err(|_| Errno::EMFILE)?;
        let lock = Arc::new(Mutex::new(()));
        let exports = self
            .reverse
            .map(|route| CpuExports::start(&channel, self.mapper.clone(), route))
            .transpose()?;
        let worker_lock = lock.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("venus-retire".into())
            .spawn(move || retire(channel, &worker_lock, rx))
            .map_err(|_| Errno::EAGAIN)?;
        Ok(Arc::new(AndroidContext {
            fd,
            lock,
            mapper: self.mapper.clone(),
            exports,
            tx,
        }))
    }
}

// Allocations exist before Venus creates the DRM blob. Transfer the CPU mapping
// to the VMA on create, or free it on vkFreeMemory / context disconnect.
struct CpuExports {
    pending: Arc<Mutex<HashMap<u64, Arc<Backing>>>>,
    socket: OwnedFd,
}

impl CpuExports {
    fn start(channel: &Channel, mapper: Arc<Mapper>, route: GpuRoute) -> Result<Self, Errno> {
        let socket = unsafe { appine_gpu_reverse_allocator(channel.fd.as_raw_fd(), &route) };
        if socket < 0 {
            return Err(Errno::EIO);
        }
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        let worker = socket.try_clone().map_err(|_| Errno::EMFILE)?;
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let table = pending.clone();
        std::thread::Builder::new()
            .name("venus-allocate".into())
            .spawn(move || Self::serve(worker, mapper, route, table))
            .map_err(|_| Errno::EAGAIN)?;
        Ok(Self { pending, socket })
    }

    fn serve(
        socket: OwnedFd,
        mapper: Arc<Mapper>,
        route: GpuRoute,
        pending: Arc<Mutex<HashMap<u64, Arc<Backing>>>>,
    ) {
        let fd = socket.as_raw_fd();
        let mut request = [0u64; 2];
        loop {
            let count = unsafe {
                libc::recv(
                    fd,
                    request.as_mut_ptr().cast(),
                    size_of_val(&request),
                    libc::MSG_TRUNC,
                )
            };
            if count < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            if count != size_of_val(&request) as isize {
                break;
            }
            let [id, size] = request;
            if size == 0 {
                pending.lock().unwrap().remove(&id);
                continue;
            }
            let mut memory = 0;
            let base =
                unsafe { appine_gpu_allocate_export(mapper.0.as_ptr(), &route, size, &mut memory) };
            let backing = NonNull::new(base).map(|base| {
                let raw_export =
                    unsafe { appine_gpu_export_dmabuf_fd(mapper.0.as_ptr(), memory, size) };
                let export_fd =
                    (raw_export >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw_export) });
                Arc::new(Backing {
                    base,
                    memory,
                    size: size as usize,
                    export_fd,
                    mapper: mapper.clone(),
                })
            });
            if let Some(backing) = &backing {
                let mut entries = pending.lock().unwrap();
                if entries.insert(id, backing.clone()).is_some() {
                    break;
                }
            }
            // Retain our own mapping until the driver finishes exporting it.
            let ready = u8::from(backing.is_some());
            if unsafe { libc::send(fd, (&raw const ready).cast(), 1, libc::MSG_NOSIGNAL) } != 1
                || backing.is_some()
                    && unsafe { appine_gpu_send_export(mapper.0.as_ptr(), memory, fd) } != 0
            {
                break;
            }
        }
        unsafe {
            libc::shutdown(fd, libc::SHUT_RDWR);
        }
        pending.lock().unwrap().clear();
    }
}

impl Drop for CpuExports {
    fn drop(&mut self) {
        unsafe {
            libc::shutdown(self.socket.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
}

struct AndroidContext {
    exports: Option<CpuExports>,
    fd: OwnedFd,
    lock: Arc<Mutex<()>>,
    mapper: Arc<Mapper>,
    tx: mpsc::Sender<Deferred>,
}
impl Drop for AndroidContext {
    fn drop(&mut self) {
        // Interrupt IPC immediately. The renderer drains outstanding GPU work before
        // destroying its Vulkan resources, and the retirement thread unbinds the service.
        unsafe {
            libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR);
        }
        let _ = self.tx.send(Deferred::Disconnect);
    }
}

enum Deferred {
    Fence(OwnedFd, Vec<Arc<dyn Resource>>),
    /// A resource to release, then the mapping that was its own (none for a shareable blob's,
    /// which its dma-buf holds).
    Release(u32, Option<Arc<Backing>>),
    Disconnect,
}
fn retire(channel: Channel, lock: &Mutex<()>, rx: mpsc::Receiver<Deferred>) {
    let mut channel = Some(channel);
    for job in rx {
        match job {
            Deferred::Fence(fd, buffers) => {
                let mut pfd = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                while unsafe { libc::poll(&mut pfd, 1, -1) } < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                }
                drop(buffers);
            }
            Deferred::Release(id, backing) => {
                if let Some(channel) = &channel
                    && let Ok(_guard) = lock.lock()
                {
                    unsafe {
                        appine_gpu_release(channel.fd.as_raw_fd(), id);
                    }
                }
                drop(backing);
            }
            Deferred::Disconnect => {
                channel.take();
            }
        }
    }
}

struct Backing {
    mapper: Arc<Mapper>,
    memory: u64,
    base: NonNull<u8>,
    size: usize,
    export_fd: Option<OwnedFd>,
}
// The mapping is freed only by its last owner. No Rust reference aliases its bytes.
unsafe impl Send for Backing {}
unsafe impl Sync for Backing {}
// SAFETY: the mapping is page-aligned (checked before a Backing is handed to the kernel) and
// lives as long as the Backing.
unsafe impl Mapping for Backing {
    fn base(&self) -> NonNull<u8> {
        self.base
    }
    fn size(&self) -> usize {
        self.size
    }
    fn backing_fd(&self) -> Option<(std::os::fd::RawFd, u64)> {
        let fd = self.export_fd.as_ref()?.as_raw_fd();
        valid_backing_fd(fd, 0, self.size).then_some((fd, 0))
    }
}
impl Drop for Backing {
    fn drop(&mut self) {
        unsafe {
            appine_gpu_unmap(
                self.mapper.0.as_ptr(),
                self.memory,
                self.base.as_ptr(),
                self.size,
            );
        }
    }
}
struct AndroidMapping {
    resource: u32,
    size: usize,
    backing: Option<Arc<Backing>>,
    tx: mpsc::Sender<Deferred>,
}
unsafe impl Mapping for AndroidMapping {
    fn base(&self) -> NonNull<u8> {
        self.backing.as_ref().unwrap().base
    }
    fn size(&self) -> usize {
        self.size
    }
    fn backing_fd(&self) -> Option<(std::os::fd::RawFd, u64)> {
        let fd = self
            .backing
            .as_ref()
            .and_then(|b| b.export_fd.as_ref())?
            .as_raw_fd();
        valid_backing_fd(fd, 0, self.size).then_some((fd, 0))
    }
}
impl Resource for AndroidMapping {}
impl Drop for AndroidMapping {
    fn drop(&mut self) {
        if let Some(backing) = self.backing.take() {
            let _ = self
                .tx
                .send(Deferred::Release(self.resource, Some(backing)));
        }
    }
}

/// The context's resource for a shareable blob or an imported dma-buf. Its memory belongs to the
/// AHB, which the guest's dma-buf holds ([`AhbBuffer`]).
struct ContextResource {
    resource: u32,
    tx: mpsc::Sender<Deferred>,
}
impl Resource for ContextResource {}
impl Drop for ContextResource {
    fn drop(&mut self) {
        let _ = self.tx.send(Deferred::Release(self.resource, None));
    }
}

/// The AHB of a shareable blob, received once when it is created: the buffer every guest
/// dma-buf of it shares, and that other contexts import. Mapped here if the blob is mappable.
struct AhbBuffer {
    ahb: NonNull<c_void>,
    size: u64,
    backing: Option<Arc<Backing>>,
}
// AHardwareBuffer references may be used and released from any thread.
unsafe impl Send for AhbBuffer {}
unsafe impl Sync for AhbBuffer {}
impl SharedBuffer for AhbBuffer {
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> Option<Arc<dyn Mapping>> {
        self.backing.clone().map(|b| b as Arc<dyn Mapping>)
    }
}
impl Drop for AhbBuffer {
    fn drop(&mut self) {
        unsafe {
            appine_ahb_release(self.ahb.as_ptr());
        }
    }
}

/// What `appine_gpu_create` reports about a blob.
struct Created {
    kind: i32,
    uuid: [u8; 16],
    index: u32,
    allocation: u64,
    handle: Option<OwnedFd>,
}

impl AndroidContext {
    /// The AHB of a shareable blob, mapped if it is mappable too; None to release it.
    fn shared(&self, size: u64, flags: u32, created: Created) -> Option<Arc<AhbBuffer>> {
        let handle = created.handle?;
        if created.kind != FD_OPAQUE {
            return None;
        }
        let ahb = NonNull::new(unsafe { appine_gpu_receive_ahb(handle.as_raw_fd()) })?;
        let mut buffer = AhbBuffer {
            ahb,
            size,
            backing: None,
        };
        if flags & BLOB_MAPPABLE != 0 {
            let mut memory = 0;
            let mut out_fd = -1;
            let base = unsafe {
                appine_gpu_map_ahb(
                    self.mapper.0.as_ptr(),
                    ahb.as_ptr(),
                    size,
                    created.uuid.as_ptr(),
                    created.index,
                    created.allocation,
                    &mut memory,
                    &mut out_fd,
                )
            };
            let export_fd = (out_fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(out_fd) });
            let backing = Arc::new(Backing {
                mapper: self.mapper.clone(),
                memory,
                base: NonNull::new(base)?,
                size: size as usize,
                export_fd,
            });
            if !(backing.base.as_ptr() as usize).is_multiple_of(4096) {
                return None;
            }
            buffer.backing = Some(backing);
        }
        Some(Arc::new(buffer))
    }
}

impl Context for AndroidContext {
    fn create(&self, resource: u32, blob: u64, size: u64, flags: u32) -> Result<Blob, Errno> {
        let _guard = self.lock.lock().map_err(|_| Errno::EIO)?;
        let fd = self.fd.as_raw_fd();
        let (mut kind, mut index, mut allocation, mut handle) = (0, 0, 0, -1);
        let mut uuid = [0; 16];
        let result = unsafe {
            appine_gpu_create(
                fd,
                resource,
                blob,
                size,
                flags,
                &mut kind,
                uuid.as_mut_ptr(),
                &mut index,
                &mut allocation,
                &mut handle,
            )
        };
        if result != 0 {
            return Err(Errno(result));
        }
        if flags & BLOB_SHAREABLE != 0 {
            let created = Created {
                kind,
                uuid,
                index,
                allocation,
                handle: (handle >= 0).then(|| unsafe { OwnedFd::from_raw_fd(handle) }),
            };
            if let Some(buffer) = self.shared(size, flags, created) {
                return Ok(Blob {
                    resource: Arc::new(ContextResource {
                        resource,
                        tx: self.tx.clone(),
                    }),
                    mapping: buffer.mapping(),
                    shared: Some(buffer),
                });
            }
            unsafe {
                appine_gpu_release(fd, resource);
            }
            return Err(Errno::EIO);
        }
        let backing = if handle < 0 {
            self.exports
                .as_ref()
                .and_then(|exports| exports.pending.lock().ok()?.remove(&blob))
        } else {
            let handle = unsafe { OwnedFd::from_raw_fd(handle) };
            let mut memory = 0;
            let mut out_fd = -1;
            let base = unsafe {
                appine_gpu_map(
                    self.mapper.0.as_ptr(),
                    handle.as_raw_fd(),
                    blob,
                    size,
                    kind,
                    uuid.as_ptr(),
                    index,
                    allocation,
                    &mut memory,
                    &mut out_fd,
                )
            };
            let export_fd = (out_fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(out_fd) });
            NonNull::new(base).map(|base| {
                Arc::new(Backing {
                    mapper: self.mapper.clone(),
                    memory,
                    base,
                    size: size as usize,
                    export_fd,
                })
            })
        };
        if let Some(backing) = backing
            && size <= backing.size as u64
            && (backing.base.as_ptr() as usize).is_multiple_of(4096)
        {
            // The resource lives as long as its guest mappings, as before dma-bufs.
            let mapping = Arc::new(AndroidMapping {
                resource,
                size: size as usize,
                backing: Some(backing),
                tx: self.tx.clone(),
            });
            return Ok(Blob {
                resource: mapping.clone(),
                mapping: Some(mapping),
                shared: None,
            });
        }
        unsafe {
            appine_gpu_release(fd, resource);
        }
        Err(Errno::EIO)
    }
    fn import(
        &self,
        resource: u32,
        buffer: &Arc<dyn SharedBuffer>,
    ) -> Result<Arc<dyn Resource>, Errno> {
        // Every shared buffer here is this renderer's: one per machine.
        let buffer: &dyn Any = &**buffer;
        let buffer = buffer.downcast_ref::<AhbBuffer>().ok_or(Errno::EINVAL)?;
        let _guard = self.lock.lock().map_err(|_| Errno::EIO)?;
        let socket = unsafe { appine_export_ahb(buffer.ahb.as_ptr()) };
        if socket < 0 {
            return Err(Errno::EIO);
        }
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        let result = unsafe {
            appine_gpu_import(
                self.fd.as_raw_fd(),
                resource,
                buffer.size,
                socket.as_raw_fd(),
            )
        };
        if result != 0 {
            return Err(Errno(result));
        }
        Ok(Arc::new(ContextResource {
            resource,
            tx: self.tx.clone(),
        }))
    }
    fn submit(
        &self,
        ring: u32,
        command: &[u8],
        fence: bool,
        buffers: Vec<Arc<dyn Resource>>,
    ) -> Result<Option<OwnedFd>, Errno> {
        let _guard = self.lock.lock().map_err(|_| Errno::EIO)?;
        let needs_fence = fence || !buffers.is_empty();
        let mut out = -1;
        let result = unsafe {
            appine_gpu_submit(
                self.fd.as_raw_fd(),
                ring,
                command.as_ptr(),
                command.len(),
                if needs_fence {
                    &mut out
                } else {
                    ptr::null_mut()
                },
            )
        };
        if result != 0 {
            return Err(Errno(result));
        }
        if !needs_fence {
            return Ok(None);
        }
        let fd = unsafe { OwnedFd::from_raw_fd(out) };
        if buffers.is_empty() {
            return Ok(Some(fd));
        }
        let guest = fence
            .then(|| fd.try_clone().map_err(|_| Errno::EMFILE))
            .transpose();
        self.tx
            .send(Deferred::Fence(fd, buffers))
            .map_err(|_| Errno::EIO)?;
        guest
    }
}
