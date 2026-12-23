//! Shared fuzzing harness: `wl_msg!` builder, `DisplaySink`, `HostFd` helpers, teardown/FD
//! verification, and a healthy parallel `CanaryClient`.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use appine_kernel::display::{DisplayBackend, DisplayConnection, HostFd};
use appine_kernel::dmabuf::DmaBuf;
use appine_kernel::errno::Errno;
use appine_kernel::gpu::{Mapping, SharedBuffer};
use appine_wayland::protocol::{
    WL_DISPLAY_ID, wl_buffer, wl_callback, wl_compositor, wl_display, wl_registry, wl_seat, wl_shm,
    wl_shm_pool, wl_surface, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use appine_wayland::wire::{HEADER_SIZE, WireDecoder, WireEncoder, peek_message};
use appine_wayland::{Compositor, DisplaySink, DmabufPlatform, Rect, WindowSummary};

/// Builds a [`WireEncoder`] with optional chained argument calls.
macro_rules! wl_msg {
    ($obj:expr, $op:expr) => {
        appine_wayland::wire::WireEncoder::new($obj, $op)
    };
    ($obj:expr, $op:expr; $($method:ident($($arg:expr),*)),+ $(,)?) => {{
        let mut enc = appine_wayland::wire::WireEncoder::new($obj, $op);
        $(enc.$method($($arg),*);)+
        enc
    }};
}
pub(crate) use wl_msg;

/// Lightweight panic-free [`DisplaySink`] for fuzzing.
#[derive(Default)]
pub struct FuzzSink {
    pub frame_requests: AtomicUsize,
    pub window_events: AtomicUsize,
    pub ime_events: AtomicUsize,
    pub clipboard_events: AtomicUsize,
}

impl FuzzSink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

impl DisplaySink for FuzzSink {
    fn request_frame(&self) {
        self.frame_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn on_windows_changed(&self, _windows: Vec<WindowSummary>, _active_id: Option<u64>) {
        self.window_events.fetch_add(1, Ordering::Relaxed);
    }

    fn on_ime_state(&self, _active: bool, _cursor_rect: Option<Rect>) {
        self.ime_events.fetch_add(1, Ordering::Relaxed);
    }

    fn on_guest_clipboard(&self, _text: String) {
        self.clipboard_events.fetch_add(1, Ordering::Relaxed);
    }
}

fn write_solid_bgra(fd: &OwnedFd, size: usize, bgra: [u8; 4]) {
    if size == 0 {
        return;
    }
    let mut data = vec![0u8; size];
    for px in data.chunks_exact_mut(4) {
        px.copy_from_slice(&bgra);
    }
    let _ = appine_hal::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET);
    let mut off = 0;
    while off < data.len() {
        off += appine_hal::write(fd.as_raw_fd(), &data[off..]).expect("memfd write");
    }
}

/// Creates a host memfd filled with repeating `bgra` pixels, optionally sealed with
/// `F_SEAL_SHRINK`.
pub fn make_memfd(size: usize, bgra: [u8; 4], seal: bool) -> OwnedFd {
    let flags = if seal {
        libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING
    } else {
        libc::MFD_CLOEXEC
    };
    let name = c"appine-fuzz-shm";
    // SAFETY: `name` is a valid NUL-terminated C string.
    let raw = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    assert!(raw >= 0, "memfd_create failed");
    // SAFETY: `raw` is a fresh fd owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    write_solid_bgra(&fd, size, bgra);
    if seal {
        // SAFETY: `fd` was created with `MFD_ALLOW_SEALING`.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) };
        assert_eq!(rc, 0, "F_ADD_SEALS(F_SEAL_SHRINK) failed");
    }
    fd
}

/// Resizes an existing unsealed memfd via `ftruncate`.
pub fn ftruncate_fd(fd: &OwnedFd, new_size: usize) {
    // SAFETY: `fd` is a valid open file descriptor.
    let rc = unsafe { libc::ftruncate(fd.as_raw_fd(), new_size as libc::off_t) };
    assert_eq!(rc, 0, "ftruncate({new_size}) failed");
}

/// Anonymous page-aligned memory standing in for a guest dma-buf's host mapping.
struct AnonMapping {
    base: NonNull<u8>,
    size: usize,
}
unsafe impl Send for AnonMapping {}
unsafe impl Sync for AnonMapping {}
unsafe impl Mapping for AnonMapping {
    fn base(&self) -> NonNull<u8> {
        self.base
    }
    fn size(&self) -> usize {
        self.size
    }
}
impl Drop for AnonMapping {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.size) };
    }
}

struct FuzzBuffer {
    size: u64,
    mapping: Option<Arc<AnonMapping>>,
}
impl SharedBuffer for FuzzBuffer {
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> Option<Arc<dyn Mapping>> {
        self.mapping.clone().map(|m| m as Arc<dyn Mapping>)
    }
}

/// A guest dma-buf of `size` bytes filled with `byte`, CPU-mapped only if `mapped`.
pub fn make_fuzz_dmabuf(size: usize, mapped: bool, byte: u8) -> Arc<DmaBuf> {
    let mapping = mapped.then(|| {
        let len = size.max(1).next_multiple_of(4096);
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        unsafe { base.cast::<u8>().write_bytes(byte, len) };
        Arc::new(AnonMapping {
            base: NonNull::new(base.cast()).unwrap(),
            size: len,
        })
    });
    DmaBuf::new(Arc::new(FuzzBuffer {
        size: size as u64,
        mapping,
    }))
}

/// Accepts every import whose width is even, as a host might refuse some layouts.
pub struct FuzzDmabufPlatform;

impl DmabufPlatform for FuzzDmabufPlatform {
    fn accepts(&self, _: &DmaBuf, _: u32, width: i32, _: i32, _: u32) -> bool {
        width % 2 == 0
    }
}

/// Counts open file descriptors in `/proc/self/fd` on Linux (returns `None` if unavailable).
pub fn open_fd_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd").ok().map(|it| it.count())
}

/// Creates a variety of valid and adversarial [`HostFd`] values for fuzzing.
pub fn make_fuzz_host_fd(kind: usize) -> HostFd {
    match kind % 6 {
        0 => HostFd::Memfd(make_memfd(4096, [0x11, 0x22, 0x33, 0xff], true)),
        1 => HostFd::Memfd(make_memfd(4096, [0x44, 0x55, 0x66, 0xff], false)),
        2 => HostFd::Memfd(make_memfd(0, [0, 0, 0, 0], false)),
        3 => HostFd::Memfd(make_memfd(16, [0xaa, 0xbb, 0xcc, 0xff], true)),
        4 => HostFd::Pipe(appine_hal::pipe_nonblock().expect("pipe_nonblock").0),
        _ => HostFd::Pipe(appine_hal::pipe_nonblock().expect("pipe_nonblock").1),
    }
}

/// Sends an encoded message on `conn` until complete or backpressured.
/// Returns `false` if the connection failed with a fatal error.
pub fn send_best_effort(conn: &dyn DisplayConnection, bytes: &[u8], mut fds: Vec<HostFd>) -> bool {
    let mut off = 0;
    while off < bytes.len() || !fds.is_empty() {
        match conn.send(&bytes[off..], &mut fds) {
            Ok(n) => {
                off += n;
                if n == 0 && fds.is_empty() {
                    break;
                }
            }
            Err(Errno::EAGAIN) => break,
            Err(_) => return false,
        }
    }
    true
}

/// Drains all currently queued wire events from `conn` into `(object_id, opcode, payload)` tuples.
pub fn drain_conn_events(conn: &dyn DisplayConnection) -> Vec<(u32, u16, Vec<u8>)> {
    let mut buf = Vec::new();
    while let Ok(msg) = conn.recv(65536, 16) {
        if msg.data.is_empty() && msg.fds.is_empty() {
            break;
        }
        buf.extend_from_slice(&msg.data);
    }
    let mut out = Vec::new();
    while let Ok(Some(hdr)) = peek_message(&buf) {
        let raw: Vec<u8> = buf.drain(..hdr.size).collect();
        out.push((hdr.object_id, hdr.opcode, raw[HEADER_SIZE..].to_vec()));
    }
    out
}

/// Returns the latest `xdg_surface.configure` serial for `xdg_surface_id` in `evs`.
pub fn latest_configure_serial(evs: &[(u32, u16, Vec<u8>)], xdg_surface_id: u32) -> Option<u32> {
    evs.iter().rev().find_map(|(oid, op, payload)| {
        if *oid == xdg_surface_id && *op == xdg_surface::EVT_CONFIGURE {
            let mut q = VecDeque::new();
            WireDecoder::new(payload, &mut q).u32().ok()
        } else {
            None
        }
    })
}

/// Verifies complete state reclamation, clean shutdown, `accept()` rejection after stop, and
/// bounded host FD count.
pub fn verify_teardown_and_fds(compositor: &Compositor, baseline_fds: Option<usize>, label: &str) {
    assert!(
        compositor.windows().is_empty(),
        "windows leaked after all clients disconnected ({label})"
    );
    assert!(
        compositor.snapshot().layers.is_empty(),
        "scene layers leaked after all clients disconnected ({label})"
    );
    assert!(
        !compositor.ime_active(),
        "IME remained active after all clients disconnected ({label})"
    );

    compositor.stop();
    assert!(
        matches!(compositor.accept(0, 0, 0), Err(Errno::ECONNREFUSED)),
        "accept after stop must return ECONNREFUSED ({label})"
    );

    if let (Some(before), Some(after)) = (baseline_fds, open_fd_count()) {
        assert!(
            after <= before + 64,
            "possible FD leak in {label}: before={before}, after={after}"
        );
    }
}

/// A well-behaved parallel "canary" Wayland client kept alive alongside rogue/fuzz clients to
/// verify compositor isolation, liveness, event delivery, and rendering integrity.
pub struct CanaryClient {
    conn: Arc<dyn DisplayConnection>,
    compositor: Arc<Compositor>,
    next_id: u32,
    rx_bytes: Vec<u8>,
    surface_id: u32,
    xdg_surface_id: u32,
    buffer_id: u32,
    pub window_id: u64,
    memfd: OwnedFd,
    buf_w: i32,
    buf_h: i32,
}

impl CanaryClient {
    pub fn connect_and_map(compositor: &Arc<Compositor>, w: i32, h: i32) -> Self {
        const TITLE: &str = "canary-healthy-window";
        let initial_bgra = [0x10, 0x80, 0xe0, 0xff];

        let conn = compositor
            .accept(1000, 1000, 9999)
            .expect("canary accept failed");
        compositor.flush();

        let mut this = Self {
            conn,
            compositor: Arc::clone(compositor),
            next_id: 2,
            rx_bytes: Vec::new(),
            surface_id: 0,
            xdg_surface_id: 0,
            buffer_id: 0,
            window_id: 0,
            memfd: make_memfd((w * h * 4) as usize, initial_bgra, true),
            buf_w: w,
            buf_h: h,
        };

        let reg = this.alloc_id();
        this.send(wl_msg!(WL_DISPLAY_ID, wl_display::REQ_GET_REGISTRY; u32(reg)));
        let globals: Vec<(u32, String, u32)> = this
            .roundtrip()
            .into_iter()
            .filter_map(|(oid, op, payload)| {
                if oid != reg || op != wl_registry::EVT_GLOBAL {
                    return None;
                }
                let mut q = VecDeque::new();
                let mut dec = WireDecoder::new(&payload, &mut q);
                Some((
                    dec.u32().unwrap(),
                    dec.string().unwrap(),
                    dec.u32().unwrap(),
                ))
            })
            .collect();

        let mut bind = |target: &str| -> u32 {
            let (name, iface, ver) = globals
                .iter()
                .find(|(_, i, _)| i == target)
                .unwrap_or_else(|| panic!("canary: missing global {target}"));
            let id = this.alloc_id();
            this.send(
                wl_msg!(reg, wl_registry::REQ_BIND; u32(*name), string(iface), u32(*ver), u32(id)),
            );
            id
        };
        let (comp_id, shm_id, seat_id, wm_id) = (
            bind("wl_compositor"),
            bind("wl_shm"),
            bind("wl_seat"),
            bind("xdg_wm_base"),
        );
        this.roundtrip();

        // Request pointer & keyboard so seat events reach the canary too.
        let (ptr_id, kb_id) = (this.alloc_id(), this.alloc_id());
        this.send(wl_msg!(seat_id, wl_seat::REQ_GET_POINTER; u32(ptr_id)));
        this.send(wl_msg!(seat_id, wl_seat::REQ_GET_KEYBOARD; u32(kb_id)));

        // Create surface + xdg_toplevel.
        this.surface_id = this.alloc_id();
        this.xdg_surface_id = this.alloc_id();
        let toplevel_id = this.alloc_id();
        this.send(wl_msg!(comp_id, wl_compositor::REQ_CREATE_SURFACE; u32(this.surface_id)));
        this.send(wl_msg!(wm_id, xdg_wm_base::REQ_GET_XDG_SURFACE; u32(this.xdg_surface_id), u32(this.surface_id)));
        this.send(wl_msg!(this.xdg_surface_id, xdg_surface::REQ_GET_TOPLEVEL; u32(toplevel_id)));
        this.send(wl_msg!(toplevel_id, xdg_toplevel::REQ_SET_TITLE; string(TITLE)));
        this.send(wl_msg!(this.surface_id, wl_surface::REQ_COMMIT));

        let evs = this.roundtrip();
        let serial = latest_configure_serial(&evs, this.xdg_surface_id)
            .expect("canary: expected initial xdg_surface.configure");
        this.send(wl_msg!(this.xdg_surface_id, xdg_surface::REQ_ACK_CONFIGURE; u32(serial)));

        // Create shm pool + buffer and map the window.
        let pool_id = this.alloc_id();
        this.buffer_id = this.alloc_id();
        let dup_fd = appine_hal::dup_owned(this.memfd.as_raw_fd()).unwrap();
        this.send(wl_msg!(shm_id, wl_shm::REQ_CREATE_POOL; u32(pool_id), fd(HostFd::Memfd(dup_fd)), i32(w * h * 4)));
        this.send(wl_msg!(pool_id, wl_shm_pool::REQ_CREATE_BUFFER; u32(this.buffer_id), i32(0), i32(w), i32(h), i32(w * 4), u32(wl_shm::FORMAT_XRGB8888)));

        this.attach_commit_color(initial_bgra);
        this.roundtrip();

        this.window_id = compositor
            .windows()
            .into_iter()
            .find(|win| win.title == TITLE)
            .expect("canary window must be mapped")
            .id;

        this
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn send(&self, enc: WireEncoder) {
        let (bytes, mut fds) = enc.finish();
        let mut off = 0;
        while off < bytes.len() || !fds.is_empty() {
            match self.conn.send(&bytes[off..], &mut fds) {
                Ok(n) => off += n,
                Err(Errno::EAGAIN) => self.compositor.flush(),
                Err(e) => panic!("canary client send failed unexpectedly: {e:?}"),
            }
        }
    }

    fn recv_available(&mut self) -> Vec<(u32, u16, Vec<u8>)> {
        loop {
            match self.conn.recv(65536, 32) {
                Ok(msg) if msg.data.is_empty() && msg.fds.is_empty() => {
                    panic!("canary client hit unexpected EOF (disconnected!)");
                }
                Ok(msg) => self.rx_bytes.extend_from_slice(&msg.data),
                Err(Errno::EAGAIN) => break,
                Err(e) => panic!("canary client recv error: {e:?}"),
            }
        }
        let mut out = Vec::new();
        while let Some(hdr) = peek_message(&self.rx_bytes).expect("canary wire event corrupt") {
            let raw: Vec<u8> = self.rx_bytes.drain(..hdr.size).collect();
            assert!(
                !(hdr.object_id == WL_DISPLAY_ID && hdr.opcode == wl_display::EVT_ERROR),
                "canary received wl_display.error!"
            );
            out.push((hdr.object_id, hdr.opcode, raw[HEADER_SIZE..].to_vec()));
        }
        out
    }

    pub fn roundtrip(&mut self) -> Vec<(u32, u16, Vec<u8>)> {
        let cb = self.alloc_id();
        self.send(wl_msg!(WL_DISPLAY_ID, wl_display::REQ_SYNC; u32(cb)));
        self.compositor.flush();
        let evs = self.recv_available();
        assert!(
            evs.iter()
                .any(|(oid, op, _)| *oid == cb && *op == wl_callback::EVT_DONE),
            "canary sync callback {cb} was not answered"
        );
        evs
    }

    fn attach_commit_color(&mut self, bgra: [u8; 4]) {
        write_solid_bgra(&self.memfd, (self.buf_w * self.buf_h * 4) as usize, bgra);
        self.send(
            wl_msg!(self.surface_id, wl_surface::REQ_ATTACH; u32(self.buffer_id), i32(0), i32(0)),
        );
        self.send(wl_msg!(self.surface_id, wl_surface::REQ_DAMAGE_BUFFER; i32(0), i32(0), i32(self.buf_w), i32(self.buf_h)));
        self.send(wl_msg!(self.surface_id, wl_surface::REQ_COMMIT));
    }

    /// Proves that the background `appine-wayland` worker thread itself is alive and not deadlocked
    /// by sending `wl_display.sync` and waiting on `DisplayConnection::wake_raw_fd()` WITHOUT
    /// calling `compositor.flush()`.
    pub fn verify_worker_alive(&mut self) {
        let cb = self.alloc_id();
        self.send(wl_msg!(WL_DISPLAY_ID, wl_display::REQ_SYNC; u32(cb)));

        let deadline = Instant::now() + Duration::from_secs(3);
        let wake_fd = self.conn.wake_raw_fd();
        loop {
            if self
                .recv_available()
                .iter()
                .any(|(oid, op, _)| *oid == cb && *op == wl_callback::EVT_DONE)
            {
                return;
            }
            let now = Instant::now();
            assert!(
                now < deadline,
                "appine-wayland worker thread appears dead or deadlocked (sync cb {cb} timed out)"
            );
            let rem_ms = deadline.duration_since(now).as_millis().min(50) as i32;
            if let Some(raw_fd) = wake_fd {
                let mut pfd = libc::pollfd {
                    fd: raw_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` points to a valid stack-allocated `pollfd`.
                let _ = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
                let _ = self.conn.drain_wake();
            } else {
                std::thread::yield_now();
            }
        }
    }

    /// Activates the canary window, commits a fresh color + frame callback, ticks VSync,
    /// verifies worker liveness + roundtrip + frame callback + buffer release + rendered RGBA pixels.
    pub fn verify_healthy(&mut self, color_seed: u8, vsync_ts: u32) {
        self.verify_worker_alive();

        let pending = self.roundtrip();
        if let Some(serial) = latest_configure_serial(&pending, self.xdg_surface_id) {
            self.send(wl_msg!(self.xdg_surface_id, xdg_surface::REQ_ACK_CONFIGURE; u32(serial)));
        }

        self.compositor.activate_window(self.window_id);
        let bgra = [
            color_seed.wrapping_mul(37).wrapping_add(13),
            color_seed.wrapping_mul(73).wrapping_add(29),
            color_seed.wrapping_mul(113).wrapping_add(47),
            0xff,
        ];

        let frame_cb = self.alloc_id();
        self.send(wl_msg!(self.surface_id, wl_surface::REQ_FRAME; u32(frame_cb)));
        self.attach_commit_color(bgra);
        self.compositor.flush();

        let snap = self.compositor.snapshot();
        let frame = snap
            .render_rgba()
            .expect("canary snapshot render_rgba failed");
        assert_eq!(frame.rgba.len(), (frame.width * frame.height * 4) as usize);

        // XRGB8888 little-endian [B, G, R, X] renders as [R, G, B, 0xff].
        let expected_rgba = [bgra[2], bgra[1], bgra[0], 0xff];
        assert_eq!(
            frame.pixel(0, 0),
            expected_rgba,
            "canary pixel (0,0) corrupted by rogue clients"
        );

        self.compositor.release_snapshot_buffers(&snap);
        self.compositor.on_vsync(vsync_ts);

        let evs = self.roundtrip();
        assert!(
            evs.iter()
                .any(|(oid, op, _)| *oid == frame_cb && *op == wl_callback::EVT_DONE),
            "canary did not receive wl_surface.frame callback on vsync"
        );
        assert!(
            evs.iter()
                .any(|(oid, op, _)| *oid == self.buffer_id && *op == wl_buffer::EVT_RELEASE),
            "canary did not receive wl_buffer.release after upload ack"
        );
    }

    pub fn close(self) {
        self.conn.close();
        self.compositor.flush();
    }
}
