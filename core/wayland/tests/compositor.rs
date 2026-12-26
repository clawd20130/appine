//! Comprehensive headless protocol, scene-graph, and pixel verification tests for `appine-wayland`.

mod common;

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use appine_kernel::display::{DisplayBackend, DisplayConnection, HostFd};
use appine_kernel::errno::Errno;
use appine_wayland::keymap::{KEY_BACKSPACE, KEY_ENTER, MOD_CTRL, MOD_SHIFT};
use appine_wayland::protocol::{
    MIN_SERVER_OBJECT_ID, wl_buffer, wl_callback, wl_compositor, wl_data_device,
    wl_data_device_manager, wl_data_offer, wl_data_source, wl_display, wl_keyboard, wl_output,
    wl_pointer, wl_region, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_subcompositor,
    wl_subsurface, wl_surface, wl_touch, wp_fractional_scale_manager_v1, wp_fractional_scale_v1,
    wp_presentation, wp_presentation_feedback, wp_single_pixel_buffer_manager_v1, wp_viewport,
    wp_viewporter, xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
    zwp_confined_pointer_v1, zwp_locked_pointer_v1, zwp_pointer_constraints_v1,
    zwp_relative_pointer_manager_v1, zwp_relative_pointer_v1, zwp_text_input_manager_v3,
    zwp_text_input_v3, zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1,
};
use appine_wayland::wire::{Fixed, HEADER_SIZE, WireDecoder, WireEncoder, peek_message};
use appine_wayland::{
    Compositor, DisplaySink, LayerKind, OutputConfig, PresentTime, Rect, ShmError, SurfaceBuffer,
    WindowSummary,
};

// ---- Mock host DisplaySink ----

#[derive(Default)]
struct MockSink {
    frame_requests: AtomicUsize,
    vsync_requests: AtomicUsize,
    windows_history: Mutex<Vec<(Vec<WindowSummary>, Option<u64>)>>,
    ime_history: Mutex<Vec<(bool, Option<Rect>)>>,
    clipboard_history: Mutex<Vec<String>>,
}

impl MockSink {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn frames(&self) -> usize {
        self.frame_requests.load(Ordering::Acquire)
    }

    fn vsyncs(&self) -> usize {
        self.vsync_requests.load(Ordering::Acquire)
    }

    fn last_windows(&self) -> Option<(Vec<WindowSummary>, Option<u64>)> {
        self.windows_history.lock().unwrap().last().cloned()
    }

    fn ime_events(&self) -> Vec<(bool, Option<Rect>)> {
        self.ime_history.lock().unwrap().clone()
    }

    fn clipboard_events(&self) -> Vec<String> {
        self.clipboard_history.lock().unwrap().clone()
    }
}

impl DisplaySink for MockSink {
    fn request_frame(&self) {
        self.frame_requests.fetch_add(1, Ordering::AcqRel);
    }

    fn request_vsync(&self) {
        self.vsync_requests.fetch_add(1, Ordering::AcqRel);
    }

    fn on_windows_changed(&self, windows: Vec<WindowSummary>, active_id: Option<u64>) {
        self.windows_history
            .lock()
            .unwrap()
            .push((windows, active_id));
    }

    fn on_ime_state(&self, active: bool, cursor_rect: Option<Rect>) {
        self.ime_history.lock().unwrap().push((active, cursor_rect));
    }

    fn on_guest_clipboard(&self, text: String) {
        self.clipboard_history.lock().unwrap().push(text);
    }
}

// ---- Minimal headless Wayland test client ----

struct Event {
    object_id: u32,
    opcode: u16,
    payload: Vec<u8>,
}

struct TestClient {
    conn: Arc<dyn DisplayConnection>,
    compositor: Arc<Compositor>,
    next_id: u32,
    rx_bytes: Vec<u8>,
    rx_fds: VecDeque<HostFd>,
    events: VecDeque<Event>,
    eof: bool,
}

impl TestClient {
    fn connect(compositor: &Arc<Compositor>) -> Self {
        let conn = compositor.accept(1000, 1000, 42).unwrap();
        compositor.flush();
        Self {
            conn,
            compositor: Arc::clone(compositor),
            next_id: 2,
            rx_bytes: Vec::new(),
            rx_fds: VecDeque::new(),
            events: VecDeque::new(),
            eof: false,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn send(&self, enc: WireEncoder) {
        let (bytes, mut fds) = enc.finish();
        let n = self.conn.send(&bytes, &mut fds).unwrap();
        assert_eq!(n, bytes.len());
        assert!(fds.is_empty());
    }

    fn flush_and_drain(&mut self) {
        self.compositor.flush();
        loop {
            match self.conn.recv(65536, 32) {
                Ok(msg) if msg.data.is_empty() && msg.fds.is_empty() => {
                    self.eof = true;
                    break;
                }
                Ok(msg) => {
                    self.rx_bytes.extend_from_slice(&msg.data);
                    for fd in msg.fds {
                        self.rx_fds.push_back(fd);
                    }
                }
                Err(Errno::EAGAIN) => break,
                Err(e) => panic!("unexpected recv error: {e:?}"),
            }
        }
        while let Some(hdr) = peek_message(&self.rx_bytes).unwrap() {
            let raw: Vec<u8> = self.rx_bytes.drain(..hdr.size).collect();
            self.events.push_back(Event {
                object_id: hdr.object_id,
                opcode: hdr.opcode,
                payload: raw[HEADER_SIZE..].to_vec(),
            });
        }
    }

    fn pop_events(&mut self) -> Vec<Event> {
        self.flush_and_drain();
        self.events.drain(..).collect()
    }

    fn roundtrip(&mut self) -> Vec<Event> {
        let cb = self.alloc_id();
        let mut sync = WireEncoder::new(1, wl_display::REQ_SYNC);
        sync.u32(cb);
        self.send(sync);
        let evs = self.pop_events();
        assert!(
            evs.iter()
                .any(|e| e.object_id == cb && e.opcode == wl_callback::EVT_DONE),
            "expected wl_callback.done for sync cb {cb}"
        );
        assert!(
            evs.iter().any(|e| {
                e.object_id == 1 && e.opcode == wl_display::EVT_DELETE_ID && {
                    let mut q = VecDeque::new();
                    WireDecoder::new(&e.payload, &mut q).u32().unwrap() == cb
                }
            }),
            "expected wl_display.delete_id for sync cb {cb}"
        );
        evs
    }

    fn bind_all_globals(&mut self) -> BoundGlobals {
        let reg = self.alloc_id();
        let mut get_reg = WireEncoder::new(1, wl_display::REQ_GET_REGISTRY);
        get_reg.u32(reg);
        self.send(get_reg);
        let evs = self.roundtrip();

        let mut globals = Vec::new();
        for ev in &evs {
            if ev.object_id == reg && ev.opcode == wl_registry::EVT_GLOBAL {
                let mut q = VecDeque::new();
                let mut dec = WireDecoder::new(&ev.payload, &mut q);
                let name = dec.u32().unwrap();
                let iface = dec.string().unwrap();
                let ver = dec.u32().unwrap();
                globals.push((name, iface, ver));
            }
        }

        let mut bind = |iface_name: &str| -> u32 {
            let (name, iface, ver) = globals
                .iter()
                .find(|(_, i, _)| i == iface_name)
                .unwrap_or_else(|| panic!("global {iface_name} not advertised"));
            let id = self.alloc_id();
            let mut b = WireEncoder::new(reg, wl_registry::REQ_BIND);
            b.u32(*name).string(iface).u32(*ver).u32(id);
            self.send(b);
            id
        };

        let out = BoundGlobals {
            compositor: bind("wl_compositor"),
            subcompositor: bind("wl_subcompositor"),
            shm: bind("wl_shm"),
            output: bind("wl_output"),
            seat: bind("wl_seat"),
            xdg_wm_base: bind("xdg_wm_base"),
            decoration_mgr: bind("zxdg_decoration_manager_v1"),
            viewporter: bind("wp_viewporter"),
            fractional_scale_mgr: bind("wp_fractional_scale_manager_v1"),
            data_device_mgr: bind("wl_data_device_manager"),
            text_input_mgr: bind("zwp_text_input_manager_v3"),
            single_pixel_mgr: bind("wp_single_pixel_buffer_manager_v1"),
            presentation: bind("wp_presentation"),
            pointer_constraints: bind("zwp_pointer_constraints_v1"),
            relative_pointer_mgr: bind("zwp_relative_pointer_manager_v1"),
        };
        let _ = self.roundtrip();
        out
    }

    /// Creates a solid-color `wl_shm` buffer (little-endian BGRA/BGRX) and returns
    /// `(pool_id, buf_id, memfd)` so tests can inspect or mutate/truncate the backing fd.
    fn create_shm_buffer(
        &mut self,
        shm_id: u32,
        w: i32,
        h: i32,
        format: u32,
        bgra: [u8; 4],
        seal: bool,
    ) -> (u32, u32, OwnedFd) {
        let stride = w * 4;
        let size = (stride * h) as usize;
        let fd = make_memfd(size, bgra, seal);
        let dup_fd = appine_hal::dup_owned(fd.as_raw_fd()).unwrap();

        let pool_id = self.alloc_id();
        let mut cp = WireEncoder::new(shm_id, wl_shm::REQ_CREATE_POOL);
        cp.u32(pool_id).fd(HostFd::Memfd(dup_fd)).i32(size as i32);
        self.send(cp);

        let buf_id = self.alloc_id();
        let mut cb = WireEncoder::new(pool_id, wl_shm_pool::REQ_CREATE_BUFFER);
        cb.u32(buf_id).i32(0).i32(w).i32(h).i32(stride).u32(format);
        self.send(cb);

        (pool_id, buf_id, fd)
    }

    /// Creates a mapped `xdg_toplevel` with `zxdg_toplevel_decoration_v1` and returns
    /// `(surface_id, xdg_surface_id, toplevel_id, dec_id, configure_w, configure_h, dec_mode)`.
    fn create_configured_toplevel(
        &mut self,
        g: &BoundGlobals,
        title: &str,
        app_id: &str,
        parent: Option<u32>,
    ) -> (u32, u32, u32, u32, i32, i32, u32) {
        let surf = self.alloc_id();
        let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
        cs.u32(surf);
        self.send(cs);

        let xdg = self.alloc_id();
        let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
        gx.u32(xdg).u32(surf);
        self.send(gx);

        let tl = self.alloc_id();
        let mut gt = WireEncoder::new(xdg, xdg_surface::REQ_GET_TOPLEVEL);
        gt.u32(tl);
        self.send(gt);

        if let Some(p) = parent {
            let mut sp = WireEncoder::new(tl, xdg_toplevel::REQ_SET_PARENT);
            sp.u32(p);
            self.send(sp);
        }

        let mut st = WireEncoder::new(tl, xdg_toplevel::REQ_SET_TITLE);
        st.string(title);
        self.send(st);

        let mut sa = WireEncoder::new(tl, xdg_toplevel::REQ_SET_APP_ID);
        sa.string(app_id);
        self.send(sa);

        let dec = self.alloc_id();
        let mut gd = WireEncoder::new(
            g.decoration_mgr,
            zxdg_decoration_manager_v1::REQ_GET_TOPLEVEL_DECORATION,
        );
        gd.u32(dec).u32(tl);
        self.send(gd);

        // Initial empty commit triggers configure sequence.
        self.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
        let evs = self.roundtrip();

        let mut cfg_w = -1;
        let mut cfg_h = -1;
        let mut dec_mode = 0;
        let mut serial = 0;
        for ev in &evs {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&ev.payload, &mut q);
            if ev.object_id == dec && ev.opcode == zxdg_toplevel_decoration_v1::EVT_CONFIGURE {
                dec_mode = d.u32().unwrap();
            } else if ev.object_id == tl && ev.opcode == xdg_toplevel::EVT_CONFIGURE {
                cfg_w = d.i32().unwrap();
                cfg_h = d.i32().unwrap();
            } else if ev.object_id == xdg && ev.opcode == xdg_surface::EVT_CONFIGURE {
                serial = d.u32().unwrap();
            }
        }
        assert!(serial != 0, "expected xdg_surface.configure serial");

        let mut ack = WireEncoder::new(xdg, xdg_surface::REQ_ACK_CONFIGURE);
        ack.u32(serial);
        self.send(ack);
        (surf, xdg, tl, dec, cfg_w, cfg_h, dec_mode)
    }

    fn attach_and_commit(&mut self, surf: u32, buf: u32, damage: Option<Rect>) {
        let mut att = WireEncoder::new(surf, wl_surface::REQ_ATTACH);
        att.u32(buf).i32(0).i32(0);
        self.send(att);
        if let Some(r) = damage {
            let mut dmg = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
            dmg.i32(r.x).i32(r.y).i32(r.width).i32(r.height);
            self.send(dmg);
        }
        self.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    }
}

struct BoundGlobals {
    compositor: u32,
    subcompositor: u32,
    shm: u32,
    output: u32,
    seat: u32,
    xdg_wm_base: u32,
    decoration_mgr: u32,
    viewporter: u32,
    fractional_scale_mgr: u32,
    data_device_mgr: u32,
    text_input_mgr: u32,
    single_pixel_mgr: u32,
    presentation: u32,
    pointer_constraints: u32,
    relative_pointer_mgr: u32,
}

fn make_memfd(size: usize, bgra: [u8; 4], seal: bool) -> OwnedFd {
    let flags = if seal {
        libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING
    } else {
        libc::MFD_CLOEXEC
    };
    let raw = unsafe { libc::memfd_create(c"test-shm".as_ptr(), flags) };
    assert!(raw >= 0);
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut data = vec![0u8; size];
    for px in data.chunks_exact_mut(4) {
        px.copy_from_slice(&bgra);
    }
    let mut off = 0;
    while off < data.len() {
        let n = appine_hal::write(fd.as_raw_fd(), &data[off..]).unwrap();
        off += n;
    }
    appine_hal::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET).unwrap();
    if seal {
        let r = unsafe {
            libc::fcntl(
                fd.as_raw_fd(),
                libc::F_ADD_SEALS,
                libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
            )
        };
        assert_eq!(r, 0);
    }
    fd
}

// ---- Tests ----

#[test]
fn toplevel_ssd_rendering_damage_release_and_vsync() {
    let sink = MockSink::new();
    // 200x100 physical @ 2.0x -> 100x50 logical
    let comp = Compositor::new(OutputConfig::new(200, 100, 240), sink.clone());
    let mut client = TestClient::connect(&comp);
    let g = client.bind_all_globals();

    let (surf, _xdg, _tl, _dec, cfg_w, cfg_h, dec_mode) =
        client.create_configured_toplevel(&g, "Hello", "org.appine.test", None);
    assert_eq!((cfg_w, cfg_h), (100, 50));
    assert_eq!(dec_mode, zxdg_toplevel_decoration_v1::MODE_SERVER_SIDE);

    // Create a sealed XRGB8888 red buffer ([B=0, G=0, R=255, X=0] -> RGBA [255,0,0,255]).
    let (_pool, buf, _fd) = client.create_shm_buffer(
        g.shm,
        100,
        50,
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 255, 0],
        true,
    );

    // Queue a wl_surface.frame callback alongside first commit.
    let frame_cb = client.alloc_id();
    let mut fr = WireEncoder::new(surf, wl_surface::REQ_FRAME);
    fr.u32(frame_cb);
    client.send(fr);

    client.attach_and_commit(surf, buf, None);
    let _ = client.roundtrip();

    // Window list reported to DisplaySink.
    let (wins, active) = sink.last_windows().unwrap();
    assert_eq!(wins.len(), 1);
    assert_eq!(wins[0].title, "Hello");
    assert_eq!(wins[0].app_id, "org.appine.test");
    assert!(wins[0].active);
    assert_eq!(active, Some(wins[0].id));
    assert!(sink.frames() >= 1);

    // Snapshot & pixel check (XRGB8888 forces alpha = 255).
    let snap = comp.snapshot();
    assert_eq!(snap.layers.len(), 1);
    assert_eq!(snap.layers[0].kind, LayerKind::Toplevel);
    assert_eq!(
        snap.layers[0].damage_bounds(),
        Some(Rect::new(0, 0, 100, 50))
    );
    let rendered = snap.render_rgba().unwrap();
    assert_eq!((rendered.width, rendered.height), (100, 50));
    assert_eq!(rendered.pixel(50, 25), [255, 0, 0, 255]);

    // Release buffer and verify wl_buffer.release arrives AND damage clears.
    comp.release_snapshot_buffers(&snap);
    let evs = client.roundtrip();
    assert!(
        evs.iter()
            .any(|e| e.object_id == buf && e.opcode == wl_buffer::EVT_RELEASE),
        "expected wl_buffer.release after upload"
    );
    assert_eq!(comp.snapshot().layers[0].damage_bounds(), None);

    // VSync fires wl_surface.frame callback + delete_id.
    comp.on_vsync(12345);
    let evs = client.roundtrip();
    assert!(evs.iter().any(|e| {
        e.object_id == frame_cb && e.opcode == wl_callback::EVT_DONE && {
            let mut q = VecDeque::new();
            WireDecoder::new(&e.payload, &mut q).u32().unwrap() == 12345
        }
    }));

    // Reuse the SAME wl_buffer with partial damage + saturating i32::MAX damage test.
    client.attach_and_commit(surf, buf, Some(Rect::new(10, 5, 20, 15)));
    let _ = client.roundtrip();
    let snap2 = comp.snapshot();
    assert_eq!(
        snap2.layers[0].damage_bounds(),
        Some(Rect::new(10, 5, 20, 15))
    );

    // Reused buffer MUST receive a second wl_buffer.release!
    comp.release_snapshot_buffers(&snap2);
    let evs = client.roundtrip();
    assert!(
        evs.iter()
            .any(|e| e.object_id == buf && e.opcode == wl_buffer::EVT_RELEASE),
        "reused wl_buffer must receive wl_buffer.release on frame 2"
    );

    // Test wl_surface.damage(0, 0, i32::MAX, i32::MAX) clamping without overflow.
    let mut big_dmg = WireEncoder::new(surf, wl_surface::REQ_DAMAGE);
    big_dmg.i32(0).i32(0).i32(i32::MAX).i32(i32::MAX);
    client.send(big_dmg);
    client.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = client.roundtrip();
    assert_eq!(
        comp.snapshot().layers[0].damage_bounds(),
        Some(Rect::new(0, 0, 100, 50))
    );

    comp.stop();
}

#[test]
fn unsealed_shm_truncation_never_crashes_and_disconnects_offender() {
    let sink = MockSink::new();
    let comp = Compositor::new(OutputConfig::new(64, 64, 120), sink);

    // Good client stays healthy while bad client gets disconnected.
    let mut good = TestClient::connect(&comp);
    let gg = good.bind_all_globals();
    let (gsurf, ..) = good.create_configured_toplevel(&gg, "Good", "good", None);
    let (_gp, gbuf, _) = good.create_shm_buffer(
        gg.shm,
        64,
        64,
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 0],
        false,
    );
    good.attach_and_commit(gsurf, gbuf, None);
    let _ = good.roundtrip();

    let mut bad = TestClient::connect(&comp);
    let bg = bad.bind_all_globals();
    let (bsurf, ..) = bad.create_configured_toplevel(&bg, "Bad", "bad", None);
    let (_bp, bbuf, bfd) = bad.create_shm_buffer(
        bg.shm,
        64,
        64,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        false,
    );
    bad.attach_and_commit(bsurf, bbuf, None);
    let _ = bad.roundtrip();

    // Truncate bad client's unsealed memfd AFTER commit!
    assert_eq!(unsafe { libc::ftruncate(bfd.as_raw_fd(), 16) }, 0);

    // Rendering snapshot must return Err(ShmError::Truncated), NEVER SIGBUS!
    let snap = comp.snapshot();
    assert_eq!(snap.render_rgba().unwrap_err(), ShmError::Truncated);

    // Report shm error -> disconnects bad client with WL_SHM_ERROR_INVALID_FD.
    comp.report_shm_error(snap.layers[0].buffer.release_token(), "truncated shm");
    let bad_evs = bad.pop_events();
    assert!(
        bad.eof,
        "offending client should see EOF after protocol error"
    );
    assert!(bad_evs.iter().any(|e| {
        e.object_id == 1 && e.opcode == wl_display::EVT_ERROR && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let _obj = d.u32().unwrap();
            let code = d.u32().unwrap();
            code == wl_shm::ERR_INVALID_FD
        }
    }));

    // Good client is completely unaffected and is now active again!
    let _ = good.roundtrip();
    let rendered = comp.snapshot().render_rgba().unwrap();
    assert_eq!(rendered.pixel(10, 10), [0, 255, 0, 255]);

    comp.stop();
}

#[test]
fn unconfigured_buffer_and_invalid_object_produce_protocol_errors() {
    let comp = Compositor::new(OutputConfig::new(64, 64, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let surf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(surf);
    c.send(cs);
    let xdg = c.alloc_id();
    let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx.u32(xdg).u32(surf);
    c.send(gx);
    let tl = c.alloc_id();
    let mut gt = WireEncoder::new(xdg, xdg_surface::REQ_GET_TOPLEVEL);
    gt.u32(tl);
    c.send(gt);

    // Attach buffer WITHOUT waiting for initial configure + ack -> protocol error!
    let (_p, buf, _fd) =
        c.create_shm_buffer(g.shm, 64, 64, wl_shm::FORMAT_XRGB8888, [1, 2, 3, 0], true);
    c.attach_and_commit(surf, buf, None);
    let evs = c.pop_events();
    assert!(c.eof);
    assert!(evs.iter().any(|e| {
        e.object_id == 1 && e.opcode == wl_display::EVT_ERROR && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let obj = d.u32().unwrap();
            let code = d.u32().unwrap();
            obj == xdg && code == xdg_surface::ERR_UNCONFIGURED_BUFFER
        }
    }));

    comp.stop();
}

#[test]
fn synchronized_subsurface_commit_position_and_z_order() {
    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (parent, ..) = c.create_configured_toplevel(&g, "Parent", "parent", None);
    // Parent is opaque blue [B=255, G=0, R=0, X=0]
    let (_p1, pbuf, _) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        true,
    );
    c.attach_and_commit(parent, pbuf, None);
    let _ = c.roundtrip();

    // Child subsurface: red 20x20 at (10, 10), synchronized by default.
    let child = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(child);
    c.send(cs);

    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(child).u32(parent);
    c.send(gs);

    let mut pos = WireEncoder::new(sub, wl_subsurface::REQ_SET_POSITION);
    pos.i32(10).i32(10);
    c.send(pos);

    let (_p2, cbuf, _) =
        c.create_shm_buffer(g.shm, 20, 20, wl_shm::FORMAT_XRGB8888, [0, 0, 255, 0], true);
    c.attach_and_commit(child, cbuf, None);
    let _ = c.roundtrip();

    // Because child is synchronized, committing child alone must NOT show it yet!
    let frame_before = comp.snapshot().render_rgba().unwrap();
    assert_eq!(frame_before.pixel(15, 15), [0, 0, 255, 255]); // still blue parent

    // Committing parent atomically applies child's cached buffer + position!
    c.send(WireEncoder::new(parent, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    let frame_after = comp.snapshot().render_rgba().unwrap();
    assert_eq!(frame_after.pixel(15, 15), [255, 0, 0, 255]); // red child on top
    assert_eq!(frame_after.pixel(5, 5), [0, 0, 255, 255]); // blue parent outside child

    // Place child below parent and commit parent -> parent occludes child.
    let mut pb = WireEncoder::new(sub, wl_subsurface::REQ_PLACE_BELOW);
    pb.u32(parent);
    c.send(pb);
    c.send(WireEncoder::new(parent, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    let frame_below = comp.snapshot().render_rgba().unwrap();
    assert_eq!(frame_below.pixel(15, 15), [0, 0, 255, 255]);

    comp.stop();
}

#[test]
fn xdg_popup_constraint_clamping_and_grab_dismissal() {
    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (parent_surf, parent_xdg, ..) = c.create_configured_toplevel(&g, "App", "app", None);
    let (_p1, pbuf, _) =
        c.create_shm_buffer(g.shm, 100, 100, wl_shm::FORMAT_XRGB8888, [0, 0, 0, 0], true);
    c.attach_and_commit(parent_surf, pbuf, None);
    let _ = c.roundtrip();

    // Positioner near bottom-right corner (90, 90) with size 40x30 and SLIDE_X | SLIDE_Y.
    let pos = c.alloc_id();
    let mut cp = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_CREATE_POSITIONER);
    cp.u32(pos);
    c.send(cp);
    let mut ss = WireEncoder::new(pos, xdg_positioner::REQ_SET_SIZE);
    ss.i32(40).i32(30);
    c.send(ss);
    let mut sar = WireEncoder::new(pos, xdg_positioner::REQ_SET_ANCHOR_RECT);
    sar.i32(90).i32(90).i32(1).i32(1);
    c.send(sar);
    let mut sa = WireEncoder::new(pos, xdg_positioner::REQ_SET_ANCHOR);
    sa.u32(xdg_positioner::ANCHOR_BOTTOM_RIGHT);
    c.send(sa);
    let mut sg = WireEncoder::new(pos, xdg_positioner::REQ_SET_GRAVITY);
    sg.u32(xdg_positioner::GRAVITY_BOTTOM_RIGHT);
    c.send(sg);
    let mut sc = WireEncoder::new(pos, xdg_positioner::REQ_SET_CONSTRAINT_ADJUSTMENT);
    sc.u32(xdg_positioner::CONSTRAINT_SLIDE_X | xdg_positioner::CONSTRAINT_SLIDE_Y);
    c.send(sc);

    let psurf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(psurf);
    c.send(cs);
    let pxdg = c.alloc_id();
    let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx.u32(pxdg).u32(psurf);
    c.send(gx);
    let popup = c.alloc_id();
    let mut gp = WireEncoder::new(pxdg, xdg_surface::REQ_GET_POPUP);
    gp.u32(popup).u32(parent_xdg).u32(pos);
    c.send(gp);

    let mut grab = WireEncoder::new(popup, xdg_popup::REQ_GRAB);
    grab.u32(g.seat).u32(1);
    c.send(grab);
    c.send(WireEncoder::new(psurf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();

    // Verify popup was clamped inside 100x100 -> (60, 70, 40, 30).
    let mut rect = None;
    let mut serial = 0;
    for ev in &evs {
        let mut q = VecDeque::new();
        let mut d = WireDecoder::new(&ev.payload, &mut q);
        if ev.object_id == popup && ev.opcode == xdg_popup::EVT_CONFIGURE {
            rect = Some(Rect::new(
                d.i32().unwrap(),
                d.i32().unwrap(),
                d.i32().unwrap(),
                d.i32().unwrap(),
            ));
        } else if ev.object_id == pxdg && ev.opcode == xdg_surface::EVT_CONFIGURE {
            serial = d.u32().unwrap();
        }
    }
    assert_eq!(rect, Some(Rect::new(60, 70, 40, 30)));

    let mut ack = WireEncoder::new(pxdg, xdg_surface::REQ_ACK_CONFIGURE);
    ack.u32(serial);
    c.send(ack);
    let (_p2, pop_buf, _) = c.create_shm_buffer(
        g.shm,
        40,
        30,
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 255, 0],
        true,
    );
    c.attach_and_commit(psurf, pop_buf, None);
    let _ = c.roundtrip();

    let rendered = comp.snapshot().render_rgba().unwrap();
    assert_eq!(rendered.pixel(70, 80), [255, 255, 0, 255]); // yellow popup at clamped pos

    // Clicking outside the popup at (10, 10) dismisses it with xdg_popup.popup_done!
    comp.pointer_motion(10.0, 10.0, 1);
    comp.pointer_button(0x110, true, 2);
    let evs = c.roundtrip();
    assert!(
        evs.iter()
            .any(|e| e.object_id == popup && e.opcode == xdg_popup::EVT_POPUP_DONE),
        "expected xdg_popup.popup_done on click outside grabbed popup"
    );

    comp.stop();
}

#[test]
fn fractional_scale_and_viewporter_cropping() {
    // 300x150 @ 1.5x (180/120) -> 200x100 logical
    let comp = Compositor::new(OutputConfig::new(300, 150, 180), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (surf, .., cfg_w, cfg_h, _) = c.create_configured_toplevel(&g, "Scaled", "scaled", None);
    assert_eq!((cfg_w, cfg_h), (200, 100));

    let fs = c.alloc_id();
    let mut gfs = WireEncoder::new(
        g.fractional_scale_mgr,
        wp_fractional_scale_manager_v1::REQ_GET_FRACTIONAL_SCALE,
    );
    gfs.u32(fs).u32(surf);
    c.send(gfs);

    let evs = c.roundtrip();
    assert!(evs.iter().any(|e| {
        e.object_id == fs && e.opcode == wp_fractional_scale_v1::EVT_PREFERRED_SCALE && {
            let mut q = VecDeque::new();
            WireDecoder::new(&e.payload, &mut q).u32().unwrap() == 180
        }
    }));

    // Create 4x4 buffer whose right half (x=2..4) is green and left half (x=0..2) is red.
    let size = 4 * 4 * 4;
    let raw = unsafe { libc::memfd_create(c"vp".as_ptr(), libc::MFD_CLOEXEC) };
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut pixels = vec![0u8; size];
    for y in 0..4 {
        for x in 0..4 {
            let idx = (y * 4 + x) * 4;
            if x < 2 {
                pixels[idx..idx + 4].copy_from_slice(&[0, 0, 255, 255]); // red
            } else {
                pixels[idx..idx + 4].copy_from_slice(&[0, 255, 0, 255]); // green
            }
        }
    }
    appine_hal::write(fd.as_raw_fd(), &pixels).unwrap();
    let pool = c.alloc_id();
    let mut cp = WireEncoder::new(g.shm, wl_shm::REQ_CREATE_POOL);
    cp.u32(pool).fd(HostFd::Memfd(fd)).i32(size as i32);
    c.send(cp);
    let buf = c.alloc_id();
    let mut cb = WireEncoder::new(pool, wl_shm_pool::REQ_CREATE_BUFFER);
    cb.u32(buf)
        .i32(0)
        .i32(4)
        .i32(4)
        .i32(16)
        .u32(wl_shm::FORMAT_ARGB8888);
    c.send(cb);

    // Crop source to right half (x=2, y=0, w=2, h=4) and scale destination to 200x100.
    let vp = c.alloc_id();
    let mut gvp = WireEncoder::new(g.viewporter, wp_viewporter::REQ_GET_VIEWPORT);
    gvp.u32(vp).u32(surf);
    c.send(gvp);
    let mut ss = WireEncoder::new(vp, wp_viewport::REQ_SET_SOURCE);
    ss.fixed(Fixed::from_i32(2))
        .fixed(Fixed::from_i32(0))
        .fixed(Fixed::from_i32(2))
        .fixed(Fixed::from_i32(4));
    c.send(ss);
    let mut sd = WireEncoder::new(vp, wp_viewport::REQ_SET_DESTINATION);
    sd.i32(200).i32(100);
    c.send(sd);

    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    let rendered = comp.snapshot().render_rgba().unwrap();
    // Entire 200x100 logical output should sample the cropped green half!
    assert_eq!(rendered.pixel(0, 0), [0, 255, 0, 255]);
    assert_eq!(rendered.pixel(199, 99), [0, 255, 0, 255]);

    // Output scale change emits updated preferred_scale + wl_output.scale + xdg_toplevel.configure!
    comp.set_output(OutputConfig::new(300, 150, 240));
    let evs = c.roundtrip();
    assert!(evs.iter().any(|e| {
        e.object_id == fs && e.opcode == wp_fractional_scale_v1::EVT_PREFERRED_SCALE && {
            let mut q = VecDeque::new();
            WireDecoder::new(&e.payload, &mut q).u32().unwrap() == 240
        }
    }));
    assert!(evs.iter().any(|e| {
        e.object_id == g.output && e.opcode == wl_output::EVT_SCALE && {
            let mut q = VecDeque::new();
            WireDecoder::new(&e.payload, &mut q).i32().unwrap() == 2
        }
    }));

    comp.stop();
}

#[test]
fn seat_keyboard_keymap_pointer_cursor_touch_and_multi_client_stack() {
    let sink = MockSink::new();
    let comp = Compositor::new(OutputConfig::new(100, 100, 120), sink.clone());

    let mut c1 = TestClient::connect(&comp);
    let g1 = c1.bind_all_globals();
    let (s1, ..) = c1.create_configured_toplevel(&g1, "Win1", "win1", None);
    let (_p1, b1, _) = c1.create_shm_buffer(
        g1.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        true,
    );
    c1.attach_and_commit(s1, b1, None);

    // Bind wl_keyboard, wl_pointer, wl_touch on client 1.
    let kb1 = c1.alloc_id();
    let mut gk = WireEncoder::new(g1.seat, wl_seat::REQ_GET_KEYBOARD);
    gk.u32(kb1);
    c1.send(gk);
    let ptr1 = c1.alloc_id();
    let mut gp = WireEncoder::new(g1.seat, wl_seat::REQ_GET_POINTER);
    gp.u32(ptr1);
    c1.send(gp);
    let touch1 = c1.alloc_id();
    let mut gt = WireEncoder::new(g1.seat, wl_seat::REQ_GET_TOUCH);
    gt.u32(touch1);
    c1.send(gt);

    let evs1 = c1.roundtrip();
    // Verify keymap event + sealed memfd received.
    let km_size = evs1
        .iter()
        .find_map(|e| {
            if e.object_id == kb1 && e.opcode == wl_keyboard::EVT_KEYMAP {
                let mut q = VecDeque::new();
                let mut d = WireDecoder::new(&e.payload, &mut q);
                let fmt = d.u32().unwrap();
                let sz = d.u32().unwrap();
                assert_eq!(fmt, wl_keyboard::KEYMAP_FORMAT_XKB_V1);
                Some(sz)
            } else {
                None
            }
        })
        .expect("expected wl_keyboard.keymap event");
    let HostFd::Memfd(km_fd) = c1.rx_fds.pop_front().expect("expected keymap memfd") else {
        panic!("expected HostFd::Memfd for keymap");
    };
    let mut km_bytes = vec![0u8; km_size as usize];
    assert_eq!(
        appine_hal::read(km_fd.as_raw_fd(), &mut km_bytes).unwrap(),
        km_size as usize
    );
    assert_eq!(
        *km_bytes.last().unwrap(),
        0,
        "keymap must be NUL-terminated"
    );
    assert!(
        std::str::from_utf8(&km_bytes[..km_bytes.len() - 1])
            .unwrap()
            .starts_with("xkb_keymap {")
    );

    // Verify keyboard enter + key + modifiers + pointer + cursor + touch.
    comp.key(30, true, 100); // KEY_A
    comp.modifiers(1, 0, 0, 0);
    comp.pointer_motion(20.0, 30.0, 101);
    comp.pointer_button(0x110, true, 102);
    comp.pointer_axis(false, 15.0, 1, wl_pointer::AXIS_SOURCE_WHEEL, 103);
    comp.touch_down(7, 40.0, 50.0, 104);
    comp.touch_motion(7, 42.0, 52.0, 105);
    comp.touch_up(7, 106);
    comp.touch_frame();

    let evs = c1.roundtrip();
    assert!(
        evs.iter()
            .any(|e| e.object_id == kb1 && e.opcode == wl_keyboard::EVT_KEY)
    );
    assert!(
        evs.iter()
            .any(|e| e.object_id == kb1 && e.opcode == wl_keyboard::EVT_MODIFIERS)
    );
    assert!(
        evs.iter()
            .any(|e| e.object_id == ptr1 && e.opcode == wl_pointer::EVT_ENTER)
    );
    assert!(
        evs.iter()
            .any(|e| e.object_id == ptr1 && e.opcode == wl_pointer::EVT_BUTTON)
    );
    assert!(
        evs.iter()
            .any(|e| e.object_id == ptr1 && e.opcode == wl_pointer::EVT_AXIS_VALUE120)
    );
    assert!(
        evs.iter()
            .any(|e| e.object_id == touch1 && e.opcode == wl_touch::EVT_DOWN)
    );
    assert!(
        evs.iter()
            .any(|e| e.object_id == touch1 && e.opcode == wl_touch::EVT_UP)
    );

    // Attach client cursor surface (white 4x4, hotspot 1,1) and verify rendered at (19..23, 29..33).
    // Touch above hid the cursor; pointer motion re-shows it before verifying cursor rendering.
    comp.pointer_motion(20.0, 30.0, 107);
    let cur_surf = c1.alloc_id();
    let mut cs = WireEncoder::new(g1.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(cur_surf);
    c1.send(cs);
    let (_pc, cbuf, _) = c1.create_shm_buffer(
        g1.shm,
        4,
        4,
        wl_shm::FORMAT_ARGB8888,
        [255, 255, 255, 255],
        true,
    );
    c1.attach_and_commit(cur_surf, cbuf, None);
    let mut sc = WireEncoder::new(ptr1, wl_pointer::REQ_SET_CURSOR);
    sc.u32(1).u32(cur_surf).i32(1).i32(1);
    c1.send(sc);
    let _ = c1.roundtrip();
    let snap = comp.snapshot();
    assert!(snap.has_client_cursor);
    let rendered = snap.render_rgba().unwrap();
    assert_eq!(rendered.pixel(20, 30), [255, 255, 255, 255]); // white cursor
    assert_eq!(rendered.pixel(10, 10), [0, 0, 255, 255]); // blue window

    // Second client maps Win2 -> becomes active; switching back to Win1 restores focus;
    // closing Win2's connection restores Win1 cleanly.
    let mut c2 = TestClient::connect(&comp);
    let g2 = c2.bind_all_globals();
    let (s2, _, tl2, ..) = c2.create_configured_toplevel(&g2, "Win2", "win2", None);
    let (_p2, b2, _) = c2.create_shm_buffer(
        g2.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 0],
        true,
    );
    c2.attach_and_commit(s2, b2, None);
    let _ = c2.roundtrip();

    let wins = comp.windows();
    assert_eq!(wins.len(), 2);
    assert_eq!(wins[0].title, "Win1");
    assert!(!wins[0].active);
    assert_eq!(wins[1].title, "Win2");
    assert!(wins[1].active);

    // Switch back to Win1 via activate_window.
    comp.activate_window(wins[0].id);
    assert_eq!(
        comp.snapshot().render_rgba().unwrap().pixel(10, 10),
        [0, 0, 255, 255]
    );

    // Send xdg_toplevel.close to Win2.
    comp.close_window(wins[1].id);
    let c2_evs = c2.roundtrip();
    assert!(
        c2_evs
            .iter()
            .any(|e| e.object_id == tl2 && e.opcode == xdg_toplevel::EVT_CLOSE)
    );

    // Disconnect client 2 cleanly -> only Win1 remains.
    c2.conn.close();
    comp.flush();
    assert_eq!(comp.windows().len(), 1);
    assert_eq!(comp.windows()[0].title, "Win1");
    assert!(comp.windows()[0].active);

    comp.stop();
}

#[test]
fn child_dialog_centers_over_parent_without_hiding_it() {
    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (p_surf, _, p_tl, ..) = c.create_configured_toplevel(&g, "Main", "main", None);
    let (_p1, b1, _) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        true,
    );
    c.attach_and_commit(p_surf, b1, None);
    let _ = c.roundtrip();

    // Child dialog gets (0, 0) configure so it picks its own 40x20 size.
    let (d_surf, .., cfg_w, cfg_h, _) =
        c.create_configured_toplevel(&g, "Dialog", "dialog", Some(p_tl));
    assert_eq!((cfg_w, cfg_h), (0, 0));
    let (_p2, b2, _) =
        c.create_shm_buffer(g.shm, 40, 20, wl_shm::FORMAT_XRGB8888, [0, 0, 255, 0], true);
    c.attach_and_commit(d_surf, b2, None);
    let _ = c.roundtrip();

    let snap = comp.snapshot();
    assert_eq!(snap.layers.len(), 2);
    assert_eq!(snap.layers[0].kind, LayerKind::Toplevel);
    assert_eq!(snap.layers[1].kind, LayerKind::Dialog);
    assert_eq!(snap.layers[1].dst_rect, Rect::new(30, 40, 40, 20));

    let frame = snap.render_rgba().unwrap();
    assert_eq!(frame.pixel(5, 5), [0, 0, 255, 255]); // blue parent visible behind dialog
    assert_eq!(frame.pixel(50, 50), [255, 0, 0, 255]); // red centered dialog on top

    comp.stop();
}

#[test]
fn shm_pool_resize_and_premultiplied_alpha_blending() {
    let comp = Compositor::new(OutputConfig::new(20, 20, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (parent, ..) = c.create_configured_toplevel(&g, "Blend", "blend", None);
    // Start with a 10x10 pool, grow backing fd + wl_shm_pool.resize to 20x20.
    let small_size = 10 * 10 * 4;
    let big_size = 20 * 20 * 4;
    let fd = make_memfd(small_size, [0, 0, 200, 255], false);
    let dup_fd = appine_hal::dup_owned(fd.as_raw_fd()).unwrap();
    let pool = c.alloc_id();
    let mut cp = WireEncoder::new(g.shm, wl_shm::REQ_CREATE_POOL);
    cp.u32(pool)
        .fd(HostFd::Memfd(dup_fd))
        .i32(small_size as i32);
    c.send(cp);
    let _ = c.roundtrip();

    // Grow backing file to 20x20 opaque red (R=200, G=0, B=0).
    let mut big_pixels = vec![0u8; big_size];
    for px in big_pixels.chunks_exact_mut(4) {
        px.copy_from_slice(&[0, 0, 200, 0]);
    }
    appine_hal::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET).unwrap();
    appine_hal::write(fd.as_raw_fd(), &big_pixels).unwrap();

    let mut resize = WireEncoder::new(pool, wl_shm_pool::REQ_RESIZE);
    resize.i32(big_size as i32);
    c.send(resize);
    let pbuf = c.alloc_id();
    let mut cb = WireEncoder::new(pool, wl_shm_pool::REQ_CREATE_BUFFER);
    cb.u32(pbuf)
        .i32(0)
        .i32(20)
        .i32(20)
        .i32(20 * 4)
        .u32(wl_shm::FORMAT_XRGB8888);
    c.send(cb);
    c.attach_and_commit(parent, pbuf, None);

    // Desync subsurface with premultiplied ~50% green (alpha=128, premultiplied G=128, B=0, R=0).
    let child = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(child);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(child).u32(parent);
    c.send(gs);
    c.send(WireEncoder::new(sub, wl_subsurface::REQ_SET_DESYNC));

    let (_cp, cbuf, _) = c.create_shm_buffer(
        g.shm,
        10,
        10,
        wl_shm::FORMAT_ARGB8888,
        [0, 128, 0, 128],
        true,
    );
    c.attach_and_commit(child, cbuf, None);
    let _ = c.roundtrip();

    let frame = comp.snapshot().render_rgba().unwrap();
    // Background outside child is pure (200, 0, 0, 255).
    assert_eq!(frame.pixel(15, 15), [200, 0, 0, 255]);
    // Inside child: R = 0 + 200 * (255-128)/255 = 100, G = 128, B = 0, A = 255.
    assert_eq!(frame.pixel(5, 5), [100, 128, 0, 255]);

    comp.stop();
}

#[test]
fn nested_popup_topmost_destroy_rule_and_reposition() {
    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (parent_surf, parent_xdg, ..) = c.create_configured_toplevel(&g, "Menu", "menu", None);
    let (_p, pbuf, _) =
        c.create_shm_buffer(g.shm, 100, 100, wl_shm::FORMAT_XRGB8888, [0, 0, 0, 0], true);
    c.attach_and_commit(parent_surf, pbuf, None);
    let _ = c.roundtrip();

    // Helper positioner: 20x20 at (10, 10).
    let pos1 = c.alloc_id();
    let mut cp = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_CREATE_POSITIONER);
    cp.u32(pos1);
    c.send(cp);
    let mut ss = WireEncoder::new(pos1, xdg_positioner::REQ_SET_SIZE);
    ss.i32(20).i32(20);
    c.send(ss);
    let mut sar = WireEncoder::new(pos1, xdg_positioner::REQ_SET_ANCHOR_RECT);
    sar.i32(10).i32(10).i32(1).i32(1);
    c.send(sar);
    let mut sg = WireEncoder::new(pos1, xdg_positioner::REQ_SET_GRAVITY);
    sg.u32(xdg_positioner::GRAVITY_BOTTOM_RIGHT);
    c.send(sg);

    // Popup 1
    let ps1 = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(ps1);
    c.send(cs);
    let px1 = c.alloc_id();
    let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx.u32(px1).u32(ps1);
    c.send(gx);
    let pop1 = c.alloc_id();
    let mut gp = WireEncoder::new(px1, xdg_surface::REQ_GET_POPUP);
    gp.u32(pop1).u32(parent_xdg).u32(pos1);
    c.send(gp);
    c.send(WireEncoder::new(ps1, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    // Reposition popup 1 via v3 request with token 77.
    let mut off = WireEncoder::new(pos1, xdg_positioner::REQ_SET_OFFSET);
    off.i32(5).i32(5);
    c.send(off);
    let mut rep = WireEncoder::new(pop1, xdg_popup::REQ_REPOSITION);
    rep.u32(pos1).u32(77);
    c.send(rep);
    let evs = c.roundtrip();
    assert!(evs.iter().any(|e| {
        e.object_id == pop1 && e.opcode == xdg_popup::EVT_REPOSITIONED && {
            let mut q = VecDeque::new();
            WireDecoder::new(&e.payload, &mut q).u32().unwrap() == 77
        }
    }));

    // Create child Popup 2 parented to Popup 1.
    let ps2 = c.alloc_id();
    let mut cs2 = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs2.u32(ps2);
    c.send(cs2);
    let px2 = c.alloc_id();
    let mut gx2 = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx2.u32(px2).u32(ps2);
    c.send(gx2);
    let pop2 = c.alloc_id();
    let mut gp2 = WireEncoder::new(px2, xdg_surface::REQ_GET_POPUP);
    gp2.u32(pop2).u32(px1).u32(pos1);
    c.send(gp2);
    let _ = c.roundtrip();

    // Destroying pop1 while child pop2 still exists -> ERR_NOT_THE_TOPMOST_POPUP!
    c.send(WireEncoder::new(pop1, xdg_popup::REQ_DESTROY));
    let evs = c.pop_events();
    assert!(c.eof);
    assert!(evs.iter().any(|e| {
        e.object_id == 1 && e.opcode == wl_display::EVT_ERROR && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let _obj = d.u32().unwrap();
            let code = d.u32().unwrap();
            code == xdg_wm_base::ERR_NOT_THE_TOPMOST_POPUP
        }
    }));

    comp.stop();
}

#[test]
fn empty_input_region_passes_pointer_through_to_parent() {
    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (parent, ..) = c.create_configured_toplevel(&g, "Host", "host", None);
    let (_p1, pbuf, _) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 255, 0],
        true,
    );
    c.attach_and_commit(parent, pbuf, None);

    let ptr = c.alloc_id();
    let mut gp = WireEncoder::new(g.seat, wl_seat::REQ_GET_POINTER);
    gp.u32(ptr);
    c.send(gp);

    // Overlay subsurface covering (0..100, 0..100) with an EMPTY wl_region input_region.
    let overlay = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(overlay);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(overlay).u32(parent);
    c.send(gs);
    let empty_reg = c.alloc_id();
    let mut cr = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_REGION);
    cr.u32(empty_reg);
    c.send(cr);
    let mut sir = WireEncoder::new(overlay, wl_surface::REQ_SET_INPUT_REGION);
    sir.u32(empty_reg);
    c.send(sir);
    let (_p2, obuf, _) =
        c.create_shm_buffer(g.shm, 100, 100, wl_shm::FORMAT_ARGB8888, [0, 0, 0, 0], true);
    c.attach_and_commit(overlay, obuf, None);
    c.send(WireEncoder::new(parent, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    // Pointer motion at (50, 50) must enter `parent`, NOT `overlay`!
    comp.pointer_motion(50.0, 50.0, 10);
    let evs = c.roundtrip();
    let entered = evs.iter().find_map(|e| {
        if e.object_id == ptr && e.opcode == wl_pointer::EVT_ENTER {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let _serial = d.u32().unwrap();
            Some(d.u32().unwrap())
        } else {
            None
        }
    });
    assert_eq!(entered, Some(parent));

    comp.stop();
}

#[test]
fn set_fullscreen_before_initial_commit_coalesces_into_single_configure() {
    let comp = Compositor::new(OutputConfig::new(120, 80, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let surf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(surf);
    c.send(cs);
    let xdg = c.alloc_id();
    let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx.u32(xdg).u32(surf);
    c.send(gx);
    let tl = c.alloc_id();
    let mut gt = WireEncoder::new(xdg, xdg_surface::REQ_GET_TOPLEVEL);
    gt.u32(tl);
    c.send(gt);

    // Request fullscreen BEFORE initial empty commit -> must NOT emit configure prematurely!
    let mut fs = WireEncoder::new(tl, xdg_toplevel::REQ_SET_FULLSCREEN);
    fs.u32(0);
    c.send(fs);
    let pre_evs = c.roundtrip();
    assert!(
        !pre_evs
            .iter()
            .any(|e| e.object_id == xdg && e.opcode == xdg_surface::EVT_CONFIGURE),
        "must not send xdg_surface.configure before initial empty commit"
    );

    // Initial empty commit emits exactly ONE configure with STATE_FULLSCREEN.
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    let xdg_cfgs = evs
        .iter()
        .filter(|e| e.object_id == xdg && e.opcode == xdg_surface::EVT_CONFIGURE)
        .count();
    assert_eq!(xdg_cfgs, 1);

    let saw_fs_state = evs.iter().any(|e| {
        e.object_id == tl && e.opcode == xdg_toplevel::EVT_CONFIGURE && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let w = d.i32().unwrap();
            let h = d.i32().unwrap();
            let states = d.array().unwrap();
            w == 120
                && h == 80
                && states.chunks_exact(4).any(|c| {
                    u32::from_ne_bytes(c.try_into().unwrap()) == xdg_toplevel::STATE_FULLSCREEN
                })
        }
    });
    assert!(
        saw_fs_state,
        "expected STATE_FULLSCREEN in initial configure"
    );

    comp.stop();
}

#[test]
fn text_input_v3_lifecycle_cjk_preedit_commit_delete_and_keyboard_fallback() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let kb = c.alloc_id();
    let mut gk = WireEncoder::new(g.seat, wl_seat::REQ_GET_KEYBOARD);
    gk.u32(kb);
    c.send(gk);

    let (surf, _xdg, _tl, _dec, _, _, _) =
        c.create_configured_toplevel(&g, "Editor", "editor", None);
    let (_p, buf, _) = c.create_shm_buffer(g.shm, 200, 120, wl_shm::FORMAT_XRGB8888, [0; 4], true);
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // Bind zwp_text_input_v3 while surface already holds keyboard focus -> immediate enter(surf).
    let ti = c.alloc_id();
    let mut gti = WireEncoder::new(
        g.text_input_mgr,
        zwp_text_input_manager_v3::REQ_GET_TEXT_INPUT,
    );
    gti.u32(ti).u32(g.seat);
    c.send(gti);
    let enter_evs = c.roundtrip();
    let entered = enter_evs.iter().find_map(|e| {
        if e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_ENTER {
            let mut q = VecDeque::new();
            Some(WireDecoder::new(&e.payload, &mut q).u32().unwrap())
        } else {
            None
        }
    });
    assert_eq!(entered, Some(surf));
    assert!(!comp.ime_active(), "must stay inactive before commit");

    // Enable + cursor rect + CJK surrounding text ("你好世界", cursor after "你好" = 6 bytes).
    c.send(WireEncoder::new(ti, zwp_text_input_v3::REQ_ENABLE));
    let mut cr = WireEncoder::new(ti, zwp_text_input_v3::REQ_SET_CURSOR_RECTANGLE);
    cr.i32(12).i32(34).i32(2).i32(18);
    c.send(cr);
    let mut st = WireEncoder::new(ti, zwp_text_input_v3::REQ_SET_SURROUNDING_TEXT);
    st.string("你好世界").i32(6).i32(6);
    c.send(st);
    let _ = c.roundtrip();
    assert!(!comp.ime_active(), "double-buffered until commit");

    c.send(WireEncoder::new(ti, zwp_text_input_v3::REQ_COMMIT));
    let _ = c.roundtrip();
    assert!(comp.ime_active());
    assert_eq!(
        sink.ime_events().last().copied(),
        Some((true, Some(Rect::new(12, 34, 2, 18))))
    );

    // Preedit + Commit CJK text -> done(serial = 1).
    assert!(comp.ime_preedit(Some("nihao"), 5, 5));
    comp.ime_commit_or_fallback("你好", 0, 100);
    // Delete 1 UTF-16 char before cursor ("好" = 3 UTF-8 bytes).
    comp.ime_delete_surrounding_or_fallback(1, 0, 101);
    let ime_evs = c.roundtrip();

    let preedit = ime_evs.iter().find_map(|e| {
        if e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_PREEDIT_STRING {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            Some((d.opt_string().unwrap(), d.i32().unwrap(), d.i32().unwrap()))
        } else {
            None
        }
    });
    assert_eq!(preedit, Some((Some("nihao".to_owned()), 5, 5)));

    let committed = ime_evs.iter().find_map(|e| {
        if e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_COMMIT_STRING {
            let mut q = VecDeque::new();
            Some(WireDecoder::new(&e.payload, &mut q).opt_string().unwrap())
        } else {
            None
        }
    });
    assert_eq!(committed, Some(Some("你好".to_owned())));

    let deleted = ime_evs.iter().find_map(|e| {
        if e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_DELETE_SURROUNDING_TEXT {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            Some((d.u32().unwrap(), d.u32().unwrap()))
        } else {
            None
        }
    });
    assert_eq!(deleted, Some((3, 0)));

    let done_serials: Vec<u32> = ime_evs
        .iter()
        .filter_map(|e| {
            if e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_DONE {
                let mut q = VecDeque::new();
                Some(WireDecoder::new(&e.payload, &mut q).u32().unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(done_serials, vec![1, 1, 1]);

    // Latched Ctrl + "c" and lone "\n" must bypass text-input-v3 and route via wl_keyboard!
    comp.ime_commit_or_fallback("c", MOD_CTRL, 102);
    comp.ime_commit_or_fallback("\n", 0, 103);
    let kb_evs = c.roundtrip();
    assert!(
        !kb_evs
            .iter()
            .any(|e| e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_COMMIT_STRING),
        "Ctrl+c and Enter must not go through commit_string"
    );
    let key_codes: Vec<(u32, u32)> = kb_evs
        .iter()
        .filter_map(|e| {
            if e.object_id == kb && e.opcode == wl_keyboard::EVT_KEY {
                let mut q = VecDeque::new();
                let mut d = WireDecoder::new(&e.payload, &mut q);
                let _serial = d.u32().unwrap();
                let _time = d.u32().unwrap();
                Some((d.u32().unwrap(), d.u32().unwrap()))
            } else {
                None
            }
        })
        .collect();
    // 'c' = evdev 46, Enter = KEY_ENTER (28).
    assert_eq!(
        key_codes,
        vec![(46, 1), (46, 0), (KEY_ENTER, 1), (KEY_ENTER, 0)]
    );

    // Disable text_input -> ASCII commit & delete fall back to wl_keyboard (Shift+A, Backspace).
    c.send(WireEncoder::new(ti, zwp_text_input_v3::REQ_DISABLE));
    c.send(WireEncoder::new(ti, zwp_text_input_v3::REQ_COMMIT));
    let _ = c.roundtrip();
    assert!(!comp.ime_active());
    assert_eq!(sink.ime_events().last().copied(), Some((false, None)));

    comp.ime_commit_or_fallback("A", 0, 104);
    comp.ime_delete_surrounding_or_fallback(1, 0, 105);
    let fb_evs = c.roundtrip();
    let saw_shift_mod = fb_evs.iter().any(|e| {
        e.object_id == kb && e.opcode == wl_keyboard::EVT_MODIFIERS && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let _serial = d.u32().unwrap();
            d.u32().unwrap() == MOD_SHIFT
        }
    });
    assert!(saw_shift_mod, "uppercase 'A' fallback must set MOD_SHIFT");
    let fb_keys: Vec<u32> = fb_evs
        .iter()
        .filter_map(|e| {
            if e.object_id == kb && e.opcode == wl_keyboard::EVT_KEY {
                let mut q = VecDeque::new();
                let mut d = WireDecoder::new(&e.payload, &mut q);
                let _serial = d.u32().unwrap();
                let _time = d.u32().unwrap();
                let code = d.u32().unwrap();
                let state = d.u32().unwrap();
                (state == 1).then_some(code)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(fb_keys, vec![30, KEY_BACKSPACE]); // KEY_A = 30, KEY_BACKSPACE = 14

    // Re-enable, then map a second client's toplevel -> first client gets leave & IME deactivates.
    c.send(WireEncoder::new(ti, zwp_text_input_v3::REQ_ENABLE));
    c.send(WireEncoder::new(ti, zwp_text_input_v3::REQ_COMMIT));
    let _ = c.roundtrip();
    assert!(comp.ime_active());

    let mut c2 = TestClient::connect(&comp);
    let g2 = c2.bind_all_globals();
    let (s2, _, _, _, _, _, _) = c2.create_configured_toplevel(&g2, "Second", "second", None);
    let (_p2, b2, _) =
        c2.create_shm_buffer(g2.shm, 200, 120, wl_shm::FORMAT_XRGB8888, [0; 4], true);
    c2.attach_and_commit(s2, b2, None);
    let _ = c2.roundtrip();

    assert!(!comp.ime_active());
    let leave_evs = c.roundtrip();
    assert!(
        leave_evs
            .iter()
            .any(|e| e.object_id == ti && e.opcode == zwp_text_input_v3::EVT_LEAVE),
        "first client must receive zwp_text_input_v3.leave when second window takes focus"
    );

    comp.stop();
}

#[test]
fn pointer_delta_cursor_visibility_and_axis_auto_enter() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 100, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let ptr = c.alloc_id();
    let mut gp = WireEncoder::new(g.seat, wl_seat::REQ_GET_POINTER);
    gp.u32(ptr);
    c.send(gp);

    let (surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "Scroll", "scroll", None);
    let (_p, buf, _) = c.create_shm_buffer(g.shm, 200, 100, wl_shm::FORMAT_XRGB8888, [0; 4], true);
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // Hiding cursor (Direct Touch mode) removes cursor_pos from snapshot and requests a frame.
    let frames_before = sink.frames();
    comp.set_cursor_visible(false);
    assert_eq!(comp.snapshot().cursor_pos, None);
    assert!(sink.frames() > frames_before);

    // Axis scroll before any prior pointer_motion auto-enters the surface and delivers scroll.
    comp.pointer_axis(false, 12.5, 0, wl_pointer::AXIS_SOURCE_FINGER, 50);
    let axis_evs = c.roundtrip();
    assert!(
        axis_evs
            .iter()
            .any(|e| e.object_id == ptr && e.opcode == wl_pointer::EVT_ENTER)
    );
    assert!(
        axis_evs
            .iter()
            .any(|e| e.object_id == ptr && e.opcode == wl_pointer::EVT_AXIS)
    );

    // Relative delta motion restores cursor visibility, requests redraw even without client cursor,
    // and clamps to output logical bounds.
    let frames_before_delta = sink.frames();
    comp.pointer_motion_delta(25.0, -10.0, 60);
    assert!(sink.frames() > frames_before_delta);
    assert_eq!(comp.snapshot().cursor_pos, Some((125.0, 40.0)));

    comp.pointer_motion_delta(9999.0, -9999.0, 70);
    assert_eq!(comp.snapshot().cursor_pos, Some((199.0, 0.0)));

    comp.stop();
}

#[test]
fn touch_down_hides_cursor_and_requests_frame() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 100, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let ptr = c.alloc_id();
    let mut gp = WireEncoder::new(g.seat, wl_seat::REQ_GET_POINTER);
    gp.u32(ptr);
    c.send(gp);

    let (surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "Touch", "touch", None);
    let (_p, buf, _) = c.create_shm_buffer(g.shm, 100, 80, wl_shm::FORMAT_XRGB8888, [0; 4], true);
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // Pointer motion shows the fallback cursor at the moved position.
    comp.pointer_motion(50.0, 50.0, 10);
    assert_eq!(comp.snapshot().cursor_pos, Some((50.0, 50.0)));

    // Non-finite touch coordinates are ignored without hiding the cursor or requesting a frame.
    let frames_before_invalid = sink.frames();
    comp.touch_down(0, f64::NAN, 40.0, 15);
    comp.touch_down(0, 40.0, f64::INFINITY, 16);
    assert_eq!(comp.snapshot().cursor_pos, Some((50.0, 50.0)));
    assert_eq!(sink.frames(), frames_before_invalid);

    // Direct touch inside the surface hides the cursor and requests a redraw.
    let frames_before_inside = sink.frames();
    comp.touch_down(0, 40.0, 40.0, 20);
    assert_eq!(comp.snapshot().cursor_pos, None);
    assert!(sink.frames() > frames_before_inside);

    // Subsequent touch while already hidden keeps cursor hidden without a redundant frame request.
    let frames_while_hidden = sink.frames();
    comp.touch_down(1, 60.0, 60.0, 25);
    assert_eq!(comp.snapshot().cursor_pos, None);
    assert_eq!(sink.frames(), frames_while_hidden);

    // Relative pointer delta restores cursor visibility; touching outside any surface hides it.
    let frames_before_delta = sink.frames();
    comp.pointer_motion_delta(10.0, 5.0, 30);
    assert_eq!(comp.snapshot().cursor_pos, Some((60.0, 55.0)));
    assert!(sink.frames() > frames_before_delta);
    let frames_before_outside = sink.frames();
    comp.touch_down(2, 180.0, 90.0, 40);
    assert_eq!(comp.snapshot().cursor_pos, None);
    assert!(sink.frames() > frames_before_outside);

    // Client cursor layer is also hidden on touch_down and restored on pointer_motion without
    // requiring a new wl_pointer.set_cursor.
    comp.pointer_motion(60.0, 55.0, 45);
    let cur_surf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(cur_surf);
    c.send(cs);
    let (_pc, cbuf, _) = c.create_shm_buffer(
        g.shm,
        4,
        4,
        wl_shm::FORMAT_ARGB8888,
        [255, 255, 255, 255],
        true,
    );
    c.attach_and_commit(cur_surf, cbuf, None);
    let mut sc = WireEncoder::new(ptr, wl_pointer::REQ_SET_CURSOR);
    sc.u32(1).u32(cur_surf).i32(1).i32(1);
    c.send(sc);
    let _ = c.roundtrip();

    let snap_visible = comp.snapshot();
    assert!(snap_visible.has_client_cursor);
    assert!(
        snap_visible
            .layers
            .iter()
            .any(|l| l.kind == LayerKind::Cursor)
    );

    let frames_before_client_hide = sink.frames();
    comp.touch_down(3, 20.0, 20.0, 50);
    let snap_hidden = comp.snapshot();
    assert_eq!(snap_hidden.cursor_pos, None);
    assert!(!snap_hidden.has_client_cursor);
    assert!(
        !snap_hidden
            .layers
            .iter()
            .any(|l| l.kind == LayerKind::Cursor)
    );
    assert!(sink.frames() > frames_before_client_hide);

    // Same-position pointer_motion restores both cursor_pos and the client cursor layer.
    let frames_before_restore = sink.frames();
    comp.pointer_motion(60.0, 55.0, 55);
    let snap_restored = comp.snapshot();
    assert_eq!(snap_restored.cursor_pos, Some((60.0, 55.0)));
    assert!(snap_restored.has_client_cursor);
    assert!(
        snap_restored
            .layers
            .iter()
            .any(|l| l.kind == LayerKind::Cursor)
    );
    assert!(sink.frames() > frames_before_restore);

    comp.stop();
}

fn find_u32_event(evs: &[Event], obj: u32, opcode: u16) -> Option<u32> {
    evs.iter().find_map(|e| {
        if e.object_id == obj && e.opcode == opcode {
            let mut q = VecDeque::new();
            Some(WireDecoder::new(&e.payload, &mut q).u32().unwrap())
        } else {
            None
        }
    })
}

fn find_string_event(evs: &[Event], obj: u32, opcode: u16) -> Option<String> {
    evs.iter().find_map(|e| {
        if e.object_id == obj && e.opcode == opcode {
            let mut q = VecDeque::new();
            Some(WireDecoder::new(&e.payload, &mut q).string().unwrap())
        } else {
            None
        }
    })
}

impl TestClient {
    fn get_data_device(&mut self, g: &BoundGlobals) -> u32 {
        let dev = self.alloc_id();
        let mut gd = WireEncoder::new(
            g.data_device_mgr,
            wl_data_device_manager::REQ_GET_DATA_DEVICE,
        );
        gd.u32(dev).u32(g.seat);
        self.send(gd);
        dev
    }

    fn set_selection_source(&mut self, g: &BoundGlobals, dev: u32, mimes: &[&str]) -> u32 {
        let src = self.alloc_id();
        let mut cs = WireEncoder::new(
            g.data_device_mgr,
            wl_data_device_manager::REQ_CREATE_DATA_SOURCE,
        );
        cs.u32(src);
        self.send(cs);
        for mime in mimes {
            let mut off = WireEncoder::new(src, wl_data_source::REQ_OFFER);
            off.string(mime);
            self.send(off);
        }
        let mut ss = WireEncoder::new(dev, wl_data_device::REQ_SET_SELECTION);
        ss.u32(src).u32(1);
        self.send(ss);
        src
    }

    fn receive_offer(&mut self, offer_id: u32, mime: &str) -> OwnedFd {
        let (read_fd, write_fd) = appine_hal::pipe_nonblock().unwrap();
        let mut recv = WireEncoder::new(offer_id, wl_data_offer::REQ_RECEIVE);
        recv.string(mime).fd(HostFd::Pipe(write_fd));
        self.send(recv);
        let _ = self.roundtrip();
        read_fd
    }

    fn map_simple_toplevel(&mut self, g: &BoundGlobals, title: &str, app_id: &str) -> Vec<Event> {
        let (surf, _, _, _, _, _, _) = self.create_configured_toplevel(g, title, app_id, None);
        let (_p, buf, _) =
            self.create_shm_buffer(g.shm, 200, 120, wl_shm::FORMAT_XRGB8888, [0; 4], true);
        self.attach_and_commit(surf, buf, None);
        self.roundtrip()
    }
}

fn read_all_pipe_nonblock(fd: OwnedFd, timeout_ms: u64) -> Vec<u8> {
    let raw = fd.as_raw_fd();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut pfd = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        let now = std::time::Instant::now();
        assert!(now < deadline, "timed out reading clipboard pipe");
        let rem = deadline.duration_since(now).as_millis().min(50) as i32;
        let pr = unsafe { libc::poll(&mut pfd, 1, rem.max(1)) };
        if pr <= 0 {
            continue;
        }
        loop {
            let n = unsafe { libc::read(raw, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                out.extend_from_slice(&chunk[..n as usize]);
            } else if n == 0 {
                return out;
            } else {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                    break;
                }
                panic!("pipe read error {err}");
            }
        }
    }
}

fn write_all_and_close(fd: OwnedFd, data: &[u8]) {
    let raw = fd.as_raw_fd();
    let mut off = 0;
    while off < data.len() {
        let n = unsafe { libc::write(raw, data[off..].as_ptr().cast(), data.len() - off) };
        if n > 0 {
            off += n as usize;
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            assert!(
                err == libc::EAGAIN || err == libc::EINTR,
                "unexpected write error {err}"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    drop(fd);
}

#[test]
fn clipboard_host_to_guest_paste_and_revocation() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let dev = c.get_data_device(&g);

    // Host sets clipboard before any window is focused -> client receives nothing yet.
    comp.set_host_clipboard(Some("Hello 你好 Appine".to_owned()));
    let evs_unfocused = c.roundtrip();
    assert!(
        find_u32_event(&evs_unfocused, dev, wl_data_device::EVT_SELECTION).is_none(),
        "unfocused client must not receive selection offer"
    );

    // Mapping a toplevel grants keyboard focus and immediately advertises the host selection offer.
    let focus_evs = c.map_simple_toplevel(&g, "Clip", "clip");

    let offer_id = find_u32_event(&focus_evs, dev, wl_data_device::EVT_DATA_OFFER)
        .expect("expected wl_data_device.data_offer on focus");
    assert!(
        offer_id >= MIN_SERVER_OBJECT_ID,
        "wl_data_offer must use server-allocated ID range"
    );
    let offered_mimes: Vec<String> = focus_evs
        .iter()
        .filter_map(|e| {
            if e.object_id == offer_id && e.opcode == wl_data_offer::EVT_OFFER {
                let mut q = VecDeque::new();
                Some(WireDecoder::new(&e.payload, &mut q).string().unwrap())
            } else {
                None
            }
        })
        .collect();
    assert!(
        offered_mimes
            .iter()
            .any(|m| m == "text/plain;charset=utf-8")
    );
    assert!(offered_mimes.iter().any(|m| m == "UTF8_STRING"));
    assert_eq!(
        find_u32_event(&focus_evs, dev, wl_data_device::EVT_SELECTION),
        Some(offer_id)
    );

    // Paste UTF-8 text from host offer; redundant identical set_host_clipboard must NOT
    // invalidate the in-flight offer_id.
    comp.set_host_clipboard(Some("Hello 你好 Appine".to_owned()));
    let read_fd = c.receive_offer(offer_id, "text/plain;charset=utf-8");
    assert_eq!(
        read_all_pipe_nonblock(read_fd, 2_000),
        b"Hello \xe4\xbd\xa0\xe5\xa5\xbd Appine"
    );

    // Closed read end before receive must not SIGPIPE or fail the client.
    let (dead_r, dead_w) = appine_hal::pipe_nonblock().unwrap();
    drop(dead_r);
    let mut recv_dead = WireEncoder::new(offer_id, wl_data_offer::REQ_RECEIVE);
    recv_dead
        .string("text/plain;charset=utf-8")
        .fd(HostFd::Pipe(dead_w));
    c.send(recv_dead);
    let _ = c.roundtrip();

    // Revoke host offer (simulating onPause / Privacy.locked): sends selection(0) and invalidates
    // the stale offer_id so calling receive yields immediate empty EOF.
    comp.set_host_clipboard(None);
    let revoke_evs = c.roundtrip();
    assert_eq!(
        find_u32_event(&revoke_evs, dev, wl_data_device::EVT_SELECTION),
        Some(0)
    );

    let stale_r = c.receive_offer(offer_id, "text/plain;charset=utf-8");
    assert!(
        read_all_pipe_nonblock(stale_r, 2_000).is_empty(),
        "revoked host offer must deliver empty EOF"
    );

    // Destroying server-allocated wl_data_offer must NOT emit wl_display.delete_id.
    c.send(WireEncoder::new(offer_id, wl_data_offer::REQ_DESTROY));
    let destroy_evs = c.roundtrip();
    assert_ne!(
        find_u32_event(&destroy_evs, 1, wl_display::EVT_DELETE_ID),
        Some(offer_id),
        "server-allocated wl_data_offer must not send wl_display.delete_id"
    );

    // Large payload (> 128 KiB, larger than Linux pipe buffer) transfers cleanly off-lock.
    let big = "AppineWaylandClip!".repeat(8192);
    comp.set_host_clipboard(Some(big.clone()));
    let big_evs = c.roundtrip();
    let big_offer = find_u32_event(&big_evs, dev, wl_data_device::EVT_SELECTION)
        .expect("expected offer for large host clipboard");
    let big_r = c.receive_offer(big_offer, "text/plain;charset=utf-8");
    assert_eq!(read_all_pipe_nonblock(big_r, 3_000), big.as_bytes());

    comp.stop();
}

#[test]
fn clipboard_guest_to_host_and_focus_enforcement() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );

    // Client 1 maps and receives keyboard focus.
    let mut c1 = TestClient::connect(&comp);
    let g1 = c1.bind_all_globals();
    let dev1 = c1.get_data_device(&g1);
    let _ = c1.map_simple_toplevel(&g1, "Win1", "win1");

    // Client 2 connects without mapping a window (unfocused) and attempts set_selection -> cancelled.
    let mut c2 = TestClient::connect(&comp);
    let g2 = c2.bind_all_globals();
    let dev2 = c2.get_data_device(&g2);
    let src2 = c2.set_selection_source(&g2, dev2, &["text/plain;charset=utf-8"]);
    let evs2 = c2.roundtrip();
    assert!(
        evs2.iter()
            .any(|e| e.object_id == src2 && e.opcode == wl_data_source::EVT_CANCELLED),
        "unfocused client set_selection must be cancelled"
    );
    assert!(sink.clipboard_events().is_empty());

    // Focused client 1 sets selection -> receives wl_data_source.send(mime, pipe) -> host sink gets text.
    let src1 = c1.set_selection_source(&g1, dev1, &["text/plain;charset=utf-8"]);
    let evs1 = c1.roundtrip();

    let send_mime = find_string_event(&evs1, src1, wl_data_source::EVT_SEND)
        .expect("expected wl_data_source.send for host clipboard sync");
    assert_eq!(send_mime, "text/plain;charset=utf-8");
    let HostFd::Pipe(write_fd) = c1.rx_fds.pop_front().expect("expected host write pipe fd") else {
        panic!("expected HostFd::Pipe");
    };
    write_all_and_close(write_fd, "Copied from guest 世界".as_bytes());

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while sink.clipboard_events().is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        sink.clipboard_events(),
        vec!["Copied from guest 世界".to_owned()]
    );

    comp.stop();
}

#[test]
fn clipboard_guest_to_guest_across_focus_switch_and_disconnect() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );

    // Client A and Client B both map toplevels.
    let mut ca = TestClient::connect(&comp);
    let ga = ca.bind_all_globals();
    let deva = ca.get_data_device(&ga);
    let _ = ca.map_simple_toplevel(&ga, "AppA", "app.a");

    let mut cb = TestClient::connect(&comp);
    let gb = cb.bind_all_globals();
    let devb = cb.get_data_device(&gb);
    let _ = cb.map_simple_toplevel(&gb, "AppB", "app.b");

    let wins = comp.windows();
    assert_eq!(wins.len(), 2);
    let win_a = wins.iter().find(|w| w.app_id == "app.a").unwrap().id;
    let win_b = wins.iter().find(|w| w.app_id == "app.b").unwrap().id;

    // Activate Client A and set a custom-MIME selection.
    comp.activate_window(win_a);
    let _ = ca.roundtrip();
    let srca = ca.set_selection_source(&ga, deva, &["application/x-appine-custom"]);
    let _ = ca.roundtrip();

    // Switch focus to Client B -> Client B receives offer for Client A's selection.
    comp.activate_window(win_b);
    let evsb = cb.roundtrip();
    let offer_b = find_u32_event(&evsb, devb, wl_data_device::EVT_SELECTION)
        .expect("Client B should receive selection offer on focus");
    assert!(offer_b >= MIN_SERVER_OBJECT_ID);

    // Client B requests the custom MIME -> forwarded directly to Client A's wl_data_source.send.
    let read_b = cb.receive_offer(offer_b, "application/x-appine-custom");
    let evsa = ca.roundtrip();
    let req_mime = find_string_event(&evsa, srca, wl_data_source::EVT_SEND)
        .expect("Client A should receive forwarded wl_data_source.send");
    assert_eq!(req_mime, "application/x-appine-custom");
    let HostFd::Pipe(fwd_w) = ca.rx_fds.pop_front().expect("expected forwarded pipe fd") else {
        panic!("expected HostFd::Pipe");
    };
    write_all_and_close(fwd_w, b"guest-to-guest-payload");
    assert_eq!(
        read_all_pipe_nonblock(read_b, 2_000),
        b"guest-to-guest-payload"
    );

    // Client A disconnects -> Client B receives selection(0).
    ca.conn.close();
    drop(ca);
    let clear_evs = cb.roundtrip();
    assert_eq!(
        find_u32_event(&clear_evs, devb, wl_data_device::EVT_SELECTION),
        Some(0),
        "Client B should receive selection(0) when source client disconnects"
    );

    comp.stop();
}

#[test]
fn self_parented_and_unconstructed_popup_parents_are_rejected() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );

    // Case 1: self-parented xdg_popup (parent_xdg_id == xdg_id) must be rejected without crashing.
    {
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let surf = c.alloc_id();
        let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
        cs.u32(surf);
        c.send(cs);
        let xdg = c.alloc_id();
        let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
        gx.u32(xdg).u32(surf);
        c.send(gx);
        let pos = c.alloc_id();
        let mut cp = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_CREATE_POSITIONER);
        cp.u32(pos);
        c.send(cp);
        let mut sz = WireEncoder::new(pos, xdg_positioner::REQ_SET_SIZE);
        sz.i32(40).i32(40);
        c.send(sz);
        let mut ar = WireEncoder::new(pos, xdg_positioner::REQ_SET_ANCHOR_RECT);
        ar.i32(0).i32(0).i32(10).i32(10);
        c.send(ar);

        let popup = c.alloc_id();
        let mut gp = WireEncoder::new(xdg, xdg_surface::REQ_GET_POPUP);
        gp.u32(popup).u32(xdg).u32(pos);
        c.send(gp);

        comp.flush();
        let evs = c.pop_events();
        let err = evs
            .iter()
            .find(|e| e.object_id == 1 && e.opcode == wl_display::EVT_ERROR)
            .expect("expected wl_display.error for self-parented popup");
        let mut dec = WireDecoder::new(&err.payload, &mut c.rx_fds);
        assert_eq!(dec.u32().unwrap(), xdg);
        assert_eq!(dec.u32().unwrap(), xdg_wm_base::ERR_INVALID_POPUP_PARENT);
    }

    // Case 2: parent xdg_surface without an existing role must also be rejected.
    {
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let parent_surf = c.alloc_id();
        let mut cs1 = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
        cs1.u32(parent_surf);
        c.send(cs1);
        let parent_xdg = c.alloc_id();
        let mut gx1 = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
        gx1.u32(parent_xdg).u32(parent_surf);
        c.send(gx1);

        let child_surf = c.alloc_id();
        let mut cs2 = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
        cs2.u32(child_surf);
        c.send(cs2);
        let child_xdg = c.alloc_id();
        let mut gx2 = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
        gx2.u32(child_xdg).u32(child_surf);
        c.send(gx2);

        let pos = c.alloc_id();
        let mut cp = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_CREATE_POSITIONER);
        cp.u32(pos);
        c.send(cp);
        let mut sz = WireEncoder::new(pos, xdg_positioner::REQ_SET_SIZE);
        sz.i32(40).i32(40);
        c.send(sz);
        let mut ar = WireEncoder::new(pos, xdg_positioner::REQ_SET_ANCHOR_RECT);
        ar.i32(0).i32(0).i32(10).i32(10);
        c.send(ar);

        let popup = c.alloc_id();
        let mut gp = WireEncoder::new(child_xdg, xdg_surface::REQ_GET_POPUP);
        gp.u32(popup).u32(parent_xdg).u32(pos);
        c.send(gp);

        comp.flush();
        let evs = c.pop_events();
        let err = evs
            .iter()
            .find(|e| e.object_id == 1 && e.opcode == wl_display::EVT_ERROR)
            .expect("expected wl_display.error for role-less popup parent");
        let mut dec = WireDecoder::new(&err.payload, &mut c.rx_fds);
        assert_eq!(dec.u32().unwrap(), child_xdg);
        assert_eq!(dec.u32().unwrap(), xdg_wm_base::ERR_INVALID_POPUP_PARENT);
    }

    comp.stop();
}

#[test]
fn popup_subsurface_click_keeps_grab_and_outside_click_dismisses() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (root_surf, root_xdg, _tl, _, _, _, _) =
        c.create_configured_toplevel(&g, "Root", "app.root", None);
    let (_rp, rbuf, _) =
        c.create_shm_buffer(g.shm, 200, 120, wl_shm::FORMAT_XRGB8888, [0x10; 4], true);
    c.attach_and_commit(root_surf, rbuf, None);
    let _ = c.roundtrip();

    // Create and map a grabbed xdg_popup at (20, 20, 80, 60).
    let psurf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(psurf);
    c.send(cs);
    let pxdg = c.alloc_id();
    let mut gx = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx.u32(pxdg).u32(psurf);
    c.send(gx);
    let pos = c.alloc_id();
    let mut cp = WireEncoder::new(g.xdg_wm_base, xdg_wm_base::REQ_CREATE_POSITIONER);
    cp.u32(pos);
    c.send(cp);
    let mut sz = WireEncoder::new(pos, xdg_positioner::REQ_SET_SIZE);
    sz.i32(80).i32(60);
    c.send(sz);
    let mut ar = WireEncoder::new(pos, xdg_positioner::REQ_SET_ANCHOR_RECT);
    ar.i32(20).i32(20).i32(1).i32(1);
    c.send(ar);
    let mut an = WireEncoder::new(pos, xdg_positioner::REQ_SET_ANCHOR);
    an.u32(xdg_positioner::ANCHOR_TOP_LEFT);
    c.send(an);
    let mut gr = WireEncoder::new(pos, xdg_positioner::REQ_SET_GRAVITY);
    gr.u32(xdg_positioner::GRAVITY_BOTTOM_RIGHT);
    c.send(gr);

    let popup = c.alloc_id();
    let mut gp = WireEncoder::new(pxdg, xdg_surface::REQ_GET_POPUP);
    gp.u32(popup).u32(root_xdg).u32(pos);
    c.send(gp);
    let mut grab = WireEncoder::new(popup, xdg_popup::REQ_GRAB);
    grab.u32(g.seat).u32(1);
    c.send(grab);
    c.send(WireEncoder::new(psurf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    let serial = find_u32_event(&evs, pxdg, xdg_surface::EVT_CONFIGURE).unwrap();
    let mut ack = WireEncoder::new(pxdg, xdg_surface::REQ_ACK_CONFIGURE);
    ack.u32(serial);
    c.send(ack);
    let (_pp, pbuf, _) =
        c.create_shm_buffer(g.shm, 80, 60, wl_shm::FORMAT_XRGB8888, [0x40; 4], true);

    // Attach a subsurface covering (10, 10, 40, 30) inside the popup.
    let sub_surf = c.alloc_id();
    let mut css = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    css.u32(sub_surf);
    c.send(css);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(sub_surf).u32(psurf);
    c.send(gs);
    let mut sp = WireEncoder::new(sub, wl_subsurface::REQ_SET_POSITION);
    sp.i32(10).i32(10);
    c.send(sp);
    let (_sp_pool, sbuf, _) =
        c.create_shm_buffer(g.shm, 40, 30, wl_shm::FORMAT_XRGB8888, [0x90; 4], true);
    c.attach_and_commit(sub_surf, sbuf, None);
    c.attach_and_commit(psurf, pbuf, None);
    let _ = c.roundtrip();

    // Pointer click and touch down on the popup's subsurface at (40, 40) must NOT dismiss the grab.
    comp.pointer_motion(40.0, 40.0, 10);
    comp.pointer_button(0x110, true, 11);
    comp.pointer_button(0x110, false, 12);
    comp.touch_down(0, 40.0, 40.0, 13);
    comp.touch_up(0, 14);
    let evs_inside = c.roundtrip();
    assert!(
        !evs_inside
            .iter()
            .any(|e| e.object_id == popup && e.opcode == xdg_popup::EVT_POPUP_DONE),
        "clicking/touching popup subsurface must not dismiss popup grab"
    );

    // Clicking outside the popup at (180, 100) must dismiss the grab.
    comp.pointer_motion(180.0, 100.0, 20);
    comp.pointer_button(0x110, true, 21);
    let evs_outside = c.roundtrip();
    assert!(
        evs_outside
            .iter()
            .any(|e| e.object_id == popup && e.opcode == xdg_popup::EVT_POPUP_DONE),
        "clicking outside popup must emit xdg_popup.popup_done"
    );

    comp.stop();
}

#[test]
fn desync_grandchild_under_sync_subsurface_flushes_on_parent_commit() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(100, 100, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (root_surf, _xdg, _tl, _, _, _, _) =
        c.create_configured_toplevel(&g, "Root", "app.root", None);
    let (_rp, rbuf, _) =
        c.create_shm_buffer(g.shm, 100, 100, wl_shm::FORMAT_XRGB8888, [0x10; 4], true);
    c.attach_and_commit(root_surf, rbuf, None);
    let _ = c.roundtrip();

    // Intermediate sync subsurface (mapped once, then NOT committed again).
    let mid_surf = c.alloc_id();
    let mut cs1 = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs1.u32(mid_surf);
    c.send(cs1);
    let mid_sub = c.alloc_id();
    let mut gs1 = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs1.u32(mid_sub).u32(mid_surf).u32(root_surf);
    c.send(gs1);
    let (_mp, mbuf, _) = c.create_shm_buffer(
        g.shm,
        40,
        40,
        wl_shm::FORMAT_XRGB8888,
        [0x20, 0x20, 0x20, 0xff],
        true,
    );
    c.attach_and_commit(mid_surf, mbuf, None);
    c.send(WireEncoder::new(root_surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    // Desync grandchild under the sync intermediate subsurface.
    let grand_surf = c.alloc_id();
    let mut cs2 = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs2.u32(grand_surf);
    c.send(cs2);
    let grand_sub = c.alloc_id();
    let mut gs2 = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs2.u32(grand_sub).u32(grand_surf).u32(mid_surf);
    c.send(gs2);
    c.send(WireEncoder::new(grand_sub, wl_subsurface::REQ_SET_DESYNC));

    // Grandchild commits bright red BGRA [0, 0, 255, 255] -> cached because mid_surf is sync.
    let (_gp, gbuf, _) = c.create_shm_buffer(
        g.shm,
        20,
        20,
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 255, 255],
        true,
    );
    c.attach_and_commit(grand_surf, gbuf, None);
    let _ = c.roundtrip();

    // Before root commits, grandchild must not yet be visible.
    let before = comp.snapshot().render_rgba().unwrap();
    assert_ne!(before.pixel(5, 5), [255, 0, 0, 255]);

    // Root commits WITHOUT mid_surf having any new cached commit -> grandchild must still flush.
    c.send(WireEncoder::new(root_surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    let after = comp.snapshot().render_rgba().unwrap();
    assert_eq!(after.pixel(5, 5), [255, 0, 0, 255]);

    comp.stop();
}

#[test]
fn focused_surface_destroy_sends_leave_and_pending_attach_releases_and_cursor_checks_focus() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );

    let mut c1 = TestClient::connect(&comp);
    let g1 = c1.bind_all_globals();
    let kb1 = c1.alloc_id();
    let mut gk = WireEncoder::new(g1.seat, wl_seat::REQ_GET_KEYBOARD);
    gk.u32(kb1);
    c1.send(gk);
    let ti1 = c1.alloc_id();
    let mut gti = WireEncoder::new(
        g1.text_input_mgr,
        zwp_text_input_manager_v3::REQ_GET_TEXT_INPUT,
    );
    gti.u32(ti1).u32(g1.seat);
    c1.send(gti);
    let (surf1, _xdg1, _tl1, _, _, _, _) =
        c1.create_configured_toplevel(&g1, "Win1", "app.one", None);
    let (_rp1, rbuf1, _) =
        c1.create_shm_buffer(g1.shm, 200, 120, wl_shm::FORMAT_XRGB8888, [0x10; 4], true);
    c1.attach_and_commit(surf1, rbuf1, None);
    let _ = c1.roundtrip();

    // Enable IME on surf1.
    c1.send(WireEncoder::new(ti1, zwp_text_input_v3::REQ_ENABLE));
    c1.send(WireEncoder::new(ti1, zwp_text_input_v3::REQ_COMMIT));
    let _ = c1.roundtrip();
    assert!(comp.ime_active());

    // Double attach before commit must release the overwritten pending buffer immediately.
    let (_p1, b1, _) = c1.create_shm_buffer(g1.shm, 10, 10, wl_shm::FORMAT_XRGB8888, [1; 4], true);
    let (_p2, b2, _) = c1.create_shm_buffer(g1.shm, 10, 10, wl_shm::FORMAT_XRGB8888, [2; 4], true);
    let mut a1 = WireEncoder::new(surf1, wl_surface::REQ_ATTACH);
    a1.u32(b1).i32(0).i32(0);
    c1.send(a1);
    let mut a2 = WireEncoder::new(surf1, wl_surface::REQ_ATTACH);
    a2.u32(b2).i32(0).i32(0);
    c1.send(a2);
    let rel_evs = c1.roundtrip();
    assert!(
        rel_evs
            .iter()
            .any(|e| e.object_id == b1 && e.opcode == wl_buffer::EVT_RELEASE),
        "overwritten pending buffer must receive wl_buffer.release"
    );

    // Unfocused client c2 calling wl_pointer.set_cursor must not overwrite the active cursor.
    comp.pointer_motion(20.0, 20.0, 10);
    let mut c2 = TestClient::connect(&comp);
    let g2 = c2.bind_all_globals();
    let ptr2 = c2.alloc_id();
    let mut gp2 = WireEncoder::new(g2.seat, wl_seat::REQ_GET_POINTER);
    gp2.u32(ptr2);
    c2.send(gp2);
    let cur2 = c2.alloc_id();
    let mut cc2 = WireEncoder::new(g2.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cc2.u32(cur2);
    c2.send(cc2);
    let (_cp2, cbuf2, _) =
        c2.create_shm_buffer(g2.shm, 8, 8, wl_shm::FORMAT_ARGB8888, [255; 4], true);
    c2.attach_and_commit(cur2, cbuf2, None);
    let mut sc2 = WireEncoder::new(ptr2, wl_pointer::REQ_SET_CURSOR);
    sc2.u32(1).u32(cur2).i32(0).i32(0);
    c2.send(sc2);
    let _ = c2.roundtrip();
    assert!(
        !comp.snapshot().has_client_cursor,
        "unfocused client must not set active cursor"
    );

    // Destroying the focused surface must emit wl_keyboard.leave, zwp_text_input_v3.leave, and clear IME.
    c1.send(WireEncoder::new(surf1, wl_surface::REQ_DESTROY));
    let destroy_evs = c1.roundtrip();
    assert!(
        destroy_evs
            .iter()
            .any(|e| e.object_id == kb1 && e.opcode == wl_keyboard::EVT_LEAVE),
        "destroying focused surface must emit wl_keyboard.leave"
    );
    assert!(
        destroy_evs
            .iter()
            .any(|e| e.object_id == ti1 && e.opcode == zwp_text_input_v3::EVT_LEAVE),
        "destroying focused surface must emit zwp_text_input_v3.leave"
    );
    assert!(!comp.ime_active());
    assert_eq!(sink.ime_events().last(), Some(&(false, None)));

    comp.stop();
}

#[test]
fn zero_byte_recv_preserves_fds_and_accept_after_stop_refuses() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let _ = c.roundtrip();

    // Request wl_keyboard -> server queues wl_keyboard.keymap carrying a memfd.
    let kb = c.alloc_id();
    let mut gk = WireEncoder::new(g.seat, wl_seat::REQ_GET_KEYBOARD);
    gk.u32(kb);
    c.send(gk);
    comp.flush();

    // Zero-byte recvs must NOT detach or drop the queued keymap fd.
    let m0 = c.conn.recv(0, 0).expect("recv(0, 0) should succeed");
    assert!(m0.data.is_empty() && m0.fds.is_empty());
    let m1 = c.conn.recv(0, 4).expect("recv(0, 4) should succeed");
    assert!(m1.data.is_empty() && m1.fds.is_empty());

    // Subsequent normal recv must still receive the keymap message and its memfd intact.
    let msg = c.conn.recv(4096, 4).expect("normal recv should succeed");
    assert!(!msg.data.is_empty());
    assert_eq!(
        msg.fds.len(),
        1,
        "keymap memfd must survive prior zero-byte recv"
    );

    comp.stop();
    assert!(matches!(comp.accept(0, 0, 1), Err(Errno::ECONNREFUSED)));
}

#[test]
fn visible_only_vsync_pauses_background_windows_and_resumes_on_activate() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 120, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );

    let mut c1 = TestClient::connect(&comp);
    let g1 = c1.bind_all_globals();
    let (s1, _, _, _, _, _, _) = c1.create_configured_toplevel(&g1, "BG", "bg.app", None);
    let (_, b1, _) = c1.create_shm_buffer(
        g1.shm,
        200,
        120,
        wl_shm::FORMAT_XRGB8888,
        [10, 20, 30, 255],
        true,
    );
    c1.attach_and_commit(s1, b1, None);
    let _ = c1.roundtrip();

    let mut c2 = TestClient::connect(&comp);
    let g2 = c2.bind_all_globals();
    let (s2, _, _, _, _, _, _) = c2.create_configured_toplevel(&g2, "FG", "fg.app", None);
    let (_, b2, _) = c2.create_shm_buffer(
        g2.shm,
        200,
        120,
        wl_shm::FORMAT_XRGB8888,
        [40, 50, 60, 255],
        true,
    );
    c2.attach_and_commit(s2, b2, None);
    let _ = c2.roundtrip();

    let wins = comp.windows();
    assert_eq!(wins.len(), 2);
    let bg_win_id = wins[0].id;
    assert!(wins[1].active);

    // Both windows request wl_surface.frame callbacks.
    let cb1 = c1.alloc_id();
    let mut f1 = WireEncoder::new(s1, wl_surface::REQ_FRAME);
    f1.u32(cb1);
    c1.send(f1);
    c1.send(WireEncoder::new(s1, wl_surface::REQ_COMMIT));
    let _ = c1.roundtrip();

    let cb2 = c2.alloc_id();
    let mut f2 = WireEncoder::new(s2, wl_surface::REQ_FRAME);
    f2.u32(cb2);
    c2.send(f2);
    c2.send(WireEncoder::new(s2, wl_surface::REQ_COMMIT));
    let _ = c2.roundtrip();

    // finish_frame_upload releases FG's buffer and fires ONLY FG's VSync callback.
    let snap = comp.snapshot();
    assert_eq!(snap.layers.len(), 1);
    let uploaded = vec![(
        snap.layers[0].surface_uid,
        snap.layers[0].buffer_generation,
        snap.layers[0].buffer.release_token().clone(),
    )];
    comp.finish_frame_upload(&uploaded, Some(1001));

    let evs2 = c2.roundtrip();
    assert!(
        evs2.iter()
            .any(|e| e.object_id == cb2 && e.opcode == wl_callback::EVT_DONE),
        "foreground window must receive VSync frame callback"
    );
    assert!(
        evs2.iter()
            .any(|e| e.object_id == b2 && e.opcode == wl_buffer::EVT_RELEASE),
        "foreground window buffer must be released by finish_frame_upload"
    );

    let evs1_hidden = c1.roundtrip();
    assert!(
        !evs1_hidden
            .iter()
            .any(|e| e.object_id == cb1 && e.opcode == wl_callback::EVT_DONE),
        "hidden background window must NOT receive VSync frame callback"
    );

    // Activating the background window and ticking VSync fires its queued callback.
    comp.activate_window(bg_win_id);
    comp.on_vsync(1002);
    let evs1_shown = c1.roundtrip();
    assert!(
        evs1_shown.iter().any(|e| {
            e.object_id == cb1 && e.opcode == wl_callback::EVT_DONE && {
                let mut q = VecDeque::new();
                WireDecoder::new(&e.payload, &mut q).u32().unwrap() == 1002
            }
        }),
        "activated window must receive its queued VSync frame callback"
    );

    comp.stop();
}

#[test]
fn upload_damage_rects_preserves_sparse_rects_and_collapses_dense_or_many() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(400, 400, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "Damage", "dmg.app", None);
    let (_, buf, _) = c.create_shm_buffer(
        g.shm,
        400,
        400,
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 0, 255],
        true,
    );
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();
    let snap0 = comp.snapshot();
    comp.release_snapshot_buffers(&snap0);

    // 1. Two sparse rects + one contained duplicate -> kept as 2 disjoint rects.
    let mut d1 = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    d1.i32(10).i32(10).i32(20).i32(20);
    c.send(d1);
    let mut d_inner = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    d_inner.i32(12).i32(12).i32(8).i32(8);
    c.send(d_inner);
    let mut d2 = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    d2.i32(350).i32(350).i32(30).i32(30);
    c.send(d2);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap1 = comp.snapshot();
    assert_eq!(
        snap1.layers[0].upload_damage_rects(),
        vec![Rect::new(10, 10, 20, 20), Rect::new(350, 350, 30, 30)]
    );
    comp.release_snapshot_buffers(&snap1);

    // 2. Dense rects covering >= 75% of bbox -> collapsed to single bbox.
    let mut a = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    a.i32(0).i32(0).i32(50).i32(50);
    c.send(a);
    let mut b = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    b.i32(50).i32(0).i32(50).i32(50);
    c.send(b);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap2 = comp.snapshot();
    assert_eq!(
        snap2.layers[0].upload_damage_rects(),
        vec![Rect::new(0, 0, 100, 50)]
    );
    comp.release_snapshot_buffers(&snap2);

    // 3. More than 8 disjoint rects -> collapsed to single bbox.
    for i in 0..10 {
        let mut d = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
        d.i32(i * 30).i32(i * 30).i32(10).i32(10);
        c.send(d);
    }
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap3 = comp.snapshot();
    assert_eq!(
        snap3.layers[0].upload_damage_rects(),
        vec![Rect::new(0, 0, 280, 280)]
    );

    comp.stop();
}

#[test]
fn unsealed_partial_read_rect_bgra_wide_and_narrow_match_pixels() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(20, 10, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "Unsealed", "u.app", None);

    // Create an unsealed memfd with unique per-(x, y) pixels [B=x, G=y, R=x+y, A=255].
    let (w, h) = (20i32, 10i32);
    let stride = (w * 4) as usize;
    let size = stride * h as usize;
    let fd = make_memfd(size, [0; 4], false);
    let mut pixels = vec![0u8; size];
    for y in 0..h as usize {
        for x in 0..w as usize {
            let off = y * stride + x * 4;
            pixels[off] = x as u8;
            pixels[off + 1] = y as u8;
            pixels[off + 2] = (x + y) as u8;
            pixels[off + 3] = 255;
        }
    }
    assert_eq!(
        unsafe { libc::pwrite(fd.as_raw_fd(), pixels.as_ptr().cast(), pixels.len(), 0) },
        pixels.len() as isize
    );

    let pool = c.alloc_id();
    let mut cp = WireEncoder::new(g.shm, wl_shm::REQ_CREATE_POOL);
    cp.u32(pool).fd(HostFd::Memfd(fd)).i32(size as i32);
    c.send(cp);
    let buf = c.alloc_id();
    let mut cb = WireEncoder::new(pool, wl_shm_pool::REQ_CREATE_BUFFER);
    cb.u32(buf)
        .i32(0)
        .i32(w)
        .i32(h)
        .i32(stride as i32)
        .u32(wl_shm::FORMAT_ARGB8888);
    c.send(cb);
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    let snap = comp.snapshot();
    let shm = snap.layers[0].buffer.as_shm().expect("wl_shm layer");
    assert!(!shm.is_zero_copy());

    // Wide partial rect (12 / 20 >= 50% -> single pread + in-place compaction).
    let mut out = Vec::new();
    let wide = Rect::new(3, 2, 12, 5);
    shm.read_rect_bgra(wide, &mut out).unwrap();
    assert_eq!(out.len(), (wide.width * wide.height * 4) as usize);
    for dy in 0..wide.height as usize {
        for dx in 0..wide.width as usize {
            let off = (dy * wide.width as usize + dx) * 4;
            let (x, y) = (wide.x as usize + dx, wide.y as usize + dy);
            assert_eq!(&out[off..off + 4], &[x as u8, y as u8, (x + y) as u8, 255]);
        }
    }

    // Narrow vertical strip (2 / 20 < 50% -> per-row pread with upfront fstat).
    let narrow = Rect::new(5, 1, 2, 7);
    shm.read_rect_bgra(narrow, &mut out).unwrap();
    assert_eq!(out.len(), (narrow.width * narrow.height * 4) as usize);
    for dy in 0..narrow.height as usize {
        for dx in 0..narrow.width as usize {
            let off = (dy * narrow.width as usize + dx) * 4;
            let (x, y) = (narrow.x as usize + dx, narrow.y as usize + dy);
            assert_eq!(&out[off..off + 4], &[x as u8, y as u8, (x + y) as u8, 255]);
        }
    }

    comp.stop();
}

#[test]
fn frame_callback_only_commit_requests_vsync_without_frame() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 100, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "CallbackOnly", "cb.app", None);

    let (_pool, buf, _fd) = c.create_shm_buffer(
        g.shm,
        200,
        100,
        wl_shm::FORMAT_XRGB8888,
        [10, 20, 30, 255],
        true,
    );
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();
    let snap = comp.snapshot();
    comp.release_snapshot_buffers(&snap);

    let frames_before = sink.frames();
    let vsyncs_before = sink.vsyncs();

    // 1. Frame-callback-only commit must signal `request_vsync` without `request_frame`.
    let cb1 = c.alloc_id();
    let mut fr1 = WireEncoder::new(surf, wl_surface::REQ_FRAME);
    fr1.u32(cb1);
    c.send(fr1);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    assert_eq!(sink.frames(), frames_before);
    assert!(sink.vsyncs() > vsyncs_before);

    // 2. Redundant unchanged buffer_scale + empty damage + frame callback still stays vsync-only.
    let vsyncs_mid = sink.vsyncs();
    let cb2 = c.alloc_id();
    let mut sc = WireEncoder::new(surf, wl_surface::REQ_SET_BUFFER_SCALE);
    sc.i32(1);
    c.send(sc);
    let mut dmg0 = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    dmg0.i32(0).i32(0).i32(0).i32(0);
    c.send(dmg0);
    let mut fr2 = WireEncoder::new(surf, wl_surface::REQ_FRAME);
    fr2.u32(cb2);
    c.send(fr2);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    assert_eq!(sink.frames(), frames_before);
    assert!(sink.vsyncs() > vsyncs_mid);

    // Delivering VSync fires both pending callbacks.
    comp.on_vsync(777);
    let evs = c.roundtrip();
    assert!(evs.iter().any(|e| {
        e.object_id == cb1 && e.opcode == wl_callback::EVT_DONE && e.payload == 777u32.to_ne_bytes()
    }));
    assert!(evs.iter().any(|e| {
        e.object_id == cb2 && e.opcode == wl_callback::EVT_DONE && e.payload == 777u32.to_ne_bytes()
    }));

    // 3. Real pixel damage + frame callback triggers `request_frame` (not `request_vsync`).
    let frames_before_dmg = sink.frames();
    let vsyncs_before_dmg = sink.vsyncs();
    let cb3 = c.alloc_id();
    let mut dmg = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
    dmg.i32(0).i32(0).i32(10).i32(10);
    c.send(dmg);
    let mut fr3 = WireEncoder::new(surf, wl_surface::REQ_FRAME);
    fr3.u32(cb3);
    c.send(fr3);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    assert!(sink.frames() > frames_before_dmg);
    assert_eq!(sink.vsyncs(), vsyncs_before_dmg);

    // 4. Synchronized child subsurface visual commit flushed by parent callback-only commit must
    // still request a visual frame.
    let (_child_surf, _sub, _cfd) = create_subsurface_with_buffer(
        &mut c,
        &g,
        surf,
        (0, 0),
        (40, 40),
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 255],
    );
    let _ = c.roundtrip();

    let frames_before_flush = sink.frames();
    let cb4 = c.alloc_id();
    let mut fr4 = WireEncoder::new(surf, wl_surface::REQ_FRAME);
    fr4.u32(cb4);
    c.send(fr4);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    assert!(sink.frames() > frames_before_flush);

    comp.stop();
}

fn create_subsurface_with_buffer(
    c: &mut TestClient,
    g: &BoundGlobals,
    parent: u32,
    pos: (i32, i32),
    size: (i32, i32),
    format: u32,
    bgra: [u8; 4],
) -> (u32, u32, OwnedFd) {
    let surf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(surf);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(surf).u32(parent);
    c.send(gs);
    if pos != (0, 0) {
        let mut sp = WireEncoder::new(sub, wl_subsurface::REQ_SET_POSITION);
        sp.i32(pos.0).i32(pos.1);
        c.send(sp);
    }
    let (_pool, buf, fd) = c.create_shm_buffer(g.shm, size.0, size.1, format, bgra, true);
    c.attach_and_commit(surf, buf, None);
    (surf, sub, fd)
}

#[test]
fn draw_plan_culls_occluded_and_offscreen_layers() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 100, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (top_surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "Occlude", "occ.app", None);

    // Opaque blue toplevel covering full 200x100 output.
    let (_p0, b0, _f0) = c.create_shm_buffer(
        g.shm,
        200,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 255],
        true,
    );
    c.attach_and_commit(top_surf, b0, None);

    // Opaque red fullscreen subsurface covering the toplevel completely (Firefox 2-layer pattern).
    let (_sub1_surf, sub1, _f1) = create_subsurface_with_buffer(
        &mut c,
        &g,
        top_surf,
        (0, 0),
        (200, 100),
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 255, 255],
    );
    // Off-screen subsurface positioned completely outside output bounds.
    let (_off_surf, _sub2, _f2) = create_subsurface_with_buffer(
        &mut c,
        &g,
        top_surf,
        (300, 0),
        (20, 20),
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 255],
    );
    // Semi-transparent overlay subsurface on top (should NOT occlude layers below).
    let (_alpha_surf, _sub3, _f3) = create_subsurface_with_buffer(
        &mut c,
        &g,
        top_surf,
        (0, 0),
        (50, 50),
        wl_shm::FORMAT_ARGB8888,
        [0, 128, 0, 128],
    );

    c.send(WireEncoder::new(top_surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap = comp.snapshot();
    assert_eq!(snap.layers.len(), 4);
    assert_eq!(snap.layers[0].kind, LayerKind::Toplevel);
    assert_eq!(snap.layers[1].kind, LayerKind::Subsurface);
    assert_eq!(snap.layers[2].kind, LayerKind::Subsurface);
    assert_eq!(snap.layers[3].kind, LayerKind::Subsurface);

    // Layer 0 (Toplevel) is occluded by opaque fullscreen layer 1; layer 2 is off-screen;
    // layer 3 is non-opaque on top -> only [1, 3] remain and opaque_fullscreen is true.
    let plan = snap.draw_plan();
    assert_eq!(plan.layer_indices, vec![1, 3]);
    assert!(plan.opaque_fullscreen);

    // If layer 1 cannot be drawn (e.g. missing GPU texture), layer 0 must NOT be culled.
    let sub_uid = snap.layers[1].surface_uid;
    let fallback_plan = snap.draw_plan_with(|l| l.surface_uid != sub_uid);
    assert_eq!(fallback_plan.layer_indices, vec![0, 3]);
    assert!(fallback_plan.opaque_fullscreen);

    // Software rendering using draw_plan matches expected composited output:
    // outside (50,50) is opaque red from layer 1; inside (10,10) blends green alpha over red.
    let frame = snap.render_rgba().unwrap();
    assert_eq!(frame.pixel(150, 50), [255, 0, 0, 255]);
    let blended = frame.pixel(10, 10);
    assert!(blended[0] > 100 && blended[1] >= 128 && blended[2] == 0 && blended[3] == 255);

    // Replace top_surf with a translucent buffer and remove sub1 -> opaque_fullscreen becomes false.
    c.send(WireEncoder::new(sub1, wl_subsurface::REQ_DESTROY));
    let (_p4, b4, _f4) = c.create_shm_buffer(
        g.shm,
        200,
        100,
        wl_shm::FORMAT_ARGB8888,
        [0, 0, 0, 128],
        true,
    );
    c.attach_and_commit(top_surf, b4, None);
    let _ = c.roundtrip();

    let snap2 = comp.snapshot();
    let plan2 = snap2.draw_plan();
    assert!(!plan2.opaque_fullscreen);
    assert_eq!(plan2.layer_indices, vec![0, 2]);

    comp.stop();
}

#[test]
fn pointer_axis_frame_batches_axes_and_axis_stop_respects_version() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(200, 100, 120),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    // Bind wl_seat additionally at v5 and v4 so one client observes v8, v5, and v4 pointers at once.
    let reg = c.alloc_id();
    let mut get_reg = WireEncoder::new(1, wl_display::REQ_GET_REGISTRY);
    get_reg.u32(reg);
    c.send(get_reg);
    let reg_evs = c.roundtrip();
    let seat_global = reg_evs
        .iter()
        .find_map(|e| {
            if e.object_id == reg && e.opcode == wl_registry::EVT_GLOBAL {
                let mut q = VecDeque::new();
                let mut dec = WireDecoder::new(&e.payload, &mut q);
                let name = dec.u32().unwrap();
                let iface = dec.string().unwrap();
                (iface == "wl_seat").then_some(name)
            } else {
                None
            }
        })
        .expect("wl_seat global");

    let ptr_v8 = c.alloc_id();
    let mut gp8 = WireEncoder::new(g.seat, wl_seat::REQ_GET_POINTER);
    gp8.u32(ptr_v8);
    c.send(gp8);

    let mut bind_seat_ptr = |ver: u32| -> u32 {
        let seat_id = c.alloc_id();
        let mut b = WireEncoder::new(reg, wl_registry::REQ_BIND);
        b.u32(seat_global).string("wl_seat").u32(ver).u32(seat_id);
        c.send(b);
        let ptr_id = c.alloc_id();
        let mut gp = WireEncoder::new(seat_id, wl_seat::REQ_GET_POINTER);
        gp.u32(ptr_id);
        c.send(gp);
        ptr_id
    };
    let ptr_v5 = bind_seat_ptr(5);
    let ptr_v4 = bind_seat_ptr(4);

    let (surf, _, _, _, _, _, _) = c.create_configured_toplevel(&g, "Scroll", "scroll", None);
    let (_p, buf, _) = c.create_shm_buffer(g.shm, 200, 100, wl_shm::FORMAT_XRGB8888, [0; 4], true);
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // axis_stop with no pointer focus must be a silent no-op (never auto-enter).
    comp.pointer_axis_stop(true, true, wl_pointer::AXIS_SOURCE_FINGER, 100);
    let pre_evs = c.roundtrip();
    assert!(
        !pre_evs
            .iter()
            .any(|e| e.object_id == ptr_v8 || e.object_id == ptr_v5 || e.object_id == ptr_v4),
        "axis_stop without pointer focus must not emit pointer events"
    );

    // Enter surface explicitly so subsequent frames contain only axis events.
    comp.pointer_motion(50.0, 50.0, 110);
    let _ = c.roundtrip();

    fn opcodes(evs: &[Event], obj: u32) -> Vec<u16> {
        evs.iter()
            .filter(|e| e.object_id == obj)
            .map(|e| e.opcode)
            .collect()
    }

    // Diagonal finger scroll: one axis_source, both axis events, and one wl_pointer.frame.
    comp.pointer_axis_frame(8.5, -12.25, 0, 0, wl_pointer::AXIS_SOURCE_FINGER, 200);
    let evs = c.roundtrip();
    assert_eq!(
        opcodes(&evs, ptr_v8),
        vec![
            wl_pointer::EVT_AXIS_SOURCE,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_FRAME,
        ]
    );
    assert_eq!(opcodes(&evs, ptr_v5), opcodes(&evs, ptr_v8));
    assert_eq!(
        opcodes(&evs, ptr_v4),
        vec![wl_pointer::EVT_AXIS, wl_pointer::EVT_AXIS]
    );

    let v8_evs: Vec<&Event> = evs.iter().filter(|e| e.object_id == ptr_v8).collect();
    let mut q = VecDeque::new();
    assert_eq!(
        WireDecoder::new(&v8_evs[0].payload, &mut q).u32().unwrap(),
        wl_pointer::AXIS_SOURCE_FINGER
    );
    let mut dec_y = WireDecoder::new(&v8_evs[1].payload, &mut q);
    assert_eq!(dec_y.u32().unwrap(), 200);
    assert_eq!(dec_y.u32().unwrap(), wl_pointer::AXIS_VERTICAL_SCROLL);
    assert_eq!(dec_y.fixed().unwrap(), Fixed::from_f64(-12.25));
    let mut dec_x = WireDecoder::new(&v8_evs[2].payload, &mut q);
    assert_eq!(dec_x.u32().unwrap(), 200);
    assert_eq!(dec_x.u32().unwrap(), wl_pointer::AXIS_HORIZONTAL_SCROLL);
    assert_eq!(dec_x.fixed().unwrap(), Fixed::from_f64(8.5));

    // Dual-axis finger scroll stop: one axis_source, vertical + horizontal axis_stop, one frame.
    comp.pointer_axis_stop(true, true, wl_pointer::AXIS_SOURCE_FINGER, 220);
    let stop_evs = c.roundtrip();
    assert_eq!(
        opcodes(&stop_evs, ptr_v8),
        vec![
            wl_pointer::EVT_AXIS_SOURCE,
            wl_pointer::EVT_AXIS_STOP,
            wl_pointer::EVT_AXIS_STOP,
            wl_pointer::EVT_FRAME,
        ]
    );
    assert_eq!(opcodes(&stop_evs, ptr_v5), opcodes(&stop_evs, ptr_v8));
    assert!(
        opcodes(&stop_evs, ptr_v4).is_empty(),
        "wl_pointer v4 must not receive axis_stop or frame"
    );

    let v8_stops: Vec<&Event> = stop_evs.iter().filter(|e| e.object_id == ptr_v8).collect();
    let mut ds_y = WireDecoder::new(&v8_stops[1].payload, &mut q);
    assert_eq!(ds_y.u32().unwrap(), 220);
    assert_eq!(ds_y.u32().unwrap(), wl_pointer::AXIS_VERTICAL_SCROLL);
    let mut ds_x = WireDecoder::new(&v8_stops[2].payload, &mut q);
    assert_eq!(ds_x.u32().unwrap(), 220);
    assert_eq!(ds_x.u32().unwrap(), wl_pointer::AXIS_HORIZONTAL_SCROLL);

    // Diagonal wheel scroll: v8 gets axis_value120, v5 gets axis_discrete, v4 gets axis only;
    // all batched into one wl_pointer.frame.
    comp.pointer_axis_frame(15.0, -30.0, 1, -2, wl_pointer::AXIS_SOURCE_WHEEL, 240);
    let wheel_evs = c.roundtrip();
    assert_eq!(
        opcodes(&wheel_evs, ptr_v8),
        vec![
            wl_pointer::EVT_AXIS_SOURCE,
            wl_pointer::EVT_AXIS_VALUE120,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_AXIS_VALUE120,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_FRAME,
        ]
    );
    assert_eq!(
        opcodes(&wheel_evs, ptr_v5),
        vec![
            wl_pointer::EVT_AXIS_SOURCE,
            wl_pointer::EVT_AXIS_DISCRETE,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_AXIS_DISCRETE,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_FRAME,
        ]
    );
    assert_eq!(
        opcodes(&wheel_evs, ptr_v4),
        vec![wl_pointer::EVT_AXIS, wl_pointer::EVT_AXIS]
    );

    // Zero/non-finite axis frame and empty axis_stop emit nothing; out-of-range source omits
    // axis_source rather than emitting an invalid enum value.
    comp.pointer_axis_frame(0.0, f64::NAN, 0, 0, wl_pointer::AXIS_SOURCE_FINGER, 250);
    comp.pointer_axis_frame(
        f64::INFINITY,
        0.0,
        0,
        0,
        wl_pointer::AXIS_SOURCE_FINGER,
        251,
    );
    comp.pointer_axis_stop(false, false, wl_pointer::AXIS_SOURCE_FINGER, 252);
    let noop_evs = c.roundtrip();
    assert!(!noop_evs.iter().any(|e| e.object_id == ptr_v8));

    comp.pointer_axis_stop(false, true, 99, 260);
    let unknown_src_evs = c.roundtrip();
    assert_eq!(
        opcodes(&unknown_src_evs, ptr_v8),
        vec![wl_pointer::EVT_AXIS_STOP, wl_pointer::EVT_FRAME]
    );

    comp.stop();
}

#[test]
fn odd_sized_buffer_with_buffer_scale_is_tolerated() {
    let comp = Compositor::new(OutputConfig::new(1080, 2340, 240), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    // Map a toplevel so pointer_motion can focus it and allow wl_pointer.set_cursor.
    let (surf, .., cfg_w, cfg_h, _) =
        c.create_configured_toplevel(&g, "CursorScale", "cursor-scale", None);
    let (_win_pool, win_buf, _win_fd) = c.create_shm_buffer(
        g.shm,
        cfg_w,
        cfg_h,
        wl_shm::FORMAT_XRGB8888,
        [0x20; 4],
        true,
    );
    let mut win_att = WireEncoder::new(surf, wl_surface::REQ_ATTACH);
    win_att.u32(win_buf).i32(0).i32(0);
    c.send(win_att);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let ptr = c.alloc_id();
    let mut gp = WireEncoder::new(g.seat, wl_seat::REQ_GET_POINTER);
    gp.u32(ptr);
    c.send(gp);
    let _ = c.roundtrip();

    comp.pointer_motion(100.0, 100.0, 10);
    let enter_evs = c.roundtrip();
    let enter_serial = enter_evs
        .iter()
        .find(|e| e.object_id == ptr && e.opcode == wl_pointer::EVT_ENTER)
        .map(|e| u32::from_ne_bytes(e.payload[0..4].try_into().unwrap()))
        .expect("wl_pointer.enter serial");

    // Attach an odd-width 9x16 cursor buffer at buffer_scale=2 without wp_viewport
    // (mirrors Chromium Ozone with Adwaita's xterm/I-beam cursor on 2x outputs).
    let cursor_surf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(cursor_surf);
    c.send(cs);

    let (_pool, buf, _fd) =
        c.create_shm_buffer(g.shm, 9, 16, wl_shm::FORMAT_ARGB8888, [0xff; 4], true);
    let mut sc = WireEncoder::new(cursor_surf, wl_surface::REQ_SET_BUFFER_SCALE);
    sc.i32(2);
    c.send(sc);
    let mut att = WireEncoder::new(cursor_surf, wl_surface::REQ_ATTACH);
    att.u32(buf).i32(0).i32(0);
    c.send(att);
    let mut dmg = WireEncoder::new(cursor_surf, wl_surface::REQ_DAMAGE);
    dmg.i32(0).i32(0).i32(5).i32(8);
    c.send(dmg);
    c.send(WireEncoder::new(cursor_surf, wl_surface::REQ_COMMIT));

    let mut set_cur = WireEncoder::new(ptr, wl_pointer::REQ_SET_CURSOR);
    set_cur.u32(enter_serial).u32(cursor_surf).i32(2).i32(4);
    c.send(set_cur);

    let evs = c.roundtrip();
    assert!(
        !evs.iter()
            .any(|e| e.object_id == 1 && e.opcode == wl_display::EVT_ERROR),
        "odd-sized buffer at buffer_scale=2 must not emit wl_display.error"
    );

    let snap = comp.snapshot();
    let cursor_layer = snap
        .layers
        .iter()
        .find(|l| l.kind == LayerKind::Cursor)
        .expect("cursor layer present");
    assert_eq!(cursor_layer.dst_rect.width, 5);
    assert_eq!(cursor_layer.dst_rect.height, 8);
    assert_eq!(cursor_layer.buffer.width(), 9);
    assert_eq!(cursor_layer.buffer.height(), 16);
    assert_eq!(cursor_layer.damage_bounds(), Some(Rect::new(0, 0, 9, 16)));
    comp.release_snapshot_buffers(&snap);

    comp.stop();
}

#[test]
fn viewport_destination_only_scales_surface_damage_to_full_buffer() {
    let sink = MockSink::new();
    let comp = Compositor::new(
        OutputConfig::new(1080, 2197, 240),
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
    );
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (surf, _, _, _, cfg_w, cfg_h, _) = c.create_configured_toplevel(&g, "Code", "code", None);
    assert_eq!((cfg_w, cfg_h), (540, 1099));

    // Mirror Chromium/Electron fractional-scale Wayland clients: buffer_scale stays 1 while
    // wp_viewport.set_destination scales a 2x physical buffer without calling set_source.
    let vp = c.alloc_id();
    let mut gvp = WireEncoder::new(g.viewporter, wp_viewporter::REQ_GET_VIEWPORT);
    gvp.u32(vp).u32(surf);
    c.send(gvp);
    let mut set_dst = WireEncoder::new(vp, wp_viewport::REQ_SET_DESTINATION);
    set_dst.i32(540).i32(1099);
    c.send(set_dst);

    let (_pool, buf, _fd) = c.create_shm_buffer(
        g.shm,
        1080,
        2197,
        wl_shm::FORMAT_XRGB8888,
        [0x12, 0x13, 0x14, 0xff],
        true,
    );

    // Frame 1: initial map produces full-buffer damage.
    let mut att = WireEncoder::new(surf, wl_surface::REQ_ATTACH);
    att.u32(buf).i32(0).i32(0);
    c.send(att);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap1 = comp.snapshot();
    assert_eq!(snap1.layers.len(), 1);
    assert_eq!(
        snap1.layers[0].damage_bounds(),
        Some(Rect::new(0, 0, 1080, 2197))
    );
    comp.finish_frame_upload(
        &[(
            snap1.layers[0].surface_uid,
            snap1.layers[0].buffer_generation,
            snap1.layers[0].buffer.release_token().clone(),
        )],
        None,
    );
    let _ = c.roundtrip();

    // Frame 2: full surface-local wl_surface.damage(0, 0, 540, 1099) must scale to 1080x2197.
    let mut att2 = WireEncoder::new(surf, wl_surface::REQ_ATTACH);
    att2.u32(buf).i32(0).i32(0);
    c.send(att2);
    let mut dmg2 = WireEncoder::new(surf, wl_surface::REQ_DAMAGE);
    dmg2.i32(0).i32(0).i32(540).i32(1099);
    c.send(dmg2);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap2 = comp.snapshot();
    assert_eq!(
        snap2.layers[0].damage_bounds(),
        Some(Rect::new(0, 0, 1080, 2197))
    );
    comp.finish_frame_upload(
        &[(
            snap2.layers[0].surface_uid,
            snap2.layers[0].buffer_generation,
            snap2.layers[0].buffer.release_token().clone(),
        )],
        None,
    );
    let _ = c.roundtrip();

    // Frame 3: bottom-right quadrant surface damage must map to the bottom-right buffer quadrant.
    let mut att3 = WireEncoder::new(surf, wl_surface::REQ_ATTACH);
    att3.u32(buf).i32(0).i32(0);
    c.send(att3);
    let mut dmg3 = WireEncoder::new(surf, wl_surface::REQ_DAMAGE);
    dmg3.i32(270).i32(550).i32(270).i32(549);
    c.send(dmg3);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();

    let snap3 = comp.snapshot();
    assert_eq!(
        snap3.layers[0].damage_bounds(),
        Some(Rect::new(540, 1099, 540, 1098))
    );
    comp.release_snapshot_buffers(&snap3);

    comp.stop();
}

// ---- wp_single_pixel_buffer_manager_v1 ----

impl TestClient {
    fn create_single_pixel_buffer(&mut self, mgr: u32, rgba: [u32; 4]) -> u32 {
        let buf = self.alloc_id();
        let mut req = WireEncoder::new(
            mgr,
            wp_single_pixel_buffer_manager_v1::REQ_CREATE_U32_RGBA_BUFFER,
        );
        req.u32(buf)
            .u32(rgba[0])
            .u32(rgba[1])
            .u32(rgba[2])
            .u32(rgba[3]);
        self.send(req);
        buf
    }

    fn set_viewport_destination(&mut self, g: &BoundGlobals, surf: u32, w: i32, h: i32) -> u32 {
        let vp = self.alloc_id();
        let mut gvp = WireEncoder::new(g.viewporter, wp_viewporter::REQ_GET_VIEWPORT);
        gvp.u32(vp).u32(surf);
        self.send(gvp);
        let mut sd = WireEncoder::new(vp, wp_viewport::REQ_SET_DESTINATION);
        sd.i32(w).i32(h);
        self.send(sd);
        vp
    }
}

#[test]
fn single_pixel_buffer_renders_viewport_scaled_solid_color_and_releases() {
    let comp = Compositor::new(OutputConfig::new(200, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, ..) = c.create_configured_toplevel(&g, "KWin", "org.kde.kwin", None);

    // The nested KWin main surface: opaque black scaled to the whole output.
    let black = c.create_single_pixel_buffer(g.single_pixel_mgr, [0, 0, 0, u32::MAX]);
    c.set_viewport_destination(&g, surf, 200, 100);
    c.attach_and_commit(surf, black, None);
    let _ = c.roundtrip();
    let snap = comp.snapshot();
    assert_eq!(snap.layers.len(), 1);
    let layer = &snap.layers[0];
    assert!(matches!(layer.buffer, SurfaceBuffer::SinglePixel(_)));
    assert_eq!((layer.buffer.width(), layer.buffer.height()), (1, 1));
    assert_eq!(layer.dst_rect, Rect::new(0, 0, 200, 100));
    assert!(layer.opaque);
    let rendered = snap.render_rgba().unwrap();
    assert_eq!(rendered.pixel(0, 0), [0, 0, 0, 255]);
    assert_eq!(rendered.pixel(199, 99), [0, 0, 0, 255]);
    comp.release_snapshot_buffers(&snap);
    let evs = c.roundtrip();
    assert!(
        evs.iter()
            .any(|e| e.object_id == black && e.opcode == wl_buffer::EVT_RELEASE),
        "expected wl_buffer.release after upload"
    );

    // Opaque blue, then a translucent subsurface: premultiplied 50% white over blue.
    let blue = c.create_single_pixel_buffer(g.single_pixel_mgr, [0, 0, u32::MAX, u32::MAX]);
    c.attach_and_commit(surf, blue, None);
    let child = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(child);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(child).u32(surf);
    c.send(gs);
    let mut sp = WireEncoder::new(sub, wl_subsurface::REQ_SET_POSITION);
    sp.i32(50).i32(20);
    c.send(sp);
    let half = 0x8000_0000;
    let white50 = c.create_single_pixel_buffer(g.single_pixel_mgr, [half, half, half, half]);
    c.set_viewport_destination(&g, child, 10, 10);
    c.attach_and_commit(child, white50, None);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    let snap = comp.snapshot();
    assert_eq!(snap.layers.len(), 2);
    assert_eq!(snap.layers[1].dst_rect, Rect::new(50, 20, 10, 10));
    assert!(!snap.layers[1].opaque);
    let mut bgra = Vec::new();
    snap.layers[1]
        .buffer
        .read_rect_bgra(Rect::new(0, 0, 1, 1), &mut bgra)
        .unwrap();
    assert_eq!(bgra, [128, 128, 128, 128]);
    let rendered = snap.render_rgba().unwrap();
    assert_eq!(rendered.pixel(10, 10), [0, 0, 255, 255]);
    assert_eq!(rendered.pixel(55, 25), [128, 128, 255, 255]);
    assert_eq!(rendered.pixel(60, 30), [0, 0, 255, 255]);

    // Destroying the manager keeps its buffers usable.
    c.send(WireEncoder::new(
        g.single_pixel_mgr,
        wp_single_pixel_buffer_manager_v1::REQ_DESTROY,
    ));
    c.attach_and_commit(surf, black, None);
    let _ = c.roundtrip();
    assert_eq!(
        comp.snapshot().render_rgba().unwrap().pixel(10, 10),
        [0, 0, 0, 255]
    );
    assert!(!c.eof);

    comp.stop();
}

// ---- wp_presentation ----

impl TestClient {
    /// Binds `iface_name` through a fresh registry, returning the new object ID and the events of
    /// the bind roundtrip.
    fn bind_global(&mut self, iface_name: &str) -> (u32, Vec<Event>) {
        let reg = self.alloc_id();
        let mut get_reg = WireEncoder::new(1, wl_display::REQ_GET_REGISTRY);
        get_reg.u32(reg);
        self.send(get_reg);
        let evs = self.roundtrip();
        let (name, ver) = evs
            .iter()
            .filter(|e| e.object_id == reg && e.opcode == wl_registry::EVT_GLOBAL)
            .find_map(|e| {
                let mut q = VecDeque::new();
                let mut dec = WireDecoder::new(&e.payload, &mut q);
                let (name, iface, ver) = (
                    dec.u32().unwrap(),
                    dec.string().unwrap(),
                    dec.u32().unwrap(),
                );
                (iface == iface_name).then_some((name, ver))
            })
            .unwrap_or_else(|| panic!("global {iface_name} not advertised"));
        let id = self.alloc_id();
        let mut b = WireEncoder::new(reg, wl_registry::REQ_BIND);
        b.u32(name).string(iface_name).u32(ver).u32(id);
        self.send(b);
        (id, self.roundtrip())
    }

    fn request_feedback(&mut self, presentation: u32, surf: u32) -> u32 {
        let fb = self.alloc_id();
        let mut req = WireEncoder::new(presentation, wp_presentation::REQ_FEEDBACK);
        req.u32(surf).u32(fb);
        self.send(req);
        fb
    }
}

/// `(object, opcode)` of every event addressed to one of `objs`, in arrival order.
fn events_for(evs: &[Event], objs: &[u32]) -> Vec<(u32, u16)> {
    evs.iter()
        .filter(|e| objs.contains(&e.object_id))
        .map(|e| (e.object_id, e.opcode))
        .collect()
}

fn deleted_ids(evs: &[Event]) -> Vec<u32> {
    evs.iter()
        .filter(|e| e.object_id == 1 && e.opcode == wl_display::EVT_DELETE_ID)
        .map(|e| {
            let mut q = VecDeque::new();
            WireDecoder::new(&e.payload, &mut q).u32().unwrap()
        })
        .collect()
}

#[test]
fn presentation_feedback_presents_newest_commit_and_discards_superseded() {
    use wp_presentation_feedback::{EVT_DISCARDED, EVT_PRESENTED, EVT_SYNC_OUTPUT, KIND_VSYNC};

    let sink = MockSink::new();
    let comp = Compositor::new(OutputConfig::new(200, 100, 240), sink.clone());
    comp.set_presenting(true);
    let mut c = TestClient::connect(&comp);
    let (pres, bind_evs) = c.bind_global("wp_presentation");
    assert_eq!(
        find_u32_event(&bind_evs, pres, wp_presentation::EVT_CLOCK_ID),
        Some(libc::CLOCK_MONOTONIC as u32)
    );
    let g = c.bind_all_globals();
    let (surf, ..) = c.create_configured_toplevel(&g, "KWin", "org.kde.kwin", None);
    let (_pool, buf, _fd) = c.create_shm_buffer(
        g.shm,
        100,
        50,
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 255, 0],
        true,
    );
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // Two content updates before the host composes a frame; the second carries no visual change
    // and must still wake the host for a VSync.
    let fb_old = c.request_feedback(pres, surf);
    c.attach_and_commit(surf, buf, Some(Rect::new(0, 0, 10, 10)));
    let _ = c.roundtrip();
    let vsyncs = sink.vsyncs();
    let fb_new = c.request_feedback(pres, surf);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    assert_eq!(sink.vsyncs(), vsyncs + 1);
    assert!(comp.presentation_pending());

    let snap = comp.snapshot();
    // Committed after the snapshot: not part of that frame.
    let fb_late = c.request_feedback(pres, surf);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    let fbs = [fb_old, fb_new, fb_late];
    assert!(
        events_for(&evs, &fbs).is_empty(),
        "no feedback before a frame"
    );

    comp.frame_presented(
        snap.commit_seq,
        Some(PresentTime {
            sec: 0x1_0000_0002,
            nsec: 345,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &fbs),
        vec![
            (fb_old, EVT_DISCARDED),
            (fb_new, EVT_SYNC_OUTPUT),
            (fb_new, EVT_PRESENTED),
        ]
    );
    assert_eq!(
        find_u32_event(&evs, fb_new, EVT_SYNC_OUTPUT),
        Some(g.output)
    );
    let presented = evs
        .iter()
        .find(|e| e.object_id == fb_new && e.opcode == EVT_PRESENTED)
        .unwrap();
    let mut q = VecDeque::new();
    let mut dec = WireDecoder::new(&presented.payload, &mut q);
    let args: Vec<u32> = (0..7).map(|_| dec.u32().unwrap()).collect();
    // tv_sec_hi, tv_sec_lo, tv_nsec, refresh (60 Hz), seq_hi, seq_lo, flags
    assert_eq!(args, vec![1, 2, 345, 16_666_666, 0, 0, KIND_VSYNC]);
    let deleted = deleted_ids(&evs);
    assert!(deleted.contains(&fb_old) && deleted.contains(&fb_new));
    assert!(comp.presentation_pending());

    // The next frame presents the late update.
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 3,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &fbs),
        vec![(fb_late, EVT_SYNC_OUTPUT), (fb_late, EVT_PRESENTED)]
    );
    assert!(!comp.presentation_pending());

    comp.stop();
}

#[test]
fn presentation_feedback_discarded_when_hidden_dropped_background_or_destroyed() {
    use wp_presentation_feedback::{EVT_DISCARDED, EVT_PRESENTED, EVT_SYNC_OUTPUT};

    let comp = Compositor::new(OutputConfig::new(200, 100, 240), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, ..) = c.create_configured_toplevel(&g, "A", "a", None);
    let (_pool, buf, _fd) = c.create_shm_buffer(
        g.shm,
        100,
        50,
        wl_shm::FORMAT_XRGB8888,
        [0, 0, 255, 0],
        true,
    );
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // Not presenting (the initial state): discarded on commit.
    let fb_hidden = c.request_feedback(g.presentation, surf);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_hidden]),
        vec![(fb_hidden, EVT_DISCARDED)]
    );
    assert!(!comp.presentation_pending());

    // Queued while presenting, then the display hides.
    comp.set_presenting(true);
    let fb_queued = c.request_feedback(g.presentation, surf);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    assert!(events_for(&evs, &[fb_queued]).is_empty());
    comp.set_presenting(false);
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_queued]),
        vec![(fb_queued, EVT_DISCARDED)]
    );

    // A frame that never reached the screen.
    comp.set_presenting(true);
    let fb_dropped = c.request_feedback(g.presentation, surf);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    comp.frame_presented(comp.snapshot().commit_seq, None);
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_dropped]),
        vec![(fb_dropped, EVT_DISCARDED)]
    );

    // A second toplevel covers the first: the background surface's update is never shown.
    let fb_bg = c.request_feedback(g.presentation, surf);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let (surf2, ..) = c.create_configured_toplevel(&g, "B", "b", None);
    let (_pool2, buf2, _fd2) = c.create_shm_buffer(
        g.shm,
        100,
        50,
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 0],
        true,
    );
    let fb_fg = c.request_feedback(g.presentation, surf2);
    c.attach_and_commit(surf2, buf2, None);
    let _ = c.roundtrip();
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 7,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_bg, fb_fg]),
        vec![
            (fb_bg, EVT_DISCARDED),
            (fb_fg, EVT_SYNC_OUTPUT),
            (fb_fg, EVT_PRESENTED),
        ]
    );

    // Destroying a surface discards its committed, then its pending updates.
    let fb_committed = c.request_feedback(g.presentation, surf2);
    c.send(WireEncoder::new(surf2, wl_surface::REQ_COMMIT));
    let fb_pending = c.request_feedback(g.presentation, surf2);
    c.send(WireEncoder::new(surf2, wl_surface::REQ_DESTROY));
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_committed, fb_pending]),
        vec![(fb_committed, EVT_DISCARDED), (fb_pending, EVT_DISCARDED)]
    );
    let deleted = deleted_ids(&evs);
    assert!(deleted.contains(&fb_committed) && deleted.contains(&fb_pending));
    assert!(!comp.presentation_pending());
    assert!(!c.eof, "feedback handling must not disconnect the client");

    comp.stop();
}

#[test]
fn presentation_feedback_of_sync_subsurface_waits_for_parent_commit() {
    use wp_presentation_feedback::{EVT_PRESENTED, EVT_SYNC_OUTPUT};

    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    comp.set_presenting(true);
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (parent, ..) = c.create_configured_toplevel(&g, "Parent", "parent", None);
    let (_pp, pbuf, _pfd) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        true,
    );
    c.attach_and_commit(parent, pbuf, None);
    let _ = c.roundtrip();

    // A synchronized child's commit (buffer + feedback) stays cached until the parent commits, so
    // a frame composed in between does not answer its feedback.
    let child = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(child);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(child).u32(parent);
    c.send(gs);
    let (_cp, cbuf, _cfd) =
        c.create_shm_buffer(g.shm, 20, 20, wl_shm::FORMAT_XRGB8888, [0, 0, 255, 0], true);
    let fb_child = c.request_feedback(g.presentation, child);
    c.attach_and_commit(child, cbuf, None);
    let _ = c.roundtrip();
    assert!(!comp.presentation_pending());
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 1,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert!(events_for(&evs, &[fb_child]).is_empty());

    c.send(WireEncoder::new(parent, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    assert!(comp.presentation_pending());
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 2,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_child]),
        vec![(fb_child, EVT_SYNC_OUTPUT), (fb_child, EVT_PRESENTED)]
    );

    // Feedback for an unknown surface is a protocol error.
    let _ = c.request_feedback(g.presentation, 0xdead);
    let evs = c.pop_events();
    assert!(c.eof);
    assert_eq!(
        find_u32_event(&evs, 1, wl_display::EVT_ERROR),
        Some(1),
        "error must target wl_display (invalid object)"
    );

    comp.stop();
}

#[test]
fn presentation_feedback_discards_when_superseded_without_new_feedback_or_in_sync_cache() {
    use wp_presentation_feedback::{EVT_DISCARDED, EVT_PRESENTED, EVT_SYNC_OUTPUT};

    let comp = Compositor::new(OutputConfig::new(100, 100, 120), MockSink::new());
    comp.set_presenting(true);
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, ..) = c.create_configured_toplevel(&g, "A", "a", None);
    let (_p1, buf1, _f1) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        true,
    );
    let (_p2, buf2, _f2) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 0],
        true,
    );
    c.attach_and_commit(surf, buf1, None);
    let _ = c.roundtrip();

    // Commit 1 with feedback, superseded before snapshot by Commit 2 without feedback -> discarded.
    let fb_superseded = c.request_feedback(g.presentation, surf);
    c.attach_and_commit(surf, buf1, Some(Rect::new(0, 0, 10, 10)));
    c.attach_and_commit(surf, buf2, Some(Rect::new(0, 0, 10, 10)));
    let _ = c.roundtrip();
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 1,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_superseded]),
        vec![(fb_superseded, EVT_DISCARDED)]
    );

    // Commit 1 captured by snapshot, then Commit 2 arrives before frame_presented -> Commit 1 was
    // shown in that snapshot and must still be presented.
    let fb_shown = c.request_feedback(g.presentation, surf);
    c.attach_and_commit(surf, buf1, Some(Rect::new(0, 0, 10, 10)));
    let _ = c.roundtrip();
    let snap = comp.snapshot();
    c.attach_and_commit(surf, buf2, Some(Rect::new(0, 0, 10, 10)));
    let _ = c.roundtrip();
    comp.frame_presented(
        snap.commit_seq,
        Some(PresentTime {
            sec: 2,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_shown]),
        vec![(fb_shown, EVT_SYNC_OUTPUT), (fb_shown, EVT_PRESENTED)]
    );

    // A pure wl_surface.frame callback commit does not supersede the previous content update.
    let fb_keep = c.request_feedback(g.presentation, surf);
    c.attach_and_commit(surf, buf1, Some(Rect::new(0, 0, 10, 10)));
    let cb = c.alloc_id();
    let mut fr = WireEncoder::new(surf, wl_surface::REQ_FRAME);
    fr.u32(cb);
    c.send(fr);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 3,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_keep]),
        vec![(fb_keep, EVT_SYNC_OUTPUT), (fb_keep, EVT_PRESENTED)]
    );

    // Synchronized subsurface committing twice before parent commit discards the replaced cached
    // feedback immediately and presents only the surviving one on parent commit.
    let child = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(child);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(child).u32(surf);
    c.send(gs);
    let (_cp1, cbuf1, _cf1) =
        c.create_shm_buffer(g.shm, 20, 20, wl_shm::FORMAT_XRGB8888, [0, 0, 255, 0], true);
    let (_cp2, cbuf2, _cf2) = c.create_shm_buffer(
        g.shm,
        20,
        20,
        wl_shm::FORMAT_XRGB8888,
        [255, 255, 0, 0],
        true,
    );
    let fb_c1 = c.request_feedback(g.presentation, child);
    c.attach_and_commit(child, cbuf1, None);
    let fb_c2 = c.request_feedback(g.presentation, child);
    c.attach_and_commit(child, cbuf2, None);
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_c1, fb_c2]),
        vec![(fb_c1, EVT_DISCARDED)]
    );

    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 4,
            nsec: 0,
            seq: 0,
        }),
    );
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[fb_c1, fb_c2]),
        vec![(fb_c2, EVT_SYNC_OUTPUT), (fb_c2, EVT_PRESENTED)]
    );
    assert!(!comp.presentation_pending());

    comp.stop();
}

fn decode_output_modes(evs: &[Event], oid: u32) -> Vec<(u32, i32, i32, i32)> {
    evs.iter()
        .filter(|e| e.object_id == oid && e.opcode == wl_output::EVT_MODE)
        .map(|e| {
            let mut q = VecDeque::new();
            let mut dec = WireDecoder::new(&e.payload, &mut q);
            (
                dec.u32().unwrap(),
                dec.i32().unwrap(),
                dec.i32().unwrap(),
                dec.i32().unwrap(),
            )
        })
        .collect()
}

impl TestClient {
    fn bind_output(&mut self, max_version: u32) -> (u32, Vec<Event>) {
        let reg = self.alloc_id();
        let mut get_reg = WireEncoder::new(1, wl_display::REQ_GET_REGISTRY);
        get_reg.u32(reg);
        self.send(get_reg);
        let reg_evs = self.roundtrip();
        let (out_name, out_ver) = reg_evs
            .iter()
            .find_map(|ev| {
                if ev.object_id == reg && ev.opcode == wl_registry::EVT_GLOBAL {
                    let mut q = VecDeque::new();
                    let mut dec = WireDecoder::new(&ev.payload, &mut q);
                    let name = dec.u32().unwrap();
                    let iface = dec.string().unwrap();
                    let ver = dec.u32().unwrap();
                    (iface == "wl_output").then_some((name, ver))
                } else {
                    None
                }
            })
            .unwrap();
        let out_id = self.alloc_id();
        let mut bind = WireEncoder::new(reg, wl_registry::REQ_BIND);
        bind.u32(out_name)
            .string("wl_output")
            .u32(out_ver.min(max_version))
            .u32(out_id);
        self.send(bind);
        let evs = self.roundtrip();
        (out_id, evs)
    }
}

#[test]
fn output_refresh_rate_updates_wl_output_and_presentation_feedback() {
    use wp_presentation_feedback::{EVT_PRESENTED, KIND_VSYNC};
    const MODE_FLAGS: u32 = wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED;

    let sink = MockSink::new();
    let comp = Compositor::new(OutputConfig::new(1264, 2650, 240), sink);
    comp.set_presenting(true);

    let mut c1 = TestClient::connect(&comp);
    let g1 = c1.bind_all_globals();
    let (surf, _xs, tl, ..) = c1.create_configured_toplevel(&g1, "refresh", "refresh", None);
    let (_pool, buf, _) = c1.create_shm_buffer(
        g1.shm,
        64,
        64,
        wl_shm::FORMAT_XRGB8888,
        [10, 20, 30, 0],
        true,
    );
    c1.attach_and_commit(surf, buf, None);
    let _ = c1.roundtrip();

    // Unchanged or invalid (0) refresh rates are no-ops.
    comp.set_output_refresh_mhz(0);
    comp.set_output_refresh_mhz(60_000);
    let noop_evs = c1.roundtrip();
    assert!(decode_output_modes(&noop_evs, g1.output).is_empty());
    assert!(
        !noop_evs
            .iter()
            .any(|e| e.object_id == g1.output && e.opcode == wl_output::EVT_DONE)
    );

    // Updating to 120_000 mHz emits wl_output.mode + wl_output.done without reconfiguring toplevels.
    comp.set_output_refresh_mhz(120_000);
    let evs1 = c1.roundtrip();
    assert_eq!(
        decode_output_modes(&evs1, g1.output),
        vec![(MODE_FLAGS, 1264, 2650, 120_000)]
    );
    assert!(
        evs1.iter()
            .any(|e| e.object_id == g1.output && e.opcode == wl_output::EVT_DONE)
    );
    assert!(
        !evs1
            .iter()
            .any(|e| e.object_id == tl && e.opcode == xdg_toplevel::EVT_CONFIGURE)
    );

    // Newly-bound wl_output clients immediately receive 120_000 mHz.
    let mut c2 = TestClient::connect(&comp);
    let (new_out, new_out_evs) = c2.bind_output(4);
    assert_eq!(
        decode_output_modes(&new_out_evs, new_out),
        vec![(MODE_FLAGS, 1264, 2650, 120_000)]
    );

    // wp_presentation.presented reports 8_333_333 ns (1_000_000_000_000 / 120_000).
    let fb = c1.alloc_id();
    let mut req = WireEncoder::new(g1.presentation, wp_presentation::REQ_FEEDBACK);
    req.u32(surf).u32(fb);
    c1.send(req);
    c1.attach_and_commit(surf, buf, None);
    let _ = c1.roundtrip();
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime {
            sec: 5,
            nsec: 100,
            seq: 0x1_0000_002a,
        }),
    );
    let pres_evs = c1.roundtrip();
    let presented = pres_evs
        .iter()
        .find(|e| e.object_id == fb && e.opcode == EVT_PRESENTED)
        .unwrap();
    let mut q = VecDeque::new();
    let mut dec = WireDecoder::new(&presented.payload, &mut q);
    let args: Vec<u32> = (0..7).map(|_| dec.u32().unwrap()).collect();
    assert_eq!(args, vec![0, 5, 100, 8_333_333, 1, 0x2a, KIND_VSYNC]);

    let pt = PresentTime::from_nanos(12_345_678_901, 42);
    assert_eq!(
        pt,
        PresentTime {
            sec: 12,
            nsec: 345_678_901,
            seq: 42,
        }
    );
    assert_eq!(pt.as_nanos(), 12_345_678_901);
    assert_eq!(
        PresentTime::from_nanos(-1, 7),
        PresentTime {
            sec: 0,
            nsec: 0,
            seq: 7,
        }
    );

    comp.stop();
}

#[test]
fn output_refresh_rate_set_output_preservation_v1_and_clamping() {
    const MODE_FLAGS: u32 = wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED;

    assert_eq!(
        OutputConfig::new(1080, 1920, 240)
            .with_refresh_mhz(0)
            .refresh_mhz,
        60_000
    );
    assert_eq!(
        OutputConfig::new(1080, 1920, 240)
            .with_refresh_mhz(u32::MAX)
            .refresh_mhz,
        i32::MAX as u32
    );

    let sink = MockSink::new();
    let comp = Compositor::new(OutputConfig::new(1264, 2650, 240), sink);

    // v4 client with a configured toplevel.
    let mut c4 = TestClient::connect(&comp);
    let g4 = c4.bind_all_globals();
    let (surf, _xs, tl, ..) = c4.create_configured_toplevel(&g4, "refresh2", "refresh2", None);
    let (_pool, buf, _) =
        c4.create_shm_buffer(g4.shm, 32, 32, wl_shm::FORMAT_XRGB8888, [1, 2, 3, 0], true);
    c4.attach_and_commit(surf, buf, None);
    let _ = c4.roundtrip();

    // v1 client binding wl_output at version 1 (must not receive wl_output.done).
    let mut c1 = TestClient::connect(&comp);
    let (out_v1, _) = c1.bind_output(1);

    // Refresh-only set_output delegates to set_output_refresh_mhz without reconfiguring toplevels,
    // and omits wl_output.done for v1 clients.
    comp.set_output(OutputConfig::new(1264, 2650, 240).with_refresh_mhz(90_000));
    let evs4 = c4.roundtrip();
    assert_eq!(
        decode_output_modes(&evs4, g4.output),
        vec![(MODE_FLAGS, 1264, 2650, 90_000)]
    );
    assert!(
        evs4.iter()
            .any(|e| e.object_id == g4.output && e.opcode == wl_output::EVT_DONE)
    );
    assert!(
        !evs4
            .iter()
            .any(|e| e.object_id == g4.output && e.opcode == wl_output::EVT_GEOMETRY)
    );
    assert!(
        !evs4
            .iter()
            .any(|e| e.object_id == tl && e.opcode == xdg_toplevel::EVT_CONFIGURE)
    );

    let evs1 = c1.roundtrip();
    assert_eq!(
        decode_output_modes(&evs1, out_v1),
        vec![(MODE_FLAGS, 1264, 2650, 90_000)]
    );
    assert!(
        !evs1
            .iter()
            .any(|e| e.object_id == out_v1 && e.opcode == wl_output::EVT_DONE)
    );

    // set_output with refresh_mhz == 0 preserves the current 90_000 mHz across a resize.
    comp.set_output(OutputConfig {
        physical_width: 1080,
        physical_height: 2400,
        scale_120: 240,
        refresh_mhz: 0,
    });
    let resize_evs = c4.roundtrip();
    assert_eq!(
        decode_output_modes(&resize_evs, g4.output),
        vec![(MODE_FLAGS, 1080, 2400, 90_000)]
    );
    assert!(
        resize_evs
            .iter()
            .any(|e| e.object_id == tl && e.opcode == xdg_toplevel::EVT_CONFIGURE)
    );
    let _ = c1.roundtrip();

    // Values above i32::MAX clamp to i32::MAX (positive on the wire) and deduplicate on repeat.
    comp.set_output_refresh_mhz(u32::MAX);
    let clamped_evs = c4.roundtrip();
    assert_eq!(
        decode_output_modes(&clamped_evs, g4.output),
        vec![(MODE_FLAGS, 1080, 2400, i32::MAX)]
    );
    comp.set_output_refresh_mhz(u32::MAX);
    let repeat_evs = c4.roundtrip();
    assert!(decode_output_modes(&repeat_evs, g4.output).is_empty());

    comp.stop();
}

#[test]
fn has_pending_frame_callbacks_tracks_only_visible_mapped_surfaces() {
    let comp = Compositor::new(OutputConfig::new(200, 200, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();

    let (bg_surf, ..) = c.create_configured_toplevel(&g, "Bg", "bg", None);
    let (_p1, bg_buf, _f1) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [255, 0, 0, 0],
        true,
    );
    c.attach_and_commit(bg_surf, bg_buf, None);
    let _ = c.roundtrip();

    let (fg_surf, ..) = c.create_configured_toplevel(&g, "Fg", "fg", None);
    let (_p2, fg_buf, _f2) = c.create_shm_buffer(
        g.shm,
        100,
        100,
        wl_shm::FORMAT_XRGB8888,
        [0, 255, 0, 0],
        true,
    );
    c.attach_and_commit(fg_surf, fg_buf, None);
    let _ = c.roundtrip();

    let queue_frame = |c: &mut TestClient, surf: u32| {
        let cb = c.alloc_id();
        let mut fr = WireEncoder::new(surf, wl_surface::REQ_FRAME);
        fr.u32(cb);
        c.send(fr);
        c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
        let _ = c.roundtrip();
    };

    // Queue a frame callback on the occluded background window only.
    queue_frame(&mut c, bg_surf);
    assert!(
        !comp.has_pending_frame_callbacks(),
        "hidden background window must not keep VSync armed"
    );
    assert!(!comp.has_vsync_work());

    // Queue a frame callback on the visible foreground window.
    queue_frame(&mut c, fg_surf);
    assert!(comp.has_pending_frame_callbacks());
    assert!(comp.has_vsync_work());

    comp.on_vsync(16);
    assert!(!comp.has_pending_frame_callbacks());
    assert!(!comp.has_vsync_work());

    // A mapped desync subsurface of the foreground window also counts as visible work.
    let child_surf = c.alloc_id();
    let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
    cs.u32(child_surf);
    c.send(cs);
    let sub = c.alloc_id();
    let mut gs = WireEncoder::new(g.subcompositor, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.u32(sub).u32(child_surf).u32(fg_surf);
    c.send(gs);
    c.send(WireEncoder::new(sub, wl_subsurface::REQ_SET_DESYNC));
    let (_p3, sub_buf, _f3) =
        c.create_shm_buffer(g.shm, 20, 20, wl_shm::FORMAT_XRGB8888, [0, 0, 255, 0], true);
    c.attach_and_commit(child_surf, sub_buf, None);
    let _ = c.roundtrip();
    queue_frame(&mut c, child_surf);
    assert!(comp.has_pending_frame_callbacks());
    assert!(comp.has_vsync_work());

    comp.on_vsync(32);
    assert!(!comp.has_pending_frame_callbacks());
    assert!(!comp.has_vsync_work());

    // Presentation feedback also counts as VSync work even without frame callbacks.
    comp.set_presenting(true);
    let fb = c.alloc_id();
    let mut preq = WireEncoder::new(g.presentation, wp_presentation::REQ_FEEDBACK);
    preq.u32(fg_surf).u32(fb);
    c.send(preq);
    c.send(WireEncoder::new(fg_surf, wl_surface::REQ_COMMIT));
    let _ = c.roundtrip();
    assert!(!comp.has_pending_frame_callbacks());
    assert!(comp.has_vsync_work());
    comp.frame_presented(
        comp.snapshot().commit_seq,
        Some(PresentTime::from_nanos(16_000_000, 1)),
    );
    assert!(!comp.has_vsync_work());

    // Worker TID is exposed once the worker thread starts and cleared synchronously on stop.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let tid = loop {
        if let Some(tid) = comp.worker_tid() {
            break tid;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "appine-wayland worker thread never published its TID"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert!(tid > 0);
    comp.stop();
    assert_eq!(comp.worker_tid(), None);
}

#[test]
fn output_rotation_updates_wl_output_mode_and_toplevel_configure() {
    const MODE_FLAGS: u32 = wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED;
    let decode_tl_configure = |evs: &[Event], tl_id: u32| -> Vec<(i32, i32)> {
        evs.iter()
            .filter(|e| e.object_id == tl_id && e.opcode == xdg_toplevel::EVT_CONFIGURE)
            .map(|e| {
                let mut q = VecDeque::new();
                let mut dec = WireDecoder::new(&e.payload, &mut q);
                (dec.i32().unwrap(), dec.i32().unwrap())
            })
            .collect()
    };

    let sink = MockSink::new();
    let comp = Compositor::new(OutputConfig::new(1264, 2650, 420), sink);
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let (surf, _xs, tl, ..) = c.create_configured_toplevel(&g, "kwin", "kwin", None);
    let (_pool, buf, _) = c.create_shm_buffer(
        g.shm,
        64,
        64,
        wl_shm::FORMAT_XRGB8888,
        [10, 20, 30, 0],
        true,
    );
    c.attach_and_commit(surf, buf, None);
    let _ = c.roundtrip();

    // Rotate Portrait (1264x2650 @ 3.5x = 361x757) -> Landscape (2650x1264 @ 3.5x = 757x361)
    // and back to Portrait.
    for (phys_w, phys_h, logical_w, logical_h) in [(2650, 1264, 757, 361), (1264, 2650, 361, 757)] {
        comp.set_output(OutputConfig::new(phys_w, phys_h, 420));
        let evs = c.roundtrip();
        assert_eq!(
            decode_output_modes(&evs, g.output),
            vec![(MODE_FLAGS, phys_w as i32, phys_h as i32, 60_000)]
        );
        assert!(
            evs.iter()
                .any(|e| e.object_id == g.output && e.opcode == wl_output::EVT_DONE)
        );
        assert_eq!(decode_tl_configure(&evs, tl), vec![(logical_w, logical_h)]);
    }

    comp.stop();
}

// ---- zwp_pointer_constraints_v1 / zwp_relative_pointer_manager_v1 ----

impl TestClient {
    fn get_pointer(&mut self, g: &BoundGlobals) -> u32 {
        let ptr = self.alloc_id();
        let mut gp = WireEncoder::new(g.seat, wl_seat::REQ_GET_POINTER);
        gp.u32(ptr);
        self.send(gp);
        ptr
    }

    fn create_region(&mut self, g: &BoundGlobals, rects: &[Rect]) -> u32 {
        let reg = self.alloc_id();
        let mut cr = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_REGION);
        cr.u32(reg);
        self.send(cr);
        for r in rects {
            let mut add = WireEncoder::new(reg, wl_region::REQ_ADD);
            add.i32(r.x).i32(r.y).i32(r.width).i32(r.height);
            self.send(add);
        }
        reg
    }

    /// Sends `lock_pointer` (`lock`) or `confine_pointer` and returns the new object ID.
    fn constrain_pointer(
        &mut self,
        g: &BoundGlobals,
        lock: bool,
        surf: u32,
        ptr: u32,
        region: u32,
        lifetime: u32,
    ) -> u32 {
        let id = self.alloc_id();
        let op = if lock {
            zwp_pointer_constraints_v1::REQ_LOCK_POINTER
        } else {
            zwp_pointer_constraints_v1::REQ_CONFINE_POINTER
        };
        let mut req = WireEncoder::new(g.pointer_constraints, op);
        req.u32(id).u32(surf).u32(ptr).u32(region).u32(lifetime);
        self.send(req);
        id
    }

    /// Maps a configured toplevel with an opaque `w`×`h` buffer.
    fn map_toplevel(&mut self, g: &BoundGlobals, title: &str, w: i32, h: i32) -> u32 {
        let (surf, ..) = self.create_configured_toplevel(g, title, title, None);
        let (_pool, buf, _fd) =
            self.create_shm_buffer(g.shm, w, h, wl_shm::FORMAT_XRGB8888, [9, 9, 9, 0], true);
        self.attach_and_commit(surf, buf, None);
        let _ = self.roundtrip();
        surf
    }
}

/// Decodes the `(dx, dy)` of every `zwp_relative_pointer_v1.relative_motion` for `rp`.
fn relative_motions(evs: &[Event], rp: u32) -> Vec<(f64, f64)> {
    evs.iter()
        .filter(|e| e.object_id == rp && e.opcode == zwp_relative_pointer_v1::EVT_RELATIVE_MOTION)
        .map(|e| {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let (_hi, _lo) = (d.u32().unwrap(), d.u32().unwrap());
            (d.fixed().unwrap().to_f64(), d.fixed().unwrap().to_f64())
        })
        .collect()
}

#[test]
fn locked_pointer_activates_on_focus_holds_cursor_and_oneshot_ends_on_focus_loss() {
    use zwp_locked_pointer_v1::{EVT_LOCKED, EVT_UNLOCKED};

    let comp = Compositor::new(OutputConfig::new(200, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let surf = c.map_toplevel(&g, "KWin", 200, 100);
    let ptr = c.get_pointer(&g);
    let rp = c.alloc_id();
    let mut grp = WireEncoder::new(
        g.relative_pointer_mgr,
        zwp_relative_pointer_manager_v1::REQ_GET_RELATIVE_POINTER,
    );
    grp.u32(rp).u32(ptr);
    c.send(grp);
    let lk = c.constrain_pointer(
        &g,
        true,
        surf,
        ptr,
        0,
        zwp_pointer_constraints_v1::LIFETIME_ONESHOT,
    );
    let evs = c.roundtrip();
    assert!(events_for(&evs, &[lk]).is_empty(), "no pointer focus yet");

    // Entering the surface activates the lock.
    comp.pointer_motion(10.0, 10.0, 1);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk]), vec![(lk, EVT_LOCKED)]);
    assert!(
        evs.iter()
            .any(|e| e.object_id == ptr && e.opcode == wl_pointer::EVT_ENTER)
    );

    // While locked the cursor stays and motion arrives only as relative motion.
    comp.pointer_motion(30.0, 25.0, 2);
    comp.pointer_motion_delta(5.0, -3.0, 3);
    let evs = c.roundtrip();
    assert_eq!(relative_motions(&evs, rp), vec![(20.0, 15.0), (5.0, -3.0)]);
    assert!(
        !evs.iter()
            .any(|e| e.object_id == ptr && e.opcode == wl_pointer::EVT_MOTION)
    );
    assert_eq!(comp.snapshot().cursor_pos, Some((10.0, 10.0)));

    // A new active window covers the locked surface and ends the oneshot lock immediately; the
    // next button press enters the new window and motion moves the cursor freely.
    let (surf_b, ..) = c.create_configured_toplevel(&g, "B", "B", None);
    let (_pb, bufb, _fb) =
        c.create_shm_buffer(g.shm, 200, 100, wl_shm::FORMAT_XRGB8888, [9, 9, 9, 0], true);
    c.attach_and_commit(surf_b, bufb, None);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk]), vec![(lk, EVT_UNLOCKED)]);
    comp.pointer_button(0x110, true, 4);
    let evs = c.roundtrip();
    assert!(evs.iter().any(|e| {
        e.object_id == ptr && e.opcode == wl_pointer::EVT_ENTER && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let _serial = d.u32().unwrap();
            d.u32().unwrap() == surf_b
        }
    }));
    comp.pointer_motion_delta(30.0, 20.0, 5);
    let evs = c.roundtrip();
    assert_eq!(comp.snapshot().cursor_pos, Some((40.0, 30.0)));
    assert_eq!(relative_motions(&evs, rp), vec![(30.0, 20.0)]);
    assert!(
        events_for(&evs, &[lk]).is_empty(),
        "a oneshot lock never comes back"
    );

    // The defunct object still accepts its requests.
    let mut hint = WireEncoder::new(lk, zwp_locked_pointer_v1::REQ_SET_CURSOR_POSITION_HINT);
    hint.fixed(Fixed::from_i32(1)).fixed(Fixed::from_i32(1));
    c.send(hint);
    c.send(WireEncoder::new(lk, zwp_locked_pointer_v1::REQ_DESTROY));
    let evs = c.roundtrip();
    assert!(deleted_ids(&evs).contains(&lk));
    assert!(!c.eof);

    comp.stop();
}

#[test]
fn confined_pointer_clamps_to_region_follows_subsurfaces_and_region_commits() {
    use zwp_confined_pointer_v1::{EVT_CONFINED, EVT_UNCONFINED};

    let comp = Compositor::new(OutputConfig::new(200, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let surf = c.map_toplevel(&g, "KWin", 200, 100);
    // A KWin-style layer: a synchronized subsurface over part of the main surface.
    let (_child, _sub, _fd) = create_subsurface_with_buffer(
        &mut c,
        &g,
        surf,
        (50, 20),
        (40, 40),
        wl_shm::FORMAT_XRGB8888,
        [1, 2, 3, 0],
    );
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let ptr = c.get_pointer(&g);
    let reg = c.create_region(&g, &[Rect::new(0, 0, 100, 50)]);
    let cf = c.constrain_pointer(
        &g,
        false,
        surf,
        ptr,
        reg,
        zwp_pointer_constraints_v1::LIFETIME_PERSISTENT,
    );
    let _ = c.roundtrip();

    // Focus on the subsurface layer counts as focus on the constrained main surface.
    comp.pointer_motion(60.0, 30.0, 1);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[cf]), vec![(cf, EVT_CONFINED)]);

    comp.pointer_motion(190.0, 90.0, 2);
    assert_eq!(comp.snapshot().cursor_pos, Some((99.0, 49.0)));
    comp.pointer_motion_delta(-500.0, 3.0, 3);
    assert_eq!(comp.snapshot().cursor_pos, Some((0.0, 49.0)));

    // set_region is double-buffered: it applies on the surface's commit, which leaves the
    // pointer outside the new region; a persistent confinement comes back once it is inside.
    let reg2 = c.create_region(&g, &[Rect::new(150, 0, 50, 100)]);
    let mut sr = WireEncoder::new(cf, zwp_confined_pointer_v1::REQ_SET_REGION);
    sr.u32(reg2);
    c.send(sr);
    let evs = c.roundtrip();
    assert!(events_for(&evs, &[cf]).is_empty());
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[cf]), vec![(cf, EVT_UNCONFINED)]);
    comp.pointer_motion(160.0, 10.0, 4);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[cf]), vec![(cf, EVT_CONFINED)]);
    comp.pointer_motion(10.0, 10.0, 5);
    assert_eq!(comp.snapshot().cursor_pos, Some((150.0, 10.0)));

    // Destroying the surface ends the confinement; the object stays inert.
    c.send(WireEncoder::new(surf, wl_surface::REQ_DESTROY));
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[cf]), vec![(cf, EVT_UNCONFINED)]);
    comp.pointer_motion(5.0, 5.0, 6);
    assert_eq!(comp.snapshot().cursor_pos, Some((5.0, 5.0)));
    assert!(!c.eof);

    comp.stop();
}

#[test]
fn locked_pointer_hint_warps_cursor_on_destroy_and_second_constraint_is_an_error() {
    use zwp_locked_pointer_v1::EVT_LOCKED;

    let comp = Compositor::new(OutputConfig::new(200, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let surf = c.map_toplevel(&g, "KWin", 200, 100);
    let ptr = c.get_pointer(&g);
    let _ = c.roundtrip();
    comp.pointer_motion(10.0, 10.0, 1);
    let lk = c.constrain_pointer(
        &g,
        true,
        surf,
        ptr,
        0,
        zwp_pointer_constraints_v1::LIFETIME_PERSISTENT,
    );
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk]), vec![(lk, EVT_LOCKED)]);

    let mut hint = WireEncoder::new(lk, zwp_locked_pointer_v1::REQ_SET_CURSOR_POSITION_HINT);
    hint.fixed(Fixed::from_f64(50.5)).fixed(Fixed::from_i32(40));
    c.send(hint);
    c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
    c.send(WireEncoder::new(lk, zwp_locked_pointer_v1::REQ_DESTROY));
    let evs = c.roundtrip();
    assert!(events_for(&evs, &[lk]).is_empty());
    assert_eq!(comp.snapshot().cursor_pos, Some((50.5, 40.0)));

    // A surface takes one constraint at a time.
    let _first = c.constrain_pointer(
        &g,
        false,
        surf,
        ptr,
        0,
        zwp_pointer_constraints_v1::LIFETIME_ONESHOT,
    );
    let _second = c.constrain_pointer(
        &g,
        true,
        surf,
        ptr,
        0,
        zwp_pointer_constraints_v1::LIFETIME_ONESHOT,
    );
    let evs = c.pop_events();
    assert!(c.eof);
    assert!(evs.iter().any(|e| {
        e.object_id == 1 && e.opcode == wl_display::EVT_ERROR && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let (obj, code) = (d.u32().unwrap(), d.u32().unwrap());
            obj == g.pointer_constraints
                && code == zwp_pointer_constraints_v1::ERR_ALREADY_CONSTRAINED
        }
    }));

    comp.stop();
}

#[test]
fn pointer_constraints_unlock_on_window_switch_unmap_sync_hint_and_release_relative() {
    use zwp_locked_pointer_v1::{EVT_LOCKED, EVT_UNLOCKED};

    let comp = Compositor::new(OutputConfig::new(200, 100, 120), MockSink::new());
    let mut c = TestClient::connect(&comp);
    let g = c.bind_all_globals();
    let ptr = c.get_pointer(&g);
    let rp = c.alloc_id();
    let mut grp = WireEncoder::new(
        g.relative_pointer_mgr,
        zwp_relative_pointer_manager_v1::REQ_GET_RELATIVE_POINTER,
    );
    grp.u32(rp).u32(ptr);
    c.send(grp);

    // 1. Two toplevels: activating Window B unlocks Window A immediately so pointer motion moves
    // freely on Window B without requiring a click.
    let surf_a = c.map_toplevel(&g, "A", 200, 100);
    let wid_a = comp.windows()[0].id;
    let surf_b = c.map_toplevel(&g, "B", 200, 100);
    let wid_b = comp.windows().iter().find(|w| w.id != wid_a).unwrap().id;
    comp.activate_window(wid_a);
    let _ = c.roundtrip();

    let lk_a = c.constrain_pointer(
        &g,
        true,
        surf_a,
        ptr,
        0,
        zwp_pointer_constraints_v1::LIFETIME_PERSISTENT,
    );
    comp.pointer_motion(10.0, 10.0, 1);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk_a]), vec![(lk_a, EVT_LOCKED)]);

    comp.activate_window(wid_b);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk_a]), vec![(lk_a, EVT_UNLOCKED)]);
    comp.pointer_motion_delta(25.0, 15.0, 2);
    let _ = c.roundtrip();
    assert_eq!(comp.snapshot().cursor_pos, Some((35.0, 25.0)));

    // 2. Destroying an active lock with a committed hint warps the cursor and delivers
    // wl_pointer.motion at the warped coordinates.
    comp.activate_window(wid_a);
    comp.pointer_motion(10.0, 10.0, 3);
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk_a]), vec![(lk_a, EVT_LOCKED)]);
    let mut hint = WireEncoder::new(lk_a, zwp_locked_pointer_v1::REQ_SET_CURSOR_POSITION_HINT);
    hint.fixed(Fixed::from_i32(60)).fixed(Fixed::from_i32(45));
    c.send(hint);
    c.send(WireEncoder::new(surf_a, wl_surface::REQ_COMMIT));
    c.send(WireEncoder::new(lk_a, zwp_locked_pointer_v1::REQ_DESTROY));
    let evs = c.roundtrip();
    assert_eq!(comp.snapshot().cursor_pos, Some((60.0, 45.0)));
    assert!(evs.iter().any(|e| {
        e.object_id == ptr && e.opcode == wl_pointer::EVT_MOTION && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let _time = d.u32().unwrap();
            let x = d.fixed().unwrap().to_f64();
            let y = d.fixed().unwrap().to_f64();
            (x - 60.0).abs() < 1e-3 && (y - 45.0).abs() < 1e-3
        }
    }));

    // 3. Unmapping a locked surface (attach null + commit) unlocks it immediately.
    let lk_unmap = c.constrain_pointer(
        &g,
        true,
        surf_a,
        ptr,
        0,
        zwp_pointer_constraints_v1::LIFETIME_PERSISTENT,
    );
    let evs = c.roundtrip();
    assert_eq!(events_for(&evs, &[lk_unmap]), vec![(lk_unmap, EVT_LOCKED)]);
    let mut att = WireEncoder::new(surf_a, wl_surface::REQ_ATTACH);
    att.u32(0).i32(0).i32(0);
    c.send(att);
    c.send(WireEncoder::new(surf_a, wl_surface::REQ_COMMIT));
    let evs = c.roundtrip();
    assert_eq!(
        events_for(&evs, &[lk_unmap]),
        vec![(lk_unmap, EVT_UNLOCKED)]
    );
    comp.pointer_motion_delta(10.0, 5.0, 4);
    let _ = c.roundtrip();
    assert_eq!(comp.snapshot().cursor_pos, Some((70.0, 50.0)));

    // 4. Releasing wl_pointer silences its relative pointer while keeping the object destroyable.
    comp.pointer_motion_delta(5.0, 0.0, 5);
    let evs = c.roundtrip();
    assert_eq!(relative_motions(&evs, rp), vec![(5.0, 0.0)]);
    c.send(WireEncoder::new(ptr, wl_pointer::REQ_RELEASE));
    let _ = c.roundtrip();
    comp.pointer_motion_delta(5.0, 0.0, 6);
    let evs = c.roundtrip();
    assert!(relative_motions(&evs, rp).is_empty());
    c.send(WireEncoder::new(rp, zwp_relative_pointer_v1::REQ_DESTROY));
    let evs = c.roundtrip();
    assert!(deleted_ids(&evs).contains(&rp));
    assert!(!c.eof);

    // 5. Invalid lifetime targets WL_DISPLAY_ID with ERR_INVALID_METHOD (not mgr_id, where code 1
    // means ERR_ALREADY_CONSTRAINED).
    let ptr2 = c.get_pointer(&g);
    let _bad = c.constrain_pointer(&g, true, surf_b, ptr2, 0, 99);
    let evs = c.pop_events();
    assert!(c.eof);
    assert!(evs.iter().any(|e| {
        e.object_id == 1 && e.opcode == wl_display::EVT_ERROR && {
            let mut q = VecDeque::new();
            let mut d = WireDecoder::new(&e.payload, &mut q);
            let (obj, code) = (d.u32().unwrap(), d.u32().unwrap());
            obj == 1 && code == wl_display::ERR_INVALID_METHOD
        }
    }));

    comp.stop();
}

// ---- zwp_linux_dmabuf_v1, offered only with the GPU's dma-buf switch on ----

mod linux_dmabuf {
    use std::sync::atomic::AtomicBool;

    use appine_kernel::dmabuf::DmaBuf;
    use appine_wayland::dmabuf::{
        DRM_FORMAT_ABGR8888, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_INVALID, DRM_FORMAT_XRGB8888,
        DmabufPlatform, FORMAT_TABLE_ENTRY, FORMATS, MAIN_DEVICE, ahb_blob_fits, ahb_layout_fits,
        format_table,
    };
    use appine_wayland::protocol::{
        DMABUF_GLOBAL, GLOBALS, zwp_linux_buffer_params_v1 as params,
        zwp_linux_dmabuf_feedback_v1 as feedback, zwp_linux_dmabuf_v1,
    };

    use super::common::fake_dmabuf;
    use super::*;

    /// One `accepts` call: the dma-buf's inode, format, width, height, stride.
    type AcceptsCall = (u64, u32, i32, i32, u32);

    #[derive(Default)]
    struct FakePlatform {
        reject: AtomicBool,
        calls: Mutex<Vec<AcceptsCall>>,
    }
    impl DmabufPlatform for FakePlatform {
        fn accepts(
            &self,
            dmabuf: &DmaBuf,
            format: u32,
            width: i32,
            height: i32,
            stride: u32,
        ) -> bool {
            self.calls
                .lock()
                .unwrap()
                .push((dmabuf.ino(), format, width, height, stride));
            !self.reject.load(Ordering::Acquire)
        }
    }

    fn dmabuf_compositor(platform: &Arc<FakePlatform>) -> Arc<Compositor> {
        Compositor::new_with_dmabuf(
            OutputConfig::new(64, 64, 120),
            MockSink::new(),
            Some(Arc::clone(platform) as Arc<dyn DmabufPlatform>),
        )
    }

    fn decode<R>(e: &Event, f: impl FnOnce(&mut WireDecoder<'_>) -> R) -> R {
        let mut q = VecDeque::new();
        let mut d = WireDecoder::new(&e.payload, &mut q);
        f(&mut d)
    }

    /// The registry's `(name, interface, version)` events, and the registry's id.
    fn registry(c: &mut TestClient) -> (u32, Vec<(u32, String, u32)>) {
        let reg = c.alloc_id();
        let mut get_reg = WireEncoder::new(1, wl_display::REQ_GET_REGISTRY);
        get_reg.u32(reg);
        c.send(get_reg);
        let globals = c
            .roundtrip()
            .iter()
            .filter(|e| e.object_id == reg && e.opcode == wl_registry::EVT_GLOBAL)
            .map(|e| {
                decode(e, |d| {
                    (d.u32().unwrap(), d.string().unwrap(), d.u32().unwrap())
                })
            })
            .collect();
        (reg, globals)
    }

    fn bind(c: &mut TestClient, reg: u32, name: u32, iface: &str, version: u32) -> u32 {
        let id = c.alloc_id();
        let mut b = WireEncoder::new(reg, wl_registry::REQ_BIND);
        b.u32(name).string(iface).u32(version).u32(id);
        c.send(b);
        id
    }

    fn bind_dmabuf(c: &mut TestClient, version: u32) -> u32 {
        let (reg, _) = registry(c);
        bind(
            c,
            reg,
            DMABUF_GLOBAL.name as u32,
            "zwp_linux_dmabuf_v1",
            version,
        )
    }

    fn create_params(c: &mut TestClient, dmabuf: u32) -> u32 {
        let id = c.alloc_id();
        let mut cp = WireEncoder::new(dmabuf, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.u32(id);
        c.send(cp);
        id
    }

    fn add(c: &TestClient, p: u32, fd: HostFd, plane: u32, offset: u32, stride: u32, m: u64) {
        let mut a = WireEncoder::new(p, params::REQ_ADD);
        a.fd(fd)
            .u32(plane)
            .u32(offset)
            .u32(stride)
            .u32((m >> 32) as u32)
            .u32(m as u32);
        c.send(a);
    }

    fn create(c: &TestClient, p: u32, w: i32, h: i32, format: u32, flags: u32) {
        let mut cr = WireEncoder::new(p, params::REQ_CREATE);
        cr.i32(w).i32(h).u32(format).u32(flags);
        c.send(cr);
    }

    fn create_immed(c: &mut TestClient, p: u32, w: i32, h: i32, format: u32, flags: u32) -> u32 {
        let id = c.alloc_id();
        let mut ci = WireEncoder::new(p, params::REQ_CREATE_IMMED);
        ci.u32(id).i32(w).i32(h).u32(format).u32(flags);
        c.send(ci);
        id
    }

    /// A `w` by `h` ARGB/XRGB/ABGR `wl_buffer` over a dma-buf of tight rows.
    fn dmabuf_buffer(
        c: &mut TestClient,
        dmabuf: u32,
        d: &Arc<DmaBuf>,
        w: i32,
        h: i32,
        format: u32,
    ) -> u32 {
        let p = create_params(c, dmabuf);
        add(c, p, HostFd::DmaBuf(Arc::clone(d)), 0, 0, w as u32 * 4, 0);
        create_immed(c, p, w, h, format, 0)
    }

    /// The `(object, code)` of the protocol error that ended the client.
    fn protocol_error(c: &mut TestClient) -> Option<(u32, u32)> {
        let evs = c.pop_events();
        assert!(c.eof, "the client must be disconnected");
        evs.iter()
            .find(|e| e.object_id == 1 && e.opcode == wl_display::EVT_ERROR)
            .map(|e| decode(e, |d| (d.u32().unwrap(), d.u32().unwrap())))
    }

    fn released(evs: &[Event], buf: u32) -> bool {
        evs.iter()
            .any(|e| e.object_id == buf && e.opcode == wl_buffer::EVT_RELEASE)
    }

    /// Switch off: the registry is exactly the fifteen `GLOBALS`, and name 16 is unknown.
    #[test]
    fn global_is_absent_without_a_platform() {
        let comp = Compositor::new(OutputConfig::new(64, 64, 120), MockSink::new());
        let mut c = TestClient::connect(&comp);
        let (reg, globals) = registry(&mut c);
        let expected = [
            (1, "wl_compositor", 5),
            (2, "wl_subcompositor", 1),
            (3, "wl_shm", 1),
            (4, "wl_output", 4),
            (5, "wl_seat", 8),
            (6, "xdg_wm_base", 6),
            (7, "zxdg_decoration_manager_v1", 1),
            (8, "wp_viewporter", 1),
            (9, "wp_fractional_scale_manager_v1", 1),
            (10, "wl_data_device_manager", 3),
            (11, "zwp_text_input_manager_v3", 1),
            (12, "wp_single_pixel_buffer_manager_v1", 1),
            (13, "wp_presentation", 2),
            (14, "zwp_pointer_constraints_v1", 1),
            (15, "zwp_relative_pointer_manager_v1", 1),
        ];
        let expected: Vec<_> = expected
            .iter()
            .map(|&(n, i, v)| (n, i.to_owned(), v))
            .collect();
        assert_eq!(globals, expected);
        assert_eq!(GLOBALS.len(), 15);

        bind(&mut c, reg, 16, "zwp_linux_dmabuf_v1", 4);
        let evs = c.pop_events();
        assert!(c.eof);
        let err = evs
            .iter()
            .find(|e| e.object_id == 1 && e.opcode == wl_display::EVT_ERROR)
            .expect("bind of name 16 must fail");
        assert_eq!(
            decode(err, |d| (
                d.u32().unwrap(),
                d.u32().unwrap(),
                d.string().unwrap()
            )),
            (
                1,
                wl_display::ERR_INVALID_OBJECT,
                "unknown global name 16".to_owned()
            )
        );
        comp.stop();
    }

    #[test]
    fn global_is_version_4_after_the_others_with_a_platform() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let mut c = TestClient::connect(&comp);
        let (_, globals) = registry(&mut c);
        assert_eq!(globals.len(), 16);
        assert_eq!(
            globals[15],
            (16, "zwp_linux_dmabuf_v1".to_owned(), 4),
            "{globals:?}"
        );
        // Every other test's client still binds the fifteen.
        let _ = c.bind_all_globals();
        comp.stop();
    }

    #[test]
    fn default_and_surface_feedback_carry_the_table_device_and_one_tranche() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let dmabuf = bind_dmabuf(&mut c, 4);
        let surf = c.alloc_id();
        let mut cs = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_SURFACE);
        cs.u32(surf);
        c.send(cs);
        let evs = c.roundtrip();
        assert!(
            !evs.iter().any(|e| e.object_id == dmabuf),
            "a version 4 bind gets no format or modifier events"
        );

        for surface in [None, Some(surf)] {
            let fb = c.alloc_id();
            let mut gf = match surface {
                None => WireEncoder::new(dmabuf, zwp_linux_dmabuf_v1::REQ_GET_DEFAULT_FEEDBACK),
                Some(_) => WireEncoder::new(dmabuf, zwp_linux_dmabuf_v1::REQ_GET_SURFACE_FEEDBACK),
            };
            gf.u32(fb);
            if let Some(s) = surface {
                gf.u32(s);
            }
            c.send(gf);
            let evs: Vec<Event> = c
                .roundtrip()
                .into_iter()
                .filter(|e| e.object_id == fb)
                .collect();
            let opcodes: Vec<u16> = evs.iter().map(|e| e.opcode).collect();
            assert_eq!(
                opcodes,
                [
                    feedback::EVT_FORMAT_TABLE,
                    feedback::EVT_MAIN_DEVICE,
                    feedback::EVT_TRANCHE_TARGET_DEVICE,
                    feedback::EVT_TRANCHE_FLAGS,
                    feedback::EVT_TRANCHE_FORMATS,
                    feedback::EVT_TRANCHE_DONE,
                    feedback::EVT_DONE,
                ]
            );

            let size = decode(&evs[0], |d| d.u32().unwrap());
            let HostFd::Memfd(table) = c.rx_fds.pop_front().expect("format table fd") else {
                panic!("format table must be a memfd");
            };
            let mut bytes = vec![0u8; size as usize + 1];
            let n = appine_hal::pread(table.as_raw_fd(), &mut bytes, 0).unwrap();
            assert_eq!(n, size as usize);
            bytes.truncate(n);
            assert_eq!(bytes, format_table());
            assert_eq!(bytes.len(), FORMATS.len() * FORMAT_TABLE_ENTRY);
            for (i, entry) in bytes.chunks_exact(FORMAT_TABLE_ENTRY).enumerate() {
                assert_eq!(
                    u32::from_ne_bytes(entry[..4].try_into().unwrap()),
                    FORMATS[i]
                );
                assert_eq!(u64::from_ne_bytes(entry[8..].try_into().unwrap()), 0);
            }
            let seals = unsafe { libc::fcntl(table.as_raw_fd(), libc::F_GET_SEALS) };
            assert_ne!(seals & libc::F_SEAL_WRITE, 0, "the table is sealed");

            for ev in &evs[1..3] {
                decode(ev, |d| {
                    assert_eq!(d.array().unwrap(), MAIN_DEVICE.to_ne_bytes());
                });
            }
            assert_eq!(MAIN_DEVICE, (226 << 8) | 128);
            assert_eq!(decode(&evs[3], |d| d.u32().unwrap()), 0);
            decode(&evs[4], |d| {
                assert_eq!(
                    d.array().unwrap(),
                    [0u16, 1, 2, 3].map(u16::to_ne_bytes).concat()
                );
            });
        }
        comp.stop();
    }

    #[test]
    fn version_3_gets_format_and_modifier_events_and_v1_rejects_create_immed() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        for version in [3u32, 2, 1] {
            let mut c = TestClient::connect(&comp);
            let dmabuf = bind_dmabuf(&mut c, version);
            let evs: Vec<Event> = c
                .roundtrip()
                .into_iter()
                .filter(|e| e.object_id == dmabuf)
                .collect();
            let formats: Vec<u32> = evs
                .iter()
                .filter(|e| e.opcode == zwp_linux_dmabuf_v1::EVT_FORMAT)
                .map(|e| decode(e, |d| d.u32().unwrap()))
                .collect();
            assert_eq!(formats, FORMATS, "v{version} must emit format events");
            let modifiers: Vec<(u32, u32, u32)> = evs
                .iter()
                .filter(|e| e.opcode == zwp_linux_dmabuf_v1::EVT_MODIFIER)
                .map(|e| {
                    decode(e, |d| {
                        (d.u32().unwrap(), d.u32().unwrap(), d.u32().unwrap())
                    })
                })
                .collect();
            if version >= 3 {
                let expected: Vec<_> = FORMATS.iter().map(|&f| (f, 0, 0)).collect();
                assert_eq!(modifiers, expected, "v{version} must emit modifier events");
            } else {
                assert!(
                    modifiers.is_empty(),
                    "v{version} must not emit modifier events"
                );
            }

            let fb = c.alloc_id();
            let mut gf = WireEncoder::new(dmabuf, zwp_linux_dmabuf_v1::REQ_GET_DEFAULT_FEEDBACK);
            gf.u32(fb);
            c.send(gf);
            assert_eq!(
                protocol_error(&mut c),
                Some((dmabuf, wl_display::ERR_INVALID_METHOD))
            );
        }

        // create_immed is since version 2: v1 rejects it with ERR_INVALID_METHOD, v2 accepts it.
        let d = fake_dmabuf(16 * 16 * 4, Some([0; 4]));
        let mut c1 = TestClient::connect(&comp);
        let dmabuf1 = bind_dmabuf(&mut c1, 1);
        let p1 = create_params(&mut c1, dmabuf1);
        add(&c1, p1, HostFd::DmaBuf(Arc::clone(&d)), 0, 0, 64, 0);
        create_immed(&mut c1, p1, 16, 16, DRM_FORMAT_ARGB8888, 0);
        assert_eq!(
            protocol_error(&mut c1),
            Some((p1, wl_display::ERR_INVALID_METHOD))
        );

        let mut c2 = TestClient::connect(&comp);
        let dmabuf2 = bind_dmabuf(&mut c2, 2);
        let p2 = create_params(&mut c2, dmabuf2);
        add(&c2, p2, HostFd::DmaBuf(Arc::clone(&d)), 0, 0, 64, 0);
        let buf2 = create_immed(&mut c2, p2, 16, 16, DRM_FORMAT_ARGB8888, 0);
        let evs2 = c2.roundtrip();
        assert!(!evs2.iter().any(|e| e.object_id == p2));
        c2.send(WireEncoder::new(buf2, wl_buffer::REQ_DESTROY));
        let _ = c2.roundtrip();

        comp.stop();
    }

    #[test]
    fn each_params_error_ends_the_client() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let d = fake_dmabuf(16 * 16 * 4, Some([0; 4]));
        let fd = || HostFd::DmaBuf(Arc::clone(&d));
        type Case = fn(&mut TestClient, u32, &dyn Fn() -> HostFd);
        let cases: [(&str, u32, Case); 10] = [
            ("plane 1", params::ERR_PLANE_IDX, |c, p, fd| {
                add(c, p, fd(), 1, 0, 64, 0)
            }),
            ("plane 0 twice", params::ERR_PLANE_SET, |c, p, fd| {
                add(c, p, fd(), 0, 0, 64, 0);
                add(c, p, fd(), 0, 0, 64, 0);
            }),
            ("no plane", params::ERR_INCOMPLETE, |c, p, _| {
                create_immed(c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
            }),
            ("format", params::ERR_INVALID_FORMAT, |c, p, fd| {
                add(c, p, fd(), 0, 0, 64, 0);
                create_immed(c, p, 16, 16, 0x3231_564e, 0); // NV12
            }),
            ("modifier", params::ERR_INVALID_FORMAT, |c, p, fd| {
                add(c, p, fd(), 0, 0, 64, DRM_FORMAT_MOD_INVALID);
                create_immed(c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
            }),
            ("dimensions", params::ERR_INVALID_DIMENSIONS, |c, p, fd| {
                add(c, p, fd(), 0, 0, 64, 0);
                create_immed(c, p, 0, 16, DRM_FORMAT_ARGB8888, 0);
            }),
            ("offset", params::ERR_OUT_OF_BOUNDS, |c, p, fd| {
                add(c, p, fd(), 0, 4096, 64, 0);
                create_immed(c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
            }),
            ("short stride", params::ERR_OUT_OF_BOUNDS, |c, p, fd| {
                add(c, p, fd(), 0, 0, 60, 0);
                create_immed(c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
            }),
            ("size", params::ERR_OUT_OF_BOUNDS, |c, p, fd| {
                add(c, p, fd(), 0, 0, 64, 0);
                create_immed(c, p, 16, 17, DRM_FORMAT_ARGB8888, 0);
            }),
            ("used", params::ERR_ALREADY_USED, |c, p, fd| {
                add(c, p, fd(), 0, 0, 64, 0);
                create_immed(c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
                create_immed(c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
            }),
        ];
        for (what, code, case) in cases {
            let mut c = TestClient::connect(&comp);
            let dmabuf = bind_dmabuf(&mut c, 4);
            let p = create_params(&mut c, dmabuf);
            case(&mut c, p, &fd);
            assert_eq!(protocol_error(&mut c), Some((p, code)), "{what}");
        }
        // Version 3 may leave the modifier implicit.
        let mut c = TestClient::connect(&comp);
        let dmabuf = bind_dmabuf(&mut c, 3);
        let p = create_params(&mut c, dmabuf);
        add(&c, p, fd(), 0, 0, 64, DRM_FORMAT_MOD_INVALID);
        let buf = create_immed(&mut c, p, 16, 16, DRM_FORMAT_ARGB8888, 0);
        let evs = c.roundtrip();
        assert!(
            !evs.iter().any(|e| e.object_id == p),
            "implicit modifier imports"
        );
        c.send(WireEncoder::new(buf, wl_buffer::REQ_DESTROY));
        let _ = c.roundtrip();
        comp.stop();
    }

    #[test]
    fn import_failures_send_failed_and_leave_an_unusable_buffer() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let d = fake_dmabuf(16 * 16 * 4, Some([0; 4]));
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let dmabuf = bind_dmabuf(&mut c, 4);

        // The platform refuses: create_immed sends failed.
        platform.reject.store(true, Ordering::Release);
        let p = create_params(&mut c, dmabuf);
        add(&c, p, HostFd::DmaBuf(Arc::clone(&d)), 0, 0, 64, 0);
        let refused = create_immed(&mut c, p, 16, 16, DRM_FORMAT_XRGB8888, 0);
        let evs = c.roundtrip();
        assert!(
            evs.iter()
                .any(|e| e.object_id == p && e.opcode == params::EVT_FAILED)
        );
        assert_eq!(
            *platform.calls.lock().unwrap(),
            [(d.ino(), DRM_FORMAT_XRGB8888, 16, 16, 64)]
        );
        platform.reject.store(false, Ordering::Release);

        // flags (y_invert) and a fd that is no dma-buf fail too, without asking the platform;
        // so does create.
        let p = create_params(&mut c, dmabuf);
        add(&c, p, HostFd::DmaBuf(Arc::clone(&d)), 0, 0, 64, 0);
        create_immed(&mut c, p, 16, 16, DRM_FORMAT_ARGB8888, 1);
        let p2 = create_params(&mut c, dmabuf);
        add(
            &c,
            p2,
            HostFd::Memfd(make_memfd(4096, [0; 4], false)),
            0,
            0,
            64,
            0,
        );
        create(&c, p2, 16, 16, DRM_FORMAT_ARGB8888, 0);
        let evs = c.roundtrip();
        for id in [p, p2] {
            assert!(
                evs.iter()
                    .any(|e| e.object_id == id && e.opcode == params::EVT_FAILED),
                "params {id}"
            );
        }
        assert_eq!(platform.calls.lock().unwrap().len(), 1);

        // create without failure answers created with a server-side wl_buffer.
        let p3 = create_params(&mut c, dmabuf);
        add(&c, p3, HostFd::DmaBuf(Arc::clone(&d)), 0, 0, 64, 0);
        create(&c, p3, 16, 16, DRM_FORMAT_ARGB8888, 0);
        let evs = c.roundtrip();
        let created = evs
            .iter()
            .find(|e| e.object_id == p3 && e.opcode == params::EVT_CREATED)
            .expect("created");
        assert!(decode(created, |d| d.u32().unwrap()) >= MIN_SERVER_OBJECT_ID);

        // The refused buffer exists but cannot be attached.
        let (surf, ..) = c.create_configured_toplevel(&g, "t", "t", None);
        let mut att = WireEncoder::new(surf, wl_surface::REQ_ATTACH);
        att.u32(refused).i32(0).i32(0);
        c.send(att);
        assert_eq!(
            protocol_error(&mut c),
            Some((1, wl_display::ERR_INVALID_OBJECT))
        );
        comp.stop();
    }

    #[test]
    fn committed_dmabuf_renders_through_its_mapping() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let dmabuf = bind_dmabuf(&mut c, 4);
        let (surf, _, _, _, w, h, _) = c.create_configured_toplevel(&g, "t", "t", None);
        assert_eq!((w, h), (64, 64));

        // XRGB: [B, G, R, X] in memory, drawn opaque.
        let d = fake_dmabuf(64 * 64 * 4, Some([0x10, 0x20, 0x30, 0x00]));
        let buf = dmabuf_buffer(&mut c, dmabuf, &d, 64, 64, DRM_FORMAT_XRGB8888);
        c.attach_and_commit(surf, buf, Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        let snap = comp.snapshot();
        assert_eq!(snap.layers.len(), 1);
        let layer = &snap.layers[0];
        assert!(layer.opaque);
        let SurfaceBuffer::DmaBuf(b) = &layer.buffer else {
            panic!("expected a dma-buf layer");
        };
        assert!(layer.buffer.as_shm().is_none());
        assert_eq!(
            (b.width(), b.height(), b.stride(), b.format()),
            (64, 64, 256, DRM_FORMAT_XRGB8888)
        );
        assert!(Arc::ptr_eq(b.dmabuf(), &d));
        assert_eq!(
            snap.render_rgba().unwrap().pixel(32, 32),
            [0x30, 0x20, 0x10, 0xff]
        );

        // ABGR: [R, G, B, A] in memory, blended (premultiplied) over black.
        let d2 = fake_dmabuf(64 * 64 * 4, Some([0x40, 0x50, 0x60, 0x80]));
        let buf2 = dmabuf_buffer(&mut c, dmabuf, &d2, 64, 64, DRM_FORMAT_ABGR8888);
        c.attach_and_commit(surf, buf2, Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        let snap = comp.snapshot();
        assert!(!snap.layers[0].opaque);
        assert_eq!(
            snap.render_rgba().unwrap().pixel(32, 32),
            [0x40, 0x50, 0x60, 0xff]
        );

        // Without a CPU mapping nothing can be read back.
        let d3 = fake_dmabuf(64 * 64 * 4, None);
        let buf3 = dmabuf_buffer(&mut c, dmabuf, &d3, 64, 64, DRM_FORMAT_ARGB8888);
        c.attach_and_commit(surf, buf3, Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        assert_eq!(
            comp.snapshot().render_rgba().unwrap_err(),
            ShmError::NotMapped
        );
        comp.stop();
    }

    #[test]
    fn release_waits_for_the_renderers_gpu_read() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let dmabuf = bind_dmabuf(&mut c, 4);
        let (surf, ..) = c.create_configured_toplevel(&g, "t", "t", None);
        let d: Vec<_> = (0..3)
            .map(|_| fake_dmabuf(64 * 64 * 4, Some([0; 4])))
            .collect();
        let bufs: Vec<u32> = d
            .iter()
            .map(|d| dmabuf_buffer(&mut c, dmabuf, d, 64, 64, DRM_FORMAT_ARGB8888))
            .collect();
        let _ = c.roundtrip();

        // The renderer reads buffer 0 on the GPU; a commit replacing it does not release it.
        c.attach_and_commit(surf, bufs[0], Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        let snap = comp.snapshot();
        let token = snap.layers[0].buffer.release_token().clone();
        assert!(token.begin_gpu_read());
        assert!(token.is_gpu_reading());
        c.attach_and_commit(surf, bufs[1], Some(Rect::new(0, 0, 64, 64)));
        assert!(!released(&c.roundtrip(), bufs[0]));
        assert!(!token.is_released());

        // Its upload ack, once the GPU is done, releases it.
        comp.finish_frame_upload(
            &[(
                snap.layers[0].surface_uid,
                snap.layers[0].buffer_generation,
                token.clone(),
            )],
            None,
        );
        assert!(released(&c.roundtrip(), bufs[0]));
        assert!(token.is_released());

        // A buffer the renderer never started reading is released at the commit replacing it,
        // and can no longer be read.
        let snap = comp.snapshot();
        let token = snap.layers[0].buffer.release_token().clone();
        c.attach_and_commit(surf, bufs[2], Some(Rect::new(0, 0, 64, 64)));
        assert!(released(&c.roundtrip(), bufs[1]));
        assert!(!token.begin_gpu_read());
        comp.stop();
    }

    #[test]
    fn fence_pending_follows_the_imported_sync_file() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let dmabuf = bind_dmabuf(&mut c, 4);
        let (surf, ..) = c.create_configured_toplevel(&g, "t", "t", None);
        let d = fake_dmabuf(64 * 64 * 4, Some([0; 4]));
        let buf = dmabuf_buffer(&mut c, dmabuf, &d, 64, 64, DRM_FORMAT_ARGB8888);
        c.attach_and_commit(surf, buf, Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        let snap = comp.snapshot();
        let b = snap.layers[0].buffer.as_dmabuf().unwrap();
        assert!(!b.fence_pending(), "no fence: ready");

        // The kernel's GPU fence is a pipe whose read end turns readable when the GPU retires.
        let (read, write) = appine_hal::pipe_nonblock().unwrap();
        d.set_fence(read);
        assert!(b.fence_pending());
        appine_hal::write(write.as_raw_fd(), b"1").unwrap();
        assert!(!b.fence_pending());
        comp.stop();
    }

    #[test]
    fn ahb_layout_must_match_the_export() {
        // 64 pixels per row at 4 bytes, an image of up to 64x32.
        assert!(ahb_layout_fits(64, 32, 256, 64, 32, 64));
        assert!(ahb_layout_fits(60, 30, 256, 64, 32, 64));
        assert!(!ahb_layout_fits(64, 32, 252, 64, 32, 64), "stride");
        assert!(
            !ahb_layout_fits(64, 32, 240, 64, 32, 60),
            "desc_stride < width"
        );
        assert!(!ahb_layout_fits(65, 32, 256, 64, 32, 64), "width");
        assert!(!ahb_layout_fits(64, 33, 256, 64, 32, 64), "height");
        assert!(!ahb_layout_fits(0, 32, 256, 64, 32, 64), "empty");

        // Linear AHB_FORMAT_BLOB: width is byte length, height == 1, layers == 1.
        assert!(ahb_blob_fits(64, 32, 256, 64 * 32 * 4, 1, 1));
        assert!(ahb_blob_fits(60, 30, 256, 8192, 1, 1));
        assert!(!ahb_blob_fits(64, 32, 256, 64 * 32 * 4 - 1, 1, 1), "short");
        assert!(!ahb_blob_fits(64, 32, 256, 64 * 32 * 4, 2, 1), "height");
        assert!(
            !ahb_blob_fits(64, 32, 256, 64 * 32 * 4, 0, 1),
            "zero height"
        );
        assert!(!ahb_blob_fits(64, 32, 256, 64 * 32 * 4, 1, 2), "layers");
        assert!(
            !ahb_blob_fits(64, 32, 256, 64 * 32 * 4, 1, 0),
            "zero layers"
        );
        assert!(
            !ahb_blob_fits(64, 32, 252, 64 * 32 * 4, 1, 1),
            "narrow stride"
        );
        assert!(!ahb_blob_fits(0, 32, 256, 64 * 32 * 4, 1, 1), "zero width");
        assert!(!ahb_blob_fits(64, 0, 256, 64 * 32 * 4, 1, 1), "zero h");
        assert!(
            !ahb_blob_fits(16, 1 << 16, 1 << 18, u32::MAX, 1, 1),
            "u32 product overflow"
        );
    }

    #[test]
    fn dmabuf_token_distinguishes_released_from_superseded_and_handles_damage_and_destroy() {
        let platform = Arc::new(FakePlatform::default());
        let comp = dmabuf_compositor(&platform);
        let mut c = TestClient::connect(&comp);
        let g = c.bind_all_globals();
        let dmabuf = bind_dmabuf(&mut c, 4);
        let (surf, ..) = c.create_configured_toplevel(&g, "t", "t", None);

        let d0 = fake_dmabuf(64 * 64 * 4, Some([0; 4]));
        let d1 = fake_dmabuf(64 * 64 * 4, Some([1; 4]));
        let buf0 = dmabuf_buffer(&mut c, dmabuf, &d0, 64, 64, DRM_FORMAT_ARGB8888);
        let buf1 = dmabuf_buffer(&mut c, dmabuf, &d1, 64, 64, DRM_FORMAT_ARGB8888);
        let _ = c.roundtrip();

        // 1. Upload and release buf0: released, NOT superseded.
        c.attach_and_commit(surf, buf0, Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        let snap1 = comp.snapshot();
        let uid = snap1.layers[0].surface_uid;
        let gen1 = snap1.layers[0].buffer_generation;
        let tok0 = snap1.layers[0].buffer.release_token().clone();
        assert!(!tok0.is_released() && !tok0.is_superseded());
        assert!(tok0.begin_gpu_read());
        comp.finish_frame_upload(&[(uid, gen1, tok0.clone())], None);
        assert!(released(&c.roundtrip(), buf0));
        assert!(tok0.is_released());
        assert!(!tok0.is_superseded());
        assert!(!tok0.begin_gpu_read());

        // 2. Damage-only commit on the same dma-buf: generation bumps, damage_buffer is non-empty,
        // token stays released and NOT superseded; acking clears damage without a duplicate release.
        let mut dmg = WireEncoder::new(surf, wl_surface::REQ_DAMAGE_BUFFER);
        dmg.i32(4).i32(4).i32(16).i32(16);
        c.send(dmg);
        c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
        let _ = c.roundtrip();
        let snap2 = comp.snapshot();
        let gen2 = snap2.layers[0].buffer_generation;
        assert!(gen2 > gen1);
        assert_eq!(snap2.layers[0].damage_buffer, vec![Rect::new(4, 4, 16, 16)]);
        assert!(snap2.layers[0].buffer.release_token().is_released());
        assert!(!snap2.layers[0].buffer.release_token().is_superseded());
        comp.finish_frame_upload(
            &[(uid, gen2, snap2.layers[0].buffer.release_token().clone())],
            None,
        );
        assert!(
            !released(&c.roundtrip(), buf0),
            "damage-only upload must not emit a duplicate wl_buffer.release"
        );
        assert!(comp.snapshot().layers[0].damage_buffer.is_empty());

        // 3. Metadata-only commit (opaque_region change, no attach, no damage): generation bumps,
        // damage_buffer stays empty, token stays released and NOT superseded.
        let reg = c.alloc_id();
        let mut cr = WireEncoder::new(g.compositor, wl_compositor::REQ_CREATE_REGION);
        cr.u32(reg);
        c.send(cr);
        let mut ra = WireEncoder::new(reg, wl_region::REQ_ADD);
        ra.i32(0).i32(0).i32(64).i32(64);
        c.send(ra);
        let mut op = WireEncoder::new(surf, wl_surface::REQ_SET_OPAQUE_REGION);
        op.u32(reg);
        c.send(op);
        c.send(WireEncoder::new(surf, wl_surface::REQ_COMMIT));
        let _ = c.roundtrip();
        let snap3 = comp.snapshot();
        assert!(snap3.layers[0].buffer_generation > gen2);
        assert!(snap3.layers[0].damage_buffer.is_empty());
        assert!(snap3.layers[0].buffer.release_token().is_released());
        assert!(!snap3.layers[0].buffer.release_token().is_superseded());

        // 4. Replacing buf0 with buf1 marks tok0 superseded without a duplicate release.
        c.attach_and_commit(surf, buf1, Some(Rect::new(0, 0, 64, 64)));
        assert!(!released(&c.roundtrip(), buf0));
        assert!(tok0.is_superseded());
        assert!(tok0.is_released());

        // 5. Destroying a surface while its committed buffer is GPU-reading marks it superseded
        // and defers wl_buffer.release until the upload ack arrives.
        let snap4 = comp.snapshot();
        let tok1 = snap4.layers[0].buffer.release_token().clone();
        assert!(tok1.begin_gpu_read());
        c.send(WireEncoder::new(surf, wl_surface::REQ_DESTROY));
        assert!(!released(&c.roundtrip(), buf1));
        assert!(tok1.is_superseded());
        assert!(tok1.is_gpu_reading());
        assert!(!tok1.is_released());
        assert!(!tok1.begin_gpu_read());
        comp.finish_frame_upload(
            &[(uid, snap4.layers[0].buffer_generation, tok1.clone())],
            None,
        );
        assert!(released(&c.roundtrip(), buf1));
        assert!(tok1.is_released());
        assert!(tok1.is_superseded());

        // 6. Destroying a surface whose committed buffer is PENDING releases it immediately and
        // marks it superseded.
        let (surf2, ..) = c.create_configured_toplevel(&g, "t2", "t2", None);
        c.attach_and_commit(surf2, buf0, Some(Rect::new(0, 0, 64, 64)));
        let _ = c.roundtrip();
        let snap5 = comp.snapshot();
        let tok_pending = snap5.layers[0].buffer.release_token().clone();
        assert!(!tok_pending.is_released() && !tok_pending.is_superseded());
        c.send(WireEncoder::new(surf2, wl_surface::REQ_DESTROY));
        assert!(released(&c.roundtrip(), buf0));
        assert!(tok_pending.is_released());
        assert!(tok_pending.is_superseded());
        assert!(!tok_pending.begin_gpu_read());

        comp.stop();
    }
}
