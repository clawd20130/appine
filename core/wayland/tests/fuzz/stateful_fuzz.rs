//! Layer B: Structure-aware stateful Wayland protocol fuzzer across every advertised global.
//!
//! Tracks live client object IDs across every `ObjectKind`, reuses `wl_display.delete_id`-freed
//! IDs, parses server events (`configure` serials, server-allocated `wl_data_offer` IDs,
//! `wl_data_source.send` pipes, `delete_id`), mutates unsealed shm memfds via `ftruncate`, and
//! interleaves all host `Compositor` operations while a parallel healthy `CanaryClient` verifies
//! liveness, isolation, and pixel-accurate `SceneSnapshot::render_rgba`.
//!
//! Per-interface client request generators live in [`crate::stateful_actions`].

use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use appine_kernel::display::{DisplayBackend, DisplayConnection, HostFd};
use appine_kernel::errno::Errno;
use appine_wayland::dmabuf::DRM_FORMAT_XRGB8888;
use appine_wayland::protocol::{
    DMABUF_GLOBAL, GLOBALS, MAX_CLIENT_OBJECT_ID, WL_DISPLAY_ID, wl_compositor, wl_data_device,
    wl_data_device_manager, wl_data_source, wl_display, wl_registry, wl_seat, wl_shm, wl_shm_pool,
    wl_surface, xdg_surface, xdg_wm_base, zwp_linux_buffer_params_v1, zwp_text_input_manager_v3,
};
use appine_wayland::wire::{HEADER_SIZE, WireDecoder, WireEncoder, peek_message};
use appine_wayland::{Compositor, DmabufPlatform, OutputConfig, PresentTime, ShmError};

use crate::harness::{
    CanaryClient, FuzzDmabufPlatform, FuzzSink, make_memfd, open_fd_count, send_best_effort,
    verify_teardown_and_fds, wl_msg,
};
use crate::prng::Rng;

pub(crate) struct TrackedPool {
    pub id: u32,
    pub fd: OwnedFd,
    pub size: usize,
    pub sealed: bool,
}

/// Live Wayland protocol object IDs tracked per [`FuzzClient`].
#[derive(Default)]
pub(crate) struct Objects {
    pub registries: Vec<u32>,
    pub compositors: Vec<u32>,
    pub surfaces: Vec<u32>,
    pub regions: Vec<u32>,
    pub subcompositors: Vec<u32>,
    pub subsurfaces: Vec<u32>,
    pub shms: Vec<u32>,
    pub pools: Vec<TrackedPool>,
    pub buffers: Vec<u32>,
    pub outputs: Vec<u32>,
    pub seats: Vec<u32>,
    pub pointers: Vec<u32>,
    pub keyboards: Vec<u32>,
    pub touches: Vec<u32>,
    pub wm_bases: Vec<u32>,
    pub positioners: Vec<u32>,
    pub xdg_surfaces: Vec<u32>,
    pub xdg_serials: HashMap<u32, VecDeque<u32>>,
    pub toplevels: Vec<u32>,
    pub popups: Vec<u32>,
    pub dec_mgrs: Vec<u32>,
    pub decorations: Vec<u32>,
    pub viewporters: Vec<u32>,
    pub viewports: Vec<u32>,
    pub fs_mgrs: Vec<u32>,
    pub frac_scales: Vec<u32>,
    pub dd_mgrs: Vec<u32>,
    pub data_devices: Vec<u32>,
    pub data_sources: Vec<u32>,
    pub data_offers: Vec<u32>,
    pub ti_mgrs: Vec<u32>,
    pub text_inputs: Vec<u32>,
    pub single_pixel_mgrs: Vec<u32>,
    pub presentations: Vec<u32>,
    pub constraint_mgrs: Vec<u32>,
    /// `(object, is_lock)` for `zwp_locked_pointer_v1` / `zwp_confined_pointer_v1`.
    pub constraints: Vec<(u32, bool)>,
    pub relative_pointer_mgrs: Vec<u32>,
    pub relative_pointers: Vec<u32>,
    /// `(object, version)` for `zwp_linux_dmabuf_v1`.
    pub dmabufs: Vec<(u32, u32)>,
    pub dmabuf_params: Vec<u32>,
    pub dmabuf_feedbacks: Vec<u32>,
}

impl Objects {
    pub fn record_global(&mut self, iface: &str, id: u32, max_entries: usize) {
        let slot = match iface {
            "wl_compositor" => &mut self.compositors,
            "wl_subcompositor" => &mut self.subcompositors,
            "wl_shm" => &mut self.shms,
            "wl_output" => &mut self.outputs,
            "wl_seat" => &mut self.seats,
            "xdg_wm_base" => &mut self.wm_bases,
            "zxdg_decoration_manager_v1" => &mut self.dec_mgrs,
            "wp_viewporter" => &mut self.viewporters,
            "wp_fractional_scale_manager_v1" => &mut self.fs_mgrs,
            "wl_data_device_manager" => &mut self.dd_mgrs,
            "zwp_text_input_manager_v3" => &mut self.ti_mgrs,
            "wp_single_pixel_buffer_manager_v1" => &mut self.single_pixel_mgrs,
            "wp_presentation" => &mut self.presentations,
            "zwp_pointer_constraints_v1" => &mut self.constraint_mgrs,
            "zwp_relative_pointer_manager_v1" => &mut self.relative_pointer_mgrs,
            _ => return,
        };
        if slot.len() < max_entries {
            slot.push(id);
        }
    }
}

pub(crate) struct FuzzClient {
    conn: Arc<dyn DisplayConnection>,
    pub compositor: Arc<Compositor>,
    next_id: u32,
    pub freed_ids: VecDeque<u32>,
    rx_bytes: Vec<u8>,
    rx_fds: VecDeque<HostFd>,
    pub dead: bool,
    pub stalled_reader: bool,
    pub obj: Objects,
    /// The compositor offers `zwp_linux_dmabuf_v1` (the GPU's dma-buf switch on).
    pub dmabuf: bool,
}

impl FuzzClient {
    fn connect(compositor: &Arc<Compositor>, rng: &mut Rng, pid: i32, dmabuf: bool) -> Self {
        let conn = compositor
            .accept(1000, 1000, pid)
            .expect("fuzz client accept failed");
        let mut client = Self {
            conn,
            compositor: Arc::clone(compositor),
            next_id: 2,
            freed_ids: VecDeque::new(),
            rx_bytes: Vec::new(),
            rx_fds: VecDeque::new(),
            dead: false,
            stalled_reader: rng.chance(1, 10),
            obj: Objects::default(),
            dmabuf,
        };
        client.bootstrap(rng);
        client
    }

    pub(crate) fn alloc_id(&mut self, rng: &mut Rng) -> u32 {
        // Reuse freed IDs ~25% of the time to catch stale-ID confusion bugs.
        if !self.freed_ids.is_empty() && rng.chance(1, 4) {
            return self.freed_ids.pop_front().unwrap();
        }
        let id = self.next_id;
        self.next_id = if self.next_id >= MAX_CLIENT_OBJECT_ID {
            2
        } else {
            self.next_id + 1
        };
        id
    }

    fn send_raw(&mut self, enc: WireEncoder, mutate_rng: Option<&mut Rng>) {
        if self.dead {
            return;
        }
        let (mut bytes, fds) = enc.finish();
        if let Some(rng) = mutate_rng
            && rng.chance(1, 50)
        {
            rng.mutate_bytes(&mut bytes);
        }
        if !send_best_effort(&*self.conn, &bytes, fds) {
            self.dead = true;
        }
    }

    /// Sends a structured request with ~2% wire-mutation injection to exercise error recovery.
    pub(crate) fn send_enc(&mut self, enc: WireEncoder, rng: &mut Rng) {
        self.send_raw(enc, Some(rng));
    }

    /// Sends a structured request verbatim (used for bootstrap and targeted multi-step sequences).
    pub(crate) fn send_enc_clean(&mut self, enc: WireEncoder) {
        self.send_raw(enc, None);
    }

    pub(crate) fn send0(&mut self, obj: u32, op: u16, rng: &mut Rng) {
        self.send_enc(WireEncoder::new(obj, op), rng);
    }

    pub(crate) fn send_u32(&mut self, obj: u32, op: u16, a: u32, rng: &mut Rng) {
        self.send_enc(wl_msg!(obj, op; u32(a)), rng);
    }

    pub(crate) fn send_u32_2(&mut self, obj: u32, op: u16, a: u32, b: u32, rng: &mut Rng) {
        self.send_enc(wl_msg!(obj, op; u32(a), u32(b)), rng);
    }

    pub(crate) fn send_i32_2(&mut self, obj: u32, op: u16, a: i32, b: i32, rng: &mut Rng) {
        self.send_enc(wl_msg!(obj, op; i32(a), i32(b)), rng);
    }

    pub(crate) fn send_boundary_i32_2(&mut self, obj: u32, op: u16, rng: &mut Rng) {
        let (a, b) = (rng.boundary_i32(), rng.boundary_i32());
        self.send_i32_2(obj, op, a, b, rng);
    }

    pub(crate) fn send_boundary_i32_4(&mut self, obj: u32, op: u16, rng: &mut Rng) {
        let [a, b, c, d] = std::array::from_fn(|_| rng.boundary_i32());
        self.send_enc(wl_msg!(obj, op; i32(a), i32(b), i32(c), i32(d)), rng);
    }

    pub(crate) fn create_u32(&mut self, obj: u32, op: u16, rng: &mut Rng) -> u32 {
        let id = self.alloc_id(rng);
        self.send_u32(obj, op, id, rng);
        id
    }

    pub(crate) fn create_u32_arg(&mut self, obj: u32, op: u16, arg: u32, rng: &mut Rng) -> u32 {
        let id = self.alloc_id(rng);
        self.send_u32_2(obj, op, id, arg, rng);
        id
    }

    pub(crate) fn pick_or_bad(&self, rng: &mut Rng, list: &[u32]) -> Option<u32> {
        if list.is_empty() {
            return None;
        }
        // ~4% chance to substitute a bogus/0/wrong object ID.
        if rng.chance(1, 25) {
            Some(rng.boundary_u32())
        } else {
            Some(*rng.choose(list).unwrap())
        }
    }

    /// Binds every advertised global and optionally maps an initial toplevel so fuzz steps
    /// immediately hit rich compositor state (subsurfaces, popups, IME, clipboard, scene layers,
    /// `render_rgba`).
    fn bootstrap(&mut self, rng: &mut Rng) {
        let reg = self.alloc_id(rng);
        self.send_enc_clean(wl_msg!(WL_DISPLAY_ID, wl_display::REQ_GET_REGISTRY; u32(reg)));
        self.obj.registries.push(reg);

        for g in GLOBALS {
            let ver = 1 + (rng.next_u32() % g.version);
            let id = self.alloc_id(rng);
            self.send_enc_clean(wl_msg!(reg, wl_registry::REQ_BIND; u32(g.name as u32), string(g.interface), u32(ver), u32(id)));
            self.obj.record_global(g.interface, id, usize::MAX);
        }
        if self.dmabuf {
            let ver = 1 + (rng.next_u32() % DMABUF_GLOBAL.version);
            let id = self.alloc_id(rng);
            self.send_enc_clean(wl_msg!(reg, wl_registry::REQ_BIND; u32(DMABUF_GLOBAL.name as u32), string(DMABUF_GLOBAL.interface), u32(ver), u32(id)));
            self.obj.dmabufs.push((id, ver));
        }

        if let (Some(&comp_id), Some(&shm_id), Some(&wm_id)) = (
            self.obj.compositors.first(),
            self.obj.shms.first(),
            self.obj.wm_bases.first(),
        ) {
            let seal = rng.gen_bool();
            let (w, h) = (32i32, 32i32);
            let size = (w * h * 4) as usize;
            let fd = make_memfd(size, [0x22, 0x66, 0xaa, 0xcc], seal);
            let dup = appine_hal::dup_owned(fd.as_raw_fd()).unwrap();
            let pool_id = self.alloc_id(rng);
            self.send_enc_clean(wl_msg!(shm_id, wl_shm::REQ_CREATE_POOL; u32(pool_id), fd(HostFd::Memfd(dup)), i32(size as i32)));
            self.obj.pools.push(TrackedPool {
                id: pool_id,
                fd,
                size,
                sealed: seal,
            });

            let mut buf_id = self.alloc_id(rng);
            self.send_enc_clean(wl_msg!(pool_id, wl_shm_pool::REQ_CREATE_BUFFER; u32(buf_id), i32(0), i32(w), i32(h), i32(w * 4), u32(wl_shm::FORMAT_ARGB8888)));
            self.obj.buffers.push(buf_id);
            if let Some(&(dmabuf, dmabuf_ver)) = self.obj.dmabufs.first()
                && dmabuf_ver
                    >= appine_wayland::protocol::zwp_linux_dmabuf_v1::CREATE_IMMED_SINCE_VERSION
                && let Some(id) =
                    self.create_dmabuf_buffer(dmabuf, w, h, DRM_FORMAT_XRGB8888, true, rng)
            {
                // The window shows a dma-buf first.
                self.obj.buffers.push(id);
                buf_id = id;
            }

            let (surf, xdg, tl) = (self.alloc_id(rng), self.alloc_id(rng), self.alloc_id(rng));
            self.send_enc_clean(wl_msg!(comp_id, wl_compositor::REQ_CREATE_SURFACE; u32(surf)));
            self.send_enc_clean(
                wl_msg!(wm_id, xdg_wm_base::REQ_GET_XDG_SURFACE; u32(xdg), u32(surf)),
            );
            self.send_enc_clean(wl_msg!(xdg, xdg_surface::REQ_GET_TOPLEVEL; u32(tl)));
            self.obj.surfaces.push(surf);
            self.obj.xdg_surfaces.push(xdg);
            self.obj.toplevels.push(tl);

            self.send_enc_clean(wl_msg!(surf, wl_surface::REQ_COMMIT));
            self.compositor.flush();
            self.drain_events(rng);

            if rng.chance(3, 4)
                && let Some(serial) = self
                    .obj
                    .xdg_serials
                    .get_mut(&xdg)
                    .and_then(|q| q.pop_front())
            {
                self.send_enc_clean(wl_msg!(xdg, xdg_surface::REQ_ACK_CONFIGURE; u32(serial)));
                self.send_enc_clean(
                    wl_msg!(surf, wl_surface::REQ_ATTACH; u32(buf_id), i32(0), i32(0)),
                );
                self.send_enc_clean(wl_msg!(surf, wl_surface::REQ_COMMIT));
            }

            if let Some(&seat) = self.obj.seats.first() {
                if rng.gen_bool() {
                    let id = self.alloc_id(rng);
                    self.send_enc_clean(wl_msg!(seat, wl_seat::REQ_GET_POINTER; u32(id)));
                    self.obj.pointers.push(id);
                }
                if rng.gen_bool() {
                    let id = self.alloc_id(rng);
                    self.send_enc_clean(wl_msg!(seat, wl_seat::REQ_GET_KEYBOARD; u32(id)));
                    self.obj.keyboards.push(id);
                }
                if let Some(&dd_mgr) = self.obj.dd_mgrs.first()
                    && rng.gen_bool()
                {
                    let id = self.alloc_id(rng);
                    self.send_enc_clean(wl_msg!(dd_mgr, wl_data_device_manager::REQ_GET_DATA_DEVICE; u32(id), u32(seat)));
                    self.obj.data_devices.push(id);
                }
                if let Some(&ti_mgr) = self.obj.ti_mgrs.first()
                    && rng.gen_bool()
                {
                    let id = self.alloc_id(rng);
                    self.send_enc_clean(wl_msg!(ti_mgr, zwp_text_input_manager_v3::REQ_GET_TEXT_INPUT; u32(id), u32(seat)));
                    self.obj.text_inputs.push(id);
                }
            }
        }
        self.compositor.flush();
        self.drain_events(rng);
    }

    pub(crate) fn drain_events(&mut self, rng: &mut Rng) {
        if self.dead || self.stalled_reader {
            return;
        }
        for _ in 0..32 {
            match self.conn.recv(65536, 32) {
                Ok(msg) if msg.data.is_empty() && msg.fds.is_empty() => {
                    self.dead = true;
                    break;
                }
                Ok(msg) => {
                    self.rx_bytes.extend_from_slice(&msg.data);
                    self.rx_fds.extend(msg.fds);
                }
                Err(Errno::EAGAIN) => break,
                Err(_) => {
                    self.dead = true;
                    break;
                }
            }
        }
        while let Ok(Some(hdr)) = peek_message(&self.rx_bytes) {
            let raw: Vec<u8> = self.rx_bytes.drain(..hdr.size).collect();
            self.handle_server_event(rng, hdr.object_id, hdr.opcode, &raw[HEADER_SIZE..]);
        }
        self.rx_fds.clear();
    }

    fn handle_server_event(&mut self, rng: &mut Rng, oid: u32, opcode: u16, payload: &[u8]) {
        let mut dec = WireDecoder::new(payload, &mut self.rx_fds);
        if oid == WL_DISPLAY_ID {
            match opcode {
                wl_display::EVT_ERROR => self.dead = true,
                wl_display::EVT_DELETE_ID => {
                    if let Ok(id) = dec.u32()
                        && self.freed_ids.len() < 128
                    {
                        self.freed_ids.push_back(id);
                    }
                }
                _ => {}
            }
        } else if opcode == xdg_surface::EVT_CONFIGURE && self.obj.xdg_surfaces.contains(&oid) {
            if let Ok(serial) = dec.u32() {
                let q = self.obj.xdg_serials.entry(oid).or_default();
                if q.len() < 32 {
                    q.push_back(serial);
                }
            }
        } else if opcode == wl_data_device::EVT_DATA_OFFER && self.obj.data_devices.contains(&oid) {
            if let Ok(offer_id) = dec.u32()
                && self.obj.data_offers.len() < 32
                && !self.obj.data_offers.contains(&offer_id)
            {
                self.obj.data_offers.push(offer_id);
            }
        } else if opcode == zwp_linux_buffer_params_v1::EVT_CREATED
            && self.obj.dmabuf_params.contains(&oid)
        {
            if let Ok(buf_id) = dec.u32()
                && self.obj.buffers.len() < 16
                && !self.obj.buffers.contains(&buf_id)
            {
                self.obj.buffers.push(buf_id);
            }
        } else if opcode == wl_data_source::EVT_SEND
            && self.obj.data_sources.contains(&oid)
            && let (Ok(_mime), Ok(host_fd)) = (dec.string(), dec.fd())
        {
            let owned = match host_fd {
                HostFd::Pipe(f) | HostFd::Memfd(f) | HostFd::PinnedMemfd(f, _) => f,
                HostFd::DmaBuf(_) => unreachable!("the compositor sends no dma-bufs"),
            };
            match rng.gen_usize(3) {
                0 => {
                    let text = rng.gen_string(64);
                    let _ = appine_hal::write(owned.as_raw_fd(), text.as_bytes());
                }
                1 => {
                    let _ = appine_hal::write(owned.as_raw_fd(), &[0xff, 0xfe, b'a', 0x80]);
                }
                _ => {} // Immediate EOF on drop.
            }
        }
    }

    fn close(self) {
        self.conn.close();
    }
}

/// Runs a host-side compositor operation chosen deterministically by `rng`. With `dmabuf`, a
/// snapshot may also start a GPU read of a dma-buf layer, whose ack comes with the others.
fn step_host_op(
    compositor: &Compositor,
    rng: &mut Rng,
    step: usize,
    canary_wid: u64,
    dmabuf: bool,
) {
    let ts = (step as u32).wrapping_mul(16);
    match rng.gen_usize(16) {
        0 | 1 => {
            let snap = compositor.snapshot();
            let mut uploaded = Vec::with_capacity(snap.layers.len());
            for layer in &snap.layers {
                if dmabuf && layer.buffer.as_dmabuf().is_some() && rng.gen_bool() {
                    let _ = layer.buffer.release_token().begin_gpu_read();
                }
                let _ = layer.damage_bounds();
                if let Some(&r) = layer.upload_damage_rects().first() {
                    let mut tmp = Vec::new();
                    let _ = layer.buffer.read_rect_bgra(r, &mut tmp);
                }
                uploaded.push((
                    layer.surface_uid,
                    layer.buffer_generation,
                    layer.buffer.release_token().clone(),
                ));
            }
            match snap.render_rgba() {
                Ok(frame) => {
                    assert_eq!(frame.rgba.len(), (frame.width * frame.height * 4) as usize);
                    if rng.gen_bool() {
                        compositor.finish_frame_upload(&uploaded, Some(ts));
                    } else {
                        compositor.release_snapshot_buffers(&snap);
                    }
                }
                Err(ShmError::Truncated | ShmError::OutOfBounds) => {
                    for layer in &snap.layers {
                        if layer.buffer.validate_backing_size().is_err() {
                            compositor.report_shm_error(
                                layer.buffer.release_token(),
                                "fuzz detected truncated shm",
                            );
                        }
                    }
                }
                Err(ShmError::NotMapped) if dmabuf => compositor.release_snapshot_buffers(&snap),
                Err(other) => panic!("unexpected ShmError in render_rgba: {other}"),
            }
        }
        2 => compositor.on_vsync(ts),
        3 => {
            let scale = rng.pick(&[120u32, 150, 180, 240, 360]);
            let phys_w = (rng.pick(&[160u32, 240, 320, 480]) * scale) / 120;
            let phys_h = (rng.pick(&[120u32, 180, 240, 360]) * scale) / 120;
            compositor.set_output(OutputConfig::new(phys_w, phys_h, scale));
        }
        4 => {
            let wins = compositor.windows();
            if let Some(w) = rng.choose(&wins) {
                if rng.gen_bool() {
                    compositor.activate_window(w.id);
                } else if w.id != canary_wid {
                    compositor.close_window(w.id);
                }
            }
        }
        5 => compositor.pointer_motion(rng.boundary_f64(), rng.boundary_f64(), ts),
        6 => compositor.pointer_motion_delta(rng.boundary_f64(), rng.boundary_f64(), ts),
        7 => compositor.set_cursor_visible(rng.gen_bool()),
        8 => compositor.pointer_button(rng.pick(&[0x110u32, 0x111, 0x112]), rng.gen_bool(), ts),
        9 => match rng.gen_usize(3) {
            0 => compositor.pointer_axis(
                rng.gen_bool(),
                rng.boundary_f64(),
                rng.boundary_i32(),
                rng.gen_usize(5) as u32,
                ts,
            ),
            1 => compositor.pointer_axis_frame(
                rng.boundary_f64(),
                rng.boundary_f64(),
                rng.boundary_i32(),
                rng.boundary_i32(),
                rng.gen_usize(5) as u32,
                ts,
            ),
            _ => compositor.pointer_axis_stop(
                rng.gen_bool(),
                rng.gen_bool(),
                rng.gen_usize(5) as u32,
                ts,
            ),
        },
        10 => {
            compositor.key(rng.gen_usize(128) as u32, rng.gen_bool(), ts);
            if rng.gen_bool() {
                compositor.modifiers(
                    rng.next_u32() & 0xff,
                    rng.next_u32() & 0xff,
                    rng.next_u32() & 0xff,
                    rng.next_u32() & 3,
                );
            }
        }
        11 => {
            let tid = rng.gen_i32_range(0, 5);
            match rng.gen_usize(5) {
                0 => compositor.touch_down(tid, rng.boundary_f64(), rng.boundary_f64(), ts),
                1 => compositor.touch_motion(tid, rng.boundary_f64(), rng.boundary_f64(), ts),
                2 => compositor.touch_up(tid, ts),
                3 => compositor.touch_frame(),
                _ => compositor.touch_cancel(),
            }
        }
        12 => {
            let _ = compositor.ime_active();
            match rng.gen_usize(5) {
                0 => {
                    let s = rng.gen_bool().then(|| rng.gen_string(64));
                    let _ = compositor.ime_preedit(
                        s.as_deref(),
                        rng.boundary_i32(),
                        rng.boundary_i32(),
                    );
                }
                1 => {
                    let _ = compositor.ime_commit(&rng.gen_string(64));
                }
                2 => {
                    let _ =
                        compositor.ime_delete_surrounding(rng.boundary_u32(), rng.boundary_u32());
                }
                3 => {
                    compositor.ime_commit_or_fallback(
                        &rng.gen_string(32),
                        rng.next_u32() & 0x5,
                        ts,
                    );
                }
                _ => compositor.ime_delete_surrounding_or_fallback(
                    rng.gen_usize(100) as u32,
                    rng.gen_usize(100) as u32,
                    ts,
                ),
            }
        }
        13 => {
            let val = match rng.gen_usize(5) {
                0 => None,
                1 => Some("X".repeat(96 * 1024)), // > 64 KiB pipe buffer -> exercises appine-clip-tx
                _ => Some(rng.gen_string(128)),
            };
            compositor.set_host_clipboard(val);
        }
        14 => {
            let _ = compositor.presentation_pending();
            match rng.gen_usize(4) {
                0 => compositor.set_presenting(rng.gen_bool()),
                1 => compositor.frame_presented(compositor.snapshot().commit_seq, None),
                2 => compositor.frame_presented(
                    rng.pick(&[0, u64::MAX, compositor.snapshot().commit_seq]),
                    Some(PresentTime::now()),
                ),
                _ => compositor.frame_presented(
                    compositor.snapshot().commit_seq,
                    Some(PresentTime {
                        sec: rng.next_u32() as u64 | ((rng.next_u32() as u64) << 32),
                        nsec: rng.next_u32(),
                        seq: rng.next_u32() as u64,
                    }),
                ),
            }
        }
        _ => compositor.flush(),
    }
}

/// Runs Layer B structure-aware stateful fuzzing for `steps` steps with deterministic `seed`.
pub fn fuzz_stateful_protocol(seed: u64, steps: usize) {
    fuzz_stateful(seed, steps, false);
}

/// Layer B with `zwp_linux_dmabuf_v1` offered and fuzzed too, as with the GPU's dma-buf switch
/// on.
pub fn fuzz_stateful_dmabuf(seed: u64, steps: usize) {
    fuzz_stateful(seed ^ 0xD3AB_0F00, steps, true);
}

fn fuzz_stateful(seed: u64, steps: usize, dmabuf: bool) {
    let mut rng = Rng::new(seed ^ 0xC3C3_C3C3_CAFE_BABE);
    let platform = dmabuf.then(|| Arc::new(FuzzDmabufPlatform) as Arc<dyn DmabufPlatform>);
    let compositor =
        Compositor::new_with_dmabuf(OutputConfig::new(320, 240, 120), FuzzSink::new(), platform);
    let mut canary = CanaryClient::connect_and_map(&compositor, 160, 120);
    let baseline_fds = open_fd_count();

    let max_clients = 3usize;
    let mut clients: Vec<FuzzClient> = (0..max_clients)
        .map(|i| FuzzClient::connect(&compositor, &mut rng, 2000 + i as i32, dmabuf))
        .collect();

    let canary_interval = (steps / 6).clamp(32, 500);

    for step in 0..steps {
        clients.retain(|c| !c.dead);
        while clients.len() < max_clients {
            clients.push(FuzzClient::connect(
                &compositor,
                &mut rng,
                3000 + step as i32,
                dmabuf,
            ));
        }

        if rng.chance(3, 4) {
            let idx = rng.gen_usize(clients.len());
            if rng.chance(1, 60) {
                clients.remove(idx).close();
                compositor.flush();
            } else {
                clients[idx].step_request(&mut rng);
                if step % 4 == 0 {
                    compositor.flush();
                    clients[idx].drain_events(&mut rng);
                }
            }
        } else {
            step_host_op(&compositor, &mut rng, step, canary.window_id, dmabuf);
        }

        if step % canary_interval == 0 {
            compositor.flush();
            for c in &mut clients {
                c.drain_events(&mut rng);
            }
            canary.verify_healthy((step / canary_interval) as u8, 10_000 + step as u32);
        }
    }

    compositor.flush();
    canary.verify_healthy(0xAA, 777_777);

    for c in clients.drain(..) {
        c.close();
    }
    canary.close();
    compositor.flush();

    // Host operations on an empty compositor must remain panic-free.
    compositor.pointer_motion(10.0, 20.0, 1);
    compositor.pointer_button(0x110, true, 2);
    compositor.key(30, true, 3);
    compositor.touch_down(0, 10.0, 20.0, 4);
    compositor.touch_cancel();
    compositor.on_vsync(5);
    let empty_frame = compositor.snapshot().render_rgba().unwrap();
    assert_eq!(empty_frame.pixel(0, 0), [0, 0, 0, 0xff]);

    verify_teardown_and_fds(&compositor, baseline_fds, "Layer B fuzzing");
}
