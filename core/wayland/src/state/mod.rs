//! Core Wayland compositor state machine organized by concern:
//! - [`mod`](self): client/surface state structs, `ProtoError`/`Msg` decode helpers, dispatch loop
//! - [`core_proto`]: core Wayland globals (`wl_display`, `wl_registry`, `wl_compositor`,
//!   `wl_surface`, `wl_region`, `wl_subcompositor`, `wl_shm`, `wl_output`, viewporter, fractional
//!   scale, single-pixel buffers, presentation time)
//! - [`xdg`]: `xdg-shell` (`xdg_wm_base`, `xdg_positioner`, `xdg_surface`, `xdg_toplevel`,
//!   `xdg_popup`) and `zxdg_decoration_manager_v1`
//! - [`commit`]: double-buffered surface commits, synchronized subsurface caching, damage mapping
//! - [`scene_build`]: window stack, focus, output resize, VSync, presentation feedback, snapshots,
//!   hit-testing
//! - [`seat`]: `wl_seat` (`wl_pointer`, `wl_keyboard`, `wl_touch`), pointer constraints and relative
//!   pointer protocol & host input injection
//! - [`text_input`]: `zwp_text_input_manager_v3` / `zwp_text_input_v3` IME protocol & fallback
//! - [`data_device`]: `wl_data_device_manager` clipboard selection & off-lock pipe I/O
//! - [`linux_dmabuf`]: `zwp_linux_dmabuf_v1` (only with a dma-buf platform), params, feedback

mod commit;
mod core_proto;
pub(crate) mod data_device;
mod linux_dmabuf;
mod scene_build;
mod seat;
mod text_input;
mod xdg;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use appine_kernel::display::HostFd;

use crate::dmabuf::DmabufPlatform;
use crate::protocol::{
    MAX_CLIENT_OBJECT_ID, MIN_SERVER_OBJECT_ID, WL_DISPLAY_ID, wl_buffer, wl_display, wl_output,
    wp_presentation_feedback,
};
use crate::scene::{FRect, OutputConfig, PresentTime, Rect, WindowSummary};
use crate::shm::{BufferReleaseToken, ShmPool, SurfaceBuffer};
use crate::transport::ClientTransport;
use crate::wire::{Fixed, HEADER_SIZE, WireDecoder, WireEncoder, WireError, peek_message};

use self::data_device::{
    ClipboardSelection, DataOfferState, DataSourceState, GuestClipboardRead, HostClipboardWrite,
};
use self::linux_dmabuf::DmabufParamsState;
use self::text_input::TextInputState;
use self::xdg::{PopupState, PositionerState, ToplevelState, XdgSurfaceState};

/// Deferred callbacks delivered to [`crate::scene::DisplaySink`] after dropping the compositor
/// state mutex.
#[derive(Default)]
pub(crate) struct CompositorEffects {
    pub(crate) request_frame: bool,
    pub(crate) request_vsync: bool,
    pub(crate) windows_changed: Option<(Vec<WindowSummary>, Option<u64>)>,
    pub(crate) ime_state: Option<(bool, Option<Rect>)>,
    pub(crate) clipboard_reads: Vec<GuestClipboardRead>,
    pub(crate) clipboard_writes: Vec<HostClipboardWrite>,
}

impl CompositorEffects {
    pub(crate) fn merge(&mut self, other: Self) {
        self.request_frame |= other.request_frame;
        self.request_vsync |= other.request_vsync;
        if other.windows_changed.is_some() {
            self.windows_changed = other.windows_changed;
        }
        if other.ime_state.is_some() {
            self.ime_state = other.ime_state;
        }
        self.clipboard_reads.extend(other.clipboard_reads);
        self.clipboard_writes.extend(other.clipboard_writes);
    }
}

/// Protocol violation that disconnects the offending client via `wl_display.error`.
struct ProtoError {
    object_id: u32,
    code: u32,
    message: String,
}

type ProtoResult<T = ()> = Result<T, ProtoError>;

/// Floors `index` to the largest valid UTF-8 character boundary `<= index.min(s.len())`.
pub(super) fn floor_char_boundary(s: &str, index: usize) -> usize {
    let mut i = index.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

impl ProtoError {
    fn new(object_id: u32, code: u32, message: impl Into<String>) -> Self {
        Self {
            object_id,
            code,
            message: message.into(),
        }
    }

    fn wire(object_id: u32, err: WireError) -> Self {
        Self::new(
            object_id,
            wl_display::ERR_INVALID_METHOD,
            format!("wire decode error: {err}"),
        )
    }

    fn unknown_opcode(object_id: u32, iface: &str, opcode: u16) -> Self {
        Self::new(
            object_id,
            wl_display::ERR_INVALID_METHOD,
            format!("unknown {iface} opcode {opcode}"),
        )
    }

    fn invalid_object(iface: &str, id: u32) -> Self {
        Self::new(
            WL_DISPLAY_ID,
            wl_display::ERR_INVALID_OBJECT,
            format!("unknown {iface} {id}"),
        )
    }
}

/// Thin wrapper around [`WireDecoder`] that tags decoding errors with the target object ID.
struct Msg<'a> {
    object_id: u32,
    dec: WireDecoder<'a>,
}

impl<'a> Msg<'a> {
    fn new(object_id: u32, payload: &'a [u8], fds: &'a mut VecDeque<HostFd>) -> Self {
        Self {
            object_id,
            dec: WireDecoder::new(payload, fds),
        }
    }

    fn u32(&mut self) -> ProtoResult<u32> {
        self.dec
            .u32()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn i32(&mut self) -> ProtoResult<i32> {
        self.dec
            .i32()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn fixed(&mut self) -> ProtoResult<Fixed> {
        self.dec
            .fixed()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn object(&mut self) -> ProtoResult<u32> {
        self.dec
            .object()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn new_id(&mut self) -> ProtoResult<u32> {
        self.dec
            .new_id()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn opt_string(&mut self) -> ProtoResult<Option<String>> {
        self.dec
            .opt_string()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn string(&mut self) -> ProtoResult<String> {
        self.dec
            .string()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn fd(&mut self) -> ProtoResult<HostFd> {
        self.dec
            .fd()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }

    fn finish(self) -> ProtoResult {
        self.dec
            .finish()
            .map_err(|e| ProtoError::wire(self.object_id, e))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectKind {
    Display,
    Registry,
    Callback,
    Compositor { version: u32 },
    Surface { version: u32 },
    Region,
    Subcompositor,
    Subsurface { surface_id: u32 },
    Shm,
    ShmPool,
    Buffer,
    Output { version: u32 },
    Seat { version: u32 },
    Pointer { version: u32 },
    Keyboard { version: u32 },
    Touch { version: u32 },
    XdgWmBase { version: u32 },
    XdgPositioner,
    XdgSurface { version: u32 },
    XdgToplevel { version: u32 },
    XdgPopup { version: u32 },
    DecorationManager,
    ToplevelDecoration { toplevel_id: u32 },
    Viewporter,
    Viewport { surface_id: u32 },
    FractionalScaleManager,
    FractionalScale { surface_id: u32 },
    DataDeviceManager,
    DataDevice,
    DataSource,
    DataOffer,
    TextInputManagerV3,
    TextInputV3,
    SinglePixelBufferManager,
    Presentation,
    PresentationFeedback,
    PointerConstraints,
    LockedPointer,
    ConfinedPointer,
    RelativePointerManager,
    RelativePointer,
    LinuxDmabuf { version: u32 },
    DmabufParams { version: u32 },
    DmabufFeedback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SurfaceRole {
    None,
    XdgToplevel {
        xdg_surface_id: u32,
        toplevel_id: u32,
    },
    XdgPopup {
        xdg_surface_id: u32,
        popup_id: u32,
    },
    Subsurface {
        subsurface_id: u32,
        parent_surface_id: u32,
    },
    Cursor,
}

#[derive(Debug, Clone, Copy)]
enum SubsurfaceOrderOp {
    PlaceAbove { child: u32, sibling: u32 },
    PlaceBelow { child: u32, sibling: u32 },
}

#[derive(Default, Clone)]
struct SurfacePending {
    /// `None` = no `attach` since last commit; `Some(None)` = detach; `Some(Some(buf))` = attach.
    buffer: Option<Option<SurfaceBuffer>>,
    offset: (i32, i32),
    damage_surface: Vec<Rect>,
    damage_buffer: Vec<Rect>,
    opaque_region: Option<Option<Vec<Rect>>>,
    input_region: Option<Option<Vec<Rect>>>,
    buffer_scale: Option<i32>,
    buffer_transform: Option<i32>,
    frame_callbacks: Vec<u32>,
    /// `wp_presentation_feedback` objects requested for this content update.
    presentation_feedbacks: Vec<u32>,
    viewport_src: Option<Option<FRect>>,
    viewport_dst: Option<Option<(i32, i32)>>,
    xdg_window_geometry: Option<Rect>,
    subsurface_order: Vec<SubsurfaceOrderOp>,
}

impl SurfacePending {
    /// Returns whether this pending state carries a content update (excluding pure
    /// `frame_callbacks`, `input_region`, and `offset` updates) that supersedes any earlier
    /// cached `wp_presentation_feedback`.
    fn has_content_update(&self) -> bool {
        self.buffer.is_some()
            || !self.damage_surface.is_empty()
            || !self.damage_buffer.is_empty()
            || self.opaque_region.is_some()
            || self.buffer_scale.is_some()
            || self.buffer_transform.is_some()
            || !self.presentation_feedbacks.is_empty()
            || self.viewport_src.is_some()
            || self.viewport_dst.is_some()
            || self.xdg_window_geometry.is_some()
            || !self.subsurface_order.is_empty()
    }

    fn is_empty_for_cache(&self) -> bool {
        !self.has_content_update()
            && self.offset == (0, 0)
            && self.input_region.is_none()
            && self.frame_callbacks.is_empty()
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedPresentationFeedback {
    id: u32,
    commit_seq: u64,
    /// `CompositorState::commit_seq` of the later content update on this surface that replaced
    /// this commit, if any; frames with `commit_seq >= superseded_at` never displayed it.
    superseded_at: Option<u64>,
}

#[derive(Clone)]
struct SurfaceCommitted {
    buffer: Option<SurfaceBuffer>,
    buffer_scale: i32,
    buffer_transform: i32,
    opaque_region: Option<Vec<Rect>>,
    input_region: Option<Vec<Rect>>,
    viewport_src: Option<FRect>,
    viewport_dst: Option<(i32, i32)>,
    frame_callbacks: Vec<u32>,
    /// Committed `wp_presentation_feedback` objects waiting for a presented frame, in commit order.
    presentation_feedbacks: Vec<QueuedPresentationFeedback>,
    xdg_window_geometry: Option<Rect>,
    subsurface_pos: (i32, i32),
    logical_size: (i32, i32),
    src_rect_buf: Option<FRect>,
    damage_buffer: Vec<Rect>,
    generation: u64,
}

impl Default for SurfaceCommitted {
    fn default() -> Self {
        Self {
            buffer: None,
            buffer_scale: 1,
            buffer_transform: wl_output::TRANSFORM_NORMAL,
            opaque_region: None,
            input_region: None,
            viewport_src: None,
            viewport_dst: None,
            frame_callbacks: Vec::new(),
            presentation_feedbacks: Vec::new(),
            xdg_window_geometry: None,
            subsurface_pos: (0, 0),
            logical_size: (0, 0),
            src_rect_buf: None,
            damage_buffer: Vec::new(),
            generation: 0,
        }
    }
}

struct SurfaceState {
    uid: u64,
    role: SurfaceRole,
    pending: SurfacePending,
    cached: SurfacePending,
    has_cached: bool,
    committed: SurfaceCommitted,
    subsurface_sync: bool,
    /// Double-buffered on the parent surface's commit (not the child's own commit).
    pending_subsurface_pos: Option<(i32, i32)>,
    subsurfaces_below: Vec<u32>,
    subsurfaces_above: Vec<u32>,
    viewport_id: Option<u32>,
    fractional_scale_id: Option<u32>,
    entered_outputs: Vec<u32>,
}

impl SurfaceState {
    fn new(uid: u64) -> Self {
        Self {
            uid,
            role: SurfaceRole::None,
            pending: SurfacePending::default(),
            cached: SurfacePending::default(),
            has_cached: false,
            committed: SurfaceCommitted::default(),
            subsurface_sync: true,
            pending_subsurface_pos: None,
            subsurfaces_below: Vec::new(),
            subsurfaces_above: Vec::new(),
            viewport_id: None,
            fractional_scale_id: None,
            entered_outputs: Vec::new(),
        }
    }

    fn is_mapped(&self) -> bool {
        self.committed.buffer.is_some()
    }

    fn effective_window_geometry(&self) -> Rect {
        if let Some(geo) = self.committed.xdg_window_geometry {
            geo
        } else {
            Rect::new(
                0,
                0,
                self.committed.logical_size.0,
                self.committed.logical_size.1,
            )
        }
    }

    fn is_opaque(&self) -> bool {
        let Some(buf) = &self.committed.buffer else {
            return false;
        };
        if buf.is_opaque_format() {
            return true;
        }
        let Some(rects) = &self.committed.opaque_region else {
            return false;
        };
        let (lw, lh) = self.committed.logical_size;
        lw > 0
            && lh > 0
            && rects
                .iter()
                .any(|r| r.x <= 0 && r.y <= 0 && r.right() >= lw && r.bottom() >= lh)
    }

    fn direct_subsurfaces(&self) -> Vec<u32> {
        let mut kids =
            Vec::with_capacity(self.subsurfaces_below.len() + self.subsurfaces_above.len());
        kids.extend_from_slice(&self.subsurfaces_below);
        kids.extend_from_slice(&self.subsurfaces_above);
        kids
    }

    fn accepts_input_at(&self, local_x: i32, local_y: i32) -> bool {
        let (lw, lh) = self.committed.logical_size;
        if !Rect::new(0, 0, lw, lh).contains_point(local_x, local_y) {
            return false;
        }
        match &self.committed.input_region {
            None => true,
            Some(rects) => rects.iter().any(|r| r.contains_point(local_x, local_y)),
        }
    }
}

/// Maximum unconsumed ancillary file descriptors buffered in a client's incoming queue before
/// disconnecting the offending client to prevent host FD exhaustion.
const MAX_CLIENT_RX_FDS: usize = 128;

/// Maximum UTF-8 bytes included in a `wl_display.error` message (safely below `MAX_MESSAGE_SIZE`).
const MAX_ERROR_MESSAGE_BYTES: usize = 4096;

/// Maximum subsurface nesting depth traversed during commits, layout, and hit-testing.
pub(super) const MAX_SUBSURFACE_DEPTH: usize = 32;

/// Maximum `xdg_popup` / dialog parent-chain nesting depth.
pub(super) const MAX_POPUP_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowEntry {
    window_id: u64,
    client_id: u64,
    toplevel_id: u32,
    xdg_surface_id: u32,
    surface_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SurfaceKey {
    client_id: u64,
    surface_id: u32,
}

/// A live `zwp_locked_pointer_v1` / `zwp_confined_pointer_v1`. Removed once the object is destroyed
/// or defunct (its surface destroyed, or a oneshot constraint deactivated); the object then stays
/// inert until the client destroys it.
#[derive(Debug, Clone, PartialEq)]
struct PointerConstraintState {
    /// `zwp_locked_pointer_v1` when true, else `zwp_confined_pointer_v1`.
    lock: bool,
    surface_id: u32,
    persistent: bool,
    /// Surface-local region the pointer must be in (`None`: infinite).
    region: Option<Vec<Rect>>,
    /// `set_region` waiting for the surface's next `wl_surface.commit`.
    pending_region: Option<Option<Vec<Rect>>>,
    /// Surface-local position the cursor is moved to when a lock ends.
    hint: Option<(f64, f64)>,
    /// `set_cursor_position_hint` waiting for the surface's next `wl_surface.commit`.
    pending_hint: Option<(f64, f64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CursorState {
    client_id: u64,
    surface_id: u32,
    hotspot_x: i32,
    hotspot_y: i32,
}

struct ClientState {
    id: u64,
    transport: Arc<ClientTransport>,
    rx_buf: Vec<u8>,
    rx_fds: VecDeque<HostFd>,
    next_server_object_id: u32,
    objects: HashMap<u32, ObjectKind>,
    surfaces: HashMap<u32, SurfaceState>,
    regions: HashMap<u32, Vec<Rect>>,
    shm_pools: HashMap<u32, Arc<RwLock<ShmPool>>>,
    buffers: HashMap<u32, SurfaceBuffer>,
    dmabuf_params: HashMap<u32, DmabufParamsState>,
    positioners: HashMap<u32, PositionerState>,
    xdg_surfaces: HashMap<u32, XdgSurfaceState>,
    toplevels: HashMap<u32, ToplevelState>,
    popups: HashMap<u32, PopupState>,
    outputs: Vec<(u32, u32)>,
    pointers: Vec<(u32, u32)>,
    keyboards: Vec<(u32, u32)>,
    touches: Vec<(u32, u32)>,
    data_devices: Vec<u32>,
    data_sources: HashMap<u32, DataSourceState>,
    data_offers: HashMap<u32, DataOfferState>,
    text_inputs: HashMap<u32, TextInputState>,
    pointer_constraints: HashMap<u32, PointerConstraintState>,
    /// Live `(zwp_relative_pointer_v1, wl_pointer)` pairs; entries whose `wl_pointer` is released
    /// are removed so the relative pointer stays inert until destroyed.
    relative_pointers: Vec<(u32, u32)>,
    failed: bool,
}

impl ClientState {
    fn new(id: u64, transport: Arc<ClientTransport>) -> Self {
        let mut objects = HashMap::new();
        objects.insert(WL_DISPLAY_ID, ObjectKind::Display);
        Self {
            id,
            transport,
            rx_buf: Vec::new(),
            rx_fds: VecDeque::new(),
            next_server_object_id: MIN_SERVER_OBJECT_ID,
            objects,
            surfaces: HashMap::new(),
            regions: HashMap::new(),
            shm_pools: HashMap::new(),
            buffers: HashMap::new(),
            dmabuf_params: HashMap::new(),
            positioners: HashMap::new(),
            xdg_surfaces: HashMap::new(),
            toplevels: HashMap::new(),
            popups: HashMap::new(),
            outputs: Vec::new(),
            pointers: Vec::new(),
            keyboards: Vec::new(),
            touches: Vec::new(),
            data_devices: Vec::new(),
            data_sources: HashMap::new(),
            data_offers: HashMap::new(),
            text_inputs: HashMap::new(),
            pointer_constraints: HashMap::new(),
            relative_pointers: Vec::new(),
            failed: false,
        }
    }

    fn send(&self, enc: WireEncoder) {
        if self.failed {
            return;
        }
        let (bytes, fds) = enc.finish();
        self.transport.push_event(bytes, fds);
    }

    fn send_delete_id(&self, id: u32) {
        let mut enc = WireEncoder::new(WL_DISPLAY_ID, wl_display::EVT_DELETE_ID);
        enc.u32(id);
        self.send(enc);
    }

    fn protocol_error(&mut self, object_id: u32, code: u32, message: &str) {
        if self.failed {
            return;
        }
        let truncated = &message[..floor_char_boundary(message, MAX_ERROR_MESSAGE_BYTES)];
        let mut enc = WireEncoder::new(WL_DISPLAY_ID, wl_display::EVT_ERROR);
        enc.u32(object_id).u32(code).string(truncated);
        let (bytes, fds) = enc.finish();
        self.transport.push_event(bytes, fds);
        self.transport.close_from_server(false);
        self.failed = true;
    }

    fn alloc_object(&mut self, id: u32, kind: ObjectKind) -> bool {
        if id == 0 || id > MAX_CLIENT_OBJECT_ID || self.objects.contains_key(&id) {
            self.protocol_error(
                WL_DISPLAY_ID,
                wl_display::ERR_INVALID_OBJECT,
                "invalid or duplicate new_id",
            );
            return false;
        }
        self.objects.insert(id, kind);
        true
    }

    fn alloc_server_object(&mut self, kind: ObjectKind) -> u32 {
        loop {
            let id = self.next_server_object_id;
            self.next_server_object_id = if id >= u32::MAX - 1 {
                MIN_SERVER_OBJECT_ID
            } else {
                id + 1
            };
            if let std::collections::hash_map::Entry::Vacant(e) = self.objects.entry(id) {
                e.insert(kind);
                return id;
            }
        }
    }

    fn destroy_object(&mut self, id: u32) {
        if self.objects.remove(&id).is_some() && id <= MAX_CLIENT_OBJECT_ID {
            self.send_delete_id(id);
        }
    }

    fn toplevel_initial_configured(&self, toplevel_id: u32) -> bool {
        self.toplevels
            .get(&toplevel_id)
            .and_then(|tl| self.xdg_surfaces.get(&tl.xdg_surface_id))
            .is_some_and(|xs| xs.initial_configure_sent)
    }

    fn is_subsurface_effectively_sync(&self, mut surface_id: u32) -> bool {
        for _ in 0..64 {
            let Some(surf) = self.surfaces.get(&surface_id) else {
                return false;
            };
            match surf.role {
                SurfaceRole::Subsurface {
                    parent_surface_id, ..
                } => {
                    if surf.subsurface_sync {
                        return true;
                    }
                    surface_id = parent_surface_id;
                }
                _ => return false,
            }
        }
        false
    }

    fn send_output_info(&self, output_id: u32, version: u32, cfg: OutputConfig) {
        let (w_mm, h_mm) = cfg.physical_mm();
        let mut geo = WireEncoder::new(output_id, wl_output::EVT_GEOMETRY);
        geo.i32(0)
            .i32(0)
            .i32(w_mm)
            .i32(h_mm)
            .i32(wl_output::SUBPIXEL_UNKNOWN)
            .string("Appine")
            .string("Virtual Display")
            .i32(wl_output::TRANSFORM_NORMAL);
        self.send(geo);

        let mut mode = WireEncoder::new(output_id, wl_output::EVT_MODE);
        mode.u32(wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED)
            .i32(cfg.physical_width as i32)
            .i32(cfg.physical_height as i32)
            .i32(cfg.refresh_mhz as i32);
        self.send(mode);

        if version >= 2 {
            let mut scale = WireEncoder::new(output_id, wl_output::EVT_SCALE);
            scale.i32(cfg.integer_scale());
            self.send(scale);
        }
        if version >= 4 {
            let mut name = WireEncoder::new(output_id, wl_output::EVT_NAME);
            name.string("appine-0");
            self.send(name);

            let mut desc = WireEncoder::new(output_id, wl_output::EVT_DESCRIPTION);
            desc.string("Appine Virtual Display");
            self.send(desc);
        }
        if version >= 2 {
            self.send(WireEncoder::new(output_id, wl_output::EVT_DONE));
        }
    }

    fn send_output_mode(&self, output_id: u32, version: u32, cfg: OutputConfig) {
        let mut mode = WireEncoder::new(output_id, wl_output::EVT_MODE);
        mode.u32(wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED)
            .i32(cfg.physical_width as i32)
            .i32(cfg.physical_height as i32)
            .i32(cfg.refresh_mhz as i32);
        self.send(mode);
        if version >= 2 {
            self.send(WireEncoder::new(output_id, wl_output::EVT_DONE));
        }
    }

    /// Answers `wp_presentation_feedback` `fb_id` with `sync_output` (one per bound `wl_output`) +
    /// `presented(time, refresh_ns)` when `presented` is `Some`, else `discarded`, then destroys it.
    fn send_presentation_feedback(&mut self, fb_id: u32, presented: Option<(PresentTime, u32)>) {
        if self.objects.get(&fb_id) != Some(&ObjectKind::PresentationFeedback) {
            return;
        }
        if let Some((time, refresh_ns)) = presented {
            for &(output_id, _) in &self.outputs {
                let mut sync = WireEncoder::new(fb_id, wp_presentation_feedback::EVT_SYNC_OUTPUT);
                sync.u32(output_id);
                self.send(sync);
            }
            // The output's refresh counter cannot be queried on Android, so seq stays 0; Android
            // composites on VSync without tearing.
            let mut ev = WireEncoder::new(fb_id, wp_presentation_feedback::EVT_PRESENTED);
            ev.u32((time.sec >> 32) as u32)
                .u32(time.sec as u32)
                .u32(time.nsec)
                .u32(refresh_ns)
                .u32(0)
                .u32(0)
                .u32(wp_presentation_feedback::KIND_VSYNC);
            self.send(ev);
        } else {
            self.send(WireEncoder::new(
                fb_id,
                wp_presentation_feedback::EVT_DISCARDED,
            ));
        }
        self.destroy_object(fb_id);
    }

    fn emit_release_if(&self, token: &BufferReleaseToken, claimed: bool) {
        if claimed && self.objects.contains_key(&token.object_id) {
            self.send(WireEncoder::new(token.object_id, wl_buffer::EVT_RELEASE));
        }
    }

    fn emit_buffer_release(&self, token: &BufferReleaseToken) {
        if token.client_id == self.id {
            self.emit_release_if(token, token.claim_release());
        }
    }

    /// `wl_buffer.release` for a buffer a commit replaced, unless the host GPU still reads it:
    /// the renderer's upload ack releases that one ([`BufferReleaseToken::begin_gpu_read`]).
    fn emit_superseded_release(&self, token: &BufferReleaseToken) {
        if token.client_id == self.id {
            self.emit_release_if(token, token.claim_release_unless_reading());
        }
    }

    fn remove_subsurface_from_parent(&mut self, parent_id: u32, child_id: u32) {
        if let Some(parent) = self.surfaces.get_mut(&parent_id) {
            parent.subsurfaces_below.retain(|&c| c != child_id);
            parent.subsurfaces_above.retain(|&c| c != child_id);
        }
    }
}

/// Complete mutable compositor state protected by a single mutex off the kernel BKL.
pub(crate) struct CompositorState {
    output: OutputConfig,
    next_serial: u32,
    next_surface_uid: u64,
    next_window_id: u64,
    clients: HashMap<u64, ClientState>,
    /// Mapped `xdg_toplevel` windows ordered back-to-front; last element is active.
    window_stack: Vec<WindowEntry>,
    /// Active grabbed popups (`(client_id, popup_id)`) ordered bottom-to-top.
    popup_grabs: Vec<(u64, u32)>,
    cursor: Option<CursorState>,
    cursor_visible: bool,
    pointer_pos: (f64, f64),
    pointer_focus: Option<SurfaceKey>,
    keyboard_focus: Option<SurfaceKey>,
    pressed_keys: Vec<u32>,
    mods: (u32, u32, u32, u32),
    touch_points: HashMap<i32, SurfaceKey>,
    selection: ClipboardSelection,
    host_clipboard_epoch: u64,
    guest_clipboard_gen: Arc<AtomicU64>,
    last_windows: (Vec<WindowSummary>, Option<u64>),
    last_ime_state: (bool, Option<Rect>),
    /// Surface states applied so far (`wl_surface.commit` and flushed subsurface caches); tags
    /// queued `wp_presentation_feedback`s and [`crate::scene::SceneSnapshot::commit_seq`].
    commit_seq: u64,
    /// Whether the host can show frames; while false every `wp_presentation_feedback` is
    /// discarded on commit.
    presenting: bool,
    /// Active pointer constraint `(client_id, constraint object)`.
    active_constraint: Option<(u64, u32)>,
    /// Last absolute host pointer position, for `zwp_relative_pointer_v1` deltas.
    host_pointer_pos: Option<(f64, f64)>,
    /// Set only with the GPU's dma-buf switch on: then `zwp_linux_dmabuf_v1` is advertised.
    dmabuf: Option<Arc<dyn DmabufPlatform>>,
}

impl CompositorState {
    pub(crate) fn new(
        output: OutputConfig,
        guest_clipboard_gen: Arc<AtomicU64>,
        dmabuf: Option<Arc<dyn DmabufPlatform>>,
    ) -> Self {
        Self {
            output,
            next_serial: 1,
            next_surface_uid: 1,
            next_window_id: 1,
            clients: HashMap::new(),
            window_stack: Vec::new(),
            popup_grabs: Vec::new(),
            cursor: None,
            cursor_visible: true,
            pointer_pos: (
                output.logical_width() as f64 / 2.0,
                output.logical_height() as f64 / 2.0,
            ),
            pointer_focus: None,
            keyboard_focus: None,
            pressed_keys: Vec::new(),
            mods: (0, 0, 0, 0),
            touch_points: HashMap::new(),
            selection: ClipboardSelection::None,
            host_clipboard_epoch: 1,
            guest_clipboard_gen,
            last_windows: (Vec::new(), None),
            last_ime_state: (false, None),
            commit_seq: 0,
            presenting: false,
            active_constraint: None,
            host_pointer_pos: None,
            dmabuf,
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn alloc_surface_uid(&mut self) -> u64 {
        let id = self.next_surface_uid;
        self.next_surface_uid += 1;
        id
    }

    fn alloc_window_id(&mut self) -> u64 {
        let id = self.next_window_id;
        self.next_window_id += 1;
        id
    }

    fn client_mut(&mut self, client_id: u64) -> &mut ClientState {
        self.clients.get_mut(&client_id).expect("live client_id")
    }

    pub(crate) fn register_client(&mut self, transport: Arc<ClientTransport>) {
        let id = transport.client_id;
        self.clients.insert(id, ClientState::new(id, transport));
    }

    pub(crate) fn shutdown_all_clients(&mut self) {
        for client in self.clients.values() {
            client.transport.close_from_server(false);
        }
        self.clients.clear();
        self.window_stack.clear();
        self.popup_grabs.clear();
        self.cursor = None;
        self.pointer_focus = None;
        self.active_constraint = None;
        self.keyboard_focus = None;
        self.touch_points.clear();
        self.selection = ClipboardSelection::None;
    }

    /// Drains all pending client incoming queues and dispatches complete Wayland messages.
    pub(crate) fn poll_clients(&mut self) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        let client_ids: Vec<u64> = self.clients.keys().copied().collect();
        let mut disconnected = Vec::new();

        for client_id in client_ids {
            let Some(client) = self.clients.get_mut(&client_id) else {
                continue;
            };
            let guest_closed = client
                .transport
                .drain_incoming(&mut client.rx_buf, &mut client.rx_fds);

            if client.rx_fds.len() > MAX_CLIENT_RX_FDS {
                client.rx_fds.clear();
                client.protocol_error(
                    WL_DISPLAY_ID,
                    wl_display::ERR_NO_MEMORY,
                    "too many unconsumed ancillary file descriptors",
                );
            }

            loop {
                let Some(client) = self.clients.get_mut(&client_id) else {
                    break;
                };
                if client.failed {
                    break;
                }
                match peek_message(&client.rx_buf) {
                    Ok(Some(hdr)) => {
                        let msg_bytes: Vec<u8> = client.rx_buf.drain(..hdr.size).collect();
                        let e = self.dispatch_message(
                            client_id,
                            hdr.object_id,
                            hdr.opcode,
                            &msg_bytes[HEADER_SIZE..],
                        );
                        effects.merge(e);
                    }
                    Ok(None) => break,
                    Err(err) => {
                        client.protocol_error(
                            WL_DISPLAY_ID,
                            wl_display::ERR_INVALID_METHOD,
                            &format!("wire framing error: {err}"),
                        );
                        break;
                    }
                }
            }

            let should_drop = self
                .clients
                .get(&client_id)
                .is_none_or(|c| c.failed || guest_closed);
            if should_drop {
                disconnected.push(client_id);
            }
        }

        for cid in disconnected {
            effects.merge(self.disconnect_client(cid));
        }
        effects
    }

    fn disconnect_client(&mut self, client_id: u64) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        let Some(client) = self.clients.remove(&client_id) else {
            return effects;
        };
        for surf in client.surfaces.values() {
            if let Some(buf) = &surf.committed.buffer {
                let _ = buf.release_token().claim_release_unless_reading();
            }
        }
        if !client.failed {
            client.transport.close_from_server(false);
        }

        let prev_len = self.window_stack.len();
        self.window_stack.retain(|w| w.client_id != client_id);
        let windows_changed = self.window_stack.len() != prev_len;

        self.popup_grabs.retain(|(cid, _)| *cid != client_id);
        if self.cursor.is_some_and(|c| c.client_id == client_id) {
            self.cursor = None;
            effects.request_frame = true;
        }
        if self.pointer_focus.is_some_and(|k| k.client_id == client_id) {
            self.pointer_focus = None;
        }
        if self
            .active_constraint
            .is_some_and(|(cid, _)| cid == client_id)
        {
            self.active_constraint = None;
        }
        if self
            .keyboard_focus
            .is_some_and(|k| k.client_id == client_id)
        {
            self.keyboard_focus = None;
        }
        self.touch_points.retain(|_, k| k.client_id != client_id);
        let selection_cleared = self.on_client_disconnected_clipboard(client_id);

        let prev_kb = self.keyboard_focus;
        if windows_changed {
            self.reconcile_focus(&mut effects);
            self.record_windows_change(&mut effects);
            effects.request_frame = true;
        } else {
            self.update_ime_state(&mut effects);
        }
        if selection_cleared
            && let Some(focus) = self.keyboard_focus
            && prev_kb.map(|k| k.client_id) == Some(focus.client_id)
        {
            self.send_selection_to_client(focus.client_id);
        }
        effects
    }

    fn dispatch_message(
        &mut self,
        client_id: u64,
        object_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        let Some(kind) = self
            .clients
            .get(&client_id)
            .and_then(|c| c.objects.get(&object_id).copied())
        else {
            if let Some(c) = self.clients.get_mut(&client_id) {
                c.protocol_error(
                    WL_DISPLAY_ID,
                    wl_display::ERR_INVALID_OBJECT,
                    &format!("unknown object id {object_id}"),
                );
            }
            return effects;
        };

        let res = match kind {
            ObjectKind::Display => self.handle_display(client_id, opcode, payload),
            ObjectKind::Registry => self.handle_registry(client_id, object_id, opcode, payload),
            ObjectKind::Callback => Err(ProtoError::new(
                object_id,
                wl_display::ERR_INVALID_METHOD,
                "wl_callback has no requests",
            )),
            ObjectKind::Compositor { version } => {
                self.handle_compositor(client_id, object_id, version, opcode, payload)
            }
            ObjectKind::Surface { version } => {
                self.handle_surface(client_id, object_id, version, opcode, payload, &mut effects)
            }
            ObjectKind::Region => self.handle_region(client_id, object_id, opcode, payload),
            ObjectKind::Subcompositor => {
                self.handle_subcompositor(client_id, object_id, opcode, payload)
            }
            ObjectKind::Subsurface { surface_id } => self.handle_subsurface(
                client_id,
                object_id,
                surface_id,
                opcode,
                payload,
                &mut effects,
            ),
            ObjectKind::Shm => self.handle_shm(client_id, object_id, opcode, payload),
            ObjectKind::ShmPool => self.handle_shm_pool(client_id, object_id, opcode, payload),
            ObjectKind::Buffer => self.handle_buffer(client_id, object_id, opcode, payload),
            ObjectKind::Output { .. } => self.handle_output(client_id, object_id, opcode, payload),
            ObjectKind::Seat { version } => {
                self.handle_seat(client_id, object_id, version, opcode, payload)
            }
            ObjectKind::Pointer { .. } => {
                self.handle_pointer(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::Keyboard { .. } => {
                self.handle_keyboard(client_id, object_id, opcode, payload)
            }
            ObjectKind::Touch { .. } => self.handle_touch(client_id, object_id, opcode, payload),
            ObjectKind::XdgWmBase { version } => {
                self.handle_xdg_wm_base(client_id, object_id, version, opcode, payload)
            }
            ObjectKind::XdgPositioner => {
                self.handle_xdg_positioner(client_id, object_id, opcode, payload)
            }
            ObjectKind::XdgSurface { version } => {
                self.handle_xdg_surface(client_id, object_id, version, opcode, payload)
            }
            ObjectKind::XdgToplevel { .. } => {
                self.handle_xdg_toplevel(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::XdgPopup { .. } => {
                self.handle_xdg_popup(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::DecorationManager => {
                self.handle_decoration_manager(client_id, object_id, opcode, payload)
            }
            ObjectKind::ToplevelDecoration { toplevel_id } => {
                self.handle_toplevel_decoration(client_id, object_id, toplevel_id, opcode, payload)
            }
            ObjectKind::Viewporter => self.handle_viewporter(client_id, object_id, opcode, payload),
            ObjectKind::Viewport { surface_id } => {
                self.handle_viewport(client_id, object_id, surface_id, opcode, payload)
            }
            ObjectKind::FractionalScaleManager => {
                self.handle_fractional_scale_manager(client_id, object_id, opcode, payload)
            }
            ObjectKind::FractionalScale { surface_id } => {
                self.handle_fractional_scale(client_id, object_id, surface_id, opcode, payload)
            }
            ObjectKind::DataDeviceManager => {
                self.handle_data_device_manager(client_id, object_id, opcode, payload)
            }
            ObjectKind::DataDevice => {
                self.handle_data_device(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::DataSource => {
                self.handle_data_source(client_id, object_id, opcode, payload)
            }
            ObjectKind::DataOffer => {
                self.handle_data_offer(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::TextInputManagerV3 => {
                self.handle_text_input_manager(client_id, object_id, opcode, payload)
            }
            ObjectKind::TextInputV3 => {
                self.handle_text_input(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::SinglePixelBufferManager => {
                self.handle_single_pixel_buffer_manager(client_id, object_id, opcode, payload)
            }
            ObjectKind::Presentation => {
                self.handle_presentation(client_id, object_id, opcode, payload)
            }
            ObjectKind::PresentationFeedback => Err(ProtoError::new(
                object_id,
                wl_display::ERR_INVALID_METHOD,
                "wp_presentation_feedback has no requests",
            )),
            ObjectKind::PointerConstraints => {
                self.handle_pointer_constraints(client_id, object_id, opcode, payload)
            }
            ObjectKind::LockedPointer | ObjectKind::ConfinedPointer => {
                self.handle_pointer_constraint(client_id, object_id, opcode, payload, &mut effects)
            }
            ObjectKind::RelativePointerManager => {
                self.handle_relative_pointer_manager(client_id, object_id, opcode, payload)
            }
            ObjectKind::RelativePointer => {
                self.handle_relative_pointer(client_id, object_id, opcode, payload)
            }
            ObjectKind::LinuxDmabuf { version } => {
                self.handle_linux_dmabuf(client_id, object_id, version, opcode, payload)
            }
            ObjectKind::DmabufParams { version } => {
                self.handle_dmabuf_params(client_id, object_id, version, opcode, payload)
            }
            ObjectKind::DmabufFeedback => {
                self.handle_dmabuf_feedback(client_id, object_id, opcode, payload)
            }
        };

        if let Err(err) = res
            && let Some(c) = self.clients.get_mut(&client_id)
        {
            c.protocol_error(err.object_id, err.code, &err.message);
        }
        effects
    }
}
