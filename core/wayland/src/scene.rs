//! Scene graph snapshots, geometry types, output configuration, host sink trait, and software
//! RGBA compositing helper for headless verification.

use crate::shm::{ShmError, SurfaceBuffer};

/// Integer axis-aligned rectangle in logical or buffer pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };

    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub const fn is_empty(self) -> bool {
        self.width <= 0 || self.height <= 0
    }

    pub const fn right(self) -> i32 {
        self.x.saturating_add(self.width)
    }

    pub const fn bottom(self) -> i32 {
        self.y.saturating_add(self.height)
    }

    pub const fn contains_point(self, px: i32, py: i32) -> bool {
        !self.is_empty() && px >= self.x && py >= self.y && px < self.right() && py < self.bottom()
    }

    pub const fn contains_rect(self, other: Self) -> bool {
        !self.is_empty()
            && !other.is_empty()
            && other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }

    pub const fn area(self) -> u64 {
        if self.is_empty() {
            0
        } else {
            (self.width as u64).saturating_mul(self.height as u64)
        }
    }

    pub fn intersect(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::ZERO;
        }
        let x1 = self.x.max(other.x);
        let y1 = self.y.max(other.y);
        let x2 = self.right().min(other.right());
        let y2 = self.bottom().min(other.bottom());
        if x2 <= x1 || y2 <= y1 {
            Self::ZERO
        } else {
            Self::new(x1, y1, x2.saturating_sub(x1), y2.saturating_sub(y1))
        }
    }

    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x1 = self.x.min(other.x);
        let y1 = self.y.min(other.y);
        let x2 = self.right().max(other.right());
        let y2 = self.bottom().max(other.bottom());
        Self::new(x1, y1, x2.saturating_sub(x1), y2.saturating_sub(y1))
    }
}

/// Floating-point source crop rectangle in buffer coordinates (from `wp_viewport.set_source`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl FRect {
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// Virtual output parameters exposed via `wl_output` and `wp_fractional_scale_v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputConfig {
    /// Physical surface width in pixels.
    pub physical_width: u32,
    /// Physical surface height in pixels.
    pub physical_height: u32,
    /// Fractional scale factor in 1/120 increments (`120` = 1.0x, `180` = 1.5x, `240` = 2.0x).
    pub scale_120: u32,
    /// Refresh rate in millihertz (e.g. `60_000` for 60 Hz).
    pub refresh_mhz: u32,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            physical_width: 1080,
            physical_height: 1920,
            scale_120: 240,
            refresh_mhz: 60_000,
        }
    }
}

impl OutputConfig {
    pub fn new(physical_width: u32, physical_height: u32, scale_120: u32) -> Self {
        Self {
            physical_width: physical_width.max(1),
            physical_height: physical_height.max(1),
            scale_120: scale_120.max(120),
            refresh_mhz: 60_000,
        }
    }

    /// Returns a copy with `refresh_mhz` updated when non-zero (clamped to `i32::MAX` for the
    /// Wayland `wl_output.mode` wire format).
    pub fn with_refresh_mhz(mut self, refresh_mhz: u32) -> Self {
        if refresh_mhz > 0 {
            self.refresh_mhz = refresh_mhz.min(i32::MAX as u32);
        }
        self
    }

    /// Integer scale advertised via `wl_output.scale` (`ceil(scale)`).
    pub fn integer_scale(self) -> i32 {
        self.scale_120.max(120).div_ceil(120) as i32
    }

    /// Logical width in Wayland surface coordinates.
    pub fn logical_width(self) -> i32 {
        let scale = self.scale_120.max(120) as u64;
        (((self.physical_width as u64) * 120 + scale / 2) / scale).max(1) as i32
    }

    /// Logical height in Wayland surface coordinates.
    pub fn logical_height(self) -> i32 {
        let scale = self.scale_120.max(120) as u64;
        (((self.physical_height as u64) * 120 + scale / 2) / scale).max(1) as i32
    }

    /// Approximate physical dimensions in millimeters (~160 dpi baseline * scale).
    pub fn physical_mm(self) -> (i32, i32) {
        let dpi = (160.0 * (self.scale_120.max(120) as f64 / 120.0)).max(96.0);
        let w_mm = ((self.physical_width as f64 / dpi) * 25.4).round().max(1.0) as i32;
        let h_mm = ((self.physical_height as f64 / dpi) * 25.4)
            .round()
            .max(1.0) as i32;
        (w_mm, h_mm)
    }
}

/// `CLOCK_MONOTONIC` instant reported by `wp_presentation_feedback.presented`.
///
/// Matches the clock advertised by `wp_presentation.clock_id`; the guest reads the same clock,
/// since Appine's boot time namespace has no `CLOCK_MONOTONIC` offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PresentTime {
    pub sec: u64,
    /// Nanoseconds within `sec`, `< 1_000_000_000`.
    pub nsec: u32,
    /// Monotonic display refresh counter (VSync sequence number).
    pub seq: u64,
}

impl PresentTime {
    /// `wp_presentation.clock_id` value (`CLOCK_MONOTONIC`).
    pub const CLOCK_ID: u32 = libc::CLOCK_MONOTONIC as u32;

    /// Constructs a `PresentTime` from a `CLOCK_MONOTONIC` nanosecond timestamp and refresh counter.
    pub fn from_nanos(nanos: i64, seq: u64) -> Self {
        let n = nanos.max(0) as u64;
        Self {
            sec: n / 1_000_000_000,
            nsec: (n % 1_000_000_000) as u32,
            seq,
        }
    }

    /// Converts `sec` and `nsec` to saturating `CLOCK_MONOTONIC` nanoseconds.
    pub fn as_nanos(self) -> i64 {
        i64::try_from(self.sec)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(self.nsec))
    }

    /// Reads the host's `CLOCK_MONOTONIC`.
    pub fn now() -> Self {
        let (sec, nsec) = appine_hal::clock_gettime(libc::CLOCK_MONOTONIC).unwrap_or((0, 0));
        Self {
            sec: sec.max(0) as u64,
            nsec: nsec.clamp(0, 999_999_999) as u32,
            seq: 0,
        }
    }
}

/// Summary metadata of a mapped `xdg_toplevel` window for host UI switchers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSummary {
    pub id: u64,
    pub title: String,
    pub app_id: String,
    pub active: bool,
}

/// Semantic layer kind within a [`SceneSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerKind {
    Toplevel,
    Subsurface,
    Dialog,
    Popup,
    Cursor,
}

/// One visible surface layer in back-to-front compositing order.
#[derive(Debug, Clone)]
pub struct SceneLayer {
    /// Globally unique surface ID (stable across commits; usable as a GL texture key).
    pub surface_uid: u64,
    pub kind: LayerKind,
    /// Destination rectangle in logical output coordinates.
    pub dst_rect: Rect,
    /// Optional source crop in buffer pixel coordinates (`wp_viewport.set_source`).
    pub src_rect: Option<FRect>,
    pub buffer_scale: i32,
    pub buffer_transform: i32,
    pub buffer: SurfaceBuffer,
    /// Monotonic counter bumped on every surface commit that updates buffer or damage.
    pub buffer_generation: u64,
    /// Dirty rectangles in buffer pixel coordinates accumulated since last upload ack.
    pub damage_buffer: Vec<Rect>,
    /// True if the format is `XRGB8888` or the committed opaque region covers the full surface.
    pub opaque: bool,
}

/// Maximum number of individual damage rectangles uploaded separately before collapsing to a
/// single bounding box.
const MAX_UPLOAD_DAMAGE_RECTS: usize = 8;

impl SceneLayer {
    /// Bounding box of `damage_buffer` clamped to buffer bounds, or `None` if no pending damage.
    pub fn damage_bounds(&self) -> Option<Rect> {
        let bounds = Rect::new(0, 0, self.buffer.width(), self.buffer.height());
        let mut acc = Rect::ZERO;
        for &r in &self.damage_buffer {
            acc = acc.union(r.intersect(bounds));
        }
        if acc.is_empty() { None } else { Some(acc) }
    }

    /// Returns clamped, deduplicated damage rectangles suitable for partial texture upload.
    ///
    /// Keeps up to [`MAX_UPLOAD_DAMAGE_RECTS`] sparse rectangles so disjoint updates (e.g., top
    /// tab spinner + bottom caret) do not force a full-screen upload; collapses to a single
    /// bounding box when there are too many rectangles or their combined area covers at least 75%
    /// of the bounding box.
    pub fn upload_damage_rects(&self) -> Vec<Rect> {
        let bounds = Rect::new(0, 0, self.buffer.width(), self.buffer.height());
        let mut kept: Vec<Rect> =
            Vec::with_capacity(self.damage_buffer.len().min(MAX_UPLOAD_DAMAGE_RECTS));
        let mut bbox = Rect::ZERO;
        let mut overflow = false;

        for &raw in &self.damage_buffer {
            let clipped = raw.intersect(bounds);
            if clipped.is_empty() {
                continue;
            }
            bbox = bbox.union(clipped);
            if overflow {
                continue;
            }
            if kept.iter().any(|existing| existing.contains_rect(clipped)) {
                continue;
            }
            kept.retain(|existing| !clipped.contains_rect(*existing));
            if kept.len() >= MAX_UPLOAD_DAMAGE_RECTS {
                overflow = true;
                kept.clear();
            } else {
                kept.push(clipped);
            }
        }

        if bbox.is_empty() {
            return Vec::new();
        }
        if overflow {
            return vec![bbox];
        }
        if kept.len() <= 1 {
            return kept;
        }
        let sum_area: u64 = kept.iter().map(|r| r.area()).sum();
        if sum_area.saturating_mul(4) >= bbox.area().saturating_mul(3) {
            vec![bbox]
        } else {
            kept
        }
    }
}

/// Back-to-front draw plan produced by opaque occlusion culling on a [`SceneSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawPlan {
    /// Indices into [`SceneSnapshot::layers`] that are visible and should be composited
    /// back-to-front.
    pub layer_indices: Vec<usize>,
    /// True when at least one drawn opaque layer covers the entire logical output, so a host
    /// renderer can invalidate rather than clear the framebuffer before compositing.
    pub opaque_fullscreen: bool,
}

/// Snapshot of the compositor's committed visible scene at a point in time.
#[derive(Debug, Clone)]
pub struct SceneSnapshot {
    pub output: OutputConfig,
    /// Ordered back-to-front layers (active toplevel, subsurfaces, dialogs, popups, cursor).
    pub layers: Vec<SceneLayer>,
    /// Logical pointer position (used by hosts to draw a fallback cursor when `!has_client_cursor`).
    pub cursor_pos: Option<(f64, f64)>,
    /// True when a `LayerKind::Cursor` layer is present in `layers`.
    pub has_client_cursor: bool,
    /// Surface commits applied when the snapshot was taken; hosts pass it to
    /// `Compositor::frame_presented` once the frame built from this snapshot reaches the screen.
    pub commit_seq: u64,
}

/// Software-rendered RGBA8888 output buffer produced by [`SceneSnapshot::render_rgba`].
#[derive(Debug, Clone)]
pub struct RenderedFrame {
    pub width: u32,
    pub height: u32,
    /// Tightly packed RGBA8888 (`width * height * 4` bytes).
    pub rgba: Vec<u8>,
}

impl RenderedFrame {
    /// Returns `[R, G, B, A]` at `(x, y)`.
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        assert!(x < self.width && y < self.height, "pixel out of bounds");
        let idx = ((y * self.width + x) * 4) as usize;
        [
            self.rgba[idx],
            self.rgba[idx + 1],
            self.rgba[idx + 2],
            self.rgba[idx + 3],
        ]
    }
}

impl SceneSnapshot {
    /// Computes the visible back-to-front draw plan after culling off-screen layers and layers
    /// completely occluded by an opaque layer above them.
    pub fn draw_plan(&self) -> DrawPlan {
        self.draw_plan_with(|_| true)
    }

    /// Computes the visible back-to-front draw plan considering only layers for which `can_draw`
    /// returns true (e.g., layers that have a valid uploaded GPU texture).
    pub fn draw_plan_with(&self, mut can_draw: impl FnMut(&SceneLayer) -> bool) -> DrawPlan {
        let output_rect = Rect::new(
            0,
            0,
            self.output.logical_width().max(1),
            self.output.logical_height().max(1),
        );
        let mut kept_rev: Vec<usize> = Vec::with_capacity(self.layers.len());
        let mut occluders: Vec<Rect> = Vec::new();
        let mut opaque_fullscreen = false;

        for (idx, layer) in self.layers.iter().enumerate().rev() {
            if !can_draw(layer) {
                continue;
            }
            let vis = layer.dst_rect.intersect(output_rect);
            if vis.is_empty() {
                continue;
            }
            if occluders.iter().any(|occ| occ.contains_rect(vis)) {
                continue;
            }
            kept_rev.push(idx);
            if layer.opaque {
                if vis == output_rect {
                    opaque_fullscreen = true;
                    break;
                }
                occluders.push(vis);
            }
        }

        kept_rev.reverse();
        DrawPlan {
            layer_indices: kept_rev,
            opaque_fullscreen,
        }
    }

    /// Software-composites all visible layers back-to-front into an RGBA8888 frame at logical
    /// output resolution (useful for deterministic headless verification in `cargo test`).
    pub fn render_rgba(&self) -> Result<RenderedFrame, ShmError> {
        let out_w = self.output.logical_width().max(1) as u32;
        let out_h = self.output.logical_height().max(1) as u32;
        let plan = self.draw_plan();
        // Opaque black background.
        let mut dst = vec![0u8; (out_w * out_h * 4) as usize];
        if !plan.opaque_fullscreen {
            for px in dst.chunks_exact_mut(4) {
                px[3] = 0xff;
            }
        }

        for &idx in &plan.layer_indices {
            let layer = &self.layers[idx];
            let src_rgba = layer.buffer.read_full_rgba()?;
            let buf_w = layer.buffer.width();
            let buf_h = layer.buffer.height();
            let src_rect = layer
                .src_rect
                .unwrap_or_else(|| FRect::new(0.0, 0.0, buf_w as f64, buf_h as f64));

            let dst_w = layer.dst_rect.width;
            let dst_h = layer.dst_rect.height;
            let x0 = layer.dst_rect.x.max(0);
            let y0 = layer.dst_rect.y.max(0);
            let x1 = layer.dst_rect.right().min(out_w as i32);
            let y1 = layer.dst_rect.bottom().min(out_h as i32);

            for dy in y0..y1 {
                let v = ((dy as f64 - layer.dst_rect.y as f64) + 0.5) / (dst_h as f64);
                let sy = (src_rect.y + v * src_rect.height)
                    .floor()
                    .clamp(0.0, (buf_h - 1) as f64) as usize;
                for dx in x0..x1 {
                    let u = ((dx as f64 - layer.dst_rect.x as f64) + 0.5) / (dst_w as f64);
                    let sx = (src_rect.x + u * src_rect.width)
                        .floor()
                        .clamp(0.0, (buf_w - 1) as f64) as usize;

                    let si = (sy * (buf_w as usize) + sx) * 4;
                    let di = ((dy as usize) * (out_w as usize) + (dx as usize)) * 4;
                    let sr = src_rgba[si];
                    let sg = src_rgba[si + 1];
                    let sb = src_rgba[si + 2];
                    let sa = if layer.opaque { 0xff } else { src_rgba[si + 3] };

                    if sa == 0xff {
                        dst[di] = sr;
                        dst[di + 1] = sg;
                        dst[di + 2] = sb;
                        dst[di + 3] = 0xff;
                    } else if sa > 0 {
                        // Premultiplied Wayland alpha over opaque dst: out = src + dst * (1 - sa)
                        let inv = 255u16 - (sa as u16);
                        dst[di] = sr.saturating_add(((dst[di] as u16 * inv + 127) / 255) as u8);
                        dst[di + 1] =
                            sg.saturating_add(((dst[di + 1] as u16 * inv + 127) / 255) as u8);
                        dst[di + 2] =
                            sb.saturating_add(((dst[di + 2] as u16 * inv + 127) / 255) as u8);
                        dst[di + 3] = 0xff;
                    }
                }
            }
        }

        Ok(RenderedFrame {
            width: out_w,
            height: out_h,
            rgba: dst,
        })
    }
}

/// Outward callback interface from `core/wayland` to the host renderer / Android UI.
///
/// Implementations are invoked completely off the kernel BKL and with no compositor locks held.
pub trait DisplaySink: Send + Sync {
    /// A committed scene update is ready to render; wake the render thread and schedule VSync.
    fn request_frame(&self);
    /// A client requested a VSync `wl_surface.frame` callback without modifying visible pixels or
    /// layer geometry; hosts may schedule a VSync tick without marking the scene dirty.
    fn request_vsync(&self) {
        self.request_frame();
    }
    /// Window list changed (first window mapped, title/app_id/active changed, last window closed).
    fn on_windows_changed(&self, windows: Vec<WindowSummary>, active_id: Option<u64>);
    /// Focused surface enabled/disabled text-input-v3 or moved cursor rectangle.
    fn on_ime_state(&self, active: bool, cursor_rect: Option<Rect>);
    /// Guest set clipboard selection (UTF-8 text read asynchronously off the compositor loop).
    fn on_guest_clipboard(&self, text: String);
}
