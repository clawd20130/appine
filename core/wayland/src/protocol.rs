//! Wayland protocol interface names, advertised versions, opcodes, and enums.
//!
//! Covers the v1 compositor protocol set specified in `docs/gui.md`:
//! - Core: `wl_display`, `wl_registry`, `wl_callback`, `wl_compositor`, `wl_surface`, `wl_region`,
//!   `wl_subcompositor`, `wl_subsurface`, `wl_shm`, `wl_shm_pool`, `wl_buffer`, `wl_output`,
//!   `wl_seat`, `wl_pointer`, `wl_keyboard`, `wl_touch`
//! - XDG Shell v6: `xdg_wm_base`, `xdg_positioner`, `xdg_surface`, `xdg_toplevel`, `xdg_popup`
//! - XDG Decoration v1: `zxdg_decoration_manager_v1`, `zxdg_toplevel_decoration_v1`
//! - Viewporter v1: `wp_viewporter`, `wp_viewport`
//! - Fractional Scale v1: `wp_fractional_scale_manager_v1`, `wp_fractional_scale_v1`
//! - Data Device v3: `wl_data_device_manager`, `wl_data_device`, `wl_data_source`, `wl_data_offer`
//! - Text Input v3: `zwp_text_input_manager_v3`, `zwp_text_input_v3`
//! - Single-pixel Buffer v1: `wp_single_pixel_buffer_manager_v1`
//! - Presentation Time v2: `wp_presentation`, `wp_presentation_feedback`
//! - Pointer Constraints v1: `zwp_pointer_constraints_v1`, `zwp_locked_pointer_v1`,
//!   `zwp_confined_pointer_v1`
//! - Relative Pointer v1: `zwp_relative_pointer_manager_v1`, `zwp_relative_pointer_v1`
//! - Linux DMA-BUF v4, only with the GPU's dma-buf switch on ([`DMABUF_GLOBAL`]):
//!   `zwp_linux_dmabuf_v1`, `zwp_linux_buffer_params_v1`, `zwp_linux_dmabuf_feedback_v1`

/// Reserved object ID of `wl_display`.
pub const WL_DISPLAY_ID: u32 = 1;

/// Maximum client-allocated object ID (inclusive). Server-allocated IDs start at `0xff00_0000`.
pub const MAX_CLIENT_OBJECT_ID: u32 = 0xfeff_ffff;
/// First server-allocated object ID (e.g. `wl_data_offer` created by `wl_data_device.data_offer`).
pub const MIN_SERVER_OBJECT_ID: u32 = 0xff00_0000;

/// Global names advertised via `wl_registry.global`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GlobalName {
    Compositor = 1,
    Subcompositor = 2,
    Shm = 3,
    Output = 4,
    Seat = 5,
    XdgWmBase = 6,
    DecorationManager = 7,
    Viewporter = 8,
    FractionalScaleManager = 9,
    DataDeviceManager = 10,
    TextInputManagerV3 = 11,
    SinglePixelBufferManager = 12,
    Presentation = 13,
    PointerConstraints = 14,
    RelativePointerManager = 15,
    /// [`DMABUF_GLOBAL`], never in [`GLOBALS`].
    LinuxDmabuf = 16,
}

/// Metadata for each advertised global.
pub struct GlobalDef {
    pub name: GlobalName,
    pub interface: &'static str,
    pub version: u32,
}

pub const GLOBALS: &[GlobalDef] = &[
    GlobalDef {
        name: GlobalName::Compositor,
        interface: "wl_compositor",
        version: 5,
    },
    GlobalDef {
        name: GlobalName::Subcompositor,
        interface: "wl_subcompositor",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::Shm,
        interface: "wl_shm",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::Output,
        interface: "wl_output",
        version: 4,
    },
    GlobalDef {
        name: GlobalName::Seat,
        interface: "wl_seat",
        version: 8,
    },
    GlobalDef {
        name: GlobalName::XdgWmBase,
        interface: "xdg_wm_base",
        version: 6,
    },
    GlobalDef {
        name: GlobalName::DecorationManager,
        interface: "zxdg_decoration_manager_v1",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::Viewporter,
        interface: "wp_viewporter",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::FractionalScaleManager,
        interface: "wp_fractional_scale_manager_v1",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::DataDeviceManager,
        interface: "wl_data_device_manager",
        version: 3,
    },
    GlobalDef {
        name: GlobalName::TextInputManagerV3,
        interface: "zwp_text_input_manager_v3",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::SinglePixelBufferManager,
        interface: "wp_single_pixel_buffer_manager_v1",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::Presentation,
        interface: "wp_presentation",
        version: 2,
    },
    GlobalDef {
        name: GlobalName::PointerConstraints,
        interface: "zwp_pointer_constraints_v1",
        version: 1,
    },
    GlobalDef {
        name: GlobalName::RelativePointerManager,
        interface: "zwp_relative_pointer_manager_v1",
        version: 1,
    },
];

/// Advertised after [`GLOBALS`] only by a compositor made with a dma-buf platform
/// (`Compositor::new_with_dmabuf`): with the GPU's dma-buf switch off, no client sees it.
pub const DMABUF_GLOBAL: GlobalDef = GlobalDef {
    name: GlobalName::LinuxDmabuf,
    interface: "zwp_linux_dmabuf_v1",
    version: 4,
};

// ---- wl_display ----
pub mod wl_display {
    pub const REQ_SYNC: u16 = 0;
    pub const REQ_GET_REGISTRY: u16 = 1;

    pub const EVT_ERROR: u16 = 0;
    pub const EVT_DELETE_ID: u16 = 1;

    pub const ERR_INVALID_OBJECT: u32 = 0;
    pub const ERR_INVALID_METHOD: u32 = 1;
    pub const ERR_NO_MEMORY: u32 = 2;
    pub const ERR_IMPLEMENTATION: u32 = 3;
}

// ---- wl_registry ----
pub mod wl_registry {
    pub const REQ_BIND: u16 = 0;

    pub const EVT_GLOBAL: u16 = 0;
    pub const EVT_GLOBAL_REMOVE: u16 = 1;
}

// ---- wl_callback ----
pub mod wl_callback {
    pub const EVT_DONE: u16 = 0;
}

// ---- wl_compositor ----
pub mod wl_compositor {
    pub const REQ_CREATE_SURFACE: u16 = 0;
    pub const REQ_CREATE_REGION: u16 = 1;
}

// ---- wl_surface ----
pub mod wl_surface {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_ATTACH: u16 = 1;
    pub const REQ_DAMAGE: u16 = 2;
    pub const REQ_FRAME: u16 = 3;
    pub const REQ_SET_OPAQUE_REGION: u16 = 4;
    pub const REQ_SET_INPUT_REGION: u16 = 5;
    pub const REQ_COMMIT: u16 = 6;
    pub const REQ_SET_BUFFER_TRANSFORM: u16 = 7;
    pub const REQ_SET_BUFFER_SCALE: u16 = 8;
    pub const REQ_DAMAGE_BUFFER: u16 = 9;
    pub const REQ_OFFSET: u16 = 10;

    pub const EVT_ENTER: u16 = 0;
    pub const EVT_LEAVE: u16 = 1;

    pub const ERR_INVALID_SCALE: u32 = 0;
    pub const ERR_INVALID_TRANSFORM: u32 = 1;
    pub const ERR_INVALID_SIZE: u32 = 2;
    pub const ERR_INVALID_OFFSET: u32 = 3;
}

// ---- wl_region ----
pub mod wl_region {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_ADD: u16 = 1;
    pub const REQ_SUBTRACT: u16 = 2;
}

// ---- wl_subcompositor / wl_subsurface ----
pub mod wl_subcompositor {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_SUBSURFACE: u16 = 1;

    pub const ERR_BAD_SURFACE: u32 = 0;
}

pub mod wl_subsurface {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_POSITION: u16 = 1;
    pub const REQ_PLACE_ABOVE: u16 = 2;
    pub const REQ_PLACE_BELOW: u16 = 3;
    pub const REQ_SET_SYNC: u16 = 4;
    pub const REQ_SET_DESYNC: u16 = 5;

    pub const ERR_BAD_SURFACE: u32 = 0;
}

// ---- wl_shm / wl_shm_pool / wl_buffer ----
pub mod wl_shm {
    pub const REQ_CREATE_POOL: u16 = 0;

    pub const EVT_FORMAT: u16 = 0;

    pub const FORMAT_ARGB8888: u32 = 0;
    pub const FORMAT_XRGB8888: u32 = 1;

    pub const ERR_INVALID_FORMAT: u32 = 0;
    pub const ERR_INVALID_STRIDE: u32 = 1;
    pub const ERR_INVALID_FD: u32 = 2;
}

pub mod wl_shm_pool {
    pub const REQ_CREATE_BUFFER: u16 = 0;
    pub const REQ_DESTROY: u16 = 1;
    pub const REQ_RESIZE: u16 = 2;
}

pub mod wl_buffer {
    pub const REQ_DESTROY: u16 = 0;

    pub const EVT_RELEASE: u16 = 0;
}

// ---- wl_output ----
pub mod wl_output {
    pub const REQ_RELEASE: u16 = 0;

    pub const EVT_GEOMETRY: u16 = 0;
    pub const EVT_MODE: u16 = 1;
    pub const EVT_DONE: u16 = 2;
    pub const EVT_SCALE: u16 = 3;
    pub const EVT_NAME: u16 = 4;
    pub const EVT_DESCRIPTION: u16 = 5;

    pub const SUBPIXEL_UNKNOWN: i32 = 0;
    pub const TRANSFORM_NORMAL: i32 = 0;
    pub const MODE_CURRENT: u32 = 0x1;
    pub const MODE_PREFERRED: u32 = 0x2;
}

// ---- wl_seat / wl_pointer / wl_keyboard / wl_touch ----
pub mod wl_seat {
    pub const REQ_GET_POINTER: u16 = 0;
    pub const REQ_GET_KEYBOARD: u16 = 1;
    pub const REQ_GET_TOUCH: u16 = 2;
    pub const REQ_RELEASE: u16 = 3;

    pub const EVT_CAPABILITIES: u16 = 0;
    pub const EVT_NAME: u16 = 1;

    pub const CAP_POINTER: u32 = 1;
    pub const CAP_KEYBOARD: u32 = 2;
    pub const CAP_TOUCH: u32 = 4;
}

pub mod wl_pointer {
    pub const REQ_SET_CURSOR: u16 = 0;
    pub const REQ_RELEASE: u16 = 1;

    pub const EVT_ENTER: u16 = 0;
    pub const EVT_LEAVE: u16 = 1;
    pub const EVT_MOTION: u16 = 2;
    pub const EVT_BUTTON: u16 = 3;
    pub const EVT_AXIS: u16 = 4;
    pub const EVT_FRAME: u16 = 5;
    pub const EVT_AXIS_SOURCE: u16 = 6;
    pub const EVT_AXIS_STOP: u16 = 7;
    pub const EVT_AXIS_DISCRETE: u16 = 8;
    pub const EVT_AXIS_VALUE120: u16 = 9;

    pub const ERR_ROLE: u32 = 0;

    pub const BUTTON_RELEASED: u32 = 0;
    pub const BUTTON_PRESSED: u32 = 1;

    pub const AXIS_VERTICAL_SCROLL: u32 = 0;
    pub const AXIS_HORIZONTAL_SCROLL: u32 = 1;

    pub const AXIS_SOURCE_WHEEL: u32 = 0;
    pub const AXIS_SOURCE_FINGER: u32 = 1;
    pub const AXIS_SOURCE_CONTINUOUS: u32 = 2;
    pub const AXIS_SOURCE_WHEEL_TILT: u32 = 3;
}

pub mod wl_keyboard {
    pub const REQ_RELEASE: u16 = 0;

    pub const EVT_KEYMAP: u16 = 0;
    pub const EVT_ENTER: u16 = 1;
    pub const EVT_LEAVE: u16 = 2;
    pub const EVT_KEY: u16 = 3;
    pub const EVT_MODIFIERS: u16 = 4;
    pub const EVT_REPEAT_INFO: u16 = 5;

    pub const KEYMAP_FORMAT_XKB_V1: u32 = 1;

    pub const KEY_STATE_RELEASED: u32 = 0;
    pub const KEY_STATE_PRESSED: u32 = 1;
}

pub mod wl_touch {
    pub const REQ_RELEASE: u16 = 0;

    pub const EVT_DOWN: u16 = 0;
    pub const EVT_UP: u16 = 1;
    pub const EVT_MOTION: u16 = 2;
    pub const EVT_FRAME: u16 = 3;
    pub const EVT_CANCEL: u16 = 4;
}

// ---- xdg-shell ----
pub mod xdg_wm_base {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_CREATE_POSITIONER: u16 = 1;
    pub const REQ_GET_XDG_SURFACE: u16 = 2;
    pub const REQ_PONG: u16 = 3;

    pub const EVT_PING: u16 = 0;

    pub const ERR_ROLE: u32 = 0;
    pub const ERR_DEFUNCT_SURFACES: u32 = 1;
    pub const ERR_NOT_THE_TOPMOST_POPUP: u32 = 2;
    pub const ERR_INVALID_POPUP_PARENT: u32 = 3;
    pub const ERR_INVALID_SURFACE_STATE: u32 = 4;
    pub const ERR_INVALID_POSITIONER: u32 = 5;
}

pub mod xdg_positioner {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_SIZE: u16 = 1;
    pub const REQ_SET_ANCHOR_RECT: u16 = 2;
    pub const REQ_SET_ANCHOR: u16 = 3;
    pub const REQ_SET_GRAVITY: u16 = 4;
    pub const REQ_SET_CONSTRAINT_ADJUSTMENT: u16 = 5;
    pub const REQ_SET_OFFSET: u16 = 6;
    pub const REQ_SET_REACTIVE: u16 = 7;
    pub const REQ_SET_PARENT_SIZE: u16 = 8;
    pub const REQ_SET_PARENT_CONFIGURE: u16 = 9;

    pub const ERR_INVALID_INPUT: u32 = 0;

    pub const ANCHOR_NONE: u32 = 0;
    pub const ANCHOR_TOP: u32 = 1;
    pub const ANCHOR_BOTTOM: u32 = 2;
    pub const ANCHOR_LEFT: u32 = 3;
    pub const ANCHOR_RIGHT: u32 = 4;
    pub const ANCHOR_TOP_LEFT: u32 = 5;
    pub const ANCHOR_BOTTOM_LEFT: u32 = 6;
    pub const ANCHOR_TOP_RIGHT: u32 = 7;
    pub const ANCHOR_BOTTOM_RIGHT: u32 = 8;

    pub const GRAVITY_NONE: u32 = 0;
    pub const GRAVITY_TOP: u32 = 1;
    pub const GRAVITY_BOTTOM: u32 = 2;
    pub const GRAVITY_LEFT: u32 = 3;
    pub const GRAVITY_RIGHT: u32 = 4;
    pub const GRAVITY_TOP_LEFT: u32 = 5;
    pub const GRAVITY_BOTTOM_LEFT: u32 = 6;
    pub const GRAVITY_TOP_RIGHT: u32 = 7;
    pub const GRAVITY_BOTTOM_RIGHT: u32 = 8;

    pub const CONSTRAINT_SLIDE_X: u32 = 1;
    pub const CONSTRAINT_SLIDE_Y: u32 = 2;
    pub const CONSTRAINT_FLIP_X: u32 = 4;
    pub const CONSTRAINT_FLIP_Y: u32 = 8;
    pub const CONSTRAINT_RESIZE_X: u32 = 16;
    pub const CONSTRAINT_RESIZE_Y: u32 = 32;
}

pub mod xdg_surface {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_TOPLEVEL: u16 = 1;
    pub const REQ_GET_POPUP: u16 = 2;
    pub const REQ_SET_WINDOW_GEOMETRY: u16 = 3;
    pub const REQ_ACK_CONFIGURE: u16 = 4;

    pub const EVT_CONFIGURE: u16 = 0;

    pub const ERR_NOT_CONSTRUCTED: u32 = 1;
    pub const ERR_ALREADY_CONSTRUCTED: u32 = 2;
    pub const ERR_UNCONFIGURED_BUFFER: u32 = 3;
    pub const ERR_INVALID_SERIAL: u32 = 4;
    pub const ERR_INVALID_SIZE: u32 = 5;
    pub const ERR_DEFUNCT_ROLE_OBJECT: u32 = 6;
}

pub mod xdg_toplevel {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_PARENT: u16 = 1;
    pub const REQ_SET_TITLE: u16 = 2;
    pub const REQ_SET_APP_ID: u16 = 3;
    pub const REQ_SHOW_WINDOW_MENU: u16 = 4;
    pub const REQ_MOVE: u16 = 5;
    pub const REQ_RESIZE: u16 = 6;
    pub const REQ_SET_MAX_SIZE: u16 = 7;
    pub const REQ_SET_MIN_SIZE: u16 = 8;
    pub const REQ_SET_MAXIMIZED: u16 = 9;
    pub const REQ_UNSET_MAXIMIZED: u16 = 10;
    pub const REQ_SET_FULLSCREEN: u16 = 11;
    pub const REQ_UNSET_FULLSCREEN: u16 = 12;
    pub const REQ_SET_MINIMIZED: u16 = 13;

    pub const EVT_CONFIGURE: u16 = 0;
    pub const EVT_CLOSE: u16 = 1;
    pub const EVT_CONFIGURE_BOUNDS: u16 = 2;
    pub const EVT_WM_CAPABILITIES: u16 = 3;

    pub const ERR_INVALID_RESIZE_EDGE: u32 = 0;
    pub const ERR_INVALID_PARENT: u32 = 1;
    pub const ERR_INVALID_SIZE: u32 = 2;

    pub const STATE_MAXIMIZED: u32 = 1;
    pub const STATE_FULLSCREEN: u32 = 2;
    pub const STATE_RESIZING: u32 = 3;
    pub const STATE_ACTIVATED: u32 = 4;

    pub const WM_CAP_WINDOW_MENU: u32 = 1;
    pub const WM_CAP_MAXIMIZE: u32 = 2;
    pub const WM_CAP_FULLSCREEN: u32 = 3;
    pub const WM_CAP_MINIMIZE: u32 = 4;
}

pub mod xdg_popup {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GRAB: u16 = 1;
    pub const REQ_REPOSITION: u16 = 2;

    pub const EVT_CONFIGURE: u16 = 0;
    pub const EVT_POPUP_DONE: u16 = 1;
    pub const EVT_REPOSITIONED: u16 = 2;

    pub const ERR_INVALID_GRAB: u32 = 0;
}

// ---- zxdg_decoration_manager_v1 / zxdg_toplevel_decoration_v1 ----
pub mod zxdg_decoration_manager_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_TOPLEVEL_DECORATION: u16 = 1;
}

pub mod zxdg_toplevel_decoration_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_MODE: u16 = 1;
    pub const REQ_UNSET_MODE: u16 = 2;

    pub const EVT_CONFIGURE: u16 = 0;

    pub const MODE_CLIENT_SIDE: u32 = 1;
    pub const MODE_SERVER_SIDE: u32 = 2;

    pub const ERR_UNCONFIGURED_BUFFER: u32 = 0;
    pub const ERR_ALREADY_CONSTRUCTED: u32 = 1;
    pub const ERR_ORPHANED: u32 = 2;
    pub const ERR_INVALID_MODE: u32 = 3;
}

// ---- wp_viewporter / wp_viewport ----
pub mod wp_viewporter {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_VIEWPORT: u16 = 1;

    pub const ERR_VIEWPORT_EXISTS: u32 = 0;
}

pub mod wp_viewport {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_SOURCE: u16 = 1;
    pub const REQ_SET_DESTINATION: u16 = 2;

    pub const ERR_BAD_VALUE: u32 = 0;
    pub const ERR_BAD_SIZE: u32 = 1;
    pub const ERR_OUT_OF_BUFFER: u32 = 2;
    pub const ERR_NO_SURFACE: u32 = 3;
}

// ---- wp_fractional_scale_manager_v1 / wp_fractional_scale_v1 ----
pub mod wp_fractional_scale_manager_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_FRACTIONAL_SCALE: u16 = 1;

    pub const ERR_FRACTIONAL_SCALE_EXISTS: u32 = 0;
}

pub mod wp_fractional_scale_v1 {
    pub const REQ_DESTROY: u16 = 0;

    pub const EVT_PREFERRED_SCALE: u16 = 0;
}

// ---- wl_data_device_manager / wl_data_device / wl_data_source / wl_data_offer ----
pub mod wl_data_device_manager {
    pub const REQ_CREATE_DATA_SOURCE: u16 = 0;
    pub const REQ_GET_DATA_DEVICE: u16 = 1;
}

pub mod wl_data_device {
    pub const REQ_START_DRAG: u16 = 0;
    pub const REQ_SET_SELECTION: u16 = 1;
    pub const REQ_RELEASE: u16 = 2;

    pub const EVT_DATA_OFFER: u16 = 0;
    pub const EVT_ENTER: u16 = 1;
    pub const EVT_LEAVE: u16 = 2;
    pub const EVT_MOTION: u16 = 3;
    pub const EVT_DROP: u16 = 4;
    pub const EVT_SELECTION: u16 = 5;
}

pub mod wl_data_source {
    pub const REQ_OFFER: u16 = 0;
    pub const REQ_DESTROY: u16 = 1;
    pub const REQ_SET_ACTIONS: u16 = 2;

    pub const EVT_TARGET: u16 = 0;
    pub const EVT_SEND: u16 = 1;
    pub const EVT_CANCELLED: u16 = 2;
}

pub mod wl_data_offer {
    pub const REQ_ACCEPT: u16 = 0;
    pub const REQ_RECEIVE: u16 = 1;
    pub const REQ_DESTROY: u16 = 2;
    pub const REQ_FINISH: u16 = 3;
    pub const REQ_SET_ACTIONS: u16 = 4;

    pub const EVT_OFFER: u16 = 0;
}

// ---- zwp_text_input_manager_v3 / zwp_text_input_v3 ----
pub mod zwp_text_input_manager_v3 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_TEXT_INPUT: u16 = 1;
}

pub mod zwp_text_input_v3 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_ENABLE: u16 = 1;
    pub const REQ_DISABLE: u16 = 2;
    pub const REQ_SET_SURROUNDING_TEXT: u16 = 3;
    pub const REQ_SET_TEXT_CHANGE_CAUSE: u16 = 4;
    pub const REQ_SET_CONTENT_TYPE: u16 = 5;
    pub const REQ_SET_CURSOR_RECTANGLE: u16 = 6;
    pub const REQ_COMMIT: u16 = 7;

    pub const EVT_ENTER: u16 = 0;
    pub const EVT_LEAVE: u16 = 1;
    pub const EVT_PREEDIT_STRING: u16 = 2;
    pub const EVT_COMMIT_STRING: u16 = 3;
    pub const EVT_DELETE_SURROUNDING_TEXT: u16 = 4;
    pub const EVT_DONE: u16 = 5;
}

// ---- wp_single_pixel_buffer_manager_v1 ----
pub mod wp_single_pixel_buffer_manager_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_CREATE_U32_RGBA_BUFFER: u16 = 1;
}

// ---- wp_presentation / wp_presentation_feedback ----
pub mod wp_presentation {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_FEEDBACK: u16 = 1;

    pub const EVT_CLOCK_ID: u16 = 0;

    pub const ERR_INVALID_TIMESTAMP: u32 = 0;
    pub const ERR_INVALID_FLAG: u32 = 1;
}

pub mod wp_presentation_feedback {
    pub const EVT_SYNC_OUTPUT: u16 = 0;
    pub const EVT_PRESENTED: u16 = 1;
    pub const EVT_DISCARDED: u16 = 2;

    pub const KIND_VSYNC: u32 = 0x1;
    pub const KIND_HW_CLOCK: u32 = 0x2;
    pub const KIND_HW_COMPLETION: u32 = 0x4;
    pub const KIND_ZERO_COPY: u32 = 0x8;
}

// ---- zwp_pointer_constraints_v1 / zwp_locked_pointer_v1 / zwp_confined_pointer_v1 ----
pub mod zwp_pointer_constraints_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_LOCK_POINTER: u16 = 1;
    pub const REQ_CONFINE_POINTER: u16 = 2;

    pub const ERR_ALREADY_CONSTRAINED: u32 = 1;

    pub const LIFETIME_ONESHOT: u32 = 1;
    pub const LIFETIME_PERSISTENT: u32 = 2;
}

pub mod zwp_locked_pointer_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_CURSOR_POSITION_HINT: u16 = 1;
    pub const REQ_SET_REGION: u16 = 2;

    pub const EVT_LOCKED: u16 = 0;
    pub const EVT_UNLOCKED: u16 = 1;
}

pub mod zwp_confined_pointer_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_REGION: u16 = 1;

    pub const EVT_CONFINED: u16 = 0;
    pub const EVT_UNCONFINED: u16 = 1;
}

// ---- zwp_relative_pointer_manager_v1 / zwp_relative_pointer_v1 ----
pub mod zwp_relative_pointer_manager_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_RELATIVE_POINTER: u16 = 1;
}

pub mod zwp_relative_pointer_v1 {
    pub const REQ_DESTROY: u16 = 0;

    pub const EVT_RELATIVE_MOTION: u16 = 0;
}

// ---- zwp_linux_dmabuf_v1 / zwp_linux_buffer_params_v1 / zwp_linux_dmabuf_feedback_v1 ----
pub mod zwp_linux_dmabuf_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_CREATE_PARAMS: u16 = 1;
    pub const REQ_GET_DEFAULT_FEEDBACK: u16 = 2;
    pub const REQ_GET_SURFACE_FEEDBACK: u16 = 3;

    pub const EVT_FORMAT: u16 = 0;
    pub const EVT_MODIFIER: u16 = 1;

    pub const CREATE_IMMED_SINCE_VERSION: u32 = 2;
    pub const MODIFIER_SINCE_VERSION: u32 = 3;
    pub const FEEDBACK_SINCE_VERSION: u32 = 4;
}

pub mod zwp_linux_buffer_params_v1 {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_ADD: u16 = 1;
    pub const REQ_CREATE: u16 = 2;
    pub const REQ_CREATE_IMMED: u16 = 3;

    pub const EVT_CREATED: u16 = 0;
    pub const EVT_FAILED: u16 = 1;

    pub const ERR_ALREADY_USED: u32 = 0;
    pub const ERR_PLANE_IDX: u32 = 1;
    pub const ERR_PLANE_SET: u32 = 2;
    pub const ERR_INCOMPLETE: u32 = 3;
    pub const ERR_INVALID_FORMAT: u32 = 4;
    pub const ERR_INVALID_DIMENSIONS: u32 = 5;
    pub const ERR_OUT_OF_BOUNDS: u32 = 6;
    pub const ERR_INVALID_WL_BUFFER: u32 = 7;
}

pub mod zwp_linux_dmabuf_feedback_v1 {
    pub const REQ_DESTROY: u16 = 0;

    pub const EVT_DONE: u16 = 0;
    pub const EVT_FORMAT_TABLE: u16 = 1;
    pub const EVT_MAIN_DEVICE: u16 = 2;
    pub const EVT_TRANCHE_DONE: u16 = 3;
    pub const EVT_TRANCHE_TARGET_DEVICE: u16 = 4;
    pub const EVT_TRANCHE_FORMATS: u16 = 5;
    pub const EVT_TRANCHE_FLAGS: u16 = 6;
}
