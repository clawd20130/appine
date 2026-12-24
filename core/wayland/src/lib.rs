//! Pure-Rust Wayland compositor (`appine-wayland`) with no new external dependencies.
//!
//! Implements [`appine_kernel::display::DisplayBackend`] directly so both `hosts/android` and
//! `hosts/cli` tests can attach it to `/run/appine/wayland-0` without extra transport glue.

pub mod compositor;
pub mod dmabuf;
pub mod frame_path;
pub mod keymap;
pub mod protocol;
pub mod scene;
pub mod shm;
mod state;
mod transport;
pub mod wire;

pub use compositor::Compositor;
pub use dmabuf::{DmaBufBuffer, DmabufPlatform};
pub use frame_path::{FramePathStats, FrameUploads};
pub use scene::{
    DisplaySink, DrawPlan, FRect, LayerKind, OutputConfig, PresentTime, Rect, RenderedFrame,
    SceneLayer, SceneSnapshot, WindowSummary,
};
pub use shm::{
    BufferReleaseToken, ShmBuffer, ShmError, ShmFormat, SinglePixelBuffer, SurfaceBuffer,
};
pub use wire::Fixed;
