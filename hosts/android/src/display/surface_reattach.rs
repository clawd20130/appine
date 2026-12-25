//! EGL window-surface reattach logic for Android `SurfaceView` resize and rotation.
//!
//! Separated from EGL FFI so `cargo test -p appine-android` can verify Android `BLASTBufferQueue`
//! single-producer and pre-rotation invariants directly on Linux hosts.

/// Minimal EGL window-surface lifecycle operations needed to rebind a `GlRenderer` to an
/// `ANativeWindow` on `surfaceChanged` / rotation.
pub(crate) trait EglWindowOps {
    type Surface: Copy + PartialEq;
    type Window: Copy + PartialEq;

    fn release_current(&mut self);
    fn destroy_surface(&mut self, surface: Self::Surface);
    fn create_surface(&mut self, window: Self::Window) -> Option<Self::Surface>;
    fn make_current(&mut self, surface: Self::Surface) -> bool;
    fn set_swap_interval(&mut self, interval: i32);
}

/// Recreates the EGL window surface for `new_window`, always unbinding and destroying the previous
/// surface first.
///
/// Android `SurfaceView` keeps the same `ANativeWindow*` across orientation changes when the
/// activity handles `orientation|screenSize`, while updating `BLASTBufferQueue`'s requested size
/// and `NATIVE_WINDOW_TRANSFORM_HINT`. Skipping recreation when the `ANativeWindow*` matches
/// leaves EGL holding a stale pre-dequeued buffer from the previous orientation (causing aspect
/// distortion, half-screen cropping, or `BLASTBufferQueue` rejecting mismatched-transform buffers).
/// Destroying the old surface before creating the replacement is required because Android's
/// `BufferQueueProducer` permits only one connected EGL producer per `ANativeWindow` at a time.
pub(crate) fn reattach_window_surface<O: EglWindowOps>(
    ops: &mut O,
    current_surface: &mut Option<O::Surface>,
    new_window: O::Window,
) -> bool {
    if let Some(old_surface) = current_surface.take() {
        ops.release_current();
        ops.destroy_surface(old_surface);
    }
    let Some(new_surface) = ops.create_surface(new_window) else {
        return false;
    };
    if !ops.make_current(new_surface) {
        ops.destroy_surface(new_surface);
        return false;
    }
    *current_surface = Some(new_surface);
    ops.set_swap_interval(0);
    true
}
