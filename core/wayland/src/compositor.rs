//! Public Wayland [`Compositor`] facade implementing [`DisplayBackend`] with an off-BKL worker
//! thread.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use appine_kernel::display::{DisplayBackend, DisplayConnection};
use appine_kernel::errno::Errno;

use crate::dmabuf::DmabufPlatform;
use crate::scene::{DisplaySink, OutputConfig, PresentTime, SceneSnapshot, WindowSummary};
use crate::state::data_device::{
    block_sigpipe_on_thread, finish_write_clipboard_pipe, read_guest_clipboard_pipe,
    try_write_clipboard_now,
};
use crate::state::{CompositorEffects, CompositorState};
use crate::transport::{ClientTransport, WorkerWake, lock_unpoisoned};

/// Maximum concurrent detached clipboard pipe helper threads (`appine-clip-tx` / `appine-clip-rx`)
/// to prevent a misbehaving client from spawning unbounded OS threads.
const MAX_CLIPBOARD_THREADS: usize = 16;

struct ThreadSlotGuard(Arc<AtomicUsize>);

impl Drop for ThreadSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_thread_slot(active: &Arc<AtomicUsize>) -> Option<ThreadSlotGuard> {
    active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur < MAX_CLIPBOARD_THREADS).then_some(cur + 1)
        })
        .ok()
        .map(|_| ThreadSlotGuard(Arc::clone(active)))
}

struct CompositorInner {
    state: Mutex<CompositorState>,
    pending_accepts: Mutex<Vec<Arc<ClientTransport>>>,
    next_client_id: AtomicU64,
    guest_clipboard_gen: Arc<AtomicU64>,
    clipboard_threads: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
    worker_tid: AtomicI32,
    worker_wake: Arc<WorkerWake>,
    sink: Arc<dyn DisplaySink>,
}

impl CompositorInner {
    fn deliver_effects(&self, effects: CompositorEffects) {
        for write in effects.clipboard_writes {
            if let Some(rem) = try_write_clipboard_now(&write.write_fd, &write.data)
                && let Some(slot) = try_acquire_thread_slot(&self.clipboard_threads)
            {
                let stopped = Arc::clone(&self.stopped);
                let _ = thread::Builder::new()
                    .name("appine-clip-tx".to_owned())
                    .spawn(move || {
                        let _slot = slot;
                        finish_write_clipboard_pipe(write.write_fd, write.data, rem, stopped);
                    });
            }
        }
        for read in effects.clipboard_reads {
            let Some(slot) = try_acquire_thread_slot(&self.clipboard_threads) else {
                continue;
            };
            let current_gen = Arc::clone(&self.guest_clipboard_gen);
            let stopped = Arc::clone(&self.stopped);
            let sink = Arc::clone(&self.sink);
            let _ = thread::Builder::new()
                .name("appine-clip-rx".to_owned())
                .spawn(move || {
                    let _slot = slot;
                    read_guest_clipboard_pipe(
                        read.read_fd,
                        read.generation,
                        current_gen,
                        stopped,
                        sink,
                    );
                });
        }
        if let Some((windows, active_id)) = effects.windows_changed {
            self.sink.on_windows_changed(windows, active_id);
        }
        if let Some((active, cursor_rect)) = effects.ime_state {
            self.sink.on_ime_state(active, cursor_rect);
        }
        if effects.request_frame {
            self.sink.request_frame();
        } else if effects.request_vsync {
            self.sink.request_vsync();
        }
    }

    fn process_once(&self) {
        let accepted = {
            let mut q = lock_unpoisoned(&self.pending_accepts);
            std::mem::take(&mut *q)
        };
        let effects = {
            let mut state = lock_unpoisoned(&self.state);
            for transport in accepted {
                state.register_client(transport);
            }
            state.poll_clients()
        };
        self.deliver_effects(effects);
    }
}

/// Pure-Rust Wayland compositor implementing [`DisplayBackend`].
///
/// All protocol decoding and state transitions execute on a dedicated `appine-wayland` thread
/// (and host API calls), completely isolated from the kernel BKL.
pub struct Compositor {
    inner: Arc<CompositorInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Compositor {
    /// Creates a compositor with the given virtual output configuration and host [`DisplaySink`],
    /// spawning the off-BKL `appine-wayland` worker thread.
    pub fn new(output: OutputConfig, sink: Arc<dyn DisplaySink>) -> Arc<Self> {
        Self::new_with_dmabuf(output, sink, None)
    }

    /// Like [`Self::new`], and with a `dmabuf` platform also advertises `zwp_linux_dmabuf_v1`
    /// (the host passes one only with the GPU's dma-buf switch on and a GPU renderer).
    pub fn new_with_dmabuf(
        output: OutputConfig,
        sink: Arc<dyn DisplaySink>,
        dmabuf: Option<Arc<dyn DmabufPlatform>>,
    ) -> Arc<Self> {
        let worker_wake = WorkerWake::new();
        let guest_clipboard_gen = Arc::new(AtomicU64::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let inner = Arc::new(CompositorInner {
            state: Mutex::new(CompositorState::new(
                output,
                Arc::clone(&guest_clipboard_gen),
                dmabuf,
            )),
            pending_accepts: Mutex::new(Vec::new()),
            next_client_id: AtomicU64::new(1),
            guest_clipboard_gen,
            clipboard_threads: Arc::new(AtomicUsize::new(0)),
            stopped,
            worker_tid: AtomicI32::new(0),
            worker_wake: Arc::clone(&worker_wake),
            sink,
        });

        let thread_inner = Arc::clone(&inner);
        let handle = thread::Builder::new()
            .name("appine-wayland".to_owned())
            .spawn(move || {
                appine_hal::set_thread_name("appine-wayland");
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    #[cfg(target_os = "android")]
                    unsafe {
                        libc::setpriority(libc::PRIO_PROCESS, 0, -8);
                    }
                    // SAFETY: `SYS_gettid` takes no arguments and returns the calling thread ID.
                    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                    if tid > 0 {
                        thread_inner.worker_tid.store(tid, Ordering::Release);
                    }
                }
                block_sigpipe_on_thread();
                loop {
                    thread_inner.process_once();
                    if !thread_inner.worker_wake.wait() {
                        // Drain any final events queued before shutdown.
                        thread_inner.process_once();
                        break;
                    }
                }
                thread_inner.worker_tid.store(0, Ordering::Release);
            })
            .expect("failed to spawn appine-wayland thread");

        Arc::new(Self {
            inner,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Updates virtual output dimensions and fractional scale, sending updated `wl_output`,
    /// `wp_fractional_scale_v1`, and `xdg_toplevel.configure` events to all clients.
    pub fn set_output(&self, output: OutputConfig) {
        let effects = lock_unpoisoned(&self.inner.state).set_output(output);
        self.inner.deliver_effects(effects);
    }

    /// Updates the virtual output refresh rate in millihertz (ignoring `0` or unchanged values),
    /// emitting `wl_output.mode` + `wl_output.done` to all bound `wl_output` globals.
    pub fn set_output_refresh_mhz(&self, refresh_mhz: u32) {
        lock_unpoisoned(&self.inner.state).set_output_refresh_mhz(refresh_mhz);
    }

    /// Captures an immutable snapshot of all currently visible committed layers in back-to-front
    /// order.
    pub fn snapshot(&self) -> SceneSnapshot {
        lock_unpoisoned(&self.inner.state).snapshot()
    }

    /// Marks every layer in `snapshot` as uploaded: clears pending damage for surfaces whose
    /// generation still matches and emits `wl_buffer.release` for each layer's buffer.
    pub fn release_snapshot_buffers(&self, snapshot: &SceneSnapshot) {
        let mut state = lock_unpoisoned(&self.inner.state);
        for layer in &snapshot.layers {
            state.mark_layer_uploaded(
                layer.surface_uid,
                layer.buffer_generation,
                layer.buffer.release_token(),
            );
        }
    }

    /// Marks one specific layer as uploaded (clears its damage if generation matches and emits
    /// `wl_buffer.release`).
    pub fn mark_layer_uploaded(
        &self,
        surface_uid: u64,
        buffer_generation: u64,
        token: &crate::shm::BufferReleaseToken,
    ) {
        lock_unpoisoned(&self.inner.state).mark_layer_uploaded(
            surface_uid,
            buffer_generation,
            token,
        );
    }

    /// Disconnects the client owning `token` with `WL_SHM_ERROR_INVALID_FD` (called when a
    /// host renderer encounters a truncated unsealed `wl_shm` backing file).
    pub fn report_shm_error(&self, token: &crate::shm::BufferReleaseToken, reason: &str) {
        let effects = lock_unpoisoned(&self.inner.state).report_shm_error(token, reason);
        self.inner.deliver_effects(effects);
    }

    /// Marks all uploaded layers in one state lock acquisition and, when `vsync_ms` is `Some`,
    /// immediately delivers `wl_surface.frame` callbacks to visible mapped surfaces so clients can
    /// start rendering the next frame in parallel with host GPU compositing and swap.
    pub fn finish_frame_upload(
        &self,
        uploaded: &[(u64, u64, crate::shm::BufferReleaseToken)],
        vsync_ms: Option<u32>,
    ) {
        let mut state = lock_unpoisoned(&self.inner.state);
        for (surface_uid, buffer_generation, token) in uploaded {
            state.mark_layer_uploaded(*surface_uid, *buffer_generation, token);
        }
        if let Some(ts) = vsync_ms {
            state.on_vsync(ts);
        }
    }

    /// Delivers `wl_surface.frame` callbacks to currently visible mapped surfaces waiting for the
    /// next VSync.
    pub fn on_vsync(&self, timestamp_ms: u32) {
        lock_unpoisoned(&self.inner.state).on_vsync(timestamp_ms);
    }

    /// Reports the fate of the frame built from a snapshot with [`SceneSnapshot::commit_seq`]
    /// `commit_seq`: `Some(time)` once it is on screen (swapped, or identical to the frame already
    /// shown), `None` when it never reached the screen. Every `wp_presentation_feedback` committed
    /// up to that snapshot is answered: the newest content update of each visible surface with
    /// `presented`, the rest with `discarded`.
    pub fn frame_presented(&self, commit_seq: u64, time: Option<PresentTime>) {
        lock_unpoisoned(&self.inner.state).frame_presented(commit_seq, time);
    }

    /// Tells the compositor whether the host can currently show frames. While it cannot (the
    /// initial state; Android: no attached surface because the display is hidden, in the
    /// background or locked) every queued and newly committed `wp_presentation_feedback` is
    /// `discarded` at once, so clients such as a nested KWin never wait on a frame.
    pub fn set_presenting(&self, presenting: bool) {
        lock_unpoisoned(&self.inner.state).set_presenting(presenting);
    }

    /// Returns whether committed content still waits for `wp_presentation_feedback`; hosts should
    /// then compose a frame (and call [`Self::frame_presented`]) at the next VSync even when no
    /// layer is dirty.
    pub fn presentation_pending(&self) -> bool {
        lock_unpoisoned(&self.inner.state).presentation_pending()
    }

    /// Returns whether any committed surface has queued `wl_surface.frame` callbacks waiting for
    /// the next VSync tick.
    pub fn has_pending_frame_callbacks(&self) -> bool {
        lock_unpoisoned(&self.inner.state).has_pending_frame_callbacks()
    }

    /// Returns the Linux/Android thread ID (`gettid`) of the `appine-wayland` protocol worker
    /// thread, for registering with Android ADPF `PerformanceHintManager`.
    pub fn worker_tid(&self) -> Option<i32> {
        let tid = self.inner.worker_tid.load(Ordering::Acquire);
        (tid > 0).then_some(tid)
    }

    /// Returns the list of currently mapped `xdg_toplevel` windows.
    pub fn windows(&self) -> Vec<WindowSummary> {
        lock_unpoisoned(&self.inner.state).window_summaries().0
    }

    /// Brings the specified window to the front of the focus stack and activates it.
    pub fn activate_window(&self, window_id: u64) {
        let effects = lock_unpoisoned(&self.inner.state).activate_window(window_id);
        self.inner.deliver_effects(effects);
    }

    /// Sends `xdg_toplevel.close` to the specified window.
    pub fn close_window(&self, window_id: u64) {
        lock_unpoisoned(&self.inner.state).close_window(window_id);
    }

    /// Injects pointer movement in logical output coordinates. While a client holds an active
    /// `zwp_locked_pointer_v1` the cursor stays put and the movement only reaches the client as
    /// `zwp_relative_pointer_v1` motion; an active `zwp_confined_pointer_v1` clamps it.
    pub fn pointer_motion(&self, x: f64, y: f64, time_ms: u32) {
        let effects = lock_unpoisoned(&self.inner.state).pointer_motion(x, y, time_ms);
        self.inner.deliver_effects(effects);
    }

    /// Injects relative pointer movement in logical output coordinates (used by virtual touchpad).
    pub fn pointer_motion_delta(&self, dx: f64, dy: f64, time_ms: u32) {
        let effects = lock_unpoisoned(&self.inner.state).pointer_motion_delta(dx, dy, time_ms);
        self.inner.deliver_effects(effects);
    }

    /// Shows or hides the software/client pointer cursor layer (e.g., hidden in Direct Touch mode).
    pub fn set_cursor_visible(&self, visible: bool) {
        let effects = lock_unpoisoned(&self.inner.state).set_cursor_visible(visible);
        self.inner.deliver_effects(effects);
    }

    /// Injects a Linux input button event (e.g., `BTN_LEFT = 0x110`, `BTN_RIGHT = 0x111`).
    pub fn pointer_button(&self, button: u32, pressed: bool, time_ms: u32) {
        let effects = lock_unpoisoned(&self.inner.state).pointer_button(button, pressed, time_ms);
        self.inner.deliver_effects(effects);
    }

    /// Injects a single-axis pointer scroll event (`source`: `wl_pointer::AXIS_SOURCE_*`).
    pub fn pointer_axis(
        &self,
        horizontal: bool,
        value: f64,
        discrete: i32,
        source: u32,
        time_ms: u32,
    ) {
        let effects = lock_unpoisoned(&self.inner.state)
            .pointer_axis(horizontal, value, discrete, source, time_ms);
        self.inner.deliver_effects(effects);
    }

    /// Injects horizontal and/or vertical pointer scroll axes in a single atomic
    /// `wl_pointer.frame` (`source`: `wl_pointer::AXIS_SOURCE_*`).
    pub fn pointer_axis_frame(
        &self,
        dx: f64,
        dy: f64,
        discrete_x: i32,
        discrete_y: i32,
        source: u32,
        time_ms: u32,
    ) {
        let effects = lock_unpoisoned(&self.inner.state)
            .pointer_axis_frame(dx, dy, discrete_x, discrete_y, source, time_ms);
        self.inner.deliver_effects(effects);
    }

    /// Emits `wl_pointer.axis_stop` + `wl_pointer.frame` for the indicated axes on `wl_pointer`
    /// v5+ clients (no-op if no surface has pointer focus).
    pub fn pointer_axis_stop(&self, stop_x: bool, stop_y: bool, source: u32, time_ms: u32) {
        lock_unpoisoned(&self.inner.state).pointer_axis_stop(stop_x, stop_y, source, time_ms);
    }

    /// Injects a Linux evdev keyboard key event (scancode without the XKB +8 offset).
    pub fn key(&self, linux_keycode: u32, pressed: bool, time_ms: u32) {
        lock_unpoisoned(&self.inner.state).key(linux_keycode, pressed, time_ms);
    }

    /// Updates XKB keyboard modifier masks on the focused client.
    pub fn modifiers(&self, depressed: u32, latched: u32, locked: u32, group: u32) {
        lock_unpoisoned(&self.inner.state).modifiers(depressed, latched, locked, group);
    }

    /// Returns whether the focused surface currently has `zwp_text_input_v3` enabled.
    pub fn ime_active(&self) -> bool {
        lock_unpoisoned(&self.inner.state).ime_active()
    }

    /// Delivers `zwp_text_input_v3.preedit_string` + `done` to the focused surface if enabled.
    pub fn ime_preedit(&self, text: Option<&str>, cursor_begin: i32, cursor_end: i32) -> bool {
        lock_unpoisoned(&self.inner.state).ime_preedit(text, cursor_begin, cursor_end)
    }

    /// Delivers `zwp_text_input_v3.commit_string` + `done` to the focused surface if enabled.
    pub fn ime_commit(&self, text: &str) -> bool {
        lock_unpoisoned(&self.inner.state).ime_commit(text)
    }

    /// Delivers `zwp_text_input_v3.delete_surrounding_text` + `done` using raw UTF-8 byte lengths.
    pub fn ime_delete_surrounding(&self, before_bytes: u32, after_bytes: u32) -> bool {
        lock_unpoisoned(&self.inner.state).ime_delete_surrounding(before_bytes, after_bytes)
    }

    /// Commits IME text through `zwp_text_input_v3` when active with no modifier mask, or falls
    /// back to synthesizing `wl_keyboard` events for ASCII characters.
    pub fn ime_commit_or_fallback(&self, text: &str, mods_mask: u32, time_ms: u32) {
        lock_unpoisoned(&self.inner.state).ime_commit_or_fallback(text, mods_mask, time_ms);
    }

    /// Deletes `before_utf16` / `after_utf16` UTF-16 code units via `zwp_text_input_v3` when
    /// surrounding text is known, else synthesizes `KEY_BACKSPACE` / `KEY_DELETE`.
    pub fn ime_delete_surrounding_or_fallback(
        &self,
        before_utf16: u32,
        after_utf16: u32,
        time_ms: u32,
    ) {
        lock_unpoisoned(&self.inner.state).ime_delete_surrounding_or_fallback(
            before_utf16,
            after_utf16,
            time_ms,
        );
    }

    /// Injects a direct multi-touch down event in logical output coordinates.
    pub fn touch_down(&self, id: i32, x: f64, y: f64, time_ms: u32) {
        let effects = lock_unpoisoned(&self.inner.state).touch_down(id, x, y, time_ms);
        self.inner.deliver_effects(effects);
    }

    /// Injects a direct multi-touch motion event in logical output coordinates.
    pub fn touch_motion(&self, id: i32, x: f64, y: f64, time_ms: u32) {
        lock_unpoisoned(&self.inner.state).touch_motion(id, x, y, time_ms);
    }

    /// Injects a direct multi-touch up event.
    pub fn touch_up(&self, id: i32, time_ms: u32) {
        lock_unpoisoned(&self.inner.state).touch_up(id, time_ms);
    }

    /// Ends the current touch frame (`wl_touch.frame`).
    pub fn touch_frame(&self) {
        lock_unpoisoned(&self.inner.state).touch_frame();
    }

    /// Cancels all active direct touch sequences (`wl_touch.cancel`).
    pub fn touch_cancel(&self) {
        lock_unpoisoned(&self.inner.state).touch_cancel();
    }

    /// Updates (`Some`) or clears (`None`) the host (Android) clipboard selection offer.
    pub fn set_host_clipboard(&self, text: Option<String>) {
        lock_unpoisoned(&self.inner.state).set_host_clipboard(text);
    }

    /// Synchronously drains all queued client requests (helpful for deterministic headless tests).
    pub fn flush(&self) {
        self.inner.process_once();
    }

    /// Stops the compositor worker thread and disconnects all clients. Idempotent.
    pub fn stop(&self) {
        self.inner.stopped.store(true, Ordering::Release);
        self.inner.worker_wake.stop();
        if let Some(handle) = lock_unpoisoned(&self.worker).take() {
            let _ = handle.join();
        }
        let leftover = {
            let mut q = lock_unpoisoned(&self.inner.pending_accepts);
            std::mem::take(&mut *q)
        };
        for t in leftover {
            t.close_from_server(false);
        }
        lock_unpoisoned(&self.inner.state).shutdown_all_clients();
    }
}

impl Drop for Compositor {
    fn drop(&mut self) {
        self.stop();
    }
}

impl DisplayBackend for Compositor {
    fn accept(
        &self,
        _peer_uid: u32,
        _peer_gid: u32,
        _peer_pid: i32,
    ) -> Result<Arc<dyn DisplayConnection>, Errno> {
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(Errno::ECONNREFUSED);
        }
        let client_id = self.inner.next_client_id.fetch_add(1, Ordering::Relaxed);
        let transport = ClientTransport::new(client_id, Arc::clone(&self.inner.worker_wake))?;
        {
            let mut pending = lock_unpoisoned(&self.inner.pending_accepts);
            if self.inner.stopped.load(Ordering::Acquire) {
                return Err(Errno::ECONNREFUSED);
            }
            pending.push(Arc::clone(&transport));
        }
        self.inner.worker_wake.notify();
        Ok(transport)
    }

    fn shutdown(&self) {
        self.stop();
    }
}
