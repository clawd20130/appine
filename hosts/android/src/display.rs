//! Android host display backend: wraps [`appine_wayland::Compositor`] with a lazy EGL 1.4 /
//! OpenGL ES 3.0 render thread (`appine-gles`) and coalesced JNI callbacks to `TerminalService`
//! and `DisplayActivity`.
//!
//! Lifecycle invariants:
//! - Starting the kernel with `gui = true` starts only the lightweight `appine-wayland` protocol
//!   worker thread; no EGL display, GLES context, or render thread is created until a `Surface` is
//!   attached via [`AndroidDisplay::attach_surface`].
//! - [`AndroidDisplay::detach_surface`] stops and joins `appine-gles` synchronously before
//!   returning so `EGLSurface` and `ANativeWindow` are always released before Android's
//!   `SurfaceHolder.Callback.surfaceDestroyed` completes, while all Wayland clients and committed
//!   `wl_shm` buffers stay alive for instant redraw on reattach or rotation.
//! - [`DisplayBackend::shutdown`] stops the render thread and shuts down the compositor completely
//!   off the kernel BKL.
//! - `wp_presentation_feedback` is answered after `eglSwapBuffers` of the VSync frame that contains
//!   the committed content (`presented`, host `CLOCK_MONOTONIC`), and `discarded` whenever no surface
//!   is attached (display hidden, in the background or locked).
//! - Guest dma-buf layers exist only with the GPU's dma-buf switch on; [`import`] shows them.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use appine_kernel::display::{DisplayBackend, DisplayConnection};
use appine_kernel::errno::Errno;
use appine_wayland::{
    Compositor, DisplaySink, DmabufPlatform, FRect, OutputConfig, PresentTime, Rect, SceneLayer,
    SceneSnapshot, ShmError, SurfaceBuffer, WindowSummary,
};
use jni::objects::{GlobalRef, JObject, JValue};
use jni::{JNIEnv, JavaVM};

mod import;
mod perf_tids;
mod surface_reattach;
mod vsync_phase;

/// Best-effort display-thread scheduling boost matching Android's `THREAD_PRIORITY_URGENT_DISPLAY`.
fn boost_thread_priority(tid: i32) {
    // SAFETY: `setpriority(PRIO_PROCESS, tid, nice)` targets the calling thread when `tid == 0`
    // or a thread in this process when `tid > 0`; errors (e.g. `RLIMIT_NICE`) are harmless.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, tid.max(0) as libc::id_t, -8);
    }
}

// ---- NDK ANativeWindow, EGL 1.4, and GLES 3.0 FFI ----

#[repr(C)]
struct ANativeWindow {
    _private: [u8; 0],
}

#[link(name = "android")]
unsafe extern "C" {
    fn ANativeWindow_fromSurface(
        env: *mut jni::sys::JNIEnv,
        surface: jni::sys::jobject,
    ) -> *mut ANativeWindow;
    fn ANativeWindow_release(window: *mut ANativeWindow);
}

type EGLDisplay = *mut c_void;
type EGLConfig = *mut c_void;
type EGLContext = *mut c_void;
type EGLSurface = *mut c_void;
type EGLNativeDisplayType = *mut c_void;
type EGLNativeWindowType = *mut c_void;
type EGLint = i32;
type EGLBoolean = u32;

const EGL_FALSE: EGLBoolean = 0;
const EGL_DEFAULT_DISPLAY: EGLNativeDisplayType = ptr::null_mut();
const EGL_NO_DISPLAY: EGLDisplay = ptr::null_mut();
const EGL_NO_CONTEXT: EGLContext = ptr::null_mut();
const EGL_NO_SURFACE: EGLSurface = ptr::null_mut();

const EGL_ALPHA_SIZE: EGLint = 0x3021;
const EGL_BLUE_SIZE: EGLint = 0x3022;
const EGL_GREEN_SIZE: EGLint = 0x3023;
const EGL_RED_SIZE: EGLint = 0x3024;
const EGL_SURFACE_TYPE: EGLint = 0x3033;
const EGL_WINDOW_BIT: EGLint = 0x0004;
const EGL_NONE: EGLint = 0x3038;
const EGL_RENDERABLE_TYPE: EGLint = 0x3040;
const EGL_OPENGL_ES3_BIT: EGLint = 0x0040;
const EGL_HEIGHT: EGLint = 0x3056;
const EGL_WIDTH: EGLint = 0x3057;
const EGL_CONTEXT_CLIENT_VERSION: EGLint = 0x3098;

#[link(name = "EGL")]
unsafe extern "C" {
    fn eglGetDisplay(display_id: EGLNativeDisplayType) -> EGLDisplay;
    fn eglInitialize(dpy: EGLDisplay, major: *mut EGLint, minor: *mut EGLint) -> EGLBoolean;
    fn eglChooseConfig(
        dpy: EGLDisplay,
        attrib_list: *const EGLint,
        configs: *mut EGLConfig,
        config_size: EGLint,
        num_config: *mut EGLint,
    ) -> EGLBoolean;
    fn eglCreateContext(
        dpy: EGLDisplay,
        config: EGLConfig,
        share_context: EGLContext,
        attrib_list: *const EGLint,
    ) -> EGLContext;
    fn eglCreateWindowSurface(
        dpy: EGLDisplay,
        config: EGLConfig,
        win: EGLNativeWindowType,
        attrib_list: *const EGLint,
    ) -> EGLSurface;
    fn eglMakeCurrent(
        dpy: EGLDisplay,
        draw: EGLSurface,
        read: EGLSurface,
        ctx: EGLContext,
    ) -> EGLBoolean;
    fn eglQuerySurface(
        dpy: EGLDisplay,
        surface: EGLSurface,
        attribute: EGLint,
        value: *mut EGLint,
    ) -> EGLBoolean;
    fn eglSwapInterval(dpy: EGLDisplay, interval: EGLint) -> EGLBoolean;
    fn eglSwapBuffers(dpy: EGLDisplay, surface: EGLSurface) -> EGLBoolean;
    fn eglDestroySurface(dpy: EGLDisplay, surface: EGLSurface) -> EGLBoolean;
    fn eglDestroyContext(dpy: EGLDisplay, ctx: EGLContext) -> EGLBoolean;
    fn eglTerminate(dpy: EGLDisplay) -> EGLBoolean;
    fn eglGetError() -> EGLint;
}

type GLenum = u32;
type GLbitfield = u32;
type GLint = i32;
type GLuint = u32;
type GLsizei = i32;
type GLfloat = f32;
type GLboolean = u8;
type GLchar = libc::c_char;
type GLsizeiptr = isize;

const GL_FALSE: GLboolean = 0;
const GL_TRIANGLE_STRIP: GLenum = 0x0005;
const GL_ONE: GLenum = 1;
const GL_ONE_MINUS_SRC_ALPHA: GLenum = 0x0303;
const GL_BLEND: GLenum = 0x0BE2;
const GL_UNPACK_ALIGNMENT: GLenum = 0x0CF5;
const GL_TEXTURE_2D: GLenum = 0x0DE1;
const GL_UNSIGNED_BYTE: GLenum = 0x1401;
const GL_FLOAT: GLenum = 0x1406;
const GL_RGBA: GLenum = 0x1908;
const GL_NEAREST: GLint = 0x2600;
const GL_LINEAR: GLint = 0x2601;
const GL_TEXTURE_MAG_FILTER: GLenum = 0x2800;
const GL_TEXTURE_MIN_FILTER: GLenum = 0x2801;
const GL_TEXTURE_WRAP_S: GLenum = 0x2802;
const GL_TEXTURE_WRAP_T: GLenum = 0x2803;
const GL_COLOR_BUFFER_BIT: GLbitfield = 0x4000;
const GL_COLOR: GLenum = 0x1800;
const GL_RGBA8: GLint = 0x8058;
const GL_CLAMP_TO_EDGE: GLint = 0x812F;
const GL_TEXTURE0: GLenum = 0x84C0;
const GL_ARRAY_BUFFER: GLenum = 0x8892;
const GL_STREAM_DRAW: GLenum = 0x88E0;
const GL_FRAGMENT_SHADER: GLenum = 0x8B30;
const GL_VERTEX_SHADER: GLenum = 0x8B31;
const GL_COMPILE_STATUS: GLenum = 0x8B81;
const GL_LINK_STATUS: GLenum = 0x8B82;
const GL_FRAMEBUFFER: GLenum = 0x8D40;

#[link(name = "GLESv3")]
unsafe extern "C" {
    fn glViewport(x: GLint, y: GLint, width: GLsizei, height: GLsizei);
    fn glClearColor(r: GLfloat, g: GLfloat, b: GLfloat, a: GLfloat);
    fn glClear(mask: GLbitfield);
    fn glInvalidateFramebuffer(
        target: GLenum,
        num_attachments: GLsizei,
        attachments: *const GLenum,
    );
    fn glEnable(cap: GLenum);
    fn glDisable(cap: GLenum);
    fn glBlendFunc(sfactor: GLenum, dfactor: GLenum);
    fn glCreateShader(shader_type: GLenum) -> GLuint;
    fn glShaderSource(
        shader: GLuint,
        count: GLsizei,
        string: *const *const GLchar,
        length: *const GLint,
    );
    fn glCompileShader(shader: GLuint);
    fn glGetShaderiv(shader: GLuint, pname: GLenum, params: *mut GLint);
    fn glGetShaderInfoLog(
        shader: GLuint,
        max_length: GLsizei,
        length: *mut GLsizei,
        info_log: *mut GLchar,
    );
    fn glDeleteShader(shader: GLuint);
    fn glCreateProgram() -> GLuint;
    fn glAttachShader(program: GLuint, shader: GLuint);
    fn glBindAttribLocation(program: GLuint, index: GLuint, name: *const GLchar);
    fn glLinkProgram(program: GLuint);
    fn glGetProgramiv(program: GLuint, pname: GLenum, params: *mut GLint);
    fn glGetProgramInfoLog(
        program: GLuint,
        max_length: GLsizei,
        length: *mut GLsizei,
        info_log: *mut GLchar,
    );
    fn glDeleteProgram(program: GLuint);
    fn glUseProgram(program: GLuint);
    fn glGetUniformLocation(program: GLuint, name: *const GLchar) -> GLint;
    fn glUniform1i(location: GLint, v0: GLint);
    fn glGenTextures(n: GLsizei, textures: *mut GLuint);
    fn glDeleteTextures(n: GLsizei, textures: *const GLuint);
    fn glBindTexture(target: GLenum, texture: GLuint);
    fn glTexParameteri(target: GLenum, pname: GLenum, param: GLint);
    fn glPixelStorei(pname: GLenum, param: GLint);
    fn glTexImage2D(
        target: GLenum,
        level: GLint,
        internalformat: GLint,
        width: GLsizei,
        height: GLsizei,
        border: GLint,
        format: GLenum,
        ty: GLenum,
        pixels: *const c_void,
    );
    fn glTexSubImage2D(
        target: GLenum,
        level: GLint,
        xoffset: GLint,
        yoffset: GLint,
        width: GLsizei,
        height: GLsizei,
        format: GLenum,
        ty: GLenum,
        pixels: *const c_void,
    );
    fn glActiveTexture(texture: GLenum);
    fn glGenVertexArrays(n: GLsizei, arrays: *mut GLuint);
    fn glDeleteVertexArrays(n: GLsizei, arrays: *const GLuint);
    fn glBindVertexArray(array: GLuint);
    fn glGenBuffers(n: GLsizei, buffers: *mut GLuint);
    fn glDeleteBuffers(n: GLsizei, buffers: *const GLuint);
    fn glBindBuffer(target: GLenum, buffer: GLuint);
    fn glBufferData(target: GLenum, size: GLsizeiptr, data: *const c_void, usage: GLenum);
    fn glEnableVertexAttribArray(index: GLuint);
    fn glVertexAttribPointer(
        index: GLuint,
        size: GLint,
        ty: GLenum,
        normalized: GLboolean,
        stride: GLsizei,
        pointer: *const c_void,
    );
    fn glDrawArrays(mode: GLenum, first: GLint, count: GLsizei);
}

// ---- Owned ANativeWindow wrapper ----

struct NativeWindowHandle {
    raw: *mut ANativeWindow,
}

// SAFETY: `ANativeWindow` is refcounted by Android and transferred exclusively to `appine-gles`.
unsafe impl Send for NativeWindowHandle {}

impl NativeWindowHandle {
    fn from_surface(env: &JNIEnv<'_>, surface: &JObject<'_>) -> Option<Self> {
        if surface.is_null() {
            return None;
        }
        // SAFETY: `env` and `surface` are valid JNI pointers on the calling thread.
        let raw = unsafe { ANativeWindow_fromSurface(env.get_raw(), surface.as_raw()) };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }
}

impl Drop for NativeWindowHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` holds one reference acquired by `ANativeWindow_fromSurface`.
            unsafe { ANativeWindow_release(self.raw) };
        }
    }
}

// ---- Adaptive scaling math ----

/// Computes the virtual Wayland [`OutputConfig`] from physical surface pixels, Android display
/// density, and an optional manual scale override (`<= 0.0` selects adaptive Auto scaling).
pub fn compute_output_config(
    width_px: i32,
    height_px: i32,
    density: f32,
    scale_override: f32,
) -> OutputConfig {
    let w = width_px.max(1) as u32;
    let h = height_px.max(1) as u32;
    let scale = if scale_override.is_finite() && scale_override > 0.0 {
        scale_override.clamp(1.0, 4.0)
    } else {
        let min_edge = w.min(h) as f32;
        // Keep the shorter logical edge at least 540 px on high-DPI phones (snapped down to 0.25
        // steps so 1080p phones pick exact integer 2.0x -> 540 px logical width: avoids Firefox's
        // ~500 px minimum-width chrome clipping and keeps non-fractional GTK3/Xwayland clients at
        // crisp 1:1 2x buffers) while tablets follow native display density.
        let max_scale = (min_edge / 540.0).max(1.0);
        let d = if density.is_finite() && density > 0.0 {
            density
        } else {
            1.0
        };
        let raw = d.clamp(1.0, max_scale);
        ((raw * 4.0).floor() / 4.0).max(1.0)
    };
    let scale_120 = (scale * 120.0).round().clamp(120.0, 480.0) as u32;
    OutputConfig::new(w, h, scale_120)
}

// ---- Shared state & DisplaySink bridge ----

fn normalize_refresh_mhz(refresh_mhz: i32) -> Option<u32> {
    (refresh_mhz > 0).then(|| (refresh_mhz as u32).clamp(1_000, 1_000_000))
}

#[derive(Clone, Copy)]
struct SurfaceMetrics {
    width_px: i32,
    height_px: i32,
    density: f32,
    scale_override: f32,
    refresh_mhz: u32,
}

impl SurfaceMetrics {
    fn output_config(self) -> OutputConfig {
        compute_output_config(
            self.width_px,
            self.height_px,
            self.density,
            self.scale_override,
        )
        .with_refresh_mhz(self.refresh_mhz)
    }
}

impl Default for SurfaceMetrics {
    fn default() -> Self {
        Self {
            width_px: 1080,
            height_px: 1920,
            density: 2.0,
            scale_override: 0.0,
            refresh_mhz: OutputConfig::default().refresh_mhz,
        }
    }
}

struct PendingAttach {
    window: NativeWindowHandle,
    width_px: u32,
    height_px: u32,
}

#[derive(Clone, Copy)]
struct PendingVsync {
    timestamp_ms: u32,
    frame_time_ns: i64,
    dispatched_at: Instant,
}

#[derive(Default)]
struct RenderState {
    pending_attach: Option<PendingAttach>,
    pending_vsync: Option<PendingVsync>,
    vsync_phase: vsync_phase::VsyncPhaseTracker,
    vsync_perf: vsync_phase::VsyncPerfTracker,
    dirty: bool,
    pending_activity: bool,
    surface_attached: bool,
    stop: bool,
}

/// What the render thread does beyond the `wl_shm` path, fixed at machine start.
#[derive(Clone, Copy)]
struct RenderOptions {
    /// The GPU's dma-buf switch is on and a GPU renderer exists: import dma-buf layers.
    dmabuf: bool,
    /// Log the frame-path counters: with `dmabuf`, or `debug.appine.display.stats` = 1.
    stats: bool,
}

struct DisplayShared {
    vm: Option<JavaVM>,
    options: RenderOptions,
    listener: Mutex<Option<GlobalRef>>,
    frame_requested: AtomicBool,
    needs_present: AtomicBool,
    imports_retrying: AtomicBool,
    last_work_duration_ns: AtomicI64,
    last_input_ns: AtomicI64,
    gles_tid: AtomicI32,
    boosted_wayland_tid: AtomicI32,
    perf_tracker: Mutex<perf_tids::CpuSampleTracker>,
    metrics: Mutex<SurfaceMetrics>,
    render: Mutex<RenderState>,
    render_cv: Condvar,
}

impl DisplayShared {
    fn with_listener(&self, f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>)) {
        let Some(vm) = &self.vm else {
            return;
        };
        let Some(listener) = lock_unpoisoned(&self.listener).clone() else {
            return;
        };
        let Ok(mut env) = vm.attach_current_thread() else {
            return;
        };
        f(&mut env, listener.as_obj());
    }

    fn call_listener(&self, method: &str, sig: &str, args: &[JValue<'_, '_>]) {
        self.with_listener(|env, listener| {
            if env.call_method(listener, method, sig, args).is_err() {
                let _ = env.exception_clear();
            }
        });
    }

    fn notify_windows_changed(&self, count: usize, active_id: Option<u64>) {
        let active = active_id.map_or(0i64, |id| id as i64);
        self.call_listener(
            "onWindowsChanged",
            "(IJ)V",
            &[JValue::Int(count as i32), JValue::Long(active)],
        );
    }

    fn notify_frame_requested(&self) {
        self.call_listener("onFrameRequested", "()V", &[]);
    }

    fn notify_ime_state(&self, active: bool, cursor_rect: Rect) {
        self.call_listener(
            "onImeState",
            "(ZIIII)V",
            &[
                JValue::Bool(u8::from(active)),
                JValue::Int(cursor_rect.x),
                JValue::Int(cursor_rect.y),
                JValue::Int(cursor_rect.width),
                JValue::Int(cursor_rect.height),
            ],
        );
    }

    fn notify_guest_clipboard(&self, text: &str) {
        self.with_listener(|env, listener| {
            let Ok(jtext) = env.new_string(text) else {
                let _ = env.exception_clear();
                return;
            };
            if env
                .call_method(
                    listener,
                    "onGuestClipboard",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&jtext)],
                )
                .is_err()
            {
                let _ = env.exception_clear();
            }
        });
    }
}

struct AndroidDisplaySink {
    shared: Arc<DisplayShared>,
}

impl AndroidDisplaySink {
    fn schedule_vsync(&self, attached: bool) {
        if attached && !self.shared.frame_requested.swap(true, Ordering::AcqRel) {
            self.shared.notify_frame_requested();
        }
    }
}

impl DisplaySink for AndroidDisplaySink {
    fn request_frame(&self) {
        let attached = {
            let mut st = lock_unpoisoned(&self.shared.render);
            st.dirty = true;
            st.pending_activity = true;
            if st.surface_attached && !st.stop {
                // Wake `appine-gles` immediately so dirty `wl_shm` textures upload before the
                // next Choreographer VSync instead of stalling post-VSync.
                self.shared.render_cv.notify_one();
            }
            st.surface_attached
        };
        self.schedule_vsync(attached);
    }

    fn request_vsync(&self) {
        let attached = {
            let mut st = lock_unpoisoned(&self.shared.render);
            st.pending_activity = true;
            st.surface_attached
        };
        self.schedule_vsync(attached);
    }

    fn on_windows_changed(&self, windows: Vec<WindowSummary>, active_id: Option<u64>) {
        self.shared.notify_windows_changed(windows.len(), active_id);
    }

    fn on_ime_state(&self, active: bool, cursor_rect: Option<Rect>) {
        self.shared
            .notify_ime_state(active, cursor_rect.unwrap_or(Rect::ZERO));
    }

    fn on_guest_clipboard(&self, text: String) {
        self.shared.notify_guest_clipboard(&text);
    }
}

// ---- Public AndroidDisplay facade ----

/// Android host display owner combining the pure-Rust Wayland compositor with a lazy GLES 3.0
/// renderer thread.
pub struct AndroidDisplay {
    compositor: Arc<Compositor>,
    shared: Arc<DisplayShared>,
    render_thread: Mutex<Option<JoinHandle<()>>>,
}

/// Whether the Android system property `name` is "1".
fn property_is_one(name: &CStr) -> bool {
    let mut value = [0 as libc::c_char; libc::PROP_VALUE_MAX as usize];
    // SAFETY: the name is NUL-terminated and value holds PROP_VALUE_MAX bytes.
    let len = unsafe { libc::__system_property_get(name.as_ptr(), value.as_mut_ptr()) };
    len == 1 && value[0] == b'1' as libc::c_char
}

impl AndroidDisplay {
    /// `dmabuf`: the GPU's dma-buf switch is on and the machine has a GPU renderer; then the
    /// compositor offers `zwp_linux_dmabuf_v1` and the renderer imports its buffers.
    pub fn new(env: &JNIEnv<'_>, dmabuf: bool) -> Arc<Self> {
        let vm = env.get_java_vm().ok();
        let options = RenderOptions {
            dmabuf,
            stats: dmabuf || property_is_one(c"debug.appine.display.stats"),
        };
        let shared = Arc::new(DisplayShared {
            vm,
            options,
            listener: Mutex::new(None),
            frame_requested: AtomicBool::new(false),
            needs_present: AtomicBool::new(false),
            imports_retrying: AtomicBool::new(false),
            last_work_duration_ns: AtomicI64::new(0),
            last_input_ns: AtomicI64::new(0),
            gles_tid: AtomicI32::new(0),
            boosted_wayland_tid: AtomicI32::new(0),
            perf_tracker: Mutex::new(perf_tids::CpuSampleTracker::new()),
            metrics: Mutex::new(SurfaceMetrics::default()),
            render: Mutex::new(RenderState::default()),
            render_cv: Condvar::new(),
        });
        let sink: Arc<dyn DisplaySink> = Arc::new(AndroidDisplaySink {
            shared: Arc::clone(&shared),
        });
        let platform = dmabuf.then(|| Arc::new(import::AhbPlatform) as Arc<dyn DmabufPlatform>);
        let compositor = Compositor::new_with_dmabuf(OutputConfig::default(), sink, platform);
        Arc::new(Self {
            compositor,
            shared,
            render_thread: Mutex::new(None),
        })
    }

    /// Registers or clears the Kotlin `DisplayListener` callback (`onWindowsChanged`,
    /// `onFrameRequested`, `onImeState`, `onGuestClipboard`).
    pub fn set_listener(&self, env: &JNIEnv<'_>, listener: &JObject<'_>) {
        let next = if listener.is_null() {
            None
        } else {
            env.new_global_ref(listener).ok()
        };
        *lock_unpoisoned(&self.shared.listener) = next;
    }

    /// Attaches or resizes the Android `Surface`, lazily spawning `appine-gles` on demand and
    /// updating Wayland `wl_output` / `wp_fractional_scale_v1` / `xdg_toplevel.configure`.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_surface(
        &self,
        env: &JNIEnv<'_>,
        surface: &JObject<'_>,
        width_px: i32,
        height_px: i32,
        density: f32,
        scale_override: f32,
        refresh_mhz: i32,
    ) {
        let Some(window) = NativeWindowHandle::from_surface(env, surface) else {
            return;
        };
        let w = width_px.max(1);
        let h = height_px.max(1);
        let cfg = {
            let mut m = lock_unpoisoned(&self.shared.metrics);
            m.width_px = w;
            m.height_px = h;
            m.density = density;
            m.scale_override = scale_override;
            if let Some(mhz) = normalize_refresh_mhz(refresh_mhz) {
                m.refresh_mhz = mhz;
            }
            m.output_config()
        };
        self.compositor.set_output(cfg);
        self.compositor.set_presenting(true);
        self.ensure_wayland_priority();

        let mut thread_slot = lock_unpoisoned(&self.render_thread);
        {
            let mut st = lock_unpoisoned(&self.shared.render);
            st.pending_attach = Some(PendingAttach {
                window,
                width_px: w as u32,
                height_px: h as u32,
            });
            st.dirty = true;
            st.pending_activity = true;
            st.surface_attached = true;
            st.stop = false;
            self.shared.render_cv.notify_one();
        }
        if thread_slot.is_none() {
            let compositor = Arc::clone(&self.compositor);
            let shared = Arc::clone(&self.shared);
            match thread::Builder::new()
                .name("appine-gles".to_owned())
                .spawn(move || render_thread_main(compositor, shared))
            {
                Ok(handle) => *thread_slot = Some(handle),
                Err(e) => {
                    eprintln!("appine-gles: failed to spawn render thread: {e}");
                    let mut st = lock_unpoisoned(&self.shared.render);
                    st.pending_attach = None;
                    st.pending_activity = false;
                    st.surface_attached = false;
                    drop(st);
                    self.compositor.set_presenting(false);
                }
            }
        }
    }

    /// Synchronously detaches the `Surface`, tearing down `EGLSurface` and the EGL context and
    /// joining `appine-gles` before returning to `SurfaceHolder.Callback.surfaceDestroyed`.
    pub fn detach_surface(&self) {
        self.stop_renderer();
    }

    /// Called by Android's `Choreographer.FrameCallback` on each scheduled VSync tick while
    /// `DisplayActivity` is visible and unlocked. Non-blocking.
    pub fn on_vsync(&self, timestamp_ms: i64) {
        let _ = self.on_vsync_inner(timestamp_ms.saturating_mul(1_000_000), false);
    }

    /// Called by Android's `Choreographer` with exact `CLOCK_MONOTONIC` nanosecond `frame_time_ns`.
    /// Returns a packed [`vsync_phase::VsyncTickOutcome`] bitfield.
    pub fn on_vsync_ns(&self, frame_time_ns: i64) -> i64 {
        self.on_vsync_inner(frame_time_ns, true).pack()
    }

    fn on_vsync_inner(
        &self,
        frame_time_ns: i64,
        allow_keepalive: bool,
    ) -> vsync_phase::VsyncTickOutcome {
        let has_wayland_work = allow_keepalive && self.compositor.has_vsync_work();
        let refresh_mhz = lock_unpoisoned(&self.shared.metrics).refresh_mhz;
        let target_ns = vsync_phase::target_period_ns(refresh_mhz);
        let actual_work_ns = if allow_keepalive {
            self.shared.last_work_duration_ns.swap(0, Ordering::AcqRel)
        } else {
            0
        };
        let last_input_ns = self.shared.last_input_ns.load(Ordering::Acquire);

        let mut st = lock_unpoisoned(&self.shared.render);
        if !st.surface_attached || st.stop {
            st.pending_activity = false;
            st.vsync_phase.reset_keepalive();
            st.vsync_perf.reset();
            self.shared.frame_requested.store(false, Ordering::Release);
            return vsync_phase::VsyncTickOutcome::default();
        }
        let had_activity = std::mem::take(&mut st.pending_activity);
        let needs_present = self.shared.needs_present.load(Ordering::Acquire);
        let imports_retrying = self.shared.imports_retrying.load(Ordering::Acquire);
        let outcome = if allow_keepalive {
            let dirty = st.dirty;
            let RenderState {
                vsync_phase,
                vsync_perf,
                ..
            } = &mut *st;
            vsync_perf.on_vsync(
                vsync_phase::VsyncPerfInput {
                    frame_time_ns,
                    target_ns,
                    dirty,
                    had_activity,
                    needs_present,
                    imports_retrying,
                    has_wayland_work,
                    actual_work_ns,
                    last_input_ns,
                },
                vsync_phase,
            )
        } else {
            st.vsync_phase.record_vsync();
            st.vsync_phase.reset_keepalive();
            st.vsync_perf.reset();
            vsync_phase::VsyncTickOutcome::default()
        };
        self.shared
            .frame_requested
            .store(outcome.keep_armed, Ordering::Release);
        st.pending_vsync = Some(PendingVsync {
            timestamp_ms: ((frame_time_ns.max(0) as u64) / 1_000_000) as u32,
            frame_time_ns,
            dispatched_at: Instant::now(),
        });
        self.shared.render_cv.notify_one();
        outcome
    }

    fn ensure_wayland_priority(&self) {
        if let Some(wl) = self.compositor.worker_tid()
            && self.shared.boosted_wayland_tid.swap(wl, Ordering::AcqRel) != wl
        {
            boost_thread_priority(wl);
        }
    }

    /// Returns prioritized Linux thread IDs (`appine-gles`, `appine-wayland`, and active `:venus`
    /// rings when `venus_pid > 0`) for Android ADPF `PerformanceHintManager.Session` registration.
    pub fn perf_thread_ids(&self, venus_pid: i32) -> Vec<i32> {
        self.ensure_wayland_priority();
        let gles = self.shared.gles_tid.load(Ordering::Acquire);
        let wl = self.compositor.worker_tid();
        let mut tracker = lock_unpoisoned(&self.shared.perf_tracker);
        perf_tids::collect_live_perf_tids(gles, wl, venus_pid, &mut tracker)
    }

    fn record_input_activity(&self) {
        self.shared
            .last_input_ns
            .store(PresentTime::now().as_nanos(), Ordering::Release);
    }

    /// Updates manual scale override (`<= 0.0` = Auto) and reconfigures output & toplevels.
    pub fn set_scale(&self, scale_override: f32) {
        let cfg = {
            let mut m = lock_unpoisoned(&self.shared.metrics);
            m.scale_override = scale_override;
            m.output_config()
        };
        self.compositor.set_output(cfg);
    }

    /// Updates the reported display refresh rate in millihertz (ignoring `<= 0`) and notifies
    /// connected Wayland clients via `wl_output.mode` + `wl_output.done`.
    pub fn set_refresh_rate(&self, refresh_mhz: i32) {
        let Some(mhz) = normalize_refresh_mhz(refresh_mhz) else {
            return;
        };
        lock_unpoisoned(&self.shared.metrics).refresh_mhz = mhz;
        self.compositor.set_output_refresh_mhz(mhz);
    }

    pub fn windows(&self) -> Vec<WindowSummary> {
        self.compositor.windows()
    }

    pub fn activate_window(&self, window_id: u64) {
        self.compositor.activate_window(window_id);
    }

    pub fn close_window(&self, window_id: u64) {
        self.compositor.close_window(window_id);
    }

    fn px_to_logical(&self, x_px: f32, y_px: f32) -> (f64, f64) {
        let cfg = lock_unpoisoned(&self.shared.metrics).output_config();
        let sx = cfg.logical_width() as f64 / cfg.physical_width.max(1) as f64;
        let sy = cfg.logical_height() as f64 / cfg.physical_height.max(1) as f64;
        (f64::from(x_px) * sx, f64::from(y_px) * sy)
    }

    pub fn pointer_motion(&self, x_px: f32, y_px: f32, time_ms: i32) {
        self.record_input_activity();
        let (lx, ly) = self.px_to_logical(x_px, y_px);
        self.compositor.pointer_motion(lx, ly, time_ms as u32);
    }

    pub fn pointer_delta(&self, dx_px: f32, dy_px: f32, time_ms: i32) {
        self.record_input_activity();
        let (ldx, ldy) = self.px_to_logical(dx_px, dy_px);
        self.compositor
            .pointer_motion_delta(ldx, ldy, time_ms as u32);
    }

    pub fn pointer_button(&self, button: i32, pressed: bool, time_ms: i32) {
        self.record_input_activity();
        self.compositor
            .pointer_button(button as u32, pressed, time_ms as u32);
    }

    pub fn pointer_axis(
        &self,
        dx: f32,
        dy: f32,
        discrete_x: i32,
        discrete_y: i32,
        source: i32,
        time_ms: i32,
    ) {
        self.record_input_activity();
        self.compositor.pointer_axis_frame(
            f64::from(dx),
            f64::from(dy),
            discrete_x,
            discrete_y,
            source as u32,
            time_ms as u32,
        );
    }

    pub fn pointer_axis_stop(&self, stop_x: bool, stop_y: bool, source: i32, time_ms: i32) {
        self.compositor
            .pointer_axis_stop(stop_x, stop_y, source as u32, time_ms as u32);
    }

    pub fn set_cursor_visible(&self, visible: bool) {
        self.compositor.set_cursor_visible(visible);
    }

    pub fn touch(&self, action: i32, id: i32, x_px: f32, y_px: f32, time_ms: i32) {
        if matches!(action, 0..=2) {
            self.record_input_activity();
        }
        match action {
            0 => {
                let (lx, ly) = self.px_to_logical(x_px, y_px);
                self.compositor.touch_down(id, lx, ly, time_ms as u32);
            }
            1 => {
                let (lx, ly) = self.px_to_logical(x_px, y_px);
                self.compositor.touch_motion(id, lx, ly, time_ms as u32);
            }
            2 => self.compositor.touch_up(id, time_ms as u32),
            3 => self.compositor.touch_frame(),
            4 => self.compositor.touch_cancel(),
            _ => {}
        }
    }

    pub fn key(
        &self,
        linux_keycode: i32,
        pressed: bool,
        mods_mask: i32,
        locked_mask: i32,
        time_ms: i32,
    ) {
        self.record_input_activity();
        self.compositor
            .modifiers(mods_mask as u32, 0, locked_mask as u32, 0);
        if linux_keycode > 0 {
            self.compositor
                .key(linux_keycode as u32, pressed, time_ms as u32);
        }
    }

    pub fn ime_preedit(&self, text: Option<&str>, cursor_begin_bytes: i32, cursor_end_bytes: i32) {
        self.compositor
            .ime_preedit(text, cursor_begin_bytes, cursor_end_bytes);
    }

    pub fn ime_commit(&self, text: &str, mods_mask: i32, time_ms: i32) {
        self.compositor
            .ime_commit_or_fallback(text, mods_mask as u32, time_ms as u32);
    }

    pub fn ime_delete_surrounding(&self, before_utf16: i32, after_utf16: i32, time_ms: i32) {
        self.compositor.ime_delete_surrounding_or_fallback(
            before_utf16.max(0) as u32,
            after_utf16.max(0) as u32,
            time_ms as u32,
        );
    }

    pub fn set_clipboard(&self, text: Option<String>) {
        self.compositor.set_host_clipboard(text);
    }

    pub fn stop_renderer(&self) {
        let handle = {
            let mut thread_slot = lock_unpoisoned(&self.render_thread);
            {
                let mut st = lock_unpoisoned(&self.shared.render);
                st.surface_attached = false;
                st.stop = true;
                st.pending_vsync = None;
                st.pending_activity = false;
                st.vsync_phase.reset_keepalive();
                st.vsync_perf.reset();
                st.pending_attach = None;
                self.shared.render_cv.notify_all();
            }
            thread_slot.take()
        };
        self.shared.frame_requested.store(false, Ordering::Release);
        if let Some(h) = handle {
            let _ = h.join();
        }
        self.shared.needs_present.store(false, Ordering::Release);
        self.shared.imports_retrying.store(false, Ordering::Release);
        self.shared
            .last_work_duration_ns
            .store(0, Ordering::Release);
        self.shared.last_input_ns.store(0, Ordering::Release);
        // Nothing reaches the screen until the next attach.
        self.compositor.set_presenting(false);
    }
}

impl DisplayBackend for AndroidDisplay {
    fn accept(
        &self,
        peer_uid: u32,
        peer_gid: u32,
        peer_pid: i32,
    ) -> Result<Arc<dyn DisplayConnection>, Errno> {
        self.compositor.accept(peer_uid, peer_gid, peer_pid)
    }

    fn shutdown(&self) {
        // Stop compositor first so no new frames arrive, drop listener ref, then join GLES thread
        // before releasing any backing fds.
        self.compositor.shutdown();
        *lock_unpoisoned(&self.shared.listener) = None;
        self.stop_renderer();
    }
}

// ---- Lazy EGL 1.4 / GLES 3.0 render thread ----

struct SurfaceTex {
    /// Up to two GL texture objects for ping-ponging large/full-surface uploads without stalling
    /// on the texture still referenced by the previous `eglSwapBuffers`. Slot 1 is created lazily
    /// on the first large/full re-upload of an active surface; a non-zero slot ID is always
    /// allocated at `(width, height)`.
    slots: [GLuint; 2],
    active: usize,
    last_drawn_slot: Option<usize>,
    width: i32,
    height: i32,
    generation: u64,
    content_serial: u64,
}

impl SurfaceTex {
    fn active_tex_id(&self) -> GLuint {
        self.slots[self.active]
    }

    unsafe fn delete_all(&self) {
        for &id in &self.slots {
            if id != 0 {
                unsafe { glDeleteTextures(1, &id) };
            }
        }
    }
}

#[derive(PartialEq, Eq)]
struct PresentedLayer {
    surface_uid: u64,
    tex_id: GLuint,
    tex_w: i32,
    tex_h: i32,
    content_serial: u64,
    dst_rect: Rect,
    src_rect_bits: Option<[u64; 4]>,
    opaque: bool,
}

#[derive(PartialEq, Eq)]
struct PresentedScene {
    vp_w: i32,
    vp_h: i32,
    out_w: i32,
    out_h: i32,
    layers: Vec<PresentedLayer>,
    fallback_cursor: Option<(i32, i32)>,
}

struct GlRenderer {
    display: EGLDisplay,
    config: EGLConfig,
    context: EGLContext,
    surface: EGLSurface,
    window: Option<NativeWindowHandle>,
    viewport_w: i32,
    viewport_h: i32,
    program: GLuint,
    u_opaque: GLint,
    vao: GLuint,
    vbo: GLuint,
    textures: HashMap<u64, SurfaceTex>,
    cursor_tex: GLuint,
    scratch: Vec<u8>,
    needs_present: bool,
    last_presented: Option<PresentedScene>,
    /// Only with [`RenderOptions::dmabuf`].
    import: Option<import::DmabufImport>,
    /// Only with [`RenderOptions::stats`].
    stats: Option<import::FrameStats>,
}

const VERTEX_SHADER_SRC: &str = "#version 300 es\n\
layout(location = 0) in vec2 a_pos;\n\
layout(location = 1) in vec2 a_uv;\n\
out vec2 v_uv;\n\
void main() {\n\
    gl_Position = vec4(a_pos, 0.0, 1.0);\n\
    v_uv = a_uv;\n\
}\n\0";

// Wayland wl_shm ARGB8888/XRGB8888 buffers are little-endian [B, G, R, A/X].
// Uploading raw bytes as GL_RGBA8 and swizzling (.b, .g, .r) in the shader avoids CPU byte swaps.
const FRAGMENT_SHADER_SRC: &str = "#version 300 es\n\
precision mediump float;\n\
uniform sampler2D u_tex;\n\
uniform int u_opaque;\n\
in vec2 v_uv;\n\
out vec4 fragColor;\n\
void main() {\n\
    vec4 c = texture(u_tex, v_uv);\n\
    fragColor = vec4(c.b, c.g, c.r, u_opaque != 0 ? 1.0 : c.a);\n\
}\n\0";

impl GlRenderer {
    fn create(attach: PendingAttach, options: RenderOptions) -> Option<Self> {
        unsafe {
            let display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
            if display == EGL_NO_DISPLAY {
                eprintln!("appine-gles: eglGetDisplay failed");
                return None;
            }
            let mut major = 0;
            let mut minor = 0;
            if eglInitialize(display, &mut major, &mut minor) == EGL_FALSE {
                eprintln!("appine-gles: eglInitialize failed: 0x{:x}", eglGetError());
                return None;
            }

            let config_attribs = [
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES3_BIT,
                EGL_SURFACE_TYPE,
                EGL_WINDOW_BIT,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_NONE,
            ];
            let mut config: EGLConfig = ptr::null_mut();
            let mut num_configs = 0;
            if eglChooseConfig(
                display,
                config_attribs.as_ptr(),
                &mut config,
                1,
                &mut num_configs,
            ) == EGL_FALSE
                || num_configs < 1
            {
                eprintln!("appine-gles: eglChooseConfig failed: 0x{:x}", eglGetError());
                eglTerminate(display);
                return None;
            }

            let ctx_attribs = [EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE];
            let context = eglCreateContext(display, config, EGL_NO_CONTEXT, ctx_attribs.as_ptr());
            if context == EGL_NO_CONTEXT {
                eprintln!(
                    "appine-gles: eglCreateContext failed: 0x{:x}",
                    eglGetError()
                );
                eglTerminate(display);
                return None;
            }

            let surface = eglCreateWindowSurface(
                display,
                config,
                attach.window.raw as EGLNativeWindowType,
                ptr::null(),
            );
            if surface == EGL_NO_SURFACE {
                eprintln!(
                    "appine-gles: eglCreateWindowSurface failed: 0x{:x}",
                    eglGetError()
                );
                destroy_egl(display, context, EGL_NO_SURFACE);
                return None;
            }

            if eglMakeCurrent(display, surface, surface, context) == EGL_FALSE {
                eprintln!("appine-gles: eglMakeCurrent failed: 0x{:x}", eglGetError());
                destroy_egl(display, context, surface);
                return None;
            }
            // Choreographer already paces draws to VSync; interval 0 avoids double-VSync stalls
            // inside eglSwapBuffers while SurfaceFlinger still composites atomically on VSync.
            eglSwapInterval(display, 0);
            // All RGBA8 texture uploads are 4-byte aligned and tightly packed (default
            // GL_UNPACK_ROW_LENGTH / SKIP_PIXELS / SKIP_ROWS remain 0 for the context lifetime).
            glPixelStorei(GL_UNPACK_ALIGNMENT, 4);

            let Some((program, u_opaque)) = build_shader_program() else {
                destroy_egl(display, context, surface);
                return None;
            };

            let mut vao = 0;
            let mut vbo = 0;
            glGenVertexArrays(1, &mut vao);
            glGenBuffers(1, &mut vbo);
            glBindVertexArray(vao);
            glBindBuffer(GL_ARRAY_BUFFER, vbo);
            glBufferData(
                GL_ARRAY_BUFFER,
                (16 * size_of::<f32>()) as GLsizeiptr,
                ptr::null(),
                GL_STREAM_DRAW,
            );
            let stride = (4 * size_of::<f32>()) as GLsizei;
            glEnableVertexAttribArray(0);
            glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, stride, ptr::null());
            glEnableVertexAttribArray(1);
            glVertexAttribPointer(
                1,
                2,
                GL_FLOAT,
                GL_FALSE,
                stride,
                (2 * size_of::<f32>()) as *const c_void,
            );
            glBindVertexArray(0);

            let cursor_tex = create_fallback_cursor_texture();
            let import = options.dmabuf.then(|| import::DmabufImport::new(display));

            Some(Self {
                display,
                config,
                context,
                surface,
                window: Some(attach.window),
                viewport_w: attach.width_px as i32,
                viewport_h: attach.height_px as i32,
                program,
                u_opaque,
                vao,
                vbo,
                textures: HashMap::new(),
                cursor_tex,
                scratch: Vec::new(),
                needs_present: true,
                last_presented: None,
                import,
                stats: options.stats.then(import::FrameStats::new),
            })
        }
    }

    pub(super) fn has_current_context(&self) -> bool {
        self.surface != EGL_NO_SURFACE
    }

    fn update_window(&mut self, attach: PendingAttach) -> bool {
        self.viewport_w = attach.width_px as i32;
        self.viewport_h = attach.height_px as i32;
        self.last_presented = None;
        self.needs_present = true;

        let mut ops = EglWindow {
            display: self.display,
            config: self.config,
            context: self.context,
        };
        let mut current = self.has_current_context().then_some(self.surface);
        let ok = surface_reattach::reattach_window_surface(
            &mut ops,
            &mut current,
            attach.window.raw as EGLNativeWindowType,
        );
        self.surface = current.unwrap_or(EGL_NO_SURFACE);
        if !ok {
            return false;
        }
        // Release the previous ANativeWindow only after its EGLSurface has been destroyed.
        self.window = Some(attach.window);
        for tex in self.textures.values_mut() {
            tex.last_drawn_slot = None;
        }
        true
    }

    fn upload_snapshot(
        &mut self,
        compositor: &Compositor,
        snapshot: &SceneSnapshot,
        vsync_ms: Option<u32>,
    ) {
        let mut live_uids = HashSet::with_capacity(snapshot.layers.len());
        let mut uploaded: Vec<(u64, u64, appine_wayland::BufferReleaseToken)> =
            Vec::with_capacity(snapshot.layers.len());
        // dma-buf layers copied on the GPU in this pass, released once a fence signals.
        let mut copied = Vec::new();
        if self.import.is_some() {
            self.begin_import_pass();
            uploaded.extend(self.poll_inflight());
        }

        // 1. Upload dirty wl_shm rectangles into per-surface GL textures.
        for layer in &snapshot.layers {
            live_uids.insert(layer.surface_uid);
            if let SurfaceBuffer::DmaBuf(buf) = &layer.buffer {
                self.upload_dmabuf_layer(layer, buf, &mut uploaded, &mut copied);
                continue;
            }
            match self.upload_layer(layer) {
                Ok(did_upload) => {
                    if did_upload || !layer.buffer.release_token().is_released() {
                        uploaded.push((
                            layer.surface_uid,
                            layer.buffer_generation,
                            layer.buffer.release_token().clone(),
                        ));
                    }
                }
                Err(err) => {
                    eprintln!(
                        "appine-gles: wl_shm upload error for surface {}: {err}",
                        layer.surface_uid
                    );
                    compositor.report_shm_error(
                        layer.buffer.release_token(),
                        &format!("wl_shm upload failed: {err}"),
                    );
                }
            }
        }

        if !copied.is_empty() {
            self.fence_copies(copied, &mut uploaded);
        }

        // Release uploaded wl_shm buffers and (when presenting on VSync) fire visible
        // wl_surface.frame callbacks before glDrawArrays/eglSwapBuffers so guest software
        // rendering overlaps host GPU compositing and swap.
        if !uploaded.is_empty() || vsync_ms.is_some() {
            compositor.finish_frame_upload(&uploaded, vsync_ms);
        }

        // Prune textures belonging to unmapped/destroyed surfaces.
        self.textures.retain(|uid, tex| {
            if live_uids.contains(uid) {
                true
            } else {
                unsafe { tex.delete_all() };
                false
            }
        });
        if self.import.is_some() {
            self.prune_imports(&live_uids);
        }
    }

    fn prepare_snapshot(&mut self, compositor: &Compositor, snapshot: &SceneSnapshot) {
        self.upload_snapshot(compositor, snapshot, None);
        self.needs_present = true;
    }

    fn query_surface_size(&self) -> (i32, i32) {
        let mut egl_w = 0;
        let mut egl_h = 0;
        unsafe {
            eglQuerySurface(self.display, self.surface, EGL_WIDTH, &mut egl_w);
            eglQuerySurface(self.display, self.surface, EGL_HEIGHT, &mut egl_h);
        }
        (
            if egl_w > 0 {
                egl_w
            } else {
                self.viewport_w.max(1)
            },
            if egl_h > 0 {
                egl_h
            } else {
                self.viewport_h.max(1)
            },
        )
    }

    fn build_presented_scene(
        &self,
        snapshot: &SceneSnapshot,
        plan: &appine_wayland::DrawPlan,
        vp_w: i32,
        vp_h: i32,
        fallback_cursor: Option<(i32, i32)>,
    ) -> PresentedScene {
        let mut layers = Vec::with_capacity(plan.layer_indices.len());
        for &idx in &plan.layer_indices {
            let layer = &snapshot.layers[idx];
            let tex = &self.textures[&layer.surface_uid];
            layers.push(PresentedLayer {
                surface_uid: layer.surface_uid,
                tex_id: tex.active_tex_id(),
                tex_w: tex.width,
                tex_h: tex.height,
                content_serial: tex.content_serial,
                dst_rect: layer.dst_rect,
                src_rect_bits: layer.src_rect.map(|sr| {
                    [
                        sr.x.to_bits(),
                        sr.y.to_bits(),
                        sr.width.to_bits(),
                        sr.height.to_bits(),
                    ]
                }),
                opaque: layer.opaque,
            });
        }
        PresentedScene {
            vp_w,
            vp_h,
            out_w: snapshot.output.logical_width().max(1),
            out_h: snapshot.output.logical_height().max(1),
            layers,
            fallback_cursor,
        }
    }

    /// Uploads, composites and swaps `snapshot`; returns whether its content is on screen
    /// afterwards (swapped, or identical to the last presented frame).
    fn render_snapshot(
        &mut self,
        compositor: &Compositor,
        snapshot: &SceneSnapshot,
        vsync_ms: Option<u32>,
        force_present: bool,
    ) -> bool {
        self.upload_snapshot(compositor, snapshot, vsync_ms);
        self.needs_present = false;

        // 2. Query physical EGLSurface size and compute the occlusion-culled draw plan.
        let (vp_w, vp_h) = self.query_surface_size();
        let plan = snapshot.draw_plan_with(|l| self.textures.contains_key(&l.surface_uid));
        let fallback_cursor = if !snapshot.has_client_cursor && !snapshot.layers.is_empty() {
            snapshot
                .cursor_pos
                .map(|(cx, cy)| (cx.round() as i32, cy.round() as i32))
        } else {
            None
        };
        let scene = self.build_presented_scene(snapshot, &plan, vp_w, vp_h, fallback_cursor);

        // Skip redundant GL draw and eglSwapBuffers when nothing visible changed since the last
        // presented frame (unless a surface attach/reattach requires an immediate present).
        if !force_present && self.last_presented.as_ref() == Some(&scene) {
            return true;
        }

        let out_w = scene.out_w as f32;
        let out_h = scene.out_h as f32;

        unsafe {
            glViewport(0, 0, vp_w, vp_h);
            if plan.opaque_fullscreen {
                let attachment = GL_COLOR;
                glInvalidateFramebuffer(GL_FRAMEBUFFER, 1, &attachment);
            } else {
                glClearColor(0.0, 0.0, 0.0, 1.0);
                glClear(GL_COLOR_BUFFER_BIT);
            }
            glUseProgram(self.program);
            glActiveTexture(GL_TEXTURE0);
            glBindVertexArray(self.vao);

            for &idx in &plan.layer_indices {
                let layer = &snapshot.layers[idx];
                let Some(tex) = self.textures.get_mut(&layer.surface_uid) else {
                    continue;
                };
                let tex_id = tex.active_tex_id();
                let tex_w = tex.width;
                let tex_h = tex.height;
                tex.last_drawn_slot = Some(tex.active);
                self.draw_textured_quad(
                    tex_id,
                    tex_w,
                    tex_h,
                    layer.dst_rect,
                    layer.src_rect,
                    out_w,
                    out_h,
                    vp_w,
                    vp_h,
                    layer.opaque,
                );
            }

            if let Some((cx, cy)) = fallback_cursor {
                let cursor_rect = Rect::new(cx, cy, 16, 16);
                self.draw_textured_quad(
                    self.cursor_tex,
                    16,
                    16,
                    cursor_rect,
                    None,
                    out_w,
                    out_h,
                    vp_w,
                    vp_h,
                    false,
                );
            }

            glBindVertexArray(0);
            glBindTexture(GL_TEXTURE_2D, 0);

            if eglSwapBuffers(self.display, self.surface) == EGL_FALSE {
                eprintln!("appine-gles: eglSwapBuffers failed: 0x{:x}", eglGetError());
                self.last_presented = None;
                false
            } else {
                self.last_presented = Some(scene);
                if let Some(stats) = &mut self.stats {
                    stats.presented();
                }
                true
            }
        }
    }

    fn commit_surface_tex(
        &mut self,
        layer: &SceneLayer,
        size_changed: bool,
        slot: usize,
        tex_id: GLuint,
    ) {
        let uid = layer.surface_uid;
        if size_changed {
            let prev_serial = if let Some(old) = self.textures.remove(&uid) {
                unsafe { old.delete_all() };
                old.content_serial
            } else {
                0
            };
            self.textures.insert(
                uid,
                SurfaceTex {
                    slots: [tex_id, 0],
                    active: 0,
                    last_drawn_slot: None,
                    width: layer.buffer.width(),
                    height: layer.buffer.height(),
                    generation: layer.buffer_generation,
                    content_serial: prev_serial.wrapping_add(1),
                },
            );
        } else if let Some(tex) = self.textures.get_mut(&uid) {
            tex.slots[slot] = tex_id;
            tex.active = slot;
            tex.generation = layer.buffer_generation;
            tex.content_serial = tex.content_serial.wrapping_add(1);
        }
    }

    fn upload_layer(&mut self, layer: &SceneLayer) -> Result<bool, ShmError> {
        // Guest dma-bufs are dispatched to `upload_dmabuf_layer` in `upload_snapshot`.
        debug_assert!(layer.buffer.as_dmabuf().is_none());
        let buf_w = layer.buffer.width();
        let buf_h = layer.buffer.height();

        let size_changed = match self.textures.get(&layer.surface_uid) {
            Some(existing) => existing.width != buf_w || existing.height != buf_h,
            None => true,
        };

        let (target_slot, upload_rects, existing_tex_id) = if size_changed {
            (0usize, vec![Rect::new(0, 0, buf_w, buf_h)], None)
        } else {
            let existing = &self.textures[&layer.surface_uid];
            if existing.generation == layer.buffer_generation && layer.damage_buffer.is_empty() {
                return Ok(false);
            }
            let rects = layer.upload_damage_rects();
            let rects = if rects.is_empty() {
                if existing.generation != layer.buffer_generation {
                    vec![Rect::new(0, 0, buf_w, buf_h)]
                } else {
                    return Ok(false);
                }
            } else {
                rects
            };

            let buf_area = (buf_w.max(0) as u64).saturating_mul(buf_h.max(0) as u64);
            let damage_area: u64 = rects.iter().map(|r| r.area()).sum();
            let is_large_update = damage_area.saturating_mul(4) >= buf_area.saturating_mul(3);

            // Ping-pong to the inactive texture slot on large/full updates when the active slot
            // was sampled by the previous eglSwapBuffers so the GLES driver does not stall
            // waiting for the previous frame to finish reading the texture.
            let (slot, rects) =
                if is_large_update && existing.last_drawn_slot == Some(existing.active) {
                    (1 - existing.active, vec![Rect::new(0, 0, buf_w, buf_h)])
                } else {
                    (existing.active, rects)
                };
            let id = (existing.slots[slot] != 0).then_some(existing.slots[slot]);
            (slot, rects, id)
        };

        let (tex_id, needs_alloc) = match existing_tex_id {
            Some(id) => (id, false),
            None => (unsafe { create_surface_texture() }, true),
        };
        let cleanup_new_tex = || {
            if needs_alloc {
                unsafe { glDeleteTextures(1, &tex_id) };
            }
        };

        // Upload directly from the safely mapped pool (host F_SEAL_SHRINK or kernel ShmGuard)
        // when available; otherwise fall back to SIGBUS-proof pread into `self.scratch` (buffers
        // that are not `wl_shm`, such as single-pixel buffers, always take this path).
        let mut uploaded_mapped = false;
        let scratch = &mut self.scratch;
        if let Some(shm) = layer.buffer.as_shm()
            && let Some(res) = shm.try_with_mapped_bytes(|bytes| unsafe {
                upload_rgba_rects_mapped(
                    tex_id,
                    buf_w,
                    buf_h,
                    shm.stride(),
                    &upload_rects,
                    needs_alloc,
                    bytes,
                    scratch,
                );
            })
        {
            match res {
                Ok(()) => uploaded_mapped = true,
                Err(err) => {
                    cleanup_new_tex();
                    return Err(err);
                }
            }
        }

        if !uploaded_mapped {
            for (idx, &rect) in upload_rects.iter().enumerate() {
                if let Err(err) = layer.buffer.read_rect_bgra(rect, &mut self.scratch) {
                    cleanup_new_tex();
                    return Err(err);
                }
                unsafe {
                    glBindTexture(GL_TEXTURE_2D, tex_id);
                    upload_tex_rgba(
                        buf_w,
                        buf_h,
                        rect,
                        needs_alloc && idx == 0,
                        self.scratch.as_ptr().cast(),
                    );
                }
            }
        }

        self.commit_surface_tex(layer, size_changed, target_slot, tex_id);
        if let Some(stats) = &mut self.stats {
            let frame = stats.frame();
            frame.copy_layers += 1;
            frame.upload_bytes += if needs_alloc {
                (buf_w as u64) * (buf_h as u64) * 4
            } else {
                upload_rects.iter().map(|r| r.area() * 4).sum()
            };
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_textured_quad(
        &self,
        tex_id: GLuint,
        tex_w: i32,
        tex_h: i32,
        dst: Rect,
        src_rect: Option<FRect>,
        out_w: f32,
        out_h: f32,
        vp_w: i32,
        vp_h: i32,
        opaque: bool,
    ) {
        let x0 = (dst.x as f32 / out_w) * 2.0 - 1.0;
        let x1 = (dst.right() as f32 / out_w) * 2.0 - 1.0;
        let y0 = 1.0 - (dst.y as f32 / out_h) * 2.0;
        let y1 = 1.0 - (dst.bottom() as f32 / out_h) * 2.0;

        let (u0, v0, u1, v1, src_w, src_h) = if let Some(sr) = src_rect {
            (
                (sr.x / tex_w as f64) as f32,
                (sr.y / tex_h as f64) as f32,
                ((sr.x + sr.width) / tex_w as f64) as f32,
                ((sr.y + sr.height) / tex_h as f64) as f32,
                sr.width as f32,
                sr.height as f32,
            )
        } else {
            (0.0, 0.0, 1.0, 1.0, tex_w as f32, tex_h as f32)
        };

        // Pick NEAREST when destination physical pixels match source buffer pixels 1:1.
        let dst_px_w = (dst.width as f32 / out_w) * vp_w as f32;
        let dst_px_h = (dst.height as f32 / out_h) * vp_h as f32;
        let filter = if (dst_px_w - src_w).abs() < 0.5 && (dst_px_h - src_h).abs() < 0.5 {
            GL_NEAREST
        } else {
            GL_LINEAR
        };

        let verts: [f32; 16] = [
            x0, y0, u0, v0, // top-left
            x0, y1, u0, v1, // bottom-left
            x1, y0, u1, v0, // top-right
            x1, y1, u1, v1, // bottom-right
        ];

        unsafe {
            glBindTexture(GL_TEXTURE_2D, tex_id);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, filter);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, filter);
            if opaque {
                glDisable(GL_BLEND);
                glUniform1i(self.u_opaque, 1);
            } else {
                glEnable(GL_BLEND);
                glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
                glUniform1i(self.u_opaque, 0);
            }
            glBindBuffer(GL_ARRAY_BUFFER, self.vbo);
            glBufferData(
                GL_ARRAY_BUFFER,
                size_of_val(&verts) as GLsizeiptr,
                verts.as_ptr().cast(),
                GL_STREAM_DRAW,
            );
            glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        }
    }
}

impl Drop for GlRenderer {
    fn drop(&mut self) {
        let has_current = self.has_current_context();
        unsafe {
            if let Some(mut import) = self.import.take() {
                import.destroy(self.display, has_current);
            }
            if has_current {
                for tex in self.textures.values() {
                    tex.delete_all();
                }
                if self.cursor_tex != 0 {
                    glDeleteTextures(1, &self.cursor_tex);
                }
                if self.vbo != 0 {
                    glDeleteBuffers(1, &self.vbo);
                }
                if self.vao != 0 {
                    glDeleteVertexArrays(1, &self.vao);
                }
                if self.program != 0 {
                    glDeleteProgram(self.program);
                }
            }
            self.textures.clear();
            destroy_egl(self.display, self.context, self.surface);
        }
        // Release `ANativeWindow` only after `eglDestroySurface`.
        self.window = None;
    }
}

struct EglWindow {
    display: EGLDisplay,
    config: EGLConfig,
    context: EGLContext,
}

impl surface_reattach::EglWindowOps for EglWindow {
    type Surface = EGLSurface;
    type Window = EGLNativeWindowType;

    fn release_current(&mut self) {
        unsafe {
            eglMakeCurrent(self.display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        }
    }

    fn destroy_surface(&mut self, surface: EGLSurface) {
        unsafe {
            eglDestroySurface(self.display, surface);
        }
    }

    fn create_surface(&mut self, window: EGLNativeWindowType) -> Option<EGLSurface> {
        let s = unsafe { eglCreateWindowSurface(self.display, self.config, window, ptr::null()) };
        if s == EGL_NO_SURFACE {
            eprintln!(
                "appine-gles: eglCreateWindowSurface (reattach) failed: 0x{:x}",
                unsafe { eglGetError() }
            );
            None
        } else {
            Some(s)
        }
    }

    fn make_current(&mut self, surface: EGLSurface) -> bool {
        if unsafe { eglMakeCurrent(self.display, surface, surface, self.context) } == EGL_FALSE {
            eprintln!(
                "appine-gles: eglMakeCurrent (reattach) failed: 0x{:x}",
                unsafe { eglGetError() }
            );
            false
        } else {
            true
        }
    }

    fn set_swap_interval(&mut self, interval: i32) {
        unsafe {
            eglSwapInterval(self.display, interval);
        }
    }
}

unsafe fn destroy_egl(display: EGLDisplay, context: EGLContext, surface: EGLSurface) {
    unsafe {
        if display != EGL_NO_DISPLAY {
            eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            if surface != EGL_NO_SURFACE {
                eglDestroySurface(display, surface);
            }
            if context != EGL_NO_CONTEXT {
                eglDestroyContext(display, context);
            }
            eglTerminate(display);
        }
    }
}

unsafe fn create_surface_texture() -> GLuint {
    let mut id = 0;
    unsafe {
        glGenTextures(1, &mut id);
        glBindTexture(GL_TEXTURE_2D, id);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    }
    id
}

fn pack_rect_tight(bytes: &[u8], stride: usize, rect: Rect, scratch: &mut Vec<u8>) {
    let row_bytes = (rect.width as usize) * 4;
    let height = rect.height as usize;
    let total = row_bytes * height;
    scratch.resize(total, 0);
    let x_off = (rect.x as usize) * 4;
    for row in 0..height {
        let src_off = ((rect.y as usize) + row) * stride + x_off;
        let dst_off = row * row_bytes;
        scratch[dst_off..dst_off + row_bytes].copy_from_slice(&bytes[src_off..src_off + row_bytes]);
    }
}

/// Uploads tightly packed RGBA8 pixels (`GL_UNPACK_ROW_LENGTH = 0`) to the currently bound
/// `GL_TEXTURE_2D`.
unsafe fn upload_tex_rgba(
    buf_w: i32,
    buf_h: i32,
    rect: Rect,
    needs_alloc: bool,
    pixels: *const c_void,
) {
    unsafe {
        if needs_alloc {
            glTexImage2D(
                GL_TEXTURE_2D,
                0,
                GL_RGBA8,
                buf_w,
                buf_h,
                0,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                pixels,
            );
        } else {
            glTexSubImage2D(
                GL_TEXTURE_2D,
                0,
                rect.x,
                rect.y,
                rect.width,
                rect.height,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                pixels,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn upload_rgba_rects_mapped(
    tex_id: GLuint,
    buf_w: i32,
    buf_h: i32,
    stride: usize,
    rects: &[Rect],
    needs_alloc: bool,
    bytes: &[u8],
    scratch: &mut Vec<u8>,
) {
    let tight_stride = stride == (buf_w as usize) * 4;
    let full = Rect::new(0, 0, buf_w, buf_h);
    unsafe {
        glBindTexture(GL_TEXTURE_2D, tex_id);
        if needs_alloc {
            let ptr = if tight_stride {
                bytes.as_ptr()
            } else {
                pack_rect_tight(bytes, stride, full, scratch);
                scratch.as_ptr()
            };
            upload_tex_rgba(buf_w, buf_h, full, true, ptr.cast());
            return;
        }
        for &rect in rects {
            // Always upload with GL_UNPACK_ROW_LENGTH = 0: several mobile and translated GLES
            // drivers serialize or walk the entire image when UNPACK_ROW_LENGTH or
            // UNPACK_SKIP_ROWS is non-zero. Wide rects (>= 75% of buffer width) expand
            // horizontally to full contiguous rows for zero-copy upload; narrow rects pack
            // into `scratch` in L1 cache first.
            if tight_stride && rect.width.saturating_mul(4) >= buf_w.saturating_mul(3) {
                let byte_off = (rect.y as usize) * stride;
                let expanded = Rect::new(0, rect.y, buf_w, rect.height);
                upload_tex_rgba(
                    buf_w,
                    buf_h,
                    expanded,
                    false,
                    bytes[byte_off..].as_ptr().cast(),
                );
            } else {
                pack_rect_tight(bytes, stride, rect, scratch);
                upload_tex_rgba(buf_w, buf_h, rect, false, scratch.as_ptr().cast());
            }
        }
    }
}

unsafe fn compile_shader(shader_type: GLenum, src: &str) -> Option<GLuint> {
    unsafe {
        let shader = glCreateShader(shader_type);
        if shader == 0 {
            return None;
        }
        let ptr = src.as_ptr().cast::<GLchar>();
        glShaderSource(shader, 1, &ptr, ptr::null());
        glCompileShader(shader);
        let mut ok = 0;
        glGetShaderiv(shader, GL_COMPILE_STATUS, &mut ok);
        if ok == 0 {
            let mut log = [0u8; 512];
            let mut len = 0;
            glGetShaderInfoLog(
                shader,
                log.len() as GLsizei,
                &mut len,
                log.as_mut_ptr().cast(),
            );
            let msg = String::from_utf8_lossy(&log[..len.max(0) as usize]);
            eprintln!("appine-gles: shader compile failed: {msg}");
            glDeleteShader(shader);
            return None;
        }
        Some(shader)
    }
}

unsafe fn link_shader_program(
    vs_src: &str,
    fs_src: &str,
    attribs: &[(GLuint, &CStr)],
    sampler: &CStr,
) -> Option<GLuint> {
    unsafe {
        let vs = compile_shader(GL_VERTEX_SHADER, vs_src)?;
        let Some(fs) = compile_shader(GL_FRAGMENT_SHADER, fs_src) else {
            glDeleteShader(vs);
            return None;
        };
        let prog = glCreateProgram();
        glAttachShader(prog, vs);
        glAttachShader(prog, fs);
        for &(index, name) in attribs {
            glBindAttribLocation(prog, index, name.as_ptr());
        }
        glLinkProgram(prog);
        glDeleteShader(vs);
        glDeleteShader(fs);

        let mut ok = 0;
        glGetProgramiv(prog, GL_LINK_STATUS, &mut ok);
        if ok == 0 {
            let mut log = [0u8; 512];
            let mut len = 0;
            glGetProgramInfoLog(
                prog,
                log.len() as GLsizei,
                &mut len,
                log.as_mut_ptr().cast(),
            );
            let msg = String::from_utf8_lossy(&log[..len.max(0) as usize]);
            eprintln!("appine-gles: program link failed: {msg}");
            glDeleteProgram(prog);
            return None;
        }
        glUseProgram(prog);
        let loc = glGetUniformLocation(prog, sampler.as_ptr());
        if loc >= 0 {
            glUniform1i(loc, 0);
        }
        Some(prog)
    }
}

unsafe fn build_shader_program() -> Option<(GLuint, GLint)> {
    unsafe {
        let prog = link_shader_program(VERTEX_SHADER_SRC, FRAGMENT_SHADER_SRC, &[], c"u_tex")?;
        let u_opaque = glGetUniformLocation(prog, c"u_opaque".as_ptr());
        Some((prog, u_opaque))
    }
}

/// Builds a crisp 16×16 premultiplied BGRA arrow cursor texture (hotspot at `(0, 0)`).
unsafe fn create_fallback_cursor_texture() -> GLuint {
    // 16×16 classic arrow bitmap: '#' = black border, 'W' = white fill, '.' = transparent.
    const BITMAP: [&[u8; 16]; 16] = [
        b"#...............",
        b"##..............",
        b"#W#.............",
        b"#WW#............",
        b"#WWW#...........",
        b"#WWWW#..........",
        b"#WWWWW#.........",
        b"#WWWWWW#........",
        b"#WWWWWWW#.......",
        b"#WWWWWWWW#......",
        b"#WWWWW####......",
        b"#WW#WW#.........",
        b"#W#.#WW#........",
        b"##..#WW#........",
        b".....#WW#.......",
        b"......##........",
    ];
    let mut pixels = [0u8; 16 * 16 * 4];
    for (y, row) in BITMAP.iter().enumerate() {
        for (x, &ch) in row.iter().enumerate() {
            let idx = (y * 16 + x) * 4;
            match ch {
                b'#' => {
                    pixels[idx..idx + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0xff]);
                }
                b'W' => {
                    pixels[idx..idx + 4].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
                }
                _ => {}
            }
        }
    }
    let mut tex = 0;
    unsafe {
        glGenTextures(1, &mut tex);
        glBindTexture(GL_TEXTURE_2D, tex);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        upload_tex_rgba(
            16,
            16,
            Rect::new(0, 0, 16, 16),
            true,
            pixels.as_ptr().cast(),
        );
    }
    tex
}

#[derive(Default)]
struct PreVsyncWork {
    accum_ns: u64,
    last_end: Option<Instant>,
}

impl PreVsyncWork {
    // Cap accumulated pre-VSync upload work so repeated commits while paused cannot overflow.
    const MAX_NS: u64 = 1_000_000_000;

    fn record(&mut self, start: Instant) {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(start)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.accum_ns = self.accum_ns.saturating_add(elapsed).min(Self::MAX_NS);
        self.last_end = Some(now);
    }

    fn frame_start(&self, vsync: Option<PendingVsync>) -> Instant {
        match vsync {
            // Clamp against `last_end` so VSync arriving mid-upload does not double-count work.
            Some(v) => self
                .last_end
                .map_or(v.dispatched_at, |end| v.dispatched_at.max(end)),
            None => Instant::now(),
        }
    }

    fn take_frame_work_ns(&mut self, frame_start: Instant) -> i64 {
        let frame_ns = frame_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let total = self.accum_ns.saturating_add(frame_ns).min(i64::MAX as u64) as i64;
        self.reset();
        total
    }

    fn reset(&mut self) {
        self.accum_ns = 0;
        self.last_end = None;
    }
}

fn render_thread_main(compositor: Arc<Compositor>, shared: Arc<DisplayShared>) {
    boost_thread_priority(0);
    // SAFETY: `SYS_gettid` takes no arguments and returns the calling thread ID.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
    if tid > 0 {
        shared.gles_tid.store(tid, Ordering::Release);
    }
    let mut renderer: Option<GlRenderer> = None;
    let mut pre_vsync = PreVsyncWork::default();

    loop {
        // Pending dma-buf fences or copies: wake on our own to release or retry them.
        let poll = renderer.as_ref().is_some_and(GlRenderer::imports_pending);
        let (attach, vsync, dirty, stop) = {
            let mut st = lock_unpoisoned(&shared.render);
            while !st.stop
                && st.pending_attach.is_none()
                && st.pending_vsync.is_none()
                && !(st.dirty && renderer.is_some())
            {
                if poll {
                    let (guard, wait) = shared
                        .render_cv
                        .wait_timeout(st, import::IMPORT_POLL)
                        .unwrap_or_else(PoisonError::into_inner);
                    st = guard;
                    if wait.timed_out() {
                        break;
                    }
                    continue;
                }
                st = shared
                    .render_cv
                    .wait(st)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if st.stop {
                (None, None, false, true)
            } else {
                let attach = st.pending_attach.take();
                let vsync = st.pending_vsync.take();
                let dirty = st.dirty;
                st.dirty = false;
                (attach, vsync, dirty, false)
            }
        };

        if stop {
            break;
        }

        let force_present = attach.is_some();
        if let Some(a) = attach {
            match &mut renderer {
                Some(r) => {
                    if !r.update_window(a) {
                        r.finish_imports(&compositor);
                        renderer = None;
                    }
                }
                None => {
                    renderer = GlRenderer::create(a, shared.options);
                }
            }
        }

        let vsync_ms = vsync.map(|v| v.timestamp_ms);
        let Some(r) = &mut renderer else {
            pre_vsync.reset();
            shared.needs_present.store(false, Ordering::Release);
            shared.imports_retrying.store(false, Ordering::Release);
            if let Some(ts) = vsync_ms {
                compositor.on_vsync(ts);
            }
            // Without EGL nothing reaches the screen.
            compositor.frame_presented(u64::MAX, None);
            continue;
        };

        if force_present || vsync_ms.is_some() {
            // Content waiting for wp_presentation_feedback needs a composed frame even when no
            // layer is dirty (an unchanged scene counts as shown without a swap).
            if force_present
                || dirty
                || r.needs_present
                || r.imports_retrying()
                || compositor.presentation_pending()
            {
                let frame_start = pre_vsync.frame_start(vsync);
                let snapshot = compositor.snapshot();
                let shown = r.render_snapshot(&compositor, &snapshot, vsync_ms, force_present);
                if !r.imports_retrying() {
                    if compositor.presentation_pending() {
                        let present_time = shown.then(|| {
                            let candidate_ns = vsync
                                .map(|v| v.frame_time_ns)
                                .filter(|&ns| ns > 0)
                                .unwrap_or_else(|| PresentTime::now().as_nanos());
                            let (ns, seq) = lock_unpoisoned(&shared.render)
                                .vsync_phase
                                .next_presentation(candidate_ns);
                            PresentTime::from_nanos(ns, seq)
                        });
                        compositor.frame_presented(snapshot.commit_seq, present_time);
                    }
                    let work_ns = pre_vsync.take_frame_work_ns(frame_start);
                    if work_ns > 0 {
                        shared
                            .last_work_duration_ns
                            .fetch_max(work_ns, Ordering::AcqRel);
                    }
                } else {
                    pre_vsync.record(frame_start);
                }
            } else if let Some(ts) = vsync_ms {
                // Pure callback-only VSync with no visual changes: flush any completed copy acks
                // and skip snapshot, GL draw, and eglSwapBuffers completely.
                let acks = r.poll_inflight();
                if !acks.is_empty() {
                    compositor.finish_frame_upload(&acks, Some(ts));
                } else {
                    compositor.on_vsync(ts);
                }
            }
        } else if dirty {
            // Eager pre-VSync upload: transfer dirty wl_shm rects into GL textures and release
            // wl_buffers while waiting for Choreographer VSync to composite and swap.
            let start = Instant::now();
            let snapshot = compositor.snapshot();
            r.prepare_snapshot(&compositor, &snapshot);
            pre_vsync.record(start);
        } else if poll {
            let start = Instant::now();
            r.service_imports(&compositor, &shared);
            if r.needs_present || r.imports_retrying() {
                pre_vsync.record(start);
            }
        }
        shared
            .needs_present
            .store(r.needs_present, Ordering::Release);
        shared
            .imports_retrying
            .store(r.imports_retrying(), Ordering::Release);
    }

    if let Some(r) = &mut renderer {
        r.finish_imports(&compositor);
    }
    drop(renderer);
    shared.needs_present.store(false, Ordering::Release);
    shared.imports_retrying.store(false, Ordering::Release);
    shared.gles_tid.store(0, Ordering::Release);
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
