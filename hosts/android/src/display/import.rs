//! dma-buf layers, which exist only with the GPU dma-buf setting enabled (fixed per machine
//! start): the compositor then offers `zwp_linux_dmabuf_v1`, and a guest buffer arrives as the
//! AHB behind its dma-buf.
//!
//! Each AHB is imported once as an EGLImage (`eglGetNativeClientBufferANDROID`,
//! `EGL_NATIVE_BUFFER_ANDROID`), and each new frame is copied on the GPU into the layer's texture
//! slot, so it is drawn as `wl_shm` layers are while no CPU upload happens.
//! Before the copy the guest's fence (`DMA_BUF_IOCTL_IMPORT_SYNC_FILE`) must have signaled; the
//! buffer is released only once an EGL fence after the copy has signaled, and a commit replacing
//! it meanwhile leaves the release to that ack ([`BufferReleaseToken::begin_gpu_read`]). A
//! buffer EGL cannot import (a BLOB AHB, missing extensions, a refused image) is read through an
//! `AHardwareBuffer_lock` and uploaded as `wl_shm` is.
//!
//! [`FrameStats`] counts which path each presented frame took.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, c_char};
use std::time::{Duration, Instant};

use appine_kernel::dmabuf::DmaBuf;
use appine_wayland::dmabuf::{ahb_blob_fits, ahb_layout_fits, is_bgra_format};
use appine_wayland::{
    BufferReleaseToken, DmaBufBuffer, DmabufPlatform, FramePathStats, FrameUploads,
};

use super::*;

const EGL_TRUE: EGLint = 1;
const EGL_EXTENSIONS: EGLint = 0x3055;
const EGL_NATIVE_BUFFER_ANDROID: u32 = 0x3140;
const EGL_IMAGE_PRESERVED_KHR: EGLint = 0x30D2;
const EGL_SYNC_FENCE_KHR: u32 = 0x30F9;
const EGL_TIMEOUT_EXPIRED_KHR: EGLint = 0x30F5;

const GL_NO_ERROR: GLenum = 0;
const GL_EXTENSIONS: GLenum = 0x1F03;
const GL_TEXTURE_EXTERNAL_OES: GLenum = 0x8D65;
const GL_COLOR_ATTACHMENT0: GLenum = 0x8CE0;
const GL_FRAMEBUFFER_COMPLETE: GLenum = 0x8CD5;

const AHB_FORMAT_R8G8B8A8: u32 = 1;
const AHB_FORMAT_R8G8B8X8: u32 = 2;
const AHB_FORMAT_B8G8R8A8: u32 = 5;
const AHB_FORMAT_BLOB: u32 = 0x21;
const AHB_USAGE_CPU_READ_OFTEN: u64 = 3;

/// How long a layer waits for its guest fence before it is shown anyway.
const FENCE_TIMEOUT: Duration = Duration::from_millis(100);
/// How often the render thread polls fences while it has nothing else to do.
pub(super) const IMPORT_POLL: Duration = Duration::from_millis(2);
/// The frame-path counters' logging window.
const STATS_WINDOW: Duration = Duration::from_secs(5);

#[repr(C)]
struct AHardwareBuffer {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Default)]
struct AHardwareBufferDesc {
    width: u32,
    height: u32,
    layers: u32,
    format: u32,
    usage: u64,
    stride: u32,
    rfu0: u32,
    rfu1: u64,
}

#[link(name = "android")]
unsafe extern "C" {
    fn AHardwareBuffer_describe(buffer: *const AHardwareBuffer, desc: *mut AHardwareBufferDesc);
    fn AHardwareBuffer_lock(
        buffer: *mut AHardwareBuffer,
        usage: u64,
        fence: i32,
        rect: *const c_void,
        address: *mut *mut c_void,
    ) -> i32;
    fn AHardwareBuffer_unlock(buffer: *mut AHardwareBuffer, fence: *mut i32) -> i32;
}

#[link(name = "EGL")]
unsafe extern "C" {
    fn eglQueryString(dpy: EGLDisplay, name: EGLint) -> *const c_char;
    fn eglGetProcAddress(name: *const c_char) -> *mut c_void;
}

#[link(name = "GLESv3")]
unsafe extern "C" {
    fn glGetString(name: GLenum) -> *const u8;
    fn glGetError() -> GLenum;
    fn glGenFramebuffers(n: GLsizei, framebuffers: *mut GLuint);
    fn glDeleteFramebuffers(n: GLsizei, framebuffers: *const GLuint);
    fn glBindFramebuffer(target: GLenum, framebuffer: GLuint);
    fn glFramebufferTexture2D(
        target: GLenum,
        attachment: GLenum,
        textarget: GLenum,
        texture: GLuint,
        level: GLint,
    );
    fn glCheckFramebufferStatus(target: GLenum) -> GLenum;
    fn glBindAttribLocation(program: GLuint, index: GLuint, name: *const GLchar);
    fn glFlush();
    fn glFinish();
}

type EglImage = *mut c_void;
type EglSync = *mut c_void;
type GetNativeClientBuffer = unsafe extern "C" fn(*const AHardwareBuffer) -> *mut c_void;
type CreateImage =
    unsafe extern "C" fn(EGLDisplay, EGLContext, u32, *mut c_void, *const EGLint) -> EglImage;
type DestroyImage = unsafe extern "C" fn(EGLDisplay, EglImage) -> EGLBoolean;
type ImageTargetTexture = unsafe extern "C" fn(GLenum, EglImage);
type CreateSync = unsafe extern "C" fn(EGLDisplay, u32, *const EGLint) -> EglSync;
type DestroySync = unsafe extern "C" fn(EGLDisplay, EglSync) -> EGLBoolean;
type ClientWaitSync = unsafe extern "C" fn(EGLDisplay, EglSync, EGLint, u64) -> EGLint;

/// A layer's upload ack: what `Compositor::finish_frame_upload` takes.
type Ack = (u64, u64, BufferReleaseToken);
/// A GPU-copied layer's upload ack paired with the [`DmaBuf`] that must stay alive until the
/// copy's EGL fence signals.
pub(super) type Copied = (Ack, Arc<DmaBuf>);

/// Loads an EGL or GL extension function; `T` is its function pointer type.
unsafe fn proc_address<T: Copy>(name: &CStr) -> Option<T> {
    const { assert!(size_of::<T>() == size_of::<*mut c_void>()) };
    let p = unsafe { eglGetProcAddress(name.as_ptr()) };
    // SAFETY: T is the function's pointer type, as large as a data pointer on Android.
    (!p.is_null()).then(|| unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
}

fn has_extension(list: *const c_char, name: &str) -> bool {
    if list.is_null() {
        return false;
    }
    // SAFETY: EGL and GL return NUL-terminated extension strings that live as long as the
    // display or context.
    let list = unsafe { CStr::from_ptr(list) }.to_string_lossy();
    list.split_ascii_whitespace().any(|e| e == name)
}

struct EglFns {
    get_native_client_buffer: GetNativeClientBuffer,
    create_image: CreateImage,
    destroy_image: DestroyImage,
    image_target_texture: ImageTargetTexture,
    /// `EGL_KHR_fence_sync`; without it every copy pass ends with `glFinish`.
    sync: Option<(CreateSync, DestroySync, ClientWaitSync)>,
}

impl EglFns {
    unsafe fn load(fence_sync: bool) -> Option<Self> {
        unsafe {
            let sync = if fence_sync {
                (|| -> Option<_> {
                    Some((
                        proc_address::<CreateSync>(c"eglCreateSyncKHR")?,
                        proc_address::<DestroySync>(c"eglDestroySyncKHR")?,
                        proc_address::<ClientWaitSync>(c"eglClientWaitSyncKHR")?,
                    ))
                })()
            } else {
                None
            };
            Some(Self {
                get_native_client_buffer: proc_address(c"eglGetNativeClientBufferANDROID")?,
                create_image: proc_address(c"eglCreateImageKHR")?,
                destroy_image: proc_address(c"eglDestroyImageKHR")?,
                image_target_texture: proc_address(c"glEGLImageTargetTexture2DOES")?,
                sync,
            })
        }
    }
}

/// One guest buffer's EGLImage and the texture bound to it. `tex` is 0 when EGL refused it:
/// that buffer then takes the CPU path for as long as it lives.
struct Imported {
    dmabuf: Arc<DmaBuf>,
    image: EglImage,
    tex: GLuint,
    target: GLenum,
    ahb_width: u32,
    ahb_height: u32,
}

/// Copies queued before one EGL fence, whose buffers are released when it signals. `dmabufs`
/// keeps each source `DmaBuf` strong count > 1 so [`DmabufImport::prune`] cannot destroy its
/// EGLImage or GL texture while the GPU copy is still in flight.
struct Inflight {
    sync: EglSync,
    acks: Vec<Ack>,
    _dmabufs: Vec<Arc<DmaBuf>>,
}

/// The import state of one GL context.
pub(super) struct DmabufImport {
    /// `None`: no EGL import at all, so every dma-buf layer takes the CPU path.
    egl: Option<EglFns>,
    copy_2d: GLuint,
    copy_external: GLuint,
    fbo: GLuint,
    /// By the dma-buf's inode, unique to its host buffer.
    images: HashMap<u64, Imported>,
    inflight: Vec<Inflight>,
    /// Layers waiting for their guest fence: surface, its generation, since when.
    fence_waits: HashMap<u64, (u64, Instant)>,
    /// A layer waited for its fence this pass: poll again soon.
    retry: bool,
    /// Buffers (inodes) whose fallback or failure has been logged.
    logged: HashSet<u64>,
}

const COPY_VERTEX_SRC: &str = "attribute vec2 a_pos;\n\
attribute vec2 a_uv;\n\
varying vec2 v_uv;\n\
void main() {\n\
    gl_Position = vec4(a_pos, 0.0, 1.0);\n\
    v_uv = a_uv;\n\
}\n\0";

// The slot textures hold wl_shm's [B, G, R, A] bytes as RGBA (FRAGMENT_SHADER_SRC swaps them
// back), so the copy writes the sampled color swapped. highp keeps texel centers exact on wide
// buffers.
const COPY_2D_SRC: &str = "#ifdef GL_FRAGMENT_PRECISION_HIGH\n\
precision highp float;\n\
#else\n\
precision mediump float;\n\
#endif\n\
uniform sampler2D u_src;\n\
varying vec2 v_uv;\n\
void main() {\n\
    gl_FragColor = texture2D(u_src, v_uv).bgra;\n\
}\n\0";

const COPY_EXTERNAL_SRC: &str = "#extension GL_OES_EGL_image_external : require\n\
#ifdef GL_FRAGMENT_PRECISION_HIGH\n\
precision highp float;\n\
#else\n\
precision mediump float;\n\
#endif\n\
uniform samplerExternalOES u_src;\n\
varying vec2 v_uv;\n\
void main() {\n\
    gl_FragColor = texture2D(u_src, v_uv).bgra;\n\
}\n\0";

unsafe fn build_copy_program(fragment: &str) -> GLuint {
    unsafe {
        let Some(vs) = compile_shader(GL_VERTEX_SHADER, COPY_VERTEX_SRC) else {
            return 0;
        };
        let Some(fs) = compile_shader(GL_FRAGMENT_SHADER, fragment) else {
            glDeleteShader(vs);
            return 0;
        };
        let prog = glCreateProgram();
        glAttachShader(prog, vs);
        glAttachShader(prog, fs);
        // The renderer's VAO: position at 0, texture coordinates at 1.
        glBindAttribLocation(prog, 0, c"a_pos".as_ptr());
        glBindAttribLocation(prog, 1, c"a_uv".as_ptr());
        glLinkProgram(prog);
        glDeleteShader(vs);
        glDeleteShader(fs);
        let mut ok = 0;
        glGetProgramiv(prog, GL_LINK_STATUS, &mut ok);
        if ok == 0 {
            eprintln!("appine-display: dma-buf copy program link failed");
            glDeleteProgram(prog);
            return 0;
        }
        glUseProgram(prog);
        let u_src = glGetUniformLocation(prog, c"u_src".as_ptr());
        if u_src >= 0 {
            glUniform1i(u_src, 0);
        }
        prog
    }
}

impl DmabufImport {
    /// Probes the context, which must be current, and logs what it can do.
    pub(super) unsafe fn new(display: EGLDisplay) -> Self {
        unsafe {
            let egl_ext = eglQueryString(display, EGL_EXTENSIONS);
            let gl_ext = glGetString(GL_EXTENSIONS).cast::<c_char>();
            let image = has_extension(egl_ext, "EGL_ANDROID_get_native_client_buffer")
                && has_extension(egl_ext, "EGL_ANDROID_image_native_buffer")
                && (has_extension(egl_ext, "EGL_KHR_image_base")
                    || has_extension(egl_ext, "EGL_KHR_image"))
                && has_extension(gl_ext, "GL_OES_EGL_image");
            let fence_sync = has_extension(egl_ext, "EGL_KHR_fence_sync");
            let native_fence = has_extension(egl_ext, "EGL_ANDROID_native_fence_sync");
            let mut egl = if image {
                EglFns::load(fence_sync)
            } else {
                None
            };
            let (mut copy_2d, mut copy_external, mut fbo) = (0, 0, 0);
            if egl.is_some() {
                copy_2d = build_copy_program(COPY_2D_SRC);
                if has_extension(gl_ext, "GL_OES_EGL_image_external") {
                    copy_external = build_copy_program(COPY_EXTERNAL_SRC);
                }
                glGenFramebuffers(1, &mut fbo);
            }
            if (copy_2d == 0 && copy_external == 0) || fbo == 0 {
                egl = None;
            }
            eprintln!(
                "appine-display: dma-buf import egl_image={} external_oes={} native_fence={} \
                 fence_sync={}",
                u8::from(egl.is_some()),
                u8::from(copy_external != 0),
                u8::from(native_fence),
                u8::from(egl.as_ref().is_some_and(|e| e.sync.is_some())),
            );
            Self {
                egl,
                copy_2d,
                copy_external,
                fbo,
                images: HashMap::new(),
                inflight: Vec::new(),
                fence_waits: HashMap::new(),
                retry: false,
                logged: HashSet::new(),
            }
        }
    }

    fn log_once(&mut self, ino: u64, what: impl FnOnce() -> String) {
        if self.logged.len() > 1024 {
            self.logged.clear();
        }
        if self.logged.insert(ino) {
            eprintln!("appine-display: {}", what());
        }
    }

    /// The image of `dmabuf`, imported on first use.
    unsafe fn image(&mut self, display: EGLDisplay, dmabuf: &Arc<DmaBuf>) -> Option<&Imported> {
        let egl = self.egl.as_ref()?;
        let ino = dmabuf.ino();
        if !self.images.contains_key(&ino) {
            let imported =
                unsafe { import_image(egl, display, dmabuf, self.copy_2d, self.copy_external) };
            if imported.tex == 0 {
                self.log_once(ino, || {
                    format!("dma-buf {ino}: EGL import failed, using the CPU path")
                });
            }
            self.images.insert(ino, imported);
        }
        self.images.get(&ino).filter(|i| i.tex != 0)
    }

    /// Drops the images of buffers nothing else holds any more.
    fn prune(&mut self, display: EGLDisplay) {
        let destroy = self.egl.as_ref().map(|e| e.destroy_image);
        self.images.retain(|_, img| {
            if Arc::strong_count(&img.dmabuf) > 1 {
                return true;
            }
            unsafe { img.destroy(display, destroy) };
            false
        });
    }

    /// Frees everything; the context must be current. Pending acks are dropped: call
    /// [`GlRenderer::finish_imports`] first.
    pub(super) unsafe fn destroy(&mut self, display: EGLDisplay) {
        unsafe {
            let destroy = self.egl.as_ref().map(|e| e.destroy_image);
            for img in self.images.values() {
                img.destroy(display, destroy);
            }
            self.images.clear();
            if let Some((_, destroy_sync, _)) = self.egl.as_ref().and_then(|e| e.sync) {
                for f in self.inflight.drain(..) {
                    destroy_sync(display, f.sync);
                }
            }
            for prog in [self.copy_2d, self.copy_external] {
                if prog != 0 {
                    glDeleteProgram(prog);
                }
            }
            if self.fbo != 0 {
                glDeleteFramebuffers(1, &self.fbo);
            }
        }
    }
}

impl Imported {
    unsafe fn destroy(&self, display: EGLDisplay, destroy_image: Option<DestroyImage>) {
        unsafe {
            if self.tex != 0 {
                glDeleteTextures(1, &self.tex);
            }
            if let Some(destroy_image) = destroy_image
                && !self.image.is_null()
            {
                destroy_image(display, self.image);
            }
        }
    }
}

/// Imports the AHB behind `dmabuf` and binds it to a texture: `GL_TEXTURE_2D` if the driver
/// takes it, else `GL_TEXTURE_EXTERNAL_OES`.
unsafe fn import_image(
    egl: &EglFns,
    display: EGLDisplay,
    dmabuf: &Arc<DmaBuf>,
    copy_2d: GLuint,
    copy_external: GLuint,
) -> Imported {
    let mut imported = Imported {
        dmabuf: Arc::clone(dmabuf),
        image: ptr::null_mut(),
        tex: 0,
        target: GL_TEXTURE_2D,
        ahb_width: 0,
        ahb_height: 0,
    };
    let Some(ahb) = crate::gpu::ahb_of(dmabuf.buffer()) else {
        return imported;
    };
    unsafe {
        let mut desc = AHardwareBufferDesc::default();
        AHardwareBuffer_describe(ahb.as_ptr().cast(), &mut desc);
        if desc.width == 0 || desc.height == 0 {
            return imported;
        }
        imported.ahb_width = desc.width;
        imported.ahb_height = desc.height;
        let client = (egl.get_native_client_buffer)(ahb.as_ptr().cast());
        if client.is_null() {
            return imported;
        }
        let attribs = [EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE];
        let image = (egl.create_image)(
            display,
            EGL_NO_CONTEXT,
            EGL_NATIVE_BUFFER_ANDROID,
            client,
            attribs.as_ptr(),
        );
        if image.is_null() {
            eprintln!(
                "appine-display: eglCreateImageKHR failed: 0x{:x}",
                eglGetError()
            );
            return imported;
        }
        imported.image = image;
        for (target, program) in [
            (GL_TEXTURE_2D, copy_2d),
            (GL_TEXTURE_EXTERNAL_OES, copy_external),
        ] {
            if program == 0 {
                continue;
            }
            while glGetError() != GL_NO_ERROR {}
            let mut tex = 0;
            glGenTextures(1, &mut tex);
            glBindTexture(target, tex);
            (egl.image_target_texture)(target, image);
            if glGetError() == GL_NO_ERROR {
                glTexParameteri(target, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
                glTexParameteri(target, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
                glTexParameteri(target, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
                glTexParameteri(target, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
                glBindTexture(target, 0);
                imported.tex = tex;
                imported.target = target;
                return imported;
            }
            glBindTexture(target, 0);
            glDeleteTextures(1, &tex);
        }
        (egl.destroy_image)(display, image);
        imported.image = ptr::null_mut();
    }
    imported
}

/// The compositor's check of a guest buffer's layout against its AHB.
pub(super) struct AhbPlatform;

impl DmabufPlatform for AhbPlatform {
    fn accepts(&self, dmabuf: &DmaBuf, format: u32, width: i32, height: i32, stride: u32) -> bool {
        let Some(ahb) = crate::gpu::ahb_of(dmabuf.buffer()) else {
            return false;
        };
        let mut d = AHardwareBufferDesc::default();
        // SAFETY: the AHB lives as long as `dmabuf`.
        unsafe { AHardwareBuffer_describe(ahb.as_ptr().cast(), &mut d) };
        let fits = || ahb_layout_fits(width, height, stride, d.width, d.height, d.stride);
        let ok = match d.format {
            // The decoder's image AHBs: AR24/XR24 are B8G8R8A8, AB24/XB24 R8G8B8A8 or R8G8B8X8.
            AHB_FORMAT_B8G8R8A8 => is_bgra_format(format) && fits(),
            AHB_FORMAT_R8G8B8A8 | AHB_FORMAT_R8G8B8X8 => !is_bgra_format(format) && fits(),
            // A linear buffer (Mesa's PRIME blit target): EGL cannot import it; the CPU path
            // locks the AHB and reads `stride * height` bytes.
            AHB_FORMAT_BLOB => ahb_blob_fits(width, height, stride, d.width, d.height, d.layers),
            _ => false,
        };
        if !ok {
            eprintln!(
                "appine-display: dma-buf {width}x{height} format 0x{format:08x} stride {stride} \
                 refused: AHB {}x{} layers {} stride {} format {}",
                d.width, d.height, d.layers, d.stride, d.format
            );
        }
        ok
    }
}

/// Frame-path counters, on with the dma-buf switch or `debug.appine.display.stats` = 1.
pub(super) struct FrameStats {
    window: FramePathStats,
    frame: FrameUploads,
    since: Instant,
}

impl FrameStats {
    pub(super) fn new() -> Self {
        Self {
            window: FramePathStats::default(),
            frame: FrameUploads::default(),
            since: Instant::now(),
        }
    }

    pub(super) fn frame(&mut self) -> &mut FrameUploads {
        &mut self.frame
    }

    /// Counts a presented frame with the uploads since the last one; logs every 5 s.
    pub(super) fn presented(&mut self) {
        self.window.record(&self.frame);
        self.frame = FrameUploads::default();
        let elapsed = self.since.elapsed();
        if elapsed >= STATS_WINDOW {
            eprintln!("{}", self.window.log_line(elapsed.as_secs_f64()));
            self.window = FramePathStats::default();
            self.since = Instant::now();
        }
    }
}

impl GlRenderer {
    fn count(&mut self, f: impl FnOnce(&mut FrameUploads)) {
        if let Some(stats) = &mut self.stats {
            f(stats.frame());
        }
    }

    /// Resets per-pass retry state before `upload_snapshot` inspects the current layers.
    pub(super) fn begin_import_pass(&mut self) {
        if let Some(import) = self.import.as_mut() {
            import.retry = false;
        }
    }

    /// Uploads one dma-buf layer: a GPU copy from its image, whose ack goes to `copied` (to be
    /// fenced), or a CPU upload, whose ack goes to `uploaded`; or nothing yet if its fence is
    /// pending.
    pub(super) fn upload_dmabuf_layer(
        &mut self,
        layer: &SceneLayer,
        buf: &Arc<DmaBufBuffer>,
        uploaded: &mut Vec<Ack>,
        copied: &mut Vec<Copied>,
    ) {
        if self.import.is_none() {
            return;
        }
        let uid = layer.surface_uid;
        let (w, h) = (buf.width(), buf.height());
        let token = buf.release_token();
        let ack = || (uid, layer.buffer_generation, token.clone());
        let existing = self.textures.get(&uid);
        let size_changed = existing.is_none_or(|t| t.width != w || t.height != h);
        // A copy takes the whole buffer, so damage within a generation is already in.
        if !size_changed && existing.is_some_and(|t| t.generation == layer.buffer_generation) {
            if !token.is_released() && !token.is_gpu_reading() {
                uploaded.push(ack());
            }
            return;
        }
        // Replaced by a newer commit or surface destroy: its successor comes with the next
        // snapshot.
        if token.is_superseded() {
            if let Some(import) = self.import.as_mut() {
                import.fence_waits.remove(&uid);
            }
            return;
        }
        // Metadata-only generation bump (opaque_region, viewport, window_geometry, subsurface
        // order) on the same buffer without pixel damage: keep the existing texture and advance
        // `generation` without polling fences or re-copying.
        if !size_changed
            && (token.is_released() || token.is_gpu_reading())
            && layer.damage_buffer.is_empty()
        {
            if let Some(import) = self.import.as_mut() {
                import.fence_waits.remove(&uid);
            }
            if let Some(t) = self.textures.get_mut(&uid) {
                t.generation = layer.buffer_generation;
            }
            return;
        }

        let import = self.import.as_mut().unwrap();
        if buf.fence_pending() {
            let generation = layer.buffer_generation;
            let since = import
                .fence_waits
                .entry(uid)
                .or_insert((generation, Instant::now()));
            if since.0 != generation {
                *since = (generation, Instant::now());
            }
            if since.1.elapsed() < FENCE_TIMEOUT {
                import.retry = true;
                self.count(|f| f.fence_waits += 1);
                return;
            }
            let ino = buf.dmabuf().ino();
            import.log_once(ino, || {
                format!("dma-buf {ino}: fence still pending after 100 ms, shown anyway")
            });
        }
        import.fence_waits.remove(&uid);
        // Replaced while waiting for its fence: its successor comes with the next snapshot. If
        // already released without being superseded (damage-only commit on the same buffer, or
        // acked before the texture was lost), proceed without emitting a duplicate release.
        if !token.begin_gpu_read() && token.is_superseded() {
            return;
        }

        let (slot, existing_id) = if size_changed {
            (0, None)
        } else {
            let t = &self.textures[&uid];
            let slot = if t.last_drawn_slot == Some(t.active) {
                1 - t.active
            } else {
                t.active
            };
            (slot, (t.slots[slot] != 0).then_some(t.slots[slot]))
        };
        let (tex_id, needs_alloc) = match existing_id {
            Some(id) => (id, false),
            None => (unsafe { create_surface_texture() }, true),
        };

        let bytes = u64::from(w as u32) * u64::from(h as u32) * 4;
        if unsafe { self.copy_dmabuf(buf, tex_id, needs_alloc) } {
            copied.push((ack(), Arc::clone(buf.dmabuf())));
            self.count(|f| {
                f.import_layers += 1;
                f.avoided_bytes += bytes;
            });
        } else {
            if self.import.as_ref().is_some_and(|i| i.egl.is_some()) {
                self.count(|f| f.import_failures += 1);
            }
            let ok = unsafe { self.cpu_upload_dmabuf(buf, tex_id, needs_alloc) };
            // Release it either way: a buffer nothing can read must not stall the client.
            uploaded.push(ack());
            if !ok {
                if needs_alloc {
                    unsafe { glDeleteTextures(1, &tex_id) };
                }
                let ino = buf.dmabuf().ino();
                if let Some(import) = self.import.as_mut() {
                    import.log_once(ino, || format!("dma-buf {ino}: not readable, not shown"));
                }
                return;
            }
            self.count(|f| {
                f.cpu_layers += 1;
                f.upload_bytes += bytes;
            });
        }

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
                    width: w,
                    height: h,
                    generation: layer.buffer_generation,
                    content_serial: prev_serial.wrapping_add(1),
                },
            );
        } else if let Some(t) = self.textures.get_mut(&uid) {
            t.slots[slot] = tex_id;
            t.active = slot;
            t.generation = layer.buffer_generation;
            t.content_serial = t.content_serial.wrapping_add(1);
        }
    }

    /// Draws the buffer's image into `tex_id` (allocated here if `needs_alloc`). `false` if it
    /// has no usable image.
    unsafe fn copy_dmabuf(
        &mut self,
        buf: &DmaBufBuffer,
        tex_id: GLuint,
        needs_alloc: bool,
    ) -> bool {
        let (display, vao, vbo) = (self.display, self.vao, self.vbo);
        let Some(import) = self.import.as_mut() else {
            return false;
        };
        let (copy_2d, copy_external, fbo) = (import.copy_2d, import.copy_external, import.fbo);
        let image_target = match &import.egl {
            Some(egl) => egl.image_target_texture,
            None => return false,
        };
        let Some(img) = (unsafe { import.image(display, buf.dmabuf()) }) else {
            return false;
        };
        let (src, target, image, ahb_w, ahb_h) = (
            img.tex,
            img.target,
            img.image,
            img.ahb_width,
            img.ahb_height,
        );
        if ahb_w == 0 || ahb_h == 0 {
            return false;
        }
        let (w, h) = (buf.width(), buf.height());
        let u_max = (w as f32 / ahb_w as f32).clamp(0.0, 1.0);
        let v_max = (h as f32 / ahb_h as f32).clamp(0.0, 1.0);
        unsafe {
            glActiveTexture(GL_TEXTURE0);
            if needs_alloc {
                glBindTexture(GL_TEXTURE_2D, tex_id);
                upload_tex_rgba(w, h, Rect::new(0, 0, w, h), true, ptr::null());
            }
            // Unbind GL_TEXTURE_2D before attaching `tex_id` to the FBO so it is not bound on
            // unit 0 at the same time on the GL_TEXTURE_EXTERNAL_OES path.
            glBindTexture(GL_TEXTURE_2D, 0);
            glBindFramebuffer(GL_FRAMEBUFFER, fbo);
            glFramebufferTexture2D(
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                tex_id,
                0,
            );
            if glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE {
                glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, 0, 0);
                glBindFramebuffer(GL_FRAMEBUFFER, 0);
                return false;
            }
            glViewport(0, 0, w, h);
            glDisable(GL_BLEND);
            glUseProgram(if target == GL_TEXTURE_2D {
                copy_2d
            } else {
                copy_external
            });
            glBindTexture(target, src);
            // Respecify each time, so the driver samples what the guest wrote since.
            image_target(target, image);
            // Texture row 0 is the buffer's first row, as for wl_shm uploads: framebuffer row 0
            // (NDC y = -1) samples t = 0 and framebuffer row h (NDC y = +1) samples t = v_max,
            // cropping sub-sized buffers to the top-left `w x h` of the AHB.
            let verts: [f32; 16] = [
                -1.0, 1.0, 0.0, v_max, // top-left
                -1.0, -1.0, 0.0, 0.0, // bottom-left
                1.0, 1.0, u_max, v_max, // top-right
                1.0, -1.0, u_max, 0.0, // bottom-right
            ];
            glBindVertexArray(vao);
            glBindBuffer(GL_ARRAY_BUFFER, vbo);
            glBufferData(
                GL_ARRAY_BUFFER,
                size_of_val(&verts) as GLsizeiptr,
                verts.as_ptr().cast(),
                GL_STREAM_DRAW,
            );
            glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
            glBindVertexArray(0);
            glBindTexture(target, 0);
            glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, 0, 0);
            glBindFramebuffer(GL_FRAMEBUFFER, 0);
        }
        true
    }

    /// Reads the buffer through a CPU lock of its AHB (or its CPU mapping) into `tex_id`, as
    /// `wl_shm` bytes: `[B, G, R, A]`.
    unsafe fn cpu_upload_dmabuf(
        &mut self,
        buf: &DmaBufBuffer,
        tex_id: GLuint,
        needs_alloc: bool,
    ) -> bool {
        let (w, h) = (buf.width(), buf.height());
        let row = w as usize * 4;
        let stride = buf.stride() as usize;
        let len = (h as usize - 1) * stride + row;
        self.scratch.resize(row * h as usize, 0);
        let scratch = self.scratch.as_mut_ptr();
        let copy_rows = |base: *const u8| {
            for y in 0..h as usize {
                // SAFETY: rows lie within `len` bytes of `base`, which the caller checked.
                unsafe {
                    ptr::copy_nonoverlapping(base.add(y * stride), scratch.add(y * row), row)
                };
            }
        };
        let mut read = false;
        if let Some(ahb) = crate::gpu::ahb_of(buf.dmabuf().buffer()) {
            let ahb = ahb.as_ptr().cast::<AHardwareBuffer>();
            let mut address = ptr::null_mut();
            // SAFETY: the AHB lives as long as `buf`; the compositor checked the layout against
            // it (an image's stride and size, a BLOB's length).
            unsafe {
                if AHardwareBuffer_lock(
                    ahb,
                    AHB_USAGE_CPU_READ_OFTEN,
                    -1,
                    ptr::null(),
                    &mut address,
                ) == 0
                {
                    if !address.is_null() {
                        copy_rows(address.cast());
                        read = true;
                    }
                    AHardwareBuffer_unlock(ahb, ptr::null_mut());
                }
            }
        }
        if !read
            && let Some(mapping) = buf.dmabuf().buffer().mapping()
            && len <= mapping.size()
        {
            copy_rows(mapping.base().as_ptr());
            read = true;
        }
        if !read {
            return false;
        }
        if !is_bgra_format(buf.format()) {
            for px in self.scratch.chunks_exact_mut(4) {
                px.swap(0, 2);
            }
        }
        unsafe {
            glBindTexture(GL_TEXTURE_2D, tex_id);
            upload_tex_rgba(
                w,
                h,
                Rect::new(0, 0, w, h),
                needs_alloc,
                self.scratch.as_ptr().cast(),
            );
        }
        true
    }

    /// Fences this pass's copies: their buffers are released when the fence signals.
    pub(super) fn fence_copies(&mut self, copied: Vec<Copied>, uploaded: &mut Vec<Ack>) {
        let display = self.display;
        let Some(import) = self.import.as_mut() else {
            uploaded.extend(copied.into_iter().map(|(ack, _)| ack));
            return;
        };
        unsafe {
            if let Some((create, _, _)) = import.egl.as_ref().and_then(|e| e.sync) {
                let attribs = [EGL_NONE];
                let sync = create(display, EGL_SYNC_FENCE_KHR, attribs.as_ptr());
                glFlush();
                if !sync.is_null() {
                    let (acks, dmabufs): (Vec<_>, Vec<_>) = copied.into_iter().unzip();
                    import.inflight.push(Inflight {
                        sync,
                        acks,
                        _dmabufs: dmabufs,
                    });
                    return;
                }
            }
            glFinish();
        }
        uploaded.extend(copied.into_iter().map(|(ack, _)| ack));
    }

    /// The acks of copies whose fence has signaled.
    pub(super) fn poll_inflight(&mut self) -> Vec<Ack> {
        let display = self.display;
        let mut done = Vec::new();
        let Some(import) = self.import.as_mut() else {
            return done;
        };
        let Some((_, destroy, wait)) = import.egl.as_ref().and_then(|e| e.sync) else {
            return done;
        };
        import.inflight.retain_mut(|f| {
            // Not satisfied yet; anything else (signaled, or an error) ends the wait.
            if unsafe { wait(display, f.sync, 0, 0) } == EGL_TIMEOUT_EXPIRED_KHR {
                return true;
            }
            unsafe { destroy(display, f.sync) };
            done.append(&mut f.acks);
            false
        });
        done
    }

    pub(super) fn prune_imports(&mut self, live_uids: &HashSet<u64>) {
        let display = self.display;
        if let Some(import) = self.import.as_mut() {
            import.fence_waits.retain(|uid, _| live_uids.contains(uid));
            import.prune(display);
        }
    }

    /// Whether the most recent upload pass deferred at least one dma-buf layer on a pending guest
    /// fence.
    pub(super) fn imports_retrying(&self) -> bool {
        self.import.as_ref().is_some_and(|i| i.retry)
    }

    /// Whether the render thread should wake on its own: fences or copies are pending.
    pub(super) fn imports_pending(&self) -> bool {
        self.import
            .as_ref()
            .is_some_and(|i| i.retry || !i.inflight.is_empty())
    }

    /// Releases buffers whose copies are done, retries layers that waited for their fence, and
    /// asks for a VSync once they are in. Called only on idle poll wakes (not right before a
    /// VSync or dirty upload pass).
    pub(super) fn service_imports(&mut self, compositor: &Compositor, shared: &DisplayShared) {
        let Some(import) = self.import.as_ref() else {
            return;
        };
        if !import.retry {
            let acks = self.poll_inflight();
            if !acks.is_empty() {
                compositor.finish_frame_upload(&acks, None);
            }
            return;
        }
        let snapshot = compositor.snapshot();
        self.prepare_snapshot(compositor, &snapshot);
        if !self.imports_retrying() && !shared.frame_requested.swap(true, Ordering::AcqRel) {
            shared.notify_frame_requested();
        }
    }

    /// Waits for every pending copy and releases its buffer, before the context goes away.
    pub(super) fn finish_imports(&mut self, compositor: &Compositor) {
        let display = self.display;
        let Some(import) = self.import.as_mut() else {
            return;
        };
        if import.inflight.is_empty() {
            return;
        }
        unsafe { glFinish() };
        let mut acks = Vec::new();
        if let Some((_, destroy, _)) = import.egl.as_ref().and_then(|e| e.sync) {
            for mut f in import.inflight.drain(..) {
                unsafe { destroy(display, f.sync) };
                acks.append(&mut f.acks);
            }
        }
        compositor.finish_frame_upload(&acks, None);
    }
}
