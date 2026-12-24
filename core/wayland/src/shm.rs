//! Safe `wl_shm_pool` and `wl_buffer` backing with 16 KiB page alignment and `SIGBUS` defense.
//!
//! - Pools whose backing `memfd` has host `F_SEAL_SHRINK` set, or whose fd arrived from
//!   `appine-kernel` with a [`ShmGuard`] serializing kernel/host truncations, are mapped read-only
//!   (`PROT_READ`, `MAP_SHARED`) aligned to `appine_hal::page_size()` for true zero-copy reads that
//!   cannot raise `SIGBUS`.
//! - Unsealed, unguarded fds (such as standalone test fds) are read via upfront `fstat` validation
//!   and `appine_hal::pread`, so a client that calls `ftruncate` to shrink a committed buffer
//!   produces a clean [`ShmError::Truncated`] instead of killing the host process with `SIGBUS`.
//! - `wp_single_pixel_buffer_manager_v1` buffers ([`SinglePixelBuffer`]) hold their one pixel in
//!   memory and share the [`SurfaceBuffer`] commit, release, and render paths.

use std::fmt;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};

use appine_kernel::display::ShmGuard;

use crate::dmabuf::DmaBufBuffer;
use crate::protocol::wl_shm;
use crate::scene::Rect;

/// Supported `wl_shm` pixel formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmFormat {
    /// 32-bit premultiplied ARGB (`[B, G, R, A]` in little-endian memory).
    Argb8888,
    /// 32-bit opaque XRGB (`[B, G, R, X]` in little-endian memory; alpha treated as `0xff`).
    Xrgb8888,
}

impl ShmFormat {
    pub fn from_wl(raw: u32) -> Option<Self> {
        match raw {
            wl_shm::FORMAT_ARGB8888 => Some(Self::Argb8888),
            wl_shm::FORMAT_XRGB8888 => Some(Self::Xrgb8888),
            _ => None,
        }
    }

    pub fn is_opaque(self) -> bool {
        matches!(self, Self::Xrgb8888)
    }
}

/// Errors encountered while validating, mapping, or reading `wl_shm` memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShmError {
    InvalidSize,
    InvalidFormat(u32),
    InvalidStride,
    OutOfBounds,
    Truncated,
    Io(i32),
    /// A dma-buf buffer whose memory the host cannot map.
    NotMapped,
}

impl fmt::Display for ShmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => write!(f, "invalid wl_shm_pool size"),
            Self::InvalidFormat(fmt_id) => write!(f, "unsupported wl_shm format {fmt_id}"),
            Self::InvalidStride => write!(f, "invalid wl_shm buffer dimensions or stride"),
            Self::OutOfBounds => write!(f, "wl_shm buffer exceeds pool bounds"),
            Self::Truncated => write!(f, "wl_shm backing file was truncated"),
            Self::Io(e) => write!(f, "wl_shm host I/O error {e}"),
            Self::NotMapped => write!(f, "dma-buf buffer is not CPU-readable"),
        }
    }
}

struct SharedMapping {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: `SharedMapping` is a read-only `MAP_SHARED` mapping whose lifetime is owned by
// `ShmPool` behind an `RwLock`.
unsafe impl Send for SharedMapping {}
unsafe impl Sync for SharedMapping {}

impl Drop for SharedMapping {
    fn drop(&mut self) {
        // SAFETY: `base` and `len` come from `mmap_shared_ro` below.
        unsafe { appine_hal::unmap(self.base, self.len) };
    }
}

fn mmap_shared_ro(fd: i32, size: usize) -> Result<SharedMapping, i32> {
    let page = appine_hal::page_size();
    let map_len = size.div_ceil(page).checked_mul(page).ok_or(libc::ENOMEM)?;
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    let base = NonNull::new(ptr.cast::<u8>()).expect("mmap returned NULL");
    Ok(SharedMapping { base, len: map_len })
}

fn is_sealed_no_shrink(fd: i32) -> bool {
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    seals >= 0 && (seals & libc::F_SEAL_SHRINK) != 0
}

fn verify_backing_size(
    raw_fd: i32,
    guard: Option<&ShmGuard>,
    min_size: usize,
) -> Result<(), ShmError> {
    if let Some(g) = guard {
        let cur = g.refresh_size(raw_fd).map_err(ShmError::Io)?;
        if cur < (min_size as u64) {
            return Err(ShmError::Truncated);
        }
    } else {
        let st = appine_hal::fstat(raw_fd).map_err(ShmError::Io)?;
        if st.st_size < 0 || (st.st_size as u64) < (min_size as u64) {
            return Err(ShmError::Truncated);
        }
    }
    Ok(())
}

/// Backing storage for a `wl_shm_pool`.
pub struct ShmPool {
    // Drop order matters: unmap before releasing the shrink guard or closing the fd.
    mapping: Option<SharedMapping>,
    guard: Option<ShmGuard>,
    fd: OwnedFd,
    size: usize,
    sealed_no_shrink: bool,
}

impl ShmPool {
    /// Validates `size` against the host fd's `st_size` and creates a pool handle.
    pub fn new(fd: OwnedFd, size: i32) -> Result<Self, ShmError> {
        Self::new_with_guard(fd, size, None)
    }

    /// Validates `size` against the host fd's `st_size` and creates a pool handle, using `guard`
    /// (when present) to safely enable zero-copy `MAP_SHARED` access even on unsealed guest files.
    pub fn new_with_guard(
        fd: OwnedFd,
        size: i32,
        guard: Option<ShmGuard>,
    ) -> Result<Self, ShmError> {
        if size <= 0 {
            return Err(ShmError::InvalidSize);
        }
        let size = size as usize;
        let st = appine_hal::fstat(fd.as_raw_fd()).map_err(ShmError::Io)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(ShmError::Io(libc::EINVAL));
        }
        verify_backing_size(fd.as_raw_fd(), guard.as_ref(), size)?;

        let sealed_no_shrink = is_sealed_no_shrink(fd.as_raw_fd());
        let mapping = if sealed_no_shrink || guard.is_some() {
            Some(mmap_shared_ro(fd.as_raw_fd(), size).map_err(ShmError::Io)?)
        } else {
            None
        };

        Ok(Self {
            mapping,
            guard,
            fd,
            size,
            sealed_no_shrink,
        })
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn is_sealed_no_shrink(&self) -> bool {
        self.sealed_no_shrink
    }

    /// Returns `true` when this pool is backed by a read-only `MAP_SHARED` mapping (either host
    /// `F_SEAL_SHRINK` or kernel [`ShmGuard`]).
    pub fn is_zero_copy(&self) -> bool {
        self.mapping.is_some()
    }

    /// Grows the pool to `new_size` bytes (`wl_shm_pool.resize` forbids shrinking).
    pub fn resize(&mut self, new_size: i32) -> Result<(), ShmError> {
        if new_size < 0 {
            return Err(ShmError::InvalidSize);
        }
        let new_size = new_size as usize;
        if new_size < self.size {
            return Err(ShmError::InvalidSize);
        }
        if new_size == self.size {
            return Ok(());
        }
        verify_backing_size(self.fd.as_raw_fd(), self.guard.as_ref(), new_size)?;
        if self.sealed_no_shrink || self.guard.is_some() {
            let new_map = mmap_shared_ro(self.fd.as_raw_fd(), new_size).map_err(ShmError::Io)?;
            self.mapping = Some(new_map);
        }
        self.size = new_size;
        Ok(())
    }

    /// Borrows the mapped byte range `[offset .. offset + len]` when backed by a safe `MAP_SHARED`
    /// mapping (host `F_SEAL_SHRINK` or kernel [`ShmGuard`]).
    fn access_mapped<R>(
        &self,
        offset: usize,
        len: usize,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Option<Result<R, ShmError>> {
        let map = self.mapping.as_ref()?;
        let Some(end) = offset.checked_add(len) else {
            return Some(Err(ShmError::OutOfBounds));
        };
        if end > self.size {
            return Some(Err(ShmError::OutOfBounds));
        }
        if self.sealed_no_shrink {
            // SAFETY: `sealed_no_shrink` guarantees the mapping cannot raise SIGBUS within
            // `self.size`.
            let slice = unsafe { std::slice::from_raw_parts(map.base.as_ptr().add(offset), len) };
            return Some(Ok(f(slice)));
        }
        if let Some(ref g) = self.guard {
            return match g.read_if_at_least(end, || {
                // SAFETY: `ShmGuard` serializes kernel/host truncations of this inode and confirmed
                // tracked size `>= end`, while `map.len >= self.size >= end`.
                let slice =
                    unsafe { std::slice::from_raw_parts(map.base.as_ptr().add(offset), len) };
                f(slice)
            }) {
                Some(r) => Some(Ok(r)),
                None => Some(Err(ShmError::Truncated)),
            };
        }
        None
    }

    /// Reads `[offset .. offset + dst.len()]` via `pread` without an extra `fstat` (caller must
    /// validate bounds and file size first).
    fn pread_exact(&self, offset: usize, dst: &mut [u8]) -> Result<(), ShmError> {
        let mut done = 0usize;
        while done < dst.len() {
            let off = (offset + done) as u64;
            match appine_hal::pread(self.fd.as_raw_fd(), &mut dst[done..], off) {
                Ok(0) => return Err(ShmError::Truncated),
                Ok(n) => done += n,
                Err(e) if e == libc::EINTR => continue,
                Err(e) => return Err(ShmError::Io(e)),
            }
        }
        Ok(())
    }
}

/// [`BufferReleaseToken`] states: low bits track pending / GPU-reading / released; the high bit
/// records whether a newer commit (or surface destroy) superseded this buffer attachment.
const TOKEN_PENDING: u8 = 0;
const TOKEN_READING: u8 = 1;
const TOKEN_RELEASED: u8 = 2;
const TOKEN_PHASE_MASK: u8 = 0x3;
const TOKEN_SUPERSEDED: u8 = 1 << 2;

/// Identifies a client's `wl_buffer` object so the compositor can emit `wl_buffer.release` once
/// the host renderer has uploaded its pixels.
#[derive(Debug, Clone)]
pub struct BufferReleaseToken {
    pub(crate) client_id: u64,
    pub(crate) object_id: u32,
    state: Arc<AtomicU8>,
}

impl BufferReleaseToken {
    pub fn new(client_id: u64, object_id: u32) -> Self {
        Self {
            client_id,
            object_id,
            state: Arc::new(AtomicU8::new(TOKEN_PENDING)),
        }
    }

    /// Marks this token released (preserving the superseded bit), returning `true` only on the
    /// first transition to released.
    pub(crate) fn claim_release(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & TOKEN_PHASE_MASK) == TOKEN_RELEASED {
                return false;
            }
            let next = (cur & TOKEN_SUPERSEDED) | TOKEN_RELEASED;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Marks this token superseded (replaced by a newer commit or surface destroy) and releases it
    /// unless the host GPU still reads it ([`Self::begin_gpu_read`]), in which case the renderer's
    /// upload ack releases it later.
    pub(crate) fn claim_release_unless_reading(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let phase = cur & TOKEN_PHASE_MASK;
            let (next, released_now) = match phase {
                TOKEN_PENDING => (TOKEN_RELEASED | TOKEN_SUPERSEDED, true),
                TOKEN_READING => (TOKEN_READING | TOKEN_SUPERSEDED, false),
                _ => (cur | TOKEN_SUPERSEDED, false),
            };
            if cur == next {
                return false;
            }
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return released_now,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn is_released(&self) -> bool {
        (self.state.load(Ordering::Acquire) & TOKEN_PHASE_MASK) == TOKEN_RELEASED
    }

    /// Whether this buffer was replaced by a newer commit or its surface was destroyed. A
    /// released token that is not superseded still backs the surface's current committed state
    /// (for example on a damage-only or metadata-only commit, or after an EGL context recreate).
    pub fn is_superseded(&self) -> bool {
        (self.state.load(Ordering::Acquire) & TOKEN_SUPERSEDED) != 0
    }

    /// Marks the buffer as read by GPU work that has not finished yet (a dma-buf copy), so that
    /// a commit replacing it does not release it: the renderer's upload ack does, once that work
    /// is done. Returns `false` if the buffer was already released or superseded.
    pub fn begin_gpu_read(&self) -> bool {
        match self.state.compare_exchange(
            TOKEN_PENDING,
            TOKEN_READING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => true,
            Err(state) => state == TOKEN_READING,
        }
    }

    /// Whether GPU work started by [`Self::begin_gpu_read`] still awaits its upload ack.
    pub fn is_gpu_reading(&self) -> bool {
        (self.state.load(Ordering::Acquire) & TOKEN_PHASE_MASK) == TOKEN_READING
    }
}

/// Immutable geometry and pool reference for a `wl_shm` `wl_buffer`.
#[derive(Clone)]
pub struct ShmBuffer {
    pool: Arc<RwLock<ShmPool>>,
    offset: usize,
    width: i32,
    height: i32,
    stride: usize,
    format: ShmFormat,
    release: BufferReleaseToken,
}

impl fmt::Debug for ShmBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmBuffer")
            .field("offset", &self.offset)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("stride", &self.stride)
            .field("format", &self.format)
            .finish()
    }
}

impl ShmBuffer {
    /// Validates parameters against `pool` and creates a `ShmBuffer`.
    pub fn new(
        pool: Arc<RwLock<ShmPool>>,
        offset: i32,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
        release: BufferReleaseToken,
    ) -> Result<Self, ShmError> {
        let format = ShmFormat::from_wl(format).ok_or(ShmError::InvalidFormat(format))?;
        if offset < 0 || width <= 0 || height <= 0 || stride <= 0 {
            return Err(ShmError::InvalidStride);
        }
        let min_stride = (width as usize)
            .checked_mul(4)
            .ok_or(ShmError::InvalidStride)?;
        let stride_u = stride as usize;
        if stride_u < min_stride {
            return Err(ShmError::InvalidStride);
        }
        let byte_len = (height as usize)
            .checked_mul(stride_u)
            .ok_or(ShmError::OutOfBounds)?;
        let end = (offset as usize)
            .checked_add(byte_len)
            .ok_or(ShmError::OutOfBounds)?;
        let guard = pool.read().unwrap_or_else(|e| e.into_inner());
        if end > guard.size() {
            return Err(ShmError::OutOfBounds);
        }
        drop(guard);

        Ok(Self {
            pool,
            offset: offset as usize,
            width,
            height,
            stride: stride_u,
            format,
            release,
        })
    }

    pub fn width(&self) -> i32 {
        self.width
    }

    pub fn height(&self) -> i32 {
        self.height
    }

    pub fn stride(&self) -> usize {
        self.stride
    }

    pub fn format(&self) -> ShmFormat {
        self.format
    }

    pub fn release_token(&self) -> &BufferReleaseToken {
        &self.release
    }

    /// Returns a clone of this buffer with a fresh unreleased [`BufferReleaseToken`], used each
    /// time a client attaches a buffer to a `wl_surface` so reused buffers receive a matching
    /// `wl_buffer.release` event per commit.
    pub fn clone_for_attach(&self) -> Self {
        Self {
            pool: Arc::clone(&self.pool),
            offset: self.offset,
            width: self.width,
            height: self.height,
            stride: self.stride,
            format: self.format,
            release: BufferReleaseToken::new(self.release.client_id, self.release.object_id),
        }
    }

    /// Returns `true` when this buffer's pool supports zero-copy `MAP_SHARED` access.
    pub fn is_zero_copy(&self) -> bool {
        self.pool
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_zero_copy()
    }

    /// Validates that the backing file has not been truncated below this buffer's end offset.
    pub fn validate_backing_size(&self) -> Result<(), ShmError> {
        let pool = self.pool.read().unwrap_or_else(|e| e.into_inner());
        let len = (self.height as usize)
            .checked_mul(self.stride)
            .ok_or(ShmError::OutOfBounds)?;
        let end = self.offset.checked_add(len).ok_or(ShmError::OutOfBounds)?;
        if end > pool.size() {
            return Err(ShmError::OutOfBounds);
        }
        if pool.sealed_no_shrink {
            return Ok(());
        }
        if let Some(ref g) = pool.guard {
            if (g.tracked_size() as u128) < (end as u128) {
                return Err(ShmError::Truncated);
            }
            return Ok(());
        }
        let st = appine_hal::fstat(pool.fd.as_raw_fd()).map_err(ShmError::Io)?;
        if st.st_size < 0 || (st.st_size as u64) < (end as u64) {
            return Err(ShmError::Truncated);
        }
        Ok(())
    }

    /// Borrows the zero-copy mapped buffer slice (`height * stride` bytes) directly when the
    /// backing pool is mapped (either host `F_SEAL_SHRINK` or kernel [`ShmGuard`]).
    ///
    /// Returns:
    /// - `None` when the pool is unmapped (unsealed without kernel guard), so callers should use
    ///   [`Self::read_rect_bgra`].
    /// - `Some(Err(ShmError::Truncated))` when a kernel-guarded backing file was shrunk below this
    ///   buffer's end.
    /// - `Some(Ok(r))` after running `f` with `SIGBUS`-safe zero-copy bytes.
    pub fn try_with_mapped_bytes<R>(
        &self,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Option<Result<R, ShmError>> {
        let len = (self.height as usize).checked_mul(self.stride)?;
        let pool = self.pool.read().unwrap_or_else(|e| e.into_inner());
        pool.access_mapped(self.offset, len, f)
    }

    /// Borrows the zero-copy mapped buffer slice (`height * stride` bytes) directly when the
    /// backing memfd is sealed with `F_SEAL_SHRINK`. Returns `None` for unsealed pools.
    pub fn with_sealed_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let len = (self.height as usize).checked_mul(self.stride)?;
        let pool = self.pool.read().unwrap_or_else(|e| e.into_inner());
        if !pool.sealed_no_shrink {
            return None;
        }
        pool.access_mapped(self.offset, len, f).and_then(Result::ok)
    }

    /// Reads a sub-rectangle of pixels in raw little-endian Wayland byte order (`BGRA`/`BGRX`),
    /// tightly packed (`rect.width * 4` bytes per row), into `out`.
    pub fn read_rect_bgra(&self, rect: Rect, out: &mut Vec<u8>) -> Result<(), ShmError> {
        let bounds = Rect::new(0, 0, self.width, self.height);
        let clipped = rect.intersect(bounds);
        if clipped.is_empty() {
            out.clear();
            return Ok(());
        }
        let w = clipped.width as usize;
        let h = clipped.height as usize;
        let row_bytes = w * 4;
        let x_bytes = (clipped.x as usize) * 4;
        let start_off = self
            .offset
            .checked_add((clipped.y as usize) * self.stride + x_bytes)
            .ok_or(ShmError::OutOfBounds)?;
        let span = (h - 1)
            .checked_mul(self.stride)
            .and_then(|s| s.checked_add(row_bytes))
            .ok_or(ShmError::OutOfBounds)?;
        let end_off = start_off.checked_add(span).ok_or(ShmError::OutOfBounds)?;

        let pool = self.pool.read().unwrap_or_else(|e| e.into_inner());
        if end_off > pool.size() {
            return Err(ShmError::OutOfBounds);
        }

        if let Some(res) = pool.access_mapped(start_off, span, |src| {
            out.resize(row_bytes * h, 0);
            if x_bytes == 0 && row_bytes == self.stride {
                out.copy_from_slice(src);
            } else {
                for row in 0..h {
                    let src_off = row * self.stride;
                    let dst_off = row * row_bytes;
                    out[dst_off..dst_off + row_bytes]
                        .copy_from_slice(&src[src_off..src_off + row_bytes]);
                }
            }
        }) {
            return res;
        }

        // Unsealed, unguarded fd: one upfront fstat check, then either one contiguous pread (with
        // in-place forward compaction for wide partial rects) or per-row pread for narrow strips.
        let st = appine_hal::fstat(pool.fd.as_raw_fd()).map_err(ShmError::Io)?;
        if st.st_size < 0 || (st.st_size as u64) < (end_off as u64) {
            return Err(ShmError::Truncated);
        }
        if (x_bytes == 0 && row_bytes == self.stride) || h == 1 {
            out.resize(row_bytes * h, 0);
            pool.pread_exact(start_off, out)?;
        } else if row_bytes.saturating_mul(2) >= self.stride {
            out.resize(span, 0);
            pool.pread_exact(start_off, out)?;
            for row in 1..h {
                let src_off = row * self.stride;
                let dst_off = row * row_bytes;
                out.copy_within(src_off..src_off + row_bytes, dst_off);
            }
            out.truncate(row_bytes * h);
        } else {
            out.resize(row_bytes * h, 0);
            for row in 0..h {
                let src_off = start_off + row * self.stride;
                let dst_off = row * row_bytes;
                pool.pread_exact(src_off, &mut out[dst_off..dst_off + row_bytes])?;
            }
        }
        Ok(())
    }

    /// Reads the entire buffer and converts it to tightly-packed RGBA8888 (`[R, G, B, A]`),
    /// setting alpha to `0xff` for `XRGB8888`.
    pub fn read_full_rgba(&self) -> Result<Vec<u8>, ShmError> {
        let mut raw = Vec::new();
        self.read_rect_bgra(Rect::new(0, 0, self.width, self.height), &mut raw)?;
        bgra_to_rgba_in_place(&mut raw, self.format.is_opaque());
        Ok(raw)
    }
}

/// Converts tightly-packed little-endian `BGRA`/`BGRX` pixels to `RGBA8888` in place.
pub fn bgra_to_rgba_in_place(pixels: &mut [u8], force_opaque: bool) {
    for px in pixels.chunks_exact_mut(4) {
        px.swap(0, 2);
        if force_opaque {
            px[3] = 0xff;
        }
    }
}

/// 1×1 `wl_buffer` created by `wp_single_pixel_buffer_manager_v1.create_u32_rgba_buffer`: one
/// premultiplied RGBA pixel with 32 bits per channel, usually scaled up with `wp_viewport`.
#[derive(Debug, Clone)]
pub struct SinglePixelBuffer {
    rgba: [u32; 4],
    release: BufferReleaseToken,
}

impl SinglePixelBuffer {
    pub fn new(rgba: [u32; 4], release: BufferReleaseToken) -> Self {
        Self { rgba, release }
    }

    /// Premultiplied `[R, G, B, A]`, `u32::MAX` being 1.0.
    pub fn rgba(&self) -> [u32; 4] {
        self.rgba
    }

    /// The pixel as 8-bit premultiplied `[R, G, B, A]`, rounded to nearest.
    pub fn rgba8(&self) -> [u8; 4] {
        let max = u64::from(u32::MAX);
        self.rgba
            .map(|c| ((u64::from(c) * 255 + max / 2) / max) as u8)
    }

    pub fn is_opaque(&self) -> bool {
        self.rgba[3] == u32::MAX
    }

    pub fn release_token(&self) -> &BufferReleaseToken {
        &self.release
    }

    /// Same as [`ShmBuffer::clone_for_attach`].
    pub fn clone_for_attach(&self) -> Self {
        Self {
            rgba: self.rgba,
            release: BufferReleaseToken::new(self.release.client_id, self.release.object_id),
        }
    }
}

/// Host-visible committed surface buffer: `wl_shm` memory, a guest dma-buf
/// (`zwp_linux_dmabuf_v1`, only with the GPU's dma-buf switch on), or one pixel
/// (`wp_single_pixel_buffer_manager_v1`).
#[derive(Debug, Clone)]
pub enum SurfaceBuffer {
    Shm(Arc<ShmBuffer>),
    DmaBuf(Arc<DmaBufBuffer>),
    SinglePixel(Arc<SinglePixelBuffer>),
}

impl SurfaceBuffer {
    pub fn width(&self) -> i32 {
        match self {
            Self::Shm(b) => b.width(),
            Self::DmaBuf(b) => b.width(),
            Self::SinglePixel(_) => 1,
        }
    }

    pub fn height(&self) -> i32 {
        match self {
            Self::Shm(b) => b.height(),
            Self::DmaBuf(b) => b.height(),
            Self::SinglePixel(_) => 1,
        }
    }

    pub fn is_opaque_format(&self) -> bool {
        match self {
            Self::Shm(b) => b.format().is_opaque(),
            Self::DmaBuf(b) => b.is_opaque_format(),
            Self::SinglePixel(b) => b.is_opaque(),
        }
    }

    /// Returns the `wl_shm` buffer, or `None` for a buffer of another kind.
    pub fn as_shm(&self) -> Option<&ShmBuffer> {
        match self {
            Self::Shm(b) => Some(b.as_ref()),
            Self::DmaBuf(_) | Self::SinglePixel(_) => None,
        }
    }

    /// The dma-buf buffer, or `None` for a buffer of another kind.
    pub fn as_dmabuf(&self) -> Option<&Arc<DmaBufBuffer>> {
        match self {
            Self::DmaBuf(b) => Some(b),
            Self::Shm(_) | Self::SinglePixel(_) => None,
        }
    }

    pub fn release_token(&self) -> &BufferReleaseToken {
        match self {
            Self::Shm(b) => b.release_token(),
            Self::DmaBuf(b) => b.release_token(),
            Self::SinglePixel(b) => b.release_token(),
        }
    }

    /// Returns a clone with a fresh unreleased [`BufferReleaseToken`] (see
    /// [`ShmBuffer::clone_for_attach`]), made by each `wl_surface.attach`.
    pub fn clone_for_attach(&self) -> Self {
        match self {
            Self::Shm(b) => Self::Shm(Arc::new(b.clone_for_attach())),
            Self::DmaBuf(b) => Self::DmaBuf(Arc::new(b.clone_for_attach())),
            Self::SinglePixel(b) => Self::SinglePixel(Arc::new(b.clone_for_attach())),
        }
    }

    /// See [`ShmBuffer::validate_backing_size`]. A dma-buf's size cannot change, and single-pixel
    /// buffers have no backing file.
    pub fn validate_backing_size(&self) -> Result<(), ShmError> {
        match self {
            Self::Shm(b) => b.validate_backing_size(),
            Self::DmaBuf(_) | Self::SinglePixel(_) => Ok(()),
        }
    }

    /// See [`ShmBuffer::read_rect_bgra`]: tightly packed little-endian `BGRA` pixels of `rect`
    /// clipped to the buffer. A dma-buf is never read by rectangles (the Android host imports it
    /// or reads it whole, the software renderer uses [`Self::read_full_rgba`]):
    /// [`ShmError::NotMapped`].
    pub fn read_rect_bgra(&self, rect: Rect, out: &mut Vec<u8>) -> Result<(), ShmError> {
        match self {
            Self::Shm(b) => b.read_rect_bgra(rect, out),
            Self::DmaBuf(_) => Err(ShmError::NotMapped),
            Self::SinglePixel(b) => {
                out.clear();
                if !rect.intersect(Rect::new(0, 0, 1, 1)).is_empty() {
                    let [r, g, bl, a] = b.rgba8();
                    out.extend_from_slice(&[bl, g, r, a]);
                }
                Ok(())
            }
        }
    }

    /// The whole buffer as tightly packed RGBA8888 (alpha `0xff` for opaque formats).
    pub fn read_full_rgba(&self) -> Result<Vec<u8>, ShmError> {
        match self {
            Self::Shm(b) => b.read_full_rgba(),
            Self::DmaBuf(b) => b.read_full_rgba(),
            Self::SinglePixel(b) => Ok(b.rgba8().to_vec()),
        }
    }
}
