//! Guest dma-bufs as `wl_buffer`s (`zwp_linux_dmabuf_v1` version 4), offered only by a
//! compositor made with a [`DmabufPlatform`] (`Compositor::new_with_dmabuf`): the host does that
//! when the GPU's dma-buf switch is on, so with it off no client sees the global.
//!
//! The buffers are the kernel's guest [`DmaBuf`]s, carried over the socket as
//! `HostFd::DmaBuf`; no host fd is involved. Every format is single-plane and LINEAR, and the
//! table and main device are fixed: the guest has one render node, `/dev/dri/renderD128`.

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use appine_kernel::dmabuf::DmaBuf;
use appine_kernel::errno::Errno;

use crate::shm::{BufferReleaseToken, ShmError};

/// `DRM_FORMAT_ARGB8888` (`AR24`): `[B, G, R, A]` in memory.
pub const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
/// `DRM_FORMAT_XRGB8888` (`XR24`): `[B, G, R, X]` in memory.
pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
/// `DRM_FORMAT_ABGR8888` (`AB24`): `[R, G, B, A]` in memory.
pub const DRM_FORMAT_ABGR8888: u32 = 0x3432_4241;
/// `DRM_FORMAT_XBGR8888` (`XB24`): `[R, G, B, X]` in memory.
pub const DRM_FORMAT_XBGR8888: u32 = 0x3432_4258;

/// The format table, in order: its indices are what `tranche_formats` sends.
pub const FORMATS: [u32; 4] = [
    DRM_FORMAT_ARGB8888,
    DRM_FORMAT_XRGB8888,
    DRM_FORMAT_ABGR8888,
    DRM_FORMAT_XBGR8888,
];

/// `DRM_FORMAT_MOD_LINEAR`, the only modifier offered.
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;
/// `DRM_FORMAT_MOD_INVALID`: "implicit modifier", which clients that bound before version 4
/// may send.
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;

/// `makedev(226, 128)`: the guest's `/dev/dri/renderD128`, both main and tranche device.
pub const MAIN_DEVICE: u64 = 0xE280;

/// Bytes per format table entry: `u32` format, `u32` padding, `u64` modifier.
pub const FORMAT_TABLE_ENTRY: usize = 16;

/// Whether `format` has no alpha channel.
pub fn is_opaque_format(format: u32) -> bool {
    matches!(format, DRM_FORMAT_XRGB8888 | DRM_FORMAT_XBGR8888)
}

/// Whether `format` keeps blue in its first byte (`AR24`, `XR24`), as `wl_shm` buffers do.
pub fn is_bgra_format(format: u32) -> bool {
    matches!(format, DRM_FORMAT_ARGB8888 | DRM_FORMAT_XRGB8888)
}

/// The format table that `format_table` maps: [`FORMATS`] with LINEAR, in native byte order.
pub fn format_table() -> Vec<u8> {
    let mut table = Vec::with_capacity(FORMATS.len() * FORMAT_TABLE_ENTRY);
    for format in FORMATS {
        table.extend_from_slice(&format.to_ne_bytes());
        table.extend_from_slice(&0u32.to_ne_bytes());
        table.extend_from_slice(&DRM_FORMAT_MOD_LINEAR.to_ne_bytes());
    }
    table
}

/// A sealed memfd holding [`format_table`], one per feedback object.
pub(crate) fn format_table_memfd() -> Result<(OwnedFd, u32), Errno> {
    let table = format_table();
    let fd = crate::keymap::sealed_memfd(c"appine-dmabuf-formats", &table)?;
    Ok((fd, table.len() as u32))
}

/// The host side of dma-buf import: whether the display can show a buffer. On Android this
/// compares the guest's layout with the AHB's (`AHardwareBuffer_describe`).
pub trait DmabufPlatform: Send + Sync {
    /// Called once per `create`/`create_immed` that passed the protocol checks, with plane 0's
    /// stride in bytes. `false` makes the compositor send `failed`.
    fn accepts(&self, dmabuf: &DmaBuf, format: u32, width: i32, height: i32, stride: u32) -> bool;
}

/// Whether an image of `width` by `height` with a row pitch of `stride` bytes fits an image
/// AHB of `desc_width` by `desc_height` whose rows are `desc_stride` pixels of 4 bytes, as the
/// Venus AHB export reports them (`rowPitch = stride * 4`).
pub fn ahb_layout_fits(
    width: i32,
    height: i32,
    stride: u32,
    desc_width: u32,
    desc_height: u32,
    desc_stride: u32,
) -> bool {
    width > 0
        && height > 0
        && width as u32 <= desc_width
        && width as u32 <= desc_stride
        && height as u32 <= desc_height
        && u64::from(stride) == u64::from(desc_stride) * 4
}

/// Whether an image of `width` by `height` with a row pitch of `stride` bytes fits a linear
/// `AHARDWAREBUFFER_FORMAT_BLOB` AHB (`desc_width` bytes, `desc_height == 1`, `desc_layers == 1`).
pub fn ahb_blob_fits(
    width: i32,
    height: i32,
    stride: u32,
    desc_width: u32,
    desc_height: u32,
    desc_layers: u32,
) -> bool {
    width > 0
        && height > 0
        && desc_height == 1
        && desc_layers == 1
        && u64::from(stride) >= u64::from(width as u32) * 4
        && u64::from(stride)
            .checked_mul(u64::from(height as u32))
            .is_some_and(|n| n <= u64::from(desc_width))
}

/// A `wl_buffer` made from one guest dma-buf: plane 0 at offset 0, LINEAR.
#[derive(Debug)]
pub struct DmaBufBuffer {
    dmabuf: Arc<DmaBuf>,
    format: u32,
    width: i32,
    height: i32,
    stride: u32,
    release: BufferReleaseToken,
}

impl DmaBufBuffer {
    pub(crate) fn new(
        dmabuf: Arc<DmaBuf>,
        format: u32,
        width: i32,
        height: i32,
        stride: u32,
        release: BufferReleaseToken,
    ) -> Self {
        Self {
            dmabuf,
            format,
            width,
            height,
            stride,
            release,
        }
    }

    /// The guest dma-buf, which holds the host buffer (on Android, its AHB).
    pub fn dmabuf(&self) -> &Arc<DmaBuf> {
        &self.dmabuf
    }

    /// The DRM fourcc, one of [`FORMATS`].
    pub fn format(&self) -> u32 {
        self.format
    }

    pub fn width(&self) -> i32 {
        self.width
    }

    pub fn height(&self) -> i32 {
        self.height
    }

    /// Plane 0's row pitch in bytes.
    pub fn stride(&self) -> u32 {
        self.stride
    }

    pub fn is_opaque_format(&self) -> bool {
        is_opaque_format(self.format)
    }

    pub fn release_token(&self) -> &BufferReleaseToken {
        &self.release
    }

    pub(crate) fn clone_for_attach(&self) -> Self {
        Self {
            dmabuf: Arc::clone(&self.dmabuf),
            format: self.format,
            width: self.width,
            height: self.height,
            stride: self.stride,
            release: BufferReleaseToken::new(self.release.client_id, self.release.object_id),
        }
    }

    /// Whether the fence the guest attached last (`DMA_BUF_IOCTL_IMPORT_SYNC_FILE`) has not
    /// signaled yet: then its rendering may still be writing the buffer. A buffer without a
    /// fence, or whose fence cannot be read, counts as ready.
    pub fn fence_pending(&self) -> bool {
        let Ok(Some(fence)) = self.dmabuf.fence() else {
            return false;
        };
        // A guest dma-buf's fence is readable once it has signaled, as a sync_file is.
        let mut fds = [(fence.as_raw_fd(), libc::POLLIN, 0)];
        appine_hal::poll(&mut fds, Some(std::time::Duration::ZERO)) == Ok(0)
    }

    /// The whole buffer as tightly packed RGBA8888 (alpha `0xff` for opaque formats), read
    /// through the host buffer's CPU mapping. [`ShmError::NotMapped`] if it has none.
    pub fn read_full_rgba(&self) -> Result<Vec<u8>, ShmError> {
        let mapping = self.dmabuf.buffer().mapping().ok_or(ShmError::NotMapped)?;
        let row = self.width as usize * 4;
        let stride = self.stride as usize;
        let end = (self.height as usize - 1)
            .checked_mul(stride)
            .and_then(|n| n.checked_add(row))
            .ok_or(ShmError::OutOfBounds)?;
        if end > mapping.size() {
            return Err(ShmError::OutOfBounds);
        }
        let mut out = vec![0u8; row * self.height as usize];
        for (y, dst) in out.chunks_exact_mut(row).enumerate() {
            // SAFETY: the rows lie inside the mapping (checked above), which stays mapped while
            // `mapping` lives. The bytes are copied, never referenced: the guest may write them.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    mapping.base().as_ptr().add(y * stride),
                    dst.as_mut_ptr(),
                    row,
                );
            }
        }
        if is_bgra_format(self.format) {
            crate::shm::bgra_to_rgba_in_place(&mut out, self.is_opaque_format());
        } else if self.is_opaque_format() {
            for px in out.chunks_exact_mut(4) {
                px[3] = 0xff;
            }
        }
        Ok(out)
    }
}
