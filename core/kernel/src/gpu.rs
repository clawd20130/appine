//! Host interface for a Venus render node. Each open file description owns one context.
use std::any::Any;
use std::os::fd::{OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::Arc;

use crate::errno::Errno;

/// `VIRTGPU_BLOB_FLAG_USE_MAPPABLE`: the guest maps the blob.
pub const BLOB_MAPPABLE: u32 = 1;
/// `VIRTGPU_BLOB_FLAG_USE_SHAREABLE`: the guest exports the blob as a dma-buf.
pub const BLOB_SHAREABLE: u32 = 2;

/// A renderer that has passed the host capability probe.
pub trait Renderer: Send + Sync {
    /// The Venus capset reported by the decoder packaged with this renderer.
    fn capset(&self) -> &[u8];
    /// Starts an independent command stream and resource table.
    fn open(&self) -> Result<Arc<dyn Context>, Errno>;
    /// The machine's dma-buf switch, fixed for the renderer's life: when on, guests may create
    /// shareable blobs, export and import them as dma-bufs (PRIME) and use their sync files.
    /// When off the render node is exactly the one without dma-buf support.
    fn dmabuf(&self) -> bool {
        false
    }
}

/// Operations on one renderer context. Calls can originate from different guest threads.
pub trait Context: Send + Sync {
    /// Creates a blob with the guest's `BLOB_*` flags: a coherent CPU mapping if it is mappable
    /// and the host buffer if it is shareable.
    fn create(&self, resource: u32, blob: u64, size: u64, flags: u32) -> Result<Blob, Errno>;
    /// Adds `resource` for a dma-buf another context (or this one) exported.
    fn import(
        &self,
        resource: u32,
        buffer: &Arc<dyn SharedBuffer>,
    ) -> Result<Arc<dyn Resource>, Errno>;
    /// Retains the supplied resources until the ring completes. An optional output fence
    /// becomes readable on retirement. Dropping the last resource reference releases it.
    fn submit(
        &self,
        ring: u32,
        command: &[u8],
        fence: bool,
        buffers: Vec<Arc<dyn Resource>>,
    ) -> Result<Option<OwnedFd>, Errno>;
}

/// What [`Context::create`] made.
pub struct Blob {
    /// Keeps the context's resource; dropping the last reference releases it.
    pub resource: Arc<dyn Resource>,
    /// Present if the blob is mappable.
    pub mapping: Option<Arc<dyn Mapping>>,
    /// Present if the blob is shareable.
    pub shared: Option<Arc<dyn SharedBuffer>>,
}

/// A resource in one context's table.
pub trait Resource: Send + Sync {}

/// A host buffer behind guest dma-bufs. It holds the host's own reference, so it outlives the
/// resources of every context and is used from compositor threads. The host downcasts it to its
/// own type through `Any`.
pub trait SharedBuffer: Any + Send + Sync {
    /// The guest-visible size: that of the blob that exported it.
    fn size(&self) -> u64;
    /// The coherent CPU mapping of a buffer created mappable.
    fn mapping(&self) -> Option<Arc<dyn Mapping>>;
}

/// CPU mapping shared by the renderer and the guest MMU.
///
/// # Safety
/// The address must remain page-aligned, readable and writable for the reported size until
/// the final owner drops it. The host must not create Rust references to the shared contents.
pub unsafe trait Mapping: Send + Sync {
    /// Base host address.
    fn base(&self) -> NonNull<u8>;
    /// Accessible bytes from the base.
    fn size(&self) -> usize;
    /// Optional shareable host file descriptor and byte offset backing this mapping so the
    /// native execution backend can `mmap(MAP_SHARED)` the exact same physical pages across
    /// processes with zero copies.
    ///
    /// Host page-size contract: when returning `Some((fd, offset))`, `offset` must be aligned to
    /// `appine_hal::page_size().max(4096)` and `fd` must cover at least
    /// `[offset, offset + self.size().next_multiple_of(host_page))` so native `ACT_MAP_FD`
    /// rounding to the host page size (e.g. 16 KiB) never fails with `EINVAL` or maps past EOF.
    /// Return `None` (checked via [`valid_backing_fd`]) when the backing descriptor does not meet
    /// these requirements.
    fn backing_fd(&self) -> Option<(RawFd, u64)> {
        None
    }
}

/// Returns the backing byte size of a mappable host fd (`memfd`, regular file, or `dma-buf`).
fn backing_fd_size(fd: RawFd) -> Option<u64> {
    let st = appine_hal::fstat(fd).ok()?;
    if st.st_size < 0 {
        return None;
    }
    let size = st.st_size as u64;
    // Regular files (including memfds) always report authoritative `st_size`. Non-regular fds such
    // as dma-bufs on older kernels may report `st_size == 0` while exposing their length via
    // `lseek(SEEK_END)`.
    if size > 0 || (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
        return Some(size);
    }
    appine_hal::lseek(fd, 0, libc::SEEK_END).ok()
}

/// Checks whether `fd` at `offset` can safely back a `MAP_SHARED` host mapping of `len` bytes
/// when the host rounds mapping lengths up to `host_page` bytes.
pub(crate) fn valid_backing_fd_for_page(
    fd: RawFd,
    offset: u64,
    len: usize,
    host_page: usize,
) -> bool {
    if fd < 0 || len == 0 || host_page < 4096 || !host_page.is_power_of_two() {
        return false;
    }
    if !offset.is_multiple_of(host_page as u64) {
        return false;
    }
    let Some(mapped_len) = len.checked_next_multiple_of(host_page) else {
        return false;
    };
    let Some(required_end) = offset.checked_add(mapped_len as u64) else {
        return false;
    };
    backing_fd_size(fd).is_some_and(|size| size >= required_end)
}

/// Checks whether `fd` at `offset` satisfies the [`Mapping::backing_fd`] host-page alignment and
/// backing-size contract for `len` bytes on the current host.
pub fn valid_backing_fd(fd: RawFd, offset: u64, len: usize) -> bool {
    let host_page = appine_hal::page_size().max(4096);
    valid_backing_fd_for_page(fd, offset, len, host_page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn memfd_of(len: usize) -> std::fs::File {
        let f = appine_hal::memfd(c"gpu-backing-test").expect("memfd");
        f.set_len(len as u64).expect("set_len");
        f
    }

    #[test]
    fn valid_backing_fd_enforces_host_page_alignment_and_size() {
        let f4k = memfd_of(4096);
        let f16k = memfd_of(16384);
        let f20k = memfd_of(20480);
        let f32k = memfd_of(32768);

        // 4 KiB host page accepts 4 KiB backing; 16 KiB host page rejects it to prevent past-EOF mmap.
        assert!(valid_backing_fd_for_page(f4k.as_raw_fd(), 0, 4096, 4096));
        assert!(!valid_backing_fd_for_page(f4k.as_raw_fd(), 0, 4096, 16384));

        // 16 KiB backing covers a 4 KiB guest mapping at offset 0 on a 16 KiB host.
        assert!(valid_backing_fd_for_page(f16k.as_raw_fd(), 0, 4096, 16384));
        // Unaligned offset is rejected.
        assert!(!valid_backing_fd_for_page(
            f16k.as_raw_fd(),
            4096,
            4096,
            16384
        ));

        // Sub-range at 16 KiB offset needs another full 16 KiB host page (32 KiB total).
        assert!(!valid_backing_fd_for_page(
            f20k.as_raw_fd(),
            16384,
            4096,
            16384
        ));
        assert!(valid_backing_fd_for_page(
            f32k.as_raw_fd(),
            16384,
            4096,
            16384
        ));

        // Edge cases: non-seekable pipe, empty length, negative fd, and offset overflow.
        let (r, _w) = appine_hal::pipe_nonblock().expect("pipe");
        assert!(!valid_backing_fd_for_page(r.as_raw_fd(), 0, 4096, 4096));
        assert!(!valid_backing_fd_for_page(f16k.as_raw_fd(), 0, 0, 4096));
        assert!(!valid_backing_fd_for_page(-1, 0, 4096, 4096));
        assert!(!valid_backing_fd_for_page(
            f16k.as_raw_fd(),
            u64::MAX - 4095,
            4096,
            4096
        ));
    }
}
