//! Host interface for a Venus render node. Each open file description owns one context.
use std::any::Any;
use std::os::fd::OwnedFd;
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
    fn backing_fd(&self) -> Option<(std::os::fd::RawFd, u64)> {
        None
    }
}
