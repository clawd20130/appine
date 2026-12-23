//! Guest dma-bufs: the files `DRM_IOCTL_PRIME_HANDLE_TO_FD` makes for a shareable blob
//! (`syscall/gpu.rs`). They are not host fds. Every export, import and Wayland send of one host
//! buffer shares one [`DmaBuf`], so its inode number is the buffer's identity.
use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use appine_engine::PAGE_SIZE;

use crate::errno::Errno;
use crate::gpu::{Mapping, SharedBuffer};

/// `DMA_BUF_NAME_LEN`: a name `DMA_BUF_SET_NAME` keeps, with its NUL.
pub(crate) const NAME_LEN: usize = 32;

/// One host buffer as the guest's dma-buf files see it.
pub struct DmaBuf {
    ino: u64,
    buffer: Arc<dyn SharedBuffer>,
    /// The fence `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` attached last. Only the latest is kept.
    fence: Mutex<Option<OwnedFd>>,
    /// Set by `DMA_BUF_SET_NAME`, without the NUL.
    name: Mutex<Vec<u8>>,
}

impl std::fmt::Debug for DmaBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmaBuf")
            .field("ino", &self.ino)
            .field("size", &self.size())
            .finish()
    }
}

pub(crate) fn host_errno(e: std::io::Error) -> Errno {
    e.raw_os_error().map_or(Errno::EIO, Errno)
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl DmaBuf {
    pub fn new(buffer: Arc<dyn SharedBuffer>) -> Arc<Self> {
        // Inode 1 is every other anonymous inode's (fs.rs `file_stat_attrs`).
        static NEXT: AtomicU64 = AtomicU64::new(2);
        Arc::new(Self {
            ino: NEXT.fetch_add(1, Ordering::Relaxed),
            buffer,
            fence: Mutex::new(None),
            name: Mutex::new(Vec::new()),
        })
    }

    /// The inode number fstat reports, unique to the buffer.
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// The size fstat and `lseek(SEEK_END)` report.
    pub fn size(&self) -> u64 {
        self.buffer.size()
    }

    /// The host buffer.
    pub fn buffer(&self) -> &Arc<dyn SharedBuffer> {
        &self.buffer
    }

    /// The fence to export: a duplicate of the attached one, if any.
    pub fn fence(&self) -> Result<Option<OwnedFd>, Errno> {
        locked(&self.fence)
            .as_ref()
            .map(|f| f.try_clone().map_err(host_errno))
            .transpose()
    }

    /// Attaches `fence` as the latest one (`DMA_BUF_IOCTL_IMPORT_SYNC_FILE`).
    pub fn set_fence(&self, fence: OwnedFd) {
        *locked(&self.fence) = Some(fence);
    }

    /// The path its files and mappings show (`dmabuffs_dname`).
    pub(crate) fn path(&self) -> Vec<u8> {
        [&b"/dmabuf:"[..], &locked(&self.name)].concat()
    }

    pub(crate) fn set_name(&self, name: Vec<u8>) {
        *locked(&self.name) = name;
    }

    /// The guest mapping of `len` bytes at page-aligned `offset`, if the buffer is mappable and
    /// holds those pages (`dma_buf_mmap_internal`).
    pub(crate) fn mapping(&self, offset: u64, len: u64) -> Result<Arc<dyn Mapping>, Errno> {
        let mapping = self.buffer.mapping().ok_or(Errno::EINVAL)?;
        let end = len
            .checked_next_multiple_of(PAGE_SIZE)
            .and_then(|len| len.checked_add(offset))
            .ok_or(Errno::EINVAL)?;
        if end > self.size() || end > mapping.size() as u64 {
            return Err(Errno::EINVAL);
        }
        if offset == 0 {
            return Ok(mapping);
        }
        Ok(Arc::new(Window {
            mapping,
            offset: offset as usize,
        }))
    }
}

/// The part of a mapping from a page-aligned offset inside it.
struct Window {
    mapping: Arc<dyn Mapping>,
    offset: usize,
}

// SAFETY: the window lies inside the inner mapping (`DmaBuf::mapping` checks the offset against
// its size) and holds it, so it stays valid and page-aligned as long as the window lives.
unsafe impl Mapping for Window {
    fn base(&self) -> NonNull<u8> {
        // SAFETY: offset < the inner mapping's size.
        unsafe { self.mapping.base().add(self.offset) }
    }
    fn size(&self) -> usize {
        self.mapping.size() - self.offset
    }
}
