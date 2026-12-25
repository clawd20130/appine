//! Guest dma-bufs: the files `DRM_IOCTL_PRIME_HANDLE_TO_FD` makes for a shareable blob
//! (`syscall/gpu.rs`). They are not host fds. Every export, import and Wayland send of one host
//! buffer shares one [`DmaBuf`], so its inode number is the buffer's identity.
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use appine_engine::PAGE_SIZE;

use crate::errno::Errno;
use crate::gpu::{Mapping, SharedBuffer};

/// `DMA_BUF_NAME_LEN`: a name `DMA_BUF_SET_NAME` keeps, with its NUL.
pub(crate) const NAME_LEN: usize = 32;
/// `DMA_BUF_SYNC_READ`: read-direction sync flag.
pub(crate) const SYNC_READ: u32 = 1;
/// `DMA_BUF_SYNC_WRITE`: write-direction sync flag.
pub(crate) const SYNC_WRITE: u32 = 2;
/// `DMA_BUF_SYNC_RW`: read and write sync flags.
pub(crate) const SYNC_RW: u32 = SYNC_READ | SYNC_WRITE;

/// Pending write and read fences attached via `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`.
///
/// Tracks one unsignaled fence slot per direction: readers wait on `write`, while writers wait on
/// both `write` and `read`.
#[derive(Default)]
struct Fences {
    write: Option<OwnedFd>,
    read: Option<OwnedFd>,
    /// Incremented whenever an unsignaled write fence is attached.
    write_gen: u64,
    /// Incremented whenever an unsignaled read fence is attached.
    read_gen: u64,
}

/// One host buffer as the guest's dma-buf files see it.
pub struct DmaBuf {
    ino: u64,
    buffer: Arc<dyn SharedBuffer>,
    /// Write and read fences attached via `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`.
    fences: Mutex<Fences>,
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

/// Polls a GPU fence fd (a pipe whose read end turns readable on retirement) without blocking,
/// retrying `EINTR`.
pub(crate) fn poll_fence(fd: RawFd) -> Result<bool, Errno> {
    let mut p = [(fd, 1i16, 0i16)];
    loop {
        match appine_hal::poll(&mut p, Some(Duration::ZERO)) {
            Ok(n) => return Ok(n > 0),
            Err(e) if e == Errno::EINTR.0 => continue,
            Err(e) => return Err(Errno(e)),
        }
    }
}

/// Whether a GPU fence fd has signaled (bad fds count as signaled so pruning never stalls).
fn fence_signaled(fd: RawFd) -> bool {
    poll_fence(fd).unwrap_or(true)
}

fn prune_signaled(slot: &mut Option<OwnedFd>) {
    if slot.as_ref().is_some_and(|f| fence_signaled(f.as_raw_fd())) {
        *slot = None;
    }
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
            fences: Mutex::new(Fences::default()),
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

    /// Clones the pending write fence, or (when `include_read` is set) the pending read fence if
    /// no write fence is pending, pruning already-signaled slots first.
    fn clone_pending(&self, include_read: bool) -> Result<Option<OwnedFd>, Errno> {
        let mut fences = locked(&self.fences);
        prune_signaled(&mut fences.write);
        if let Some(f) = &fences.write {
            return f.try_clone().map(Some).map_err(host_errno);
        }
        if include_read {
            prune_signaled(&mut fences.read);
            if let Some(f) = &fences.read {
                return f.try_clone().map(Some).map_err(host_errno);
            }
        }
        Ok(None)
    }

    /// The pending write fence readers (such as the compositor) must wait on, if any.
    pub fn fence(&self) -> Result<Option<OwnedFd>, Errno> {
        self.clone_pending(false)
    }

    /// Attaches `fence` as a write fence (`DMA_BUF_IOCTL_IMPORT_SYNC_FILE` with
    /// `DMA_BUF_SYNC_WRITE`).
    pub fn set_fence(&self, fence: OwnedFd) {
        self.import_fence(SYNC_WRITE, fence);
    }

    /// Attaches `fence` for `flags` (`DMA_BUF_SYNC_READ`, `DMA_BUF_SYNC_WRITE`, or
    /// `DMA_BUF_SYNC_RW`).
    ///
    /// Matches Linux's `dma_buf_import_sync_file` direction mapping: `DMA_BUF_SYNC_WRITE`
    /// (including `DMA_BUF_SYNC_RW`) targets the write slot, while `DMA_BUF_SYNC_READ` targets
    /// only the read slot without disturbing the write slot. An already-signaled fence never
    /// overwrites an unsignaled fence; when both the existing slot and incoming fence are
    /// unsignaled, this single-slot tracker keeps the newer unsignaled fence.
    ///
    /// Returns `true` if a new unsignaled fence was installed.
    pub(crate) fn import_fence(&self, flags: u32, fence: OwnedFd) -> bool {
        let incoming_signaled = fence_signaled(fence.as_raw_fd());
        let mut fences = locked(&self.fences);
        let fences = &mut *fences;
        let (slot, generation) = if flags & SYNC_WRITE != 0 {
            (&mut fences.write, &mut fences.write_gen)
        } else {
            (&mut fences.read, &mut fences.read_gen)
        };
        prune_signaled(slot);
        if incoming_signaled {
            return false;
        }
        *slot = Some(fence);
        *generation += 1;
        true
    }

    /// Exports a cloned pending fence for `DMA_BUF_IOCTL_EXPORT_SYNC_FILE`:
    /// - `DMA_BUF_SYNC_READ` exports only the pending write fence.
    /// - `DMA_BUF_SYNC_WRITE` / `DMA_BUF_SYNC_RW` exports a pending write or read fence,
    ///   preferring an unsignaled write fence when both are pending.
    pub(crate) fn export_fence(&self, flags: u32) -> Result<Option<OwnedFd>, Errno> {
        self.clone_pending(flags & SYNC_WRITE != 0)
    }

    /// Returns `(write_pending, read_pending)` after pruning any already-signaled fences.
    pub(crate) fn poll_pending(&self) -> (bool, bool) {
        let mut fences = locked(&self.fences);
        prune_signaled(&mut fences.write);
        prune_signaled(&mut fences.read);
        (fences.write.is_some(), fences.read.is_some())
    }

    /// Clones a pending fence that blocks the requested `POLLIN` / `POLLOUT` readiness, or returns
    /// `Ok(None)` if the requested readiness is already available (or neither was requested).
    pub(crate) fn pending_fence(
        &self,
        want_in: bool,
        want_out: bool,
    ) -> Result<Option<OwnedFd>, Errno> {
        if !want_in && !want_out {
            return Ok(None);
        }
        self.clone_pending(!want_in && want_out)
    }

    /// Directional fence-import generations for `EPOLLET` (`[read_dir, write_dir]`).
    pub(crate) fn arrivals(&self) -> [u64; 2] {
        let fences = locked(&self.fences);
        [fences.write_gen, fences.write_gen + fences.read_gen]
    }

    /// Wake object signaled when a new unsignaled fence is imported onto this buffer.
    pub(crate) fn wake_object(&self) -> crate::kernel::wake::Object {
        crate::kernel::wake::of_value(self)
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
        if len == 0 || !offset.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let aligned = len
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::EINVAL)?;
        let end = aligned.checked_add(offset).ok_or(Errno::EINVAL)?;
        if end > self.size() || end > mapping.size() as u64 {
            return Err(Errno::EINVAL);
        }
        Ok(Arc::new(Window {
            mapping,
            offset: offset as usize,
            len: aligned as usize,
        }))
    }
}

/// A page-aligned sub-range of a mapping.
struct Window {
    mapping: Arc<dyn Mapping>,
    offset: usize,
    len: usize,
}

impl Window {
    fn backing_fd_for_page(&self, host_page: usize) -> Option<(RawFd, u64)> {
        let (fd, off) = self.mapping.backing_fd()?;
        let effective_off = off.checked_add(self.offset as u64)?;
        crate::gpu::valid_backing_fd_for_page(fd, effective_off, self.len, host_page)
            .then_some((fd, effective_off))
    }
}

// SAFETY: `DmaBuf::mapping` verifies `offset` is page-aligned and `offset + len <= mapping.size()`
// with `len > 0`, and `Window` retains `mapping`, so the slice stays valid and page-aligned as
// long as it lives.
unsafe impl Mapping for Window {
    fn base(&self) -> NonNull<u8> {
        // SAFETY: `offset + len <= self.mapping.size()` and `len > 0`, so `offset < mapping.size()`.
        unsafe { self.mapping.base().add(self.offset) }
    }
    fn size(&self) -> usize {
        self.len
    }
    fn backing_fd(&self) -> Option<(RawFd, u64)> {
        let host_page = appine_hal::page_size().max(PAGE_SIZE as usize);
        self.backing_fd_for_page(host_page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemfdMapping {
        base: NonNull<u8>,
        mapped_len: usize,
        reported_size: usize,
        file: std::fs::File,
    }

    unsafe impl Send for MemfdMapping {}
    unsafe impl Sync for MemfdMapping {}

    unsafe impl Mapping for MemfdMapping {
        fn base(&self) -> NonNull<u8> {
            self.base
        }
        fn size(&self) -> usize {
            self.reported_size
        }
        fn backing_fd(&self) -> Option<(RawFd, u64)> {
            Some((self.file.as_raw_fd(), 0))
        }
    }

    impl Drop for MemfdMapping {
        fn drop(&mut self) {
            unsafe { appine_hal::unmap(self.base, self.mapped_len) };
        }
    }

    struct MemfdBuffer {
        size: u64,
        mapping: Arc<MemfdMapping>,
    }

    impl SharedBuffer for MemfdBuffer {
        fn size(&self) -> u64 {
            self.size
        }
        fn mapping(&self) -> Option<Arc<dyn Mapping>> {
            Some(self.mapping.clone())
        }
    }

    fn make_dmabuf(guest_size: u64, fd_size: usize) -> Arc<DmaBuf> {
        let file = appine_hal::memfd(c"dmabuf-window-test").expect("memfd");
        let base = appine_hal::map_memfd(file.as_raw_fd(), fd_size).expect("map_memfd");
        let mapping = Arc::new(MemfdMapping {
            base,
            mapped_len: fd_size,
            reported_size: guest_size as usize,
            file,
        });
        DmaBuf::new(Arc::new(MemfdBuffer {
            size: guest_size,
            mapping,
        }))
    }

    #[test]
    fn dmabuf_window_validates_backing_fd_for_16k_host_pages() {
        // 4 KiB guest buffer backed by a 4 KiB fd: valid on 4 KiB host, rejected on 16 KiB host.
        let small = make_dmabuf(4096, 4096);
        let w = Window {
            mapping: small.buffer().mapping().unwrap(),
            offset: 0,
            len: 4096,
        };
        assert!(w.backing_fd_for_page(4096).is_some());
        assert!(w.backing_fd_for_page(16384).is_none());

        // 4 KiB guest buffer backed by a 16 KiB fd: valid on 16 KiB host.
        let padded = make_dmabuf(4096, 16384);
        let w_padded = Window {
            mapping: padded.buffer().mapping().unwrap(),
            offset: 0,
            len: 4096,
        };
        assert!(w_padded.backing_fd_for_page(16384).is_some());

        // 20 KiB guest buffer backed by a 20 KiB fd: offset 16 KiB cannot map a full 16 KiB page.
        let twenty = make_dmabuf(20480, 20480);
        let w_tail = Window {
            mapping: twenty.buffer().mapping().unwrap(),
            offset: 16384,
            len: 4096,
        };
        assert!(w_tail.backing_fd_for_page(4096).is_some());
        assert!(w_tail.backing_fd_for_page(16384).is_none());

        // Unaligned 4 KiB offset is rejected on a 16 KiB host even when total backing is 32 KiB.
        let thirty_two = make_dmabuf(32768, 32768);
        let w_unaligned = Window {
            mapping: thirty_two.buffer().mapping().unwrap(),
            offset: 4096,
            len: 4096,
        };
        assert!(w_unaligned.backing_fd_for_page(4096).is_some());
        assert!(w_unaligned.backing_fd_for_page(16384).is_none());

        // DmaBuf::mapping rejects zero length and non-page-aligned offsets.
        assert_eq!(small.mapping(0, 0).err(), Some(Errno::EINVAL));
        assert_eq!(thirty_two.mapping(1, 4096).err(), Some(Errno::EINVAL));
        let m = thirty_two.mapping(0, 4096).expect("valid mapping");
        assert_eq!(m.size(), 4096);
    }
}
