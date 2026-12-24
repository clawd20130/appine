//! Shared test helpers for `appine-wayland` integration tests.

use std::ptr::NonNull;
use std::sync::Arc;

use appine_kernel::dmabuf::DmaBuf;
use appine_kernel::gpu::{Mapping, SharedBuffer};

/// Anonymous page-aligned memory standing in for a guest dma-buf's host CPU mapping.
struct AnonMapping {
    base: NonNull<u8>,
    size: usize,
}

unsafe impl Send for AnonMapping {}
unsafe impl Sync for AnonMapping {}

// SAFETY: `base` is page-aligned anonymous memory of `size` bytes, unmapped only on drop.
unsafe impl Mapping for AnonMapping {
    fn base(&self) -> NonNull<u8> {
        self.base
    }
    fn size(&self) -> usize {
        self.size
    }
}

impl Drop for AnonMapping {
    fn drop(&mut self) {
        // SAFETY: mapped by `libc::mmap` in `fake_dmabuf` with length `self.size`.
        unsafe { appine_hal::unmap(self.base, self.size) };
    }
}

struct FakeBuffer {
    size: u64,
    mapping: Option<Arc<AnonMapping>>,
}

impl SharedBuffer for FakeBuffer {
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> Option<Arc<dyn Mapping>> {
        self.mapping.clone().map(|m| m as Arc<dyn Mapping>)
    }
}

/// A guest dma-buf of `size` bytes whose pixels are all `px`, or unmapped when `px` is `None`.
pub fn fake_dmabuf(size: usize, px: Option<[u8; 4]>) -> Arc<DmaBuf> {
    let mapping = px.map(|px| {
        let len = size.max(1).next_multiple_of(appine_hal::page_size());
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let base = NonNull::new(base.cast::<u8>()).unwrap();
        for i in 0..len / 4 {
            // SAFETY: `i * 4 + 4 <= len` because `len` is a multiple of page size (a multiple of 4).
            unsafe {
                base.as_ptr()
                    .add(i * 4)
                    .copy_from_nonoverlapping(px.as_ptr(), 4);
            }
        }
        Arc::new(AnonMapping { base, size: len })
    });
    DmaBuf::new(Arc::new(FakeBuffer {
        size: size as u64,
        mapping,
    }))
}
