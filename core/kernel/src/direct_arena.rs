//! `32 GiB` hardware-sandboxed Direct Arena for 4 KiB-page ARM64 hosts.
//!
//! Reserves up to [`MAX_SLOTS`] contiguous `32 GiB + 128 KiB` `PROT_NONE` host VA windows
//! (64 KiB low guard + `32 GiB` guest window + 64 KiB high guard) at ARM64 logical-immediate
//! aligned bases inside Android's 39-bit (`512 GiB`) host VA space. An eligible guest process
//! mirrors its fd-backed (`memfd` / file) VMAs 1:1 into `[H_BASE, H_BASE + 32 GiB)` via
//! `mmap(MAP_FIXED)` so Tier 1 translated loads/stores bypass the 4 KiB software TLB.

use std::any::Any;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::rc::Weak;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use appine_engine::{PAGE_SIZE, prot};

use crate::mm::Mm;

/// Size of each hardware-sandboxed Direct Arena guest VA window (`32 GiB` = `1 << 35`).
pub(crate) const ARENA_SIZE: u64 = 32 << 30;

/// Guard band reserved `PROT_NONE` immediately below `H_BASE` and above `H_BASE + ARENA_SIZE`.
/// Any inline immediate offset (`|imm| <= 32 KiB`) or unaligned access near 0 or `32 GiB`
/// traps safely inside these guard bands instead of escaping into host memory.
const GUARD_BYTES: u64 = 64 << 10;

/// Top of the guest user address space for Direct Arena eligible processes (`32 GiB`).
pub(crate) const STACK_TOP_DIRECT: u64 = ARENA_SIZE;

/// Default load base for `ET_DYN` (PIE) executables in Direct Arena layout (`2 GiB`).
pub(crate) const ET_DYN_BASE_DIRECT: u64 = 2 << 30;

/// Maximum stack-gap clamp in Direct Arena layout (`8 GiB`), leaving `>= 24 GiB` for `mmap_top`
/// even under `RLIMIT_STACK == unlimited`.
pub(crate) const MAX_GAP_DIRECT: u64 = 8 << 30;

/// Canonical Build-ID `.so` placement window `[16 GiB, 28 GiB)` inside the `32 GiB` arena.
pub(crate) const CANONICAL_LIB_START_DIRECT: u64 = 16 << 30;
pub(crate) const CANONICAL_LIB_END_DIRECT: u64 = 28 << 30;

/// Maximum size of a writable `PrivateFile` VMA eagerly materialized into a `memfd` for mirroring.
pub(crate) const WRITABLE_FILE_MEMFD_MAX: u64 = 64 << 20;

/// Maximum number of concurrent `32 GiB` arena slots reserved from the host's 39-bit VA space
/// (`4 * 32 GiB = 128 GiB` out of `512 GiB`).
const MAX_SLOTS: usize = 4;

/// Candidate `H_BASE` addresses: every entry has bits `[34:0] == 0`, fits inside Android's
/// 39-bit (`512 GiB`) host VA space with `±GUARD_BYTES`, and is a contiguous bit run encodable as
/// a single-cycle ARM64 64-bit `ORR Xd, Xn, #imm` logical immediate.
///
/// The first six entries are pairwise separated by at least `64 GiB` (`>= ARENA_SIZE + 2 *
/// GUARD_BYTES`) so their `64 KiB` guard bands never overlap. The trailing entries (`0x38`,
/// `0x18`) are adjacent to earlier entries and only succeed via `MAP_FIXED_NOREPLACE` when both
/// neighbouring candidates collided with host mappings (e.g. ART/Bionic or ASLR).
const CANDIDATE_BASES: &[u64] = &[
    0x40_0000_0000, // 256..288 GiB (1 << 38: 1-bit run)
    0x60_0000_0000, // 384..416 GiB (3 << 37: 2-bit run)
    0x30_0000_0000, // 192..224 GiB (3 << 36: 2-bit run)
    0x20_0000_0000, // 128..160 GiB (1 << 37: 1-bit run)
    // Guard-band-disjoint fallbacks if an earlier primary collides with host mappings:
    0x10_0000_0000, //  64.. 96 GiB (1 << 36: 1-bit run; disjoint from all primaries)
    0x70_0000_0000, // 448..480 GiB (7 << 36: 3-bit run; disjoint from all primaries)
    // Adjacent fallbacks (usable only when both neighbours failed `MAP_FIXED_NOREPLACE`):
    0x38_0000_0000, // 224..256 GiB (7 << 35: 3-bit run; between 0x30 and 0x40)
    0x18_0000_0000, //  96..128 GiB (3 << 35: 2-bit run; between 0x10 and 0x20)
];

/// Backing file descriptor + base offset carried by a mirrorable `HostRegion`.
pub(crate) struct ArenaBacking {
    pub(crate) fd: Arc<OwnedFd>,
    pub(crate) base_offset: u64,
    /// `true` for `memfd` and `MAP_SHARED` files; `false` for read-only `MAP_PRIVATE` files.
    pub(crate) shared: bool,
    /// `true` iff `fd` is an anonymous `memfd` owned by Appine (requires `MADV_REMOVE` /
    /// `FALLOC_FL_PUNCH_HOLE` instead of `MADV_DONTNEED`, `SEEK_DATA`/`SEEK_HOLE` via
    /// `memfd_touched_pages` for fork/CoW touched-page checks, and `mincore` via
    /// `memfd_resident_pages` for RSS accounting).
    pub(crate) is_memfd: bool,
    /// Present when backed by a sub-allocated extent inside a pooled [`SlabChunk`].
    pub(crate) slab: Option<MemfdSlabLease>,
}

/// Size of each reusable pooled anonymous `memfd` slab chunk (`16 MiB`).
const SLAB_CHUNK_BYTES: usize = 16 << 20;
/// Maximum single allocation served from [`MEMFD_SLAB_POOL`] (`2 MiB`); larger VMAs use a
/// dedicated `memfd` so huge mappings never fragment slab chunks.
const SLAB_MAX_ALLOC: usize = 2 << 20;
/// Maximum number of slab chunks kept in the pool (`16 * 16 MiB = 256 MiB` VA cap).
const SLAB_MAX_CHUNKS: usize = 16;
/// Maximum completely idle slab chunks retained (`2 * 16 MiB = 32 MiB` VA, `0 B` RSS since free
/// extents are hole-punched on release).
const SLAB_MAX_IDLE_CHUNKS: usize = 2;

struct SlabChunk {
    id: u64,
    fd: Arc<OwnedFd>,
    base: std::ptr::NonNull<u8>,
    len: usize,
}

// SAFETY: `SlabChunk` owns a live `MAP_SHARED` memfd mapping until `Drop` unmaps it once all
// leases and pool references have dropped.
unsafe impl Send for SlabChunk {}
unsafe impl Sync for SlabChunk {}

impl Drop for SlabChunk {
    fn drop(&mut self) {
        // SAFETY: `self.base..self.base + self.len` was mapped by `appine_hal::map_memfd` and no
        // `MemfdSlabLease` or `HostRegion` references remain.
        unsafe { appine_hal::unmap(self.base, self.len) };
    }
}

/// Ownership token for a sub-allocated page-aligned extent `[offset, offset + len)` inside a
/// pooled [`SlabChunk`]. Returned to [`MEMFD_SLAB_POOL`] when the owning `HostRegion` drops.
pub(crate) struct MemfdSlabLease {
    chunk: Arc<SlabChunk>,
    offset: usize,
    len: usize,
}

impl MemfdSlabLease {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn fd(&self) -> Arc<OwnedFd> {
        self.chunk.fd.clone()
    }

    #[inline]
    pub(crate) fn offset(&self) -> u64 {
        self.offset as u64
    }

    #[inline]
    pub(crate) fn base(&self) -> std::ptr::NonNull<u8> {
        // SAFETY: `self.offset + self.len <= self.chunk.len`.
        unsafe { std::ptr::NonNull::new_unchecked(self.chunk.base.as_ptr().add(self.offset)) }
    }
}

/// Result of allocating anonymous `memfd` backing for a Direct Arena `HostRegion`.
pub(crate) enum MemfdAlloc {
    Slab(MemfdSlabLease),
    Dedicated {
        fd: Arc<OwnedFd>,
        base: std::ptr::NonNull<u8>,
    },
}

impl MemfdAlloc {
    #[inline]
    pub(crate) fn base(&self) -> std::ptr::NonNull<u8> {
        match self {
            Self::Slab(lease) => lease.base(),
            Self::Dedicated { base, .. } => *base,
        }
    }
}

struct SlabChunkEntry {
    chunk: Arc<SlabChunk>,
    /// Disjoint coalesced free extents: `start_offset -> byte_len`.
    free: BTreeMap<usize, usize>,
    free_bytes: usize,
}

impl SlabChunkEntry {
    fn alloc(&mut self, len: usize) -> Option<usize> {
        if self.free_bytes < len {
            return None;
        }
        let (&start, &avail) = self.free.iter().find(|&(_, &avail)| avail >= len)?;
        self.free.remove(&start);
        if avail > len {
            self.free.insert(start + len, avail - len);
        }
        self.free_bytes -= len;
        Some(start)
    }

    fn free_extent(&mut self, mut start: usize, mut len: usize) {
        self.free_bytes += len;
        if let Some((&prev_start, &prev_len)) = self.free.range(..start).next_back()
            && prev_start + prev_len == start
        {
            self.free.remove(&prev_start);
            start = prev_start;
            len += prev_len;
        }
        let end = start + len;
        if let Some(&next_len) = self.free.get(&end) {
            self.free.remove(&end);
            len += next_len;
        }
        self.free.insert(start, len);
    }

    #[inline]
    fn is_idle(&self) -> bool {
        self.free_bytes == self.chunk.len
    }
}

struct MemfdSlabPool {
    next_id: u64,
    chunks: Vec<SlabChunkEntry>,
}

static MEMFD_SLAB_POOL: Mutex<MemfdSlabPool> = Mutex::new(MemfdSlabPool {
    next_id: 1,
    chunks: Vec::new(),
});

/// Result of attempting to ensure `[addr, addr + PAGE_SIZE)` is mirrored after a page fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArenaMirrorOutcome {
    /// Process does not own a Direct Arena (normal soft-MMU path).
    NotArena,
    /// Page is mirrored in the Direct Arena with the requested permissions.
    Mirrored,
    /// Page is validly mapped in soft-MMU (`Mmu`) but cannot be mirrored into the Direct Arena
    /// (e.g. `[vvar]`, `gpu::Mapping`, FUSE `Fill`, or unbacked region); caller should step one
    /// instruction via Tier 0 and resume Tier 1.
    Unmirrorable,
}

/// Whether this host has 4 KiB pages (the hard requirement for 1:1 Direct Arena mirroring).
#[inline]
pub(crate) fn host_page_eligible() -> bool {
    appine_hal::page_size() == PAGE_SIZE as usize
}

/// Whether this host supports Tier 2 (`Tier::DirectArena`): aarch64 DBT and 4 KiB host pages.
pub fn is_supported() -> bool {
    appine_engine::Dbt::is_supported() && host_page_eligible()
}

struct PoolSlot {
    base: u64,
    in_use: bool,
}

struct ArenaPool {
    initialized: bool,
    slots: Vec<PoolSlot>,
}

static POOL: Mutex<ArenaPool> = Mutex::new(ArenaPool {
    initialized: false,
    slots: Vec::new(),
});

static LOGGED_FIRST_ACTIVATE: AtomicBool = AtomicBool::new(false);

fn reserve_slot_raw(base: u64) -> bool {
    const MAP_FIXED_NOREPLACE: libc::c_int = 0x10_0000;
    let start = (base - GUARD_BYTES) as *mut libc::c_void;
    let total = (ARENA_SIZE + 2 * GUARD_BYTES) as usize;
    // SAFETY: `MAP_FIXED_NOREPLACE` fails with `EEXIST` instead of clobbering existing host
    // mappings; `[base - GUARD_BYTES, base + ARENA_SIZE + GUARD_BYTES)` stays `PROT_NONE`.
    let ptr = unsafe {
        libc::mmap(
            start,
            total,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return false;
    }
    if ptr != start {
        // SAFETY: `ptr` was just returned by `mmap` with length `total` and never exposed.
        unsafe { libc::munmap(ptr, total) };
        return false;
    }
    true
}

/// Overwrites `[addr, addr + len)` inside a reserved Direct Arena window with `PROT_NONE`.
fn reset_prot_none(addr: u64, len: u64) -> bool {
    // SAFETY: `[addr, addr + len)` lies within an active `ArenaLease`'s reserved 32 GiB window;
    // `MAP_FIXED` atomically replaces only that slice with `PROT_NONE` without releasing the slot.
    let ptr = unsafe {
        libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    ptr != libc::MAP_FAILED
}

impl ArenaPool {
    fn ensure_init(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        if !host_page_eligible() {
            return;
        }
        for &base in CANDIDATE_BASES {
            if self.slots.len() >= MAX_SLOTS {
                break;
            }
            if reserve_slot_raw(base) {
                self.slots.push(PoolSlot {
                    base,
                    in_use: false,
                });
            }
        }
        if !self.slots.is_empty() {
            let bases: Vec<String> = self
                .slots
                .iter()
                .map(|s| format!("{:#x}", s.base))
                .collect();
            crate::debug::log(format_args!(
                "direct_arena pool reserved {} slot(s): [{}]",
                self.slots.len(),
                bases.join(", ")
            ));
        } else {
            crate::debug::log(format_args!(
                "direct_arena pool failed to reserve any 32 GiB slot; using soft-MMU"
            ));
        }
    }

    fn try_acquire(&mut self) -> Option<(usize, u64)> {
        self.ensure_init();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.in_use {
                slot.in_use = true;
                return Some((idx, slot.base));
            }
        }
        None
    }

    fn release(&mut self, idx: usize) {
        if let Some(slot) = self.slots.get_mut(idx) {
            debug_assert!(slot.in_use);
            slot.in_use = false;
        }
    }
}

/// Number of reserved Direct Arena slots currently available in this process.
#[cfg(test)]
fn reserved_slot_count() -> usize {
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.ensure_init();
    pool.slots.len()
}

/// Maximum size of a single retained slab arena mapping (`256 KiB` = 64 host pages).
pub(crate) const RETAINED_MAX_ENTRY_LEN: u64 = 256 * 1024;
/// Maximum number of retained `PROT_NONE` slab arena mappings per `ArenaLease`.
const RETAINED_MAX_ENTRIES: usize = 8;
/// Maximum total bytes of retained `PROT_NONE` slab arena mappings per `ArenaLease` (`512 KiB`).
const RETAINED_MAX_BYTES: u64 = 512 * 1024;

struct RetainedArenaSlab {
    len: u64,
    fd: i32,
    fd_offset: u64,
    seq: u64,
    owner: Arc<dyn Any + Send + Sync>,
}

/// Exclusive ownership of one `32 GiB` hardware-sandboxed Direct Arena slot.
///
/// Tracks mirrored `[start, end)` guest VA intervals so teardown (`Drop`) and `unmirror` only
/// remap intervals that were actually mirrored back to `PROT_NONE`, never `munmap`ping the
/// reserved slot. Also holds a small bounded cache of recently unmapped slab-backed `PROT_NONE`
/// mappings so hot `mmap`/`munmap` churn reuses the existing host VMA via `mprotect(2)` instead of
/// `mmap(MAP_FIXED)` + `fallocate(FALLOC_FL_PUNCH_HOLE)`.
pub(crate) struct ArenaLease {
    slot_idx: usize,
    base: u64,
    /// Disjoint sorted `[start, end)` guest VA intervals currently mapped non-`PROT_NONE`,
    /// paired with their active host `PROT_*` bits.
    mirrored: RefCell<BTreeMap<u64, (u64, libc::c_int)>>,
    /// Disjoint from `mirrored`: recently unmapped slab-backed `MAP_SHARED` `PROT_NONE` mappings
    /// (already zeroed) ready for O(1) `mprotect` reuse at the same guest VA.
    retained: RefCell<BTreeMap<u64, RetainedArenaSlab>>,
    retained_bytes: RefCell<u64>,
    retained_seq: RefCell<u64>,
}

impl ArenaLease {
    pub(crate) fn try_acquire() -> Option<Self> {
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        let (slot_idx, base) = pool.try_acquire()?;
        if !LOGGED_FIRST_ACTIVATE.swap(true, Ordering::Relaxed) {
            crate::debug::log(format_args!(
                "direct_arena=1 H_BASE={base:#x} slot={slot_idx}"
            ));
        }
        Some(Self {
            slot_idx,
            base,
            mirrored: RefCell::new(BTreeMap::new()),
            retained: RefCell::new(BTreeMap::new()),
            retained_bytes: RefCell::new(0),
            retained_seq: RefCell::new(0),
        })
    }

    #[inline]
    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    #[inline]
    pub(crate) fn slot_idx(&self) -> usize {
        self.slot_idx
    }

    /// Converts guest `prot` into host `PROT_*` for the arena (never `PROT_EXEC`).
    #[inline]
    fn host_prot(p: u32) -> libc::c_int {
        let mut hp = 0;
        if p & prot::READ != 0 {
            hp |= libc::PROT_READ;
        }
        if p & prot::WRITE != 0 {
            hp |= libc::PROT_READ | libc::PROT_WRITE;
        }
        hp
    }

    /// Mirrors `[gva, gva + len)` from `fd` at `fd_offset` into `[H_BASE + gva, H_BASE + gva + len)`.
    /// Returns `true` on success.
    pub(crate) fn mirror_fd(
        &self,
        gva: u64,
        len: u64,
        fd: i32,
        fd_offset: u64,
        guest_prot: u32,
        shared: bool,
    ) -> bool {
        if len == 0 || !gva.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
            return false;
        }
        let Some(end) = gva.checked_add(len) else {
            return false;
        };
        if end > ARENA_SIZE {
            return false;
        }
        let hp = Self::host_prot(guest_prot);
        if hp == 0 {
            return self.unmirror(gva, len);
        }
        let target = (self.base + gva) as *mut libc::c_void;
        if shared {
            let is_hit = self
                .retained
                .borrow()
                .get(&gva)
                .is_some_and(|e| e.len == len && e.fd == fd && e.fd_offset == fd_offset);
            if is_hit {
                // Keep the entry tracked in `retained` until `mprotect` succeeds; on failure we
                // fall through to `evict_retained_overlapping` so the mapping is never left
                // untracked in the arena.
                let rc = unsafe { libc::mprotect(target, len as usize, hp) };
                if rc == 0 {
                    let removed = self.retained.borrow_mut().remove(&gva).unwrap();
                    *self.retained_bytes.borrow_mut() -= removed.len;
                    drop(removed.owner);
                    self.note_mirrored(gva, end, hp);
                    return true;
                }
            }
        }
        if !self.evict_retained_overlapping(gva, end) {
            return false;
        }
        let flags = if shared {
            libc::MAP_SHARED | libc::MAP_FIXED
        } else {
            libc::MAP_PRIVATE | libc::MAP_FIXED
        };
        // SAFETY: `[self.base + gva, self.base + end)` lies within this lease's reserved 32 GiB
        // window, `fd` is a valid descriptor supplied by the caller, and `hp` never grants EXEC.
        let ptr = unsafe {
            libc::mmap(
                target,
                len as usize,
                hp,
                flags,
                fd,
                fd_offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            return false;
        }
        self.note_mirrored(gva, end, hp);
        true
    }

    /// Returns whether `[gva, gva + len)` is completely covered by mirrored mappings (eligible for
    /// `mprotect(PROT_NONE)` retention on `munmap`).
    pub(crate) fn is_exact_mirrored(&self, gva: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end) = gva.checked_add(len) else {
            return false;
        };
        if end > ARENA_SIZE {
            return false;
        }
        self.is_mirrored_with_host_prot(gva, len, libc::PROT_READ)
    }

    /// Clones the retained slab owner for an exact `[gva, gva + len)` `PROT_NONE` arena mapping
    /// without removing it from `retained` yet (the entry is promoted via `mprotect` and dropped
    /// from `retained` by the subsequent `mirror_fd` call, keeping error paths 100% leak-free).
    pub(crate) fn peek_retained_exact<T: Any + Send + Sync>(
        &self,
        gva: u64,
        len: u64,
    ) -> Option<Arc<T>> {
        let ret = self.retained.borrow();
        let entry = ret.get(&gva)?;
        if entry.len != len {
            return None;
        }
        Arc::clone(&entry.owner).downcast::<T>().ok()
    }

    /// Parks an unmapped, exclusively owned slab-backed mapping `[gva, gva + len)` as `PROT_NONE`
    /// in the arena after zeroing its non-hole (in-RAM or swapped) pages, avoiding
    /// `mmap(MAP_FIXED)` and `fallocate(FALLOC_FL_PUNCH_HOLE)` on immediate same-address reuse.
    /// On failure, returns `Err(owner)` so the caller can unmirror `[gva, gva + len)` before
    /// dropping the underlying `HostRegion`.
    ///
    /// # Safety
    /// No thread may still hold a soft-MMU TLB translation to `[host_base, host_base + len)`, and
    /// `owner` must be the sole reference to the underlying `HostRegion`.
    pub(crate) unsafe fn retain_slab(
        &self,
        gva: u64,
        len: u64,
        host_base: NonNull<u8>,
        fd: i32,
        fd_offset: u64,
        owner: Arc<dyn Any + Send + Sync>,
    ) -> Result<(), Arc<dyn Any + Send + Sync>> {
        if len == 0
            || len > RETAINED_MAX_ENTRY_LEN
            || !gva.is_multiple_of(PAGE_SIZE)
            || !len.is_multiple_of(PAGE_SIZE)
        {
            return Err(owner);
        }
        let Some(end) = gva.checked_add(len) else {
            return Err(owner);
        };
        if end > ARENA_SIZE {
            return Err(owner);
        }
        // Evict overlapping/budget entries BEFORE mprotect(PROT_NONE) and removing `[gva, end)`
        // from `mirrored`, so any error returns with `[gva, end)` still tracked for `unmirror`.
        if !self.evict_retained_overlapping(gva, end) || !self.evict_retained_for_budget(len) {
            return Err(owner);
        }
        let rc = unsafe {
            libc::mprotect(
                (self.base + gva) as *mut libc::c_void,
                len as usize,
                libc::PROT_NONE,
            )
        };
        if rc != 0 {
            return Err(owner);
        }
        // Remove [gva, end) from `mirrored` (it is now PROT_NONE in the hardware MMU).
        {
            let mut map = self.mirrored.borrow_mut();
            let first = map.range(..=gva).next_back().map_or(gva, |(&s, _)| s);
            let overlaps: Vec<(u64, u64, libc::c_int)> = map
                .range(first..end)
                .filter(|&(&s, &(e, _))| e > gva && s < end)
                .map(|(&s, &(e, hp))| (s, e, hp))
                .collect();
            for (s, e, hp) in overlaps {
                map.remove(&s);
                let lo = gva.max(s);
                let hi = end.min(e);
                if s < lo {
                    map.insert(s, (lo, hp));
                }
                if hi < e {
                    map.insert(hi, (e, hp));
                }
            }
        }
        // SAFETY: arena PROT_NONE mprotect completed (TLBs flushed) and caller shot down soft-MMU.
        unsafe {
            appine_hal::zero_memfd_data_pages(fd, fd_offset, host_base.as_ptr(), len as usize)
        };
        let seq = {
            let mut s = self.retained_seq.borrow_mut();
            *s += 1;
            *s
        };
        self.retained.borrow_mut().insert(
            gva,
            RetainedArenaSlab {
                len,
                fd,
                fd_offset,
                seq,
                owner,
            },
        );
        *self.retained_bytes.borrow_mut() += len;
        Ok(())
    }

    /// Evicts any retained `PROT_NONE` slab mappings overlapping `[gva, gva + len)`.
    /// Returns `false` if any `reset_prot_none` syscall failed (caller should demote the arena).
    pub(crate) fn evict_retained_range(&self, gva: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = gva.checked_add(len).map(|e| e.min(ARENA_SIZE)) else {
            return true;
        };
        if gva < end {
            return self.evict_retained_overlapping(gva, end);
        }
        true
    }

    fn evict_retained_overlapping(&self, lo: u64, hi: u64) -> bool {
        let evicted: Vec<(u64, RetainedArenaSlab)> = {
            let mut ret = self.retained.borrow_mut();
            if ret.is_empty() {
                return true;
            }
            let first = ret.range(..=lo).next_back().map_or(lo, |(&s, _)| s);
            let keys: Vec<u64> = ret
                .range(first..hi)
                .filter(|&(&s, e)| s + e.len > lo && s < hi)
                .map(|(&s, _)| s)
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            let mut bytes = self.retained_bytes.borrow_mut();
            for k in keys {
                if let Some(entry) = ret.remove(&k) {
                    *bytes -= entry.len;
                    out.push((k, entry));
                }
            }
            out
        };
        let mut ok = true;
        for (s, entry) in evicted {
            if reset_prot_none(self.base + s, entry.len) {
                drop(entry.owner);
            } else {
                ok = false;
                *self.retained_bytes.borrow_mut() += entry.len;
                self.retained.borrow_mut().insert(s, entry);
            }
        }
        ok
    }

    fn evict_retained_for_budget(&self, incoming_len: u64) -> bool {
        let mut evicted = Vec::new();
        {
            let mut ret = self.retained.borrow_mut();
            let mut bytes = self.retained_bytes.borrow_mut();
            while ret.len() >= RETAINED_MAX_ENTRIES || *bytes + incoming_len > RETAINED_MAX_BYTES {
                let Some((&oldest_k, _)) = ret.iter().min_by_key(|(_, e)| e.seq) else {
                    break;
                };
                if let Some(entry) = ret.remove(&oldest_k) {
                    *bytes -= entry.len;
                    evicted.push((oldest_k, entry));
                }
            }
        }
        let mut ok = true;
        for (s, entry) in evicted {
            if reset_prot_none(self.base + s, entry.len) {
                drop(entry.owner);
            } else {
                ok = false;
                *self.retained_bytes.borrow_mut() += entry.len;
                self.retained.borrow_mut().insert(s, entry);
            }
        }
        ok
    }

    #[cfg(test)]
    pub(crate) fn retained_count(&self) -> usize {
        self.retained.borrow().len()
    }

    /// Changes host protection on **already-mirrored** sub-intervals of `[gva, gva + len)`.
    /// Unmirrored (`PROT_NONE`) sub-intervals are left untouched so anonymous guard pages are
    /// never accidentally exposed without backing!
    ///
    /// Returns `true` if every required host protection update succeeded, or `false` if any
    /// `mprotect`/`unmirror` syscall failed (caller must demote the arena on `false`).
    pub(crate) fn protect(&self, gva: u64, len: u64, guest_prot: u32) -> bool {
        if len == 0 {
            return true;
        }
        let end = gva.saturating_add(len).min(ARENA_SIZE);
        if gva >= end {
            return true;
        }
        let hp = Self::host_prot(guest_prot);
        if hp == 0 {
            return self.unmirror(gva, end - gva);
        }
        let mut updated = Vec::new();
        let mut ok = true;
        {
            let map = self.mirrored.borrow();
            let first = map.range(..=gva).next_back().map_or(gva, |(&s, _)| s);
            for (&s, &(e, old_hp)) in map.range(first..end) {
                let lo = gva.max(s);
                let hi = end.min(e);
                if lo < hi && old_hp != hp {
                    // SAFETY: `[self.base + lo, self.base + hi)` is a currently mirrored
                    // sub-interval inside this lease's reserved 32 GiB window.
                    let rc = unsafe {
                        libc::mprotect(
                            (self.base + lo) as *mut libc::c_void,
                            (hi - lo) as usize,
                            hp,
                        )
                    };
                    if rc == 0 {
                        updated.push((lo, hi));
                    } else {
                        ok = false;
                    }
                }
            }
        }
        for (lo, hi) in updated {
            self.note_mirrored(lo, hi, hp);
        }
        ok
    }

    /// Unmaps mirrored sub-intervals of `[gva, gva + len)` back to `PROT_NONE`, preserving the
    /// underlying `32 GiB` arena reservation.
    ///
    /// Returns `true` if every overlapping interval was reset to `PROT_NONE`. Any interval whose
    /// `mmap(MAP_FIXED)` fails is kept in `self.mirrored` and `false` is returned so the caller
    /// can demote the arena.
    pub(crate) fn unmirror(&self, gva: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let end = gva.saturating_add(len).min(ARENA_SIZE);
        if gva >= end {
            return true;
        }
        let mut ok = self.evict_retained_overlapping(gva, end);
        let mut map = self.mirrored.borrow_mut();
        let first = map.range(..=gva).next_back().map_or(gva, |(&s, _)| s);
        let overlaps: Vec<(u64, u64, libc::c_int)> = map
            .range(first..end)
            .filter(|&(&s, &(e, _))| e > gva && s < end)
            .map(|(&s, &(e, hp))| (s, e, hp))
            .collect();
        for (s, e, hp) in overlaps {
            let lo = gva.max(s);
            let hi = end.min(e);
            if lo < hi && !reset_prot_none(self.base + lo, hi - lo) {
                ok = false;
                continue;
            }
            map.remove(&s);
            if s < lo {
                map.insert(s, (lo, hp));
            }
            if hi < e {
                map.insert(hi, (e, hp));
            }
        }
        ok
    }

    /// Resets the entire `32 GiB` arena window back to a single `PROT_NONE` mapping, collapsing
    /// host VMA count to 1 and unconditionally wiping any stale mirrored or retained mappings.
    ///
    /// Returns `true` on success; on `MAP_FAILED`, leaves `self.mirrored` and `self.retained`
    /// intact and returns `false` so `Drop` leaks the poisoned slot rather than recycling it to
    /// another process.
    fn unmirror_all(&self) -> bool {
        if !reset_prot_none(self.base, ARENA_SIZE) {
            return false;
        }
        let retained = {
            let mut ret = self.retained.borrow_mut();
            *self.retained_bytes.borrow_mut() = 0;
            std::mem::take(&mut *ret)
        };
        drop(retained);
        self.mirrored.borrow_mut().clear();
        true
    }

    /// Whether `[gva, gva + len)` is completely covered by currently mirrored ranges.
    #[cfg(test)]
    pub(crate) fn is_mirrored(&self, gva: u64, len: u64) -> bool {
        self.is_mirrored_with_host_prot(gva, len, 0)
    }

    /// Whether `[gva, gva + len)` is completely covered by mirrored ranges granting at least
    /// `guest_prot`.
    pub(crate) fn is_mirrored_with_prot(&self, gva: u64, len: u64, guest_prot: u32) -> bool {
        let need_hp = Self::host_prot(guest_prot);
        need_hp != 0 && self.is_mirrored_with_host_prot(gva, len, need_hp)
    }

    fn is_mirrored_with_host_prot(&self, gva: u64, len: u64, need_hp: libc::c_int) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = gva.checked_add(len) else {
            return false;
        };
        let map = self.mirrored.borrow();
        let mut cur = gva;
        let first = map.range(..=gva).next_back().map_or(gva, |(&s, _)| s);
        for (&s, &(e, hp)) in map.range(first..end) {
            if e <= cur {
                continue;
            }
            if s > cur || (hp & need_hp) != need_hp {
                return false;
            }
            cur = e;
            if cur >= end {
                return true;
            }
        }
        cur >= end
    }

    fn note_mirrored(&self, mut lo: u64, mut hi: u64, hp: libc::c_int) {
        let mut map = self.mirrored.borrow_mut();
        let first = map.range(..lo).next_back().map_or(lo, |(&s, _)| s);
        let overlaps: Vec<(u64, u64, libc::c_int)> = map
            .range(first..=hi)
            .filter(|&(&s, &(e, _))| e >= lo && s <= hi)
            .map(|(&s, &(e, old_hp))| (s, e, old_hp))
            .collect();
        for (s, e, old_hp) in overlaps {
            if e == lo && old_hp != hp {
                continue;
            }
            if s == hi && old_hp != hp {
                continue;
            }
            map.remove(&s);
            if old_hp == hp {
                lo = lo.min(s);
                hi = hi.max(e);
            } else {
                if s < lo {
                    map.insert(s, (lo, old_hp));
                }
                if hi < e {
                    map.insert(hi, (e, old_hp));
                }
            }
        }
        map.insert(lo, (hi, hp));
    }
}

impl Drop for ArenaLease {
    fn drop(&mut self) {
        if self.unmirror_all() {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.release(self.slot_idx);
        } else {
            // Leak retained slab owners along with the poisoned slot so their `MemfdSlabLease`
            // extents are never returned to `MEMFD_SLAB_POOL` while live `MAP_SHARED` mappings
            // remain in this slot.
            let leaked = std::mem::take(&mut *self.retained.borrow_mut());
            *self.retained_bytes.borrow_mut() = 0;
            std::mem::forget(leaked);
            crate::debug::log(format_args!(
                "direct_arena: unmirror_all failed for slot {} ({:#x}); leaking poisoned slot",
                self.slot_idx, self.base
            ));
        }
    }
}

/// Per-`Kernel` (BKL-only) tracker of live `Mm`s currently holding Direct Arena slots, enabling
/// LRU eviction of sleeping (`!in_guest`) daemon processes (e.g. `init`, `dockerd`, `sleep`)
/// when a newly launched foreground workload needs a slot.
#[derive(Default)]
pub(crate) struct ArenaOwners {
    owners: Vec<OwnerEntry>,
}

struct OwnerEntry {
    slot_idx: usize,
    mm_id: u64,
    mm: Weak<crate::cell::RefCell<Mm>>,
    seq: u64,
}

static OWNER_SEQ: AtomicU64 = AtomicU64::new(1);

impl ArenaOwners {
    pub(crate) fn record(
        &mut self,
        slot_idx: usize,
        mm_id: u64,
        mm: Weak<crate::cell::RefCell<Mm>>,
    ) {
        let seq = OWNER_SEQ.fetch_add(1, Ordering::Relaxed);
        self.owners
            .retain(|e| e.slot_idx != slot_idx && e.mm.strong_count() > 0);
        self.owners.push(OwnerEntry {
            slot_idx,
            mm_id,
            mm,
            seq,
        });
    }

    pub(crate) fn touch(&mut self, mm_id: u64) {
        let seq = OWNER_SEQ.fetch_add(1, Ordering::Relaxed);
        if let Some(e) = self.owners.iter_mut().find(|e| e.mm_id == mm_id) {
            e.seq = seq;
        }
    }

    pub(crate) fn remove(&mut self, mm_id: u64) {
        self.owners
            .retain(|e| e.mm_id != mm_id && e.mm.strong_count() > 0);
    }

    /// Acquires a free arena slot, or evicts the least-recently-used sleeping (`!any_user_in_guest`)
    /// owner whose `mm_id != requester_id` and acquires its freshly released slot.
    pub(crate) fn acquire_or_evict(&mut self, requester_id: u64) -> Option<ArenaLease> {
        // Prune dropped Mms and entries that already self-demoted (no longer hold a slot).
        self.owners.retain(|e| {
            let Some(rc) = e.mm.upgrade() else {
                return false;
            };
            rc.try_borrow()
                .map_or(true, |mm| mm.direct_arena_base() != 0)
        });
        loop {
            if let Some(lease) = ArenaLease::try_acquire() {
                return Some(lease);
            }
            // Pick oldest sleeping owner (0 threads currently in guest mode) still holding a slot.
            let victim_pos = self
                .owners
                .iter()
                .enumerate()
                .filter(|(_, e)| e.mm_id != requester_id)
                .filter_map(|(i, e)| {
                    let rc = e.mm.upgrade()?;
                    let mm = rc.try_borrow().ok()?;
                    (mm.direct_arena_base() != 0 && !mm.any_user_in_guest()).then_some((i, e.seq))
                })
                .min_by_key(|&(_, seq)| seq)
                .map(|(i, _)| i)?;
            let victim = self.owners.remove(victim_pos);
            if let Some(rc) = victim.mm.upgrade()
                && let Ok(mut mm) = rc.try_borrow_mut()
            {
                mm.demote_direct_arena();
            }
        }
    }
}

/// Allocates a dedicated `memfd`-backed `HostRegion` buffer of `len` bytes (`ftruncate` + `MAP_SHARED`).
pub(crate) fn alloc_memfd_region(len: usize) -> Result<(Arc<OwnedFd>, std::ptr::NonNull<u8>), i32> {
    let file = appine_hal::memfd(c"appine-arena")?;
    let fd: OwnedFd = file.into();
    let ptr = appine_hal::map_memfd(fd.as_raw_fd(), len)?;
    Ok((Arc::new(fd), ptr))
}

/// Allocates anonymous `memfd` backing for `len` bytes, sub-allocating from [`MEMFD_SLAB_POOL`]
/// when `len <= SLAB_MAX_ALLOC` (0 syscalls on pool hit) and falling back to a dedicated `memfd`
/// for larger mappings or when the pool hits its VA cap.
pub(crate) fn alloc_memfd_region_pooled(len: usize) -> Result<MemfdAlloc, i32> {
    let page = appine_hal::page_size();
    if len == 0 || len > SLAB_MAX_ALLOC || !len.is_multiple_of(page) {
        let (fd, base) = alloc_memfd_region(len)?;
        return Ok(MemfdAlloc::Dedicated { fd, base });
    }
    {
        let mut pool = MEMFD_SLAB_POOL.lock().unwrap_or_else(|e| e.into_inner());
        for entry in &mut pool.chunks {
            if let Some(offset) = entry.alloc(len) {
                return Ok(MemfdAlloc::Slab(MemfdSlabLease {
                    chunk: entry.chunk.clone(),
                    offset,
                    len,
                }));
            }
        }
        if pool.chunks.len() >= SLAB_MAX_CHUNKS {
            drop(pool);
            let (fd, base) = alloc_memfd_region(len)?;
            return Ok(MemfdAlloc::Dedicated { fd, base });
        }
    }
    let (fd, base) = alloc_memfd_region(SLAB_CHUNK_BYTES)?;
    let mut pool = MEMFD_SLAB_POOL.lock().unwrap_or_else(|e| e.into_inner());
    if pool.chunks.len() >= SLAB_MAX_CHUNKS {
        for entry in &mut pool.chunks {
            if let Some(offset) = entry.alloc(len) {
                let lease = MemfdSlabLease {
                    chunk: entry.chunk.clone(),
                    offset,
                    len,
                };
                drop(pool);
                // SAFETY: newly allocated chunk was never inserted into the pool or shared.
                unsafe { appine_hal::unmap(base, SLAB_CHUNK_BYTES) };
                drop(fd);
                return Ok(MemfdAlloc::Slab(lease));
            }
        }
        drop(pool);
        // SAFETY: newly allocated chunk was never inserted into the pool or shared.
        unsafe { appine_hal::unmap(base, SLAB_CHUNK_BYTES) };
        drop(fd);
        let (ded_fd, ded_base) = alloc_memfd_region(len)?;
        return Ok(MemfdAlloc::Dedicated {
            fd: ded_fd,
            base: ded_base,
        });
    }
    let id = pool.next_id;
    pool.next_id += 1;
    let chunk = Arc::new(SlabChunk {
        id,
        fd,
        base,
        len: SLAB_CHUNK_BYTES,
    });
    let mut free = BTreeMap::new();
    if SLAB_CHUNK_BYTES > len {
        free.insert(len, SLAB_CHUNK_BYTES - len);
    }
    pool.chunks.push(SlabChunkEntry {
        chunk: chunk.clone(),
        free,
        free_bytes: SLAB_CHUNK_BYTES - len,
    });
    Ok(MemfdAlloc::Slab(MemfdSlabLease {
        chunk,
        offset: 0,
        len,
    }))
}

/// Reclaims pages in `[used_start, used_end)` of a released slab extent via `FALLOC_FL_PUNCH_HOLE`
/// (with `MADV_REMOVE` and zero-fill fallbacks) and returns the extent to [`MEMFD_SLAB_POOL`].
pub(crate) fn release_memfd_slab(lease: MemfdSlabLease, used_start: usize, used_end: usize) {
    let page = appine_hal::page_size();
    if used_start < used_end {
        let end = used_end.min(lease.len);
        let start = used_start.min(end) & !(page - 1);
        let aligned_end = end.next_multiple_of(page).min(lease.len);
        if start < aligned_end {
            let discard_len = aligned_end - start;
            let file_off = (lease.offset + start) as u64;
            let punched =
                appine_hal::punch_hole(lease.chunk.fd.as_raw_fd(), file_off, discard_len as u64)
                    .is_ok()
                    || unsafe {
                        let ptr =
                            std::ptr::NonNull::new_unchecked(lease.base().as_ptr().add(start));
                        appine_hal::remove(ptr, discard_len).is_ok()
                    };
            if !punched {
                // SAFETY: `lease` owns `[lease.offset, lease.offset + lease.len)` exclusively.
                unsafe {
                    std::ptr::write_bytes(lease.base().as_ptr().add(start), 0, discard_len);
                }
            }
        }
    }

    let mut dropped_chunks: Vec<Arc<SlabChunk>> = Vec::new();
    {
        let mut pool = MEMFD_SLAB_POOL.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = pool
            .chunks
            .iter_mut()
            .find(|e| e.chunk.id == lease.chunk.id)
        {
            entry.free_extent(lease.offset, lease.len);
        }
        let mut idle_count = pool.chunks.iter().filter(|e| e.is_idle()).count();
        if idle_count > SLAB_MAX_IDLE_CHUNKS {
            let mut i = pool.chunks.len();
            while i > 0 && idle_count > SLAB_MAX_IDLE_CHUNKS {
                i -= 1;
                if pool.chunks[i].is_idle() {
                    let removed = pool.chunks.swap_remove(i);
                    dropped_chunks.push(removed.chunk);
                    idle_count -= 1;
                }
            }
        }
    }
    drop(lease);
    drop(dropped_chunks);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::flags;
    use crate::uaccess::UserSlice;

    /// Serialize arena pool tests since `POOL` is process-global.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Creates a shared `Mm` with Direct Arena layout enabled and a live arena lease attached.
    fn new_arena_mm(owners: &mut ArenaOwners) -> (std::rc::Rc<crate::cell::RefCell<Mm>>, u64) {
        let mm_rc = Mm::new().into_shared();
        let base = {
            let mut mm = mm_rc.borrow_mut();
            mm.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(mm.id).expect("arena slot");
            let base = lease.base();
            owners.record(lease.slot_idx(), mm.id, std::rc::Rc::downgrade(&mm_rc));
            // Attach lease directly to verify mirroring on x86_64 as well as aarch64.
            mm.attach_direct_arena_for_test(lease);
            base
        };
        (mm_rc, base)
    }

    #[test]
    fn tier_capabilities_match_execution_modes() {
        use crate::process::Tier;

        assert!(!Tier::Interpreter.uses_dbt());
        assert!(!Tier::Interpreter.uses_direct_arena());
        assert!(Tier::Dbt.uses_dbt());
        assert!(!Tier::Dbt.uses_direct_arena());
        assert!(Tier::DirectArena.uses_dbt());
        assert!(Tier::DirectArena.uses_direct_arena());
        assert_eq!(
            is_supported(),
            appine_engine::Dbt::is_supported() && host_page_eligible()
        );
    }

    #[test]
    fn pool_reserves_and_reuses_slots_cleanly() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let n = reserved_slot_count();
        assert!(
            (1..=MAX_SLOTS).contains(&n),
            "expected 1..={MAX_SLOTS} slots, got {n}"
        );
        let mut leases = Vec::new();
        for _ in 0..n {
            let lease = ArenaLease::try_acquire().expect("free slot");
            assert_eq!(lease.base() & (ARENA_SIZE - 1), 0);
            leases.push(lease);
        }
        assert!(
            ArenaLease::try_acquire().is_none(),
            "pool should be exhausted"
        );
        let freed_base = leases.pop().unwrap().base();
        let reacquired = ArenaLease::try_acquire().expect("released slot reused");
        assert_eq!(reacquired.base(), freed_base);
    }

    #[test]
    fn vma_mirroring_brk_mprotect_mremap_munmap_and_discard() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut owners = ArenaOwners::default();
        let (mm_rc, base) = new_arena_mm(&mut owners);
        {
            let mut mm = mm_rc.borrow_mut();

            // 1. Anonymous mmap mirrored coherently between H_BASE+gva and kernel read/write.
            let rw = prot::READ | prot::WRITE;
            let addr = mm
                .mmap(
                    0,
                    4 * PAGE_SIZE,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            assert!(addr + 4 * PAGE_SIZE <= ARENA_SIZE);
            assert_eq!(
                mm.ensure_arena_mirrored(addr, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            unsafe {
                let p = (base + addr) as *mut u64;
                p.write_volatile(0x1122_3344_5566_7788);
            }
            let mut buf = [0u8; 8];
            mm.read(UserSlice::new(addr, 8), &mut buf).unwrap();
            assert_eq!(u64::from_le_bytes(buf), 0x1122_3344_5566_7788);
            mm.write_kernel(addr + 8, &0xdead_beef_cafe_babeu64.to_le_bytes())
                .unwrap();
            let got = unsafe { ((base + addr + 8) as *const u64).read_volatile() };
            assert_eq!(got, 0xdead_beef_cafe_babe);

            // 2. discard_range (MADV_DONTNEED) zeroes memfd-backed pages across both views!
            let (_, res) = mm.discard_range(addr, PAGE_SIZE, false);
            res.unwrap();
            let zeroed = unsafe { ((base + addr) as *const u64).read_volatile() };
            assert_eq!(zeroed, 0, "MADV_DONTNEED on memfd must punch hole and zero");
            mm.read(UserSlice::new(addr, 8), &mut buf).unwrap();
            assert_eq!(u64::from_le_bytes(buf), 0);

            // 3. brk grow, write, shrink, regrow must zero reclaimed tail.
            let brk0 = 0x2000_0000;
            mm.set_brk(brk0);
            assert_eq!(mm.brk(brk0 + 4 * PAGE_SIZE, false), brk0 + 4 * PAGE_SIZE);
            assert_eq!(
                mm.ensure_arena_mirrored(brk0, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            unsafe {
                ((base + brk0 + 2 * PAGE_SIZE) as *mut u64).write_volatile(0x5a5a_a5a5_1234_5678);
            }
            assert_eq!(mm.brk(brk0 + PAGE_SIZE, false), brk0 + PAGE_SIZE);
            assert_eq!(mm.brk(brk0 + 4 * PAGE_SIZE, false), brk0 + 4 * PAGE_SIZE);
            assert_eq!(
                mm.ensure_arena_mirrored(brk0 + 2 * PAGE_SIZE, prot::READ),
                ArenaMirrorOutcome::Mirrored
            );
            let regrown = unsafe { ((base + brk0 + 2 * PAGE_SIZE) as *const u64).read_volatile() };
            assert_eq!(regrown, 0, "shrunk+regrown brk page must read zero");

            // 4. mprotect RW -> PROT_NONE unmirrors, PROT_NONE -> RW remirrors same data.
            unsafe {
                ((base + addr + PAGE_SIZE) as *mut u64).write_volatile(0xfeed_face_0000_0042);
            }
            mm.mprotect(addr + PAGE_SIZE, PAGE_SIZE, 0).unwrap();
            assert!(!mm.arena_is_mirrored_for_test(addr + PAGE_SIZE, PAGE_SIZE));
            mm.mprotect(addr + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert_eq!(
                mm.ensure_arena_mirrored(addr + PAGE_SIZE, prot::READ),
                ArenaMirrorOutcome::Mirrored
            );
            let kept = unsafe { ((base + addr + PAGE_SIZE) as *const u64).read_volatile() };
            assert_eq!(kept, 0xfeed_face_0000_0042);

            // 5. mremap move unmirrors old VA and mirrors new VA with intact data.
            let moved = mm
                .mremap(addr, 4 * PAGE_SIZE, 4 * PAGE_SIZE, true, None)
                .unwrap();
            if moved != addr {
                assert!(!mm.arena_is_mirrored_for_test(addr, 4 * PAGE_SIZE));
            }
            assert_eq!(
                mm.ensure_arena_mirrored(moved + PAGE_SIZE, prot::READ),
                ArenaMirrorOutcome::Mirrored
            );
            let moved_val = unsafe { ((base + moved + PAGE_SIZE) as *const u64).read_volatile() };
            assert_eq!(moved_val, 0xfeed_face_0000_0042);

            // 6. munmap unmirrors cleanly.
            mm.munmap(moved, 4 * PAGE_SIZE).unwrap();
            assert!(!mm.arena_is_mirrored_for_test(moved, 4 * PAGE_SIZE));
        }
        owners.remove(mm_rc.borrow().id);
    }

    #[test]
    fn fork_cow_isolates_parent_arena_and_child_soft_mmu() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut owners = ArenaOwners::default();
        let rw = prot::READ | prot::WRITE;
        let len = 256 * 1024; // > LEND_ALL_MAX (64 KiB): exercises memfd_touched_pages!
        let (parent_rc, base) = new_arena_mm(&mut owners);
        let addr = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(0, len, rw, flags::MAP_PRIVATE | flags::MAP_ANONYMOUS, None)
                .unwrap();
            assert_eq!(
                parent.ensure_arena_mirrored(addr, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            // Write ONLY through H_BASE + addr (never touching region.base directly!).
            for page in 0..(len / PAGE_SIZE) {
                unsafe {
                    ((base + addr + page * PAGE_SIZE) as *mut u64)
                        .write_volatile(0xaa00_0000_0000_0000 | page);
                }
            }
            addr
        };

        let child_rc = parent_rc.borrow_mut().fork().expect("fork");
        assert_eq!(
            child_rc.borrow().direct_arena_base(),
            0,
            "forked child starts on soft-MMU"
        );

        // Child must see every page parent wrote via H_BASE + addr.
        for page in 0..(len / PAGE_SIZE) {
            let mut buf = [0u8; 8];
            child_rc
                .borrow()
                .read(UserSlice::new(addr + page * PAGE_SIZE, 8), &mut buf)
                .unwrap();
            assert_eq!(u64::from_le_bytes(buf), 0xaa00_0000_0000_0000 | page);
        }

        // Child CoW break on page 1 must not corrupt parent's arena view.
        child_rc
            .borrow_mut()
            .write_kernel(addr + PAGE_SIZE, &0xbb11_2233_4455_6677u64.to_le_bytes())
            .unwrap();
        let parent_p1 = unsafe { ((base + addr + PAGE_SIZE) as *const u64).read_volatile() };
        assert_eq!(parent_p1, 0xaa00_0000_0000_0001);

        // Parent CoW break on page 2 -> write through H_BASE must not corrupt child.
        assert!(parent_rc.borrow().cow_break(addr + 2 * PAGE_SIZE));
        unsafe {
            ((base + addr + 2 * PAGE_SIZE) as *mut u64).write_volatile(0xcc99_8877_6655_4433);
        }
        let mut buf = [0u8; 8];
        child_rc
            .borrow()
            .read(UserSlice::new(addr + 2 * PAGE_SIZE, 8), &mut buf)
            .unwrap();
        assert_eq!(u64::from_le_bytes(buf), 0xaa00_0000_0000_0002);
    }

    #[test]
    fn mapping_above_32g_demotes_arena_and_idle_eviction_reclaims_slot() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut owners = ArenaOwners::default();
        let (mm_rc, _) = new_arena_mm(&mut owners);
        {
            let mut mm = mm_rc.borrow_mut();
            assert_ne!(mm.direct_arena_base(), 0);
            let gen_before = mm.generations().space.load(Ordering::SeqCst);

            // Mapping at 36 GiB (> 32 GiB) must cleanly demote off Direct Arena.
            let high = 36u64 << 30;
            let mapped = mm
                .mmap(
                    high,
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                    None,
                )
                .unwrap();
            assert_eq!(mapped, high);
            assert_eq!(mm.direct_arena_base(), 0);
            assert!(mm.generations().space.load(Ordering::SeqCst) > gen_before);
        }

        // Fill all reserved slots with sleeping Mms and verify LRU eviction succeeds.
        let n = reserved_slot_count();
        let mut sleepers = Vec::new();
        for _ in 0..n {
            let (s_rc, _) = new_arena_mm(&mut owners);
            sleepers.push(s_rc);
        }
        let first_base = sleepers[0].borrow().direct_arena_base();
        let newcomer = Mm::new().into_shared();
        let evicted_lease = owners
            .acquire_or_evict(newcomer.borrow().id)
            .expect("evicting oldest sleeping owner should yield a slot");
        assert_eq!(evicted_lease.base(), first_base);
        assert_eq!(
            sleepers[0].borrow().direct_arena_base(),
            0,
            "oldest sleeping owner must be demoted"
        );
    }

    #[test]
    fn large_private_anon_fault_per_leaf_span_survives_fork() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut owners = ArenaOwners::default();
        let rw = prot::READ | prot::WRITE;
        let len = 8 * crate::mm::LEAF_SPAN;
        let num_pages = len / PAGE_SIZE;

        let (parent_rc, base) = new_arena_mm(&mut owners);
        let (addr, fault_count) = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(0, len, rw, flags::MAP_PRIVATE | flags::MAP_ANONYMOUS, None)
                .unwrap();

            let mut fault_count = 0u64;
            for page in 0..num_pages {
                let gva = addr + page * PAGE_SIZE;
                if !parent.arena_is_mirrored_with_prot_for_test(gva, PAGE_SIZE, prot::WRITE) {
                    assert_eq!(parent.try_fault_in(gva, prot::WRITE), Ok(true));
                    assert_eq!(
                        parent.ensure_arena_mirrored(gva, prot::WRITE),
                        ArenaMirrorOutcome::Mirrored
                    );
                    fault_count += 1;
                }
                unsafe {
                    ((base + gva) as *mut u64).write_volatile(0xA500_0000_0000_0000 | page);
                }
            }
            (addr, fault_count)
        };

        let child_rc = parent_rc.borrow_mut().fork().expect("fork");
        let mut mismatches = 0usize;
        let mut first_bad = None;
        for page in 0..num_pages {
            let mut buf = [0u8; 8];
            child_rc
                .borrow()
                .read(UserSlice::new(addr + page * PAGE_SIZE, 8), &mut buf)
                .unwrap();
            let got = u64::from_le_bytes(buf);
            let want = 0xA500_0000_0000_0000 | page;
            if got != want {
                mismatches += 1;
                if first_bad.is_none() {
                    first_bad = Some((page, got, want));
                }
            }
        }
        assert_eq!(
            mismatches, 0,
            "child lost pages after fork (first_bad={first_bad:?}, faults={fault_count}, base={base:#x})"
        );
        assert_eq!(
            fault_count,
            len / crate::mm::LEAF_SPAN,
            "expected exactly one fault per 2 MiB LEAF_SPAN window"
        );
        owners.remove(parent_rc.borrow().id);
    }

    #[test]
    fn large_private_anon_mprotect_cycle_keeps_unfaulted_pages_trapping() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut owners = ArenaOwners::default();
        let rw = prot::READ | prot::WRITE;
        let len = 8 * crate::mm::LEAF_SPAN;
        let page512_off = crate::mm::LEAF_SPAN;

        let (parent_rc, base) = new_arena_mm(&mut owners);
        let addr = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(0, len, rw, flags::MAP_PRIVATE | flags::MAP_ANONYMOUS, None)
                .unwrap();

            assert_eq!(parent.try_fault_in(addr, prot::WRITE), Ok(true));
            assert_eq!(
                parent.ensure_arena_mirrored(addr, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            unsafe {
                ((base + addr) as *mut u64).write_volatile(0x1111_2222_3333_0000);
            }

            parent.mprotect(addr, len, prot::READ).unwrap();
            parent.mprotect(addr, len, rw).unwrap();

            assert!(
                !parent.arena_is_mirrored_for_test(addr + page512_off, PAGE_SIZE),
                "unfaulted page 512 (2 MiB) must remain PROT_NONE after mprotect cycle"
            );

            assert_eq!(
                parent.try_fault_in(addr + page512_off, prot::WRITE),
                Ok(true)
            );
            assert_eq!(
                parent.ensure_arena_mirrored(addr + page512_off, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            assert!(
                parent
                    .mmu()
                    .translate(addr + page512_off, prot::WRITE)
                    .is_some(),
                "page 512 must have a writable soft-MMU entry before fork"
            );
            unsafe {
                ((base + addr + page512_off) as *mut u64).write_volatile(0x4444_5555_6666_0200);
            }
            addr
        };

        let child_rc = parent_rc.borrow_mut().fork().expect("fork");
        let mut buf0 = [0u8; 8];
        let mut buf512 = [0u8; 8];
        child_rc
            .borrow()
            .read(UserSlice::new(addr, 8), &mut buf0)
            .unwrap();
        child_rc
            .borrow()
            .read(UserSlice::new(addr + page512_off, 8), &mut buf512)
            .unwrap();
        assert_eq!(u64::from_le_bytes(buf0), 0x1111_2222_3333_0000);
        assert_eq!(
            u64::from_le_bytes(buf512),
            0x4444_5555_6666_0200,
            "page 512 must survive fork (base={base:#x})"
        );

        parent_rc.borrow_mut().mprotect(addr, len, rw).unwrap();
        assert!(
            parent_rc
                .borrow()
                .mmu()
                .translate(addr, prot::WRITE)
                .is_none(),
            "CoW-lent page 0 must stay read-only in soft-MMU after mprotect(RW)"
        );
        assert!(
            !parent_rc
                .borrow()
                .arena_is_mirrored_with_prot_for_test(addr, PAGE_SIZE, prot::WRITE),
            "CoW-lent page 0 must not be tracked writable in Direct Arena after mprotect(RW)"
        );
        let maps = std::fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
        let arena_p0 = base + addr;
        let perms = maps
            .lines()
            .find_map(|line| {
                let mut parts = line.split_whitespace();
                let range = parts.next()?;
                let perms = parts.next()?;
                let (lo, hi) = range.split_once('-')?;
                let lo = u64::from_str_radix(lo, 16).ok()?;
                let hi = u64::from_str_radix(hi, 16).ok()?;
                (lo <= arena_p0 && arena_p0 < hi).then(|| perms.to_string())
            })
            .expect("arena page 0 VMA in /proc/self/maps");
        assert!(
            !perms.contains('w'),
            "CoW-lent page 0 in Direct Arena must remain non-writable after mprotect(RW), got {perms}"
        );

        owners.remove(parent_rc.borrow().id);
    }

    #[test]
    fn private_file_memfd_discard_release_and_refresh_extent() {
        use std::io::Write;
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut file = appine_hal::memfd(c"direct-arena-pf").unwrap();
        let orig = vec![0x42u8; PAGE_SIZE as usize];
        file.write_all(&orig).unwrap();
        let raw = file.as_raw_fd();

        let mut owners = ArenaOwners::default();
        let (mm_rc, base) = new_arena_mm(&mut owners);
        {
            let mut mm = mm_rc.borrow_mut();

            // Map 2 pages RW PrivateFile over a 1-page file -> converted to memfd.
            let rw = prot::READ | prot::WRITE;
            let addr = mm
                .mmap(
                    0,
                    2 * PAGE_SIZE,
                    rw,
                    flags::MAP_PRIVATE,
                    Some((raw, 0, true)),
                )
                .unwrap();
            assert!(
                mm.vma_is_memfd_for_test(addr),
                "writable PrivateFile should use memfd backing in Direct Arena"
            );
            assert_eq!(
                mm.ensure_arena_mirrored(addr, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            // Dirty page 0 through the Direct Arena mirror.
            unsafe {
                ((base + addr) as *mut u8).write_volatile(0x99);
            }
            let mut b = [0u8; 1];
            mm.read(UserSlice::new(addr, 1), &mut b).unwrap();
            assert_eq!(b[0], 0x99);

            // 1. MADV_DONTNEED (`discard_range`) must return a Reread for memfd PrivateFile
            //    instead of running a no-op `discard_file_host`.
            let (rereads, res) = mm.discard_range(addr, PAGE_SIZE, false);
            res.unwrap();
            assert_eq!(rereads.len(), 1);
            assert_eq!(rereads[0].addr, addr);
            assert_eq!(rereads[0].len, PAGE_SIZE);
            mm.fill_private(addr, &orig);
            let restored = unsafe { ((base + addr) as *const u8).read_volatile() };
            assert_eq!(restored, 0x42, "fill_private must restore arena mirror too");

            // 2. Grow the underlying file to 2 pages -> `fault_past_eof` / `refresh_file_extent`
            //    must split and map the newly grown tail instead of exposing memfd zeros.
            let page1_data = vec![0x7au8; PAGE_SIZE as usize];
            file.write_all(&page1_data).unwrap();
            assert_eq!(mm.fault_past_eof(addr + PAGE_SIZE, prot::READ), Some(false));
            mm.read(UserSlice::new(addr + PAGE_SIZE, 1), &mut b)
                .unwrap();
            assert_eq!(b[0], 0x7a, "grown file tail must reflect real file bytes");

            // 3. `Mm::release` (process_mrelease) must punch-hole / zero memfd-backed PrivateFile
            //    pages rather than calling no-op `discard_whole_host_pages`.
            mm.release();
            let after_release = unsafe { ((base + addr) as *const u8).read_volatile() };
            assert_eq!(
                after_release, 0,
                "Mm::release must discard memfd-backed PrivateFile"
            );
        }
        owners.remove(mm_rc.borrow().id);
    }

    #[test]
    fn write_force_unmirrors_read_only_non_memfd_private_file() {
        use std::io::Write;
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut file = appine_hal::memfd(c"direct-arena-ro-pf").unwrap();
        let orig = vec![0x11u8; PAGE_SIZE as usize];
        file.write_all(&orig).unwrap();
        let raw = file.as_raw_fd();

        let mut owners = ArenaOwners::default();
        let (mm_rc, base) = new_arena_mm(&mut owners);
        {
            let mut mm = mm_rc.borrow_mut();

            let addr = mm
                .mmap(
                    0,
                    PAGE_SIZE,
                    prot::READ,
                    flags::MAP_PRIVATE,
                    Some((raw, 0, false)),
                )
                .unwrap();
            assert!(!mm.vma_is_memfd_for_test(addr));
            assert_eq!(
                mm.ensure_arena_mirrored(addr, prot::READ),
                ArenaMirrorOutcome::Mirrored
            );
            assert!(mm.arena_is_mirrored_for_test(addr, PAGE_SIZE));
            let before = unsafe { ((base + addr) as *const u8).read_volatile() };
            assert_eq!(before, 0x11);

            // SAFETY: `mm` outlives `cpu` in this scope.
            let cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
            let sync = Arc::new(crate::task::TaskSync {
                in_guest: AtomicBool::new(false),
                kicker: cpu.kicker(),
                entry: crate::task::KernelEntry::default(),
            });
            mm.write_force(addr, &[0x55, 0x66, 0x77, 0x88], &sync)
                .unwrap();
            assert!(
                !mm.arena_is_mirrored_for_test(addr, PAGE_SIZE),
                "write_force on non-memfd RO PrivateFile must unmirror stale MAP_PRIVATE view"
            );
            assert_eq!(
                mm.ensure_arena_mirrored(addr, prot::READ),
                ArenaMirrorOutcome::Unmirrorable,
                "written non-memfd PrivateFile must not be re-mirrored from raw fd"
            );
            let mut got = [0u8; 4];
            mm.read(UserSlice::new(addr, 4), &mut got).unwrap();
            assert_eq!(got, [0x55, 0x66, 0x77, 0x88]);
        }
        owners.remove(mm_rc.borrow().id);
    }

    #[test]
    fn tmpfs_private_file_is_never_converted_to_memfd() {
        use crate::mm::FileSource;
        use crate::vfs::TmpfsMapping;
        use std::rc::Rc;

        let (vfs, mount, _dir) = crate::vfs::tests::tmpfs_at_root_dev_boundary("arena-tmpfs-pf");
        let vfs = Rc::new(vfs);
        let (dev, root) = (mount.dev, mount.root.ino().unwrap());
        let (ino, file) = vfs
            .store()
            .create_file(root, b"tmpfs-pf", 0o600, 0, 0)
            .unwrap();
        file.set_len(PAGE_SIZE).unwrap();
        let mapping = TmpfsMapping::new(vfs.clone(), dev, ino, file.as_raw_fd()).unwrap();

        let mut mm = Mm::new();
        mm.enable_direct_arena_layout();

        // Direct writable PrivateFile tmpfs mmap must stay file-backed, not memfd.
        let rw_addr = mm
            .map(
                0,
                PAGE_SIZE,
                prot::READ | prot::WRITE,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, true)),
                Some(FileSource::Tmpfs(mapping.clone())),
            )
            .unwrap();
        assert!(!mm.vma_is_memfd_for_test(rw_addr));

        // Read-only tmpfs PrivateFile upgraded via mprotect(RW) must also stay non-memfd.
        let ro_addr = mm
            .map(
                0,
                PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, true)),
                Some(FileSource::Tmpfs(mapping)),
            )
            .unwrap();
        assert!(!mm.vma_is_memfd_for_test(ro_addr));
        mm.mprotect(ro_addr, PAGE_SIZE, prot::READ | prot::WRITE)
            .unwrap();
        assert!(!mm.vma_is_memfd_for_test(ro_addr));
    }

    #[test]
    fn demote_and_fork_restore_mmap_top_above_32g() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let parent_rc = Mm::new().into_shared();
        {
            let mut parent = parent_rc.borrow_mut();
            parent.enable_direct_arena_layout();
            assert!(parent.mmap_top_for_test() <= ARENA_SIZE);
        }

        // 1. Forked child starts on soft-MMU and must have 47-bit mmap_top + canonical slots.
        let child_rc = parent_rc.borrow_mut().fork().expect("fork");
        {
            let child = child_rc.borrow();
            assert!(
                child.mmap_top_for_test() > ARENA_SIZE,
                "forked child mmap_top must be restored above 32 GiB"
            );
            let canon = child
                .find_canonical_free(0x1234_5678, 2 << 20)
                .expect("canonical library slot in 47-bit window");
            assert!(canon > ARENA_SIZE);
            let free = child.find_free(4 * PAGE_SIZE).expect("free above 32 GiB");
            assert!(free > ARENA_SIZE);
        }

        // 2. Demoting parent restores its 47-bit mmap_top + canonical slots too.
        {
            let mut parent = parent_rc.borrow_mut();
            parent.demote_direct_arena();
            assert!(
                parent.mmap_top_for_test() > ARENA_SIZE,
                "demoted parent mmap_top must be restored above 32 GiB"
            );
            let canon = parent
                .find_canonical_free(0x1234_5678, 2 << 20)
                .expect("canonical library slot after demotion");
            assert!(canon > ARENA_SIZE);
            let free = parent.find_free(4 * PAGE_SIZE).expect("free above 32 GiB");
            assert!(free > ARENA_SIZE);
        }
    }

    #[test]
    fn note_mirrored_coalesces_left_adjacent_same_prot() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let lease = ArenaLease::try_acquire().expect("arena slot");
        lease.note_mirrored(0x1000, 0x2000, libc::PROT_READ);
        lease.note_mirrored(0x2000, 0x3000, libc::PROT_READ | libc::PROT_WRITE);
        assert_eq!(lease.mirrored.borrow().len(), 2);

        // Downgrading [0x2000, 0x3000) to PROT_READ must coalesce with left-adjacent [0x1000, 0x2000).
        lease.note_mirrored(0x2000, 0x3000, libc::PROT_READ);
        let map = lease.mirrored.borrow();
        assert_eq!(map.len(), 1, "left-adjacent same-prot intervals must merge");
        assert_eq!(map.get(&0x1000), Some(&(0x3000, libc::PROT_READ)));
    }

    #[test]
    fn arena_owners_prunes_self_demoted_entries_before_evicting() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let mut owners = ArenaOwners::default();
        let n = reserved_slot_count();
        let mut live = Vec::new();
        for _ in 0..n {
            let (mm_rc, _) = new_arena_mm(&mut owners);
            live.push(mm_rc);
        }
        // Self-demote the oldest owner WITHOUT calling owners.remove().
        let demoted_id = live[0].borrow().id;
        live[0].borrow_mut().demote_direct_arena();
        assert_eq!(live[0].borrow().direct_arena_base(), 0);

        // Re-occupy that freed slot with an external lease so the pool is full again.
        let blocker = ArenaLease::try_acquire().expect("slot freed by self-demotion");
        let newcomer = Mm::new().into_shared();
        if n >= 2 {
            // `acquire_or_evict` must prune `demoted_id` and evict `live[1]` instead of picking
            // the already self-demoted `live[0]` and returning None!
            let acquired = owners
                .acquire_or_evict(newcomer.borrow().id)
                .expect("should skip self-demoted entry and evict live sleeping owner");
            assert_eq!(live[1].borrow().direct_arena_base(), 0);
            assert!(!owners.owners.iter().any(|e| e.mm_id == demoted_id));
            drop(acquired);
        } else {
            assert!(owners.acquire_or_evict(newcomer.borrow().id).is_none());
            assert!(!owners.owners.iter().any(|e| e.mm_id == demoted_id));
        }
        drop(blocker);
    }

    /// Collects `/proc/self/maps` regions overlapping `[addr, addr + len)`.
    fn regions_in(mm: &Mm, addr: u64, len: u64) -> Vec<(u64, u64)> {
        mm.regions()
            .into_iter()
            .filter(|r| r.end > addr && r.start < addr + len)
            .map(|r| (r.start, r.end))
            .collect()
    }

    /// Creates a `memfd` filled with `pages` pages of `byte`.
    fn filled_memfd(name: &std::ffi::CStr, byte: u8, pages: usize) -> std::fs::File {
        use std::io::Write;
        let mut f = appine_hal::memfd(name).unwrap();
        f.write_all(&vec![byte; pages * PAGE_SIZE as usize])
            .unwrap();
        f
    }

    #[test]
    fn private_file_memfd_fork_vma_merge_tracks_actual_writes() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let rw = prot::READ | prot::WRITE;

        // 1. Untouched writable PrivateFile (memfd): split via mprotect(PROT_READ), fork, then
        //    restore RW in child and parent -> both MUST merge back into one 2-page VMA
        //    (reproduces starnix MMapProcTest.PrivateFileMappingCowModifiedIndependentAcrossFork).
        let f1 = filled_memfd(c"direct-arena-pf-untouched", 0u8, 2);
        let mut owners = ArenaOwners::default();
        let (parent_rc, base) = new_arena_mm(&mut owners);
        let (addr1, child1_rc) = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(
                    0,
                    2 * PAGE_SIZE,
                    rw,
                    flags::MAP_PRIVATE,
                    Some((f1.as_raw_fd(), 0, true)),
                )
                .unwrap();
            assert!(parent.vma_is_memfd_for_test(addr));
            // Before any write, both soft-MMU and Direct Arena stay read-only.
            assert!(parent.translate(addr, prot::READ).is_some());
            assert_eq!(
                parent.ensure_arena_mirrored(addr, prot::READ),
                ArenaMirrorOutcome::Mirrored
            );
            parent
                .mprotect(addr + PAGE_SIZE, PAGE_SIZE, prot::READ)
                .unwrap();
            let child = parent.fork().unwrap();
            (addr, child)
        };
        {
            let mut child = child1_rc.borrow_mut();
            child.mprotect(addr1 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert_eq!(
                regions_in(&child, addr1, 2 * PAGE_SIZE),
                vec![(addr1, addr1 + 2 * PAGE_SIZE)],
                "untouched memfd PrivateFile must merge in child after mprotect(RW)"
            );
            // Writing in child after fork must stay independent from parent.
            child.write(UserSlice::new(addr1, 1), &[0x55]).unwrap();
        }
        {
            let mut parent = parent_rc.borrow_mut();
            parent.mprotect(addr1 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert_eq!(
                regions_in(&parent, addr1, 2 * PAGE_SIZE),
                vec![(addr1, addr1 + 2 * PAGE_SIZE)],
                "untouched memfd PrivateFile must merge in parent after mprotect(RW)"
            );
            let mut b = [0u8; 1];
            parent.read(UserSlice::new(addr1, 1), &mut b).unwrap();
            assert_eq!(b[0], 0, "child write must not leak into parent");

            // 2. Sibling-piece write upgrade: split an untouched 2-page memfd PrivateFile, write
            //    to piece 1 (marking the shared HostRegion written), then write-fault on piece 0
            //    and confirm piece 0 upgrades cleanly in both soft-MMU and Direct Arena.
            parent
                .mprotect(addr1 + PAGE_SIZE, PAGE_SIZE, prot::READ)
                .unwrap();
            parent.mprotect(addr1 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert!(parent.try_fault_in(addr1 + PAGE_SIZE, prot::WRITE).unwrap());
            assert_eq!(
                parent.ensure_arena_mirrored(addr1 + PAGE_SIZE, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            // SAFETY: `ensure_arena_mirrored(..., prot::WRITE)` just mirrored this page RW.
            unsafe {
                ((base + addr1 + PAGE_SIZE) as *mut u8).write_volatile(0xaa);
            }
            assert!(parent.try_fault_in(addr1, prot::WRITE).unwrap());
            assert_eq!(
                parent.ensure_arena_mirrored(addr1, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            // SAFETY: `ensure_arena_mirrored(..., prot::WRITE)` just mirrored this page RW.
            unsafe {
                ((base + addr1) as *mut u8).write_volatile(0xbb);
            }
            parent.read(UserSlice::new(addr1, 1), &mut b).unwrap();
            assert_eq!(b[0], 0xbb);
            parent
                .read(UserSlice::new(addr1 + PAGE_SIZE, 1), &mut b)
                .unwrap();
            assert_eq!(b[0], 0xaa);
        }

        // 3. CoW-modified 3-page PrivateFile (written before mprotect + fork): child MUST keep
        //    3 separate VMAs after restoring RW, while parent merges back into 1 VMA
        //    (matches starnix MMapProcTest.PrivateFileMappingCowModifiedPreservedAcrossFork).
        let f2 = filled_memfd(c"direct-arena-pf-modified", 0x11u8, 3);
        let (addr2, child2_rc) = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(
                    0,
                    3 * PAGE_SIZE,
                    rw,
                    flags::MAP_PRIVATE,
                    Some((f2.as_raw_fd(), 0, true)),
                )
                .unwrap();
            assert!(parent.vma_is_memfd_for_test(addr));
            assert!(parent.try_fault_in(addr, prot::WRITE).unwrap());
            assert_eq!(
                parent.ensure_arena_mirrored(addr, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            // SAFETY: `ensure_arena_mirrored(..., prot::WRITE)` just mirrored this page RW.
            unsafe {
                ((base + addr) as *mut u8).write_volatile(0x22);
            }
            parent
                .mprotect(addr + PAGE_SIZE, PAGE_SIZE, prot::READ)
                .unwrap();
            let child = parent.fork().unwrap();
            (addr, child)
        };
        {
            let mut child = child2_rc.borrow_mut();
            child.mprotect(addr2 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert_eq!(
                regions_in(&child, addr2, 3 * PAGE_SIZE),
                vec![
                    (addr2, addr2 + PAGE_SIZE),
                    (addr2 + PAGE_SIZE, addr2 + 2 * PAGE_SIZE),
                    (addr2 + 2 * PAGE_SIZE, addr2 + 3 * PAGE_SIZE),
                ],
                "CoW-modified memfd PrivateFile must retain distinct child anon_vmas across fork"
            );
            let mut b = [0u8; 1];
            child.read(UserSlice::new(addr2, 1), &mut b).unwrap();
            assert_eq!(
                b[0], 0x22,
                "child must observe parent's pre-fork private write"
            );
        }
        {
            let mut parent = parent_rc.borrow_mut();
            parent.mprotect(addr2 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert_eq!(
                regions_in(&parent, addr2, 3 * PAGE_SIZE),
                vec![(addr2, addr2 + 3 * PAGE_SIZE)],
                "parent must still merge back its own split pieces"
            );
        }

        // 4. RO -> RW unshare into memfd on an untouched PrivateFile must still stay unwritten
        //    until an actual write occurs.
        let f3 = filled_memfd(c"direct-arena-pf-unshare", 0x33u8, 2);
        let (addr3, child3_rc) = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(
                    0,
                    2 * PAGE_SIZE,
                    prot::READ,
                    flags::MAP_PRIVATE,
                    Some((f3.as_raw_fd(), 0, true)),
                )
                .unwrap();
            parent.mprotect(addr, PAGE_SIZE, rw).unwrap();
            assert!(parent.vma_is_memfd_for_test(addr));
            let child = parent.fork().unwrap();
            (addr, child)
        };
        {
            let mut child = child3_rc.borrow_mut();
            child.mprotect(addr3 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            assert_eq!(
                regions_in(&child, addr3, 2 * PAGE_SIZE),
                vec![(addr3, addr3 + 2 * PAGE_SIZE)],
                "untouched RO->RW unshared memfd PrivateFile must merge in child"
            );
        }

        owners.remove(parent_rc.borrow().id);
    }

    #[test]
    fn private_file_memfd_with_file_pages_tracks_writes_across_fork() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() {
            return;
        }
        let rw = prot::READ | prot::WRITE;

        let mut owners = ArenaOwners::default();
        let (parent_rc, base) = new_arena_mm(&mut owners);

        // 1. Write via `Mm::write` (`for_each_page` -> `v.pages` -> `fault_range`) on a
        //    software-tracked `memfd` PrivateFile (simulating `!pagemap_readable()` Android).
        let f1 = filled_memfd(c"direct-arena-pf-pages-write", 0x11u8, 3);
        let (addr1, child1_rc) = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(
                    0,
                    3 * PAGE_SIZE,
                    rw,
                    flags::MAP_PRIVATE,
                    Some((f1.as_raw_fd(), 0, true)),
                )
                .unwrap();
            assert!(parent.vma_is_memfd_for_test(addr));
            parent.enable_file_pages_for_test(addr);
            parent.write(UserSlice::new(addr, 1), &[0x77]).unwrap();
            parent
                .mprotect(addr + PAGE_SIZE, PAGE_SIZE, prot::READ)
                .unwrap();
            let child = parent.fork().unwrap();
            (addr, child)
        };
        {
            let mut child = child1_rc.borrow_mut();
            child.mprotect(addr1 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            let mut b = [0u8; 1];
            child.read(UserSlice::new(addr1, 1), &mut b).unwrap();
            assert_eq!(
                b[0], 0x77,
                "child must preserve Mm::write bytes on FilePages memfd PrivateFile"
            );
            assert_eq!(
                regions_in(&child, addr1, 3 * PAGE_SIZE),
                vec![
                    (addr1, addr1 + PAGE_SIZE),
                    (addr1 + PAGE_SIZE, addr1 + 2 * PAGE_SIZE),
                    (addr1 + 2 * PAGE_SIZE, addr1 + 3 * PAGE_SIZE),
                ],
                "Mm::write on FilePages memfd PrivateFile must produce distinct child VMAs"
            );
        }

        // 2. Write via `try_fault_in(prot::WRITE)` (Tier 0 / unattached-arena / futex path) +
        //    store on a software-tracked `memfd` PrivateFile.
        let f2 = filled_memfd(c"direct-arena-pf-pages-fault", 0x22u8, 3);
        let (addr2, child2_rc) = {
            let mut parent = parent_rc.borrow_mut();
            let addr = parent
                .mmap(
                    0,
                    3 * PAGE_SIZE,
                    rw,
                    flags::MAP_PRIVATE,
                    Some((f2.as_raw_fd(), 0, true)),
                )
                .unwrap();
            assert!(parent.vma_is_memfd_for_test(addr));
            parent.enable_file_pages_for_test(addr);
            assert!(parent.try_fault_in(addr, prot::WRITE).unwrap());
            assert_eq!(
                parent.ensure_arena_mirrored(addr, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            // SAFETY: `ensure_arena_mirrored(..., prot::WRITE)` just mirrored this page RW.
            unsafe {
                ((base + addr) as *mut u8).write_volatile(0x88);
            }
            parent
                .mprotect(addr + PAGE_SIZE, PAGE_SIZE, prot::READ)
                .unwrap();
            let child = parent.fork().unwrap();
            (addr, child)
        };
        {
            let mut child = child2_rc.borrow_mut();
            child.mprotect(addr2 + PAGE_SIZE, PAGE_SIZE, rw).unwrap();
            let mut b = [0u8; 1];
            child.read(UserSlice::new(addr2, 1), &mut b).unwrap();
            assert_eq!(
                b[0], 0x88,
                "child must preserve try_fault_in write bytes on FilePages memfd PrivateFile"
            );
            assert_eq!(
                regions_in(&child, addr2, 3 * PAGE_SIZE),
                vec![
                    (addr2, addr2 + PAGE_SIZE),
                    (addr2 + PAGE_SIZE, addr2 + 2 * PAGE_SIZE),
                    (addr2 + 2 * PAGE_SIZE, addr2 + 3 * PAGE_SIZE),
                ],
                "try_fault_in write on FilePages memfd PrivateFile must produce distinct child VMAs"
            );
        }

        owners.remove(parent_rc.borrow().id);
    }

    #[test]
    fn pooled_memfd_slab_reuses_zeroed_extents_and_preserves_cow() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() || reserved_slot_count() == 0 {
            return;
        }
        // 1. Direct slab allocation, dirtying, release (hole punch), and exact reuse as zeroed.
        let alloc1 = alloc_memfd_region_pooled(64 * 1024).expect("slab alloc1");
        let (chunk_id1, off1) = match &alloc1 {
            MemfdAlloc::Slab(l) => (l.chunk.id, l.offset),
            MemfdAlloc::Dedicated { .. } => panic!("64 KiB should allocate from slab pool"),
        };
        unsafe {
            let p = alloc1.base().as_ptr() as *mut u64;
            p.write_volatile(0xdead_beef_cafe_1234);
            p.add(4096).write_volatile(0xfeed_face_5678_9abc);
        }
        if let MemfdAlloc::Slab(lease) = alloc1 {
            release_memfd_slab(lease, 0, 64 * 1024);
        }

        let alloc2 = alloc_memfd_region_pooled(64 * 1024).expect("slab alloc2");
        let (chunk_id2, off2) = match &alloc2 {
            MemfdAlloc::Slab(l) => (l.chunk.id, l.offset),
            MemfdAlloc::Dedicated { .. } => panic!("64 KiB should reuse slab pool"),
        };
        assert_eq!(chunk_id2, chunk_id1, "slab pool should reuse same chunk");
        assert_eq!(off2, off1, "coalesced extent should be reused immediately");
        unsafe {
            let p = alloc2.base().as_ptr() as *const u64;
            assert_eq!(p.read_volatile(), 0, "recycled slab page 0 must be zeroed");
            assert_eq!(
                p.add(4096).read_volatile(),
                0,
                "recycled slab page 8 must be zeroed"
            );
        }
        if let MemfdAlloc::Slab(lease) = alloc2 {
            release_memfd_slab(lease, 0, 64 * 1024);
        }

        // 2. End-to-end Mm churn (mmap -> touch -> munmap -> realloc) + split + mremap + CoW fork.
        let mut owners = ArenaOwners::default();
        let parent_rc = Mm::new().into_shared();
        let rw = prot::READ | prot::WRITE;
        let (addr_cow, base) = {
            let mut parent = parent_rc.borrow_mut();
            parent.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(parent.id).expect("arena slot");
            let base = lease.base();
            owners.record(
                lease.slot_idx(),
                parent.id,
                std::rc::Rc::downgrade(&parent_rc),
            );
            parent.attach_direct_arena_for_test(lease);

            // Repeated 64 KiB churn exercises slab recycling and zeroing across Direct Arena.
            for iter in 0u64..16 {
                let a = parent
                    .mmap(
                        0,
                        64 * 1024,
                        rw,
                        flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                        None,
                    )
                    .unwrap();
                assert_eq!(parent.try_fault_in(a, prot::WRITE), Ok(true));
                assert_eq!(
                    parent.ensure_arena_mirrored(a, prot::WRITE),
                    ArenaMirrorOutcome::Mirrored
                );
                unsafe {
                    let p = (base + a) as *mut u64;
                    assert_eq!(p.read_volatile(), 0, "iter {iter} page 0 must start zeroed");
                    assert_eq!(
                        p.add(4096).read_volatile(),
                        0,
                        "iter {iter} page 8 must start zeroed"
                    );
                    p.write_volatile(0xaa00_0000 | iter);
                    p.add(4096).write_volatile(0xbb00_0000 | iter);
                }
                parent.munmap(a, 64 * 1024).unwrap();
            }

            // Split a 128 KiB slab VMA by unmapping the first half and mprotecting the second.
            let a_split = parent
                .mmap(
                    0,
                    128 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            assert_eq!(parent.try_fault_in(a_split, prot::WRITE), Ok(true));
            assert_eq!(
                parent.ensure_arena_mirrored(a_split + 64 * 1024, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            unsafe {
                ((base + a_split + 64 * 1024) as *mut u64).write_volatile(0x5555_6666_7777_8888);
            }
            parent.munmap(a_split, 64 * 1024).unwrap();
            let mut buf = [0u8; 8];
            parent
                .read(UserSlice::new(a_split + 64 * 1024, 8), &mut buf)
                .unwrap();
            assert_eq!(u64::from_le_bytes(buf), 0x5555_6666_7777_8888);
            parent
                .mprotect(a_split + 64 * 1024, 64 * 1024, prot::READ)
                .unwrap();
            parent.mprotect(a_split + 64 * 1024, 64 * 1024, rw).unwrap();
            let got = unsafe { ((base + a_split + 64 * 1024) as *const u64).read_volatile() };
            assert_eq!(got, 0x5555_6666_7777_8888);
            parent.munmap(a_split + 64 * 1024, 64 * 1024).unwrap();

            // CoW fork over a 256 KiB slab-backed VMA: parent unmaps after fork while child reads.
            let a_cow = parent
                .mmap(
                    0,
                    256 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            assert_eq!(parent.try_fault_in(a_cow, prot::WRITE), Ok(true));
            assert_eq!(
                parent.ensure_arena_mirrored(a_cow, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            for page in 0..(256 * 1024 / PAGE_SIZE) {
                unsafe {
                    ((base + a_cow + page * PAGE_SIZE) as *mut u64)
                        .write_volatile(0xc000_0000_0000_0000 | page);
                }
            }
            (a_cow, base)
        };

        let child_rc = parent_rc.borrow_mut().fork().expect("fork");
        // Parent unmaps its VMA immediately; child's CoW loan must keep the slab extent intact!
        parent_rc.borrow_mut().munmap(addr_cow, 256 * 1024).unwrap();
        // Even after a fresh slab allocation in the parent, child's lent pages must remain intact.
        {
            let mut parent = parent_rc.borrow_mut();
            let a_new = parent
                .mmap(
                    0,
                    256 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            assert_eq!(parent.try_fault_in(a_new, prot::WRITE), Ok(true));
            assert_eq!(
                parent.ensure_arena_mirrored(a_new, prot::WRITE),
                ArenaMirrorOutcome::Mirrored
            );
            unsafe {
                ((base + a_new) as *mut u64).write_volatile(0x9999_9999_9999_9999);
            }
            parent.munmap(a_new, 256 * 1024).unwrap();
        }
        let child = child_rc.borrow();
        let mut buf = [0u8; 8];
        for page in 0..(256 * 1024 / PAGE_SIZE) {
            child
                .read(UserSlice::new(addr_cow + page * PAGE_SIZE, 8), &mut buf)
                .unwrap();
            assert_eq!(
                u64::from_le_bytes(buf),
                0xc000_0000_0000_0000 | page,
                "child lent slab page {page} corrupted after parent munmap + realloc"
            );
        }
        drop(child);
        owners.remove(parent_rc.borrow().id);
    }

    #[test]
    fn pooled_memfd_slab_large_alloc_uses_dedicated_fallback() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let large_len = SLAB_MAX_ALLOC + PAGE_SIZE as usize;
        let alloc = alloc_memfd_region_pooled(large_len).expect("large fallback alloc");
        match alloc {
            MemfdAlloc::Dedicated { base, .. } => {
                unsafe { appine_hal::unmap(base, large_len) };
            }
            MemfdAlloc::Slab(_) => panic!("allocation > SLAB_MAX_ALLOC must use dedicated memfd"),
        }
    }

    #[test]
    fn retained_slab_reuses_zeroed_mapping_and_preserves_cow_parity() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if appine_hal::page_size() != PAGE_SIZE as usize || reserved_slot_count() == 0 {
            return;
        }
        let rw = prot::READ | prot::WRITE;
        let mm_rc = Mm::new().into_shared();
        let mut owners = ArenaOwners::default();
        let base = {
            let mut mm = mm_rc.borrow_mut();
            mm.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(mm.id).expect("arena slot");
            let base = lease.base();
            owners.record(lease.slot_idx(), mm.id, std::rc::Rc::downgrade(&mm_rc));
            mm.attach_direct_arena_for_test(lease);
            base
        };
        assert_ne!(base, 0);

        // 1. Eager RW mirroring via probe_writes + retained slab reuse on hot mmap/munmap churn:
        //    zero try_fault_in calls needed, and every iteration starts strictly zeroed!
        let mut prev_addr = 0u64;
        for iter in 0..64u64 {
            let mut mm = mm_rc.borrow_mut();
            let a = mm
                .mmap(
                    0,
                    64 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            if iter > 0 {
                assert_eq!(
                    a, prev_addr,
                    "VA allocator should hand back same 64 KiB slot"
                );
                assert_eq!(
                    mm.arena_retained_count_for_test(),
                    0,
                    "retained slab entry must be consumed by mirror_fd on reuse"
                );
            }
            prev_addr = a;
            // Must already be RW-mirrored eagerly (no SIGSEGV / fault_range needed!).
            assert!(
                mm.arena_is_mirrored_with_prot_for_test(a, 64 * 1024, rw),
                "eager slab VMA must be mirrored RW immediately on mmap"
            );
            let p0 = (base + a) as *mut u64;
            let p8 = (base + a + 8 * PAGE_SIZE) as *mut u64;
            let v0 = unsafe { p0.read_volatile() };
            let v8 = unsafe { p8.read_volatile() };
            assert_eq!(
                (v0, v8),
                (0, 0),
                "reused retained slab not zeroed on iter {iter}"
            );
            unsafe {
                p0.write_volatile(0x1111_0000 | iter);
                p8.write_volatile(0x2222_0000 | iter);
            }
            mm.munmap(a, 64 * 1024).unwrap();
            assert_eq!(
                mm.arena_retained_count_for_test(),
                1,
                "single-VMA slab munmap should park mapping in retained cache"
            );
            assert!(
                !mm.arena_is_mirrored_for_test(a, 64 * 1024),
                "retained mapping must be removed from mirrored (PROT_NONE in hardware)"
            );
        }

        // 2. Overlap eviction: mapping a different size at the same address evicts cleanly.
        {
            let mut mm = mm_rc.borrow_mut();
            let a = mm
                .mmap(
                    prev_addr,
                    128 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                    None,
                )
                .unwrap();
            assert_eq!(a, prev_addr);
            assert_eq!(mm.arena_retained_count_for_test(), 0);
            assert_eq!(unsafe { ((base + a) as *const u64).read_volatile() }, 0);
            mm.munmap(a, 128 * 1024).unwrap();
        }

        // 3. Fork CoW parity for BOTH written and untouched eager probe_writes VMAs!
        //    Separate them by a PROT_NONE guard page so join_anon_vmas_at does not merge them
        //    and freeze their write probes before the direct arena write.
        let (addr_written, addr_untouched) = {
            let mut mm = mm_rc.borrow_mut();
            let a_w = mm
                .mmap(
                    0,
                    64 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            let _guard = mm
                .mmap(
                    0,
                    PAGE_SIZE,
                    0,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            let a_u = mm
                .mmap(
                    0,
                    64 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            assert!(
                mm.arena_is_mirrored_with_prot_for_test(a_w, 64 * 1024, rw),
                "isolated a_w must start RW in Direct Arena"
            );
            assert!(
                mm.arena_is_mirrored_with_prot_for_test(a_u, 64 * 1024, rw),
                "isolated a_u must start RW in Direct Arena"
            );
            // Direct arena store WITHOUT calling try_fault_in (tests host_write_observed via
            // lseek(SEEK_DATA)).
            unsafe {
                ((base + a_w) as *mut u64).write_volatile(0xfeed_face_cafe_beef);
                ((base + a_w + 15 * PAGE_SIZE) as *mut u64).write_volatile(0x1234_5678_9abc_def0);
            }
            (a_w, a_u)
        };
        let child_rc = mm_rc.borrow_mut().fork().expect("fork");
        {
            let mm = mm_rc.borrow();
            // Written VMA must have been demoted to RO in BOTH soft-MMU and Direct Arena!
            assert!(
                !mm.arena_is_mirrored_with_prot_for_test(addr_written, PAGE_SIZE, rw),
                "written eager VMA must be demoted to RO in Direct Arena on fork"
            );
            assert!(
                mm.arena_is_mirrored_with_prot_for_test(addr_written, PAGE_SIZE, prot::READ),
                "written eager VMA must remain readable in Direct Arena on fork"
            );
            // Untouched VMA's finish_write_probe must ALSO have demoted Direct Arena to RO
            // without marking it written or attaching an anon_vma!
            assert!(
                !mm.arena_is_mirrored_with_prot_for_test(addr_untouched, PAGE_SIZE, rw),
                "untouched probe_writes VMA must be demoted to RO in Direct Arena on fork"
            );
        }
        // Untouched fresh VMA must preserve Linux anon_vma merge parity in the child.
        {
            let mut child = child_rc.borrow_mut();
            child
                .mprotect(addr_untouched + PAGE_SIZE, PAGE_SIZE, prot::READ)
                .unwrap();
            child
                .mprotect(addr_untouched + PAGE_SIZE, PAGE_SIZE, rw)
                .unwrap();
            let ranges: Vec<(u64, u64)> = child
                .regions()
                .into_iter()
                .filter(|r| r.start < addr_untouched + 64 * 1024 && r.end > addr_untouched)
                .map(|r| (r.start, r.end))
                .collect();
            assert_eq!(
                ranges,
                vec![(addr_untouched, addr_untouched + 64 * 1024)],
                "untouched fresh memfd VMA must merge cleanly in forked child"
            );
        }
        // Parent writes to addr_written after fork -> must break CoW without corrupting child.
        {
            let mm = mm_rc.borrow();
            assert!(mm.cow_break(addr_written));
            unsafe { ((base + addr_written) as *mut u64).write_volatile(0xdead_beef_dead_beef) };
        }
        {
            let child = child_rc.borrow();
            let mut buf = [0u8; 8];
            child
                .read(UserSlice::new(addr_written, 8), &mut buf)
                .unwrap();
            assert_eq!(u64::from_le_bytes(buf), 0xfeed_face_cafe_beef);
            child
                .read(UserSlice::new(addr_written + 15 * PAGE_SIZE, 8), &mut buf)
                .unwrap();
            assert_eq!(u64::from_le_bytes(buf), 0x1234_5678_9abc_def0);
        }
        drop(child_rc);
        owners.remove(mm_rc.borrow().id);
    }

    #[test]
    fn retained_slab_lru_budget_and_non_eager_eviction() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !host_page_eligible() || reserved_slot_count() == 0 {
            return;
        }
        let rw = prot::READ | prot::WRITE;
        let mut owners = ArenaOwners::default();
        let (mm_rc, base) = new_arena_mm(&mut owners);
        assert_ne!(base, 0);

        {
            let mut mm = mm_rc.borrow_mut();

            // 1. Entry-count cap (RETAINED_MAX_ENTRIES = 8) using 10 distinct 16 KiB VMAs
            //    separated by guard pages so each maps at a distinct address.
            let mut addrs = Vec::new();
            for _ in 0..10 {
                let a = mm
                    .mmap(
                        0,
                        16 * 1024,
                        rw,
                        flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                        None,
                    )
                    .unwrap();
                let _guard = mm
                    .mmap(
                        0,
                        PAGE_SIZE,
                        0,
                        flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                        None,
                    )
                    .unwrap();
                addrs.push(a);
            }
            for &a in &addrs {
                mm.munmap(a, 16 * 1024).unwrap();
            }
            assert_eq!(
                mm.arena_retained_count_for_test(),
                RETAINED_MAX_ENTRIES,
                "retained cache must cap entry count at RETAINED_MAX_ENTRIES"
            );

            // 2. Byte budget cap (RETAINED_MAX_BYTES = 512 KiB): parking three isolated 256 KiB
            //    slabs at disjoint addresses evicts all smaller entries + the oldest 256 KiB slab,
            //    leaving exactly 2 entries (512 KiB).
            let mut big = Vec::new();
            for i in 0..3u64 {
                let a = mm
                    .mmap(
                        0x4000_0000 + i * 0x10_0000,
                        RETAINED_MAX_ENTRY_LEN,
                        rw,
                        flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                        None,
                    )
                    .unwrap();
                assert!(mm.arena_is_mirrored_with_prot_for_test(a, RETAINED_MAX_ENTRY_LEN, rw));
                big.push(a);
            }
            for &a in &big {
                mm.munmap(a, RETAINED_MAX_ENTRY_LEN).unwrap();
            }
            assert_eq!(
                mm.arena_retained_count_for_test(),
                2,
                "three 256 KiB slabs must evict oldest to stay within 512 KiB byte cap"
            );

            // 3. PROT_EXEC-only mmap over a retained VA must evict it rather than leaving it pinned.
            let target = big[2];
            let exec_addr = mm
                .mmap(
                    target,
                    RETAINED_MAX_ENTRY_LEN,
                    prot::EXEC,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                    None,
                )
                .unwrap();
            assert_eq!(exec_addr, target);
            assert_eq!(
                mm.arena_retained_count_for_test(),
                1,
                "PROT_EXEC-only mmap over retained VA must evict retained entry"
            );

            // 4. mremap(..., MREMAP_FIXED, retained_va) must evict the retained entry at dst.
            let src = mm
                .mmap(
                    0,
                    64 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            unsafe { ((base + src) as *mut u64).write_volatile(0x1234_5678_abcd_ef01) };
            let dst = big[1];
            let moved = mm
                .mremap(src, 64 * 1024, 64 * 1024, true, Some(dst))
                .unwrap();
            assert_eq!(moved, dst);
            assert_eq!(
                mm.arena_retained_count_for_test(),
                0,
                "mremap MREMAP_FIXED over retained VA must evict retained entry"
            );
            assert_eq!(
                unsafe { ((base + dst) as *const u64).read_volatile() },
                0x1234_5678_abcd_ef01
            );

            // 5. Short file mapping (file_len < v.len) over a retained VA must evict the tail.
            let short_target = mm
                .mmap(
                    0,
                    64 * 1024,
                    rw,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            mm.munmap(short_target, 64 * 1024).unwrap();
            assert_eq!(mm.arena_retained_count_for_test(), 1);
            let f = appine_hal::memfd(c"short-retained-test").unwrap();
            let _ = unsafe { libc::ftruncate(f.as_raw_fd(), PAGE_SIZE as libc::off_t) };
            let mapped = mm
                .mmap(
                    short_target,
                    64 * 1024,
                    prot::READ,
                    flags::MAP_PRIVATE | flags::MAP_FIXED,
                    Some((f.as_raw_fd(), 0, false)),
                )
                .unwrap();
            assert_eq!(mapped, short_target);
            assert_eq!(
                mm.arena_retained_count_for_test(),
                0,
                "short file mapping must evict retained entry across full VMA length"
            );
        }

        owners.remove(mm_rc.borrow().id);
    }
}
