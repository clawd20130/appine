//! Guest address spaces (the kernel/mm map: `.agents/maps/kernel/mm.md`): a VMA table plus a
//! soft-MMU page table. Filling entries, keeping threads consistent and code groups are described
//! by the kernel/mmu map, the resident-memory measures and `Mm::release` by the kernel/oom map,
//! fork and copy-on-write by the kernel/cow map, and host backing and deferred release by the
//! kernel/hostmem map.
//!
//! Every VMA points at a piece of host memory (an anonymous or a file mapping), and several VMAs
//! can share one piece (after munmap/mprotect splits them, or shared mappings after fork). Host
//! memory is released only when the last VMA referring to it goes away. File mappings use a host
//! `mmap(objects/<ino>)` directly.
//!
//! An address space can be used by several threads at once (threads, vfork). After a mapping is
//! torn down or its permissions are lowered, other threads' TLBs may still hold stale
//! translations, so a TLB shootdown comes first ([`Mm::sync`]): bump the generation, kick the
//! threads running guest code and wait for them to leave; before re-entering guest code they see
//! the new generation and flush their own TLBs. Unmapped host memory is released only after the
//! shootdown completes, so guest data races never reach freed memory.
//!
//! Tier 1 translations are invalidated the same way: when an executable mapping is torn down or
//! changes permissions, or the guest declares modified code with `ic ivau`, the ranges go into
//! [`CodeLog`] and the code generation is bumped; each thread invalidates translations page by
//! page over the ranges it missed.
//!
//! On fork, private anonymous memory is copy-on-write (the kernel/cow map), other private mappings
//! are copied, and shared mappings are shared with the child. Copy-on-write is per page: pages
//! written before fork are not copied; the page tables of parent and child both point at the
//! parent's host page, without write permission. The side whose VMA holds the host page is its
//! owner and lends it; other address spaces borrow it.
//! - A borrower copies the page into the matching place in its own VMA on write
//!   ([`Mm::materialize_range`]).
//! - Before the owner writes, unmaps, moves or discards a lent page, every borrower copies its own
//!   first ([`Mm::recall_range`]).
//! - When the owner's address space is destroyed, the page stays with the borrowers (an orphan
//!   page that nobody may write again), which hold that host memory.
//! - When the last borrower returns a page, the owner's entries get write permission back at once:
//!   a shell's child execs right after fork, so the parent need not take a fault for it.
//!
//! Before a page-table entry is re-pointed, the threads using this address space must flush their
//! TLBs ([`Mm::shootdown`]); merely restoring write permission needs no flush.

use std::cell::Cell;
use std::collections::btree_map::Entry as BTreeEntry;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::mem::ManuallyDrop;
use std::ops::Range;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::ptr::NonNull;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::dbt_cache::{DbtDiskCache, DiskSource};
use appine_engine::{MapError, Mmu, PAGE_SIZE, VA_BITS, prot};

use crate::cell::RefCell;
use crate::direct_arena::{
    self, ARENA_SIZE, ArenaBacking, ArenaLease, ArenaMirrorOutcome, ArenaOwners,
    CANONICAL_LIB_END_DIRECT, CANONICAL_LIB_START_DIRECT, ET_DYN_BASE_DIRECT, MAX_GAP_DIRECT,
    MemfdAlloc, MemfdSlabLease, RETAINED_MAX_ENTRY_LEN, STACK_TOP_DIRECT, WRITABLE_FILE_MEMFD_MAX,
};
use crate::errno::Errno;
use crate::loader::{STACK_SIZE, STACK_TOP};
use crate::task::TaskSync;
use crate::uaccess::UserSlice;
use crate::vfs::store::is_ephemeral_ino;

/// mmap flags (guest ABI).
pub mod flags {
    pub(crate) const MAP_TYPE: u32 = 0x0f;
    /// Shared mapping.
    pub const MAP_SHARED: u32 = 0x01;
    /// Private mapping.
    pub const MAP_PRIVATE: u32 = 0x02;
    /// Private anonymous memory that may be discarded.
    pub const MAP_DROPPABLE: u32 = 0x08;
    /// Fixed address, replacing existing mappings.
    pub const MAP_FIXED: u32 = 0x10;
    /// Anonymous mapping.
    pub const MAP_ANONYMOUS: u32 = 0x20;
    /// Grows downwards.
    pub const MAP_GROWSDOWN: u32 = 0x0100;
    /// Legacy no-op flag passed by glibc `ld.so` when mapping shared libraries.
    pub(crate) const MAP_DENYWRITE: u32 = 0x0800;
    /// Lock the mapping on creation.
    pub const MAP_LOCKED: u32 = 0x2000;
    /// Not counted in the memory commit.
    pub const MAP_NORESERVE: u32 = 0x4000;
    /// Explicit huge pages.
    pub const MAP_HUGETLB: u32 = 0x4_0000;
    /// Fixed address, but never replacing existing mappings.
    pub const MAP_FIXED_NOREPLACE: u32 = 0x10_0000;

    pub(crate) fn valid_droppable(flags: u32) -> bool {
        flags & MAP_ANONYMOUS != 0 && flags & (MAP_LOCKED | MAP_GROWSDOWN | MAP_HUGETLB) == 0
    }
}

pub(crate) mod mdwe {
    pub(crate) const REFUSE_EXEC_GAIN: u8 = 1;
    pub(crate) const NO_INHERIT: u8 = 2;
}

/// Minimum gap between the stack top and the upper bound of the mmap area: the default stack size
/// limit plus 1 GiB. Linux uses 128 MB plus the stack's random offset (up to about 1 GB on arm64).
const MIN_GAP: u64 = STACK_SIZE + (1 << 30);
/// Default upper bound of the 47-bit mmap area (page-aligned).
const DEFAULT_MMAP_TOP: u64 = (STACK_TOP - MIN_GAP) & !(PAGE_SIZE - 1);
/// Upper bound of that gap, the same as Linux's `MAX_GAP`.
const MAX_GAP: u64 = STACK_TOP / 6 * 5;
/// Canonical virtual-address window `[96 TiB, 126 TiB)` for position-independent shared libraries
/// and dynamic linkers: `10.67 TiB` above `ET_DYN_BASE` for `brk` growth, `2 TiB` below
/// `STACK_TOP` (`1 << 47`, preserving 47-bit pointer tagging for SpiderMonkey/LuaJIT/JSC) for
/// top-down anonymous mappings and the main stack. Divided into 15,728,640 2 MiB (`LEAF_SPAN`)
/// slots keyed by `NT_GNU_BUILD_ID` so the same `.so` lands at one deterministic VA across
/// processes and programs, enabling cross-binary `.dbt` and `templates.arena` sharing.
pub(crate) const CANONICAL_LIB_START: u64 = 0x6000_0000_0000;
pub(crate) const CANONICAL_LIB_END: u64 = 0x7e00_0000_0000;
/// Maximum linear-probe attempts in `[CANONICAL_LIB_START, CANONICAL_LIB_END)` before falling back
/// to top-down [`Mm::find_free`].
const CANONICAL_PROBE_LIMIT: u64 = 16;
/// `/proc/sys/vm/mmap_min_addr` (Linux's `dac_mmap_min_addr`): mapping below it needs
/// `CAP_SYS_RAWIO` (checked by the syscalls), and addresses the kernel picks, mmap hints and stack
/// growth stay above it. 32768 as in the arm64 kernels of distributions and Android's GKI.
pub(crate) static MMAP_MIN_ADDR: AtomicU64 = AtomicU64::new(32768);
/// `/proc/sys/vm/overcommit_memory`: 1 (always overcommit) turns off fork's commit check
/// ([`Mm::commit_too_big`]); 0 and 2 keep it (2's strict accounting is not emulated).
pub(crate) static OVERCOMMIT_MEMORY: AtomicU8 = AtomicU8::new(0);

/// The lowest address the kernel maps on its own or a stack grows to: [`MMAP_MIN_ADDR`] rounded
/// up to a page, and at least one page (Linux's get_unmapped_area).
fn mmap_min() -> u64 {
    page_up(MMAP_MIN_ADDR.load(Ordering::Relaxed))
        .unwrap_or(1 << VA_BITS)
        .max(PAGE_SIZE)
}
/// Minimum gap between a grows-down mapping and the mapping below it (Linux's `stack_guard_gap`,
/// 256 pages).
const STACK_GUARD_GAP: u64 = 256 * PAGE_SIZE;
/// `/proc/sys/vm/max_map_count`: the most VMAs one address space may have. Every VMA is a host
/// mapping, and the host's mapping count (also 65530 on Android) is shared by the whole app
/// process.
pub(crate) static MAX_MAP_COUNT: AtomicUsize = AtomicUsize::new(65530);

/// The next [`Vma::anon`] identity handed out at fork.
static ANON_IDS: AtomicU64 = AtomicU64::new(1);

/// Host address space reserved when the heap (brk) first grows: later growth only lengthens the
/// same VMA. The untouched part takes no memory (`MAP_NORESERVE`); growth beyond it is mapped
/// separately as before.
const HEAP_RESERVE: u64 = 256 << 20;

/// On fork, child mappings up to this size are carved from one piece of host memory
/// ([`Mm::fork`]). After such a mapping is unmapped its host memory is returned only once the
/// whole piece is unused, so only small mappings get one.
const FORK_PIECE_MAX: u64 = 1 << 20;

/// Maximum guest file range retained as an idle MAP_PRIVATE view for the next fork.
const FORK_FILE_VIEW_MAX: u64 = 16 * PAGE_SIZE;

/// On fork, written anonymous mappings up to this size lend every page without checking which
/// pages were touched ([`Mm::lend`]).
const LEND_ALL_MAX: u64 = 16 * PAGE_SIZE;

/// Mappings up to this size get their page-table entries when they are created
/// ([`Mm::map_pages`]); larger ones get them on demand: the guest's first access or the kernel
/// layer's first read or write fills in the leaf table around it ([`Mm::fault_in`]). Page tables
/// then grow with the memory touched rather than with the mapping size: ASan maps more than ten
/// TB of shadow memory, and building its entries page by page would take tens of GB.
const EAGER_MAX: u64 = 1 << 20;

/// The range one leaf table covers (512 pages): on-demand filling fills this much at once, and
/// fork's lending and resident-memory measurement look for touched places in units of it
/// ([`Mm::touched_windows`]).
pub(crate) const LEAF_SPAN: u64 = PAGE_SIZE << 9;

/// On-demand filling span for large read-only file mappings (16 MiB = 8 leaf tables): aligned
/// 2 MiB chunks become L2 superpages without touching host pages, reducing BKL serialization when
/// multiple threads stream through a large file (such as model weights).
const FILE_FAULT_SPAN: u64 = 8 * LEAF_SPAN;

/// Cap on soft page-table prefill per `madvise(MADV_WILLNEED)` call
/// (4 GiB = at most 2048 L2 superpage entries, ~16 KiB of L2 tables).
const FILE_PREFILL_MAX: u64 = 4 << 30;

/// The largest span [`Mm::touched_windows`] reports, so per-page records (pagemap, mincore) stay
/// small.
const WINDOW_MAX: u64 = 1 << 30;

// ---- Address space ----

/// Where a mapping's contents come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backing {
    /// Private anonymous memory.
    Anonymous,
    /// Private file mapping (copy-on-write).
    PrivateFile,
    /// Shared mapping (file or anonymous): after fork, parent and child share the same host memory.
    Shared,
}

/// A piece of a private file mapping whose written pages `MADV_DONTNEED` dropped but whose host
/// memory could not simply be given back to the host file ([`Mm::discard_range`]): the caller reads it
/// from the file again (zeros past the end of the file) and stores it with [`Mm::fill_private`].
#[derive(Debug, PartialEq, Eq)]
pub struct Reread {
    pub addr: u64,
    pub len: u64,
    /// The mapped file's inode in the store (0 if unknown) and the file offset at `addr`.
    pub ino: u64,
    pub offset: u64,
}

/// Non-lock VMA flags preserved on the remnant left at the old address by `mremap(MREMAP_DONTUNMAP)`.
#[derive(Clone, Copy)]
pub struct VmaFlags {
    may_exec: bool,
    dontdump: bool,
    wipeonfork: bool,
    dontfork: bool,
    growsdown: bool,
    noreserve: bool,
    anon: u64,
    accounted: bool,
}

impl VmaFlags {
    fn of(v: &Vma) -> Self {
        Self {
            may_exec: v.may_exec,
            dontdump: v.dontdump,
            wipeonfork: v.wipeonfork,
            dontfork: v.dontfork,
            growsdown: v.growsdown,
            noreserve: v.noreserve,
            anon: v.anon,
            accounted: v.accounted,
        }
    }

    fn apply_to(self, v: &mut Vma) {
        v.locked = false;
        v.may_exec = self.may_exec;
        v.dontdump = self.dontdump;
        v.wipeonfork = self.wipeonfork;
        v.dontfork = self.dontfork;
        v.growsdown = self.growsdown;
        v.noreserve = self.noreserve;
        v.anon = self.anon;
        v.accounted = self.accounted;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct UnchangedExec {
    file_id: (u64, u64, u64),
    content: (u64, u64),
    disk_content: (u64, u64, u64),
}

impl UnchangedExec {
    fn from_vma(v: &Vma, len: u64) -> Option<Self> {
        if v.len != len
            || v.prot & prot::EXEC == 0
            || v.written.get()
            || v.fill.is_some()
            || v.tmpfs().is_some()
        {
            return None;
        }
        Some(Self {
            file_id: v.file_id?,
            content: v.content?,
            disk_content: v.disk_content?,
        })
    }

    fn matches(&self, v: &Vma, r: &Refill) -> bool {
        v.len == r.len
            && v.backing == Backing::PrivateFile
            && !v.written.get()
            && v.prot == r.prot
            && v.file_id == Some(self.file_id)
            && v.content == Some(self.content)
            && v.disk_content == Some(self.disk_content)
    }
}

/// A piece of a file to map again at the old address after mremap(`MREMAP_DONTUNMAP`): it was a
/// private file mapping, and on Linux its pages are read from the file again afterwards.
pub struct Refill {
    pub start: u64,
    pub len: u64,
    pub prot: u32,
    /// The mapped file's inode in the store (0 if unknown) and the file offset of this piece.
    pub ino: u64,
    pub offset: u64,
    pub name: Option<Rc<[u8]>>,
    pub mnt: Option<crate::vfs::MountId>,
    pub(crate) file: Option<Rc<OwnedFd>>,
    pub flags: VmaFlags,
    pub(crate) tmpfs: Option<Rc<crate::vfs::TmpfsMapping>>,
    /// The moved mapping excluded persistent disk-cache tracking (e.g. tmpfs or truncated).
    pub(crate) ephemeral: bool,
    /// When the moved piece was a single unmodified immutable executable private-file VMA,
    /// records its identity so an identical refill avoids spuriously invalidating unchanged code
    /// at the old address (preventing `ro_immutable` taint flushes on V8
    /// `mremap(MREMAP_DONTUNMAP)`).
    unchanged_exec: Option<UnchangedExec>,
    interp_open: Option<Rc<crate::syscall::Opened>>,
}

/// A host-page-aligned slice of a live [`HostRegion`] retained across a BKL release so
/// non-destructive `madvise(2)` hints can run without holding the BKL.
pub struct AdviseRange {
    _region: Arc<HostRegion>,
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `_region` keeps the host mapping alive for the lifetime of `AdviseRange`, and
// `AdviseRange` is only used for non-destructive `madvise(2)` hints on `[ptr, ptr + len)`.
unsafe impl Send for AdviseRange {}

impl AdviseRange {
    /// Forwards non-destructive `advice` to host `madvise(2)` while retaining the backing host
    /// mapping.
    pub fn apply(self, advice: i32) {
        // SAFETY: `self._region` keeps `[self.ptr, self.ptr + self.len)` mapped and
        // host-page-aligned for the duration of the call.
        let _ = unsafe { appine_hal::advise(self.ptr, self.len, advice) };
    }
}

/// A host-page-aligned slice of a live shared file [`HostRegion`] retained across a BKL release so
/// `msync(MS_SYNC)` can wait on host write-back without holding the BKL.
pub(crate) struct MsyncHost {
    _region: Arc<HostRegion>,
    addr: usize,
    len: usize,
}

impl MsyncHost {
    /// Syncs the retained host mapping slice with `MS_SYNC`, ignoring host `ENOMEM` if the range
    /// was torn down concurrently.
    pub(crate) fn sync(self) -> Result<(), Errno> {
        match appine_hal::msync(self.addr, self.len) {
            Err(libc::ENOMEM) => Ok(()),
            r => r.map_err(Errno),
        }
    }
}

/// Maximum number of host spans pinned for one unlocked `preadv`/`pwritev` batch.
const MAX_PIN_SPANS: usize = 16;

/// Maximum span settled in one batch when an unlocked `read` targets CoW-shared pages, so a huge
/// read of a small file does not materialize megabytes of untouched CoW pages.
const COW_PIN_MAX: usize = 64 * 1024;

struct PinnedSpan {
    region: Arc<HostRegion>,
    ptr: NonNull<u8>,
    len: usize,
}

enum PinnedSpans {
    Empty,
    One(PinnedSpan),
    Many(Vec<PinnedSpan>),
}

impl PinnedSpans {
    fn as_slice(&self) -> &[PinnedSpan] {
        match self {
            Self::Empty => &[],
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(v) => v,
        }
    }
}

/// Pinned host memory spans covering a guest I/O buffer across a BKL release.
///
/// Retaining `Arc<HostRegion>` keeps every target host mapping alive and unrecycled until the host
/// `pread`/`pwrite` finishes. When `write_pin` is true (host reading into guest memory), each
/// span also holds an `io_write_pins` count on its [`HostRegion`] so a concurrent [`Mm::fork`]
/// copies instead of lending or sharing those pages.
pub(crate) struct PinnedIo {
    spans: PinnedSpans,
    write_pin: bool,
}

// SAFETY: Every `PinnedSpan` retains an `Arc<HostRegion>` keeping `[ptr, ptr + len)` mapped for
// the lifetime of `PinnedIo`. For `write_pin == true`, `io_write_pins` prevents concurrent
// `Mm::fork` from CoW-lending or sharing the region while host `pread`/`preadv` writes into it.
unsafe impl Send for PinnedIo {}

impl PinnedIo {
    fn new(write_pin: bool) -> Self {
        Self {
            spans: PinnedSpans::Empty,
            write_pin,
        }
    }

    fn push(&mut self, span: PinnedSpan) {
        if self.write_pin {
            span.region.io_write_pins.fetch_add(1, Ordering::AcqRel);
        }
        match &mut self.spans {
            PinnedSpans::Empty => self.spans = PinnedSpans::One(span),
            PinnedSpans::One(_) => {
                let PinnedSpans::One(first) =
                    std::mem::replace(&mut self.spans, PinnedSpans::Empty)
                else {
                    unreachable!()
                };
                let mut v = Vec::with_capacity(4);
                v.push(first);
                v.push(span);
                self.spans = PinnedSpans::Many(v);
            }
            PinnedSpans::Many(v) => v.push(span),
        }
    }

    fn span_count(&self) -> usize {
        self.spans.as_slice().len()
    }

    /// Runs a vectored host I/O call (`preadv`/`pwritev`) over `spans`, retrying on `EINTR`.
    fn iov_io(
        spans: &[PinnedSpan],
        mut call: impl FnMut(*const libc::iovec, libc::c_int) -> isize,
    ) -> Result<usize, i32> {
        debug_assert!(spans.len() <= MAX_PIN_SPANS);
        let mut iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_PIN_SPANS];
        for (dst, s) in iov.iter_mut().zip(spans) {
            dst.iov_base = s.ptr.as_ptr().cast();
            dst.iov_len = s.len;
        }
        let count = spans.len() as libc::c_int;
        loop {
            let n = call(iov.as_ptr(), count);
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err != libc::EINTR {
                return Err(err);
            }
        }
    }

    /// Reads directly from host `fd` at `offset` into the pinned guest spans, retrying on `EINTR`.
    pub(crate) fn pread(&mut self, fd: i32, offset: u64) -> Result<usize, i32> {
        debug_assert!(self.write_pin);
        match &self.spans {
            PinnedSpans::Empty => Ok(0),
            PinnedSpans::One(s) => {
                // SAFETY: `s.region` keeps `[s.ptr, s.ptr + s.len)` mapped and host-writable,
                // CoW was settled ahead of pinning, and `io_write_pins` prevents fork lending.
                let buf = unsafe { std::slice::from_raw_parts_mut(s.ptr.as_ptr(), s.len) };
                appine_hal::pread(fd, buf, offset)
            }
            PinnedSpans::Many(v) => Self::iov_io(v, |iov, count| {
                // SAFETY: `iov[..count]` points into live writable `HostRegion`s pinned by `self`
                // with `io_write_pins` held.
                unsafe { libc::preadv(fd, iov, count, offset as libc::off_t) }
            }),
        }
    }

    /// Writes directly from the pinned guest spans to host `fd` at `offset`, retrying on `EINTR`.
    /// Takes `&mut self` so closures passed to `Cx::unlocked` capture `&mut PinnedIo: Send`
    /// without requiring `Sync`.
    pub(crate) fn pwrite(&mut self, fd: i32, offset: u64) -> Result<usize, i32> {
        match &self.spans {
            PinnedSpans::Empty => Ok(0),
            PinnedSpans::One(s) => {
                // SAFETY: `s.region` keeps `[s.ptr, s.ptr + s.len)` mapped and host-readable.
                let buf = unsafe { std::slice::from_raw_parts(s.ptr.as_ptr(), s.len) };
                appine_hal::pwrite(fd, buf, offset)
            }
            PinnedSpans::Many(v) => Self::iov_io(v, |iov, count| {
                // SAFETY: `iov[..count]` points into live readable `HostRegion`s pinned by `self`.
                unsafe { libc::pwritev(fd, iov, count, offset as libc::off_t) }
            }),
        }
    }
}

impl Drop for PinnedIo {
    fn drop(&mut self) {
        if !self.write_pin {
            return;
        }
        for s in self.spans.as_slice() {
            s.region.io_write_pins.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Result of pinning a guest buffer prefix for unlocked zero-copy regular-file I/O.
pub(crate) struct PinnedRange {
    pub io: PinnedIo,
    pub len: usize,
    /// True if pinning stopped because the next guest byte is unmapped, lacks permission, or lies
    /// past file EOF; false if it stopped at `len`, `MAX_PIN_SPANS`, `COW_PIN_MAX`, or a VMA that
    /// requires the `IoScratch` fallback (FUSE `Fill`, tmpfs/tracked `pages`, borrowed CoW read).
    pub faulted: bool,
}

/// What a single VMA slice in `msync(2)` needs to sync when `MS_SYNC` is set.
pub(crate) enum MsyncTarget {
    Fuse(Rc<Fill>, u64, u64),
    Host(MsyncHost),
}

/// Work collected by [`Mm::remove`] (`MADV_REMOVE`) for tmpfs and FUSE VMAs visited before any
/// per-VMA error, paired with the final result (`ENOMEM` if any unmapped gap was skipped).
pub(crate) struct RemovePlan {
    pub tmpfs: Vec<TmpfsRange>,
    pub fuse: Vec<(Rc<Fill>, u64, u64)>,
    pub result: Result<(), Errno>,
}

/// One step of Linux 6.1's per-VMA `msync(2)` walk ([`Mm::next_msync`]).
pub(crate) enum MsyncStep {
    /// No VMA overlaps `[cursor, end)`.
    Unmapped,
    /// Next mapped slice `[start, stop)` inside `[cursor, end)`. If `start > cursor`,
    /// `[cursor, start)` is an unmapped gap.
    Vma {
        start: u64,
        stop: u64,
        locked: bool,
        target: Option<MsyncTarget>,
    },
}

/// Progress of a resumable `madvise(MADV_POPULATE_READ | MADV_POPULATE_WRITE)` walk
/// ([`Mm::populate_step`]).
pub(crate) struct PopulateWalk {
    pub cursor: u64,
    pub end: u64,
    pub warmed_until: u64,
    pub has_gap: bool,
}

impl PopulateWalk {
    pub(crate) fn new(addr: u64, len: u64) -> Self {
        Self {
            cursor: addr,
            end: addr + len,
            warmed_until: addr,
            has_gap: false,
        }
    }
}

/// Unlocked work requested by [`Mm::populate_step`] before resuming under the BKL.
pub(crate) enum PopulateStep {
    /// Reached `end` (or no further VMA overlaps the remaining range).
    Done,
    /// Warm a regular file slice with host `MADV_WILLNEED` outside the BKL.
    Advise(AdviseRange),
    /// Read an unread FUSE page from the daemon outside the BKL.
    Fill(Rc<Fill>, u64),
}

struct FilePages {
    tmpfs: Option<Rc<crate::vfs::TmpfsMapping>>,
    /// File offsets with private copies. Split ordinary VMAs share this set across host pages.
    copied: std::cell::RefCell<BTreeSet<u64>>,
}

impl FilePages {
    fn new(tmpfs: Option<Rc<crate::vfs::TmpfsMapping>>, copied: BTreeSet<u64>) -> Rc<Self> {
        Rc::new(Self {
            tmpfs,
            copied: copied.into(),
        })
    }

    /// Tmpfs tracks admitted guest pages. A write to an ordinary private mapping detaches
    /// a whole host page, including the part covered by another piece of a split VMA.
    fn page_size(&self) -> u64 {
        if self.tmpfs.is_some() {
            PAGE_SIZE
        } else {
            appine_hal::page_size() as u64
        }
    }

    fn page_start(&self, offset: u64) -> u64 {
        offset & !(self.page_size() - 1)
    }

    fn detached(&self, offset: u64, len: u64) -> Rc<Self> {
        let range = self.page_start(offset)..offset + len;
        Self::new(
            self.tmpfs.clone(),
            self.copied.borrow().range(range).copied().collect(),
        )
    }

    /// Return the admitted byte length and whether the entries can be writable. Tmpfs may
    /// charge up to `demand` bytes and extend the fill over already charged pages up to `len`.
    fn admit(
        &self,
        vma: &Vma,
        delta: u64,
        demand: u64,
        len: u64,
        write: bool,
    ) -> Result<(u64, bool), Errno> {
        let file_offset = vma.offset() + delta;
        let offset = self.page_start(file_offset);
        let private = vma.backing == Backing::PrivateFile;
        let within_page = (offset + self.page_size() - file_offset).min(len);
        if private && self.copied.borrow().contains(&offset) {
            return Ok((within_page, true));
        }
        let span = if let Some(tmpfs) = &self.tmpfs {
            tmpfs.fault_range(
                offset,
                if private { PAGE_SIZE } else { demand },
                len,
                !private && write,
            )?
        } else {
            within_page
        };
        if private && write {
            // SAFETY: this host page is mapped MAP_PRIVATE and writable regardless of guest
            // permissions. Break host CoW before recording the page as independent of the file.
            let byte = unsafe { vma.host.add(delta as usize).cast::<AtomicU8>().as_ref() };
            byte.fetch_or(0, Ordering::Relaxed);
            self.copied.borrow_mut().insert(offset);
            return Ok((within_page, true));
        }
        Ok((span, write))
    }
}

pub(crate) struct TmpfsRange {
    pub mapping: Rc<crate::vfs::TmpfsMapping>,
    pub offset: u64,
    pub len: u64,
}

pub(crate) enum FileSource {
    PinnedStore,
    Ephemeral,
    Fuse(Rc<Fill>),
    Tmpfs(Rc<crate::vfs::TmpfsMapping>),
}

/// An on-demand FUSE mapping pins the open handle that created it. Independent mappings
/// of the same inode map the same sparse host file, using the guest file offsets.
pub struct Fill {
    /// Only an open that supplied a shared mapping can be used for a cached FUSE_WRITE.
    pub(crate) shared: bool,
    pub source: crate::fd::FileRef,
    pub pages: Rc<FillPages>,
}

impl std::ops::Deref for Fill {
    type Target = FillPages;

    fn deref(&self) -> &Self::Target {
        &self.pages
    }
}

/// File data shared by live mappings. Private host mappings retain normal host CoW semantics.
pub struct FillPages {
    pub(crate) host: std::fs::File,
    size: Cell<u64>,
    /// Baselines for pages exposed to potentially writable shared mappings. Guest stores run
    /// outside the BKL, so writeback compares the memfd with the last acknowledged contents.
    clean: RefCell<BTreeMap<u64, Vec<u8>>>,
    /// Writable opens pinned by mappings, including those awaiting final writeback.
    writers: RefCell<Vec<Weak<Fill>>>,
    /// Pages read so far, as runs of file page numbers (start → end).
    filled: RefCell<BTreeMap<u64, u64>>,
    /// All pages ever filled within the current EOF, including those awaiting a fresh read.
    /// An invalidated page may still have private CoW copies or unacknowledged shared bytes.
    materialized: RefCell<BTreeMap<u64, u64>>,
    pub(crate) generation: Cell<u64>,
    pub(crate) size_stale: Cell<bool>,
    /// A periodic background `FUSE_WRITE` is currently in flight for this inode; foreground I/O
    /// waits for it via `wake::LOCK` so writeback and mutations stay serialized.
    pub(crate) bg_busy: Cell<bool>,
    /// The file page where the last read ended and how many pages it took: a fault right there
    /// reads twice as much, up to [`FILL_MAX`] (Linux ramps up its read-ahead the same way).
    ahead: Cell<(u64, u64)>,
}

/// Pages one read of a [`Fill`] takes around a fault (Linux's default read-ahead, 128 KB).
const FILL_PAGES: u64 = 32;

/// The most pages one read of a [`Fill`] takes for sequential faults.
const FILL_MAX: u64 = 512;

thread_local! {
    /// The page of an on-demand file mapping ([`Fill`]) that a kernel access found not yet read:
    /// the access failed with [`Errno::FUSE_RETRY`], and the syscall dispatcher reads it
    /// ([`take_wanted`]) and runs the syscall again.
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static WANTED: std::cell::RefCell<Option<(Rc<Fill>, u64)>> =
        const { std::cell::RefCell::new(None) };
}

fn request_fill(page: (Rc<Fill>, u64)) -> Errno {
    WANTED.with_borrow_mut(|wanted| *wanted = Some(page));
    Errno::FUSE_RETRY
}

/// The page a kernel access last wanted read ([`WANTED`]): the fill and its file page number.
pub fn take_wanted() -> Option<(Rc<Fill>, u64)> {
    WANTED.with_borrow_mut(Option::take)
}

impl Fill {
    #[cfg(test)]
    fn new(host: std::fs::File, size: u64, source: crate::fd::FileRef) -> Rc<Fill> {
        Rc::new(Fill {
            shared: false,
            source,
            pages: FillPages::new(host, size),
        })
    }
}

impl FillPages {
    pub(crate) fn new(host: std::fs::File, size: u64) -> Rc<Self> {
        Rc::new(Self {
            host,
            size: Cell::new(size),
            clean: RefCell::new(BTreeMap::new()),
            writers: RefCell::new(Vec::new()),
            filled: RefCell::new(BTreeMap::new()),
            materialized: RefCell::new(BTreeMap::new()),
            generation: Cell::new(0),
            size_stale: Cell::new(false),
            bg_busy: Cell::new(false),
            ahead: Cell::new((u64::MAX, 0)),
        })
    }

    pub(crate) fn has_tracked(&self) -> bool {
        !self.clean.borrow().is_empty()
    }

    pub(crate) fn add_writer(&self, fill: &Rc<Fill>) {
        let mut writers = self.writers.borrow_mut();
        writers.retain(|w| w.strong_count() != 0);
        writers.push(Rc::downgrade(fill));
    }

    pub(crate) fn writer(&self) -> Option<Rc<Fill>> {
        self.writers
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .find(|fill| fill.shared)
    }

    pub(crate) fn has_writable_open(&self) -> bool {
        self.writers.borrow().iter().any(|w| w.strong_count() != 0)
    }

    /// Snapshot before granting a writable alias, including one later upgraded by mprotect.
    fn track(&self, lo: u64, hi: u64) -> Result<(), Errno> {
        use std::os::unix::fs::FileExt;
        let mut clean = self.clean.borrow_mut();
        let was_empty = clean.is_empty();
        for page in lo..hi {
            if let std::collections::btree_map::Entry::Vacant(entry) = clean.entry(page) {
                let mut data = vec![0; PAGE_SIZE as usize];
                let n = (self.size().saturating_sub(page * PAGE_SIZE)).min(PAGE_SIZE) as usize;
                self.host
                    .read_exact_at(&mut data[..n], page * PAGE_SIZE)
                    .map_err(fill_errno)?;
                entry.insert(data);
            }
        }
        let now_non_empty = !clean.is_empty();
        drop(clean);
        if was_empty && now_non_empty {
            crate::kernel::request_wake();
        }
        Ok(())
    }

    pub(crate) fn tracked(&self, start: u64, end: u64) -> Vec<u64> {
        self.clean
            .borrow()
            .range(start / PAGE_SIZE..end.div_ceil(PAGE_SIZE))
            .map(|(&page, _)| page)
            .collect()
    }

    pub(crate) fn dirty_runs(&self, page: u64) -> Result<Vec<(u64, Vec<u8>)>, Errno> {
        use std::os::unix::fs::FileExt;
        let n = self.size().saturating_sub(page * PAGE_SIZE).min(PAGE_SIZE) as usize;
        let mut data = vec![0; n];
        self.host
            .read_exact_at(&mut data, page * PAGE_SIZE)
            .map_err(fill_errno)?;
        let clean = self.clean.borrow();
        let mut runs = Vec::new();
        if let Some(old) = clean.get(&page) {
            let mut start = 0;
            while start < n {
                if old[start] == data[start] {
                    start += 1;
                    continue;
                }
                let end = (start + 1..n).find(|&i| old[i] == data[i]).unwrap_or(n);
                runs.push((page * PAGE_SIZE + start as u64, data[start..end].to_vec()));
                start = end;
            }
        }
        Ok(runs)
    }

    /// Only bytes the daemon acknowledged become clean. New stores during the request
    /// remain different from this snapshot and are picked up by the next writeback.
    pub(crate) fn acknowledge(&self, offset: u64, data: &[u8]) {
        let at = (offset % PAGE_SIZE) as usize;
        if let Some(old) = self.clean.borrow_mut().get_mut(&(offset / PAGE_SIZE)) {
            old[at..at + data.len()].copy_from_slice(data);
        }
    }

    /// Byte intersections with resident file pages, clipped to the supplied buffer.
    fn resident_bytes(&self, offset: u64, len: usize) -> Vec<(u64, std::ops::Range<usize>)> {
        let end = offset.saturating_add(len as u64);
        Self::intersections(
            &self.materialized.borrow(),
            offset / PAGE_SIZE,
            end.div_ceil(PAGE_SIZE),
        )
        .into_iter()
        .map(|(a, b)| {
            let start = (a * PAGE_SIZE).max(offset);
            let stop = (b * PAGE_SIZE).min(end);
            (start, (start - offset) as usize..(stop - offset) as usize)
        })
        .collect()
    }

    pub(crate) fn overlay(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        use std::os::unix::fs::FileExt;
        // The daemon supplied ordinary reads. Overlay only stores not yet written back,
        // so clean mapped pages do not hide a daemon-side change from descriptor readers.
        let end = offset.saturating_add(buf.len() as u64);
        let clean = self.clean.borrow();
        let mut current = [0; PAGE_SIZE as usize];
        for (&page, old) in clean.range(offset / PAGE_SIZE..end.div_ceil(PAGE_SIZE)) {
            let base = page * PAGE_SIZE;
            let start = base.max(offset);
            let stop = (base + PAGE_SIZE).min(end).min(self.size());
            if start >= stop {
                continue;
            }
            let n = (stop - start) as usize;
            self.host
                .read_exact_at(&mut current[..n], start)
                .map_err(fill_errno)?;
            let src = (start - base) as usize;
            let dst = (start - offset) as usize;
            for i in 0..n {
                if current[i] != old[src + i] {
                    buf[dst + i] = current[i];
                }
            }
        }
        Ok(())
    }

    fn write_resident(&self, mut offset: u64, mut data: &[u8]) -> Result<(), Errno> {
        use std::os::unix::fs::FileExt;
        self.host.write_all_at(data, offset).map_err(fill_errno)?;
        while !data.is_empty() {
            let n = data.len().min((PAGE_SIZE - offset % PAGE_SIZE) as usize);
            self.acknowledge(offset, &data[..n]);
            data = &data[n..];
            offset += n as u64;
        }
        Ok(())
    }

    pub(crate) fn written(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        for (start, range) in self.resident_bytes(offset, buf.len()) {
            self.write_resident(start, &buf[range])?;
        }
        Ok(())
    }

    /// Apply a daemon-acknowledged hole to resident bytes, preserving unwritten gaps in
    /// this sparse memfd. Unfilled pages will see the hole on their first FUSE_READ.
    pub(crate) fn punch(&self, start: u64, end: u64) -> Result<(), Errno> {
        let end = end.min(self.size());
        if end <= start {
            return Ok(());
        }
        let zero = [0; PAGE_SIZE as usize];
        for (a, b) in Self::intersections(
            &self.materialized.borrow(),
            start / PAGE_SIZE,
            end.div_ceil(PAGE_SIZE),
        ) {
            for page in a..b {
                let offset = (page * PAGE_SIZE).max(start);
                let len = ((page + 1) * PAGE_SIZE).min(end) - offset;
                self.write_resident(offset, &zero[..len as usize])?;
            }
        }
        Ok(())
    }

    /// Call after all PTEs beyond a shrinking EOF have been revoked.
    pub(crate) fn resize(&self, size: u64) -> Result<(), Errno> {
        self.host.set_len(size).map_err(fill_errno)?;
        if size < self.size() {
            let end = size.div_ceil(PAGE_SIZE);
            for runs in [&self.filled, &self.materialized] {
                runs.borrow_mut().retain(|&start, stop| {
                    *stop = (*stop).min(end);
                    start < *stop
                });
            }
            let mut clean = self.clean.borrow_mut();
            clean.split_off(&end);
            if !size.is_multiple_of(PAGE_SIZE)
                && let Some(last) = clean.get_mut(&(size / PAGE_SIZE))
            {
                last[(size % PAGE_SIZE) as usize..].fill(0);
            }
        }
        self.size.set(size);
        Ok(())
    }

    /// Its host file.
    pub fn fd(&self) -> i32 {
        std::os::fd::AsRawFd::as_raw_fd(&self.host)
    }

    /// Current size of the mapped sparse file.
    pub fn size(&self) -> u64 {
        self.size.get()
    }

    fn in_runs(runs: &BTreeMap<u64, u64>, page: u64) -> bool {
        runs.range(..=page)
            .next_back()
            .is_some_and(|(_, &end)| page < end)
    }

    /// Whether file page `page` has been read.
    pub fn has(&self, page: u64) -> bool {
        Self::in_runs(&self.filled.borrow(), page)
    }

    fn is_materialized(&self, page: u64) -> bool {
        Self::in_runs(&self.materialized.borrow(), page)
    }

    /// Applies `FUSE_NOTIFY_STORE` data to the shared mapping backing: extends the backing if
    /// needed, updates resident/materialized pages (advancing their clean baseline), and marks
    /// newly supplied whole pages (or tail pages up to EOF) as filled so subsequent accesses need
    /// no `FUSE_READ`. Returns whether any previously materialized page was modified.
    pub(crate) fn notify_store(&self, offset: u64, data: &[u8]) -> Result<bool, Errno> {
        use std::os::unix::fs::FileExt;
        let end = offset.checked_add(data.len() as u64).ok_or(Errno::EINVAL)?;
        if end > self.size() {
            self.resize(end)?;
        }
        if data.is_empty() {
            return Ok(false);
        }
        let mut changed_resident = false;
        let mut pos = offset;
        let mut remaining = data;
        while !remaining.is_empty() {
            let page = pos / PAGE_SIZE;
            let page_start = page * PAGE_SIZE;
            let page_end = (page_start + PAGE_SIZE).min(self.size());
            let n = remaining.len().min((page_end - pos) as usize);
            let slice = &remaining[..n];
            let full_page = pos == page_start && pos + n as u64 == page_end;
            let was_materialized = self.is_materialized(page);
            if full_page {
                self.host.write_all_at(slice, pos).map_err(fill_errno)?;
                if let Some(old) = self.clean.borrow_mut().get_mut(&page) {
                    old[..n].copy_from_slice(slice);
                    old[n..].fill(0);
                }
                Self::insert_run(&mut self.filled.borrow_mut(), page, page + 1);
                Self::insert_run(&mut self.materialized.borrow_mut(), page, page + 1);
                changed_resident |= was_materialized;
            } else if self.has(page) || was_materialized {
                self.write_resident(pos, slice)?;
                changed_resident = true;
            }
            pos += n as u64;
            remaining = &remaining[n..];
        }
        self.generation.set(self.generation.get().wrapping_add(1));
        Ok(changed_resident)
    }

    /// The first file page in `[lo, hi)` not yet read.
    fn first_missing(&self, lo: u64, hi: u64) -> Option<u64> {
        let mut at = lo;
        for (s, e) in self.runs(lo, hi) {
            if at < s {
                break;
            }
            at = e;
        }
        (at < hi).then_some(at)
    }

    /// The runs of pages read within file pages `[lo, hi)`.
    fn runs(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        Self::intersections(&self.filled.borrow(), lo, hi)
    }

    fn intersections(filled: &BTreeMap<u64, u64>, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let first = filled.range(..=lo).next_back().map_or(lo, |(&s, _)| s);
        filled
            .range(first..hi)
            .map(|(&s, &e)| (s.max(lo), e.min(hi)))
            .filter(|(s, e)| s < e)
            .collect()
    }

    /// The bytes of the file to read for a fault on file page `page`, as (offset, length): the
    /// pages not yet read around it ([`FILL_PAGES`]), within the file. A fault right after pages
    /// already read reads ahead instead, twice as much as the last read when it continues it, or
    /// as the pages read just before (Linux's context read-ahead), up to [`FILL_MAX`]. None when
    /// the page has been read meanwhile or lies past the end.
    pub fn window(&self, page: u64) -> Option<(u64, u64)> {
        let last = self.size().div_ceil(PAGE_SIZE);
        if page >= last || self.has(page) {
            return None;
        }
        let (next, prev) = self.ahead.get();
        let before = self
            .filled
            .borrow()
            .range(..page)
            .next_back()
            .filter(|&(_, &e)| e == page)
            .map_or(0, |(&s, _)| page - s);
        let (lo, hi) = if page == next || before > 0 {
            let size = if page == next { prev } else { before };
            (page, page + (size * 2).clamp(FILL_PAGES, FILL_MAX))
        } else {
            let lo = page.saturating_sub(FILL_PAGES / 2);
            (lo, lo + FILL_PAGES)
        };
        let filled = self.filled.borrow();
        let lo = filled
            .range(..page)
            .next_back()
            .map_or(lo, |(_, &e)| lo.max(e));
        let hi = filled
            .range(page..)
            .next()
            .map_or(hi, |(&s, _)| hi.min(s))
            .min(last);
        Some((lo * PAGE_SIZE, (hi - lo) * PAGE_SIZE))
    }

    /// Like [`Fill::window`], but always starts at `page` (no backward read-around): used when a
    /// read-around short reply stopped before reaching `page`.
    pub fn window_from(&self, page: u64) -> Option<(u64, u64)> {
        let last = self.size().div_ceil(PAGE_SIZE);
        if page >= last || self.has(page) {
            return None;
        }
        let filled = self.filled.borrow();
        let hi = filled
            .range(page..)
            .next()
            .map_or(page + FILL_PAGES, |(&s, _)| (page + FILL_PAGES).min(s))
            .min(last);
        Some((page * PAGE_SIZE, (hi - page) * PAGE_SIZE))
    }

    /// Fill a missing run from its part of the reply, zeroing any short EOF tail.
    fn store_run(&self, first: u64, end: u64, reply: &[u8]) -> Result<(), Errno> {
        use std::os::unix::fs::FileExt;
        let offset = first * PAGE_SIZE;
        let len = ((end * PAGE_SIZE).min(self.size()) - offset) as usize;
        let bytes = &reply[..reply.len().min(len)];
        if bytes.len() == len && self.clean.borrow().range(first..end).next().is_none() {
            return self.host.write_all_at(bytes, offset).map_err(fill_errno);
        }

        // Merge local stores against the old baseline before recording the daemon's bytes.
        let mut merged = vec![0; len];
        merged[..bytes.len()].copy_from_slice(bytes);
        self.overlay(offset, &mut merged)?;
        self.host
            .write_all_at(&merged, offset)
            .map_err(fill_errno)?;
        for (&page, baseline) in self.clean.borrow_mut().range_mut(first..end) {
            let index = ((page - first) * PAGE_SIZE) as usize;
            let src = bytes.get(index..).unwrap_or_default();
            let count = src.len().min(baseline.len());
            baseline[..count].copy_from_slice(&src[..count]);
            baseline[count..].fill(0);
        }
        Ok(())
    }

    /// Stores what was read for [`Fill::window`] `(offset, len)` (`data`): only pages still not
    /// read, as another thread may have read some meanwhile. When `data` is shorter than `len`
    /// before the recorded end of the file, only completely read whole pages are recorded unless
    /// `eof` is true (the daemon returned 0 bytes at the requested offset, confirming early EOF),
    /// in which case only the partial/empty EOF page is marked filled rather than the whole window.
    pub fn store(&self, (offset, len): (u64, u64), data: &[u8], eof: bool) -> Result<(), Errno> {
        let lo = offset / PAGE_SIZE;
        let max_hi = (offset + len) / PAGE_SIZE;
        let hi = if offset.saturating_add(data.len() as u64) >= self.size() {
            max_hi
        } else if eof {
            (lo + (data.len() as u64).div_ceil(PAGE_SIZE).max(1)).min(max_hi)
        } else {
            (lo + (data.len() as u64) / PAGE_SIZE).min(max_hi)
        };
        if hi <= lo {
            return Ok(());
        }
        let mut at = lo;
        for (s, e) in self.runs(lo, hi).into_iter().chain([(hi, hi)]) {
            if at < s {
                let from = ((at - lo) * PAGE_SIZE) as usize;
                self.store_run(at, s, data.get(from..).unwrap_or_default())?;
            }
            at = e;
        }
        Self::insert_run(&mut self.filled.borrow_mut(), lo, hi);
        Self::insert_run(&mut self.materialized.borrow_mut(), lo, hi);
        self.ahead.set((hi, hi - lo));
        Ok(())
    }

    fn insert_run(filled: &mut BTreeMap<u64, u64>, lo: u64, hi: u64) {
        // Merge with the runs it touches
        let (mut s, mut e) = (lo, hi);
        let first = filled.range(..=lo).next_back().map_or(lo, |(&s, _)| s);
        let touching: Vec<u64> = filled
            .range(first..=hi)
            .filter(|&(_, &end)| end >= lo)
            .map(|(&start, _)| start)
            .collect();
        for start in touching {
            let end = filled.remove(&start).unwrap();
            (s, e) = (s.min(start), e.max(end));
        }
        filled.insert(s, e);
    }

    /// Revoke cached data after all address spaces have dropped translations for these pages.
    pub(crate) fn invalidate(&self, lo: u64, hi: u64) {
        let mut filled = self.filled.borrow_mut();
        let first = filled.range(..=lo).next_back().map_or(lo, |(&s, _)| s);
        let overlap: Vec<_> = filled
            .range(first..hi)
            .filter(|&(_, &e)| e > lo)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (start, end) in overlap {
            filled.remove(&start);
            if start < lo {
                filled.insert(start, lo);
            }
            if hi < end {
                filled.insert(hi, end);
            }
        }
        self.ahead.set((u64::MAX, 0));
        self.size_stale.set(true);
        self.generation.set(self.generation.get().wrapping_add(1));
    }
}

fn fill_errno(error: std::io::Error) -> Errno {
    Errno(error.raw_os_error().unwrap_or(Errno::EIO.0))
}

/// Mount reference held by a file-backed VMA: keeps the mount busy for `umount2` and reports its
/// release when the VMA is unmapped or the address space is dropped ([`crate::vfs::released`]).
#[derive(Clone)]
struct MountPin(crate::vfs::MountId);

impl Drop for MountPin {
    fn drop(&mut self) {
        crate::vfs::released(self.0);
    }
}

#[derive(Clone)]
struct Vma {
    len: u64,
    prot: u32,
    backing: Backing,
    /// Whether write permission can be granted: not for a shared mapping of a file opened read-only
    /// (the host mapping itself is read-only).
    may_write: bool,
    /// Whether execute permission can be granted: not for a mapping of a file on a noexec mount
    /// (Linux's `VM_MAYEXEC`).
    may_exec: bool,
    /// A reference to the host memory, released when the last VMA referring to it goes away.
    region: Arc<HostRegion>,
    /// The name shown in `/proc/<pid>/maps` (the mapped file or program) and the file's inode.
    name: Option<Rc<[u8]>>,
    anon_name: Option<Rc<[u8]>>,
    ino: u64,
    /// The ELF interpreter's open file, retained by its file-backed segments.
    interp_open: Option<Rc<crate::syscall::Opened>>,
    /// The mount the mapped file was opened through (None for anonymous, memfd, vvar, SysV shm).
    mnt: Option<MountPin>,
    /// Keeps [`OverlayStatCache`] bypassed while a writable shared mapping of an overlay-visible
    /// file lives in this address space.
    ovl_writable: Option<Arc<crate::syscall::fast::OvlWritableMapHold>>,
    /// The host address corresponding to this VMA's start. For shared anonymous memory
    /// remapped past its original extent this can be past the host region.
    host: NonNull<u8>,
    /// Bytes with contents, rounded up to 4K. Private anonymous mappings have `len` bytes,
    /// while remapped shared memory ends at the original backing extent. Pages past that end
    /// or a mapped file's EOF get no entries, so guest accesses raise SIGBUS
    /// ([`Mm::fault_past_eof`]) and fork does not read them.
    file_len: u64,
    /// After fork a read-only private file mapping shares its host mapping with other address
    /// spaces; before it becomes writable it copies its own first ([`Mm::mprotect`]).
    cow: bool,
    /// File mappings: the host file's (device, inode) and the file offset of the start. Shared
    /// mappings use it as the futex key; when the file is truncated it finds the pages that map it
    /// ([`Mm::file_truncated`]).
    file_id: Option<(u64, u64, u64)>,
    /// Private file mappings: the version of the file contents when mapped
    /// ([`content::version`]), None when there is no trusted version. A mapping never written
    /// holds the file contents of this version ([`Mm::code_sources`]).
    content: Option<(u64, u64)>,
    /// Host ctime, mtime and size for disk templates, checked against guest words on every load.
    disk_content: Option<(u64, u64, u64)>,
    /// The mapped file and starting offset, retained across close, fork, splits and mremap.
    file: Option<(Rc<OwnedFd>, u64)>,
    /// A shared memory segment mapped by shmat: the segment (its IPC namespace and id) and the
    /// start of this shmat (unchanged after splitting).
    shm: Option<(crate::ipc::ShmKey, u64)>,
    /// Locked by mlock (only recorded; host memory is never swapped out anywhere the guest could
    /// notice).
    locked: bool,
    /// Anonymous memory has taken a write fault or a direct kernel write. Private files keep
    /// their conservative ever-writable bit for host page tracking. Anonymous contents
    /// never written are all zero and fork need not copy them: checking V8's 8 GB `PROT_NONE`
    /// wasm reservation page by page takes a second.
    written: Cell<bool>,
    /// `MAP_GROWSDOWN`: grows downwards when an address below it is accessed ([`Mm::grow_down`]).
    growsdown: bool,
    /// `MADV_DONTDUMP`: its contents are left out of core files ([`Mm::dump_regions`]).
    dontdump: bool,
    /// `MADV_WIPEONFORK` (private anonymous mappings only): a forked child gets this range
    /// zero-filled instead of a copy, and keeps the flag (Linux's `dup_mmap`). Libraries such as
    /// BoringSSL rely on it to reseed their random number generators in the child.
    wipeonfork: bool,
    /// `MADV_DONTFORK`: a forked child does not get this mapping at all.
    dontfork: bool,
    /// `MAP_NORESERVE`: not counted in the commit ([`Mm::commit_too_big`]).
    noreserve: bool,
    sealed: bool,
    /// Private anonymous pages the kernel may discard under guest memory pressure.
    droppable: bool,
    /// Linux VM_ACCOUNT stays set after removing write permission.
    accounted: bool,
    /// Page offset for joining private anonymous pieces, preserved by a faulted mapping's moves.
    anon_pgoff: u64,
    /// A contiguous span of known present anonymous PTEs, including PROT_NONE.
    /// A hint for the fallback swap walk; other pages still use next_present.
    present_run: Cell<(u64, u64)>,
    /// An eager anonymous mapping can start writable when pagemap records its first store.
    /// With mergeable neighbours, probing is safe only if the new piece inherits an anon_vma.
    probe_writes: Cell<bool>,
    /// The logical anonymous VMA has taken a write, possibly in another host piece.
    has_anon_vma: Cell<bool>,
    /// The anon_vma this mapping would have on Linux, as far as it decides which VMAs are one
    /// ([`same_vma`]): 0 until a fork, after which each child VMA with contents of its own gets
    /// its own, shared by the pieces that were one VMA in the parent. On Linux such child VMAs no
    /// longer merge with their neighbours, while the parent's still do.
    anon: u64,
    /// Per-page faults for tmpfs quota or private writes on hosts without readable pagemap.
    pages: Option<Rc<FilePages>>,
    /// One clean file view returned by a previous small fork child.
    fork_view: Option<Arc<ForkFileView>>,
    /// The verified musl mapping uses an immutable snapshot distinct from the pinned store fd.
    snapshot: bool,
    /// A file mapping read on demand ([`Fill`]); its `file_len` stays 0.
    fill: Option<Rc<Fill>>,
    /// Cached XXH64 content digest of a relocated read-only `PrivateFile` VMA (`GNU_RELRO`),
    /// cloned across `fork` for zero-cost CoW inheritance and cleared on any mutation/split.
    relro_hash: Cell<Option<u64>>,
    /// Whether `Mm::prefill_ro_sources` has already populated soft-MMU entries for this VMA.
    /// Cleared on fork, split, permission changes, discard, move, unshare, or file invalidation.
    ro_prefilled: Cell<bool>,
}

impl Vma {
    fn invalidate_file_version(&mut self) {
        self.content = None;
        self.disk_content = None;
        self.relro_hash.set(None);
        self.ro_prefilled.set(false);
    }

    fn is_rwx_private_file(&self) -> bool {
        self.backing == Backing::PrivateFile
            && self.prot & (prot::WRITE | prot::EXEC) == (prot::WRITE | prot::EXEC)
    }

    fn can_modify_madv_discard(&self) -> bool {
        !(self.sealed && self.backing == Backing::Anonymous && self.prot & prot::WRITE == 0)
    }

    fn eager_len(&self) -> u64 {
        if self.tmpfs().is_some() {
            0
        } else {
            self.file_len
        }
    }

    fn arena_eager_len(&self, prot: u32) -> u64 {
        Mm::eager_fill_len(self.eager_len(), prot, self.backing != Backing::Anonymous).min(self.len)
    }

    fn tmpfs(&self) -> Option<&Rc<crate::vfs::TmpfsMapping>> {
        self.pages.as_ref()?.tmpfs.as_ref()
    }

    /// On a fresh private anonymous host mapping, a read may install the shared
    /// zero page. A store (even zero) installs an exclusive page or a swap entry.
    fn was_written(&self) -> bool {
        if self.probe_writes.get() && self.host_write_observed() {
            self.written.set(true);
            self.has_anon_vma.set(true);
            self.probe_writes.set(false);
        }
        self.written.get()
    }

    fn note_present(&self, start: u64, end: u64) {
        let (lo, hi) = self.present_run.get();
        self.present_run
            .set(if lo < hi && start <= hi && lo <= end {
                (lo.min(start), hi.max(end))
            } else {
                (start, end)
            });
    }

    fn host_write_observed(&self) -> bool {
        if let Some((fd, fd_off)) = self.region.memfd_backing_at(self.host) {
            // Note: on Linux shmem (`MAP_SHARED` memfd), `lseek(SEEK_DATA)` sees both written and
            // read-faulted pages (as well as in-place zeroed retained slab pages). Treating them
            // conservatively as written preserves CoW safety while allowing eager RW mirroring on
            // Direct Arena anonymous slabs without write-fault traps.
            return appine_hal::memfd_has_data(fd, fd_off, self.len as usize);
        }
        if self.region.is_memfd() {
            return true;
        }
        use std::os::unix::fs::FileExt;
        let page = appine_hal::page_size();
        let count = (self.len as usize).div_ceil(page);
        let mut entries = [0; EAGER_MAX as usize / PAGE_SIZE as usize * 8];
        let buf = &mut entries[..count * 8];
        let offset = (self.host.as_ptr() as usize / page) as u64 * 8;
        // If a later host query fails, retain the contents for fork.
        anon_pagemap().is_none_or(|file| file.read_exact_at(buf, offset).is_err())
            || buf.chunks_exact(8).any(|entry| {
                let bits = u64::from_ne_bytes(entry.try_into().unwrap());
                bits & (1 << 62) != 0 || bits & (1 << 63) != 0 && bits & (1 << 56) != 0
            })
    }

    /// Direct-Arena `memfd`-backed `PrivateFile` VMA (eagerly materialized on `mmap`/`unshare`).
    #[inline]
    fn is_memfd_private_file(&self) -> bool {
        self.backing == Backing::PrivateFile && self.region.is_memfd()
    }

    /// True while a Direct-Arena `memfd`-backed `PrivateFile` mapping has not yet observed a
    /// write, so PTEs and arena mirrors stay read-only until the first store.
    #[inline]
    fn tracks_memfd_private_write(&self) -> bool {
        self.is_memfd_private_file() && !self.region.is_memfd_written()
    }

    /// Keep first writes observable for anonymous pieces, software-tracked file pages, and
    /// Direct-Arena `memfd`-backed `PrivateFile` mappings whose `HostRegion` has not yet seen a
    /// write.
    fn prefill_prot(&self) -> u32 {
        let prot = mmu_prot(self.prot);
        if self.pages.is_some()
            || (self.backing == Backing::Anonymous
                && !self.probe_writes.get()
                && !self.written.get())
            || self.tracks_memfd_private_write()
        {
            prot & !prot::WRITE
        } else {
            prot
        }
    }

    /// Only reserved, with no host memory yet ([`HostRegion::reserved`]).
    fn reserved(&self) -> bool {
        self.region.reserved
    }

    /// `[vvar]`: the host's memory, only read ([`HostRegion::foreign`]).
    fn foreign(&self) -> bool {
        self.region.foreign
    }

    /// MAP_SHARED anonymous memory and shared mappings of the zero device.
    fn shared_zero(&self) -> bool {
        self.backing == Backing::Shared
            && self.file_id.is_none()
            && self.shm.is_none()
            && !self.foreign()
            && self.region.gpu.is_none()
    }

    /// The file offset of its start (0 for anonymous memory).
    fn offset(&self) -> u64 {
        self.file_id.map_or(0, |f| f.2)
    }

    fn anon_pgoff_at(&self, byte_offset: u64) -> u64 {
        self.anon_pgoff.wrapping_add(byte_offset / PAGE_SIZE)
    }

    /// Bytes of the host region available from this start, even after a VMA split or shrink.
    fn host_available(&self) -> u64 {
        let end = self.region.base.as_ptr() as usize + self.region.len;
        end.saturating_sub(self.host.as_ptr() as usize) as u64
    }

    /// Part of this VMA backed by a host mapping, including mapped file pages past EOF.
    fn host_len(&self) -> u64 {
        self.len.min(self.host_available())
    }

    /// Bytes from its start that the host memory may be read at: `file_len`, or for a mapping read
    /// on demand ([`Fill`]) up to its current EOF.
    fn contents_len(&self) -> u64 {
        match &self.fill {
            Some(f) => extent(f.size() as i64, self.offset(), self.len),
            None => self.file_len,
        }
    }

    /// FUSE ranges may share a memfd across independent opens. Combining VMAs must retain
    /// their original open handle and access limits (including a later mprotect).
    fn same_fill_source(&self, other: &Vma) -> bool {
        match (&self.fill, &other.fill) {
            (Some(a), Some(b)) => {
                Rc::ptr_eq(&a.source, &b.source)
                    && Rc::ptr_eq(&a.pages, &b.pages)
                    && self.may_write == other.may_write
                    && self.may_exec == other.may_exec
            }
            (None, None) => true,
            _ => false,
        }
    }

    /// For a mapping read on demand: the file page of guest address `addr` (in this VMA starting
    /// at `start`) and its fill, when that page lies within the file but has not been read.
    fn unread(&self, start: u64, addr: u64) -> Option<(Rc<Fill>, u64)> {
        let fill = self.fill.as_ref()?;
        let page = (self.offset() + (addr - start)) / PAGE_SIZE;
        (addr < start + self.len
            && (addr < start + self.contents_len() || fill.size_stale.get())
            && !fill.has(page))
        .then(|| (fill.clone(), page))
    }

    /// Touches host memory for `[off, off + len)` inside this VMA, marking private mappings
    /// `written` on write-populate.
    ///
    /// # Safety
    ///
    /// `[off, off + len)` must lie within backed, in-EOF host memory of this VMA (and be
    /// host-writable when `write` is true; for `Backing::Anonymous` writes, CoW must already be
    /// settled).
    unsafe fn populate_host(&self, off: usize, len: usize, write: bool) {
        // SAFETY: guaranteed by the caller.
        let host = unsafe { self.host.as_ptr().add(off) };
        if write {
            if self.backing != Backing::Shared {
                self.written.set(true);
            }
            if self.is_memfd_private_file() {
                self.region.mark_memfd_written();
            }
            unsafe { populate_write_host(host, len) };
        } else {
            unsafe { appine_hal::populate(host, len) };
        }
    }
}

fn anon_pagemap() -> Option<&'static std::fs::File> {
    static FILE: std::sync::OnceLock<Option<std::fs::File>> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        if appine_hal::pagemap_readable() {
            std::fs::File::open("/proc/self/pagemap").ok()
        } else {
            None
        }
    })
    .as_ref()
}

/// Whether VMA `b`, starting where `a` ends, is part of the same VMA on Linux. Linux merges
/// adjacent VMAs with the same flags and the same source of contents, while here every mapping
/// keeps its own host memory and VMAs are only ever split (the kernel/mm map's D7), so the pieces
/// of one Linux VMA are joined wherever Linux's VMA boundaries show: `/proc/<pid>/maps`
/// ([`Mm::regions`]), mremap's rule that the old range lies in one VMA, and mprotect with
/// `PROT_GROWSDOWN`. Pieces of one shared anonymous mapping have contiguous offsets in the
/// same host region.
fn same_vma(a: &Vma, b: &Vma) -> bool {
    // A whole-VMA DONTUNMAP unlinks the old anon_vma without merging it back into a
    // faulted neighbour until a later VMA merge.
    a.has_anon_vma.get() == b.has_anon_vma.get() && can_merge(a, b)
}

/// Merge eligibility before an untouched anonymous piece inherits its neighbour's anon_vma.
fn can_merge(a: &Vma, b: &Vma) -> bool {
    let contents = match (a.file_id, b.file_id) {
        (None, None) if a.backing == Backing::Shared => {
            Arc::ptr_eq(&a.region, &b.region)
                && a.shm == b.shm
                && a.host.as_ptr().wrapping_add(a.len as usize) == b.host.as_ptr()
        }
        (None, None) => a.anon_pgoff_at(a.len) == b.anon_pgoff,
        (Some((dev, ino, offset)), Some(next)) => {
            (dev, ino, offset + a.len) == next && a.ino == b.ino
        }
        _ => false,
    };
    contents
        && a.same_fill_source(b)
        && a.backing == b.backing
        && (a.prot, a.locked, a.may_write) == (b.prot, b.locked, b.may_write)
        && (a.growsdown, a.dontdump) == (b.growsdown, b.dontdump)
        && (a.wipeonfork, a.dontfork) == (b.wipeonfork, b.dontfork)
        && a.may_exec == b.may_exec
        && a.noreserve == b.noreserve
        && a.sealed == b.sealed
        && a.droppable == b.droppable
        && a.accounted == b.accounted
        && a.anon == b.anon
        && a.name == b.name
        && a.anon_name == b.anon_name
        && a.ovl_writable.is_some() == b.ovl_writable.is_some()
}

/// Reference-counted index of mapped non-FUSE ephemeral store inodes (tmpfs and memfd,
/// [`is_ephemeral_ino`]) in one address space, mapping each inode to the number of VMA pieces
/// currently referencing it. Keeps [`Mm::maps_ino`] and [`Mm::visit_mapped_inos`] off full VMA
/// scans for ephemeral candidates without touching persistent `.so` mappings or allocating when a
/// process maps no ephemeral files.
#[derive(Default)]
struct EphemeralInos(BTreeMap<u64, u32>);

impl EphemeralInos {
    #[inline]
    fn add(&mut self, ino: u64) {
        if is_ephemeral_ino(ino) {
            let count = self.0.entry(ino).or_insert(0);
            *count = count
                .checked_add(1)
                .expect("ephemeral inode VMA count overflow");
        }
    }

    #[inline]
    fn remove(&mut self, ino: u64) {
        if is_ephemeral_ino(ino) {
            let BTreeEntry::Occupied(mut e) = self.0.entry(ino) else {
                debug_assert!(false, "ephemeral_inos underflow for inode {ino}");
                return;
            };
            let count = e.get_mut();
            *count -= 1;
            if *count == 0 {
                e.remove();
            }
        }
    }

    #[inline]
    fn add_vma(&mut self, v: &Vma) {
        if v.fill.is_none() {
            self.add(v.ino);
        }
    }

    #[inline]
    fn remove_vma(&mut self, v: &Vma) {
        if v.fill.is_none() {
            self.remove(v.ino);
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    fn contains(&self, ino: u64) -> bool {
        self.0.contains_key(&ino)
    }

    #[inline]
    fn visit_range(&self, min_ino: u64, max_ino: u64, mut done: impl FnMut(u64) -> bool) -> bool {
        if self.0.is_empty() {
            return false;
        }
        if min_ino == max_ino {
            return self.0.contains_key(&min_ino) && done(min_ino);
        }
        self.0.range(min_ino..=max_ino).any(|(&ino, _)| done(ino))
    }
}

/// The address space of a guest process.
pub struct Mm {
    // Destroy the page table before releasing the host memory it points at (Drop releases the
    // page table first, then the fields are dropped in declaration order).
    mmu: ManuallyDrop<Mmu>,
    vmas: BTreeMap<u64, Vma>,
    ephemeral_inos: EphemeralInos,
    /// Host memory already unmapped, which may be released only after the shootdown completes.
    graveyard: Vec<Arc<HostRegion>>,
    brk_start: u64,
    brk: u64,
    dirty: bool,
    /// Ranges where an executable mapping was torn down or changed permissions or contents: the
    /// translations there must be invalidated.
    code_ranges: Vec<(u64, u64)>,
    /// Identifies the address space in futex keys ([`crate::futex::Key::Private`]); never reused.
    pub id: u64,
    /// Ranges of writable shared mappings ([`Mm::shared_maps`]).
    shared_maps: Arc<RwLock<Vec<(u64, u64)>>>,
    /// Shootdown generation: when it changes, users flush their TLBs before re-entering guest code.
    generation: Arc<AtomicU64>,
    /// Code generation: when it changes, users invalidate Tier 1 translations according to
    /// `code_log`. Changes to data pages (gcc's garbage collector and malloc mmap and munmap
    /// often) do not affect code already translated and leave this generation alone.
    code_generation: Arc<AtomicU64>,
    code_log: Arc<Mutex<CodeLog>>,
    /// Threads using this address space.
    users: Vec<Arc<TaskSync>>,
    disk_cache: Option<Arc<DbtDiskCache>>,
    pending_disk_loads: Vec<DiskSource>,
    /// Tier 1 translations, created when the first thread starts running
    /// ([`Mm::code_space_with_arenas`]).
    code_space: Option<Arc<CodeSpace>>,
    /// The translation-sharing group ([`CodeGroup`]) and the tag in it.
    code_group: Option<Rc<CodeGroup>>,
    code_tag: u16,
    /// Has left too many groups (or could not found one): never joins or founds again.
    unshareable: bool,
    /// Multi-member groups left due to layout divergence; once this reaches
    /// [`CodeGroup::MAX_GROUP_LEAVES`], `unshareable` becomes sticky.
    group_leaves: u8,
    /// Pending executable-mapping changes (`full` for file-backed/vDSO changes, `private` for
    /// incremental non-vDSO anonymous/shared `CodeGroup::claims` updates) reconciled at
    /// [`Mm::sync`].
    exec_changes: ExecChanges,
    /// Incremented when the Tier 1 translations are replaced ([`Generations::space`]).
    space_generation: Arc<AtomicU64>,
    /// Commands registered with membarrier(2) (`MEMBARRIER_CMD_REGISTER_*`).
    pub membarrier: i32,
    /// `mlockall(MCL_FUTURE)`: future mappings are locked too.
    pub lock_future: bool,
    /// `MCL_ONFAULT` was given as well: future mappings are locked but not populated in advance.
    pub lock_onfault: bool,
    /// The store inode of the program file being executed (ETXTBSY).
    pub exe: Option<u64>,
    /// The main program remains open even after its last segment is unmapped.
    pub(crate) exe_open: Option<crate::syscall::Opened>,
    /// Which register set Tier 1 uses when translating this program, chosen per program at
    /// execve (Go gets a different one).
    pub dbt_regs: appine_engine::DbtRegs,
    /// Known libc memop entry PCs discovered in unmodified read-only executable mappings.
    pub memops: Vec<appine_engine::DbtMemop>,
    /// `memops` changed and must be pushed to the active `DbtSpace` at the next [`Mm::sync`].
    memops_dirty: bool,
    /// Immutable read-only private file mappings changed (or a VMA overlapped `CodeGroup::ro_ranges`)
    /// and must be reconciled with the active `DbtSpace` at the next [`Mm::sync`].
    ro_changed: bool,
    /// Active `GNU_RELRO` ranges (from a joined `CodeGroup` or warm-pool `DbtSpace`) that
    /// overlapped writable `PrivateFile` VMAs at attach time (e.g. during `ld-musl` startup before
    /// `mprotect(PROT_READ)`). While non-empty, this `Mm` attaches in `private_only` mode; once
    /// none remain writable, `sync_ro_sources` retires the private tag and bumps
    /// `space_generation` to promote into shared tag-0 translations.
    deferred_relro_spans: Vec<(u64, u64)>,
    /// `(dev, ino)` pairs whose `GNU_RELRO` segment just transitioned to read-only via `mprotect`,
    /// queued for background mapped `.dbt` re-prewarm in [`Mm::sync_ro_sources`].
    relro_prewarm: Vec<(u64, u64)>,
    /// Load address of the vDSO (zero when absent). Signal handlers return to its sigreturn
    /// trampoline by default.
    pub vdso: u64,
    /// The vDSO's clock functions are svc stubs answered by the kernel layer: always for the built
    /// image, and for the host's once a process using this address space is in a time namespace
    /// with offsets ([`Mm::vdso_syscalls`]).
    pub vdso_svc: bool,
    /// The main program's code (Linux's `start_code`, `end_code`: its executable segments, to
    /// the end of their file contents) and data (`start_data`, `end_data`: the start of its last
    /// segment, the end of the file contents of all), as the loader mapped them; shown in
    /// `/proc/<pid>/stat`.
    pub code: (u64, u64),
    pub data: (u64, u64),
    /// Range of the argv strings on the initial stack (`/proc/<pid>/cmdline`).
    pub args: (u64, u64),
    /// Range of the envp strings on the initial stack (`/proc/<pid>/environ`).
    pub env: (u64, u64),
    /// The auxv on the initial stack (key-value pairs ending in `AT_NULL`); `/proc/<pid>/auxv`
    /// uses this copy.
    pub auxv: Rc<[u64]>,
    /// PR_SET_MDWE policy for this address space.
    pub(crate) mdwe: u8,
    pub(crate) memory_merge: bool,
    /// Upper bound (exclusive) of the mmap area, set from `RLIMIT_STACK` at execve
    /// ([`Mm::set_layout`]).
    mmap_top: u64,
    /// The initial stack pointer (Linux's `start_stack`): `/proc/<pid>/maps` labels the stack
    /// containing it `[stack]`.
    start_stack: u64,
    /// The current bottom of the main thread's stack; 0 while there is no stack.
    stack_low: u64,
    /// Copy-on-write pages and the loan records shared by one fork family (module docs). Accessed
    /// only while holding the BKL, but also modified through shared borrows from other address
    /// spaces, hence the RefCell.
    cow: RefCell<Cow>,
    loans: Loans,
    /// Its own handle, recorded when lending pages ([`Mm::into_shared`]).
    me: MmRef,
    /// Host mappings of read-only file mappings, shared by all address spaces ([`FileMaps`]).
    files: FileMaps,
    /// Private mappings of the same host inode only need one read descriptor across a fork family.
    private_files: Rc<RefCell<PrivateFiles>>,
    /// A mapping read on demand ([`Fill`]) has been made here (or in the parent before fork).
    fills: bool,
    unmapped_fills: Vec<(Rc<Fill>, u64, u64)>,
    /// Whether this address space uses the `32 GiB` Direct Arena VA layout and `memfd` backing.
    direct_arena_eligible: bool,
    /// Active `32 GiB` hardware-sandboxed Direct Arena slot lease (if currently attached).
    direct_arena: Option<ArenaLease>,
    /// Host helper PID when this address space runs under the Native Execution Backend.
    native_pid: Option<i32>,
    /// Lightweight guest metadata & pinned GPU/audio mappings for native processes (keyed by start VA).
    native_maps: BTreeMap<u64, NativeMapEntry>,
    /// Bounded recent `(start, end, unmap_seq)` tombstones recorded by `native_unmap_up_to` so an
    /// out-of-order delayed `RPC_MAP_DONE` or `SYS_mremap` with `map_seq <= unmap_seq` cannot
    /// resurrect a ghost `NativeMapEntry` after a newer `munmap` already ran.
    native_unmap_tombstones: std::collections::VecDeque<(u64, u64, u64)>,
    /// Active writable `MAP_SHARED` overlay/tmpfs holds for native processes, keyed by monotonic
    /// `hold_id` (decoupled from guest VA so concurrent `munmap`/`mremap`/VA reuse can never drop
    /// another thread's live hold).
    native_ovl_holds: HashMap<u64, Arc<crate::syscall::fast::OvlWritableMapHold>>,
    native_next_hold_id: u64,
}

/// Metadata for a guest-visible file/memfd/GPU/image mapping in a native helper process.
/// Keeps `pinned` (`Arc<dyn Mapping>`) alive until `munmap` or address space teardown, and
/// supplies guest path/inode labels when rendering `/proc/<pid>/maps`.
#[derive(Clone)]
pub(crate) struct NativeMapEntry {
    pub end: u64,
    pub offset: u64,
    pub name: Option<Vec<u8>>,
    pub ino: u64,
    pub map_seq: u64,
    pub pinned: Option<Arc<dyn crate::gpu::Mapping>>,
}

struct ArenaCowInterval {
    start: u64,
    len: u64,
    prot: Option<u32>,
    borrowed: bool,
}

struct PrivateFile {
    fd: Weak<OwnedFd>,
    pinned: bool,
}

type PrivateFiles = HashMap<(u64, u64), PrivateFile>;

impl Mm {
    // ---- Creation and layout ----

    /// Creates an empty address space.
    pub fn new() -> Self {
        Mm {
            mmu: ManuallyDrop::new(Mmu::new()),
            vmas: BTreeMap::new(),
            ephemeral_inos: EphemeralInos::default(),
            graveyard: Vec::new(),
            brk_start: 0,
            brk: 0,
            dirty: false,
            code_ranges: Vec::new(),
            id: {
                static NEXT: AtomicU64 = AtomicU64::new(1);
                NEXT.fetch_add(1, Ordering::Relaxed)
            },
            shared_maps: Arc::default(),
            generation: Arc::new(AtomicU64::new(0)),
            code_generation: Arc::new(AtomicU64::new(0)),
            code_log: Arc::default(),
            users: Vec::new(),
            disk_cache: None,
            pending_disk_loads: Vec::new(),
            code_space: None,
            code_group: None,
            code_tag: 0,
            unshareable: false,
            group_leaves: 0,
            exec_changes: ExecChanges::default(),
            space_generation: Arc::new(AtomicU64::new(0)),
            membarrier: 0,
            lock_future: false,
            lock_onfault: false,
            exe: None,
            exe_open: None,
            dbt_regs: appine_engine::DbtRegs::Default,
            memops: Vec::new(),
            memops_dirty: false,
            ro_changed: false,
            deferred_relro_spans: Vec::new(),
            relro_prewarm: Vec::new(),
            vdso: 0,
            vdso_svc: false,
            code: (0, 0),
            data: (0, 0),
            args: (0, 0),
            env: (0, 0),
            auxv: Rc::from([]),
            mdwe: 0,
            memory_merge: false,
            mmap_top: DEFAULT_MMAP_TOP,
            start_stack: 0,
            stack_low: 0,
            cow: RefCell::default(),
            loans: Rc::default(),
            me: Weak::new(),
            files: FileMaps::default(),
            private_files: Default::default(),
            fills: false,
            unmapped_fills: Vec::new(),
            direct_arena_eligible: false,
            direct_arena: None,
            native_pid: None,
            native_maps: BTreeMap::new(),
            native_unmap_tombstones: std::collections::VecDeque::new(),
            native_ovl_holds: HashMap::new(),
            native_next_hold_id: 0,
        }
    }

    /// Marks this address space as backed by native helper process `host_pid`.
    pub(crate) fn set_native(&mut self, host_pid: i32) {
        self.native_pid = Some(host_pid);
    }

    /// Host helper PID when this address space runs natively.
    #[inline]
    pub(crate) fn native_pid(&self) -> Option<i32> {
        self.native_pid
    }

    /// Whether this address space runs under the Native Execution Backend.
    #[inline]
    pub(crate) fn is_native(&self) -> bool {
        self.native_pid.is_some()
    }

    /// Allocates a unique monotonic `hold_id` (`>= 1`) and stores `hold` until the native helper
    /// reports the last VA referencing `hold_id` has been unmapped (or `Mm` is released/dropped).
    pub(crate) fn native_alloc_ovl_hold(
        &mut self,
        hold: Arc<crate::syscall::fast::OvlWritableMapHold>,
    ) -> u64 {
        self.native_next_hold_id = self.native_next_hold_id.wrapping_add(1);
        if self.native_next_hold_id == 0 {
            self.native_next_hold_id = 1;
        }
        let id = self.native_next_hold_id;
        self.native_ovl_holds.insert(id, hold);
        id
    }

    /// Releases a previously allocated native `OvlWritableMapHold` by `hold_id`. Idempotent.
    pub(crate) fn native_release_ovl_hold(&mut self, hold_id: u64) {
        if hold_id != 0 {
            self.native_ovl_holds.remove(&hold_id);
        }
    }

    /// Inserts `entry` over `[start, end)` without overwriting any strictly newer `map_seq` entry
    /// or resurrecting sub-ranges already superseded by a newer `native_unmap_up_to` tombstone.
    fn native_insert_respecting_seq(&mut self, start: u64, end: u64, entry: NativeMapEntry) {
        if end <= start {
            return;
        }
        self.native_unmap_up_to_inner(start, end, entry.map_seq, false);
        if entry.map_seq == 0 {
            let mut e = entry;
            e.end = end;
            self.native_maps.insert(start, e);
            return;
        }
        let mut blocked: Vec<(u64, u64)> = self
            .native_maps
            .range(..end)
            .filter_map(|(&s, e)| (e.end > start).then_some((s, e.end)))
            .collect();
        for &(ts, te, tseq) in &self.native_unmap_tombstones {
            if ts < end && te > start && tseq > entry.map_seq {
                blocked.push((ts, te));
            }
        }
        blocked.sort_unstable_by_key(|&(s, _)| s);
        let mut cur = start;
        for (ns, ne) in blocked {
            if ns > cur {
                let mut seg = entry.clone();
                seg.offset = seg.offset.saturating_add(cur - start);
                seg.end = ns.min(end);
                self.native_maps.insert(cur, seg);
            }
            cur = cur.max(ne);
            if cur >= end {
                return;
            }
        }
        if cur < end {
            let mut seg = entry;
            seg.offset = seg.offset.saturating_add(cur - start);
            seg.end = end;
            self.native_maps.insert(cur, seg);
        }
    }

    /// Records a guest-labeled or pinned mapping `[start, start + len)` for a native process,
    /// splitting/replacing any overlapping metadata entries cleanly.
    pub(crate) fn native_record_map(
        &mut self,
        start: u64,
        len: u64,
        offset: u64,
        name: Option<Vec<u8>>,
        ino: u64,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
    ) {
        self.native_record_map_seq(start, len, offset, name, ino, pinned, 0);
    }

    /// Sequence-ordered variant of [`Self::native_record_map`] used by `handle_pending_map_fd`.
    /// Entries with a strictly newer `map_seq` are never overwritten by a delayed RPC.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn native_record_map_seq(
        &mut self,
        start: u64,
        len: u64,
        offset: u64,
        name: Option<Vec<u8>>,
        ino: u64,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
        map_seq: u64,
    ) {
        let Some(end) = start.checked_add(len) else {
            return;
        };
        if end <= start {
            return;
        }
        self.native_insert_respecting_seq(
            start,
            end,
            NativeMapEntry {
                end,
                offset,
                name,
                ino,
                map_seq,
                pinned,
            },
        );
    }

    /// Returns true if any tracked pinned GPU/ALSA mapping overlaps `[start, start + len)`.
    pub(crate) fn native_has_pinned_overlap(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if end <= start || self.native_maps.is_empty() {
            return false;
        }
        self.native_maps
            .range(..end)
            .any(|(_, e)| e.end > start && e.pinned.is_some())
    }

    /// Returns true if any native file/pinned mapping overlaps `[start, end)`.
    pub(crate) fn native_maps_overlap(&self, start: u64, end: u64) -> bool {
        if start >= end || self.native_maps.is_empty() {
            return false;
        }
        self.native_maps.range(..end).any(|(_, e)| e.end > start)
    }

    /// Removes or splits any native metadata / pinned mapping overlapping `[start, start + len)`.
    #[cfg(test)]
    pub(crate) fn native_unmap(&mut self, start: u64, len: u64) {
        self.native_unmap_up_to(start, len, 0);
    }

    /// Sequence-ordered variant of [`Self::native_unmap`]: when `max_seq != 0`, only removes or
    /// splits entries with `entry.map_seq <= max_seq` and records a bounded tombstone so a delayed
    /// `RPC_MAP_DONE` or `SYS_mremap` with `map_seq <= max_seq` cannot resurrect a ghost entry.
    pub(crate) fn native_unmap_up_to(&mut self, start: u64, len: u64, max_seq: u64) {
        let Some(end) = start.checked_add(len) else {
            return;
        };
        if end <= start {
            return;
        }
        self.native_unmap_up_to_inner(start, end, max_seq, max_seq != 0);
    }

    fn native_unmap_up_to_inner(
        &mut self,
        start: u64,
        end: u64,
        max_seq: u64,
        record_tombstone: bool,
    ) {
        const MAX_TOMBSTONES: usize = 256;
        if record_tombstone {
            if self.native_unmap_tombstones.len() >= MAX_TOMBSTONES {
                self.native_unmap_tombstones.pop_front();
            }
            self.native_unmap_tombstones
                .push_back((start, end, max_seq));
        }
        if self.native_maps.is_empty() {
            return;
        }
        let keys: Vec<u64> = self
            .native_maps
            .range(..end)
            .filter_map(|(&s, e)| {
                (e.end > start && (max_seq == 0 || e.map_seq <= max_seq)).then_some(s)
            })
            .collect();
        for s in keys {
            if let Some(entry) = self.native_maps.remove(&s) {
                if s < start {
                    let mut left = entry.clone();
                    left.end = start;
                    self.native_maps.insert(s, left);
                }
                if entry.end > end {
                    let mut right = entry;
                    right.offset = right.offset.saturating_add(end - s);
                    self.native_maps.insert(end, right);
                }
            }
        }
    }

    /// Updates native metadata entries after a helper-local `mremap`, transferring, extending, or
    /// duplicating `pinned` holds and labels without overwriting entries with a strictly newer
    /// `map_seq`.
    pub(crate) fn native_mremap(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u32,
        new_addr: u64,
        remap_seq: u64,
    ) {
        const MREMAP_DONTUNMAP: u32 = 4;
        if new_len == 0 {
            return;
        }
        let Some(new_end) = new_addr.checked_add(new_len) else {
            return;
        };
        if old_len == 0 {
            // Linux allows `mremap(old, 0, new_len, MREMAP_MAYMOVE)` to duplicate a `MAP_SHARED`
            // mapping while leaving `[old, ...)` intact.
            let dup = self
                .native_maps
                .range(..=old)
                .next_back()
                .and_then(|(&s, e)| {
                    (e.end > old && (remap_seq == 0 || e.map_seq <= remap_seq)).then(|| {
                        let mut cloned = e.clone();
                        cloned.offset = cloned.offset.saturating_add(old - s);
                        cloned.map_seq = remap_seq;
                        cloned.end = new_end;
                        cloned
                    })
                });
            self.native_unmap_up_to_inner(new_addr, new_end, remap_seq, false);
            if let Some(entry) = dup {
                self.native_insert_respecting_seq(new_addr, new_end, entry);
            }
            return;
        }
        let Some(old_end) = old.checked_add(old_len) else {
            return;
        };
        let moved: Vec<(u64, u64, NativeMapEntry)> = self
            .native_maps
            .range(..old_end)
            .filter_map(|(&s, e)| {
                if e.end <= old || (remap_seq != 0 && e.map_seq > remap_seq) {
                    return None;
                }
                let seg_s = s.max(old);
                let seg_e = e.end.min(old_end);
                let mut seg = e.clone();
                seg.offset = seg.offset.saturating_add(seg_s - s);
                seg.map_seq = remap_seq;
                Some((seg_s - old, seg_e - old, seg))
            })
            .collect();
        if flags & MREMAP_DONTUNMAP == 0 {
            self.native_unmap_up_to_inner(
                old,
                old_end,
                remap_seq,
                remap_seq != 0 && new_addr != old,
            );
        }
        self.native_unmap_up_to_inner(new_addr, new_end, remap_seq, false);
        for (rel_s, rel_e, entry) in moved {
            if rel_s >= new_len {
                continue;
            }
            let dst_s = new_addr + rel_s;
            let dst_e = if new_len > old_len && rel_e == old_len {
                new_end
            } else {
                new_addr + rel_e.min(new_len)
            };
            if dst_e <= dst_s {
                continue;
            }
            self.native_insert_respecting_seq(dst_s, dst_e, entry);
        }
    }

    /// Looks up the guest label entry covering `start` within `[start, end)` for
    /// `/proc/<pid>/maps`. Only returns an entry whose start is `<= start` so merged host VMAs
    /// starting before a labeled mapping are never mislabeled.
    pub(crate) fn native_label_for(&self, start: u64, end: u64) -> Option<(u64, &NativeMapEntry)> {
        if start >= end {
            return None;
        }
        self.native_maps
            .range(..=start)
            .next_back()
            .filter(|(_, e)| e.end > start)
            .map(|(&s, e)| (s, e))
    }

    /// Returns the start address of the first native label entry strictly after `addr`.
    pub(crate) fn native_next_map_after(&self, addr: u64) -> Option<u64> {
        self.native_maps
            .range((std::ops::Bound::Excluded(addr), std::ops::Bound::Unbounded))
            .next()
            .map(|(&s, _)| s)
    }

    /// Builds a native-execution `Mm` and corresponding [`crate::loader::Image`] from a newly
    /// spawned native helper process.
    pub(crate) fn from_native_spawn(
        spawned: &crate::native::SpawnedNative,
    ) -> (Mm, crate::loader::Image) {
        let mut mm = Mm::new();
        mm.set_native(spawned.host_pid);
        mm.code = spawned.code;
        mm.data = spawned.data;
        mm.args = spawned.args_range;
        mm.env = spawned.env_range;
        mm.auxv = spawned.auxv.clone();
        mm.native_record_map(
            crate::native::STACK_TOP - crate::native::STACK_SIZE,
            crate::native::STACK_SIZE,
            0,
            Some(b"[stack]".to_vec()),
            0,
            None,
        );
        let image = crate::loader::Image {
            entry: spawned.entry,
            sp: spawned.sp,
            main: spawned.main_range,
            interp: spawned.interp.clone(),
            doomed: false,
        };
        (mm, image)
    }

    /// Creates a forked native-execution `Mm` inheriting VMA metadata, pinned mappings, and
    /// layout metadata from `self`.
    pub(crate) fn fork_native(&self, child_host_pid: i32) -> Mm {
        let mut child = Mm::new();
        child.set_native(child_host_pid);
        child.native_maps = self.native_maps.clone();
        child.native_unmap_tombstones = self.native_unmap_tombstones.clone();
        child.native_ovl_holds = self.native_ovl_holds.clone();
        child.native_next_hold_id = self.native_next_hold_id;
        child.brk_start = self.brk_start;
        child.brk = self.brk;
        child.code = self.code;
        child.data = self.data;
        child.args = self.args;
        child.env = self.env;
        child.auxv = self.auxv.clone();
        child.exe = self.exe;
        child.exe_open = self.exe_open.clone();
        child
    }

    /// Shares read-only file mappings with other address spaces ([`FileMaps`]).
    pub fn share_files(&mut self, files: &FileMaps) {
        self.files = files.clone();
    }

    /// Sets the upper bound of the mmap area from the stack size limit `stack_limit` (the
    /// `RLIMIT_STACK` at execve): like Linux's `mmap_base`, it leaves a gap that large for the
    /// stack plus [`STACK_GUARD_GAP`], clamped between [`MIN_GAP`] and [`MAX_GAP`]. When the limit
    /// is unlimited Linux switches to bottom-up allocation (the legacy layout); here allocation
    /// stays top-down with a gap of [`MAX_GAP`].
    pub fn set_layout(&mut self, stack_limit: u64) {
        let max_gap = if self.direct_arena_eligible {
            MAX_GAP_DIRECT
        } else {
            MAX_GAP
        };
        let gap = stack_limit
            .saturating_add(STACK_GUARD_GAP)
            .clamp(MIN_GAP, max_gap);
        self.mmap_top = (self.stack_top() - gap) & !(PAGE_SIZE - 1);
    }

    /// Enables the `32 GiB` Direct Arena virtual-address layout and `memfd` region backing for
    /// this newly created address space (called during `execve` / `spawn_process`).
    pub(crate) fn enable_direct_arena_layout(&mut self) {
        self.direct_arena_eligible = true;
        self.mmap_top = (STACK_TOP_DIRECT - MIN_GAP) & !(PAGE_SIZE - 1);
    }

    #[inline]
    pub(crate) fn stack_top(&self) -> u64 {
        if self.direct_arena_eligible {
            STACK_TOP_DIRECT
        } else {
            STACK_TOP
        }
    }

    #[inline]
    pub(crate) fn et_dyn_base(&self) -> u64 {
        if self.direct_arena_eligible {
            ET_DYN_BASE_DIRECT
        } else {
            crate::loader::ET_DYN_BASE
        }
    }

    /// Creates a zeroed anonymous mapping at a fixed address (used by the loader); the range must
    /// be free.
    pub fn map_anonymous(&mut self, start: u64, len: u64, prot: u32) -> Result<(), Errno> {
        if !start.is_multiple_of(PAGE_SIZE)
            || len == 0
            || !len.is_multiple_of(PAGE_SIZE)
            || start.checked_add(len).is_none_or(|e| e > 1 << VA_BITS)
        {
            return Err(Errno::EINVAL);
        }
        if !self.is_free(start, len) {
            return Err(Errno::EEXIST);
        }
        let (region, host) = self.private_anonymous_for_mm(len, prot, prot & prot::WRITE != 0)?;
        self.insert(
            start,
            len,
            len,
            prot,
            Backing::Anonymous,
            true,
            region,
            host,
        )
    }

    /// Maps the host's vvar pages as `[vvar]` at a fixed address (used by the loader, below the
    /// vDSO; the range must be free): `len` bytes, of which the first `data` are readable host
    /// memory at `host`, the host's clock data that the host's vDSO code reads. The rest (the
    /// time-namespace page, newer kernels' random-number state) has no entries: accesses get
    /// SIGBUS ([`Mm::fault_past_eof`]), as on Linux outside a time namespace. Like Linux's special
    /// mapping it is private, cannot be made writable or executable, is shared by forked children,
    /// counts towards no resident memory and is not written to core files.
    pub fn map_vvar(&mut self, start: u64, len: u64, host: usize, data: u64) -> Result<(), Errno> {
        if !self.is_free(start, len) {
            return Err(Errno::EEXIST);
        }
        let host = NonNull::new(host as *mut u8).ok_or(Errno::EINVAL)?;
        let region = Arc::new(HostRegion {
            return_to: None,
            base: host,
            len: data as usize,
            anonymous: None,
            used_start: AtomicUsize::new(0),
            used_end: AtomicUsize::new(0),
            io_write_pins: AtomicU32::new(0),
            memfd_written: AtomicBool::new(false),
            reserved: false,
            foreign: true,
            gpu: None,
            arena_backing: None,
        });
        self.insert(
            start,
            len,
            data,
            prot::READ,
            Backing::Shared,
            false,
            region,
            host,
        )?;
        self.vmas.get_mut(&start).unwrap().may_exec = false;
        Ok(())
    }

    /// Replaces the entries of the vDSO's clock functions with svc stubs, so they enter the kernel
    /// layer, which applies the time namespace's offsets (a process using this address space
    /// entered a time namespace with offsets; Linux's vDSO reads them from a namespace page
    /// instead). The built image's functions already are stubs. Not undone: the stubs are right in
    /// any time namespace, only slower.
    pub fn vdso_syscalls(&mut self) -> Result<(), Errno> {
        if self.vdso_svc || self.vdso == 0 {
            return Ok(());
        }
        for (offset, nr) in crate::vdso::clocks() {
            self.write_kernel(self.vdso + offset, &crate::vdso::svc_bytes(nr))?;
        }
        let len = (crate::vdso::image().len() as u64).next_multiple_of(PAGE_SIZE);
        self.invalidate_code(self.vdso, len);
        self.vdso_svc = true;
        Ok(())
    }

    /// The image the vDSO's pages come back as after being discarded: the one mapped at execve,
    /// with svc stubs once [`Mm::vdso_syscalls`] put them in.
    fn vdso_image(&self) -> &'static [u8] {
        if self.vdso_svc {
            crate::vdso::svc_image()
        } else {
            crate::vdso::image()
        }
    }

    /// Sets the initial program break (used by the loader).
    pub fn set_brk(&mut self, start: u64) {
        self.brk_start = start;
        self.brk = start;
    }

    /// Where the heap starts (Linux's `start_brk`).
    pub fn brk_start(&self) -> u64 {
        self.brk_start
    }

    /// The current program break.
    pub fn brk_current(&self) -> u64 {
        self.brk
    }

    /// The initial stack pointer (Linux's `start_stack`).
    pub fn start_stack(&self) -> u64 {
        self.start_stack
    }

    /// Maps the main thread's initial stack `[STACK_TOP - len, STACK_TOP)` (used by the loader):
    /// readable and writable, growing downwards. Host memory is reserved below it up to `reserve`
    /// bytes in all (taking no memory until touched), and while the stack grows within that range
    /// the same VMA is only lengthened in place.
    pub fn map_stack(&mut self, len: u64, reserve: u64) -> Result<(), Errno> {
        let start = self.stack_top() - len;
        if !self.is_free(start, len) {
            return Err(Errno::EEXIST);
        }
        let (region, base) = self.new_anonymous_reserved_for_mm(reserve.max(len))?;
        // SAFETY: this host memory is at least len bytes
        let host = unsafe { NonNull::new_unchecked(base.as_ptr().add(region.len - len as usize)) };
        let rw = prot::READ | prot::WRITE;
        let mut v = self.new_vma(start, len, len, rw, Backing::Anonymous, true, region, host);
        v.growsdown = true;
        self.insert_vma(start, v)?;
        self.stack_low = start;
        Ok(())
    }

    /// Records the initial stack pointer (used by the loader).
    pub fn set_start_stack(&mut self, sp: u64) {
        self.start_stack = sp;
    }

    /// Records the file's name and inode for file mappings starting in `[start, start + len)` (for
    /// `/proc/<pid>/maps`). As on Linux, the anonymous mapping in between (.bss) has no name.
    pub fn label(&mut self, start: u64, len: u64, name: Option<Rc<[u8]>>, ino: u64) {
        for (_, v) in self.vmas.range_mut(start..start.saturating_add(len)) {
            if v.file_id.is_some() {
                if v.fill.is_none() && v.ino != ino {
                    self.ephemeral_inos.remove(v.ino);
                    self.ephemeral_inos.add(ino);
                }
                v.name = name.clone();
                v.ino = ino;
            }
        }
    }

    pub(crate) fn keep_interp_open(&mut self, start: u64, end: u64, file: &crate::syscall::Opened) {
        let open = Rc::new(file.clone());
        for (_, v) in self.vmas.range_mut(start..end) {
            if v.file_id.is_some() {
                v.interp_open = Some(open.clone());
            }
        }
    }

    /// Records the mount through which the file mapped at `[start, start + len)` was opened
    /// (keeps the mount busy for `umount2` and reports its release when unmapped).
    pub fn set_mnt(&mut self, start: u64, len: u64, mnt: crate::vfs::MountId) {
        for (_, v) in self.vmas.range_mut(start..start.saturating_add(len)) {
            if v.file_id.is_some() || v.region.gpu.is_some() {
                v.mnt = Some(MountPin(mnt));
            }
        }
    }

    /// Attaches a writable overlay-mapping hold to writable shared VMAs in `[start, start + len)`.
    pub(crate) fn set_ovl_writable(
        &mut self,
        start: u64,
        len: u64,
        hold: Arc<crate::syscall::fast::OvlWritableMapHold>,
    ) {
        for (_, v) in self.vmas.range_mut(start..start.saturating_add(len)) {
            if v.backing == Backing::Shared && v.may_write {
                v.ovl_writable = Some(hold.clone());
            }
        }
    }

    /// Inserts the mounts of all file-backed VMAs in this address space into `out` (for `umount2`
    /// busy checks and detached-mount collection).
    pub fn mapped_mounts(&self, out: &mut std::collections::HashSet<crate::vfs::MountId>) {
        for v in self.vmas.values() {
            if let Some(m) = &v.mnt {
                out.insert(m.0);
            }
        }
    }

    /// Inserts the store inode numbers of file-backed VMAs in this address space into `out`
    /// (keeps unlinked tmpfs files charged while still mapped).
    pub fn mapped_inos(&self, out: &mut std::collections::HashSet<u64>) {
        for v in self.vmas.values() {
            if v.ino != 0 && v.fill.is_none() {
                out.insert(v.ino);
            }
        }
    }

    /// Inserts `(mount, inode)` for non-FUSE file-backed VMAs and the pinned backing open file for
    /// FUSE VMAs (both `MAP_PRIVATE` and `MAP_SHARED`), used by `sb_busy` when turning a
    /// filesystem instance read-only.
    pub fn mapped_file_inos(
        &self,
        store_out: &mut Vec<(crate::vfs::MountId, u64)>,
        fuse_out: &mut Vec<crate::fd::FileRef>,
    ) {
        for v in self.vmas.values() {
            if let Some(fill) = &v.fill {
                fuse_out.push(fill.source.clone());
            } else if let Some(m) = &v.mnt
                && v.ino != 0
            {
                store_out.push((m.0, v.ino));
            }
        }
    }

    /// Whether any non-FUSE file-backed VMA in this address space maps store inode `ino`.
    pub fn maps_ino(&self, ino: u64) -> bool {
        if ino == 0 {
            return false;
        }
        if is_ephemeral_ino(ino) {
            return self.ephemeral_inos.contains(ino);
        }
        self.vmas.values().any(|v| v.ino == ino && v.fill.is_none())
    }

    /// Visits store inode numbers of non-FUSE file-backed VMAs whose inode lies within
    /// `[min_ino, max_ino]`, stopping early as soon as `done` returns `true`.
    pub fn visit_mapped_inos(
        &self,
        min_ino: u64,
        max_ino: u64,
        mut done: impl FnMut(u64) -> bool,
    ) -> bool {
        if min_ino > max_ino {
            return false;
        }
        if is_ephemeral_ino(min_ino) && is_ephemeral_ino(max_ino) {
            return self.ephemeral_inos.visit_range(min_ino, max_ino, done);
        }
        for v in self.vmas.values() {
            if v.ino >= min_ino && v.ino <= max_ino && v.fill.is_none() && done(v.ino) {
                return true;
            }
        }
        false
    }

    /// Restores the non-lock VMA flags on a private-file remnant recreated at the old address
    /// after `mremap(MREMAP_DONTUNMAP)`.
    pub fn apply_refill_flags(&mut self, r: &Refill) {
        let mut keep_code = false;
        if let Some(v) = self.vmas.get_mut(&r.start) {
            r.flags.apply_to(v);
            v.interp_open = r.interp_open.clone();
            if r.ephemeral {
                if Self::is_ro_source(v) {
                    self.ro_changed = true;
                }
                v.disk_content = None;
                v.relro_hash.set(None);
            }
            keep_code = r.unchanged_exec.is_some_and(|u| u.matches(v, r));
        }
        if keep_code
            && let Some(pos) = self
                .code_ranges
                .iter()
                .rposition(|&range| range == (r.start, r.len))
        {
            self.code_ranges.swap_remove(pos);
        }
    }

    fn is_vdso_start(&self, start: u64) -> bool {
        self.vdso != 0 && start == self.vdso
    }

    /// Guest range `[start, end)` of the mapped vDSO, if still recorded.
    fn vdso_range(&self) -> Option<(u64, u64)> {
        (self.vdso != 0).then(|| {
            let len = (crate::vdso::image().len() as u64).next_multiple_of(PAGE_SIZE);
            (self.vdso, self.vdso + len)
        })
    }

    /// Puts it into an `Rc<RefCell<..>>` (the form `TaskState` holds) and records its own handle:
    /// when a borrower returns the last borrow, it lets the owner restore write permission through
    /// it.
    pub fn into_shared(self) -> Rc<RefCell<Mm>> {
        Rc::new_cyclic(|me| {
            let mut mm = self;
            mm.me = me.clone();
            RefCell::new(mm)
        })
    }

    /// This address space's software page table.
    pub fn mmu(&self) -> &Mmu {
        &self.mmu
    }

    // ---- Threads, shootdown and code groups ----

    /// Registers a thread that starts using this address space.
    pub fn add_user(&mut self, user: Arc<TaskSync>) {
        self.users.push(user);
    }

    /// The shootdown generation, the code generation and the code-change log ([`Mm::sync`]).
    pub fn generations(&self) -> Generations {
        Generations {
            tlb: self.generation.clone(),
            code: self.code_generation.clone(),
            log: self.code_log.clone(),
            space: self.space_generation.clone(),
        }
    }

    /// This address space's Tier 1 translations, created if missing; None when the host does not
    /// support Tier 1. Shared with other address spaces of the same program that map consistently
    /// ([`CodeGroup`]); otherwise the translations the same program (by executable inode) left in
    /// the pool are preferred, and they are checked block by block before their first run.
    pub(crate) fn code_space_with_arenas(
        &mut self,
        groups: &CodeGroups,
        disk_cache: Option<&Arc<DbtDiskCache>>,
        mut arenas: Option<&mut ArenaOwners>,
    ) -> Option<Arc<CodeSpace>> {
        if self.code_space.is_none() {
            self.disk_cache = disk_cache.cloned();
            if self.direct_arena_eligible && self.direct_arena.is_none() {
                let fits_arena = self
                    .vmas
                    .last_key_value()
                    .is_none_or(|(&s, v)| s.saturating_add(v.len) <= ARENA_SIZE);
                if fits_arena {
                    let lease = match arenas.as_deref_mut() {
                        Some(owners) => owners.acquire_or_evict(self.id),
                        None => ArenaLease::try_acquire(),
                    };
                    if let Some(lease) = lease {
                        if let Some(owners) = arenas.as_deref_mut() {
                            owners.record(lease.slot_idx(), self.id, self.me.clone());
                        }
                        self.direct_arena = Some(lease);
                        self.arena_mirror_all_vmas();
                    }
                } else {
                    self.demote_direct_arena();
                }
            }
            if let Some(arena) = &self.direct_arena {
                let arena_base = arena.base();
                if let Some(owners) = arenas.as_deref_mut() {
                    owners.touch(self.id);
                }
                // SAFETY: `ArenaPool` permanently reserves `[arena_base - 64 KiB, arena_base +
                // 32 GiB + 64 KiB)` with 64 KiB `PROT_NONE` guard bands on both ends, and
                // `demote_direct_arena()` quiesces all guest threads before releasing the lease.
                if let Some(space) = unsafe {
                    appine_engine::DbtSpace::new_with_arena(
                        self.exe.unwrap_or(0),
                        self.dbt_regs,
                        arena_base,
                    )
                } {
                    space.trust(&self.code_sources());
                    self.code_space = Some(Arc::new(CodeSpace {
                        space,
                        tag: 0,
                        private_only: false,
                        seen: Mutex::new(self.code_generation.load(Ordering::SeqCst)),
                    }));
                    self.ro_changed = true;
                    self.sync_ro_sources();
                    return self.code_space.clone();
                }
                // `DbtSpace::new_with_arena` failed: release the 32 GiB slot and remove our
                // `ArenaOwners` entry before falling back to soft-MMU so the slot is not leaked.
                if let Some(owners) = arenas {
                    owners.remove(self.id);
                }
                self.demote_direct_arena();
            }
            let space = match self.join_group(groups) {
                Some(space) => space,
                None => {
                    let space = appine_engine::DbtSpace::new(self.exe.unwrap_or(0), self.dbt_regs)?;
                    // With translations a previous user left in the pool, blocks in program files
                    // of the same version need no further check
                    space.trust(&self.code_sources());
                    self.found_group(groups, &space);
                    let writable_relro: Vec<(u64, u64)> = space
                        .relro_spans()
                        .into_iter()
                        .filter(|&(s, e)| self.has_writable_private_file_overlap(s, e))
                        .collect();
                    if !writable_relro.is_empty() {
                        if self.code_tag == 0
                            && let Some(priv_tag) = space.new_tag()
                        {
                            self.code_tag = priv_tag;
                        }
                        if self.code_tag != 0 {
                            self.deferred_relro_spans = writable_relro;
                        }
                    }
                    space
                }
            };
            let private_only = !self.deferred_relro_spans.is_empty() && self.code_tag != 0;
            self.code_space = Some(Arc::new(CodeSpace {
                space,
                tag: self.code_tag,
                private_only,
                seen: Mutex::new(self.code_generation.load(Ordering::SeqCst)),
            }));
            self.memops_dirty = true;
            self.sync_memops();
            self.ro_changed = true;
            self.sync_ro_sources();
            if self.disk_cache.is_some() {
                self.record_disk_sources(!self.code_space.as_ref()?.space.has_blocks());
            }
        }
        self.code_space.clone()
    }

    // ---- Direct Arena lifecycle and VMA mirroring ----

    #[inline]
    pub(crate) fn direct_arena_base(&self) -> u64 {
        self.direct_arena.as_ref().map_or(0, |a| a.base())
    }

    #[inline]
    pub(crate) fn any_user_in_guest(&self) -> bool {
        self.users.iter().any(|u| u.in_guest.load(Ordering::SeqCst))
    }

    /// Cleanly demotes this address space off its Direct Arena back to soft-MMU (quiescing any
    /// running threads before resetting the arena slot to `PROT_NONE`), and restores the standard
    /// 47-bit `mmap_top` so future unhinted and canonical mappings can place above `32 GiB`.
    pub(crate) fn demote_direct_arena(&mut self) {
        if self.direct_arena.is_some() {
            self.space_generation.fetch_add(1, Ordering::SeqCst);
            self.quiesce_except(None);
            let _ = self.direct_arena.take();
            self.code_space = None;
            self.dirty = true;
        }
        if self.direct_arena_eligible {
            self.direct_arena_eligible = false;
            self.mmap_top = DEFAULT_MMAP_TOP;
        }
    }

    /// Demotes off the Direct Arena when `end` exceeds [`ARENA_SIZE`]. Returns `true` if demoted.
    fn demote_if_above_arena(&mut self, end: u64) -> bool {
        if end > ARENA_SIZE && (self.direct_arena.is_some() || self.direct_arena_eligible) {
            self.demote_direct_arena();
            true
        } else {
            false
        }
    }

    /// Fast path for `munmap`: parks a single exclusively owned small slab-backed private
    /// anonymous VMA in the Direct Arena as `PROT_NONE` (zeroed resident pages) so hot
    /// `mmap`/`munmap` churn avoids `mmap(MAP_FIXED)` and `fallocate(FALLOC_FL_PUNCH_HOLE)` on
    /// immediate reuse. Returns `true` if the VMA was completely handled.
    fn try_retain_munmap_slab(
        &mut self,
        addr: u64,
        end: u64,
        doomed: &[(u64, u64)],
        unmap_ranges: &[(u64, u64)],
    ) -> bool {
        let ([(s, vlen)], [range]) = (doomed, unmap_ranges) else {
            return false;
        };
        let (s, vlen) = (*s, *vlen);
        if *range != (s, s + vlen) || vlen > RETAINED_MAX_ENTRY_LEN {
            return false;
        }
        let Some(arena) = &self.direct_arena else {
            return false;
        };
        let can_retain = {
            let v = &self.vmas[&s];
            v.backing == Backing::Anonymous
                && !v.reserved()
                && !v.foreign()
                && !v.droppable
                && !v.growsdown
                && !v.cow
                && (v.prot & prot::EXEC == 0)
                && !Self::is_ro_source(v)
                && self.deferred_relro_spans.is_empty()
                && v.ino == 0
                && v.region.is_slab_memfd()
                && v.host == v.region.base
                && v.region.len == vlen as usize
                && Arc::strong_count(&v.region) == 1
                && !v.region.has_io_write_pins()
                && arena.is_exact_mirrored(s, vlen)
        };
        if !can_retain {
            return false;
        }
        if self.mmu.next_present(s, s + vlen) < s + vlen {
            self.mmu.unmap(s, vlen).expect("pre-demoted munmap range");
            self.shootdown();
        } else {
            self.mmu.invalidate_page_watches(s..s + vlen);
        }
        let vma = self.take_vma(s);
        if let Some((fd, fd_off)) = vma.region.memfd_backing_at(vma.host) {
            let host = vma.host;
            let region = vma.region;
            // SAFETY: soft-MMU PTEs are unmapped + shot down and Arc::strong_count == 1.
            let res = unsafe {
                self.direct_arena
                    .as_ref()
                    .unwrap()
                    .retain_slab(s, vlen, host, fd, fd_off, region)
            };
            if let Err(owner) = res {
                self.arena_unmirror(s, vlen);
                drop(owner);
            }
        } else {
            self.arena_unmirror(s, vlen);
        }
        if let Some((vdso, vdso_end)) = self.vdso_range()
            && addr < vdso_end
            && vdso < end
        {
            self.vdso = 0;
        }
        true
    }

    fn arena_evict_retained(&mut self, gva: u64, len: u64) {
        if let Some(arena) = &self.direct_arena
            && !arena.evict_retained_range(gva, len)
        {
            self.demote_direct_arena();
        }
    }

    fn arena_unmirror(&mut self, gva: u64, len: u64) {
        if let Some(arena) = &self.direct_arena
            && !arena.unmirror(gva, len)
        {
            self.demote_direct_arena();
        }
    }

    fn arena_protect(&mut self, gva: u64, len: u64, guest_prot: u32) {
        if let Some(arena) = &self.direct_arena
            && !arena.protect(gva, len, guest_prot)
        {
            self.demote_direct_arena();
        }
    }

    /// Resolves the backing `(raw_fd, fd_offset_at_lo, shared)` for mirroring `[lo, hi)` of VMA
    /// `(s, v)` with `guest_prot`. Returns `None` if this VMA cannot be coherently mirrored.
    fn arena_vma_fd(v: &Vma, s: u64, lo: u64, guest_prot: u32) -> Option<(i32, u64, bool)> {
        use std::os::fd::AsRawFd;
        if v.reserved()
            || v.foreign()
            || v.region.gpu.is_some()
            || v.fill.is_some()
            || v.tmpfs().is_some()
        {
            return None;
        }
        if let Some(backing) = &v.region.arena_backing {
            let region_delta =
                (v.host.as_ptr() as usize).checked_sub(v.region.base.as_ptr() as usize)? as u64;
            let fd_off = backing.base_offset + region_delta + (lo - s);
            return Some((backing.fd.as_raw_fd(), fd_off, backing.shared));
        }
        if v.backing == Backing::Shared {
            let (fd, file_off) = v.file.as_ref()?;
            return Some((fd.as_raw_fd(), file_off + (lo - s), true));
        }
        if v.backing == Backing::PrivateFile && !v.written.get() && (guest_prot & prot::WRITE == 0)
        {
            let (fd, file_off) = v.file.as_ref()?;
            return Some((fd.as_raw_fd(), file_off + (lo - s), false));
        }
        None
    }

    /// Splits `[lo, hi)` of an anonymous VMA around CoW lent/borrowed ranges into
    /// [`ArenaCowInterval`] entries: non-CoW runs receive `Some(full_prot)`, lent-only runs
    /// receive `(ro_prot != 0).then_some(ro_prot)`, and borrowed runs receive `None` (with
    /// `borrowed = true`) so they stay unmirrored. Returns `None` when `[lo, hi)` has no CoW
    /// overlap.
    fn arena_cow_intervals(
        &self,
        lo: u64,
        hi: u64,
        full_prot: u32,
        ro_prot: u32,
    ) -> Option<Vec<ArenaCowInterval>> {
        let cow = self.cow.borrow();
        let cow_ranges = cow.cow_ranges(lo, hi);
        if cow_ranges.is_empty() {
            return None;
        }
        let mut ops = Vec::new();
        for (start, len) in Self::non_cow_runs(lo, hi, cow_ranges.iter().copied()) {
            ops.push(ArenaCowInterval {
                start,
                len,
                prot: Some(full_prot),
                borrowed: false,
            });
        }
        let ro = (ro_prot != 0).then_some(ro_prot);
        for (cow_s, cow_len) in cow_ranges {
            let cow_end = cow_s + cow_len;
            let mut at = cow_s;
            for (b_gva, b_len, _, _) in cow.borrowed_in(cow_s, cow_end) {
                if at < b_gva {
                    ops.push(ArenaCowInterval {
                        start: at,
                        len: b_gva - at,
                        prot: ro,
                        borrowed: false,
                    });
                }
                ops.push(ArenaCowInterval {
                    start: b_gva,
                    len: b_len,
                    prot: None,
                    borrowed: true,
                });
                at = b_gva + b_len;
            }
            if at < cow_end {
                ops.push(ArenaCowInterval {
                    start: at,
                    len: cow_end - at,
                    prot: ro,
                    borrowed: false,
                });
            }
        }
        Some(ops)
    }

    /// Mirrors `[lo, hi)` of VMA `(s, v)` into the Direct Arena with `guest_prot`, respecting
    /// past-EOF bounds and anonymous CoW lent/borrowed pages.
    fn arena_mirror_vma_range(&self, s: u64, v: &Vma, lo: u64, hi: u64, guest_prot: u32) -> bool {
        let Some(arena) = &self.direct_arena else {
            return false;
        };
        let end = s + v.contents_len().min(v.len);
        let lo = lo.max(s);
        let hi = hi.min(end).min(ARENA_SIZE);
        if lo >= hi {
            return false;
        }
        if mmu_prot(guest_prot) == 0 {
            return arena.unmirror(lo, hi - lo);
        }
        let Some((fd, base_fd_off, shared)) = Self::arena_vma_fd(v, s, lo, guest_prot) else {
            return false;
        };
        if v.backing == Backing::Anonymous
            && let Some(ops) = self.arena_cow_intervals(lo, hi, guest_prot, Self::read_only(v))
        {
            let mut ok = true;
            for op in ops {
                let step_ok = match op.prot {
                    Some(p) => arena.mirror_fd(
                        op.start,
                        op.len,
                        fd,
                        base_fd_off + (op.start - lo),
                        p,
                        shared,
                    ),
                    None => arena.unmirror(op.start, op.len) && !op.borrowed,
                };
                ok &= step_ok;
            }
            return ok;
        }
        arena.mirror_fd(lo, hi - lo, fd, base_fd_off, guest_prot, shared)
    }

    fn arena_mirror_present_range(
        &self,
        s: u64,
        v: &Vma,
        lo: u64,
        hi: u64,
        guest_prot: u32,
    ) -> bool {
        let Some(arena) = &self.direct_arena else {
            return false;
        };
        let end = s + v.contents_len().min(v.len);
        let lo = lo.max(s);
        let hi = hi.min(end).min(ARENA_SIZE);
        if lo >= hi {
            return false;
        }
        let want = mmu_prot(guest_prot);
        if want == 0 {
            return arena.unmirror(lo, hi - lo);
        }
        let want_write = want & prot::WRITE != 0;
        let ro_prot = want & !prot::WRITE;
        if Self::arena_vma_fd(v, s, lo, want).is_none()
            && (ro_prot == 0 || Self::arena_vma_fd(v, s, lo, ro_prot).is_none())
        {
            return false;
        }
        let page_prot = |addr: u64| -> u32 {
            if want_write && self.mmu.translate(addr, prot::WRITE).is_some() {
                want
            } else if ro_prot != 0 && self.mmu.translate(addr, prot::READ).is_some() {
                ro_prot
            } else {
                0
            }
        };
        let mut ok = false;
        let mut cur = lo;
        while cur < hi {
            let p = self.mmu.next_present(cur, hi);
            if p >= hi {
                break;
            }
            let run_prot = page_prot(p);
            if run_prot == 0 {
                cur = p + PAGE_SIZE;
                continue;
            }
            let mut run_end = p + PAGE_SIZE;
            while run_end < hi && page_prot(run_end) == run_prot {
                run_end += PAGE_SIZE;
            }
            ok |= self.arena_mirror_vma_range(s, v, p, run_end, run_prot);
            cur = run_end;
        }
        ok
    }

    fn arena_protect_vma(&mut self, s: u64, eff: u32) {
        if self.direct_arena.is_none() {
            return;
        }
        let Some(v) = self.vmas.get(&s) else {
            return;
        };
        let eff = mmu_prot(eff);
        let len = v.len;
        if eff == 0 || Self::arena_vma_fd(v, s, s, eff).is_none() {
            self.arena_unmirror(s, len);
            return;
        }
        if v.backing == Backing::Anonymous
            && eff & prot::WRITE != 0
            && let Some(ops) = self.arena_cow_intervals(s, s + len, eff, eff & !prot::WRITE)
        {
            for op in ops {
                match op.prot {
                    Some(p) => self.arena_protect(op.start, op.len, p),
                    None => self.arena_unmirror(op.start, op.len),
                }
            }
            return;
        }
        self.arena_protect(s, len, eff);
    }

    fn arena_mirror_all_vmas(&self) {
        if self.direct_arena.is_none() {
            return;
        }
        for (&s, v) in &self.vmas {
            let p = v.prefill_prot();
            let end = s + v.contents_len().min(v.len);
            if p != 0 && s < end {
                self.arena_mirror_present_range(s, v, s, end, p);
            }
        }
    }

    pub(crate) fn ensure_arena_mirrored(&self, addr: u64, need: u32) -> ArenaMirrorOutcome {
        let Some(arena) = &self.direct_arena else {
            return ArenaMirrorOutcome::NotArena;
        };
        let page = addr & !(PAGE_SIZE - 1);
        if page >= ARENA_SIZE {
            return ArenaMirrorOutcome::Unmirrorable;
        }
        if arena.is_mirrored_with_prot(page, PAGE_SIZE, need)
            && self.mmu.translate(page, need).is_some()
        {
            return ArenaMirrorOutcome::Mirrored;
        }
        let Some((&s, v)) = self.vmas.range(..=page).next_back() else {
            return ArenaMirrorOutcome::Unmirrorable;
        };
        let end = s + v.contents_len().min(v.len);
        let p = mmu_prot(v.prot);
        if page >= end || p == 0 || p & need != need {
            return ArenaMirrorOutcome::Unmirrorable;
        }
        if self.mmu.next_present(page, page + PAGE_SIZE) != page {
            return ArenaMirrorOutcome::Unmirrorable;
        }
        if v.backing == Backing::Anonymous {
            if need & prot::WRITE != 0 && !v.written.get() && self.prepare_anon_write(s, v).is_err()
            {
                return ArenaMirrorOutcome::Unmirrorable;
            }
            let cow = self.cow.borrow();
            if cow.borrowed_at(page).is_some() {
                return ArenaMirrorOutcome::Unmirrorable;
            }
            if cow.contains_lent(page) {
                if need & prot::WRITE != 0 {
                    return ArenaMirrorOutcome::Unmirrorable;
                }
                let ro = Self::read_only(v);
                return if self.arena_mirror_present_range(s, v, page, page + PAGE_SIZE, ro)
                    && arena.is_mirrored_with_prot(page, PAGE_SIZE, need)
                {
                    ArenaMirrorOutcome::Mirrored
                } else {
                    ArenaMirrorOutcome::Unmirrorable
                };
            }
        } else if v.is_memfd_private_file()
            && v.pages.is_none()
            && need & prot::WRITE != 0
            && self.prepare_memfd_private_write(s, v, page).is_err()
        {
            return ArenaMirrorOutcome::Unmirrorable;
        }
        if self.mmu.translate(page, need).is_none() {
            return ArenaMirrorOutcome::Unmirrorable;
        }
        let effective = if (v.backing == Backing::Anonymous && !v.written.get())
            || v.tracks_memfd_private_write()
            || (v.pages.is_some() && need & prot::WRITE == 0)
        {
            p & !prot::WRITE
        } else {
            p
        };
        if effective & need != need {
            return ArenaMirrorOutcome::Unmirrorable;
        }
        let span = if v.file_id.is_some() && v.fill.is_none() && v.prot & prot::WRITE == 0 {
            FILE_FAULT_SPAN
        } else {
            LEAF_SPAN
        };
        let lo = (page & !(span - 1)).max(s);
        let hi = ((page | (span - 1)) + 1).min(end).min(ARENA_SIZE);
        if self.arena_mirror_present_range(s, v, lo, hi, effective)
            && arena.is_mirrored_with_prot(page, PAGE_SIZE, need)
        {
            ArenaMirrorOutcome::Mirrored
        } else {
            ArenaMirrorOutcome::Unmirrorable
        }
    }

    /// Joins a consistently mapped group of the same program and returns its translations.
    fn join_group(&mut self, groups: &CodeGroups) -> Option<Arc<appine_engine::DbtSpace>> {
        self.deferred_relro_spans.clear();
        let key = self.exe.filter(|_| !self.unshareable)?;
        let (layout, private) = self.exec_split();
        let candidates: Vec<_> = groups
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|g| g.key == key && !g.closed.get())
            .collect();
        for group in candidates {
            let Some(tag) = group.admit_new(&layout, &private) else {
                continue;
            };
            let writable_relro = self.writable_group_relro_spans(&group);
            if !writable_relro.is_empty() {
                // This process is still relocating a GNU_RELRO segment (e.g. `ld-musl` before
                // `mprotect(PROT_READ)`). Join the shared CodeGroup immediately with
                // `private_only = true` so we allocate zero extra code caches, never run shared
                // RELRO-folded blocks against our writable GOT, and never evict the group's
                // prewarmed RELRO blocks during child execve.
                self.deferred_relro_spans = writable_relro;
            }
            group.members.set(group.members.get() + 1);
            // There was only one member: the translations it took from the pool may still hold
            // blocks valid only for it (left by the previous user)
            if !group.shared.replace(true) {
                group.space.retire_outside(&group.ranges.borrow());
            }
            let space = group.space.clone();
            self.code_group = Some(group);
            self.code_tag = tag;
            return Some(space);
        }
        None
    }

    /// Executable mappings whose contents are determined by the file and version
    /// ([`appine_engine::DbtSource`]): private file mappings never written that have a trusted
    /// version ([`content::version`]). They are recorded before the translations go back to the
    /// pool, and when the next user's mapping at the same place is the same piece of the same
    /// version of the file, the blocks in it need no block-by-block check (which reads every
    /// page of the program's and the dynamic linker's code segments, every time the shell spawns
    /// a process).
    fn code_sources(&self) -> Vec<appine_engine::DbtSource> {
        self.vmas
            .iter()
            .filter(|(_, v)| {
                v.prot & prot::EXEC != 0 && v.backing == Backing::PrivateFile && !v.written.get()
            })
            .filter_map(|(&start, v)| {
                let ((dev, ino, offset), (ctime, size)) = (v.file_id?, v.content?);
                Some(appine_engine::DbtSource {
                    start,
                    len: v.len,
                    id: [dev, ino, offset, ctime, size],
                })
            })
            .take(appine_engine::DbtSpace::SOURCES)
            .collect()
    }

    fn persist_after_unlock(
        &self,
        space: &Arc<appine_engine::DbtSpace>,
        final_sources: impl Iterator<Item = DiskSource>,
    ) {
        if let Some(cache) = &self.disk_cache
            && cache.enqueue_persist(space, self.dbt_regs, final_sources)
            && !with_deferred(|u| u.disk_cache = Some(cache.clone()))
        {
            cache.flush_pending();
        }
    }

    /// Snapshots this live address space's `DbtSpace` (as a `Weak` reference so it is never
    /// pinned) and eligible disk sources for off-BKL quiescent or pre-trim `.dbt` persistence.
    pub(crate) fn live_disk_persist_snapshot(&self) -> Option<crate::dbt_cache::LiveSpaceSnapshot> {
        let _ = self.disk_cache.as_ref()?;
        if let Some(group) = &self.code_group {
            let sources: Vec<DiskSource> = group.disk_sources.borrow().iter().copied().collect();
            if sources.is_empty() {
                return None;
            }
            Some(crate::dbt_cache::LiveSpaceSnapshot {
                space: Arc::downgrade(&group.space),
                regs: self.dbt_regs,
                sources,
            })
        } else if let Some(cs) = &self.code_space {
            let sources: Vec<DiskSource> = self.disk_code_sources().collect();
            if sources.is_empty() {
                return None;
            }
            Some(crate::dbt_cache::LiveSpaceSnapshot {
                space: Arc::downgrade(&cs.space),
                regs: self.dbt_regs,
                sources,
            })
        } else {
            None
        }
    }

    fn disk_source(start: u64, v: &Vma) -> Option<DiskSource> {
        if v.prot & (prot::WRITE | prot::EXEC) != prot::EXEC
            || v.backing != Backing::PrivateFile
            || v.written.get()
        {
            return None;
        }
        Some(DiskSource::new(start, v.len, v.file_id?, v.disk_content?))
    }

    fn immutable_disk_source(start: u64, v: &Vma) -> Option<DiskSource> {
        v.content?;
        Self::disk_source(start, v)
    }

    fn disk_code_sources(&self) -> impl Iterator<Item = DiskSource> + '_ {
        CoalesceDiskSources::new(
            self.vmas
                .iter()
                .filter_map(|(&start, v)| Self::disk_source(start, v)),
        )
    }

    fn immutable_disk_sources(&self) -> impl Iterator<Item = DiskSource> + '_ {
        CoalesceDiskSources::new(
            self.vmas
                .iter()
                .filter_map(|(&start, v)| Self::immutable_disk_source(start, v)),
        )
    }

    fn disk_source_covers(&self, src: &DiskSource) -> bool {
        let start = src.dbt_source.start;
        let Some(end) = start.checked_add(src.dbt_source.len) else {
            return false;
        };
        if start >= end {
            return false;
        }
        let Some((&first_start, _)) = self.vmas.range(..=start).next_back() else {
            return false;
        };
        let mut cur = start;
        for (&v_start, v) in self.vmas.range(first_start..end) {
            if v_start > cur {
                return false;
            }
            let Some(piece) = Self::disk_source(v_start, v) else {
                return false;
            };
            if !piece.same_file(src) {
                return false;
            }
            let piece_end = v_start.saturating_add(v.len);
            if piece_end <= cur {
                return false;
            }
            cur = piece_end;
            if cur >= end {
                return true;
            }
        }
        false
    }

    fn has_writable_exec_file_overlap(&self, src: &DiskSource) -> bool {
        let start = src.dbt_source.start;
        let end = start.saturating_add(src.dbt_source.len);
        let first = self
            .vmas
            .range(..=start)
            .next_back()
            .filter(|&(&s, v)| s.saturating_add(v.len) > start)
            .map_or(start, |(&s, _)| s);
        self.vmas
            .range(first..end)
            .any(|(&s, v)| v.is_rwx_private_file() && s < end && s.saturating_add(v.len) > start)
    }

    fn record_disk_sources(&mut self, load: bool) {
        let (Some(cs), Some(cache)) = (&self.code_space, &self.disk_cache) else {
            return;
        };
        if let Some(group) = &self.code_group {
            let has_rwx_file = self.vmas.values().any(Vma::is_rwx_private_file);
            let ranges = group.ranges.borrow();
            let max_end = group.ranges_max_end.borrow();
            let covers = |src: &DiskSource| {
                CodeGroup::ranges_cover_indexed(&ranges, &max_end, &src.group_source())
            };
            // Multi-member groups skip pruning and earlier members already registered their sources
            // in `cache`; return before allocating `live` when every group-covered mapping is
            // already registered and no member mapping is writable+executable over a registered
            // source.
            if group.members.get() > 1 && !has_rwx_file {
                let registered = group.disk_sources.borrow();
                if self
                    .disk_code_sources()
                    .filter(&covers)
                    .all(|src| registered.contains(&src))
                {
                    return;
                }
            }
            // Only sources covered by `group.ranges` can share tag-0 disk templates; demoted or
            // private mappings run under member-private tags and must not trigger disk loads.
            let live: Vec<DiskSource> = self.disk_code_sources().filter(&covers).collect();
            // Group ranges grow monotonically per file, while dynamic linkers map a library's full
            // ELF span PROT_EXEC first and then shrink it to `.text` when carving `.data`. Replace
            // any superseded wider pre-carve span so persistence tracks only the final segments.
            group.record_disk_sources_covered(&live);
            let registered = group.disk_sources.borrow();
            let prune = group.members.get() <= 1;
            if prune {
                let imm: Vec<appine_engine::DbtSource> = self
                    .immutable_disk_sources()
                    .filter(&covers)
                    .map(|src| src.dbt_source)
                    .collect();
                cs.space.set_immutable_sources(&imm);
                group.imm_published.set(None);
            } else {
                let ds_gen = group.disk_sources_gen.get();
                if has_rwx_file || group.imm_published.get() != Some(ds_gen) {
                    // Every non-vDSO range in `group.ranges` already required trusted `v.content`.
                    let imm: Vec<appine_engine::DbtSource> = if !has_rwx_file {
                        registered.iter().map(|src| src.dbt_source).collect()
                    } else {
                        registered
                            .iter()
                            .filter(|src| !self.has_writable_exec_file_overlap(src))
                            .map(|src| src.dbt_source)
                            .collect()
                    };
                    cs.space.set_immutable_sources(&imm);
                    group.imm_published.set((!has_rwx_file).then_some(ds_gen));
                }
            }
            let new = cache.record_sources(&cs.space, &live, Some(&registered), prune, load);
            self.pending_disk_loads.extend(new);
        } else {
            let live: Vec<DiskSource> = self.disk_code_sources().collect();
            let imm: Vec<appine_engine::DbtSource> = self
                .immutable_disk_sources()
                .map(|src| src.dbt_source)
                .collect();
            cs.space.set_immutable_sources(&imm);
            let new = cache.record_sources(&cs.space, &live, None, true, load);
            self.pending_disk_loads.extend(new);
        }
    }

    pub(crate) fn take_disk_loads(&mut self) -> Option<DiskLoads> {
        if self.pending_disk_loads.is_empty() {
            return None;
        }
        Some(DiskLoads {
            space: self.code_space.clone()?,
            regs: self.dbt_regs,
            cache: self.disk_cache.clone()?,
            sources: std::mem::take(&mut self.pending_disk_loads),
        })
    }

    /// Recheck both identities after unlocked file I/O, before reading any guest memory.
    pub(crate) fn accepts_disk_load(&self, space: &Arc<CodeSpace>, src: DiskSource) -> bool {
        self.code_space
            .as_ref()
            .is_some_and(|cs| Arc::ptr_eq(cs, space))
            && self
                .code_group
                .as_ref()
                .is_none_or(|g| g.covers(&src.group_source()))
            && self.disk_source_covers(&src)
    }

    #[cfg(test)]
    pub(crate) fn trust_vma_for_test(&mut self, addr: u64) {
        if let Some(v) = self.vmas.get_mut(&addr)
            && let Some((ctime, _, size)) = v.disk_content
        {
            v.content = Some((ctime, size));
        }
    }

    /// Just created its own translations: opens a group for other address spaces of the same
    /// program to join.
    fn found_group(&mut self, groups: &CodeGroups, space: &Arc<appine_engine::DbtSpace>) {
        let Some(key) = self.exe.filter(|_| !self.unshareable) else {
            return;
        };
        // A recently modified image cannot share tag-zero translations across address spaces.
        // Give it a private instance so its verified disk templates can still be used on this boot.
        if self.disk_cache.is_some()
            && self.vmas.values().any(|v| {
                v.prot & prot::EXEC != 0 && v.disk_content.is_some() && v.content.is_none()
            })
        {
            return;
        }
        let (mut layout, private) = self.exec_split();
        let mut groups = groups.borrow_mut();
        groups.retain(|g| g.strong_count() > 0);
        let open_for_key = groups
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|g| g.key == key && !g.closed.get())
            .count();
        if open_for_key >= CodeGroup::MAX_GROUPS_PER_KEY {
            return;
        }
        let Some(tag) = (layout.len() <= CodeGroup::MAX_RANGES)
            .then(|| space.new_tag())
            .flatten()
        else {
            self.unshareable = true;
            return;
        };
        let mut ranges_max_end = Vec::with_capacity(layout.len());
        CodeGroup::rebuild_ranges_index(&mut layout, &mut ranges_max_end);
        space.share(&layout);
        let group = Rc::new(CodeGroup {
            key,
            space: space.clone(),
            members: Cell::new(1),
            ranges: RefCell::new(layout),
            ranges_max_end: RefCell::new(ranges_max_end),
            demoted: RefCell::new(Vec::new()),
            disk_sources: RefCell::default(),
            disk_sources_gen: Cell::new(0),
            imm_published: Cell::new(None),
            claims: RefCell::new(private.iter().map(|&(s, e)| (tag, s, e)).collect()),
            memops: RefCell::new(Vec::new()),
            ro_ranges: RefCell::new(Vec::new()),
            ro_demoted: RefCell::new(Vec::new()),
            closed: Cell::new(false),
            shared: Cell::new(false),
        });
        groups.push(Rc::downgrade(&group));
        self.code_group = Some(group);
        self.code_tag = tag;
    }

    /// The guest modified the code in `[start, start + len)` (`ic ivau`); the translations there
    /// are invalidated at the next [`Mm::sync`].
    pub fn invalidate_code(&mut self, start: u64, len: u64) {
        self.code_ranges.push((start, len));
    }

    /// Drops any recorded memop entry whose PC falls in an invalidated range or no longer lies in
    /// an unmodified read-only executable mapping.
    pub(crate) fn prune_memops(&mut self, invalidated: &[(u64, u64)]) {
        let before = self.memops.len();
        self.memops.retain(|m| {
            let hit = invalidated
                .iter()
                .any(|&(s, len)| m.pc >= s && m.pc - s < len);
            if hit {
                return false;
            }
            let Some((&s, v)) = self.vmas.range(..=m.pc).next_back() else {
                return false;
            };
            m.pc < s + v.len
                && (v.prot & prot::EXEC) != 0
                && (v.prot & prot::WRITE) == 0
                && v.backing != Backing::Shared
                && !v.written.get()
        });
        if self.memops.len() != before {
            self.memops_dirty = true;
        }
    }

    /// Publishes discovered memop entry PCs to the active `DbtSpace`. In a `CodeGroup`, only PCs
    /// inside the group's admitted shared ranges are merged so one member's private mappings cannot
    /// affect another member.
    fn sync_memops(&mut self) {
        if !std::mem::take(&mut self.memops_dirty) {
            return;
        }
        if let Some(group) = &self.code_group {
            let ranges = group.ranges.borrow();
            let mut gops = group.memops.borrow_mut();
            let before = gops.len();
            for &m in &self.memops {
                let in_group = ranges
                    .iter()
                    .any(|r| m.pc >= r.start && m.pc - r.start < r.len);
                if in_group && !gops.iter().any(|existing| existing.pc == m.pc) {
                    gops.push(m);
                }
            }
            if gops.len() != before {
                group.space.set_memops(&gops);
            }
        } else if let Some(cs) = &self.code_space {
            cs.space.set_memops(&self.memops);
        }
    }

    /// Minimum and maximum sizes of a relocated read-only `PrivateFile` VMA (`GNU_RELRO`) eligible
    /// for content-hashed constant folding. The 256 KiB floor skips tiny `.so` RELRO segments and
    /// small runtime `mprotect(PROT_READ)` `.data` regions (e.g. PartitionAlloc's 64 KiB guards
    /// containing per-process pointers), while covering main GUI/browser binaries (Chromium's
    /// 11.2 MiB `LOAD 2`, Firefox's `libxul.so`).
    const RELRO_MIN_BYTES: u64 = if cfg!(test) { PAGE_SIZE } else { 256 << 10 };
    const RELRO_MAX_BYTES: u64 = 32 << 20;

    /// Fast 4-lane XXH64 digest used to fingerprint relocated `GNU_RELRO` segments once per
    /// `mprotect(PROT_READ)`.
    fn hash_relro_bytes(bytes: &[u8]) -> u64 {
        const P1: u64 = 0x9e3779b185ebca87;
        const P2: u64 = 0xc2b2ae3d27d4eb4f;
        const P3: u64 = 0x165667b19e3779f9;
        const P4: u64 = 0x85ebca77c2b2ae63;
        const P5: u64 = 0x27d4eb2f165667c5;

        #[inline(always)]
        fn round(acc: u64, input: u64) -> u64 {
            acc.wrapping_add(input.wrapping_mul(P2))
                .rotate_left(31)
                .wrapping_mul(P1)
        }
        #[inline(always)]
        fn merge_round(acc: u64, val: u64) -> u64 {
            (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4)
        }

        let len = bytes.len();
        let mut i = 0usize;
        let mut h = if len >= 32 {
            let mut v1 = P1.wrapping_add(P2);
            let mut v2 = P2;
            let mut v3 = 0u64;
            let mut v4 = 0u64.wrapping_sub(P1);
            while i + 32 <= len {
                v1 = round(v1, u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap()));
                v2 = round(
                    v2,
                    u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap()),
                );
                v3 = round(
                    v3,
                    u64::from_le_bytes(bytes[i + 16..i + 24].try_into().unwrap()),
                );
                v4 = round(
                    v4,
                    u64::from_le_bytes(bytes[i + 24..i + 32].try_into().unwrap()),
                );
                i += 32;
            }
            let mut acc = v1
                .rotate_left(1)
                .wrapping_add(v2.rotate_left(7))
                .wrapping_add(v3.rotate_left(12))
                .wrapping_add(v4.rotate_left(18));
            acc = merge_round(acc, v1);
            acc = merge_round(acc, v2);
            acc = merge_round(acc, v3);
            merge_round(acc, v4)
        } else {
            P5
        };
        h = h.wrapping_add(len as u64);
        while i + 8 <= len {
            let k1 = round(0, u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap()));
            h ^= k1;
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
            i += 8;
        }
        while i + 4 <= len {
            let k1 = u64::from(u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()));
            h ^= k1.wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            i += 4;
        }
        while i < len {
            h ^= u64::from(bytes[i]).wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
            i += 1;
        }
        h ^= h >> 33;
        h = h.wrapping_mul(P2);
        h ^= h >> 29;
        h = h.wrapping_mul(P3);
        h ^= h >> 32;
        h
    }

    fn is_immutable_ro(v: &Vma) -> bool {
        v.prot & (prot::READ | prot::WRITE) == prot::READ
            && v.backing == Backing::PrivateFile
            && !v.written.get()
            && v.content.is_some()
            && v.file_id.is_some()
            && v.disk_content.is_some()
            && v.fill.is_none()
    }

    /// A relocated `GNU_RELRO` segment: trusted private file mapping that was written (during
    /// dynamic linking) and subsequently protected read-only (`PROT_READ` without `WRITE` or
    /// `EXEC`).
    fn is_relro_ro(v: &Vma) -> bool {
        let eager = v.eager_len().min(v.len);
        v.prot & (prot::READ | prot::WRITE | prot::EXEC) == prot::READ
            && v.backing == Backing::PrivateFile
            && v.written.get()
            && v.content.is_some()
            && v.file_id.is_some()
            && v.disk_content.is_some()
            && v.fill.is_none()
            && v.tmpfs().is_none()
            && !v.reserved()
            && !v.foreign()
            && (Self::RELRO_MIN_BYTES..=Self::RELRO_MAX_BYTES).contains(&eager)
    }

    fn is_ro_source(v: &Vma) -> bool {
        Self::is_immutable_ro(v) || Self::is_relro_ro(v)
    }

    fn has_writable_private_file_overlap(&self, start: u64, end: u64) -> bool {
        let first = self
            .vmas
            .range(..=start)
            .next_back()
            .filter(|&(&s, v)| s.saturating_add(v.len) > start)
            .map_or(start, |(&s, _)| s);
        self.vmas
            .range(first..end)
            .any(|(_, v)| v.backing == Backing::PrivateFile && v.prot & prot::WRITE != 0)
    }

    fn writable_group_relro_spans(&self, group: &CodeGroup) -> Vec<(u64, u64)> {
        group
            .ro_ranges
            .borrow()
            .iter()
            .filter(|r| r.id[2] & appine_engine::DbtSpace::RO_RELRO_FLAG != 0)
            .filter(|r| self.has_writable_private_file_overlap(r.start, r.start + r.len))
            .map(|r| (r.start, r.start + r.len))
            .collect()
    }

    fn ro_source(start: u64, v: &Vma) -> Option<appine_engine::DbtSource> {
        if Self::is_immutable_ro(v) {
            return Some(DiskSource::new(start, v.len, v.file_id?, v.disk_content?).dbt_source);
        }
        if Self::is_relro_ro(v) {
            let (dev, ino, _) = v.file_id?;
            let eager = v.eager_len().min(v.len);
            let hash = v.relro_hash.get().unwrap_or_else(|| {
                // SAFETY: `is_relro_ro` ensures `v` is a backed, non-reserved, non-FUSE,
                // non-tmpfs `PrivateFile` VMA whose host bytes `[0..eager)` are readable.
                let bytes = unsafe { std::slice::from_raw_parts(v.host.as_ptr(), eager as usize) };
                let h = Self::hash_relro_bytes(bytes);
                v.relro_hash.set(Some(h));
                h
            });
            return Some(appine_engine::DbtSource {
                start,
                len: eager,
                id: [
                    dev,
                    ino,
                    appine_engine::DbtSpace::RO_RELRO_FLAG,
                    hash,
                    eager,
                ],
            });
        }
        None
    }

    fn exec_inodes(&self) -> Vec<(u64, u64)> {
        let mut exec_inodes: Vec<(u64, u64)> = self
            .vmas
            .values()
            .filter(|v| v.prot & prot::EXEC != 0 && v.backing == Backing::PrivateFile)
            .filter_map(|v| v.file_id.map(|(dev, ino, _)| (dev, ino)))
            .collect();
        exec_inodes.sort_unstable();
        exec_inodes.dedup();
        exec_inodes
    }

    fn ro_sources(&self) -> Vec<appine_engine::DbtSource> {
        let exec_inodes = self.exec_inodes();
        self.ro_sources_with_exec(&exec_inodes)
    }

    fn ro_sources_with_exec(&self, exec_inodes: &[(u64, u64)]) -> Vec<appine_engine::DbtSource> {
        // Only files that also have an executable private-file VMA in this address space can be
        // referenced via PC-relative `.rodata`/`.got` loads (`ADRP + LDR`). Filtering out non-ELF
        // data mmaps (fonts, archives, caches) prevents hundreds of unrelated read-only files from
        // crowding out shared libraries or causing churn in `set_ro_sources`.
        if exec_inodes.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<appine_engine::DbtSource> = Vec::new();
        for (&start, v) in &self.vmas {
            let Some((dev, ino, _)) = v.file_id else {
                continue;
            };
            if exec_inodes.binary_search(&(dev, ino)).is_err() {
                continue;
            }
            let Some(src) = Self::ro_source(start, v) else {
                continue;
            };
            if let Some(prev) = out.last_mut()
                && prev.id[2] & appine_engine::DbtSpace::RO_RELRO_FLAG == 0
                && src.id[2] & appine_engine::DbtSpace::RO_RELRO_FLAG == 0
                && prev.start.checked_add(prev.len) == Some(src.start)
                && CodeGroup::same_file(prev, &src)
            {
                prev.len += src.len;
                continue;
            }
            out.push(src);
        }
        if out.len() > appine_engine::DbtSpace::RO_SOURCES {
            out.sort_unstable_by(|a, b| b.len.cmp(&a.len).then_with(|| a.start.cmp(&b.start)));
            out.truncate(appine_engine::DbtSpace::RO_SOURCES);
            out.sort_unstable_by_key(|s| s.start);
        }
        out
    }

    fn overlaps_group_ro(&self, start: u64, len: u64) -> bool {
        let Some(group) = &self.code_group else {
            return false;
        };
        let end = start.saturating_add(len);
        let ranges = group.ro_ranges.borrow();
        let idx = ranges.partition_point(|r| r.start.saturating_add(r.len) <= start);
        ranges.get(idx).is_some_and(|r| r.start < end)
    }

    /// Eagerly installs read-only software page-table entries (preferring 2 MiB superpages) for
    /// large immutable ELF `.rodata` VMAs (`len > EAGER_MAX`) and relocated `GNU_RELRO` segments,
    /// so Tier 1 `try_fold_rodata` can read constants on the very first cold translation instead
    /// of missing until after a demand page fault and saving unfolded blocks to the `.dbt` cache.
    fn prefill_ro_sources(&self, sources: &[appine_engine::DbtSource]) {
        for s in sources {
            let Some(v) = self.vmas.get(&s.start) else {
                continue;
            };
            if v.ro_prefilled.get() || v.prot & prot::EXEC != 0 || !Self::is_ro_source(v) {
                continue;
            }
            let eager = v.eager_len().min(v.len);
            if eager > EAGER_MAX || (Self::is_relro_ro(v) && eager > 0) {
                // SAFETY: `v` is a backed private file VMA whose host mapping stays live for
                // the lifetime of the VMA, and `eager` is clamped to `file_len` (0 for tmpfs).
                if unsafe {
                    self.mmu
                        .fill_shared(s.start, v.host, eager, mmu_prot(v.prot))
                }
                .is_ok()
                {
                    v.ro_prefilled.set(true);
                }
            }
        }
    }

    /// Reconciles `self`'s VMAs against a multi-member `CodeGroup`'s shared `.rodata` ranges:
    /// drops and permanently demotes conflicting spans, adds non-conflicting ranges from `self`,
    /// prefills large `.rodata` superpages, and publishes changes to `cs.space`.
    fn sync_group_ro_sources(
        &self,
        group: &CodeGroup,
        cs: &CodeSpace,
    ) -> appine_engine::UnshareResult {
        let exec_inodes = self.exec_inodes();
        let mut ranges = group.ro_ranges.borrow_mut();
        let mut demoted = group.ro_demoted.borrow_mut();
        let mut changed = false;
        let mut i = 0;
        while i < ranges.len() {
            let r = ranges[i];
            let r_end = r.start.saturating_add(r.len);
            let mut conflict = false;
            let mut saw_overlap = false;
            let mut demote_span: Option<(u64, u64)> = None;
            let first = self
                .vmas
                .range(..=r.start)
                .next_back()
                .filter(|&(&s, v)| s.saturating_add(v.len) > r.start)
                .map_or(r.start, |(&s, _)| s);
            let mut cur = r.start;
            for (&s, v) in self.vmas.range(first..r_end) {
                saw_overlap = true;
                if let Some(mine) = Self::ro_source(s, v)
                    && CodeGroup::same_file(&mine, &r)
                    && s <= cur
                {
                    let mine_end = mine.start.saturating_add(mine.len);
                    if mine_end > cur {
                        cur = mine_end;
                    }
                    continue;
                }
                conflict = true;
                let same_inode = v
                    .file_id
                    .is_some_and(|(dev, ino, _)| dev == r.id[0] && ino == r.id[1]);
                if !same_inode || v.prot & prot::WRITE != 0 || v.written.get() {
                    let ov_s = r.start.max(s);
                    let ov_e = r_end.min(s.saturating_add(v.len));
                    if ov_s < ov_e {
                        demote_span = Some(match demote_span {
                            Some((a, b)) => (a.min(ov_s), b.max(ov_e)),
                            None => (ov_s, ov_e),
                        });
                    }
                }
            }
            if saw_overlap && cur < r_end {
                conflict = true;
            }
            if !saw_overlap && exec_inodes.binary_search(&(r.id[0], r.id[1])).is_ok() {
                // This member has the file's code mapped without its read-only segment.
                conflict = true;
                demote_span = Some((r.start, r_end));
            }
            if conflict {
                ranges.remove(i);
                changed = true;
                if let Some(span) = demote_span {
                    demoted.push(span);
                    CodeGroup::merge_intervals(&mut demoted);
                }
            } else {
                i += 1;
            }
        }
        for s in self.ro_sources_with_exec(&exec_inodes) {
            if ranges.len() >= appine_engine::DbtSpace::RO_SOURCES {
                break;
            }
            let s_end = s.start.saturating_add(s.len);
            if CodeGroup::intervals_overlap(&demoted, s.start, s_end) {
                continue;
            }
            let r_idx = ranges.partition_point(|r| r.start.saturating_add(r.len) <= s.start);
            if ranges.get(r_idx).is_some_and(|r| r.start < s_end) {
                continue;
            }
            ranges.insert(r_idx, s);
            changed = true;
        }
        self.prefill_ro_sources(&ranges);
        if changed {
            cs.space.set_ro_sources(&ranges)
        } else {
            appine_engine::UnshareResult::Ok
        }
    }

    /// Reconciles verified immutable read-only file mappings with the active `DbtSpace` so Tier 1
    /// can safely fold compile-time `.rodata` loads. When a previously folded range is removed or
    /// altered, `set_ro_sources` retires affected folded blocks in place, falling back to
    /// `FlushPending` (marking `self.dirty = true` for a thread shootdown) if a full flush is needed.
    fn sync_ro_sources(&mut self) {
        if !std::mem::take(&mut self.ro_changed) {
            return;
        }
        let relro_prewarm = std::mem::take(&mut self.relro_prewarm);
        let Some(mut cs) = self.code_space.clone() else {
            return;
        };
        if !self.deferred_relro_spans.is_empty() {
            let still_writable = self
                .deferred_relro_spans
                .iter()
                .any(|&(s, e)| self.has_writable_private_file_overlap(s, e));
            if still_writable {
                return;
            }
            // All deferred RELRO segments are now read-only: check if our CodeGroup added any
            // other RELRO segments (e.g. DT_NEEDED `.so`s) that are still writable in `self`.
            if let Some(group) = &self.code_group {
                let more = self.writable_group_relro_spans(group);
                if !more.is_empty() {
                    self.deferred_relro_spans = more;
                    return;
                }
            }
            self.deferred_relro_spans.clear();
            if cs.private_only {
                cs.space.retire_tag(cs.tag);
                if self.code_group.is_none() {
                    self.code_tag = 0;
                }
                let promoted = Arc::new(CodeSpace {
                    space: cs.space.clone(),
                    tag: self.code_tag,
                    private_only: false,
                    seen: Mutex::new(self.code_generation.load(Ordering::SeqCst)),
                });
                self.code_space = Some(promoted.clone());
                cs = promoted;
                self.space_generation.fetch_add(1, Ordering::SeqCst);
                self.dirty = true;
            }
        }
        let res = if let Some(group) = self.code_group.clone() {
            if group.members.get() <= 1 {
                let ro = self.ro_sources();
                self.prefill_ro_sources(&ro);
                let mut group_ro = group.ro_ranges.borrow_mut();
                if *group_ro != ro {
                    *group_ro = ro;
                    cs.space.set_ro_sources(&group_ro)
                } else {
                    appine_engine::UnshareResult::Ok
                }
            } else {
                self.sync_group_ro_sources(&group, &cs)
            }
        } else {
            let ro = self.ro_sources();
            self.prefill_ro_sources(&ro);
            cs.space.set_ro_sources(&ro)
        };
        if matches!(
            res,
            appine_engine::UnshareResult::FlushPending | appine_engine::UnshareResult::OutOfMemory
        ) {
            self.dirty = true;
        }
        if !relro_prewarm.is_empty()
            && self.direct_arena.is_none()
            && self.deferred_relro_spans.is_empty()
            && let Some(cache) = &self.disk_cache
        {
            let matching: Vec<DiskSource> = self
                .disk_code_sources()
                .filter(|src| {
                    relro_prewarm.contains(&(src.dbt_source.id[0], src.dbt_source.id[1]))
                        && self
                            .code_group
                            .as_ref()
                            .is_none_or(|g| g.covers(&src.group_source()))
                })
                .collect();
            if !matching.is_empty() {
                cache.prewarm_relro_sources(&cs.space, self.dbt_regs, &matching);
            }
        }
    }

    fn note_exec_vma(&mut self, start: u64, v: &Vma, had_exec: bool, has_exec: bool) {
        let grouped = self.code_group.is_some();
        let vdso = self.vdso_range();
        self.exec_changes
            .record_vma(grouped, vdso, start, v, had_exec, has_exec);
    }

    /// Whether [`Mm::sync`] has pending TLB, code, code-group, memop, rodata, or graveyard work.
    #[inline]
    pub fn needs_sync(&self) -> bool {
        self.dirty
            || self.exec_changes.is_pending()
            || self.memops_dirty
            || self.ro_changed
            || !self.code_ranges.is_empty()
            || !self.graveyard.is_empty()
    }

    /// If mappings were torn down or lost permissions, does a TLB shootdown and then releases the
    /// unmapped host memory; when only code must be invalidated, it only records the ranges and
    /// bumps the generation.
    ///
    /// The caller holds the BKL; `current` is the calling thread, which flushes by itself before
    /// re-entering guest code.
    pub fn sync(&mut self, current: &Arc<TaskSync>) {
        self.sync_except(Some(current));
    }

    /// A host caller has no current guest thread, so every user takes part in the shootdown.
    pub fn sync_except(&mut self, current: Option<&Arc<TaskSync>>) {
        let full_exec_check = self
            .exec_changes
            .take_needs_full(self.code_group.as_deref(), self.code_tag);
        if full_exec_check {
            self.check_code_group();
        }
        let code = std::mem::take(&mut self.code_ranges);
        if !self.memops.is_empty() && (!code.is_empty() || full_exec_check) {
            self.prune_memops(&code);
        }
        self.sync_memops();
        if full_exec_check {
            self.ro_changed = true;
            self.record_disk_sources(true);
        }
        self.sync_ro_sources();
        let dirty = std::mem::take(&mut self.dirty);
        if !dirty && code.is_empty() && self.graveyard.is_empty() {
            return;
        }
        // Record the ranges before bumping the generation: a user that reads the new generation
        // is sure to find its ranges. SeqCst pairs with the user's "mark running guest code, then
        // read the generation": either it reads the new generation, or this side sees it running
        // and waits until it has been kicked and left
        if !code.is_empty() {
            let generation = self.code_generation.load(Ordering::Relaxed) + 1;
            self.code_log.lock().unwrap().push(generation, &code);
            self.code_generation.store(generation, Ordering::SeqCst);
        }
        if !dirty && self.graveyard.is_empty() {
            // Only code changed (a JIT's ic ivau): the translations are shared by this address
            // space's threads, and the thread that changed the code invalidates once before
            // re-entering guest code, after which the invalidated blocks' entries jump to the
            // forwarding stub, so other users need not be kicked. Until then they may still run
            // the old translations, just as other cores on hardware may still run old
            // instructions before context synchronization. Waiting is what membarrier's SYNC_CORE
            // (which calls quiesce) is for
            return;
        }
        // Always bump `generation` with SeqCst before checking `in_guest`: parked threads
        // (`!in_guest`) are skipped without a sticky kick and are guaranteed to observe the bumped
        // generation and flush their TLB on their next guest entry before touching any reclaimed
        // graveyard backing.
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.shootdown_users(current);
        self.graveyard.clear();
    }

    /// Checks against the group's registration after the executable mappings changed
    /// ([`CodeGroup`]); demotes bounded conflicting ranges in place when the member still shares
    /// the group's core, or leaves the group when the layouts diverge.
    fn check_code_group(&mut self) {
        let Some(group) = self.code_group.clone() else {
            return;
        };
        let (layout, private) = self.exec_split();
        match group.admit_or_demote(self.code_tag, &layout, &private) {
            AdmitOutcome::Admitted => return,
            AdmitOutcome::AdmittedNeedsShootdown => {
                // `unshare` requested a full flush because stub space ran out; kick any in-guest
                // threads of this address space so they hit `flush_world` before entering the
                // newly mapped conflicting code.
                self.dirty = true;
                return;
            }
            AdmitOutcome::Rejected => {}
        }
        crate::debug::log(format_args!(
            "Tier 1: an address space leaves the shared translations of inode {} ({} members): \
             an executable mapping differs from theirs",
            group.key,
            group.members.get()
        ));
        group.claims.borrow_mut().retain(|c| c.0 != self.code_tag);
        self.code_group = None;
        self.code_tag = 0;
        if group.members.get() == 1 {
            // Only itself: keep the existing translations and accept no new members. The
            // registered mappings hold blocks translated by other members (who exited or left),
            // and at the same addresses it maps different files (that is exactly why it leaves):
            // invalidate those blocks and keep only the ones consistent with its mappings
            self.unshareable = true;
            group.closed.set(true);
            group.space.retire_outside(&group.consistent(&layout));
            self.memops_dirty = true;
            return;
        }
        self.group_leaves = self.group_leaves.saturating_add(1);
        if self.group_leaves >= CodeGroup::MAX_GROUP_LEAVES {
            self.unshareable = true;
        }
        group.members.set(group.members.get() - 1);
        // Switch to translations of its own (joining or founding another group if still shareable).
        // Other threads may be running the group's translations: kick them (the shootdown of
        // [`Mm::sync`]); they see the new generation and switch before re-entering guest code
        self.pending_disk_loads.clear();
        self.code_space = None;
        self.space_generation.fetch_add(1, Ordering::SeqCst);
        self.dirty = true;
    }

    /// All executable mappings: the trusted identities ([`Mm::exec_source`]) and the remaining
    /// ranges `[start, end)` (JIT output, code that was written; adjacent ones merged).
    fn exec_split(&self) -> (Vec<appine_engine::DbtSource>, Vec<(u64, u64)>) {
        let (mut trusted, mut private) = (Vec::new(), Vec::<(u64, u64)>::new());
        for (&start, v) in self.vmas.iter().filter(|(_, v)| v.prot & prot::EXEC != 0) {
            match self.exec_source(start, v) {
                Some(s) => trusted.push(s),
                None => match private.last_mut() {
                    Some(last) if last.1 == start => last.1 = start + v.len,
                    _ => private.push((start, start + v.len)),
                },
            }
        }
        (trusted, private)
    }

    /// Whether an executable mapping can share translations with other address spaces: if so,
    /// returns its identity. Trusted are private file mappings that were never written and have a
    /// version, and an unmodified vDSO (the same in every process).
    fn exec_source(&self, start: u64, v: &Vma) -> Option<appine_engine::DbtSource> {
        if self.is_vdso_start(start) && v.backing == Backing::Anonymous {
            // Read through the page table: a forked child's pages are borrowed from the parent and
            // its own host memory is still zero
            let image = crate::vdso::image();
            let mut stack_buf = [0u8; 8192];
            let mut heap_buf;
            let bytes = if image.len() <= stack_buf.len() {
                &mut stack_buf[..image.len()]
            } else {
                heap_buf = vec![0; image.len()];
                &mut heap_buf[..]
            };
            let read = self.read(UserSlice::new(start, image.len()), bytes);
            return (read.is_ok() && bytes == image).then_some(appine_engine::DbtSource {
                start,
                len: v.len,
                id: CodeGroup::VDSO_ID,
            });
        }
        if v.backing != Backing::PrivateFile || v.written.get() {
            return None;
        }
        let ((dev, ino, offset), (ctime, size)) = (v.file_id?, v.content?);
        Some(appine_engine::DbtSource {
            start,
            len: v.len,
            id: [dev, ino, offset, ctime, size],
        })
    }

    /// Kicks the other users running guest code and waits until all have left. They next take the
    /// BKL, which the caller holds, so no guest code runs in this address space until the caller
    /// releases the BKL (fork relies on this for a consistent snapshot of memory).
    pub fn quiesce(&self, current: &Arc<TaskSync>) {
        self.quiesce_except(Some(current));
    }

    fn quiesce_except(&self, current: Option<&Arc<TaskSync>>) {
        let others = self
            .users
            .iter()
            .filter(|u| current.is_none_or(|c| !Arc::ptr_eq(u, c)));
        for user in others.clone() {
            // SAFETY: a thread unregisters from users (holding the BKL) before destroying its Cpu
            unsafe { user.kicker.kick() };
        }
        for user in others {
            while user.in_guest.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
        }
    }

    /// Whether other threads still use this address space.
    pub fn shared_with_others(&self) -> bool {
        self.users.len() > 1
    }

    /// Unregisters a thread that no longer uses this address space (exit or execve).
    pub fn remove_user(&mut self, user: &Arc<TaskSync>) {
        self.users.retain(|u| !Arc::ptr_eq(u, user));
        // Emit the final close under the BKL when the address space loses its last user.
        if self.users.is_empty() && self.exe_open.take().is_some() {
            for v in self.vmas.values_mut() {
                v.interp_open = None;
            }
        }
    }

    // ---- Guest page faults ----

    /// On-demand filling ([`EAGER_MAX`]): called when a guest access to `addr` faults, or when the
    /// kernel layer reads or writes it. If the page has no entry yet and its VMA allows the access
    /// (`need`), builds the entries of every page in the same leaf table (2 MB, or
    /// [`FILE_FAULT_SPAN`] for read-only non-FUSE file mappings) that belongs to this VMA and has
    /// none yet, and returns true; retrying the access then works. Pages of a file mapping past
    /// the end of the file get none ([`Mm::fault_past_eof`]). Needs only a shared borrow: it is
    /// also called when the kernel layer reads or writes another process's memory (ptrace,
    /// process_vm_readv). Filling absent entries or granting write permission needs no TLB flush.
    pub fn fault_in(&self, addr: u64, need: u32) -> bool {
        self.try_fault_in(addr, need).unwrap_or(false)
    }

    /// Attach an anon_vma to every piece of this Linux VMA. Only the piece actually
    /// written needs writable PTEs or lending at fork.
    fn attach_anon_vma(&self, start: u64) {
        let v = &self.vmas[&start];
        if v.has_anon_vma.replace(true) {
            return;
        }
        let (mut at, mut next) = (start, v);
        for (&s, prev) in self.vmas.range(..start).rev() {
            if s + prev.len != at || !can_merge(prev, next) || prev.has_anon_vma.replace(true) {
                break;
            }
            (at, next) = (s, prev);
        }
        let (mut end, mut prev) = (start + v.len, v);
        for (&s, next) in self.vmas.range(end..) {
            if s != end || !can_merge(prev, next) || next.has_anon_vma.replace(true) {
                break;
            }
            (end, prev) = (s + next.len, next);
        }
    }

    /// Freeze write history before the identity or the host evidence can change.
    /// Eager anonymous fills are too small to install a superpage.
    ///
    /// Returns `true` if a Direct Arena downgrade `mprotect` failed and the caller must invoke
    /// [`Mm::demote_direct_arena`] once the borrow on `self.vmas` ends.
    #[must_use]
    fn finish_write_probe(&self, s: u64, v: &Vma) -> bool {
        if !v.probe_writes.get() || v.was_written() {
            return false;
        }
        let ro = Self::read_only(v);
        self.mmu
            .protect_shared(s, v.len, ro)
            .expect("eager anonymous entries");
        let demote = self
            .direct_arena
            .as_ref()
            .is_some_and(|arena| !arena.protect(s, v.len, ro));
        self.shootdown();
        // Sample again after the shootdown to catch a store through a cached writable entry.
        if v.was_written() {
            let p = mmu_prot(v.prot);
            self.mmu
                .protect_shared(s, v.len, p)
                .expect("eager anonymous entries");
            if let Some(arena) = &self.direct_arena {
                let _ = arena.protect(s, v.len, p);
            }
        }
        v.probe_writes.set(false);
        demote
    }

    /// A mapping or a flag change can join an untouched piece to a faulted Linux VMA.
    ///
    /// Returns `true` if a Direct Arena downgrade `mprotect` failed and the caller must invoke
    /// [`Mm::demote_direct_arena`] once the borrow on `self.vmas` ends.
    #[must_use]
    fn join_anon_vmas_at_inner(&self, addr: u64) -> bool {
        let Some(right) = self.vmas.get(&addr) else {
            return false;
        };
        if right.backing == Backing::Anonymous
            && let Some((&s, left)) = self.vmas.range(..addr).next_back()
            && s + left.len == addr
            && can_merge(left, right)
        {
            let mut demote = false;
            if !left.has_anon_vma.get() && !right.has_anon_vma.get() {
                demote |= self.finish_write_probe(s, left);
                demote |= self.finish_write_probe(addr, right);
            }
            if left.has_anon_vma.get() != right.has_anon_vma.get() {
                self.attach_anon_vma(if left.has_anon_vma.get() { addr } else { s });
            }
            return demote;
        }
        false
    }

    fn join_anon_vmas_at(&mut self, addr: u64) {
        if self.join_anon_vmas_at_inner(addr) {
            self.demote_direct_arena();
        }
    }

    /// Before the first anonymous store, enable writes on existing entries. An unwritten
    /// piece cannot have loans. Later writes must leave their permissions to the CoW path.
    fn prepare_anon_write(&self, s: u64, v: &Vma) -> Result<(), Errno> {
        if v.backing == Backing::Anonymous && !v.written.replace(true) {
            v.probe_writes.set(false);
            self.attach_anon_vma(s);
            if v.prot & prot::WRITE != 0 {
                let p = mmu_prot(v.prot);
                self.mmu.protect_shared(s, v.len, p).map_err(map_err)?;
            }
        }
        Ok(())
    }

    /// Before the first store to a Direct-Arena `memfd`-backed `PrivateFile` VMA (or a sibling
    /// piece whose PTEs are still read-only), record that the backing `HostRegion` now holds
    /// private writes and enable write permission on existing entries.
    fn prepare_memfd_private_write(&self, s: u64, v: &Vma, page: u64) -> Result<(), Errno> {
        if v.is_memfd_private_file() {
            let was_written = v.region.mark_memfd_written();
            if v.pages.is_none()
                && v.prot & prot::WRITE != 0
                && (!was_written
                    || (self.mmu.next_present(page, page + PAGE_SIZE) == page
                        && self.mmu.translate(page, prot::WRITE).is_none()))
            {
                let p = mmu_prot(v.prot);
                self.mmu.protect_shared(s, v.len, p).map_err(map_err)?;
            }
        }
        Ok(())
    }

    pub(crate) fn try_fault_in(&self, addr: u64, need: u32) -> Result<bool, Errno> {
        self.fault_range(addr, need, PAGE_SIZE)
    }

    fn fault_range(&self, addr: u64, need: u32, demand: u64) -> Result<bool, Errno> {
        let page = addr & !(PAGE_SIZE - 1);
        let Some((&s, v)) = self.vmas.range(..=page).next_back() else {
            return Ok(false);
        };
        let p = mmu_prot(v.prot);
        let end = s + v.contents_len().min(v.len);
        if page >= end || p == 0 || p & need != need {
            return Ok(false);
        }
        let present = self.mmu.next_present(page, page + PAGE_SIZE) == page;
        if let Some(t) = &v.pages
            && (t.tmpfs.is_some() || need & prot::WRITE != 0)
        {
            if present && (need & prot::WRITE == 0 || self.mmu.translate(page, need).is_some()) {
                return Ok(false);
            }
            let write = need & prot::WRITE != 0;
            let limit = ((page | (LEAF_SPAN - 1)) + 1).min(end);
            let (len, writable) =
                t.admit(v, page - s, demand.min(limit - page), limit - page, write)?;
            if write && v.is_memfd_private_file() {
                v.region.mark_memfd_written();
            }
            let flags = if writable { p } else { p & !prot::WRITE };
            // Fill skips existing entries, including already-writable private copies.
            if !present || len > PAGE_SIZE {
                // SAFETY: admission is bounded by the VMA, rounded EOF and the host extent.
                let host = unsafe { v.host.add((page - s) as usize) };
                if unsafe { self.mmu.fill_shared(page, host, len, flags) }.is_err() {
                    return Ok(false);
                }
            }
            if write && (present || len > PAGE_SIZE) {
                return Ok(self.mmu.protect_shared(page, len, flags).is_ok());
            }
            return Ok(true);
        }
        if v.backing == Backing::Anonymous {
            let cow = self.cow.borrow();
            let host = if let Some((host, _)) = cow.borrowed_at(page) {
                Some(host)
            } else {
                cow.contains_lent(page).then(|| Self::own_page(s, v, page))
            };
            if let Some(host) = host {
                if need & prot::WRITE != 0 || present {
                    return Ok(false);
                }
                // SAFETY: the VMA or borrowed record retains this page.
                return Ok(unsafe {
                    cow_map_shared(&self.mmu, page, host, PAGE_SIZE, Self::read_only(v))
                }
                .is_ok());
            }
        }
        if v.backing == Backing::Anonymous && need & prot::WRITE != 0 {
            if present && !v.probe_writes.get() && self.mmu.translate(page, need).is_some() {
                return Ok(false);
            }
            self.prepare_anon_write(s, v)?;
            if present {
                let upgraded = if self.mmu.translate(page, need).is_some() {
                    true
                } else {
                    // A partial superpage demotion may have failed during the first upgrade.
                    self.mmu.protect_shared(page, PAGE_SIZE, p).is_ok()
                };
                if upgraded && self.direct_arena.is_some() {
                    let lo = (page & !(LEAF_SPAN - 1)).max(s);
                    let hi = ((page | (LEAF_SPAN - 1)) + 1).min(end);
                    self.arena_mirror_present_range(s, v, lo, hi, p);
                }
                return Ok(upgraded);
            }
        }
        if v.is_memfd_private_file() && need & prot::WRITE != 0 {
            if present && self.mmu.translate(page, need).is_some() {
                return Ok(false);
            }
            self.prepare_memfd_private_write(s, v, page)?;
            if present {
                let upgraded = if self.mmu.translate(page, need).is_some() {
                    true
                } else {
                    self.mmu.protect_shared(page, PAGE_SIZE, p).is_ok()
                };
                if upgraded && self.direct_arena.is_some() {
                    let lo = (page & !(LEAF_SPAN - 1)).max(s);
                    let hi = ((page | (LEAF_SPAN - 1)) + 1).min(end);
                    self.arena_mirror_present_range(s, v, lo, hi, p);
                }
                return Ok(upgraded);
            }
        }
        if present {
            return Ok(false);
        }
        let span = if v.file_id.is_some() && v.fill.is_none() && v.prot & prot::WRITE == 0 {
            FILE_FAULT_SPAN
        } else {
            LEAF_SPAN
        };
        let lo = (page & !(span - 1)).max(s);
        let hi = ((page | (span - 1)) + 1).min(end);
        if v.backing == Backing::Anonymous {
            let ok = self.fill_anon_non_cow(s, v, lo, hi).is_ok();
            if ok && self.direct_arena.is_some() {
                self.arena_mirror_vma_range(s, v, lo, hi, v.prefill_prot());
            }
            return Ok(ok);
        }
        let Some(fill) = &v.fill else {
            // SAFETY: [lo, hi) is inside the part of this VMA with contents, and it holds the host
            // memory
            let host = unsafe { v.host.add((lo - s) as usize) };
            let ok = unsafe { self.mmu.fill_shared(lo, host, hi - lo, v.prefill_prot()) }.is_ok();
            if ok && self.direct_arena.is_some() {
                self.arena_mirror_vma_range(s, v, lo, hi, v.prefill_prot());
            }
            return Ok(ok);
        };
        // Read on demand: only the pages already read
        if v.unread(s, page).is_some() {
            return Ok(false);
        }
        let first = (v.offset() / PAGE_SIZE) as i128 - (s / PAGE_SIZE) as i128;
        let guest = |p: u64| ((p as i128 - first) as u64) * PAGE_SIZE;
        let file = |a: u64| ((a / PAGE_SIZE) as i128 + first) as u64;
        for (a, b) in fill.runs(file(lo), file(hi)) {
            if v.backing == Backing::Shared && v.may_write && fill.track(a, b).is_err() {
                return Ok(false);
            }
            let (from, to) = (guest(a), guest(b));
            // SAFETY: [from, to) is inside the part of this VMA with contents, and it holds the
            // host memory
            let host = unsafe { v.host.add((from - s) as usize) };
            if unsafe { self.mmu.fill_shared(from, host, to - from, p) }.is_err() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// For a guest access to `addr` that [`Mm::fault_in`] could not satisfy: the page of an
    /// on-demand file mapping ([`Fill`]) still to be read, when the mapping allows the access
    /// (`need`). The caller reads it and retries.
    pub fn fill_wanted(&self, addr: u64, need: u32) -> Option<(Rc<Fill>, u64)> {
        let (&s, v) = self.vmas.range(..=addr).next_back()?;
        let p = mmu_prot(v.prot);
        if addr >= s + v.len || p == 0 || p & need != need {
            return None;
        }
        v.unread(s, addr)
    }

    /// Whether some mapping is read on demand ([`Fill`]): only then can a buffer need reading
    /// before a syscall uses it ([`Mm::first_unread`]).
    pub fn has_fills(&self) -> bool {
        self.fills
    }

    /// The first page of `[addr, addr + len)` that lies in an on-demand file mapping ([`Fill`])
    /// allowing `need` (any mapping, even `PROT_NONE`, when 0) and has not been read.
    pub fn first_unread(&self, addr: u64, len: u64, need: u32) -> Option<(Rc<Fill>, u64)> {
        let end = addr.saturating_add(len);
        let first = self
            .vmas
            .range(..=addr)
            .next_back()
            .map_or(addr, |(&s, _)| s);
        for (&s, v) in self.vmas.range(first..end) {
            let p = mmu_prot(v.prot);
            if v.fill.is_none() || need != 0 && (p == 0 || p & need != need) {
                continue;
            }
            let fill = v.fill.as_ref().unwrap();
            let extent = if fill.size_stale.get() {
                v.len
            } else {
                v.contents_len()
            };
            let (from, to) = (addr.max(s), end.min(s + extent));
            if from >= to {
                continue;
            }
            let first = v.offset() / PAGE_SIZE;
            let (lo, hi) = ((from - s) / PAGE_SIZE, (to - s).div_ceil(PAGE_SIZE));
            if let Some(page) = fill.first_missing(first + lo, first + hi) {
                return Some((fill.clone(), page));
            }
        }
        None
    }

    /// The error of a kernel access to `addr` that found no page (`need`): when it is a page of an
    /// on-demand file mapping still to be read, [`Errno::FUSE_RETRY`], recording it for the
    /// dispatcher ([`take_wanted`]); EFAULT otherwise.
    fn miss(&self, addr: u64, need: u32) -> Errno {
        self.fill_wanted(addr, need)
            .map_or(Errno::EFAULT, request_fill)
    }

    /// Called when a guest access to `addr` requiring permission `need` faults. Checks VMA
    /// permissions first (so `PROT_NONE` or a write to a read-only mapping past EOF delivers
    /// `SIGSEGV`/`SEGV_ACCERR`, not `SIGBUS`). Returns `Some(true)` if the permitted address lies
    /// past the end of the file (raising `SIGBUS`); if the mapped file has grown
    /// since, maps the new contents and returns `Some(false)` so the instruction can re-execute.
    /// Returns `None` otherwise.
    pub fn fault_past_eof(&mut self, addr: u64, need: u32) -> Option<bool> {
        let (&s, v) = self.vmas.range(..=addr).next_back()?;
        let p = mmu_prot(v.prot);
        if addr >= s + v.len || need == 0 || p & need != need || addr < s + v.contents_len() {
            return None;
        }
        if !self.refresh_file_extent(addr)? {
            return Some(true);
        }
        // A large VMA can already be demand-paged. Fill the leaf containing the actual fault.
        match self.try_fault_in(addr, need) {
            Ok(filled) => filled.then_some(false),
            Err(_) => Some(true),
        }
    }

    /// Refresh a stale extent after a mapped file grows. The caller has already found that
    /// `addr` falls inside this VMA beyond its previous EOF.
    fn refresh_file_extent(&mut self, addr: u64) -> Option<bool> {
        let (&s, v) = self.vmas.range(..=addr).next_back()?;
        // The fill already tracks the current size of its memfd.
        if v.fill.is_some() {
            return Some(false);
        }
        let Some((fd, offset)) = &v.file else {
            return Some(false);
        };
        let raw = std::os::fd::AsRawFd::as_raw_fd(&**fd);
        let extent = file_extent(raw, *offset, v.len);
        if addr >= s + extent {
            return Some(false);
        }
        let from = v.file_len;
        let start = s + from;
        // Fork or mprotect may have copied private pages to anonymous or memfd memory. A cached
        // read-only mapping can also refer to an immutable snapshot. Keep its existing
        // pages and give the previously inaccessible tail a private mapping of the file.
        if v.backing == Backing::PrivateFile
            && (v.region.anonymous.is_some() || v.region.is_memfd() || v.cow)
        {
            if from != 0 {
                self.room_for(1).ok()?;
            }
            let tail_len = v.len - from;
            let mapping = appine_hal::map_file(
                raw,
                offset.checked_add(from)?,
                tail_len as usize,
                false,
                true,
            )
            .ok()?;
            let region = HostRegion::file(mapping.base, mapping.len);
            self.arena_unmirror(start, tail_len);
            self.split_at(start);
            let tail = self.vmas.get_mut(&start)?;
            tail.host = mapping.ptr;
            tail.region = region;
            tail.cow = false;
            tail.snapshot = false;
            if let Some(pages) = &mut tail.pages {
                *pages = FilePages::new(pages.tmpfs.clone(), BTreeSet::new());
            }
            tail.invalidate_file_version();
            tail.file_len = extent - from;
        } else {
            let v = self.vmas.get_mut(&s)?;
            v.file_len = extent;
            v.invalidate_file_version();
        }
        Some(true)
    }

    /// The current bottom of the main thread's stack; 0 while there is no stack.
    pub fn stack_low(&self) -> u64 {
        self.stack_low
    }

    /// Called on an access to unmapped `addr` (a guest access fault, or before the kernel accesses
    /// guest memory): if the mapping right above it grows downwards (the main thread's stack,
    /// `MAP_GROWSDOWN`), extends the mapping to the page of `addr` and returns true. As with
    /// Linux's `expand_downwards`, after the extension a gap of [`STACK_GUARD_GAP`] must remain
    /// to the accessible mapping below, and the size may not exceed `limit` (the current
    /// `RLIMIT_STACK`); otherwise it does not grow (the guest gets SIGSEGV, a kernel access gets
    /// EFAULT).
    ///
    /// If there is reserved room below its host memory, the VMA is lengthened in place. Otherwise
    /// another piece is allocated: the grown part is a new VMA whose host memory reserves room
    /// below it as large as the current stack, so the number of VMAs grows only logarithmically
    /// with the stack.
    #[cfg(test)]
    pub fn grow_down(&mut self, addr: u64, limit: u64) -> bool {
        self.grow_down_limited(addr, limit, u64::MAX)
    }

    /// Like [`Mm::grow_down`], also enforcing `memlock_limit` (`RLIMIT_MEMLOCK`, or `u64::MAX`
    /// with `CAP_IPC_LOCK`) when the grows-down VMA is locked (`VM_LOCKED`, Linux's
    /// `acct_stack_growth`).
    pub fn grow_down_limited(&mut self, addr: u64, limit: u64, memlock_limit: u64) -> bool {
        if self.native_pid.is_some() {
            return false;
        }
        let page = addr & !(PAGE_SIZE - 1);
        if page < mmap_min() || self.is_mapped(addr) {
            return false;
        }
        let Some((&above, v)) = self.vmas.range(addr..).next() else {
            return false;
        };
        if !v.growsdown {
            return false;
        }
        let prot = v.prot;
        let locked = v.locked;
        if let Some((&s, below)) = self.vmas.range(..page).next_back()
            && !below.growsdown
            && below.prot != 0
            && page - (s + below.len) < STACK_GUARD_GAP
        {
            return false;
        }
        // VMAs that are separate only because their host memory is not contiguous are one VMA on
        // Linux
        let mut end = above;
        for (&s, o) in self.vmas.range(above..) {
            if s != end || !o.growsdown || o.prot != prot {
                break;
            }
            end = s + o.len;
        }
        let (grow, size) = (above - page, end - above);
        if size + grow > limit {
            return false;
        }
        if locked && !self.can_lock(grow, memlock_limit) {
            return false;
        }
        let grown = if self.spare_below(above) >= grow {
            self.extend_down(above, grow)
        } else {
            let reserve = size.clamp(grow, limit - size);
            self.new_stack_chunk(page, grow, reserve, above)
        };
        if grown && above == self.stack_low {
            self.stack_low = page;
        }
        grown
    }

    /// Lengthens grows-down VMA `start` downwards in place by `grow` bytes, using the free part
    /// below its host memory ([`Mm::spare_below`]).
    fn extend_down(&mut self, start: u64, grow: u64) -> bool {
        let v = &self.vmas[&start];
        let (page, prot) = (start - grow, v.prot);
        // SAFETY: at least grow bytes below v.host belong to the same host memory, and no other
        // mapping uses them
        let host = unsafe { NonNull::new_unchecked(v.host.as_ptr().sub(grow as usize)) };
        v.region.note_used(host, grow as usize);
        // The bottom of the stack grows back after being unmapped: what was written before must
        // read as zero again
        unsafe { discard_region_host(&v.region, host, grow as usize) };
        let prefill_p = v.prefill_prot();
        if Self::map_pages(&mut self.mmu, page, host, grow, prefill_p, false).is_err() {
            return false;
        }
        if prot & prot::EXEC != 0 {
            self.exec_changes.mark_full();
            self.code_ranges.push((page, grow));
        }
        if self.overlaps_group_ro(page, grow) {
            self.ro_changed = true;
        }
        let mut v = self.take_vma(start);
        v.host = host;
        v.anon_pgoff = v.anon_pgoff.wrapping_sub(grow / PAGE_SIZE);
        v.len += grow;
        v.file_len += grow;
        self.put_vma(page, v);
        self.arena_evict_retained(page, grow);
        if self.direct_arena.is_some() && grow <= EAGER_MAX && prefill_p != 0 {
            let v = &self.vmas[&page];
            self.arena_mirror_vma_range(page, v, page, page + grow, prefill_p);
        }
        self.join_anon_vmas_at(page);
        true
    }

    /// Maps a new VMA of `grow` bytes at `page`, just below grows-down VMA `above`, with the same
    /// flags (on Linux the same VMA grows). It allocates `reserve` bytes of host memory and puts
    /// the VMA at the top, leaving the rest below for later growth in place; if that cannot be
    /// allocated, only `grow` bytes.
    fn new_stack_chunk(&mut self, page: u64, grow: u64, reserve: u64, above: u64) -> bool {
        let template = self.vmas[&above].clone();
        let Ok((region, base)) = self
            .new_anonymous_reserved_for_mm(reserve)
            .or_else(|_| self.new_anonymous_reserved_for_mm(grow))
        else {
            return false;
        };
        // SAFETY: this host memory is at least grow bytes
        let host = unsafe { NonNull::new_unchecked(base.as_ptr().add(region.len - grow as usize)) };
        let chunk = Vma {
            len: grow,
            file_len: grow,
            host,
            region,
            written: Cell::new(false),
            relro_hash: Cell::new(None),
            ro_prefilled: Cell::new(false),
            anon_pgoff: template.anon_pgoff.wrapping_sub(grow / PAGE_SIZE),
            ..template
        };
        self.insert_extension(page, chunk).is_ok()
    }

    /// Before the kernel gives up on an access to `[addr, addr + len)`: grows the grows-down
    /// mappings above the unmapped pages in it ([`Mm::grow_down`]), as Linux's fault handler does
    /// when a kernel access (copy_to_user, a `/proc/<pid>/mem` access) faults below a stack. Stops
    /// at the first unmapped page that cannot be grown into. Also refreshes file mappings
    /// whose previously inaccessible pages now contain file data.
    pub fn grow_for(&mut self, addr: u64, len: usize, limit: u64) -> bool {
        self.grow_for_limited(addr, len, limit, u64::MAX)
    }

    /// Like [`Mm::grow_for`], passing `memlock_limit` to [`Mm::grow_down_limited`].
    pub fn grow_for_limited(
        &mut self,
        addr: u64,
        len: usize,
        limit: u64,
        memlock_limit: u64,
    ) -> bool {
        if self.native_pid.is_some() {
            return false;
        }
        let end = addr.saturating_add(len as u64);
        let (mut page, mut grew) = (addr & !(PAGE_SIZE - 1), false);
        while page < end {
            if let Some((&s, v)) = self.vmas.range(..=page).next_back()
                && page < s + v.len
            {
                let next = s + v.len;
                let first = page.max(s + v.contents_len());
                if first < end.min(next) && v.file.is_some() && v.fill.is_none() {
                    let need = v.prot;
                    grew |= self.fault_past_eof(first, need) == Some(false);
                }
                page = next;
                continue;
            }
            if !self.grow_down_limited(page, limit, memlock_limit) {
                break;
            }
            grew = true;
        }
        grew
    }

    /// Whether some mapping ends above a guest address (Linux's `find_vma` finds one).
    pub fn mapped_above(&self, addr: u64) -> bool {
        self.vmas
            .iter()
            .next_back()
            .is_some_and(|(&s, v)| s + v.len > addr)
    }

    /// Whether a guest address falls in some mapping (telling SEGV_MAPERR from SEGV_ACCERR).
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.vmas
            .range(..=addr)
            .next_back()
            .is_some_and(|(&s, v)| addr < s + v.len)
    }

    // ---- Kernel access to guest memory ----

    /// Reads from guest memory (like Linux's `copy_from_user`); every page must be readable.
    pub fn read(&self, src: UserSlice, dst: &mut [u8]) -> Result<(), Errno> {
        assert_eq!(src.len, dst.len());
        if let Some(pid) = self.native_pid {
            return crate::native::vm_read(pid, src.addr, dst);
        }
        self.for_each_page(src.addr, src.len, prot::READ, |host, done, chunk| unsafe {
            std::ptr::copy_nonoverlapping(host, dst[done..].as_mut_ptr(), chunk);
        })
    }

    /// Reads guest memory for a debugger (Linux's FOLL_FORCE). Guest access permissions and
    /// page-table entries stay untouched, including for CoW loans hidden by PROT_NONE.
    pub(crate) fn read_force(&mut self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        if let Some(pid) = self.native_pid {
            return crate::native::vm_read(pid, addr, dst);
        }
        let mut done = 0;
        while done < dst.len() {
            let cur = addr.checked_add(done as u64).ok_or(Errno::EFAULT)?;
            let (&start, v) = self.vmas.range(..=cur).next_back().ok_or(Errno::EFAULT)?;
            if cur >= start + v.len || v.foreign() {
                return Err(Errno::EFAULT);
            }
            if let Some(w) = v.unread(start, cur) {
                return Err(request_fill(w));
            }
            if cur >= start + v.contents_len() {
                if self.refresh_file_extent(cur) == Some(true) {
                    continue;
                }
                return Err(Errno::EFAULT);
            }
            let offset = cur % PAGE_SIZE;
            let n = (dst.len() - done).min((PAGE_SIZE - offset) as usize);
            if let Some(t) = &v.pages {
                t.admit(v, cur - offset - start, PAGE_SIZE, PAGE_SIZE, false)
                    .map_err(|_| Errno::EFAULT)?;
            }
            let out = &mut dst[done..done + n];
            if v.reserved() {
                out.fill(0);
            } else {
                let cow = self.cow.borrow();
                let (host, off) = match cow.borrowed_at(cur - offset) {
                    Some((host, _)) => (host, offset),
                    None => (v.host, cur - start),
                };
                // SAFETY: the VMA or CoW loan holds this page, within the page-rounded file extent.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        host.as_ptr().add(off as usize),
                        out.as_mut_ptr(),
                        n,
                    )
                };
            }
            done += n;
        }
        Ok(())
    }

    /// Writes to guest memory (like Linux's `copy_to_user`); every page must be writable.
    pub fn write(&self, dst: UserSlice, data: &[u8]) -> Result<(), Errno> {
        assert_eq!(dst.len, data.len());
        if let Some(pid) = self.native_pid {
            return crate::native::vm_write(pid, dst.addr, data);
        }
        self.for_each_page(dst.addr, dst.len, prot::WRITE, |host, done, chunk| unsafe {
            std::ptr::copy_nonoverlapping(data[done..].as_ptr(), host, chunk);
        })
    }

    /// Ensures soft PTEs exist across `[page, stop)` in anonymous VMA `(s, v)`, expanding to
    /// enclosing 2 MiB `LEAF_SPAN` windows (matching `fault_range`) so 2 MiB-aligned anonymous
    /// VMAs promote to L2 superpages without allocating L3 tables.
    #[inline]
    fn ensure_anon_present(&self, s: u64, v: &Vma, page: u64, stop: u64) -> Result<(), MapError> {
        let stop_page = stop.next_multiple_of(PAGE_SIZE);
        let (known_lo, known_hi) = v.present_run.get();
        if known_lo <= page && stop_page <= known_hi {
            return Ok(());
        }
        let lo = (page & !(LEAF_SPAN - 1)).max(s);
        let hi = ((stop_page - 1) | (LEAF_SPAN - 1))
            .saturating_add(1)
            .min(s + v.len);
        self.fill_anon_non_cow(s, v, lo, hi)
    }

    /// Returns the first CoW-borrowed page and its owner host pointer in `[lo, hi)`.
    #[inline]
    fn first_borrowed_in(&self, lo: u64, hi: u64) -> Option<(u64, NonNull<u8>)> {
        self.cow.borrow().first_borrowed_in(lo, hi)
    }

    /// Returns the first CoW-borrowed or CoW-lent page in `[lo, hi)`.
    #[inline]
    fn first_cow_in(&self, lo: u64, hi: u64) -> Option<u64> {
        self.cow.borrow().first_cow_in(lo, hi)
    }

    /// Walks `[addr, addr + len)` across contiguous translated host spans, calling
    /// `f(host pointer, bytes done, chunk length)` for each span.
    fn for_each_page(
        &self,
        addr: u64,
        len: usize,
        required_prot: u32,
        mut f: impl FnMut(*mut u8, usize, usize),
    ) -> Result<(), Errno> {
        if len == 0 {
            return Ok(());
        }
        // Fast path for single-page accesses (the common case for small get/put transfers): avoid
        // the VMA BTreeMap lookup when the PTE is already populated.
        if (addr % PAGE_SIZE) as usize + len <= PAGE_SIZE as usize
            && let Some(host) = self.mmu.translate(addr, required_prot)
        {
            f(host.as_ptr(), 0, len);
            return Ok(());
        }
        let write = required_prot & prot::WRITE != 0;
        let mut done = 0;
        while done < len {
            let cur = addr.checked_add(done as u64).ok_or(Errno::EFAULT)?;
            let remain = len - done;
            let page_left = (PAGE_SIZE - cur % PAGE_SIZE) as usize;
            if remain <= page_left
                && let Some(host) = self.mmu.translate(cur, required_prot)
            {
                f(host.as_ptr(), done, remain);
                return Ok(());
            }
            let (&s, v) = self
                .vmas
                .range(..=cur)
                .next_back()
                .filter(|&(&s, v)| cur < s + v.len)
                .ok_or(Errno::EFAULT)?;
            let p = mmu_prot(v.prot);
            let vma_end = s + v.contents_len().min(v.len);
            if cur >= vma_end || p == 0 || p & required_prot != required_prot {
                return Err(self.miss(cur, required_prot));
            }
            // FUSE on-demand (`Fill`) and tmpfs / software-tracked private file (`pages`) VMAs
            // need per-page admission and fill-run checks; handle one page through the page table.
            if v.fill.is_some() || v.pages.is_some() {
                let chunk = page_left.min(remain);
                let host = match self.mmu.translate(cur, required_prot) {
                    Some(host) => host,
                    None => {
                        let demand = (cur % PAGE_SIZE + remain.min(LEAF_SPAN as usize) as u64)
                            .next_multiple_of(PAGE_SIZE);
                        if !self
                            .fault_range(cur, required_prot, demand)
                            .unwrap_or(false)
                        {
                            return Err(self.miss(cur, required_prot));
                        }
                        self.mmu
                            .translate(cur, required_prot)
                            .ok_or(Errno::EFAULT)?
                    }
                };
                f(host.as_ptr(), done, chunk);
                done += chunk;
                continue;
            }
            let want_end = cur
                .checked_add(remain as u64)
                .map_or(vma_end, |e| e.min(vma_end));
            if v.backing == Backing::Anonymous {
                let page = cur & !(PAGE_SIZE - 1);
                if write {
                    self.prepare_anon_write(s, v).map_err(|_| Errno::EFAULT)?;
                    let cow_stop = self.first_cow_in(page, want_end).unwrap_or(want_end);
                    if cow_stop == page {
                        if !self.cow_break(page) {
                            return Err(Errno::EFAULT);
                        }
                        let chunk = ((page + PAGE_SIZE).min(want_end) - cur) as usize;
                        // SAFETY: `cow_break` materialized/repossessed `page` into `v.host`.
                        let host = unsafe { v.host.as_ptr().add((cur - s) as usize) };
                        f(host, done, chunk);
                        done += chunk;
                        continue;
                    }
                    self.ensure_anon_present(s, v, page, cow_stop)
                        .map_err(|_| Errno::EFAULT)?;
                    let chunk = (cow_stop - cur) as usize;
                    // SAFETY: `[cur, cow_stop)` is own-backed writable memory inside `v`.
                    let host = unsafe { v.host.as_ptr().add((cur - s) as usize) };
                    f(host, done, chunk);
                    done += chunk;
                } else {
                    // Lent pages still live at `v.host`; only borrowed pages break host contiguity.
                    let (host, chunk) = match self.first_borrowed_in(page, want_end) {
                        Some((bp, bhost)) if bp == page => (
                            // SAFETY: `bhost` stays alive in `self.cow.borrowed` for this borrow.
                            unsafe { bhost.as_ptr().add((cur - page) as usize) },
                            ((page + PAGE_SIZE).min(want_end) - cur) as usize,
                        ),
                        borrowed => {
                            let stop = borrowed.map_or(want_end, |(bp, _)| bp);
                            // SAFETY: `[cur, stop)` has no borrowed pages and lives in `v.host`.
                            (
                                unsafe { v.host.as_ptr().add((cur - s) as usize) },
                                (stop - cur) as usize,
                            )
                        }
                    };
                    f(host, done, chunk);
                    done += chunk;
                }
            } else {
                // `Backing::PrivateFile` or `Backing::Shared` without `Fill` or `pages`:
                // contiguous host memory up to `vma_end`.
                debug_assert!(!write || !v.cow);
                if write {
                    self.prepare_memfd_private_write(s, v, cur & !(PAGE_SIZE - 1))
                        .map_err(|_| Errno::EFAULT)?;
                }
                let chunk = (want_end - cur) as usize;
                // SAFETY: `[cur, want_end)` lies within `v`'s backed contents and permits
                // `required_prot`.
                let host = unsafe { v.host.as_ptr().add((cur - s) as usize) };
                f(host, done, chunk);
                done += chunk;
            }
        }
        Ok(())
    }

    /// Pins up to `MAX_PIN_SPANS` contiguous host spans covering a prefix of `[addr, addr + len)`
    /// for unlocked zero-copy regular-file I/O.
    ///
    /// When `write` is true (host `pread` writing into guest memory), this prepares anonymous
    /// writes, settles CoW (capped at [`COW_PIN_MAX`] when CoW pages overlap), ensures soft PTEs
    /// exist so `Mm::fork` sees the written pages, and increments `HostRegion::io_write_pins` so
    /// concurrent `Mm::fork` copies instead of lending or sharing the region.
    /// When `write` is false (host `pwrite` reading from guest memory), it stops before any
    /// `cow.borrowed` page so an owner's concurrent CoW recall cannot overwrite pinned bytes.
    pub(crate) fn pin_io(&self, addr: u64, len: usize, write: bool) -> PinnedRange {
        if self.native_pid.is_some() {
            return PinnedRange {
                io: PinnedIo::new(write),
                len: 0,
                faulted: false,
            };
        }
        let mut io = PinnedIo::new(write);
        let mut total = 0usize;
        let mut faulted = false;
        let need = if write { prot::WRITE } else { prot::READ };

        while total < len && io.span_count() < MAX_PIN_SPANS {
            let Some(cur) = addr.checked_add(total as u64) else {
                faulted = true;
                break;
            };
            let Some((&s, v)) = self
                .vmas
                .range(..=cur)
                .next_back()
                .filter(|&(&s, v)| cur < s + v.len)
            else {
                faulted = true;
                break;
            };
            let p = mmu_prot(v.prot);
            let vma_end = s + v.contents_len().min(v.len);
            if cur >= vma_end || p == 0 || p & need != need {
                // An unread FUSE `Fill` page is not an EFAULT: fall back to `IoScratch` so
                // `Mm::read`/`Mm::write` raises `FUSE_RETRY` cleanly.
                faulted = !(v.fill.is_some() && v.unread(s, cur).is_some());
                break;
            }
            if v.fill.is_some()
                || v.pages.is_some()
                || v.reserved()
                || v.foreign()
                || v.region.gpu.is_some()
                || (write && v.cow)
            {
                break;
            }
            let remain = len - total;
            let mut want_end = cur
                .checked_add(remain as u64)
                .map_or(vma_end, |e| e.min(vma_end));
            let mut stop_after = false;

            if v.backing == Backing::Anonymous {
                let page = cur & !(PAGE_SIZE - 1);
                if write {
                    if self.prepare_anon_write(s, v).is_err() {
                        break;
                    }
                    let has_cow = {
                        let c = self.cow.borrow();
                        c.has_borrowed_in(page, want_end) || c.has_lent_in(page, want_end)
                    };
                    if has_cow {
                        let cap = cur.saturating_add(COW_PIN_MAX as u64);
                        if want_end > cap {
                            want_end = cap;
                            stop_after = true;
                        }
                        let stop_page = want_end.next_multiple_of(PAGE_SIZE);
                        if self.cow_settle(page, stop_page).is_err() {
                            break;
                        }
                    }
                    if self.ensure_anon_present(s, v, page, want_end).is_err() {
                        break;
                    }
                } else {
                    // Never pin an owner's borrowed page across `Cx::unlocked` for `pwrite`: a
                    // concurrent recall by the owner could let the owner overwrite its page while
                    // our unlocked `pwrite` reads it.
                    if let Some((bp, _)) = self.first_borrowed_in(page, want_end) {
                        if bp == page {
                            break;
                        }
                        want_end = bp;
                        stop_after = true;
                    }
                }
            } else if write && v.is_memfd_private_file() {
                let page = cur & !(PAGE_SIZE - 1);
                if self.prepare_memfd_private_write(s, v, page).is_err() {
                    break;
                }
            }

            let chunk = (want_end - cur) as usize;
            // SAFETY: `[cur, want_end)` lies inside `v`'s backed contents.
            let ptr = unsafe { v.host.add((cur - s) as usize) };
            io.push(PinnedSpan {
                region: v.region.clone(),
                ptr,
                len: chunk,
            });
            total += chunk;
            if stop_after {
                break;
            }
        }

        PinnedRange {
            io,
            len: total,
            faulted,
        }
    }

    /// The host pointer the kernel layer finds for guest address `addr` through the page table,
    /// requiring the permissions in `need`; if there is no entry yet it is filled on demand first
    /// ([`Mm::fault_in`]). Does not handle copy-on-write (see [`Mm::for_each_page`]).
    pub fn translate(&self, addr: u64, need: u32) -> Option<NonNull<u8>> {
        self.mmu.translate(addr, need).or_else(|| {
            self.fault_in(addr, need)
                .then(|| self.mmu.translate(addr, need))?
        })
    }

    /// Reads a NUL-terminated string (without the NUL) into `buf` when it fits within `buf.len()`
    /// (and at most `max` bytes). Returns `Ok(Some(len))` when it fits, `Ok(None)` when the string
    /// exceeds `buf.len()` (still within `max`), or `Err(ENAMETOOLONG / EFAULT / FUSE_RETRY)`.
    pub fn read_cstr_into(
        &self,
        addr: u64,
        buf: &mut [u8],
        max: usize,
    ) -> Result<Option<usize>, Errno> {
        if let Some(pid) = self.native_pid {
            return crate::native::vm_read_cstr_into(pid, addr, buf, max);
        }
        let cap = buf.len().min(max);
        let mut out_len = 0;
        let mut cur = addr;
        loop {
            let chunk = (PAGE_SIZE - cur % PAGE_SIZE) as usize;
            let host = self
                .translate(cur, prot::READ)
                .ok_or_else(|| self.miss(cur, prot::READ))?;
            // SAFETY: translate guarantees this page stays valid for the duration of this call.
            let bytes = unsafe { std::slice::from_raw_parts(host.as_ptr(), chunk) };
            if let Some(n) = bytes.iter().position(|&b| b == 0) {
                let total = out_len + n;
                if total > max {
                    return Err(Errno::ENAMETOOLONG);
                }
                if total > buf.len() {
                    return Ok(None);
                }
                buf[out_len..total].copy_from_slice(&bytes[..n]);
                return Ok(Some(total));
            }
            let total = out_len + chunk;
            if total > max {
                return Err(Errno::ENAMETOOLONG);
            }
            if total > cap {
                return Ok(None);
            }
            buf[out_len..total].copy_from_slice(bytes);
            out_len = total;
            cur = cur.checked_add(chunk as u64).ok_or(Errno::EFAULT)?;
        }
    }

    /// Reads a NUL-terminated string (without the NUL), at most `max` bytes; ENAMETOOLONG if
    /// longer.
    pub fn read_cstr(&self, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
        if let Some(pid) = self.native_pid {
            return crate::native::vm_read_cstr(pid, addr, max);
        }
        let mut out = Vec::new();
        let mut cur = addr;
        loop {
            let chunk = (PAGE_SIZE - cur % PAGE_SIZE) as usize;
            let host = self
                .translate(cur, prot::READ)
                .ok_or_else(|| self.miss(cur, prot::READ))?;
            // SAFETY: translate guarantees this page stays valid for the duration of this call
            let bytes = unsafe { std::slice::from_raw_parts(host.as_ptr(), chunk) };
            if let Some(n) = bytes.iter().position(|&b| b == 0) {
                out.extend_from_slice(&bytes[..n]);
                return if out.len() > max {
                    Err(Errno::ENAMETOOLONG)
                } else {
                    Ok(out)
                };
            }
            out.extend_from_slice(bytes);
            if out.len() > max {
                return Err(Errno::ENAMETOOLONG);
            }
            cur = cur.checked_add(chunk as u64).ok_or(Errno::EFAULT)?;
        }
    }

    /// The kernel itself writing into guest memory, such as loading a program or building the
    /// initial stack. Requires only that it be mapped, without checking permissions, so host
    /// memory is found by VMA: `PROT_NONE` pages are not in the page table. The part of a file
    /// mapping past the end of the file cannot be written.
    pub(crate) fn write_kernel(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        if let Some(pid) = self.native_pid {
            return crate::native::vm_write(pid, addr, data);
        }
        // Write the VMA's own host memory directly: copy-on-write pages are first replaced by our
        // own, and file mappings sharing host memory with other address spaces first copy their
        // own
        let end = page_up(addr.saturating_add(data.len() as u64)).unwrap_or(u64::MAX);
        // The pages of a mapping read on demand are read first: the write keeps the rest of them
        if let Some(w) = self
            .fills
            .then(|| self.first_unread(addr, data.len() as u64, 0))
            .flatten()
        {
            return Err(request_fill(w));
        }
        // Verify the entire range lies within mapped contents before settling CoW, unsharing, or
        // mutating any bytes (e.g., an unaligned PTRACE_POKE straddling EOF must not leave a
        // partial write).
        let write_end = addr.checked_add(data.len() as u64).ok_or(Errno::EFAULT)?;
        let mut check = addr;
        while check < write_end {
            let (&s, v) = self
                .vmas
                .range(..=check)
                .next_back()
                .filter(|&(&s, v)| check < s + v.contents_len())
                .ok_or(Errno::EFAULT)?;
            check = s + v.contents_len();
        }
        self.cow_settle(addr & !(PAGE_SIZE - 1), end)?;
        let first = self
            .vmas
            .range(..=addr)
            .next_back()
            .map_or(addr, |(&s, _)| s);
        let shared: Vec<u64> = self
            .vmas
            .range(first..end)
            .filter(|(_, v)| v.cow)
            .map(|(&s, _)| s)
            .collect();
        for s in shared {
            self.unshare(s)?;
        }
        // A reservation (PROT_NONE, a tracer forcing a write): the pages written are split off and
        // given host memory
        let lo = addr & !(PAGE_SIZE - 1);
        if self
            .vmas
            .range(first..end)
            .any(|(&s, v)| v.reserved() && s + v.len > lo)
        {
            self.split_at(lo);
            self.split_at(end);
            let reserved: Vec<u64> = self
                .vmas
                .range(lo..end)
                .filter(|(_, v)| v.reserved())
                .map(|(&s, _)| s)
                .collect();
            for s in reserved {
                self.back_reserved(s, false)?;
            }
        }
        let mut done = 0;
        while done < data.len() {
            let cur = addr.checked_add(done as u64).ok_or(Errno::EFAULT)?;
            let (&s, v) = self
                .vmas
                .range(..=cur)
                .next_back()
                .filter(|&(&s, v)| cur < s + v.contents_len())
                .ok_or(Errno::EFAULT)?;
            let chunk = ((s + v.contents_len() - cur) as usize).min(data.len() - done);
            if let Some(t) = &v.pages {
                let mut page = cur & !(PAGE_SIZE - 1);
                let end = (cur + chunk as u64).next_multiple_of(PAGE_SIZE);
                while page < end {
                    let len = (end - page).min(LEAF_SPAN);
                    let (admitted, _) = t
                        .admit(v, page - s, len, len, true)
                        .map_err(|_| Errno::EFAULT)?;
                    page += admitted;
                }
            }
            if v.backing == Backing::Shared
                && let Some(fill) = &v.fill
            {
                let at = v.offset() + cur - s;
                fill.track(at / PAGE_SIZE, (at + chunk as u64).div_ceil(PAGE_SIZE))?;
            }
            self.prepare_anon_write(s, v)?;
            self.prepare_memfd_private_write(s, v, cur & !(PAGE_SIZE - 1))?;
            let was_ro = Self::is_ro_source(v);
            v.written.set(true);
            v.relro_hash.set(None);
            v.ro_prefilled.set(false);
            if was_ro {
                self.ro_changed = true;
            }
            if v.prot & prot::EXEC != 0 && !ExecChanges::is_private_vma(self.vdso_range(), s, v) {
                self.exec_changes.mark_full();
            }
            // Pages with contents in private anonymous memory must have entries
            // (Mm::touched_windows); PROT_NONE ones get permission 0
            if v.backing == Backing::Anonymous {
                let lo = cur & !(PAGE_SIZE - 1);
                let hi = page_up(cur + chunk as u64).unwrap_or(s + v.len);
                // SAFETY: [lo, hi) is inside this VMA, which holds the host memory
                let host = unsafe { v.host.add((lo - s) as usize) };
                unsafe { self.mmu.fill_shared(lo, host, hi - lo, v.prefill_prot()) }
                    .map_err(map_err)?;
            }
            // Read-only non-memfd PrivateFile VMAs may be mirrored in the Direct Arena via an
            // independent `MAP_PRIVATE` mapping of `fd`; unmirror before modifying `v.host` so
            // Tier 1 never reads stale file contents.
            let unmirror_len = (self.direct_arena.is_some()
                && v.backing == Backing::PrivateFile
                && !v.region.is_memfd())
            .then_some(v.len);
            if let Some(v_len) = unmirror_len {
                self.arena_unmirror(s, v_len);
            }
            let host = self.vmas[&s].host;
            // SAFETY: [cur, cur + chunk) is in the part of this VMA with contents, and it holds
            // the host memory
            unsafe {
                std::ptr::copy_nonoverlapping(
                    data[done..].as_ptr(),
                    host.as_ptr().add((cur - s) as usize),
                    chunk,
                )
            };
            done += chunk;
        }
        Ok(())
    }

    /// A tracer forcing a write (PTRACE_POKETEXT, `/proc/<pid>/mem`, Linux's `FOLL_FORCE`):
    /// private mappings without write permission can be written too (a program's code segment:
    /// setting breakpoints), by copying them into our own; shared mappings without write
    /// permission cannot. Translations of what was written are invalidated, and the threads using
    /// this address space flush their TLBs first; `current` is the writing thread (no effect when
    /// it is not in this address space).
    pub(crate) fn write_force(
        &mut self,
        addr: u64,
        data: &[u8],
        current: &Arc<TaskSync>,
    ) -> Result<(), Errno> {
        if let Some(pid) = self.native_pid {
            return crate::native::vm_write(pid, addr, data);
        }
        let end = addr.checked_add(data.len() as u64).ok_or(Errno::EFAULT)?;
        let mut cur = addr;
        while cur < end {
            let (&s, v) = self
                .vmas
                .range(..=cur)
                .next_back()
                .filter(|&(&s, v)| cur < s + v.len)
                .ok_or(Errno::EFAULT)?;
            if v.backing == Backing::Shared && v.prot & prot::WRITE == 0 {
                return Err(Errno::EFAULT);
            }
            cur = s + v.len;
        }
        self.write_kernel(addr, data)?;
        let page = addr & !(PAGE_SIZE - 1);
        self.invalidate_code(page, page_up(end).unwrap_or(u64::MAX) - page);
        self.sync(current);
        Ok(())
    }

    /// The key of the futex at `addr` (Linux's `get_futex_key`; `private` is an operation with
    /// `FUTEX_PRIVATE_FLAG`). A private operation's key is this address space and the address,
    /// whatever is mapped there or not (Linux only checks that the address is a user one, so a
    /// private wake on an unmapped address wakes nobody); None outside the address space. Other
    /// operations need a readable page (None when there is none): private memory is keyed the
    /// same way, shared anonymous memory by its host address and shared file mappings by file and
    /// offset, which every process mapping them sees alike.
    pub fn futex_key(&self, addr: u64, private: bool) -> Option<crate::futex::Key> {
        use crate::futex::Key;
        if private {
            return (addr.checked_add(4)? <= 1 << VA_BITS).then_some(Key::Private {
                mm: self.id,
                addr,
                shared: false,
            });
        }
        let host = self.translate(addr, prot::READ)?;
        let (&start, v) = self.vmas.range(..=addr).next_back()?;
        Some(match (v.backing, v.file_id) {
            (Backing::Shared, Some((dev, ino, offset))) if !private => Key::File {
                dev,
                ino,
                offset: offset + (addr - start),
            },
            (Backing::Shared, None) if !private => Key::Host(host.as_ptr() as usize),
            _ => Key::Private {
                mm: self.id,
                addr,
                shared: !private,
            },
        })
    }

    // ---- Memory syscalls ----

    pub(crate) fn inherited_mdwe(&self) -> u8 {
        if self.mdwe & mdwe::NO_INHERIT != 0 {
            0
        } else {
            self.mdwe
        }
    }

    pub(crate) fn mdwe_refuse_exec_gain(&self) -> bool {
        self.mdwe & mdwe::REFUSE_EXEC_GAIN != 0
    }

    pub(crate) fn check_mmap_prot(&self, prot: u32) -> Result<(), Errno> {
        let wx = prot::WRITE | prot::EXEC;
        if self.mdwe_refuse_exec_gain() && prot & wx == wx {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    /// Implements mmap(2). `file` is the host fd, the file offset, and whether the file was opened
    /// for writing.
    pub fn mmap(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        file: Option<(i32, u64, bool)>,
    ) -> Result<u64, Errno> {
        self.map(addr, len, prot, flags, file, None)
    }

    /// mmap(2) of a file read on demand ([`Fill`]) from file offset `offset`: its pages get
    /// entries only once read.
    pub fn mmap_fill(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        (fill, offset): (Rc<Fill>, u64),
    ) -> Result<u64, Errno> {
        let file = Some((fill.fd(), offset, fill.source.borrow().writable()));
        self.map(addr, len, prot, flags, file, Some(FileSource::Fuse(fill)))
    }

    /// Maps a range owned by the GPU backend directly into the guest page table.
    pub(crate) fn mmap_gpu(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        mapping: Arc<dyn crate::gpu::Mapping>,
    ) -> Result<u64, Errno> {
        let len = page_up(len).filter(|&n| n != 0).ok_or(Errno::EINVAL)?;
        self.check_mmap_prot(prot)?;
        if len > mapping.size() as u64
            || !mapping
                .base()
                .as_ptr()
                .addr()
                .is_multiple_of(PAGE_SIZE as usize)
        {
            return Err(Errno::EINVAL);
        }
        let start = self.mapping_address(addr, len, flags, None)?;
        let host = mapping.base();
        let region = Arc::new(HostRegion {
            return_to: None,
            base: host,
            len: len as usize,
            anonymous: None,
            used_start: AtomicUsize::new(0),
            used_end: AtomicUsize::new(0),
            io_write_pins: AtomicU32::new(0),
            memfd_written: AtomicBool::new(false),
            reserved: false,
            foreign: false,
            gpu: Some(mapping),
            arena_backing: None,
        });
        self.insert(start, len, len, prot, Backing::Shared, true, region, host)?;
        self.deny_exec(start, len);
        Ok(start)
    }

    /// Returns the canonical slot key for a glibc `ld-linux-aarch64` aligned segment reservation
    /// (`mmap(NULL, span + p_align, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_DENYWRITE, -1, 0)`)
    /// corresponding to an open non-ephemeral regular ELF library host descriptor `fd`.
    pub(crate) fn canonical_reserve_key_for_fd(fd: i32, reserve_len: u64) -> Option<u64> {
        let st = appine_hal::fstat(fd).ok()?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        let (ctime, mtime, size) = content::disk_version(&st, st.st_dev, st.st_ino)?;
        crate::loader::canonical_library_reserve_key(
            fd,
            (st.st_dev, st.st_ino, ctime, mtime, size),
            reserve_len,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn canonical_key_for_map(
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        shared: bool,
        file: Option<(i32, u64, bool)>,
        st: Option<&libc::stat>,
        disk_content: Option<(u64, u64, u64)>,
    ) -> Option<u64> {
        if addr != 0
            || flags & (flags::MAP_FIXED | flags::MAP_FIXED_NOREPLACE) != 0
            || shared
            || prot & prot::READ == 0
        {
            return None;
        }
        let (fd, 0, _) = file? else {
            return None;
        };
        let s = st?;
        if (s.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        let (ctime, mtime, size) = disk_content?;
        crate::loader::canonical_library_key(fd, (s.st_dev, s.st_ino, ctime, mtime, size), len)
    }

    fn mapping_address(
        &mut self,
        addr: u64,
        len: u64,
        flags: u32,
        canonical_key: Option<u64>,
    ) -> Result<u64, Errno> {
        let fixed = flags & (flags::MAP_FIXED | flags::MAP_FIXED_NOREPLACE) != 0;
        Ok(if fixed {
            if !addr.is_multiple_of(PAGE_SIZE)
                || addr.checked_add(len).is_none_or(|e| e > 1 << VA_BITS)
            {
                return Err(Errno::EINVAL);
            }
            if !self.is_free(addr, len) {
                if flags & flags::MAP_FIXED_NOREPLACE != 0 {
                    return Err(Errno::EEXIST);
                }
                self.munmap(addr, len)?;
            }
            addr
        } else {
            // As with Linux's round_hint_to_min, a hint below mmap_min_addr is raised to it
            let hint = match addr & !(PAGE_SIZE - 1) {
                0 => 0,
                h => h.max(mmap_min()),
            };
            if hint != 0 && self.hint_fits(hint, len) {
                hint
            } else if let Some(key) = canonical_key
                && let Some(slot) = self.find_canonical_free(key, len)
            {
                slot
            } else {
                self.find_free(len).ok_or(Errno::ENOMEM)?
            }
        })
    }

    pub(crate) fn map(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        file: Option<(i32, u64, bool)>,
        source: Option<FileSource>,
    ) -> Result<u64, Errno> {
        self.map_with_canonical_key(addr, len, prot, flags, file, source, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn map_with_canonical_key(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        file: Option<(i32, u64, bool)>,
        source: Option<FileSource>,
        reserve_canonical_key: Option<u64>,
    ) -> Result<u64, Errno> {
        let pinned = matches!(source, Some(FileSource::PinnedStore | FileSource::Tmpfs(_)));
        let ephemeral = matches!(source, Some(FileSource::Ephemeral));
        let (fill, tmpfs) = match source {
            Some(FileSource::Fuse(fill)) => (Some(fill), None),
            Some(FileSource::Tmpfs(mapping)) => (None, Some(mapping)),
            None | Some(FileSource::PinnedStore | FileSource::Ephemeral) => (None, None),
        };
        let len = page_up(len).filter(|&l| l != 0).ok_or(Errno::EINVAL)?;
        self.check_mmap_prot(prot)?;
        let kind = flags & flags::MAP_TYPE;
        let shared = kind == flags::MAP_SHARED;
        let droppable = kind == flags::MAP_DROPPABLE;
        if droppable {
            if !flags::valid_droppable(flags) || file.is_some() {
                return Err(Errno::EINVAL);
            }
        } else if !shared && kind != flags::MAP_PRIVATE {
            return Err(Errno::EINVAL);
        }
        let noreserve = droppable || flags & flags::MAP_NORESERVE != 0;

        let st = file.and_then(|(fd, ..)| appine_hal::fstat(fd).ok());
        let file_id = st
            .as_ref()
            .zip(file)
            .map(|(s, (_, offset, _))| (s.st_dev, s.st_ino, offset));
        let raw_version = st
            .as_ref()
            .filter(|_| !shared && fill.is_none() && tmpfs.is_none())
            .and_then(|s| content::disk_version(s, s.st_dev, s.st_ino));
        let disk_content = if ephemeral { None } else { raw_version };
        let content = raw_version.and_then(content::outside_racy_window);
        let canonical_key = reserve_canonical_key.or_else(|| {
            Self::canonical_key_for_map(
                addr,
                len,
                prot,
                flags,
                shared,
                file,
                st.as_ref(),
                disk_content,
            )
        });
        let start = self.mapping_address(addr, len, flags, canonical_key)?;
        #[allow(clippy::unnecessary_cast)]
        let bundled_libc = if !shared && prot & prot::EXEC != 0 && prot & prot::WRITE == 0 {
            file.zip(file_id).zip(content).and_then(
                |(((fd, _, _), (dev, ino, _)), (ctime, size))| {
                    crate::loader::bundled_libc(fd, (dev as u64, ino as u64, ctime, size))
                },
            )
        } else {
            None
        };
        // The host mapping is shared with other address spaces (FileMaps)
        let mut cached = false;
        let (backing, may_write, region, host) = match file {
            None => {
                // MAP_NORESERVE skips accounting for shared anonymous memory too (Linux's
                // shmem_acct_size checks VM_NORESERVE)
                let reserve = prot & prot::WRITE != 0 && !noreserve;
                // A grows-down mapping must grow downwards inside its host memory
                // ([`Mm::extend_down`]), not just be reserved
                let (region, host) = if shared || flags & flags::MAP_GROWSDOWN != 0 {
                    self.new_anonymous_for_mm(len, reserve)?
                } else if !droppable
                    && prot & (prot::READ | prot::WRITE) != 0
                    && let Some(arena) = &self.direct_arena
                    && let Some(region) = arena.peek_retained_exact::<HostRegion>(start, len)
                {
                    let base = region.base;
                    (region, base)
                } else {
                    self.private_anonymous_for_mm(len, prot, reserve)?
                };
                let backing = if shared {
                    Backing::Shared
                } else {
                    Backing::Anonymous
                };
                (backing, true, region, host)
            }
            Some((fd, offset, writable)) => {
                if !offset.is_multiple_of(PAGE_SIZE) {
                    return Err(Errno::EINVAL);
                }
                let host_len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
                let backing = if shared {
                    Backing::Shared
                } else {
                    Backing::PrivateFile
                };
                // A read-only private mapping with a trusted version: all address spaces share one
                // host mapping (FileMaps). Verified bundled musl maps its immutable memfd snapshot
                // under the snapshot's own (dev, ino) so it never aliases unverified mappings of
                // the original file.
                let key = if let Some(libc) = &bundled_libc {
                    let (dev, ino) = libc.snapshot_id();
                    Some([dev, ino, offset, len, 0, libc.size()])
                } else {
                    st.as_ref()
                        .zip(content)
                        .filter(|_| !shared && prot & prot::WRITE == 0)
                        .map(|(s, (ctime, size))| {
                            #[allow(clippy::unnecessary_cast)]
                            let (dev, ino) = (s.st_dev as u64, s.st_ino as u64);
                            [dev, ino, offset, len, ctime, size]
                        })
                };
                if let Some((region, host)) = key.as_ref().and_then(|k| self.files.get(k)) {
                    cached = true;
                    (backing, true, region, host)
                } else {
                    // Cached views can outlive every guest VMA. Use an independent open
                    // description so the cache cannot keep a store mapping's flock.
                    use std::os::fd::AsRawFd;
                    let (mapping, cache_key) = if let Some(libc) = &bundled_libc {
                        (libc.map(offset, host_len), key)
                    } else if key.is_some()
                        && let Ok(view) = std::fs::File::open(format!("/proc/self/fd/{fd}"))
                    {
                        (
                            appine_hal::map_file_read_only(view.as_raw_fd(), offset, host_len),
                            key,
                        )
                    } else {
                        (
                            appine_hal::map_file(fd, offset, host_len, shared, writable),
                            None,
                        )
                    };
                    let m = mapping.map_err(Errno)?;
                    let region = HostRegion::file(m.base, m.len);
                    if let Some(key) = cache_key {
                        self.files.insert(key, region.clone(), m.ptr);
                        cached = true;
                    }
                    (backing, !shared || writable, region, m.ptr)
                }
            }
        };
        if prot & prot::WRITE != 0 && !may_write {
            return Err(Errno::EACCES);
        }
        let file_len = match file {
            _ if fill.is_some() => 0,
            Some((_, offset, _)) => extent(st.as_ref().map_or(0, |s| s.st_size), offset, len),
            None => len,
        };
        let (region, host) = if prot & prot::WRITE != 0
            && !cached
            && !region.is_memfd()
            && self.private_file_memfd_eligible(backing, fill.is_some(), tmpfs.is_some(), len)
            && let Some(m) = Self::make_private_file_memfd(host, len, file_len, false)
        {
            drop(region);
            m
        } else {
            (region, host)
        };
        let dup = match file {
            Some((fd, offset, _)) if shared || fill.is_none() => {
                let private_inode = file_id.filter(|_| !shared).map(|(dev, ino, _)| (dev, ino));
                // SAFETY: the mapping's input fd stays open for this call.
                let fd = unsafe { BorrowedFd::borrow_raw(fd) };
                Some((self.retain_file(fd, private_inode, pinned)?, offset))
            }
            _ => None,
        };
        let track = tmpfs.is_some()
            || backing == Backing::PrivateFile && fill.is_none() && !appine_hal::pagemap_readable();
        let mut v = self.new_vma(start, len, file_len, prot, backing, may_write, region, host);
        v.pages = track.then(|| FilePages::new(tmpfs, BTreeSet::new()));
        v.snapshot = bundled_libc.is_some();
        v.file_id = file_id;
        v.content = content;
        v.disk_content = disk_content;
        v.cow = cached;
        v.file = dup;
        v.droppable = droppable;
        v.wipeonfork = droppable;
        v.dontdump = droppable;
        v.locked = !droppable && (v.locked || flags & flags::MAP_LOCKED != 0);
        v.growsdown = backing == Backing::Anonymous && flags & flags::MAP_GROWSDOWN != 0;
        v.noreserve = noreserve;
        v.accounted &= !v.noreserve;
        let has_fill = fill.is_some();
        v.fill = fill;
        if backing == Backing::Anonymous {
            let left = self
                .vmas
                .range(..start)
                .next_back()
                .filter(|&(&s, l)| s + l.len == start && can_merge(l, &v))
                .map(|(_, l)| l);
            let right = self.vmas.get(&(start + len)).filter(|r| can_merge(&v, r));
            let inherits_anon_vma = left.is_some_and(|l| l.has_anon_vma.get() || l.was_written())
                || right.is_some_and(|r| r.has_anon_vma.get() || r.was_written());
            v.has_anon_vma.set(inherits_anon_vma);
            v.probe_writes.set(
                !v.growsdown
                    && prot & prot::WRITE != 0
                    && len <= EAGER_MAX
                    && ((v.region.is_memfd() && !v.droppable)
                        || (!v.region.is_memfd() && anon_pagemap().is_some()))
                    && (inherits_anon_vma || left.is_none() && right.is_none()),
            );
        }
        self.insert_vma(start, v)?;
        if shared
            && !has_fill
            && let (Some((fd, _, true)), Some(s)) = (file, &st)
            && s.st_nlink > 0
        {
            content::writably_shared(fd, s.st_dev, s.st_ino);
        }
        self.fills |= has_fill;
        if let (Some(libc), Some((_, offset, _))) = (bundled_libc, file) {
            let before = self.memops.len();
            libc.register(offset, start, len, &mut self.memops);
            self.memops_dirty |= self.memops.len() != before;
        }
        Ok(start)
    }

    /// Reuse a private mapping's read descriptor across the fork family. Shared mappings keep
    /// their own descriptor so its access mode matches the file that was mapped.
    fn retain_file(
        &self,
        fd: BorrowedFd<'_>,
        private_inode: Option<(u64, u64)>,
        pinned: bool,
    ) -> Result<Rc<OwnedFd>, Errno> {
        if let Some(key) = private_inode
            && let Some(retained) = self
                .private_files
                .borrow()
                .get(&key)
                // An ELF segment can have retained this inode without a store mapping pin.
                .filter(|entry| !pinned || entry.pinned)
                .and_then(|entry| entry.fd.upgrade())
        {
            return Ok(retained);
        }
        let retained = Rc::new(
            fd.try_clone_to_owned()
                .map_err(|e| Errno(e.raw_os_error().unwrap_or(libc::EMFILE)))?,
        );
        if let Some(key) = private_inode {
            let mut files = self.private_files.borrow_mut();
            if files.len() == files.capacity() {
                files.retain(|_, entry| entry.fd.strong_count() > 0);
            }
            files.insert(
                key,
                PrivateFile {
                    fd: Rc::downgrade(&retained),
                    pinned,
                },
            );
        }
        Ok(retained)
    }

    /// Marks the mapping starting at `start` as growing downwards (a private anonymous mapping
    /// with `MAP_GROWSDOWN`).
    #[cfg(test)]
    pub fn set_growsdown(&mut self, start: u64) {
        if let Some(v) = self.vmas.get_mut(&start) {
            v.growsdown = true;
        }
    }

    /// Mappings starting in `[start, start + len)` may never become writable (shared mappings of
    /// /dev/zero opened read-only).
    pub fn deny_write(&mut self, start: u64, len: u64) {
        let mut changed_shared = false;
        for (_, v) in self.vmas.range_mut(start..start.saturating_add(len)) {
            changed_shared |= v.backing == Backing::Shared && v.may_write;
            v.may_write = false;
        }
        if changed_shared {
            self.note_shared_maps();
        }
    }

    /// Mappings starting in `[start, start + len)` may never become executable (files on a noexec
    /// mount).
    pub fn deny_exec(&mut self, start: u64, len: u64) {
        for (_, v) in self.vmas.range_mut(start..start.saturating_add(len)) {
            v.may_exec = false;
        }
    }

    /// mremap(`MREMAP_DONTUNMAP`): the contents move to a new address (`fixed`, or a newly found
    /// range), and a mapping with the same permissions, no longer locked, stays at the old address.
    /// Like Linux since 5.13 it supports every mapping, and the old address behaves as if its page
    /// table were dropped: a private anonymous mapping becomes empty; a shared mapping (file or
    /// anonymous) shares the same host memory with the new address, as if re-read from the file
    /// or the shared memory afterwards; a private file mapping is left empty, and the caller maps
    /// the file again from the returned [`Refill`].
    pub fn mremap_dontunmap(
        &mut self,
        old: u64,
        len: u64,
        fixed: Option<u64>,
    ) -> Result<(u64, Vec<Refill>), Errno> {
        let len = page_up(len).filter(|&l| l != 0).ok_or(Errno::EINVAL)?;
        if !old.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let end = old.checked_add(len).ok_or(Errno::EINVAL)?;
        self.prepare_remap(old, end, fixed, len)?;
        self.move_room(2)?;
        if let Some(d) = fixed {
            self.munmap(d, len)?;
        }
        if !self.in_one_vma(old, end) {
            return Err(Errno::EFAULT);
        }
        let dst = match fixed {
            Some(d) => d,
            None => self.find_free(len).ok_or(Errno::ENOMEM)?,
        };
        // Count the retained backing runs before splitting either endpoint.
        let (&first, mut prev) = self.vmas.range(..=old).next_back().unwrap();
        let vma_start = self.vma_start(first);
        let vma_end = self.vma_end(first);
        let whole_vma = old == vma_start && end == vma_end;
        let mut bounds = vec![old];
        for (&s, v) in self.vmas.range(first + 1..end) {
            if !Self::same_remnant(prev, v) {
                bounds.push(s);
            }
            prev = v;
        }
        self.room_for(self.splits(&[old, end]) + bounds.len())?;
        bounds.push(end);
        self.split_at(old);
        self.split_at(end);
        let (mut remnants, mut refill) = (Vec::new(), Vec::new());
        for pair in bounds.windows(2) {
            let (s, stop) = (pair[0], pair[1]);
            let len = stop - s;
            let v = &self.vmas[&s];
            let mut remnant = v.clone();
            remnant.len = len;
            remnant.locked = false;
            // Linux 6.1's `move_vma` unlinks `anon_vma` only on a whole-VMA move and retains the
            // old `vm_pgoff`.
            if whole_vma {
                remnant.anon = 0;
                remnant.has_anon_vma.set(false);
            }
            match v.backing {
                Backing::Anonymous => {
                    (remnant.region, remnant.host) = self.private_anonymous_for_mm(
                        len,
                        v.prot,
                        v.prot & prot::WRITE != 0 && !v.noreserve,
                    )?;
                    remnant.file_len = len;
                    remnant.written.set(false);
                }
                Backing::Shared => {
                    remnant.file_len = self.vmas.range(s..stop).map(|(_, v)| v.file_len).sum();
                }
                Backing::PrivateFile if v.fill.is_some() => {
                    (remnant.region, remnant.host) = Self::fill_host(v, v.offset(), len)?;
                    remnant.cow = false;
                    remnant.written.set(v.prot & prot::WRITE != 0);
                }
                Backing::PrivateFile => {
                    refill.push(Refill {
                        start: s,
                        len,
                        prot: v.prot,
                        ino: v.ino,
                        offset: v.offset(),
                        name: v.name.clone(),
                        mnt: v.mnt.as_ref().map(|m| m.0),
                        flags: VmaFlags::of(&remnant),
                        file: v.file.as_ref().map(|(fd, _)| fd.clone()),
                        tmpfs: v.tmpfs().cloned(),
                        ephemeral: v.disk_content.is_none(),
                        unchanged_exec: UnchangedExec::from_vma(v, len),
                        interp_open: v.interp_open.clone(),
                    });
                    continue;
                }
            }
            remnants.push((s, remnant));
        }
        self.move_range(old, len, dst)?;
        if !whole_vma {
            // Linux 6.1's `move_vma` clears VM_LOCKED across the entire old VMA.
            // `[old, end)` has moved to `dst`, which is disjoint from `[vma_start, vma_end)`.
            for (_, v) in self.vmas.range_mut(vma_start..vma_end) {
                v.locked = false;
            }
        }
        for (s, v) in remnants {
            // The preflight reserved these slots. `move_vma` does not merge the old VMA with
            // adjacent neighbours outside the source VMA.
            self.install_vma(s, v)?;
        }
        Ok((dst, refill))
    }

    /// Adjacent pieces of one Linux VMA can leave one remnant if it can represent both
    /// sets of pins and, for a shared alias, one continuous host span and accessible prefix.
    fn same_remnant(a: &Vma, b: &Vma) -> bool {
        if a.backing == Backing::Anonymous {
            return true;
        }
        let fd = |v: &Vma| v.file.as_ref().map(|(f, _)| Rc::as_ptr(f));
        if fd(a) != fd(b)
            || a.tmpfs().map(Rc::as_ptr) != b.tmpfs().map(Rc::as_ptr)
            || a.interp_open.as_ref().map(Rc::as_ptr) != b.interp_open.as_ref().map(Rc::as_ptr)
            || a.mnt.as_ref().map(|m| m.0) != b.mnt.as_ref().map(|m| m.0)
            || a.disk_content.is_none() != b.disk_content.is_none()
        {
            return false;
        }
        a.backing != Backing::Shared
            || Arc::ptr_eq(&a.region, &b.region)
                && a.host.as_ptr().wrapping_add(a.len as usize) == b.host.as_ptr()
                && a.shm == b.shm
                && (a.file_len == a.len || b.file_len == 0)
    }

    /// Implements mremap(2): `fixed` is the `MREMAP_FIXED` target address. When growing it first
    /// tries to extend in place, and otherwise moves to a new address (`may_move`): moving copies
    /// no data, it only maps the same host memory at the new address. Shared anonymous mappings
    /// retain their original backing extent. File mappings continue at the next file offset.
    #[cfg(test)]
    pub fn mremap(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        may_move: bool,
        fixed: Option<u64>,
    ) -> Result<u64, Errno> {
        self.mremap_limited(old, old_len, new_len, may_move, fixed, u64::MAX)
    }

    /// Like [`Mm::mremap`], also enforcing `memlock_limit` (`RLIMIT_MEMLOCK`, or `u64::MAX` with
    /// `CAP_IPC_LOCK`) when growing or duplicating a locked VMA (Linux 6.1's `vma_to_resize`
    /// returns `EAGAIN`).
    pub fn mremap_limited(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        may_move: bool,
        fixed: Option<u64>,
        memlock_limit: u64,
    ) -> Result<u64, Errno> {
        let old_len = page_up(old_len).ok_or(Errno::EINVAL)?;
        let new_len = page_up(new_len).filter(|&l| l != 0).ok_or(Errno::EINVAL)?;
        let old_end = old.checked_add(old_len).ok_or(Errno::EINVAL)?;
        if !old.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        if old_len == 0 {
            return self.duplicate(old, new_len, may_move, fixed, memlock_limit);
        }
        self.prepare_remap(old, old_end, fixed, new_len)?;
        let grow = new_len.saturating_sub(old_len);
        if let Some(dst) = fixed {
            // mremap_to's margin: unmapping the target and the shrunk tail may each split a VMA
            self.move_room(2)?;
            self.munmap(dst, new_len)?;
            if new_len < old_len {
                self.munmap(old + new_len, old_len - new_len)?;
            }
            let kept = old_len.min(new_len);
            if !self.in_one_vma(old, old + kept) {
                return Err(Errno::EFAULT);
            }
            let ext = if grow > 0 {
                let (&start, tail) = self.vmas.range(..old_end).next_back().unwrap();
                if tail.locked && !self.can_lock(grow, memlock_limit) {
                    return Err(Errno::EAGAIN);
                }
                let offset = old_end - start;
                Some(self.extension(tail, offset, grow, Some(dst))?)
            } else {
                None
            };
            self.move_and_extend(old, kept, dst, ext)?;
            return Ok(dst);
        }
        if grow == 0 {
            if new_len < old_len {
                self.munmap(old + new_len, old_len - new_len)?;
            }
            return Ok(old);
        }
        if !self.in_one_vma(old, old_end) {
            return Err(Errno::EFAULT);
        }
        // [vvar] cannot grow, in place or moved (Linux's VM_DONTEXPAND, before looking for room)
        let (&start, tail) = self.vmas.range(..old_end).next_back().unwrap();
        if tail.foreign() {
            return Err(Errno::EFAULT);
        }
        if tail.locked && !self.can_lock(grow, memlock_limit) {
            return Err(Errno::EAGAIN);
        }
        let offset = old_end - start;
        if offset == tail.len && self.range_fits(old_end, grow, 1 << VA_BITS) {
            if self.grow_tail(start, grow)? {
                return Ok(old);
            }
            let ext = self.extension(&self.vmas[&start], offset, grow, None)?;
            self.insert_extension(old_end, ext)?;
            return Ok(old);
        }
        if !may_move {
            return Err(Errno::ENOMEM);
        }
        let dst = self.find_free(new_len).ok_or(Errno::ENOMEM)?;
        let ext = self.extension(tail, offset, grow, Some(dst))?;
        self.move_room(0)?;
        self.move_and_extend(old, old_len, dst, Some(ext))?;
        Ok(dst)
    }

    /// Reuse an existing region when growing into a free guest range. A private region
    /// must be exclusive even across address spaces, outstanding host advice and the graveyard.
    fn grow_tail(&mut self, start: u64, grow: u64) -> Result<bool, Errno> {
        let v = &self.vmas[&start];
        let len = v.len + grow;
        let end = start + v.len;
        let shared = v.backing == Backing::Shared
            && v.file.is_none()
            && v.fill.is_none()
            && !v.foreign()
            && v.region.gpu.is_none();
        let file_len = if v.reserved() {
            len
        } else if shared {
            len.min(v.host_available())
        } else if v.backing == Backing::Anonymous
            && len <= v.host_available()
            && Arc::strong_count(&v.region) == 1
        {
            len
        } else {
            return Ok(false);
        };
        let old_file_len = v.file_len;
        let added = file_len - old_file_len;
        let publish = shared && v.may_write;
        let v = self.vmas.get_mut(&start).unwrap();
        v.len = len;
        if publish {
            self.note_shared_maps();
        }
        let v = &self.vmas[&start];
        if !v.reserved() && added != 0 {
            // SAFETY: only a backed extension reaches here; the whole new slice is in the region.
            let host = unsafe { v.host.add(old_file_len as usize) };
            if !shared {
                // SAFETY: no other mapping, loan or unflushed translation can use this slice.
                unsafe { discard_region_host(&v.region, host, added as usize) };
            }
            v.region.note_used(host, added as usize);
            let prefill_p = v.prefill_prot();
            if let Err(e) = Self::map_pages(&mut self.mmu, end, host, added, prefill_p, shared) {
                if v.prot & prot::EXEC != 0 {
                    self.code_ranges.push((end, added));
                    self.exec_changes.mark_full();
                }
                self.vmas.get_mut(&start).unwrap().len -= grow;
                // map_pages removed partial entries; flush before reusing their range.
                self.shootdown();
                if publish {
                    self.note_shared_maps();
                }
                return Err(e);
            }
        }
        let v = self.vmas.get_mut(&start).unwrap();
        v.file_len = file_len;
        v.relro_hash.set(None);
        v.ro_prefilled.set(false);
        let is_ro = Self::is_ro_source(v);
        if v.prot & prot::EXEC != 0 {
            self.exec_changes.mark_full();
            self.code_ranges.push((end, grow));
        }
        if is_ro || self.overlaps_group_ro(end, grow) {
            self.ro_changed = true;
        }
        if !self.demote_if_above_arena(start.saturating_add(len)) {
            self.arena_evict_retained(end, grow);
            if self.direct_arena.is_some() && added != 0 && added <= EAGER_MAX {
                let v = &self.vmas[&start];
                let prefill_p = v.prefill_prot();
                if prefill_p != 0 {
                    self.arena_mirror_vma_range(start, v, end, end + added, prefill_p);
                }
            }
        }
        self.join_anon_vmas_at(end + grow);
        Ok(true)
    }

    fn move_and_extend(
        &mut self,
        old: u64,
        len: u64,
        dst: u64,
        ext: Option<Vma>,
    ) -> Result<(), Errno> {
        self.move_range(old, len, dst)?;
        if let Some(mut ext) = ext {
            let end = dst + len;
            let (_, tail) = self.vmas.range(..end).next_back().unwrap();
            ext.anon_pgoff = tail.anon_pgoff_at(tail.len);
            ext.has_anon_vma.set(tail.has_anon_vma.get());
            self.insert_extension(end, ext)?;
        }
        Ok(())
    }

    fn insert_extension(&mut self, start: u64, v: Vma) -> Result<(), Errno> {
        let len = v.len;
        let executable = v.prot & prot::EXEC != 0;
        self.insert_vma(start, v)?;
        if executable {
            self.code_ranges.push((start, len));
        }
        Ok(())
    }

    /// Check seals before changing either range. Unsealed fixed moves retain Linux's
    /// ordering: unmap the target and shrink the source before checking its VMA boundaries.
    fn prepare_remap(
        &mut self,
        old: u64,
        end: u64,
        fixed: Option<u64>,
        new_len: u64,
    ) -> Result<(), Errno> {
        if self.has_sealed_in(old, end) {
            return Err(Errno::EPERM);
        }
        if !self.is_mapped(old) {
            return Err(Errno::EFAULT);
        }
        if let Some(dst) = fixed {
            if !dst.is_multiple_of(PAGE_SIZE)
                || dst.checked_add(new_len).is_none_or(|e| e > 1 << VA_BITS)
                || dst < end && old < dst + new_len
            {
                return Err(Errno::EINVAL);
            }
            if self.has_sealed_in(dst, dst + new_len) {
                return Err(Errno::EPERM);
            }
        }
        if let Some((s, v)) = self.anon_vma(old)
            && self.finish_write_probe(s, v)
        {
            self.demote_direct_arena();
        }
        Ok(())
    }

    /// The map-count margin Linux 6.1 keeps before moving (`move_vma`), with `extra` VMAs more for
    /// `mremap_to`'s unmapping: ENOMEM unless the address space stays more than three VMAs below
    /// `vm.max_map_count`, so a move never fails for room halfway, after its pieces left the old
    /// address.
    fn move_room(&self, extra: usize) -> Result<(), Errno> {
        if self.vmas.len() + extra >= MAX_MAP_COUNT.load(Ordering::Relaxed).saturating_sub(3) {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// mremap with an old length of 0, which Linux keeps for DOSEMU's "duplicate shm area": the same
    /// shared memory or file, from `old`'s offset for `new_len` bytes, mapped again at a new address
    /// while the original stays. In 6.1's order: no mapping at `old` is EFAULT; a `MREMAP_FIXED`
    /// target is validated and unmapped first; a private mapping is EINVAL (6.1 refuses to
    /// duplicate one); and without `may_move` it is ENOMEM, since nothing grows in place.
    fn duplicate(
        &mut self,
        old: u64,
        new_len: u64,
        may_move: bool,
        fixed: Option<u64>,
        memlock_limit: u64,
    ) -> Result<u64, Errno> {
        let (s, v) = self
            .vmas
            .range(..=old)
            .next_back()
            .filter(|&(&s, v)| old < s + v.len)
            .map(|(&s, v)| (s, v.clone()))
            .ok_or(Errno::EFAULT)?;
        if v.sealed {
            return Err(Errno::EPERM);
        }
        if let Some(dst) = fixed {
            if !dst.is_multiple_of(PAGE_SIZE)
                || dst.checked_add(new_len).is_none_or(|e| e > 1 << VA_BITS)
                || dst < old && old < dst + new_len
            {
                return Err(Errno::EINVAL);
            }
            self.munmap(dst, new_len)?;
        }
        if v.backing != Backing::Shared || v.foreign() || v.region.gpu.is_some() {
            return Err(Errno::EINVAL);
        }
        let dst = match fixed {
            Some(d) => d,
            None if may_move => self.find_free(new_len).ok_or(Errno::ENOMEM)?,
            None => return Err(Errno::ENOMEM),
        };
        if v.locked && !self.can_lock(new_len, memlock_limit) {
            return Err(Errno::EAGAIN);
        }
        let copy = self.extension(&v, old - s, new_len, Some(dst))?;
        self.insert_vma(dst, copy)?;
        Ok(dst)
    }

    /// Builds a grown or duplicated piece at the given offset in the original backing.
    /// Private file mappings need the host fd. A moved or duplicated SysV mapping takes
    /// its destination as the attachment base. In-place growth keeps the existing base.
    fn extension(
        &self,
        template: &Vma,
        offset: u64,
        len: u64,
        destination: Option<u64>,
    ) -> Result<Vma, Errno> {
        if template.foreign() || template.region.gpu.is_some() {
            return Err(Errno::EFAULT);
        }
        // (host memory, host address, retained file descriptor, bytes with file contents)
        let (region, host, file, file_len) = match (&template.backing, &template.file) {
            // Read on demand: more of the same host file, its entries built as pages are read
            _ if template.fill.is_some() => {
                let (region, host) = Self::fill_host(template, template.offset() + offset, len)?;
                let file = template
                    .file
                    .as_ref()
                    .map(|(fd, o)| (fd.clone(), o + offset));
                (region, host, file, 0)
            }
            (Backing::Shared | Backing::PrivateFile, Some((fd, start))) => {
                let host_len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
                let file_offset = start + offset;
                let raw = std::os::fd::AsRawFd::as_raw_fd(&**fd);
                let m = appine_hal::map_file(
                    raw,
                    file_offset,
                    host_len,
                    template.backing == Backing::Shared,
                    template.may_write,
                )
                .map_err(Errno)?;
                let region = HostRegion::file(m.base, m.len);
                let file_len = file_extent(raw, file_offset, len);
                (region, m.ptr, Some((fd.clone(), file_offset)), file_len)
            }
            // Shared anonymous memory (including SysV segments) keeps its original extent.
            // The host pointer records the offset even in a tail with no accessible pages.
            (Backing::Shared, None) => {
                let start = template
                    .host
                    .addr()
                    .checked_add(offset as usize)
                    .ok_or(Errno::ENOMEM)?;
                start.checked_add(len as usize).ok_or(Errno::ENOMEM)?;
                let host = template.host.with_addr(start);
                let available = template.host_available().saturating_sub(offset);
                (template.region.clone(), host, None, len.min(available))
            }
            _ => {
                let reserve = template.prot & prot::WRITE != 0 && !template.noreserve;
                let (region, host) = if template.reserved() {
                    self.private_anonymous_for_mm(len, 0, false)?
                } else {
                    self.new_anonymous_for_mm(len, reserve)?
                };
                (region, host, None, len)
            }
        };
        Ok(Vma {
            snapshot: false,
            fork_view: None,
            pages: template
                .pages
                .as_ref()
                .map(|p| FilePages::new(p.tmpfs.clone(), BTreeSet::new())),
            len,
            region,
            host,
            file_len,
            cow: false,
            file_id: template.file_id.map(|(d, i, o)| (d, i, o + offset)),
            content: None,
            disk_content: None,
            file,
            shm: template
                .shm
                .map(|(id, base)| (id, destination.unwrap_or(base))),
            written: Cell::new(
                template.backing != Backing::Anonymous && template.prot & prot::WRITE != 0,
            ),
            relro_hash: Cell::new(None),
            ro_prefilled: Cell::new(false),
            // Only eager-sized anonymous pieces fit the write probe's pagemap buffer.
            probe_writes: Cell::new(len <= EAGER_MAX && template.probe_writes.get()),
            anon_pgoff: template.anon_pgoff_at(offset),
            ..template.clone()
        })
    }

    /// Host memory for `len` bytes of on-demand VMA `v`'s file from `offset` ([`Fill`]): its host
    /// file mapped again, shared or privately as `v` is.
    fn fill_host(v: &Vma, offset: u64, len: u64) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        let fill = v.fill.as_ref().ok_or(Errno::EFAULT)?;
        let host_len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
        let shared = v.backing == Backing::Shared;
        let m = appine_hal::map_file(fill.fd(), offset, host_len, shared, v.may_write)
            .map_err(Errno)?;
        let region = HostRegion::file(m.base, m.len);
        Ok((region, m.ptr))
    }

    /// A private copy of on-demand VMA `v` ([`Fill`]) for fork or for [`Mm::unshare`]: its host file
    /// mapped privately again, with the pages `v` changed after reading them copied over (pages
    /// not read are still holes on both sides).
    fn fill_copy(v: &Vma) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        let (region, host) = Self::fill_host(v, v.offset(), v.len)?;
        let fill = v.fill.as_ref().unwrap();
        let first = v.offset() / PAGE_SIZE;
        let pages = v.contents_len() / PAGE_SIZE;
        for (a, b) in FillPages::intersections(&fill.materialized.borrow(), first, first + pages) {
            for p in a..b {
                let at = ((p - first) * PAGE_SIZE) as usize;
                // SAFETY: both pieces of host memory have v.len bytes, this page lies within the
                // file's contents, and they do not overlap
                unsafe {
                    let src =
                        std::slice::from_raw_parts(v.host.as_ptr().add(at), PAGE_SIZE as usize);
                    let dst =
                        std::slice::from_raw_parts_mut(host.as_ptr().add(at), PAGE_SIZE as usize);
                    if src != dst {
                        dst.copy_from_slice(src);
                    }
                }
            }
        }
        Ok((region, host))
    }

    /// Moves the mappings in `[old, old + len)` to `dst` as they are (the host memory stays put).
    fn move_range(&mut self, old: u64, len: u64, dst: u64) -> Result<(), Errno> {
        // Copy-on-write pages are recorded by guest address: each side copies before the move
        self.cow_settle(old, old + len)?;
        self.split_at(old);
        self.split_at(old + len);
        let starts: Vec<u64> = self.vmas.range(old..old + len).map(|(&s, _)| s).collect();
        // Publish destination ranges for any writable shared VMAs before `move_entries` makes
        // destination PTEs visible to concurrent threads on the no-BKL futex fast path, keeping
        // the old ranges present until all source PTEs have been removed.
        let moved_shared: Vec<(u64, u64)> = starts
            .iter()
            .filter_map(|&s| {
                let v = &self.vmas[&s];
                (v.backing == Backing::Shared && v.may_write).then(|| {
                    let new_start = dst + (s - old);
                    (new_start, new_start + v.len)
                })
            })
            .collect();
        if !moved_shared.is_empty() {
            self.shared_maps
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(moved_shared.iter().copied());
        }
        // Retain every source VMA until all PTEs have moved. Reversing a partial move
        // reuses the original leaf tables (or restores a whole aligned superpage).
        if let Err(e) = self.mmu.move_entries(old, dst, len) {
            self.mmu
                .move_entries(dst, old, len)
                .expect("restore moved PTEs to their original tables");
            // A concurrent thread may have translated code at the temporary destination.
            for &s in &starts {
                let v = &self.vmas[&s];
                if v.prot & prot::EXEC != 0 {
                    self.code_ranges.push((dst + (s - old), v.len));
                    self.exec_changes.mark_full();
                }
            }
            self.shootdown();
            if !moved_shared.is_empty() {
                self.note_shared_maps();
            }
            return Err(map_err(e));
        }
        self.arena_unmirror(old, len);
        self.demote_if_above_arena(dst.saturating_add(len));
        let mut moved = Vec::with_capacity(starts.len());
        for s in starts {
            let mut v = self.take_vma(s);
            let new = dst + (s - old);
            if v.backing == Backing::Anonymous && !v.has_anon_vma.get() {
                v.anon_pgoff = new / PAGE_SIZE;
            }
            if v.prot & prot::EXEC != 0 {
                self.code_ranges.push((s, v.len));
                self.code_ranges.push((new, v.len));
            }
            if Self::is_ro_source(&v)
                || self.overlaps_group_ro(s, v.len)
                || self.overlaps_group_ro(new, v.len)
            {
                self.ro_changed = true;
            }
            if let Some((id, _)) = v.shm {
                v.shm = Some((id, dst));
            }
            moved.push((new, v));
        }
        // Keep the recorded vDSO address in sync when the vDSO moves (Linux's arch_remap), and
        // clear it if only part of the vDSO was moved out.
        if let Some((vdso, vdso_end)) = self.vdso_range() {
            if old <= vdso && vdso_end <= old + len {
                self.vdso = dst + (vdso - old);
            } else if old < vdso_end && vdso < old + len {
                self.vdso = 0;
            }
        }
        // The pieces only move, so they take no room under `vm.max_map_count` (beyond the
        // splits, which the callers' margins cover); existing entries were already moved by
        // `move_entries`, so an eager-prefill allocation failure must not drop the moved VMAs.
        for (s, v) in moved {
            self.place_moved_vma(s, v);
        }
        if !moved_shared.is_empty() {
            // Source PTEs have been removed and moved VMAs are now in `self.vmas`; drop the stale
            // source ranges.
            self.note_shared_maps();
        }
        self.dirty = true;
        Ok(())
    }

    /// remap_file_pages(2): emulated with mmap as on Linux since 4.0, replacing
    /// `[start, start + len)` with the same file's contents from `offset`. The range must lie in
    /// contiguous shared mappings of the same file with the same permissions.
    pub fn remap_file_pages(&mut self, start: u64, len: u64, offset: u64) -> Result<(), Errno> {
        let end = start
            .checked_add(len)
            .filter(|&e| e > start)
            .ok_or(Errno::EINVAL)?;
        let (&s, v) = self
            .vmas
            .range(..=start)
            .next_back()
            .filter(|(s, v)| **s + v.len > start)
            .ok_or(Errno::EINVAL)?;
        if v.backing != Backing::Shared {
            return Err(Errno::EINVAL);
        }
        let Some((fd, _)) = v.file.clone() else {
            return Err(Errno::EINVAL);
        };
        let (prot, may_write, may_exec, name, ino, mnt, locked, ovl_writable) = (
            v.prot,
            v.may_write,
            v.may_exec,
            v.name.clone(),
            v.ino,
            v.mnt.as_ref().map(|m| m.0),
            v.locked,
            v.ovl_writable.clone(),
        );
        // The same file: compared by the host (device, inode)
        let id = v.file_id.map(|(d, i, _)| (d, i));
        let mut at = s + v.len;
        while at < end {
            let next = self
                .vmas
                .get(&at)
                .filter(|n| {
                    n.backing == Backing::Shared
                        && n.file.is_some()
                        && n.file_id.map(|(d, i, _)| (d, i)) == id
                })
                .filter(|n| n.prot == prot && v.same_fill_source(n))
                .ok_or(Errno::EINVAL)?;
            at += next.len;
        }
        let raw = std::os::fd::AsRawFd::as_raw_fd(&*fd);
        let flags = flags::MAP_SHARED | flags::MAP_FIXED;
        // A FUSE remap keeps the daemon's page source and inode namespace.
        self.map(
            start,
            len,
            prot,
            flags,
            Some((raw, offset, may_write)),
            v.fill
                .clone()
                .map(FileSource::Fuse)
                .or_else(|| v.tmpfs().cloned().map(FileSource::Tmpfs)),
        )?;
        if !may_exec {
            self.deny_exec(start, len);
        }
        self.label(start, len, name, ino);
        if let Some(mnt) = mnt {
            self.set_mnt(start, len, mnt);
        }
        if let Some(hold) = ovl_writable {
            self.set_ovl_writable(start, len, hold);
        }
        if locked {
            self.set_locked(start, len, true)?;
        }
        Ok(())
    }

    /// Implements brk(2): returns the new break, or the old one on failure. The heap is readable
    /// and writable, and executable too with `exec` (`READ_IMPLIES_EXEC`, Linux's
    /// `VM_DATA_DEFAULT_FLAGS`).
    #[cfg(test)]
    pub fn brk(&mut self, new: u64, exec: bool) -> u64 {
        self.brk_limited(new, exec, u64::MAX)
    }

    /// Like [`Mm::brk`], also enforcing `memlock_limit` (`RLIMIT_MEMLOCK`, or `u64::MAX` with
    /// `CAP_IPC_LOCK`) when `mlockall(MCL_FUTURE)` is active (Linux 6.1's `do_brk_flags` ->
    /// `mlock_future_check`).
    pub fn brk_limited(&mut self, new: u64, exec: bool, memlock_limit: u64) -> u64 {
        let heap = prot::READ | prot::WRITE | if exec { prot::EXEC } else { 0 };
        if new < self.brk_start {
            return self.brk;
        }
        let (Some(old_end), Some(new_end)) = (page_up(self.brk), page_up(new)) else {
            return self.brk;
        };
        if new_end > 1 << VA_BITS {
            return self.brk;
        }
        if new_end > old_end {
            let grow = new_end - old_end;
            if self.lock_future && !self.can_lock(grow, memlock_limit) {
                return self.brk;
            }
            if !self.is_free(old_end, grow) {
                return self.brk;
            }
            let grown = self.grow_heap(old_end, grow, heap)
                || self.start_heap(old_end, grow, heap)
                || self.map_anonymous(old_end, grow, heap).is_ok();
            if !grown {
                return self.brk;
            }
        } else if new_end < old_end && self.munmap(new_end, old_end - new_end).is_err() {
            return self.brk;
        }
        self.brk = new;
        new
    }

    /// When the heap is not mapped yet, maps `len` bytes at `start` and reserves [`HEAP_RESERVE`]
    /// of host address space.
    fn start_heap(&mut self, start: u64, len: u64, heap: u32) -> bool {
        if start != page_up(self.brk_start).unwrap_or(0) || len > HEAP_RESERVE {
            return false;
        }
        let Ok((region, host)) = self.new_anonymous_reserved_for_mm(HEAP_RESERVE) else {
            return false;
        };
        self.insert(
            start,
            len,
            len,
            heap,
            Backing::Anonymous,
            true,
            region,
            host,
        )
        .is_ok()
    }

    /// Lengthens the heap VMA ending at `end` by `grow` bytes if its host memory has room after it
    /// and it has the heap's permissions `heap`.
    fn grow_heap(&mut self, end: u64, grow: u64, heap: u32) -> bool {
        let (s, demote) = {
            let Some((&s, v)) = self.vmas.range(..end).next_back() else {
                return false;
            };
            (s, self.finish_write_probe(s, v))
        };
        if demote {
            self.demote_direct_arena();
        }
        let v = &self.vmas[&s];
        let compatible = v.backing == Backing::Anonymous
            && !v.sealed
            && v.accounted
            && !v.noreserve
            && !v.dontfork
            && !v.wipeonfork
            && !v.dontdump
            && !v.growsdown
            && v.may_write
            && v.may_exec
            && v.prot == heap
            && v.locked == self.lock_future
            && v.name.is_none()
            && v.anon_name.is_none();
        if s + v.len != end || !compatible {
            return false;
        }
        let used = v.host.as_ptr() as usize - v.region.base.as_ptr() as usize + v.len as usize;
        if used + grow as usize > v.region.len {
            return false;
        }
        // No other mapping may use the host range right after it (a part of the heap moved away by
        // mremap still belongs to the same host memory)
        let (lo, hi) = (v.host.as_ptr() as usize + v.len as usize, grow as usize);
        let taken = self.vmas.values().any(|o| {
            let at = o.host.as_ptr() as usize;
            Arc::ptr_eq(&o.region, &v.region) && at < lo + hi && lo < at + o.len as usize
        });
        if taken {
            return false;
        }
        // SAFETY: [lo, lo + hi) is inside this private anonymous memory and no other mapping uses
        // it
        let host = unsafe { NonNull::new_unchecked(lo as *mut u8) };
        v.region.note_used(host, hi);
        // Grown again after shrinking: what was written before must read as zero again
        unsafe { discard_region_host(&v.region, host, hi) };
        let prefill_p = v.prefill_prot();
        if Self::map_pages(&mut self.mmu, end, host, grow, prefill_p, false).is_err() {
            return false;
        }
        let v = self.vmas.get_mut(&s).unwrap();
        v.len += grow;
        v.file_len += grow;
        if !self.demote_if_above_arena(end.saturating_add(grow)) {
            self.arena_evict_retained(end, grow);
            if self.direct_arena.is_some() && grow <= EAGER_MAX && prefill_p != 0 {
                let v = &self.vmas[&s];
                self.arena_mirror_vma_range(s, v, end, end + grow, prefill_p);
            }
        }
        self.join_anon_vmas_at(end + grow);
        if heap & prot::EXEC != 0 {
            self.exec_changes.mark_full();
            self.code_ranges.push((end, grow));
        }
        if self.overlaps_group_ro(end, grow) {
            self.ro_changed = true;
        }
        true
    }

    /// shmat: maps shared memory segment `id` at `addr` (choosing a place itself when None). With
    /// `remap` it may replace existing mappings; otherwise the range must be free.
    pub fn attach_shm(
        &mut self,
        addr: Option<u64>,
        mem: &SharedMemory,
        prot: u32,
        remap: bool,
        id: crate::ipc::ShmKey,
    ) -> Result<u64, Errno> {
        self.check_mmap_prot(prot)?;
        let len = mem.len();
        let start = match addr {
            Some(a) => {
                if a.checked_add(len).is_none_or(|e| e > 1 << VA_BITS) {
                    return Err(Errno::EINVAL);
                }
                if !self.is_free(a, len) {
                    if !remap {
                        return Err(Errno::EINVAL);
                    }
                    self.munmap(a, len)?;
                }
                a
            }
            None => self.find_free(len).ok_or(Errno::ENOMEM)?,
        };
        let host = mem.region.base;
        self.insert(
            start,
            len,
            len,
            prot,
            Backing::Shared,
            true,
            mem.region.clone(),
            host,
        )?;
        self.vmas.get_mut(&start).unwrap().shm = Some((id, start));
        Ok(start)
    }

    /// shmdt: unmaps the shmat that starts at `addr` and returns its segment.
    pub fn detach_shm(&mut self, addr: u64) -> Result<crate::ipc::ShmKey, Errno> {
        let id = self
            .vmas
            .get(&addr)
            .and_then(|v| v.shm)
            .filter(|&(_, base)| base == addr)
            .map(|(id, _)| id)
            .ok_or(Errno::EINVAL)?;
        let parts: Vec<(u64, u64)> = self
            .vmas
            .range(addr..)
            .take_while(|(_, v)| v.shm == Some((id, addr)))
            .map(|(&s, v)| (s, v.len))
            .collect();
        for (s, len) in parts {
            self.munmap(s, len)?;
        }
        Ok(id)
    }

    /// How many times shared memory segment `id` is attached in this address space.
    pub fn shm_attachments(&self, id: crate::ipc::ShmKey) -> usize {
        let mut bases: Vec<u64> = self
            .vmas
            .values()
            .filter_map(|v| v.shm.filter(|&(i, _)| i == id).map(|(_, b)| b))
            .collect();
        bases.sort_unstable();
        bases.dedup();
        bases.len()
    }

    /// mprotect(2) without `PROT_GROWSDOWN` or `PROT_GROWSUP` ([`Mm::protect`]).
    #[cfg(test)]
    pub fn mprotect(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), Errno> {
        self.protect(addr, len, prot, 0, false)
    }

    /// Implements mprotect(2) as Linux's do_mprotect_pkey does. The VMAs from the one holding
    /// `addr` are changed in turn, and an error at one leaves those before it changed: a gap is
    /// ENOMEM, a permission the VMA may never have (`may_write`, `may_exec`) EACCES. With
    /// `PROT_GROWSDOWN` in `grows` the range starts instead at the start of the Linux VMA
    /// ([`same_vma`]) it begins in, which must grow down (EINVAL); arm64 has no grows-up mappings,
    /// so `PROT_GROWSUP` is always EINVAL once the range is found. With `implies_exec`
    /// (`READ_IMPLIES_EXEC`) a readable request makes each VMA that may execute executable too.
    pub fn protect(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        grows: u32,
        implies_exec: bool,
    ) -> Result<(), Errno> {
        const PROT_GROWSDOWN: u32 = 0x0100_0000;
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let end = page_up(len)
            .and_then(|l| addr.checked_add(l))
            .ok_or(Errno::ENOMEM)?;
        // The first VMA ending above addr
        let (first, v) = self
            .vmas
            .range(..=addr)
            .next_back()
            .filter(|&(&s, v)| s + v.len > addr)
            .or_else(|| self.vmas.range(addr..).next())
            .map(|(&s, v)| (s, v))
            .ok_or(Errno::ENOMEM)?;
        let (mut start, mut from) = (addr, first);
        if grows & PROT_GROWSDOWN != 0 {
            if first >= end {
                return Err(Errno::ENOMEM);
            }
            if !v.growsdown {
                return Err(Errno::EINVAL);
            }
            start = self.vma_start(first);
            from = start;
        } else if first > addr {
            return Err(Errno::ENOMEM);
        } else if grows != 0 {
            return Err(Errno::EINVAL);
        }
        // The parts to change, each with its permissions (READ_IMPLIES_EXEC adds execution only
        // where the VMA may execute, as do_mprotect_pkey does per VMA)
        let (mut stop, mut error, mut parts) = (start, None, Vec::<(u64, u64, u32)>::new());
        for (&s, v) in self.vmas.range(from..end) {
            if s > stop {
                error = Some(Errno::ENOMEM);
                break;
            }
            if v.sealed {
                error = Some(Errno::EPERM);
                break;
            }
            if prot & prot::WRITE != 0 && !v.may_write || prot & prot::EXEC != 0 && !v.may_exec {
                error = Some(Errno::EACCES);
                break;
            }
            let p = if implies_exec && prot & prot::READ != 0 && v.may_exec {
                prot | prot::EXEC
            } else {
                prot
            };
            if self.mdwe_refuse_exec_gain()
                && p & prot::EXEC != 0
                && (v.prot & prot::EXEC == 0 || p & prot::WRITE != 0)
            {
                error = Some(Errno::EACCES);
                break;
            }
            let (a, b) = (s.max(start), (s + v.len).min(end));
            match parts.last_mut() {
                Some(last) if last.1 == a && last.2 == p => last.1 = b,
                _ => parts.push((a, b, p)),
            }
            stop = s + v.len;
        }
        if error.is_none() && stop < end {
            error = Some(Errno::ENOMEM);
        }
        for (a, b, p) in parts {
            if b > a {
                self.set_protection(a, b, p)?;
            }
        }
        error.map_or(Ok(()), Err)
    }

    /// Gives `[addr, end)`, which is fully mapped, permissions `prot`.
    fn set_protection(&mut self, addr: u64, end: u64, prot: u32) -> Result<(), Errno> {
        self.room_for(self.splits(&[addr, end]))?;
        self.split_at(addr);
        self.split_at(end);
        if prot & prot::WRITE != 0 {
            let shared: Vec<u64> = self
                .vmas
                .range(addr..end)
                .filter(|(_, v)| {
                    v.cow || (!v.region.is_memfd() && self.vma_private_file_memfd_eligible(v))
                })
                .map(|(&s, _)| s)
                .collect();
            for s in shared {
                self.unshare(s)?;
            }
        }
        // A reservation (HostRegion::reserved) becomes accessible: give this part host memory
        if mmu_prot(prot) != 0 {
            let reserved: Vec<(u64, bool)> = self
                .vmas
                .range(addr..end)
                .filter(|(_, v)| v.reserved())
                .map(|(&s, v)| (s, prot & prot::WRITE != 0 && !v.noreserve))
                .collect();
            for (s, reserve) in reserved {
                self.back_reserved(s, reserve)?;
            }
        }
        let mut demote = false;
        for (&s, v) in self.vmas.range(addr..end) {
            demote |= self.finish_write_probe(s, v);
        }
        if demote {
            self.demote_direct_arena();
        }
        let vdso = self.vdso_range();
        let grouped = self.code_group.is_some();
        let track_arena = self.direct_arena.is_some();
        let mut arena_updates: Vec<(u64, bool)> = Vec::new();
        let mut loop_err: Option<Errno> = None;
        for (&s, v) in self.vmas.range_mut(addr..end) {
            let (old, new) = (mmu_prot(v.prot), mmu_prot(prot));
            // Only a range with at least one present soft-MMU entry can have a cached TLB
            // translation in another thread; sample before mutating entries.
            let lost_perm = old & !new != 0 && self.mmu.next_present(s, s + v.len) < s + v.len;
            if v.pages.is_some() {
                let base = new & !prot::WRITE;
                if old != new && old != base {
                    // A clean page must still fault on its first write. Restrict existing
                    // entries in place; detached pages can regain write access on demand.
                    // Prepare both boundaries before changing any entries, so a failed
                    // superpage demotion leaves the original permissions intact.
                    if let Err(e) = self.mmu.prepare_unmap(s, v.len).map_err(map_err) {
                        loop_err = Some(e);
                        break;
                    }
                    if let Err(e) = self.mmu.protect(s, v.len, base).map_err(map_err) {
                        loop_err = Some(e);
                        break;
                    }
                    if old == 0 {
                        Self::prefill_pages(&mut self.mmu, s, v.host, v.eager_len(), base, true);
                    }
                }
            } else if old != 0 || new != 0 {
                let cow = self.cow.borrow();
                let pages = if v.backing == Backing::Anonymous {
                    cow.cow_ranges(s, s + v.len)
                } else {
                    Vec::new()
                };
                // Establish the correct backing under the old permissions before exposing any
                // new permission, including when fork left a PROT_NONE borrower without a PTE.
                if new != 0
                    && let Err(e) =
                        Self::cow_entries(&self.mmu, &cow, s, v, &pages, old & !prot::WRITE)
                {
                    loop_err = Some(e);
                    break;
                }
                let effective = if (v.backing == Backing::Anonymous && !v.written.get())
                    || v.tracks_memfd_private_write()
                {
                    new & !prot::WRITE
                } else {
                    new
                };
                if let Err(e) =
                    Self::protect_entries(&mut self.mmu, s, v, &pages, effective, old == 0)
                {
                    // A partial superpage demotion can fail after earlier leaves changed. Restore
                    // their permissions and invalidate translations gained during the attempt.
                    let old_eff = v.prefill_prot();
                    let base = if pages.is_empty() {
                        old_eff
                    } else {
                        old & !prot::WRITE
                    };
                    let _ = self.mmu.protect(s, v.len, base);
                    if old_eff != base {
                        let _ = Self::write_around(&mut self.mmu, s, v.len, &pages, old_eff);
                    }
                    self.dirty |= effective & !base != 0;
                    if (old | effective) & prot::EXEC != 0 && old != effective {
                        self.code_ranges.push((s, v.len));
                        self.exec_changes.mark_full();
                    }
                    loop_err = Some(e);
                    break;
                }
            }
            if (v.prot | prot) & prot::EXEC != 0 && v.prot != prot {
                self.code_ranges.push((s, v.len));
                self.exec_changes.record_vma(
                    grouped,
                    vdso,
                    s,
                    v,
                    v.prot & prot::EXEC != 0,
                    prot & prot::EXEC != 0,
                );
            }
            let was_ro = Self::is_ro_source(v);
            let lost_write = (v.prot & prot::WRITE != 0) && (prot & prot::WRITE == 0);
            self.dirty |= lost_perm;
            v.accounted |= prot & prot::WRITE != 0 && v.backing != Backing::Shared && !v.noreserve;
            v.prot = prot;
            v.ro_prefilled.set(false);
            if v.backing != Backing::Anonymous && prot & prot::WRITE != 0 {
                v.written.set(true);
                v.relro_hash.set(None);
            }
            let is_ro = Self::is_ro_source(v);
            if was_ro != is_ro || (lost_write && !self.deferred_relro_spans.is_empty()) {
                self.ro_changed = true;
            }
            if !was_ro
                && Self::is_relro_ro(v)
                && let Some((dev, ino, _)) = v.file_id
                && !self.relro_prewarm.contains(&(dev, ino))
            {
                self.relro_prewarm.push((dev, ino));
            }
            if track_arena {
                arena_updates.push((s, old == 0));
            }
        }
        if self.direct_arena.is_some() {
            let new_p = mmu_prot(prot);
            for (s, was_none) in arena_updates {
                if self.direct_arena.is_none() {
                    break;
                }
                let (len, eff, eager) = {
                    let v = &self.vmas[&s];
                    let eff = if (v.backing == Backing::Anonymous && !v.written.get())
                        || v.tracks_memfd_private_write()
                        || v.pages.is_some()
                    {
                        new_p & !prot::WRITE
                    } else {
                        new_p
                    };
                    (v.len, eff, v.arena_eager_len(eff))
                };
                if new_p == 0 {
                    self.arena_unmirror(s, len);
                    continue;
                }
                if was_none {
                    if eager != 0 {
                        let v = &self.vmas[&s];
                        self.arena_mirror_present_range(s, v, s, s + eager, eff);
                    }
                } else {
                    self.arena_protect_vma(s, eff);
                }
            }
        }
        if let Some(e) = loop_err {
            return Err(e);
        }
        let mut demote = false;
        for (&s, _) in self.vmas.range(addr..end) {
            demote |= self.join_anon_vmas_at_inner(s);
        }
        demote |= self.join_anon_vmas_at_inner(end);
        if demote {
            self.demote_direct_arena();
        }
        Ok(())
    }

    /// Change existing PTEs first. After leaving PROT_NONE, eager fill can populate holes
    /// because every CoW page already has its owner-backed entry, even if inaccessible.
    fn protect_entries(
        mmu: &mut Mmu,
        s: u64,
        v: &Vma,
        cow_pages: &[(u64, u64)],
        new: u32,
        prefill: bool,
    ) -> Result<(), Errno> {
        let first = if cow_pages.is_empty() {
            new
        } else {
            new & !prot::WRITE
        };
        mmu.protect(s, v.len, first).map_err(map_err)?;
        if prefill && new != 0 {
            Self::prefill_pages(
                mmu,
                s,
                v.host,
                v.eager_len(),
                new,
                v.backing != Backing::Anonymous,
            );
        }
        if first != new {
            Self::write_around(mmu, s, v.len, cow_pages, new)?;
        }
        Ok(())
    }

    /// Returns the first VMA overlapping `[cursor, end)` (either containing `cursor` or starting
    /// within `[cursor, end)`), along with its start address.
    fn next_vma(&self, cursor: u64, end: u64) -> Option<(u64, &Vma)> {
        self.vmas
            .range(..=cursor)
            .next_back()
            .filter(|&(&s, v)| s + v.len > cursor)
            .or_else(|| self.vmas.range(cursor..end).next())
            .map(|(&s, v)| (s, v))
    }

    /// madvise(`MADV_REMOVE`): frees this part of shared mappings, which then read zeros. The
    /// host mapping is shared too, so the host punches the hole in the file or shared memory
    /// behind it (Linux punches one in the file); the parts of host pages at the ends (4 KB guest
    /// pages on a 16 KB host), or everything when the host refuses, are zeroed through the
    /// mapping instead, which keeps their storage. Walks mapped VMAs in order like Linux 6.1's
    /// `do_madvise`: unmapped gaps are skipped and reported as `ENOMEM` at the end, while a VMA
    /// error (`EINVAL` for locked, private anonymous or GPU mappings; `EACCES` for other private
    /// mappings or ones that cannot get write permission) stops immediately, leaving earlier
    /// mapped portions removed.
    pub(crate) fn remove(&mut self, addr: u64, len: u64) -> RemovePlan {
        let mut tmpfs = Vec::new();
        let mut fuse = Vec::new();
        let Some(end) = page_up(len).and_then(|l| addr.checked_add(l)) else {
            return RemovePlan {
                tmpfs,
                fuse,
                result: Err(Errno::ENOMEM),
            };
        };
        let mut cursor = addr;
        let mut has_gap = false;
        while cursor < end {
            let Some((s, v)) = self.next_vma(cursor, end) else {
                has_gap = true;
                break;
            };
            if cursor < s {
                has_gap = true;
                cursor = s;
            }
            if !v.can_modify_madv_discard() {
                return RemovePlan {
                    tmpfs,
                    fuse,
                    result: Err(Errno::EPERM),
                };
            }
            if v.locked || v.backing == Backing::Anonymous || v.region.gpu.is_some() {
                return RemovePlan {
                    tmpfs,
                    fuse,
                    result: Err(Errno::EINVAL),
                };
            }
            if v.backing != Backing::Shared || !v.may_write {
                return RemovePlan {
                    tmpfs,
                    fuse,
                    result: Err(Errno::EACCES),
                };
            }
            let stop = end.min(s + v.len);
            if let Some(fill) = &v.fill {
                fuse.push((
                    fill.clone(),
                    v.offset() + (cursor - s),
                    v.offset() + (stop - s),
                ));
            } else {
                // The part past the end of the file must not be touched (the host would raise
                // SIGBUS)
                let to = stop.min(s + v.file_len);
                if cursor < to {
                    if let Some(mapping) = v.tmpfs() {
                        tmpfs.push(TmpfsRange {
                            mapping: mapping.clone(),
                            offset: v.offset() + cursor - s,
                            len: to - cursor,
                        });
                    } else {
                        // SAFETY: [cursor, to) is inside this VMA, which holds the host memory;
                        // for a shared mapping that can get write permission the host mapping is
                        // always writable and shared
                        unsafe {
                            remove_host(
                                v.host.as_ptr().add((cursor - s) as usize),
                                (to - cursor) as usize,
                            )
                        };
                    }
                }
            }
            cursor = stop;
        }
        RemovePlan {
            tmpfs,
            fuse,
            result: if has_gap { Err(Errno::ENOMEM) } else { Ok(()) },
        }
    }

    /// Walks mapped VMAs in `[addr, addr + len)` like Linux 6.1's `do_madvise`: returns `EINVAL`
    /// or a seal error on the first VMA failing validation (overriding earlier gaps) and `ENOMEM` at the
    /// end if any gap existed.
    fn check_vmas(
        &self,
        addr: u64,
        len: u64,
        validate: impl Fn(u64, &Vma) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let end = addr.checked_add(len).ok_or(Errno::ENOMEM)?;
        let mut cursor = addr;
        let mut has_gap = false;
        while cursor < end {
            let Some((s, v)) = self.next_vma(cursor, end) else {
                has_gap = true;
                break;
            };
            if cursor < s {
                has_gap = true;
            }
            validate(s, v)?;
            cursor = end.min(s + v.len);
        }
        if has_gap { Err(Errno::ENOMEM) } else { Ok(()) }
    }

    /// `MADV_FREE`: refuses locked, non-private-anonymous, or `[vdso]` VMAs (`EINVAL`, matching
    /// Linux 6.1's `madvise_dontneed_free` + `madvise_free_single_vma`) and reports gaps as
    /// `ENOMEM`.
    pub(crate) fn check_free(&self, addr: u64, len: u64) -> Result<(), Errno> {
        self.check_vmas(addr, len, |s, v| {
            if !v.can_modify_madv_discard() {
                return Err(Errno::EPERM);
            }
            if v.locked || v.backing != Backing::Anonymous || self.is_vdso_start(s) {
                return Err(Errno::EINVAL);
            }
            Ok(())
        })
    }

    /// `MADV_COLD` and `MADV_PAGEOUT`: refuses locked, foreign (`[vvar]`), or GPU (`VM_PFNMAP`)
    /// VMAs (`EINVAL`, matching Linux 6.1's `can_madv_lru_vma`) and reports gaps as `ENOMEM`.
    pub(crate) fn check_lru(&self, addr: u64, len: u64) -> Result<(), Errno> {
        self.check_vmas(addr, len, |_, v| {
            if v.locked || v.foreign() || v.region.gpu.is_some() {
                return Err(Errno::EINVAL);
            }
            Ok(())
        })
    }

    /// Prefills soft page-table entries for read-only non-FUSE file mappings in `[addr, addr + len)`
    /// (`MADV_WILLNEED`), capped at [`FILE_PREFILL_MAX`] bytes per call.
    pub fn prefill_file_ptes(&self, addr: u64, len: u64) {
        let end = addr.saturating_add(len);
        let first = self
            .vmas
            .range(..=addr)
            .next_back()
            .map_or(addr, |(&s, _)| s);
        let mut budget = FILE_PREFILL_MAX;
        for (&s, v) in self
            .vmas
            .range(first..end)
            .filter(|&(&s, v)| s + v.len > addr)
        {
            if budget == 0
                || v.file_id.is_none()
                || v.tmpfs().is_some()
                || v.fill.is_some()
                || v.foreign()
                || v.region.gpu.is_some()
                || v.prot & prot::READ == 0
                || v.prot & prot::WRITE != 0
            {
                continue;
            }
            let from = addr.max(s) & !(PAGE_SIZE - 1);
            let to = page_up(end.min(s + v.file_len))
                .unwrap_or(s + v.file_len)
                .min(s + v.file_len);
            if from >= to {
                continue;
            }
            let span = (to - from).min(budget);
            // SAFETY: [from, from + span) is inside this VMA before EOF, which holds the host
            // memory.
            let host = unsafe { v.host.add((from - s) as usize) };
            if unsafe { self.mmu.fill_shared(from, host, span, mmu_prot(v.prot)) }.is_err() {
                break;
            }
            budget -= span;
        }
    }

    /// Builds a host-page-aligned [`AdviseRange`] for `[from, to)` inside VMA `v` at `s`.
    fn advise_slice(s: u64, v: &Vma, from: u64, to: u64) -> Option<AdviseRange> {
        let page = appine_hal::page_size();
        let reg_start = v.region.base.as_ptr() as usize;
        let reg_end = reg_start + v.region.len.next_multiple_of(page);
        let host_from = v.host.as_ptr() as usize + (from - s) as usize;
        let host_to = v.host.as_ptr() as usize + (to - s) as usize;
        let start = (host_from & !(page - 1)).max(reg_start);
        let stop = host_to.next_multiple_of(page).min(reg_end);
        (start < stop).then(|| AdviseRange {
            _region: v.region.clone(),
            ptr: NonNull::new(start as *mut u8).unwrap(),
            len: stop - start,
        })
    }

    /// Collects host-page-aligned slices of live host regions overlapping `[addr, addr + len)` for
    /// non-destructive `madvise(2)` hints executed after releasing the BKL.
    ///
    /// Skips reserved (`PROT_NONE`), foreign (`[vvar]`), GPU, and FUSE on-demand mappings, and
    /// clips ranges to `file_len` so pages past EOF are never advised. When `file_only` is true
    /// (`MADV_NORMAL`, `MADV_RANDOM`, `MADV_SEQUENTIAL`), only file-backed host mappings are
    /// included so anonymous and recycled host VMAs are never split; otherwise (`MADV_WILLNEED`),
    /// untouched anonymous VMAs are still skipped.
    pub fn advise_ranges(&self, addr: u64, len: u64, file_only: bool) -> Vec<AdviseRange> {
        let end = addr.saturating_add(len);
        let first = self
            .vmas
            .range(..=addr)
            .next_back()
            .map_or(addr, |(&s, _)| s);
        let mut out: Vec<AdviseRange> = Vec::new();
        for (&s, v) in self
            .vmas
            .range(first..end)
            .filter(|&(&s, v)| s + v.len > addr)
        {
            if v.reserved() || v.foreign() || v.region.gpu.is_some() || v.fill.is_some() {
                continue;
            }
            if file_only {
                if v.file_id.is_none() || v.region.anonymous.is_some() {
                    continue;
                }
            } else if v.backing == Backing::Anonymous && !v.was_written() {
                continue;
            }
            let from = addr.max(s);
            let to = end.min(s + v.file_len);
            if from >= to {
                continue;
            }
            let Some(range) = Self::advise_slice(s, v, from, to) else {
                continue;
            };
            let start = range.ptr.as_ptr() as usize;
            let stop = start + range.len;
            if let Some(last) = out.last_mut()
                && Arc::ptr_eq(&last._region, &range._region)
                && start >= last.ptr.as_ptr() as usize
                && start <= last.ptr.as_ptr() as usize + last.len
            {
                let new_end = (last.ptr.as_ptr() as usize + last.len).max(stop);
                last.len = new_end - last.ptr.as_ptr() as usize;
            } else {
                out.push(range);
            }
        }
        out
    }

    /// Faults one page of VMA `s` via [`Self::try_fault_in`] when absent, then touches its host
    /// backing for `MADV_POPULATE_READ` / `MADV_POPULATE_WRITE`.
    ///
    /// # Safety
    ///
    /// `[page, page + bytes)` must lie within backed, in-EOF host memory of VMA `s` (and be
    /// host-writable when `write` is true).
    unsafe fn fault_populate_page(
        &self,
        s: u64,
        page: u64,
        bytes: usize,
        need: u32,
        write: bool,
    ) -> Result<(), Errno> {
        if self.mmu.translate(page, need).is_none()
            && !self.try_fault_in(page, need).map_err(|_| Errno::EFAULT)?
        {
            return Err(Errno::EFAULT);
        }
        // SAFETY: guaranteed by the caller.
        unsafe { self.vmas[&s].populate_host((page - s) as usize, bytes, write) };
        Ok(())
    }

    /// Advances `madvise(MADV_POPULATE_READ | MADV_POPULATE_WRITE)` along `walk`, matching
    /// Linux 6.1's `do_madvise` + `madvise_populate`:
    /// - Skips unmapped gaps (`walk.has_gap`) so the caller reports `ENOMEM` at the end unless a
    ///   later VMA fails with `EINVAL` or `EFAULT`.
    /// - Refuses VMAs lacking the requested guest permission (`PROT_READ` / `PROT_WRITE`) or
    ///   special `[vvar]` / GPU mappings with `EINVAL`.
    /// - Refreshes stale file extents, faults tmpfs and software-tracked private files, yields for
    ///   unlocked FUSE fills or `>= 64 KB` regular-file `MADV_WILLNEED` warming, preserves CoW on
    ///   read while breaking CoW on write, installs missing soft PTEs, and stops with `EFAULT` at
    ///   the first page past EOF or failing allocation.
    pub(crate) fn populate_step(
        &mut self,
        walk: &mut PopulateWalk,
        write: bool,
    ) -> Result<PopulateStep, Errno> {
        const ADVISE_MIN: u64 = 64 * 1024;
        let need = if write { prot::WRITE } else { prot::READ };

        while walk.cursor < walk.end {
            let Some((s, v)) = self.next_vma(walk.cursor, walk.end) else {
                walk.has_gap = true;
                walk.cursor = walk.end;
                break;
            };
            if walk.cursor < s {
                walk.has_gap = true;
                walk.cursor = s;
            }
            if v.foreign() || v.region.gpu.is_some() || v.prot & need == 0 {
                return Err(Errno::EINVAL);
            }
            let stop = walk.end.min(s + v.len);

            // On-demand FUSE mapping: request unlocked fills for missing pages, fail past EOF,
            // install PTEs (including shared-write baselines), and touch host memory.
            if v.fill.is_some() {
                for page in (walk.cursor..stop).step_by(PAGE_SIZE as usize) {
                    let v = &self.vmas[&s];
                    if let Some((fill, fpage)) = v.unread(s, page) {
                        walk.cursor = page;
                        return Ok(PopulateStep::Fill(fill, fpage));
                    }
                    if page >= s + v.contents_len() {
                        return Err(Errno::EFAULT);
                    }
                    // SAFETY: `page` lies within `[s, s + v.contents_len())`, is already filled in
                    // the memfd, and is mapped writable on the host whenever `write` is true.
                    unsafe { self.fault_populate_page(s, page, PAGE_SIZE as usize, need, write)? };
                }
                walk.cursor = stop;
                continue;
            }

            // Non-FUSE mappings: refresh the host file extent when `walk.cursor` reaches recorded
            // EOF; if still past EOF (or past a shared-anonymous host region end), fail `EFAULT`.
            if walk.cursor >= s + v.file_len {
                if self.refresh_file_extent(walk.cursor) == Some(true) {
                    continue;
                }
                return Err(Errno::EFAULT);
            }
            let in_eof = stop.min(s + v.file_len);

            // Tmpfs mappings (read or write) and software-tracked private files (write): admit
            // each page through `try_fault_in` before touching host memory.
            if v.pages.as_ref().is_some_and(|t| t.tmpfs.is_some() || write) {
                for page in (walk.cursor..in_eof).step_by(PAGE_SIZE as usize) {
                    let bytes = (in_eof - page).min(PAGE_SIZE) as usize;
                    // SAFETY: `[page, page + bytes)` lies within `[s, s + v.file_len)` and is
                    // backed by a live host mapping (writable when `write` is true).
                    unsafe { self.fault_populate_page(s, page, bytes, need, write)? };
                }
                walk.cursor = in_eof;
                continue;
            }

            // Warm large regular file slices with host `MADV_WILLNEED` outside the BKL so disk
            // readahead does not stall other guest threads, then resume under the BKL to fault.
            if v.file_id.is_some()
                && v.region.anonymous.is_none()
                && walk.cursor >= walk.warmed_until
                && in_eof - walk.cursor >= ADVISE_MIN
                && let Some(range) = Self::advise_slice(s, v, walk.cursor, in_eof)
            {
                walk.warmed_until = walk.warmed_until.max(in_eof);
                return Ok(PopulateStep::Advise(range));
            }

            // Fault host pages and install missing soft page-table entries.
            let cursor = walk.cursor;
            if v.backing == Backing::Anonymous && write {
                self.cow_settle(cursor, in_eof)?;
                self.prepare_anon_write(s, v)?;
            } else if write && v.is_memfd_private_file() {
                self.prepare_memfd_private_write(s, v, cursor)?;
            }
            if v.backing == Backing::Anonymous && !write {
                self.fill_anon_non_cow(s, v, cursor, in_eof)
                    .map_err(map_err)?;
                // Read-populate without breaking CoW or setting `v.written`: touch borrowed pages
                // via the owner's host memory and non-borrowed runs via our own.
                let cow = self.cow.borrow();
                let mut cur = cursor;
                for (page, len, host, _) in cow.borrowed_in(cursor, in_eof) {
                    if page > cur {
                        // SAFETY: `[cur, page)` lies inside this VMA's host memory.
                        unsafe {
                            v.populate_host((cur - s) as usize, (page - cur) as usize, false)
                        };
                    }
                    // SAFETY: `b.region` retains the borrowed host page.
                    unsafe { appine_hal::populate(host.as_ptr(), len as usize) };
                    cur = page + len;
                }
                if cur < in_eof {
                    // SAFETY: `[cur, in_eof)` lies inside this VMA's host memory.
                    unsafe { v.populate_host((cur - s) as usize, (in_eof - cur) as usize, false) };
                }
            } else {
                // SAFETY: `[cursor, in_eof)` lies within `[s, s + v.file_len)` and holds host memory.
                let host = unsafe { v.host.add((cursor - s) as usize) };
                unsafe {
                    self.mmu
                        .fill_shared(cursor, host, in_eof - cursor, v.prefill_prot())
                }
                .map_err(|_| Errno::ENOMEM)?;
                // SAFETY: `[cursor, in_eof)` lies within `[s, s + v.file_len)` and is backed by
                // live host memory (writable on the host whenever `write` is true: anonymous CoW
                // was just settled, writable private files are never `v.cow`, and writable shared
                // files are mapped RW).
                unsafe {
                    v.populate_host((cursor - s) as usize, (in_eof - cursor) as usize, write)
                };
            }

            walk.cursor = in_eof;
        }
        Ok(PopulateStep::Done)
    }
}

#[cfg(test)]
thread_local! {
    static UNMAP_PREPARE_FAIL: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
fn check_map_failpoint(countdown: &Cell<usize>) -> Result<(), MapError> {
    if countdown.replace(countdown.get().saturating_sub(1)) == 1 {
        return Err(MapError::OutOfMemory);
    }
    Ok(())
}

#[inline]
fn mmu_prepare_unmap(mmu: &mut Mmu, gva: u64, len: u64) -> Result<(), MapError> {
    #[cfg(test)]
    UNMAP_PREPARE_FAIL.with(check_map_failpoint)?;
    mmu.prepare_unmap(gva, len)
}

#[inline]
fn mmu_unmap(mmu: &mut Mmu, gva: u64, len: u64) -> Result<(), MapError> {
    #[cfg(test)]
    UNMAP_PREPARE_FAIL.with(check_map_failpoint)?;
    mmu.unmap(gva, len)
}

/// Unmaps `[gva, gva + len)` for non-rollbackable backing changes (truncation and FUSE
/// invalidation). On partial-superpage demotion OOM, falls back to clearing whole enclosing
/// 2 MiB superpages without allocation and expiring watches across the widened range;
/// still-valid pages in a cleared superpage fault back in on next access.
fn unmap_or_clear_superpages(mmu: &mut Mmu, gva: u64, len: u64) -> std::ops::Range<u64> {
    if let Err(err) = mmu_unmap(mmu, gva, len) {
        debug_assert_eq!(err, MapError::OutOfMemory);
        mmu.unmap_noalloc(gva, len)
            .expect("valid page-aligned range for allocation-free unmap")
    } else {
        gva..gva + len
    }
}

/// Unmaps `[addr, addr + len)` via [`unmap_or_clear_superpages`] and unmirrors both `[addr,
/// addr + len)` and any widened cleared 2 MiB superpage range from `arena`. Returns `false` if
/// any `arena.unmirror` call failed (caller must demote the Direct Arena).
fn unmap_and_unmirror(mmu: &mut Mmu, arena: Option<&ArenaLease>, addr: u64, len: u64) -> bool {
    let mut ok = true;
    if let Some(arena) = arena
        && !arena.unmirror(addr, len)
    {
        ok = false;
    }
    let cleared = unmap_or_clear_superpages(mmu, addr, len);
    if (cleared.start < addr || cleared.end > addr + len)
        && let Some(arena) = arena
        && !arena.unmirror(cleared.start, cleared.end - cleared.start)
    {
        ok = false;
    }
    ok
}

impl Mm {
    /// Test helper wrapping [`Mm::discard_range`] for callers that expect no gap/error.
    #[cfg(test)]
    fn discard(&mut self, addr: u64, len: u64) -> Result<Vec<Reread>, Errno> {
        let (rereads, res) = self.discard_range(addr, len, false);
        res.map(|()| rereads)
    }

    /// madvise(`MADV_DONTNEED`, `MADV_DONTNEED_LOCKED`): anonymous memory goes back to the host
    /// (reading zero afterwards); the written pages of private file mappings go back to the file's
    /// contents (Linux drops their copies and reads the file again): whole host pages of a host
    /// file mapping through the host, the rest returned as [`Reread`]s for the caller to read from
    /// the file; shared mappings stay unchanged. Walks mapped VMAs in order like Linux 6.1's
    /// `do_madvise`: unmapped gaps are skipped and reported as `ENOMEM` at the end, while a
    /// foreign (`[vvar]`), GPU (`VM_PFNMAP`), or (unless `allow_locked`) locked VMA stops
    /// immediately with `EINVAL` (taking precedence over earlier gaps), still returning partial
    /// [`Reread`]s collected beforehand. `MADV_DONTNEED_LOCKED` discards pages without unlocking
    /// the VMA.
    pub(crate) fn discard_range(
        &mut self,
        addr: u64,
        len: u64,
        allow_locked: bool,
    ) -> (Vec<Reread>, Result<(), Errno>) {
        self.discard_with_pagemap(addr, len, allow_locked, appine_hal::pagemap_readable())
    }

    pub(super) fn discard_with_pagemap(
        &mut self,
        addr: u64,
        len: u64,
        allow_locked: bool,
        pagemap: bool,
    ) -> (Vec<Reread>, Result<(), Errno>) {
        let mut rereads = Vec::new();
        let Some(len) = page_up(len) else {
            return (rereads, Err(Errno::EINVAL));
        };
        let Some(end) = addr.checked_add(len) else {
            return (rereads, Err(Errno::EINVAL));
        };
        let mut cursor = addr;
        let mut has_gap = false;
        while cursor < end {
            let Some((s, v)) = self.next_vma(cursor, end) else {
                has_gap = true;
                break;
            };
            if cursor < s {
                has_gap = true;
                cursor = s;
            }
            if !v.can_modify_madv_discard() {
                return (rereads, Err(Errno::EPERM));
            }
            if (!allow_locked && v.locked) || v.foreign() || v.region.gpu.is_some() {
                return (rereads, Err(Errno::EINVAL));
            }
            let stop = end.min(s + v.len);
            if v.backing == Backing::Anonymous && !v.reserved() {
                let demote = self.finish_write_probe(s, v);
                let (exec, host) = (v.prot & prot::EXEC != 0, v.host);
                let vdso = self.is_vdso_start(s);
                if demote {
                    self.demote_direct_arena();
                }
                // Without pagemap, a soft entry is evidence for fallback swap attribution.
                // Settling a loan can install an entry even when none is present yet.
                let zap = !pagemap
                    && !vdso
                    && (self.mmu.next_present(cursor, stop) < stop
                        || self.first_cow_in(cursor, stop).is_some());
                if zap && let Err(e) = mmu_prepare_unmap(&mut self.mmu, cursor, stop - cursor) {
                    return (rereads, Err(map_err(e)));
                }
                // Borrowers still need lent pages, and borrowed pages are replaced by our own
                // (reading zero afterwards)
                if let Err(e) = self.cow_settle(cursor, stop) {
                    return (rereads, Err(e));
                }
                if exec {
                    self.code_ranges.push((cursor, stop - cursor));
                }
                // SAFETY: [cursor, stop) is inside this VMA, and its host memory is the VMA's
                // private anonymous memory
                let region = self.vmas[&s].region.clone();
                unsafe {
                    discard_region_host(
                        &region,
                        host.add((cursor - s) as usize),
                        (stop - cursor) as usize,
                    )
                };
                // The vDSO comes back as the kernel's image, not zeros (on Linux a special
                // mapping whose pages fault back in; breakpoints written into it are gone)
                if vdso {
                    let image = self.vdso_image();
                    let (from, to) = (
                        (cursor - s) as usize,
                        ((stop - s) as usize).min(image.len()),
                    );
                    if from < to {
                        // SAFETY: [from, to) is inside this VMA's host memory, writable on the host
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                image[from..].as_ptr(),
                                host.add(from).as_ptr(),
                                to - from,
                            )
                        };
                    }
                } else if zap {
                    self.vmas[&s].present_run.set((0, 0));
                    self.arena_unmirror(cursor, stop - cursor);
                    self.mmu
                        .unmap(cursor, stop - cursor)
                        .expect("pre-demoted discard range");
                    self.dirty = true;
                } else {
                    self.mmu.invalidate_page_watches(cursor..stop);
                }
            } else if v.backing == Backing::PrivateFile && v.written.get() {
                // Only written pages differ from the file, and whole pages past the end of the
                // file have no entries. Fork marks every read-only private file VMA `cow` (even if
                // written before becoming read-only); unshare it first so discarding reverts only
                // this address space without corrupting the peer.
                let in_file = stop.min(s + page_up(v.contents_len()).unwrap_or(v.len));
                if cursor < in_file {
                    if v.cow
                        && let Err(e) = self.unshare(s)
                    {
                        return (rereads, Err(e));
                    }
                    let has_tracked_pages = {
                        let v = &self.vmas[&s];
                        v.relro_hash.set(None);
                        v.ro_prefilled.set(false);
                        if Self::is_ro_source(v) {
                            self.ro_changed = true;
                        }
                        v.fill.is_none() && v.pages.is_some()
                    };
                    if has_tracked_pages {
                        if let Err(e) = mmu_prepare_unmap(&mut self.mmu, cursor, in_file - cursor) {
                            return (rereads, Err(map_err(e)));
                        }
                        self.arena_unmirror(cursor, in_file - cursor);
                        self.mmu
                            .unmap(cursor, in_file - cursor)
                            .expect("pre-demoted discard range");
                        let v = &self.vmas[&s];
                        let t = v.pages.as_ref().unwrap();
                        let lo = v.offset() + cursor - s;
                        let hi = v.offset() + in_file - s;
                        let grain = t.page_size();
                        t.copied
                            .borrow_mut()
                            .retain(|off| *off < lo || *off + grain > hi);
                        self.dirty = true;
                    }
                    let v = &self.vmas[&s];
                    if v.prot & prot::EXEC != 0 {
                        self.code_ranges.push((cursor, in_file - cursor));
                    }
                    // Read on demand: its host file holds what was read, which the rest of a host
                    // page is read back from
                    if let Some(fill) = &v.fill {
                        use std::os::unix::fs::FileExt;
                        // SAFETY: [cursor, in_file) is inside this VMA's host file mapping
                        let left = unsafe {
                            discard_file_host(
                                v.host.add((cursor - s) as usize),
                                (in_file - cursor) as usize,
                            )
                        };
                        let base = v.offset() + (cursor - s);
                        for (off, l) in left {
                            // SAFETY: this piece lies inside this VMA's own writable host memory
                            let dst = unsafe {
                                std::slice::from_raw_parts_mut(
                                    v.host.as_ptr().add((cursor - s) as usize + off),
                                    l,
                                )
                            };
                            if fill.host.read_exact_at(dst, base + off as u64).is_err() {
                                dst.fill(0);
                            }
                        }
                        cursor = stop;
                        continue;
                    }
                    let base = v.file_id.map_or(0, |f| f.2) + (cursor - s);
                    let reread = |a: u64, l: u64| Reread {
                        addr: a,
                        len: l,
                        ino: v.ino,
                        offset: base + (a - cursor),
                    };
                    if v.region.anonymous.is_none() && !v.region.is_memfd() {
                        // A host private file mapping: the host drops its copies of whole host
                        // pages
                        // SAFETY: [cursor, in_file) is inside this VMA's host file mapping
                        let left = unsafe {
                            discard_file_host(
                                v.host.add((cursor - s) as usize),
                                (in_file - cursor) as usize,
                            )
                        };
                        for (off, l) in left {
                            rereads.push(reread(cursor + off as u64, l as u64));
                        }
                    } else {
                        // Anonymous or memfd memory holding a copy of the file (copied before it
                        // became writable, or unshared above)
                        rereads.push(reread(cursor, in_file - cursor));
                    }
                }
            }
            cursor = stop;
        }
        let res = if has_gap { Err(Errno::ENOMEM) } else { Ok(()) };
        (rereads, res)
    }

    /// Stores `data` at `addr` in a private file mapping, from the file again after
    /// [`discard_range`](Self::discard_range) (its pages are never lent, so they are written in place).
    pub fn fill_private(&mut self, addr: u64, data: &[u8]) {
        let Some((&s, v)) = self.vmas.range(..=addr).next_back() else {
            return;
        };
        let end = addr.saturating_add(data.len() as u64);
        if v.backing != Backing::PrivateFile || v.cow || end > s + v.len {
            return;
        }
        if let Some(pages) = &v.pages
            && pages.tmpfs.is_none()
            && !data.is_empty()
        {
            let from = pages.page_start(v.offset() + addr - s);
            pages
                .copied
                .borrow_mut()
                .extend((from..v.offset() + end - s).step_by(pages.page_size() as usize));
        }
        // SAFETY: [addr, end) is inside this VMA's own writable host memory
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                v.host.as_ptr().add((addr - s) as usize),
                data.len(),
            );
        }
    }

    /// process_mrelease: every process using this address space is exiting, so its private memory
    /// goes back to the host now, as Linux's `__oom_reap_task_mm` unmaps the pages of every VMA
    /// that is anonymous or not shared, while the VMAs (and `/proc/<pid>/maps`) stay as they are.
    /// Written private anonymous memory reads zero afterwards; borrowed pages are returned without
    /// copying once their entries point at the VMA's own page. A failed remap keeps the loan.
    /// Lent pages stay for their borrowers. Written private file mappings revert to the file
    /// on whole host pages, or to zeros if copied into anonymous memory.
    /// On Linux a later fault anywhere in a reaped address space is `SIGBUS` (`MMF_UNSTABLE`), so
    /// what the dying threads would see is never relied on. Executable and `PROT_NONE`-reserved
    /// mappings are left alone: the former's translations would have to be invalidated (the vDSO
    /// among them), the latter hold nothing.
    pub fn release(&mut self) {
        self.native_maps.clear();
        self.native_unmap_tombstones.clear();
        self.native_ovl_holds.clear();
        let kept = |v: &Vma| v.prot & prot::EXEC != 0 || v.reserved();
        let mut retained = self.cow.borrow().lent.clone();
        let mut remapped = Vec::new();
        for (&s, v) in self
            .vmas
            .iter()
            .filter(|(_, v)| v.backing == Backing::Anonymous && !kept(v))
        {
            for (g, n) in self
                .cow
                .borrow()
                .borrowed_in(s, s + v.len)
                .flat_map(|(g, n, _, _)| leaf_chunks(g, n))
            {
                let remap = |g, n| {
                    unsafe {
                        cow_map_shared(&self.mmu, g, Self::own_page(s, v, g), n, mmu_prot(v.prot))
                    }
                    .is_ok()
                };
                if remap(g, n) {
                    push_range(&mut remapped, g, n);
                } else if n == PAGE_SIZE {
                    insert_extent(&mut retained, g, n);
                } else {
                    for page in (g..g + n).step_by(PAGE_SIZE as usize) {
                        if remap(page, PAGE_SIZE) {
                            push_range(&mut remapped, page, PAGE_SIZE);
                        } else {
                            insert_extent(&mut retained, page, PAGE_SIZE);
                        }
                    }
                }
            }
        }
        let mut returned = Vec::new();
        for (g, n) in remapped {
            returned.extend(self.cow.get_mut().remove_borrowed(g, g + n));
        }
        // Threads still running guest code flush before the owners get their pages back
        self.give_back(returned);
        for (&s, v) in self
            .vmas
            .iter()
            .filter(|(_, v)| !kept(v) && v.was_written())
        {
            match v.backing {
                Backing::Anonymous => self.discard_unlent_in(s, v, &retained),
                // Only written pages differ from the file (a `cow` mapping never is), and whole
                // pages past its end have no entries
                Backing::PrivateFile if !v.cow => {
                    let len = page_up(v.contents_len()).unwrap_or(v.len).min(v.len) as usize;
                    let discarded = if v.region.anonymous.is_none() && !v.region.is_memfd() {
                        // SAFETY: [host, host + len) is this VMA's own private file mapping.
                        unsafe { discard_whole_host_pages(v.host, len) }
                    } else {
                        // SAFETY: [host, host + len) is this VMA's own anonymous or memfd memory.
                        unsafe { discard_region_host(&v.region, v.host, len) };
                        0..len
                    };
                    self.mmu.invalidate_page_watches(
                        s + discarded.start as u64..s + discarded.end as u64,
                    );
                }
                _ => {}
            }
        }
    }

    /// Discards written `MAP_DROPPABLE` pages under memory pressure, including sealed VMAs.
    /// Returns whether any backed ranges were discarded.
    pub(crate) fn reclaim_droppable(&mut self) -> bool {
        let mut ranges = Vec::new();
        let mut demote = false;
        for (&s, v) in &self.vmas {
            if !v.droppable
                || v.backing != Backing::Anonymous
                || v.reserved()
                || v.foreign()
                || v.region.has_io_write_pins()
            {
                continue;
            }
            demote |= self.finish_write_probe(s, v);
            if !v.was_written() {
                continue;
            }
            let end = s + v.host_len();
            if v.len > EAGER_MAX {
                for (lo, hi) in self.touched_windows(s) {
                    let hi = hi.min(end);
                    if lo < hi {
                        ranges.push((s, lo, hi));
                    }
                }
            } else if s < end && self.mmu.next_present(s, end) < end {
                ranges.push((s, s, end));
            }
        }
        if demote {
            self.demote_direct_arena();
        }
        if ranges.is_empty() {
            return false;
        }

        // Unmapping expires page watches. After the shootdown, guest accesses must refault
        // under the BKL before they can reach the backing again.
        for &(s, lo, hi) in &ranges {
            if !unmap_and_unmirror(&mut self.mmu, self.direct_arena.as_ref(), lo, hi - lo) {
                self.demote_direct_arena();
            }
            let v = &self.vmas[&s];
            v.present_run.set((0, 0));
            if v.prot & prot::EXEC != 0 {
                self.code_ranges.push((lo, hi - lo));
            }
        }
        self.dirty = true;
        self.sync_except(None);

        for (s, lo, hi) in ranges {
            // Droppable mappings always wipe on fork, so neither side can hold a CoW loan.
            debug_assert!(!self.cow.borrow().has_lent_in(lo, hi));
            debug_assert!(!self.cow.borrow().has_borrowed_in(lo, hi));
            let v = &self.vmas[&s];
            let host = Self::own_page(s, v, lo);
            // SAFETY: host_len bounds this slice of the VMA's live private anonymous backing.
            unsafe { discard_region_host(&v.region, host, (hi - lo) as usize) };
        }
        true
    }

    /// Name private anonymous memory or anonymous shmem, preserving madvise's partial updates.
    pub(crate) fn set_vma_anon_name(
        &mut self,
        addr: u64,
        end: u64,
        name: Option<Rc<[u8]>>,
    ) -> Result<(), Errno> {
        let vdso = self.vdso_range();
        self.update_range(
            addr,
            end - addr,
            Errno::EAGAIN,
            |s, v| {
                let special = v.foreign() || vdso.is_some_and(|(lo, hi)| (lo..hi).contains(&s));
                if !(v.backing == Backing::Anonymous || v.shared_zero() && v.may_write || special) {
                    return Err(Errno::EBADF);
                }
                let changed = v.anon_name != name;
                // Linux special_mapping_split refuses a split of vDSO or vvar.
                if changed && special && (addr > s || end < s + v.len) {
                    return Err(Errno::EINVAL);
                }
                Ok(changed)
            },
            |v| v.anon_name = name.clone(),
        )
    }

    /// `MADV_DONTDUMP`, `MADV_DODUMP`: whether `[addr, addr + len)` is written to core files.
    /// Acts on mapped portions in order and returns `ENOMEM` at the end if any gap existed.
    pub fn set_dontdump(&mut self, addr: u64, len: u64, dontdump: bool) -> Result<(), Errno> {
        self.update_range(
            addr,
            len,
            Errno::ENOMEM,
            |_, v| {
                if v.droppable && !dontdump {
                    Err(Errno::EINVAL)
                } else {
                    Ok(true)
                }
            },
            |v| v.dontdump = dontdump,
        )
    }

    /// `MADV_WIPEONFORK`, `MADV_KEEPONFORK`: whether a forked child gets `[addr, addr + len)`
    /// zero-filled ([`Vma::wipeonfork`]). Wiping applies only to private anonymous memory
    /// (`EINVAL` stops at the offending VMA, taking precedence over earlier unmapped gaps).
    pub fn set_wipeonfork(&mut self, addr: u64, len: u64, wipe: bool) -> Result<(), Errno> {
        self.update_range(
            addr,
            len,
            Errno::ENOMEM,
            |_, v| {
                if wipe && !v.can_modify_madv_discard() {
                    Err(Errno::EPERM)
                } else if wipe && v.backing != Backing::Anonymous || !wipe && v.droppable {
                    Err(Errno::EINVAL)
                } else {
                    Ok(true)
                }
            },
            |v| v.wipeonfork = wipe,
        )
    }

    /// `MADV_DONTFORK`, `MADV_DOFORK`: whether a forked child gets `[addr, addr + len)` at all.
    /// Acts on mapped portions in order and returns `ENOMEM` at the end if any gap existed.
    pub fn set_dontfork(&mut self, addr: u64, len: u64, dontfork: bool) -> Result<(), Errno> {
        self.update_range(
            addr,
            len,
            Errno::ENOMEM,
            |_, v| {
                if dontfork && !v.can_modify_madv_discard() {
                    Err(Errno::EPERM)
                } else {
                    Ok(true)
                }
            },
            |v| v.dontfork = dontfork,
        )
    }

    /// Walks mapped VMAs in `[addr, addr + len)` like Linux 6.1's `do_madvise`: validates each VMA
    /// slice, splits at its ends and applies `f`, skipping unmapped gaps (returning `ENOMEM` at
    /// the end if any gap existed) and stopping immediately on a VMA validation or split error.
    fn update_range(
        &mut self,
        addr: u64,
        len: u64,
        split_error: Errno,
        needs_update: impl Fn(u64, &Vma) -> Result<bool, Errno>,
        f: impl Fn(&mut Vma),
    ) -> Result<(), Errno> {
        let end = addr.checked_add(len).ok_or(Errno::ENOMEM)?;
        let mut cursor = addr;
        let mut has_gap = false;
        while cursor < end {
            let Some((s, v)) = self.next_vma(cursor, end) else {
                has_gap = true;
                break;
            };
            if cursor < s {
                has_gap = true;
                cursor = s;
            }
            let stop = end.min(s + v.len);
            if !needs_update(s, v)? {
                cursor = stop;
                continue;
            }
            self.room_for(self.splits(&[cursor, stop]))
                .map_err(|_| split_error)?;
            self.split_at(cursor);
            self.split_at(stop);
            f(self.vmas.get_mut(&cursor).unwrap());
            self.join_anon_vmas_at(cursor);
            self.join_anon_vmas_at(stop);
            cursor = stop;
        }
        if has_gap { Err(Errno::ENOMEM) } else { Ok(()) }
    }

    /// Bytes already locked in `[addr, addr + len)` (mlock counts only the newly locked part).
    pub fn locked_in(&self, addr: u64, len: u64) -> u64 {
        let end = addr.saturating_add(len);
        self.vmas
            .iter()
            .filter(|&(&s, v)| v.locked && s < end && s + v.len > addr)
            .map(|(&s, v)| (s + v.len).min(end) - s.max(addr))
            .sum()
    }

    /// Bytes locked (VmLck in `/proc/<pid>/status`, `RLIMIT_MEMLOCK`).
    pub fn locked_bytes(&self) -> u64 {
        self.vmas.values().filter(|v| v.locked).map(|v| v.len).sum()
    }

    /// Whether locking `more` additional bytes stays within `limit` (`RLIMIT_MEMLOCK`).
    pub fn can_lock(&self, more: u64, limit: u64) -> bool {
        self.locked_bytes().saturating_add(more) <= limit
    }

    /// Whether the mapping containing `addr` is locked.
    pub fn is_locked_at(&self, addr: u64) -> bool {
        self.vmas
            .range(..=addr)
            .next_back()
            .is_some_and(|(&s, v)| addr < s + v.len && v.locked)
    }

    /// mlock, munlock: locks or unlocks contiguous mapped VMAs in `[addr, addr + len)` (widened to
    /// pages), matching Linux 6.1's `apply_vma_lock_flags`: stops at the first unmapped gap and
    /// returns `ENOMEM`, leaving earlier contiguous VMAs updated and VMAs after the gap untouched.
    pub fn set_locked(&mut self, addr: u64, len: u64, locked: bool) -> Result<(), Errno> {
        let start = addr & !(PAGE_SIZE - 1);
        let end = page_up(addr.checked_add(len).ok_or(Errno::ENOMEM)?).ok_or(Errno::ENOMEM)?;
        let mut cursor = start;
        while cursor < end {
            let Some((&s, v)) = self
                .vmas
                .range(..=cursor)
                .next_back()
                .filter(|&(&s, v)| s + v.len > cursor)
            else {
                return Err(Errno::ENOMEM);
            };
            let stop = end.min(s + v.len);
            if v.droppable {
                cursor = stop;
                continue;
            }
            self.room_for(self.splits(&[cursor, stop]))?;
            self.split_at(cursor);
            self.split_at(stop);
            self.vmas.get_mut(&cursor).unwrap().locked = locked;
            self.join_anon_vmas_at(cursor);
            self.join_anon_vmas_at(stop);
            cursor = stop;
        }
        Ok(())
    }

    /// mlockall, munlockall: locks or unlocks every mapping.
    pub fn set_all_locked(&mut self, locked: bool) {
        for v in self.vmas.values_mut() {
            v.locked = locked && !v.droppable;
        }
        let mut demote = false;
        for &s in self.vmas.keys() {
            demote |= self.join_anon_vmas_at_inner(s);
        }
        if demote {
            self.demote_direct_arena();
        }
    }

    /// Populates `[addr, addr + len)` for `mlock`/`mlock2` without `MLOCK_ONFAULT` (Linux 6.1's
    /// `__mm_populate(ignore_errors=false)`): stops immediately and returns `ENOMEM` when a
    /// `PROT_NONE` mapping is encountered (leaving earlier VMAs populated and later ones
    /// untouched).
    #[cfg(test)]
    pub fn populate_mlock(&self, addr: u64, len: u64) -> Result<(), Errno> {
        let mut cursor = addr;
        let end = addr.saturating_add(len);
        while cursor < end {
            match self.populate_mlock_step(&mut cursor, end, true)? {
                Some((_, _, stop)) => cursor = stop,
                None => break,
            }
        }
        Ok(())
    }

    /// The next unread FUSE `Fill` page at or after `cursor` within `[cursor, end)` regardless of
    /// guest permissions (Linux 6.1's `madvise_willneed` reads ahead into the page cache even on
    /// `PROT_NONE` file mappings). Returns `(guest_page_addr, vma_stop, fill, file_page)`.
    pub(crate) fn next_unread_fill(
        &self,
        cursor: u64,
        end: u64,
    ) -> Option<(u64, u64, Rc<Fill>, u64)> {
        if !self.fills || cursor >= end {
            return None;
        }
        let first = self
            .vmas
            .range(..=cursor)
            .next_back()
            .map_or(cursor, |(&s, _)| s);
        for (&s, v) in self
            .vmas
            .range(first..end)
            .filter(|&(&s, v)| s + v.len > cursor)
        {
            let Some(fill) = &v.fill else {
                continue;
            };
            let stop = end.min(s + v.len);
            let extent = if fill.size_stale.get() {
                v.len
            } else {
                v.contents_len()
            };
            let from = cursor.max(s);
            let to = stop.min(s + extent);
            if from >= to {
                continue;
            }
            let base_page = v.offset() / PAGE_SIZE;
            let lo = (from - s) / PAGE_SIZE;
            let hi = (to - s).div_ceil(PAGE_SIZE);
            if let Some(fpage) = fill.first_missing(base_page + lo, base_page + hi) {
                let guest_page = s + (fpage - base_page) * PAGE_SIZE;
                return Some((guest_page, stop, fill.clone(), fpage));
            }
        }
        None
    }

    /// Populates `[cursor, end)` for `mlock`/`mlock2`/`mlockall`/`MAP_POPULATE`/`remap_file_pages`,
    /// yielding `Ok(Some((fill, page, vma_stop)))` when a cold FUSE `Fill` page must be fetched
    /// outside the BKL. With `fail_on_none`, stops immediately and returns `ENOMEM` on `PROT_NONE`.
    pub(crate) fn populate_mlock_step(
        &self,
        cursor: &mut u64,
        end: u64,
        fail_on_none: bool,
    ) -> Result<Option<(Rc<Fill>, u64, u64)>, Errno> {
        let start = *cursor;
        let first = self
            .vmas
            .range(..=start)
            .next_back()
            .map_or(start, |(&s, _)| s);
        for (&s, v) in self
            .vmas
            .range(first..end)
            .filter(|&(&s, v)| s + v.len > start)
        {
            let from = (*cursor).max(s);
            let stop = end.min(s + v.len);
            if v.prot == 0 {
                if fail_on_none {
                    return Err(Errno::ENOMEM);
                }
                *cursor = stop;
                continue;
            }
            if v.fill.is_some() {
                let lo = from & !(PAGE_SIZE - 1);
                let hi = page_up(stop).unwrap_or(stop);
                let need = mmu_prot(v.prot);
                for page in (lo..hi).step_by(PAGE_SIZE as usize) {
                    if let Some((fill, fpage)) = v.unread(s, page) {
                        *cursor = page;
                        return Ok(Some((fill, fpage, stop)));
                    }
                    if page >= s + v.contents_len() {
                        break;
                    }
                    if self.mmu.next_present(page, page + PAGE_SIZE) != page {
                        let _ = self.try_fault_in(page, need);
                    }
                    // SAFETY: `page` lies within `[s, s + v.contents_len())` and is already filled.
                    unsafe { v.populate_host((page - s) as usize, PAGE_SIZE as usize, false) };
                }
                *cursor = stop;
                continue;
            }
            let to = end.min(s + v.file_len);
            if from >= to {
                *cursor = stop;
                continue;
            }
            let (lo, hi) = (from & !(PAGE_SIZE - 1), page_up(to).unwrap_or(to));
            if v.tmpfs().is_some() {
                for page in (lo..hi).step_by(PAGE_SIZE as usize) {
                    if self.mmu.next_present(page, page + PAGE_SIZE) != page {
                        self.try_fault_in(page, 0).map_err(|_| Errno::EFAULT)?;
                    }
                }
                *cursor = stop;
                continue;
            } else if v.backing == Backing::Anonymous {
                if v.prot & prot::WRITE == 0 {
                    // Read-only private anonymous memory: Linux 6.1 maps the shared zero page
                    // (not counted as RSS) and does not break CoW. Skipping host touches avoids
                    // inflating mincore RSS or double-counting borrowed CoW pages in smaps.
                    *cursor = stop;
                    continue;
                }
                if v.foreign() || v.region.gpu.is_some() || v.reserved() {
                    *cursor = stop;
                    continue;
                }
                // Writable private anonymous memory: Linux 6.1's populate_vma_page_range faults
                // with FOLL_WRITE, breaking CoW and allocating private host pages (not the zero
                // page) so RSS reflects the populated pages without double-counting borrowed pages.
                self.cow_settle(lo, hi)?;
                self.prepare_anon_write(s, v)?;
            }
            // Install entries before write-populating any host pages. Existing CoW entries
            // retain their translations.
            let write = v.backing == Backing::Anonymous;
            // SAFETY: [lo, hi) lies within the VMA's accessible host extent.
            let host = unsafe { v.host.add((lo - s) as usize) };
            unsafe { self.mmu.fill_shared(lo, host, hi - lo, v.prefill_prot()) }
                .map_err(map_err)?;
            // SAFETY: [from, to) is backed; write-populated anonymous pages have settled CoW.
            unsafe { v.populate_host((from - s) as usize, (to - from) as usize, write) };
            *cursor = stop;
        }
        *cursor = end;
        Ok(None)
    }

    /// File offsets intersecting shared FUSE VMAs for msync and address-space teardown.
    pub(crate) fn fuse_ranges(&self, addr: u64, len: u64) -> Vec<(Rc<Fill>, u64, u64)> {
        if !self.fills || len == 0 {
            return Vec::new();
        }
        let end = addr.saturating_add(len);
        self.vmas
            .range(..end)
            .filter_map(|(&s, v)| {
                let fill = v.fill.as_ref()?;
                (v.backing == Backing::Shared && s + v.len > addr).then(|| {
                    (
                        fill.clone(),
                        v.offset() + addr.saturating_sub(s),
                        v.offset() + v.len.min(end - s),
                    )
                })
            })
            .collect()
    }

    /// Returns the next mapped VMA slice overlapping `[cursor, end)` for Linux 6.1's per-VMA
    /// `msync(2)` loop. When `sync` is true (`MS_SYNC`), populates [`MsyncTarget`] for shared
    /// file mappings (retaining `Arc<HostRegion>` across the unlocked host `msync` call).
    pub(crate) fn next_msync(&self, cursor: u64, end: u64, sync: bool) -> MsyncStep {
        let Some((s, v)) = self.next_vma(cursor, end) else {
            return MsyncStep::Unmapped;
        };
        let start = cursor.max(s);
        let stop = end.min(s + v.len);
        let target = if sync && v.backing == Backing::Shared {
            if let Some(fill) = &v.fill {
                Some(MsyncTarget::Fuse(
                    fill.clone(),
                    v.offset() + (start - s),
                    v.offset() + (stop - s),
                ))
            } else if v.file_id.is_some() && !v.foreign() && v.region.gpu.is_none() && !v.reserved()
            {
                let page = appine_hal::page_size();
                let reg_start = v.region.base.as_ptr() as usize;
                let reg_end = reg_start + v.region.len.next_multiple_of(page);
                let host = v.host.as_ptr() as usize + (start - s) as usize;
                let hstart = (host & !(page - 1)).max(reg_start);
                let hstop = (host + (stop - start) as usize)
                    .next_multiple_of(page)
                    .min(reg_end);
                (hstart < hstop).then(|| {
                    MsyncTarget::Host(MsyncHost {
                        _region: v.region.clone(),
                        addr: hstart,
                        len: hstop - hstart,
                    })
                })
            } else {
                None
            }
        } else {
            None
        };
        MsyncStep::Vma {
            start,
            stop,
            locked: v.locked,
            target,
        }
    }

    /// Seals a page-aligned range only after validating coverage and both boundary splits.
    pub(crate) fn mseal(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        if len == 0 {
            return Ok(());
        }
        self.check_mapped(addr, len)?;
        let end = addr + len;
        let boundaries = [addr, end].map(|a| {
            self.vmas
                .range(..a)
                .next_back()
                .and_then(|(&s, v)| (!v.sealed && s + v.len > a).then_some(a))
        });
        let splits = boundaries.iter().flatten().count();
        if splits != 0 {
            self.room_for(splits)?;
            for a in boundaries.into_iter().flatten() {
                self.split_at(a);
            }
        }
        let mut cursor = addr;
        while let Some((&start, v)) = self.vmas.range_mut(cursor..end).next() {
            cursor = end.min(start + v.len);
            if !v.sealed {
                v.sealed = true;
                self.join_anon_vmas_at(start);
                self.join_anon_vmas_at(cursor);
            }
        }
        Ok(())
    }

    fn has_sealed_in(&self, start: u64, end: u64) -> bool {
        self.vmas
            .range(..start)
            .next_back()
            .is_some_and(|(&s, v)| v.sealed && s + v.len > start)
            || self.vmas.range(start..end).any(|(_, v)| v.sealed)
    }

    /// Implements munmap(2).
    pub fn munmap(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        let len = page_up(len).ok_or(Errno::EINVAL)?;
        if !addr.is_multiple_of(PAGE_SIZE)
            || len == 0
            || addr.checked_add(len).is_none_or(|e| e > 1 << VA_BITS)
        {
            return Err(Errno::EINVAL);
        }
        let end = addr + len;
        if self.has_sealed_in(addr, end) {
            return Err(Errno::EPERM);
        }
        // As on Linux, max_map_count applies only when one VMA is split into three
        let head = self
            .vmas
            .range(..addr)
            .next_back()
            .filter(|(s, v)| **s + v.len > addr);
        if head.is_some_and(|(&s, v)| end < s + v.len) {
            self.room_for(1)?;
        }
        // Adjacent VMA pieces can share an L2 superpage. Only the boundaries of a
        // contiguous mapped span can require demotion, regardless of the VMA splits.
        let mut unmap_ranges: Vec<(u64, u64)> = Vec::new();
        for (&s, v) in head.into_iter().chain(self.vmas.range(addr..end)) {
            let lo = addr.max(s);
            let hi = end.min(s + v.len);
            if let Some((_, prev_end)) = unmap_ranges.last_mut()
                && *prev_end == lo
            {
                *prev_end = hi;
            } else {
                unmap_ranges.push((lo, hi));
            }
        }
        if unmap_ranges.is_empty() {
            return Ok(());
        }
        for &(lo, hi) in &unmap_ranges {
            mmu_prepare_unmap(&mut self.mmu, lo, hi - lo).map_err(map_err)?;
        }
        let borrowed = self.cow_unmap(addr, end)?;
        self.split_at(addr);
        self.split_at(end);
        let doomed: Vec<(u64, u64)> = self
            .vmas
            .range(addr..end)
            .map(|(&s, v)| (s, v.len))
            .collect();
        if self.try_retain_munmap_slab(addr, end, &doomed, &unmap_ranges) {
            self.give_back(borrowed);
            return Ok(());
        }
        // Only ranges with at least one present soft-MMU entry can have cached TLB translations in
        // other threads; guard/PROT_NONE reservations and unfaulted large VMAs need neither a TLB
        // shootdown nor graveyard pinning (HostRegion::drop still defers host munmap past BKL).
        let mut had_pte = false;
        for (lo, hi) in unmap_ranges {
            self.arena_unmirror(lo, hi - lo);
            if self.mmu.next_present(lo, hi) < hi {
                had_pte = true;
                self.mmu
                    .unmap(lo, hi - lo)
                    .expect("pre-demoted munmap range");
            } else {
                self.mmu.invalidate_page_watches(lo..hi);
            }
        }
        let mut removed_shared = false;
        for (s, len) in doomed {
            let vma = self.take_vma(s);
            removed_shared |= vma.backing == Backing::Shared && vma.may_write;
            if vma.prot & prot::EXEC != 0 {
                self.code_ranges.push((s, len));
                self.note_exec_vma(s, &vma, true, false);
            }
            if Self::is_ro_source(&vma) || !self.deferred_relro_spans.is_empty() {
                self.ro_changed = true;
            }
            if vma.backing == Backing::Shared
                && vma.may_write
                && let Some(fill) = &vma.fill
            {
                self.unmapped_fills
                    .push((fill.clone(), vma.offset(), vma.offset() + len));
                UNMAPPED_FILLS.fetch_add(1, Ordering::Relaxed);
            }
            if vma.ino != 0 && vma.fill.is_none() {
                crate::syscall::tl_sweep::note_inode_released(vma.ino);
                if is_ephemeral_ino(vma.ino) {
                    crate::syscall::tl_sweep::note(crate::syscall::tl_sweep::EPHEMERAL_CLOSED);
                }
            }
            if had_pte {
                if !vma.reserved() {
                    self.graveyard.push(vma.region);
                }
                self.dirty = true;
            }
        }
        if removed_shared {
            // All doomed PTEs are unmapped above; refresh `shared_maps` to drop torn-down ranges.
            self.note_shared_maps();
        }
        if let Some((vdso, vdso_end)) = self.vdso_range()
            && addr < vdso_end
            && vdso < end
        {
            self.vdso = 0;
        }
        self.give_back(borrowed);
        Ok(())
    }

    /// Fills `out` with 0/1 residency bytes for the next contiguous mapped chunk starting at
    /// page-aligned `addr` within `[addr, end)` (at most `PAGE_SIZE` pages, matching Linux 6.1's
    /// `do_mincore`), returning the guest address after the chunk or `ENOMEM` if `addr` is
    /// unmapped.
    pub(crate) fn residency_chunk(
        &self,
        addr: u64,
        end: u64,
        out: &mut Vec<u8>,
    ) -> Result<u64, Errno> {
        const MAX_PAGES: u64 = PAGE_SIZE;
        out.clear();
        let (&s, v) = self
            .vmas
            .range(..=addr)
            .next_back()
            .filter(|&(&s, v)| s + v.len > addr)
            .ok_or(Errno::ENOMEM)?;
        let stop = end
            .min(s + v.len)
            .min(addr.saturating_add(MAX_PAGES * PAGE_SIZE));
        let backed_end = stop.min(s + v.host_len());
        if addr < backed_end {
            // SAFETY: [addr, backed_end) lies inside the host region.
            let host = unsafe { v.host.as_ptr().add((addr - s) as usize) };
            out.extend(
                appine_hal::page_residency(host, (backed_end - addr) as usize)
                    .into_iter()
                    .map(u8::from),
            );
        }
        out.resize(((stop - addr) / PAGE_SIZE) as usize, 0);
        // Borrowed pages are in the owner's host memory.
        for (page, len, _, _) in self.cow.borrow().borrowed_in(addr, stop) {
            let i = ((page - addr) / PAGE_SIZE) as usize;
            out[i..i + (len / PAGE_SIZE) as usize].fill(1);
        }
        Ok(stop)
    }

    /// Residency of `[addr, addr + len)` for core-dump sparseness and tests. The range must be
    /// fully mapped.
    pub fn residency(&self, addr: u64, len: u64) -> Result<Vec<bool>, Errno> {
        let end = page_up(addr.checked_add(len).ok_or(Errno::ENOMEM)?).ok_or(Errno::ENOMEM)?;
        self.check_mapped(addr, end - addr)?;
        let mut out = Vec::with_capacity(((end - addr) / PAGE_SIZE) as usize);
        let mut cursor = addr;
        while cursor < end {
            let (&s, v) = self.vmas.range(..=cursor).next_back().unwrap();
            let stop = end.min(s + v.len);
            let backed_end = stop.min(s + v.host_len());
            if cursor < backed_end {
                // SAFETY: [cursor, backed_end) lies inside the host region.
                let host = unsafe { v.host.as_ptr().add((cursor - s) as usize) };
                out.extend(appine_hal::page_residency(
                    host,
                    (backed_end - cursor) as usize,
                ));
            }
            out.resize(((stop - addr) / PAGE_SIZE) as usize, false);
            cursor = stop;
        }
        // Borrowed pages are in the owner's host memory
        let base = addr & !(PAGE_SIZE - 1);
        for (g, n, _, _) in self.cow.borrow().borrowed_in(base, end) {
            let i = ((g - base) / PAGE_SIZE) as usize;
            out[i..i + (n / PAGE_SIZE) as usize].fill(true);
        }
        Ok(out)
    }

    // ---- fork ----

    /// fork: makes a new address space. Written private anonymous mappings are copy-on-write
    /// ([`Mm::lend`]); contents never written are all zero, so the child uses its own; writable
    /// private file mappings retain their file backing and inherit private copies page by page.
    /// Shared mappings and read-only private file mappings share host memory with the child.
    /// The caller first stops the other threads of the same address
    /// space outside guest code ([`Mm::quiesce`]).
    pub fn fork(&mut self) -> Result<Rc<RefCell<Mm>>, Errno> {
        if OVERCOMMIT_MEMORY.load(Ordering::Relaxed) != 1
            && self.commit_too_big(appine_hal::ram_and_swap())
        {
            return Err(Errno::ENOMEM);
        }
        // On failure the unpublished child drops before the regions backing its borrowed PTEs.
        let mut plan = LendingPlan::default();
        let shared = Mm::new().into_shared();
        let mut child = shared.borrow_mut();
        child.loans = self.loans.clone();
        child.files = self.files.clone();
        child.private_files = self.private_files.clone();
        child.brk_start = self.brk_start;
        child.brk = self.brk;
        child.vdso = self.vdso;
        child.vdso_svc = self.vdso_svc;
        child.code = self.code;
        child.data = self.data;
        child.args = self.args;
        child.env = self.env;
        // membarrier registrations last until execve (a new Mm), as Linux copies the mm's
        // membarrier_state at fork
        child.membarrier = self.membarrier;
        child.mdwe = self.inherited_mdwe();
        child.memory_merge = self.memory_merge;
        child.auxv = self.auxv.clone();
        child.exe = self.exe;
        child.exe_open = self.exe_open.clone();
        child.dbt_regs = self.dbt_regs;
        child.memops = self.memops.clone();
        // Forked children start on soft-MMU (`direct_arena_eligible == false`); if the parent
        // was using the 32 GiB Direct Arena layout, restore the standard 47-bit mmap window so
        // the child can map above 32 GiB and use canonical library slots `[96 TiB, 126 TiB)`.
        child.mmap_top = if self.direct_arena_eligible {
            DEFAULT_MMAP_TOP
        } else {
            self.mmap_top
        };
        child.fills = self.fills;
        child.start_stack = self.start_stack;
        child.stack_low = self.stack_low;
        let spare: BTreeMap<u64, u64> = self
            .vmas
            .iter()
            .filter(|(_, v)| v.growsdown && v.backing == Backing::Anonymous)
            .map(|(&s, _)| (s, self.spare_below(s)))
            .collect();
        let heap_start = page_up(self.brk_start).unwrap_or(0);
        let is_heap = |s: u64, v: &Vma| {
            s == heap_start && v.backing == Backing::Anonymous && v.len <= HEAP_RESERVE
        };
        // The child's own small mappings (data segment, .bss, malloc's small blocks) are carved
        // from one piece of host memory: a shell execs right after fork, and each mapping used to
        // cost one host mmap and one munmap. Large ones, the heap and grows-down ones still get a
        // piece each, so they can be returned to the host when unmapped
        let pieces: Vec<u64> = self
            .vmas
            .iter()
            .filter(|&(&s, v)| {
                !v.dontfork
                    && !v.growsdown
                    && !v.reserved()
                    && !is_heap(s, v)
                    && v.len <= FORK_PIECE_MAX
                    && v.backing == Backing::Anonymous
            })
            .map(|(&s, _)| s)
            .collect();
        let mut carved = Self::carve(&self.vmas, &pieces)?;
        // As Linux's anon_vma_fork, every child VMA with contents of its own (an anon_vma: a page
        // written since mapped) gets its own anon_vma: the pieces of one VMA keep sharing it, but
        // no longer join their neighbours. A private file mapping counts once a page holds a private copy
        // (the anon_vma belongs to the whole mapping when it is split, so all its pieces count)
        let mut anon = HashMap::new();
        let mut private = HashMap::new();
        let mut small_pages = HashMap::new();
        let mut prev: Option<(u64, &Vma, u64)> = None;
        let mut demote = false;
        for (&s, v) in &self.vmas {
            demote |= self.finish_write_probe(s, v);
            let own = match v.backing {
                Backing::Shared => false,
                Backing::Anonymous => v.has_anon_vma.get() && !v.wipeonfork,
                Backing::PrivateFile => {
                    v.written.get()
                        && if v.region.is_memfd() {
                            v.region.is_memfd_written()
                        } else {
                            *private.entry(Arc::as_ptr(&v.region)).or_insert_with(|| {
                                let r = &v.region;
                                if r.len <= FORK_FILE_VIEW_MAX as usize
                                    && v.pages.is_none()
                                    && let Some(pages) =
                                        appine_hal::private_pages(r.base.as_ptr(), r.len)
                                {
                                    let own = pages.iter().any(|&p| p);
                                    small_pages.insert(Arc::as_ptr(r), pages);
                                    own
                                } else {
                                    appine_hal::has_private_pages(r.base.as_ptr(), r.len)
                                        .unwrap_or(true)
                                }
                            })
                        }
                }
            };
            let id = match prev {
                _ if !own => 0,
                Some((end, p, id)) if end == s && id != 0 && same_vma(p, v) => id,
                _ => ANON_IDS.fetch_add(1, Ordering::Relaxed),
            };
            anon.insert(s, id);
            prev = Some((s + v.len, v, id));
        }
        if demote {
            self.demote_direct_arena();
        }
        // Written private anonymous mappings are copy-on-write: map the child's own (all-zero)
        // host memory first, then lend to it. Any VMA whose HostRegion currently has an in-flight
        // unlocked regular-file read (`io_write_pins > 0`) is copied eagerly instead of lent or
        // shared so the in-flight read can never write into the child's memory.
        let mut cow = Vec::new();
        let mut eager_copy = Vec::new();
        for (&start, v) in self.vmas.iter_mut() {
            if v.dontfork {
                continue;
            }
            let io_pinned = v.region.has_io_write_pins();
            // A reservation has no contents, and the child's is a reservation too
            // (HostRegion::reserved)
            let share = v.reserved()
                || match v.backing {
                    Backing::Shared => true,
                    // Neither side can write, so the contents cannot diverge; whoever makes it
                    // writable copies its own (unless an in-flight unlocked read still pins this
                    // region after a concurrent mprotect(PROT_READ))
                    Backing::PrivateFile
                        if v.prot & prot::WRITE == 0 && v.tmpfs().is_none() && !io_pinned =>
                    {
                        v.cow = true;
                        true
                    }
                    _ => false,
                };
            let (region, host) = if share {
                (v.region.clone(), v.host)
            } else if v.backing == Backing::PrivateFile {
                if v.len <= FORK_FILE_VIEW_MAX
                    && v.fill.is_none()
                    && v.tmpfs().is_none()
                    && !v.snapshot
                {
                    let offset = v.offset();
                    if v.fork_view
                        .as_ref()
                        .is_none_or(|slot| slot.offset != offset || slot.len != v.len)
                    {
                        v.fork_view = Some(Arc::new(ForkFileView {
                            offset,
                            len: v.len,
                            idle: Mutex::default(),
                        }));
                    }
                } else {
                    v.fork_view = None;
                }
                let sampled = small_pages.get(&Arc::as_ptr(&v.region)).map(|bits| {
                    let first = (v.host.as_ptr() as usize - v.region.base.as_ptr() as usize)
                        / PAGE_SIZE as usize;
                    &bits[first..first + (v.file_len / PAGE_SIZE) as usize]
                });
                Self::copy_private_file(v, v.fork_view.as_ref(), sampled)?
            } else {
                // The heap still reserves host address space, so growing it in the child extends
                // the same VMA too
                let heap = is_heap(start, v);
                let below = spare.get(&start).copied().unwrap_or(0);
                let (region, host) = if let Some(piece) = carved.remove(&start) {
                    piece
                } else if heap {
                    spare::anonymous_reserved(HEAP_RESERVE)?
                } else if below > 0 {
                    // The host memory reserved below the stack is kept as well
                    let (region, base) = spare::anonymous_reserved(below + v.len)?;
                    // SAFETY: this host memory has below + v.len bytes
                    let host = unsafe { NonNull::new_unchecked(base.as_ptr().add(below as usize)) };
                    (region, host)
                } else {
                    // MAP_NORESERVE is still not accounted (the rule at mmap): ASan's shadow memory
                    // of more than ten TB
                    Self::new_anonymous(v.len, v.prot & prot::WRITE != 0 && !v.noreserve)?
                };
                if v.written.get() && !v.wipeonfork {
                    if io_pinned {
                        eager_copy.push(start);
                    } else {
                        cow.push(start);
                    }
                }
                (region, host)
            };
            let id = anon[&start];
            let c = Vma {
                region,
                host,
                locked: false,
                fork_view: None,
                cow: v.cow && share,
                pages: v.pages.as_ref().map(|p| p.detached(v.offset(), v.len)),
                written: Cell::new(v.written.get() && !v.wipeonfork),
                has_anon_vma: Cell::new(v.backing == Backing::Anonymous && id != 0),
                anon: id,
                ro_prefilled: Cell::new(false),
                ..v.clone()
            };
            child.insert_vma(start, c)?;
        }
        for start in eager_copy {
            self.copy_pinned_anon(start, &child)?;
        }
        for start in cow {
            self.lend(start, &mut plan);
        }
        plan.map(self, &child)?;

        // Both lists are in address order. Publish all loans together now that the PTEs exist.
        let mut newly_lent = plan.lent.iter().peekable();
        let mut loans = self.loans.borrow_mut();
        // lend emits one plan entry per source run, so a newly lent run always
        // matches one entire borrowed entry. Guest extents coalesce after publication.
        for (gva, b) in plan.borrowed {
            let host = b.host.as_ptr() as usize;
            let borrower = (child.me.clone(), gva);
            if newly_lent
                .next_if(|&&(s, n)| s == gva && n == b.len)
                .is_some()
            {
                loans.insert_new(host, b.len, Some((self.me.clone(), gva)), borrower);
            } else {
                loans.lend_range(host, b.len, borrower);
            }
            child.cow.get_mut().insert_borrowed(gva, b);
        }
        debug_assert!(newly_lent.next().is_none());
        drop(loans);
        self.dirty |= !plan.lent.is_empty();
        for (s, n) in plan.lent {
            self.cow.get_mut().insert_lent(s, n);
        }
        // `child.insert_vma` already populated `child.shared_maps` for every copied writable
        // shared VMA.
        drop(child);
        Ok(shared)
    }

    /// Before fork, like Linux's `dup_mmap`, checks every commit-accounted VMA (ever-writable private
    /// mappings without `MAP_NORESERVE`) against the commit estimate (`vm.overcommit_memory` is
    /// 0): if one exceeds `limit`, the total of memory and swap (in bytes, 0 if unknown), it is
    /// ENOMEM. In Appine every mmap is its own piece of host memory and VMAs cannot merge, while
    /// Linux merges adjacent ones with the same flags, so they are counted merged. LTP's fork14
    /// maps 1 GB more each time and forks: natively, fork fails once the merged one exceeds total
    /// memory, while Appine used to always succeed, with the child's page table growing ever
    /// larger (2 MB per GB in the soft-MMU).
    fn commit_too_big(&self, limit: u64) -> bool {
        if limit == 0 {
            return false;
        }
        // The start of the previous accounted VMA, the VMA, and the merged length
        let mut run: Option<(u64, &Vma, u64)> = None;
        for (&s, v) in &self.vmas {
            if !v.accounted || v.dontfork {
                run = None;
                continue;
            }
            let total = match run {
                Some((last_start, last, total))
                    if last_start + last.len == s && same_vma(last, v) =>
                {
                    total + v.len
                }
                _ => v.len,
            };
            if total > limit {
                return true;
            }
            run = Some((s, v, total));
        }
        false
    }

    /// Carves host memory for the child's small mappings at fork (starting at `pieces`): all from
    /// one piece, each aligned to host pages. The piece is not counted in the host commit
    /// (`MAP_NORESERVE`): no mapping exceeds [`FORK_PIECE_MAX`], and accounting only matters for a
    /// single request failing when it exceeds total memory. Returns each start's piece and its
    /// host address.
    fn carve(vmas: &BTreeMap<u64, Vma>, pieces: &[u64]) -> Result<Carved, Errno> {
        let page = appine_hal::page_size() as u64;
        let mut out = BTreeMap::new();
        let total: u64 = pieces
            .iter()
            .map(|s| vmas[s].len.next_multiple_of(page))
            .sum();
        if total == 0 {
            return Ok(out);
        }
        let (region, base) = spare::anonymous(total)?;
        let mut at = 0;
        for &s in pieces {
            // SAFETY: the pieces lie in order within this host memory, and at + len does not exceed
            // total
            let host = unsafe { NonNull::new_unchecked(base.as_ptr().add(at as usize)) };
            out.insert(s, (region.clone(), host));
            at += vmas[&s].len.next_multiple_of(page);
        }
        Ok(out)
    }

    /// Bytes still free below the host memory of VMA `start`, by which it can be lengthened
    /// downwards in place: parts of the same host memory taken by other VMAs (split off, or moved
    /// away by mremap) do not count.
    fn spare_below(&self, start: u64) -> u64 {
        let v = &self.vmas[&start];
        if v.reserved() {
            return 0;
        }
        let host = v.host.as_ptr() as usize;
        let low = self
            .vmas
            .values()
            .filter(|o| Arc::ptr_eq(&o.region, &v.region))
            .map(|o| o.host.as_ptr() as usize + o.len as usize)
            .filter(|&end| end <= host)
            .fold(v.region.base.as_ptr() as usize, usize::max);
        (host - low) as u64
    }

    // ---- Files ----

    /// Ranges of shared mappings (of files, anonymous, or System V shared memory) that can be
    /// written (writable now, or can be mprotected writable later): futexes there are not keyed
    /// by address space and address ([`Mm::futex_key`]), so the no-BKL futex, which handles only
    /// writable private pages (`syscall::fast`), must leave them to the locked path. Shared
    /// mappings of files opened read-only do not count: Go's toolchain reads files through them
    /// and also maps a telemetry counter file shared and writable in every process, hence
    /// tracking by range. New and moved ranges are published in [`Mm::insert_vma`] and
    /// [`Mm::move_range`] before their PTEs become visible in `self.mmu`, and pruned in
    /// [`Mm::munmap`], [`Mm::move_range`] and [`Mm::deny_write`] via [`Mm::note_shared_maps`]
    /// after the old PTEs are gone.
    pub fn shared_maps(&self) -> Arc<RwLock<Vec<(u64, u64)>>> {
        self.shared_maps.clone()
    }

    /// Recounts [`Mm::shared_maps`] from the current mappings.
    fn note_shared_maps(&self) {
        let mut ranges = self
            .shared_maps
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *ranges = self
            .vmas
            .iter()
            .filter(|(_, v)| v.backing == Backing::Shared && v.may_write)
            .map(|(&s, v)| (s, s + v.len))
            .collect();
    }

    /// Whether a shared mapping that can get write permission points at host file (`dev`, `ino`)
    /// (checked before a memfd gets `F_SEAL_WRITE`).
    pub fn writably_maps(&self, dev: u64, ino: u64) -> bool {
        self.vmas.values().any(|v| {
            v.backing == Backing::Shared
                && v.may_write
                && v.file_id.is_some_and(|(d, i, _)| (d, i) == (dev, ino))
        })
    }

    /// Whether some mapping points at host file (`dev`, `ino`) (checked before a file's data is
    /// replaced by another file's, `syscall::fs::clone_range`).
    pub fn maps_file(&self, dev: u64, ino: u64) -> bool {
        self.vmas
            .values()
            .any(|v| v.file_id.is_some_and(|(d, i, _)| (d, i) == (dev, ino)))
    }

    /// A tmpfs hole no longer owns pages. Revoke all aliases before freeing its storage so
    /// the next touch must claim space again, including in other address spaces.
    pub(crate) fn punch_tmpfs(&mut self, ino: u64, offset: u64, end: u64) -> bool {
        let mut changed = false;
        for (&s, v) in &self.vmas {
            if v.tmpfs().is_none_or(|t| t.ino != ino) {
                continue;
            }
            let first = v.offset();
            let from = (offset & !(PAGE_SIZE - 1)).max(first);
            let to = end
                .next_multiple_of(PAGE_SIZE)
                .min(first + v.contents_len());
            if from >= to {
                continue;
            }
            let addr = s + (from - first);
            unmap_or_clear_superpages(&mut self.mmu, addr, to - from);
            if v.prot & prot::EXEC != 0 {
                self.code_ranges.push((addr, to - from));
            }
            changed = true;
        }
        self.dirty |= changed;
        changed
    }

    /// Drop translations of invalidated FUSE pages in every alias, including executable ones.
    pub(crate) fn invalidate_fill(&mut self, pages: &Rc<FillPages>, lo: u64, hi: u64) -> bool {
        let mut changed = false;
        for (&start, v) in &self.vmas {
            if !v.fill.as_ref().is_some_and(|f| Rc::ptr_eq(&f.pages, pages)) {
                continue;
            }
            let first = v.offset() / PAGE_SIZE;
            let from = lo.max(first);
            let to = hi.min(first + v.contents_len() / PAGE_SIZE);
            if from >= to {
                continue;
            }
            for (a, b) in pages.runs(from, to) {
                let addr = start + (a - first) * PAGE_SIZE;
                let len = (b - a) * PAGE_SIZE;
                unmap_or_clear_superpages(&mut self.mmu, addr, len);
                if v.prot & prot::EXEC != 0 {
                    self.code_ranges.push((addr, len));
                }
                changed = true;
            }
        }
        self.dirty |= changed;
        changed
    }

    /// Queue code-cache invalidation for executable mappings of `pages` overlapping `[lo, hi)`.
    pub(crate) fn invalidate_fill_code(&mut self, pages: &Rc<FillPages>, lo: u64, hi: u64) -> bool {
        let mut changed = false;
        for (&start, v) in &self.vmas {
            if v.prot & prot::EXEC == 0
                || !v.fill.as_ref().is_some_and(|f| Rc::ptr_eq(&f.pages, pages))
            {
                continue;
            }
            let first = v.offset() / PAGE_SIZE;
            let from = lo.max(first);
            let to = hi.min(first + v.contents_len() / PAGE_SIZE);
            if from >= to {
                continue;
            }
            let addr = start + (from - first) * PAGE_SIZE;
            let len = (to - from) * PAGE_SIZE;
            self.code_ranges.push((addr, len));
            changed = true;
        }
        self.dirty |= changed;
        changed
    }

    /// Host file (`dev`, `ino`) was truncated to `size` bytes: pages past the new end in the VMAs
    /// mapping it are removed from the page table, so later guest accesses get SIGBUS, as with
    /// truncate on Linux. Otherwise the host would get SIGBUS accessing the mapping past the end
    /// of the file, and the whole app would exit. Returns whether anything changed; if so a
    /// shootdown is needed ([`Mm::sync`]).
    pub fn file_truncated(&mut self, dev: u64, ino: u64, size: u64) -> bool {
        self.clip_file_mappings(size, |v| {
            let (dev_id, ino_id, offset) = v.file_id?;
            ((dev_id, ino_id) == (dev, ino)).then_some(offset)
        })
    }

    /// Remove pages beyond EOF from each selected VMA and invalidate any executable tail.
    fn clip_file_mappings(&mut self, size: u64, file_offset: impl Fn(&Vma) -> Option<u64>) -> bool {
        let mut changed = false;
        let mut had_trusted_exec = false;
        let mut had_trusted_ro = false;
        let mut arena_failed = false;
        for (&start, v) in &mut self.vmas {
            let Some(offset) = file_offset(v) else {
                continue;
            };
            // Any truncation of the backing file changes its content identity, even when the new
            // EOF stays within the final mapped page.
            if v.prot & prot::EXEC != 0 && v.content.is_some() {
                had_trusted_exec = true;
            }
            if Self::is_ro_source(v) {
                had_trusted_ro = true;
            }
            v.invalidate_file_version();
            let extent = size
                .saturating_sub(offset)
                .next_multiple_of(PAGE_SIZE)
                .min(v.len);
            let old = v.contents_len();
            if extent >= old {
                continue;
            }
            let (addr, len) = (start + extent, old - extent);
            if !unmap_and_unmirror(&mut self.mmu, self.direct_arena.as_ref(), addr, len) {
                arena_failed = true;
            }
            if v.prot & prot::EXEC != 0 {
                self.code_ranges.push((addr, len));
            }
            if let Some(t) = &v.pages {
                t.copied.borrow_mut().retain(|at| *at < offset + extent);
            }
            if v.fill.is_none() {
                v.file_len = extent;
            }
            changed = true;
        }
        if had_trusted_exec {
            self.exec_changes.mark_full();
            changed = true;
        }
        if had_trusted_ro {
            self.ro_changed = true;
            changed = true;
        }
        if arena_failed {
            self.demote_direct_arena();
        }
        self.dirty |= changed;
        changed
    }

    // ---- Introspection ----

    /// All mappings, in address order; the stack, heap and vDSO are named the way Linux names
    /// them. The pieces of one Linux VMA ([`same_vma`]) are joined into one entry: every anonymous
    /// mmap is separate host memory, VMAs cannot be merged, and python has hundreds after running
    /// for a while.
    pub fn regions(&self) -> Vec<Region> {
        let stack = self.stack_range();
        let vdso = self.vdso_range();
        let mut out: Vec<Region> = Vec::new();
        let mut last: Option<&Vma> = None;
        for (&s, v) in &self.vmas {
            let name = self.region_label(s, v, vdso, stack);
            match (out.last_mut(), last) {
                (Some(r), Some(l)) if r.end == s && same_vma(l, v) && r.name == name => {
                    r.end = s + v.len;
                }
                _ => out.push(Region {
                    start: s,
                    end: s + v.len,
                    prot: v.prot,
                    shared: v.backing == Backing::Shared && !v.foreign(),
                    mergeable: self.memory_merge
                        && v.backing == Backing::Anonymous
                        && !vdso.is_some_and(|(lo, hi)| (lo..hi).contains(&s)),
                    name,
                    file: v.file_id.map(|(_, _, offset)| (offset, v.ino)),
                    locked: v.locked,
                    may_write: v.may_write,
                    may_exec: v.may_exec,
                    dontdump: v.dontdump,
                    wipeonfork: v.wipeonfork,
                    dontfork: v.dontfork,
                    growsdown: v.growsdown,
                    sealed: v.sealed,
                    droppable: v.droppable,
                    accounted: v.accounted,
                    noreserve: v.noreserve,
                }),
            }
            last = Some(v);
        }
        out
    }

    /// Formats the procfs pathname/label for one VMA in Linux precedence order.
    fn region_label(
        &self,
        start: u64,
        v: &Vma,
        vdso: Option<(u64, u64)>,
        stack: Option<(u64, u64)>,
    ) -> Option<Rc<[u8]>> {
        let anon_label = |prefix: &[u8], name: &[u8]| Rc::from([prefix, name, b"]"].concat());
        if v.shared_zero() {
            Some(match v.anon_name.as_deref() {
                Some(name) => anon_label(b"[anon_shmem:", name),
                None if v.may_write => Rc::from(b"/dev/zero (deleted)".as_slice()),
                // A shared mmap of an O_RDONLY zero device keeps its device file on Linux.
                None => Rc::from(b"/dev/zero".as_slice()),
            })
        } else if v.file_id.is_some() || v.shm.is_some() || v.region.gpu.is_some() {
            v.name.clone()
        } else if vdso.is_some_and(|(lo, hi)| (lo..hi).contains(&start)) {
            Some(Rc::from(b"[vdso]".as_slice()))
        } else if v.foreign() {
            Some(Rc::from(b"[vvar]".as_slice()))
        } else if start >= self.brk_start && start < self.brk && self.brk_start != 0 {
            Some(Rc::from(b"[heap]".as_slice()))
        } else if stack.is_some_and(|(lo, hi)| (lo..hi).contains(&start)) {
            Some(Rc::from(b"[stack]".as_slice()))
        } else {
            v.anon_name
                .as_deref()
                .map(|name| anon_label(b"[anon:", name))
        }
    }

    /// Whether `[addr, end)` lies inside one Linux VMA ([`same_vma`]): the pieces from the one
    /// holding `addr` onwards are contiguous and one VMA on Linux.
    fn in_one_vma(&self, addr: u64, end: u64) -> bool {
        let Some((&s, v)) = self.vmas.range(..=addr).next_back() else {
            return false;
        };
        let (mut last, mut reach) = (v, s + v.len);
        if addr >= reach {
            return false;
        }
        for (&s, v) in self.vmas.range(reach..) {
            if reach >= end {
                break;
            }
            if s != reach || !same_vma(last, v) {
                return false;
            }
            (last, reach) = (v, s + v.len);
        }
        reach >= end
    }

    /// The start of the Linux VMA ([`same_vma`]) holding piece `start`.
    fn vma_start(&self, start: u64) -> u64 {
        let (mut low, mut above) = (start, &self.vmas[&start]);
        for (&s, v) in self.vmas.range(..start).rev() {
            if s + v.len != low || !same_vma(v, above) {
                break;
            }
            (low, above) = (s, v);
        }
        low
    }

    /// The end of the Linux VMA ([`same_vma`]) holding piece `start`.
    fn vma_end(&self, start: u64) -> u64 {
        let v = &self.vmas[&start];
        let (mut high, mut below) = (start + v.len, v);
        for (&s, v) in self.vmas.range(high..) {
            if s != high || !same_vma(below, v) {
                break;
            }
            (high, below) = (s + v.len, v);
        }
        high
    }

    /// The range labelled `[stack]` in `/proc/<pid>/maps`: as on Linux, the mapping containing
    /// the initial stack pointer, plus the grows-down pieces with matching permissions and
    /// anonymous name directly below it (the stack can grow into separate host allocations).
    fn stack_range(&self) -> Option<(u64, u64)> {
        let sp = self.start_stack;
        let (&s, v) = self
            .vmas
            .range(..=sp)
            .next_back()
            .filter(|&(&s, v)| sp != 0 && sp < s + v.len)?;
        let mut low = s;
        for (&b, o) in self.vmas.range(..s).rev() {
            if b + o.len != low || !o.growsdown || o.prot != v.prot || o.anon_name != v.anon_name {
                break;
            }
            low = b;
        }
        Some((low, s + v.len))
    }

    /// The resident 4K pages in `[addr, addr + len)` (smaps, the OOM killer's log). Linux counts
    /// the pages in the process's page table:
    /// - anonymous memory is counted by host residency, large on-demand mappings only over the
    ///   spans that may have contents ([`Mm::touched_windows`]), without allocating a per-page
    ///   array for a mapping of several TB;
    /// - a borrowed page counts when the owner's host page is resident (fork lends every page of a
    ///   small mapping, touched or not);
    /// - file mappings count the pages the host has mapped (pagemap), not those in the host page
    ///   cache, which readahead fills around every page touched; by residency if pagemap cannot be
    ///   read.
    pub fn resident_in(&self, addr: u64, len: u64) -> u64 {
        let end = addr.saturating_add(len);
        let first = self
            .vmas
            .range(..=addr)
            .next_back()
            .map_or(addr, |(&s, _)| s);
        let mut total = 0;
        for (&s, v) in self.vmas.range(first..end) {
            let (from, to) = (addr.max(s), end.min(s + v.host_len()));
            if from >= to
                || v.reserved()
                || v.foreign()
                || (v.backing == Backing::Anonymous && !v.was_written())
            {
                continue;
            }
            let ranges = if v.backing == Backing::Anonymous && v.len > EAGER_MAX {
                self.touched_windows(s)
            } else {
                vec![(from, to)]
            };
            let cow = (v.backing == Backing::Anonymous).then(|| self.cow.borrow());
            for (lo, hi) in ranges {
                let (lo, hi) = (lo.max(from), hi.min(to));
                if lo >= hi {
                    continue;
                }
                if let Some(cow) = &cow {
                    // Exclude borrowed pages from our own host memory scan so they are counted
                    // only once (via `cow.borrowed` below).
                    for (g, n) in cow.own_runs(lo, hi) {
                        total += appine_hal::resident_pages(
                            Self::own_page(s, v, g).as_ptr(),
                            n as usize,
                        ) as u64;
                    }
                } else {
                    let (host, n) = (Self::own_page(s, v, lo).as_ptr(), (hi - lo) as usize);
                    let mapped = if v.region.is_memfd() {
                        appine_hal::memfd_resident_pages(host, n)
                    } else {
                        (v.file_id.is_some())
                            .then(|| appine_hal::touched_pages(host, n))
                            .flatten()
                    };
                    total += match mapped {
                        Some(pages) => pages.iter().filter(|&&p| p).count() as u64,
                        None => appine_hal::resident_pages(host, n) as u64,
                    };
                }
            }
        }
        // Borrowed pages, in runs of contiguous host pages
        let cow = self.cow.borrow();
        for (_, n, h, _) in cow.borrowed_in(addr, end) {
            total += appine_hal::resident_pages(h.as_ptr(), n as usize) as u64;
        }
        total
    }

    /// Pages in `[addr, end)` shared with other address spaces (lent or borrowed for
    /// copy-on-write): the page count, and the bytes after dividing each page among the address
    /// spaces sharing it. smaps counts them as shared dirty pages and Pss as only the divided
    /// share, as Linux does by mapcount; an orphan page with only one borrower left belongs to
    /// it alone and does not count.
    pub fn cow_shared(&self, addr: u64, end: u64) -> (u64, u64) {
        if addr >= end {
            return (0, 0);
        }
        // Count page starts in the range, including a page only partly covered at the end.
        let Some(lo) = page_up(addr) else {
            return (0, 0);
        };
        let hi = page_up(end).unwrap_or(u64::MAX & !(PAGE_SIZE - 1));
        if lo >= hi {
            return (0, 0);
        }
        let c = self.cow.borrow();
        let loans = self.loans.borrow();
        let (mut pages, mut pss) = (0, 0);
        let mut count = |host: NonNull<u8>, len| {
            let (p, n) = loans.shared_stats(host.as_ptr() as usize, len);
            pages += p;
            pss += n;
        };
        for (g, n) in c.lent_in(lo, hi) {
            for (s, v, at, len) in self.anon_parts(g, g + n) {
                count(Self::own_page(s, v, at), len);
            }
        }
        for (_, n, h, _) in c.borrowed_in(lo, hi) {
            count(h, n);
        }
        (pages, pss)
    }

    /// Mapped portions of a scan, in address order, excluding gaps between VMAs.
    pub(crate) fn mapped_ranges(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = (u64, u64)> + '_ {
        let mut cursor = start;
        std::iter::from_fn(move || {
            if cursor >= end {
                return None;
            }
            let (s, v) = self.next_vma(cursor, end)?;
            let from = s.max(cursor);
            cursor = (s + v.len).min(end);
            Some((from, cursor))
        })
    }

    /// The `/proc/<pid>/pagemap` entries of `pages` pages from `addr`: resident (bit 63), file
    /// page or shared memory (bit 61), private anonymous page mapped only once (bit 56). Like what
    /// an unprivileged process sees on Linux, no page frame numbers are given.
    pub fn pagemap(&self, addr: u64, pages: usize) -> Vec<u64> {
        const PRESENT: u64 = 1 << 63;
        const FILE: u64 = 1 << 61;
        const EXCLUSIVE: u64 = 1 << 56;
        let mut out = vec![0u64; pages];
        let end = addr.saturating_add(pages as u64 * PAGE_SIZE);
        let first = self
            .vmas
            .range(..=addr)
            .next_back()
            .map_or(addr, |(&s, _)| s);
        for (&s, v) in self.vmas.range(first..end) {
            let from = addr.max(s);
            let to = end.min(s + v.host_len());
            if from >= to || v.reserved() {
                continue;
            }
            let bits = if v.backing == Backing::Anonymous {
                PRESENT | EXCLUSIVE
            } else {
                PRESENT | FILE
            };
            // SAFETY: [from, to) is inside this VMA
            let host = unsafe { v.host.as_ptr().add((from - s) as usize) };
            let resident = appine_hal::page_residency(host, (to - from) as usize);
            let at = ((from - addr) / PAGE_SIZE) as usize;
            for (i, r) in resident.into_iter().enumerate() {
                if r {
                    out[at + i] = bits;
                }
            }
        }
        let cow = self.cow.borrow();
        // Borrowed pages are resident, but not mapped only once
        for (g, n, _, _) in cow.borrowed_in(addr, end) {
            let i = ((g - addr) / PAGE_SIZE) as usize;
            out[i..i + (n / PAGE_SIZE) as usize].fill(PRESENT);
        }
        for (g, n) in cow.lent_in(addr, end) {
            let i = ((g - addr) / PAGE_SIZE) as usize;
            for slot in &mut out[i..i + (n / PAGE_SIZE) as usize] {
                if *slot & PRESENT != 0 {
                    *slot &= !EXCLUSIVE;
                }
            }
        }
        out
    }

    /// Total size of the mappings (bytes).
    pub fn size(&self) -> u64 {
        self.vmas.values().map(|v| v.len).sum()
    }

    /// Allocated soft-MMU page-table bytes (`VmPTE`, OOM `pgtables`, `memory.stat` `pagetables`).
    pub fn pgtables_bytes(&self) -> u64 {
        self.mmu.table_bytes()
    }

    /// Allocated soft-MMU page tables in 4 KiB pages (Linux's `mm_pgtables_bytes(mm) / PAGE_SIZE`).
    pub fn pgtables_pages(&self) -> u64 {
        self.mmu.table_pages()
    }

    /// Exact swapped 4 KiB pages in this address space from `/proc/self/pagemap` (bit 62).
    /// Returns `None` when `/proc/self/pagemap` cannot be read (e.g. SELinux-enforced Android).
    pub fn exact_swap_pages(&self) -> Option<u64> {
        if !appine_hal::pagemap_readable() {
            return None;
        }
        // All guest address spaces share this host process; if host VmSwap is 0, no VMA can
        // hold a swapped PTE in `/proc/self/pagemap`.
        if appine_hal::host_swap_bytes() == Some(0) {
            return Some(0);
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for (&s, v) in &self.vmas {
            let host_len = v.host_len();
            if v.reserved() || v.foreign() || host_len == 0 {
                continue;
            }
            let swappable = match v.backing {
                Backing::Anonymous | Backing::PrivateFile => v.was_written(),
                Backing::Shared => shmem_like(v),
            };
            if !swappable {
                continue;
            }
            if v.backing == Backing::Anonymous {
                let ranges = if v.len > EAGER_MAX {
                    self.touched_windows(s)
                } else {
                    vec![(s, s + host_len)]
                };
                let cow = self.cow.borrow();
                for (lo, hi) in ranges {
                    for (g, n) in cow.own_runs(lo, hi) {
                        spans.push((Self::own_page(s, v, g).as_ptr() as usize, n as usize));
                    }
                }
            } else {
                spans.push((v.host.as_ptr() as usize, host_len as usize));
            }
        }
        for (host, len) in borrowed_host_runs(&self.cow.borrow()) {
            spans.push((host as usize, len));
        }
        spans.sort_unstable();
        sum_merged_spans(&spans, |start, len| {
            appine_hal::swapped_pages(start as *const u8, len).map(|n| n as u64)
        })
    }

    /// Private anonymous 4 KiB pages that currently have a soft-MMU entry (or are CoW-borrowed)
    /// and that host `mincore` reports non-resident: an upper bound on how many private anonymous
    /// pages of this address space could be swapped out when `/proc/self/pagemap` is unreadable.
    ///
    /// Unmapped pages, reserved VMAs, never-written anonymous VMAs, file-backed VMAs and
    /// `MADV_DONTNEED`-discarded pages (whose soft-MMU entries are zapped by [`Mm::discard_range`])
    /// are excluded. Untouched pages inside a 2 MiB demand-filled span or <= 1 MiB eager mapping
    /// can still appear non-resident here, so callers must bound and scale this estimate by the
    /// host process's aggregate `VmSwap`.
    pub fn swappable_nonresident_pages(&self) -> u64 {
        let mut nonresident = 0u64;
        for (&s, v) in &self.vmas {
            let host_len = v.host_len();
            if v.backing != Backing::Anonymous
                || !v.was_written()
                || v.reserved()
                || v.foreign()
                || host_len == 0
            {
                continue;
            }
            let ranges = if v.len > EAGER_MAX {
                self.touched_windows(s)
            } else {
                vec![(s, s + host_len)]
            };
            let cow = self.cow.borrow();
            let (known_start, known_end) = v.present_run.get();
            for (lo, hi) in ranges {
                for (from, len) in cow.own_runs(lo, hi) {
                    let end = from + len;
                    let mut page = self.mmu.next_present(from, end);
                    while page < end {
                        let start = page;
                        loop {
                            // next_present identifies one PTE, even in a superpage. Only
                            // skip entries proven contiguous by a successful range fill.
                            let stop = if (known_start..known_end).contains(&page) {
                                known_end.min(end)
                            } else {
                                page + PAGE_SIZE
                            };
                            page = self.mmu.next_present(stop, end);
                            if page != stop || page == end {
                                nonresident += nonresident_pages(
                                    Self::own_page(s, v, start).as_ptr(),
                                    (stop - start) as usize,
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
        for (host, len) in borrowed_host_runs(&self.cow.borrow()) {
            nonresident += nonresident_pages(host, len);
        }
        nonresident
    }

    /// Bytes in grows-down mappings: the main stack and `MAP_GROWSDOWN` ones (Linux's `stack_vm`,
    /// VmStk).
    pub fn stack_bytes(&self) -> u64 {
        self.vmas
            .values()
            .filter(|v| v.growsdown)
            .map(|v| v.len)
            .sum()
    }

    /// Resident 4K pages in host memory. Anonymous mappings never written are skipped: reading them
    /// only maps the zero page, and Linux's RSS does not count the zero page either.
    ///
    /// Measured once at process exit and once at execve (`ru_maxrss`), so twice for every process
    /// the shell spawns:
    /// - mappings contiguous on the host (mostly the ones execve creates one after another) are
    ///   merged into one mincore;
    /// - when a file mapping has only host page-cache pages (private mappings never written,
    ///   shared mappings), how much is resident is a property of the file, independent of which
    ///   process maps it, while mincore looks up the page cache page by page: the result is cached
    ///   per piece of file for a while ([`FileResidency`]), so the code segments of programs and
    ///   libraries need not be checked every time.
    pub fn resident_pages(&self) -> u64 {
        self.rss_plan().measure()
    }

    /// A sample for the peak resident page count (`ru_maxrss`): not measured when there is little
    /// anonymous memory of its own ([`RssPlan::estimate`]). With `fresh` (execve right after fork,
    /// the usual way a shell spawns), counts only borrowed pages and cached file mappings, without
    /// measuring its own anonymous memory, which holds only the few pages written since fork.
    pub fn peak_resident_pages(&self, fresh: bool) -> u64 {
        let plan = self.rss_plan();
        if fresh { plan.fixed } else { plan.estimate() }
    }

    /// Resident pages split as Linux's RssAnon, RssFile and RssShmem (`/proc/<pid>/status`):
    /// private anonymous memory, borrowed pages and private file mappings that have been written
    /// count as anonymous, shared anonymous memory, SysV shm and memfds as shmem, other file
    /// mappings as file. Measured the way [`Mm::resident_pages`] measures, merging host-contiguous
    /// spans within each bucket and holding [`FileResidency`]'s lock once for the walk.
    pub fn resident_split(&self) -> (u64, u64, u64) {
        let mut anon = RssPlan::new(self.cow.borrow().borrowed_pages);
        let mut file = RssPlan::new(0);
        let mut shmem = RssPlan::new(0);
        let add_file =
            |target: &mut RssPlan, v: &Vma, host_len: u64, cache: &mut FileResidencySession<'_>| {
                if let Some((dev, ino, offset)) = v.file_id {
                    target.fixed += cache.get((dev, ino, offset, v.len), || {
                        appine_hal::resident_pages(v.host.as_ptr(), host_len as usize) as u64
                    });
                } else {
                    target
                        .spans
                        .push((v.host.as_ptr() as usize, host_len as usize));
                }
            };
        let now = std::time::Instant::now();
        FileResidency::with(now, |cache| {
            for (&s, v) in &self.vmas {
                let host_len = v.host_len();
                if v.foreign() || host_len == 0 {
                    continue;
                }
                match v.backing {
                    Backing::Anonymous => {
                        if !v.was_written() {
                            continue;
                        }
                        if v.len > EAGER_MAX || self.cow.borrow().has_borrowed_in(s, s + host_len) {
                            for (lo, hi) in self.touched_windows(s) {
                                anon.spans.extend(self.cow.borrow().own_runs(lo, hi).map(
                                    |(g, n)| {
                                        (Self::own_page(s, v, g).as_ptr() as usize, n as usize)
                                    },
                                ));
                            }
                        } else {
                            anon.spans
                                .push((v.host.as_ptr() as usize, host_len as usize));
                        }
                    }
                    Backing::PrivateFile if v.was_written() => {
                        anon.spans
                            .push((v.host.as_ptr() as usize, host_len as usize));
                    }
                    Backing::PrivateFile => add_file(&mut file, v, host_len, cache),
                    Backing::Shared => {
                        let target = if shmem_like(v) { &mut shmem } else { &mut file };
                        add_file(target, v, host_len, cache);
                    }
                }
            }
        });
        (
            anon.sort_and_measure(),
            file.sort_and_measure(),
            shmem.sort_and_measure(),
        )
    }

    /// What [`Mm::resident_pages`] measures: pages known without mincore, and the host ranges to
    /// mincore.
    fn rss_plan(&self) -> RssPlan {
        self.plan(None)
    }

    /// [`Mm::rss_plan`], or with `counted` the part of a [`Usage`]: file pieces in `counted`
    /// already count for another address space and are skipped (those not in it are added), and
    /// borrowed pages become spans of the owner's host pages, which the union of the spans counts
    /// once with the owner's own and other borrowers'.
    fn plan(&self, mut counted: Option<&mut std::collections::HashSet<FilePiece>>) -> RssPlan {
        let mut total = 0;
        let mut spans = Vec::with_capacity(self.vmas.len());
        let cow = self.cow.borrow();
        if counted.is_none() {
            // Borrowed pages are counted, like copy-on-write pages on Linux
            total = cow.borrowed_pages;
        } else {
            spans.extend(borrowed_host_runs(&cow).map(|(h, n)| (h as usize, n)));
        }
        drop(cow);
        let now = std::time::Instant::now();
        FileResidency::with(now, |cache| {
            for (&s, v) in &self.vmas {
                let host_len = v.host_len();
                if v.foreign() || host_len == 0 {
                    continue;
                }
                let page_cache = match v.backing {
                    Backing::Anonymous if !v.was_written() => continue,
                    Backing::Anonymous => false,
                    Backing::PrivateFile => !v.was_written(),
                    Backing::Shared => true,
                };
                // Large on-demand mappings are measured only over the spans that may have contents
                // (Mm::touched_windows): mincore over ASan's shadow memory of more than ten TB page
                // by page would need a result array of several GB
                if v.backing == Backing::Anonymous
                    && (v.len > EAGER_MAX || self.cow.borrow().has_borrowed_in(s, s + host_len))
                {
                    for (lo, hi) in self.touched_windows(s) {
                        spans.extend(
                            self.cow.borrow().own_runs(lo, hi).map(|(g, n)| {
                                (Self::own_page(s, v, g).as_ptr() as usize, n as usize)
                            }),
                        );
                    }
                    continue;
                }
                let span = (v.host.as_ptr() as usize, host_len as usize);
                match v.file_id {
                    Some((dev, ino, offset)) if page_cache => {
                        let piece = (dev, ino, offset, v.len);
                        if counted.as_mut().is_none_or(|c| c.insert(piece)) {
                            total += cache.get(piece, || {
                                appine_hal::resident_pages(v.host.as_ptr(), span.1) as u64
                            });
                        }
                    }
                    _ => spans.push(span),
                }
            }
        });
        spans.sort_unstable();
        RssPlan {
            fixed: total,
            spans,
        }
    }

    /// The mappings a core dump writes (`crate::coredump`), one entry per VMA. How much is written
    /// follows Linux's `vma_dump_size` and `coredump_filter` (`filter`, the bits of
    /// [`dump_filter`]): the vDSO is always written whole; shared mappings depend on whether they
    /// are anonymous (including memfd and SysV shared memory) or file-backed; written private
    /// anonymous VMAs include all their pieces once they acquire an anon_vma; private file mappings that have been writable are written whole (data segments),
    /// otherwise only the first page of an ELF file, so a debugger can tell what is mapped.
    pub fn dump_regions(&self, filter: u32) -> Vec<DumpRegion> {
        use dump_filter::*;
        self.vmas
            .iter()
            .map(|(&s, v)| {
                let offset = v.file_id.map(|(_, _, off)| off);
                let mut check_elf = false;
                let size = if self.is_vdso_start(s) {
                    v.len
                } else if v.dontdump || v.foreign() {
                    0
                } else {
                    match v.backing {
                        Backing::Shared => {
                            let bit = if shmem_like(v) {
                                ANON_SHARED
                            } else {
                                MAPPED_SHARED
                            };
                            if filter & bit != 0 { v.len } else { 0 }
                        }
                        Backing::Anonymous
                            if filter & ANON_PRIVATE != 0
                                && (v.was_written() || v.has_anon_vma.get()) =>
                        {
                            v.len
                        }
                        Backing::Anonymous => 0,
                        Backing::PrivateFile
                            if filter & ANON_PRIVATE != 0
                                && (v.written.get() || v.prot & prot::WRITE != 0) =>
                        {
                            v.len
                        }
                        Backing::PrivateFile if filter & MAPPED_PRIVATE != 0 => v.len,
                        Backing::PrivateFile
                            if filter & ELF_HEADERS != 0
                                && offset == Some(0)
                                && v.prot & prot::READ != 0
                                && (v.contents_len() >= PAGE_SIZE
                                    || v.fill.as_ref().is_some_and(|f| f.size_stale.get())) =>
                        {
                            check_elf = true;
                            PAGE_SIZE
                        }
                        Backing::PrivateFile => 0,
                    }
                };
                DumpRegion {
                    start: s,
                    end: s + v.len,
                    prot: v.prot,
                    size,
                    check_elf,
                    sparse: v.backing != Backing::PrivateFile && v.fill.is_none(),
                    file: offset
                        .map(|off| (off, v.name.clone().unwrap_or_else(|| Rc::from(&b""[..])))),
                }
            })
            .collect()
    }

    /// Reads one page for a core dump (Linux's `get_dump_page`) without checking permissions:
    /// `PROT_NONE` pages are not in the page table, so host memory is read by VMA. Pages borrowed
    /// for copy-on-write read the owner's through the page table. Pages past the end of the file
    /// (the host raises SIGBUS as soon as they are touched) and unreadable pages return false and
    /// leave holes in the core file.
    pub fn dump_page(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some((&s, v)) = self
            .vmas
            .range(..=addr)
            .next_back()
            .filter(|&(&s, v)| !v.reserved() && addr < s + v.contents_len().min(v.len))
        else {
            return false;
        };
        let n = buf.len().min((s + v.contents_len() - addr) as usize);
        let host = if self.cow.borrow().borrowed_at(addr).is_some() {
            match self.mmu.translate(addr, prot::READ) {
                Some(host) => host.as_ptr(),
                None => return false,
            }
        } else {
            // SAFETY: addr is in the part of this VMA with file contents, and it holds the host
            // memory
            unsafe { v.host.as_ptr().add((addr - s) as usize) }
        };
        // SAFETY: [host, host + n) does not cross this page
        unsafe { std::ptr::copy_nonoverlapping(host, buf.as_mut_ptr(), n) };
        buf[n..].fill(0);
        true
    }

    /// Test hook ([`crate::bug`]): points the page of `addr` at an inaccessible host page in the
    /// page table, so a guest access makes the engine fault on the host. That host page belongs to
    /// no VMA and is leaked on purpose.
    #[cfg(any(debug_assertions, feature = "test-hooks"))]
    pub fn break_page(&mut self, addr: u64) -> Result<(), Errno> {
        let host = appine_hal::map_inaccessible(PAGE_SIZE as usize).map_err(Errno)?;
        let page = addr & !(PAGE_SIZE - 1);
        // SAFETY: accessing this host page is exactly the bug being simulated; it is never freed
        unsafe {
            self.mmu
                .map(page, host, PAGE_SIZE, prot::READ | prot::WRITE)
        }
        .map_err(map_err)
    }

    // ---- VMAs, host backing and page-table population ----

    /// Whether `[start, start + len)` is entirely free.
    fn is_free(&self, start: u64, len: u64) -> bool {
        // The last VMA starting before the end of the range must not reach into the range
        self.vmas
            .range(..start + len)
            .next_back()
            .is_none_or(|(&s, v)| s + v.len <= start)
    }

    /// Whether `[start, start + len)` fits at or below `limit`, is free, and stays clear of the
    /// guard gap below any grows-down mapping above it (Linux's `vm_start_gap` / `vma_expandable`).
    fn range_fits(&self, start: u64, len: u64, limit: u64) -> bool {
        let Some(end) = start.checked_add(len).filter(|&e| e <= limit) else {
            return false;
        };
        self.is_free(start, len)
            && self
                .vmas
                .range(end..)
                .next()
                .is_none_or(|(&s, v)| !v.growsdown || s - end >= STACK_GUARD_GAP)
    }

    /// Whether an mmap hint can be used as it is: free below the top of the mmap area and clear of
    /// the guard gap below any grows-down mapping above it.
    fn hint_fits(&self, hint: u64, len: u64) -> bool {
        self.range_fits(hint, len, self.mmap_top)
    }

    /// Finds a deterministic 2 MiB-aligned slot for a shared library or dynamic linker inside
    /// `[CANONICAL_LIB_START, CANONICAL_LIB_END)`, probing up to [`CANONICAL_PROBE_LIMIT`]
    /// non-overlapping slots on collision. Slot numbering depends only on `(key, len)` so the
    /// library lands at the same VA across different programs, `dlopen` orders, and `RLIMIT_STACK`
    /// settings (falling back to [`Mm::find_free`] when `mmap_top` or occupancy blocks the window).
    pub(crate) fn find_canonical_free(&self, key: u64, len: u64) -> Option<u64> {
        let (win_start, win_end) = if self.direct_arena_eligible {
            (CANONICAL_LIB_START_DIRECT, CANONICAL_LIB_END_DIRECT)
        } else {
            (CANONICAL_LIB_START, CANONICAL_LIB_END)
        };
        let max_start = win_end.checked_sub(len)? & !(LEAF_SPAN - 1);
        if max_start < win_start {
            return None;
        }
        let floor = mmap_min();
        let slots = (max_start - win_start) / LEAF_SPAN + 1;
        let first = key % slots;
        let step = len.div_ceil(LEAF_SPAN).max(1);
        for probe in 0..CANONICAL_PROBE_LIMIT.min(slots) {
            let slot = (first + (probe * step) % slots) % slots;
            let addr = win_start + slot * LEAF_SPAN;
            if addr >= floor && self.range_fits(addr, len, self.mmap_top) {
                return Some(addr);
            }
        }
        None
    }

    /// Finds a free range of length `len`, top down, leaving the guard gap below grows-down
    /// mappings free as Linux's `vm_unmapped_area` does. Mappings of at least one 2 MiB leaf span
    /// are 2 MiB-aligned when space permits (like Linux's THP alignment) so their interior and head
    /// pages form L2 superpages in the soft-MMU.
    pub fn find_free(&self, len: u64) -> Option<u64> {
        let floor = mmap_min();
        let search_below = |limit_top: u64, min_floor: u64, align: u64| -> Option<u64> {
            let candidate = |top: u64| {
                let addr = top.checked_sub(len)? & !(align - 1);
                (addr >= min_floor).then_some(addr)
            };
            let mut top = limit_top;
            for (&s, v) in self.vmas.range(..limit_top).rev() {
                let addr = candidate(top)?;
                if addr >= s + v.len {
                    return Some(addr);
                }
                let low = if v.growsdown {
                    s.saturating_sub(STACK_GUARD_GAP)
                } else {
                    s
                };
                top = top.min(low);
            }
            candidate(top)
        };
        if len >= LEAF_SPAN
            && let Some(addr) = search_below(self.mmap_top, floor, LEAF_SPAN)
        {
            return Some(addr);
        }
        if let Some(addr) = search_below(self.mmap_top, floor, PAGE_SIZE) {
            return Some(addr);
        }
        // If a Direct-Arena-eligible process requests a giant mapping (e.g. V8/Chromium >32 GiB)
        // that does not fit below 32 GiB, fall back into [32 GiB, STACK_TOP - MIN_GAP) so
        // install_vma cleanly demotes it to soft-MMU without spurious ENOMEM.
        if self.direct_arena_eligible {
            let ext_top = DEFAULT_MMAP_TOP;
            let ext_floor = ARENA_SIZE;
            if len >= LEAF_SPAN
                && let Some(addr) = search_below(ext_top, ext_floor, LEAF_SPAN)
            {
                return Some(addr);
            }
            return search_below(ext_top, ext_floor, PAGE_SIZE);
        }
        None
    }

    /// Gives reserved VMA `start` ([`HostRegion::reserved`]) its own host memory (all zero), after
    /// which it behaves like an ordinary private anonymous mapping. It has no entries, so the page
    /// table needs no change. Reservations are often hundreds of GB, so the caller first splits off
    /// the piece it needs. `reserve` is whether it is counted in the host commit
    /// ([`Mm::new_anonymous`]).
    fn back_reserved(&mut self, start: u64, reserve: bool) -> Result<(), Errno> {
        let v = &self.vmas[&start];
        if !v.reserved() {
            return Ok(());
        }
        let len = v.len;
        let (region, host) = self.new_anonymous_for_mm(len, reserve)?;
        let v = self.vmas.get_mut(&start).unwrap();
        v.region = region;
        v.host = host;
        Ok(())
    }

    /// Recreate a private file view, copying only pages already detached from the backing file.
    fn copy_private_file(
        v: &Vma,
        spare: Option<&Arc<ForkFileView>>,
        sampled: Option<&[bool]>,
    ) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        use std::os::fd::AsRawFd;
        if v.fill.is_some() {
            return Self::fill_copy(v);
        }
        if v.snapshot || (v.region.is_memfd() && (v.region.is_memfd_written() || v.file.is_none()))
        {
            let (region, host) =
                Self::new_anonymous(v.len, v.prot & prot::WRITE != 0 && !v.noreserve)?;
            // SAFETY: the source mapping covers file_len bytes and the new mapping covers v.len.
            unsafe {
                copy_nonzero_pages(
                    v.host.as_ptr(),
                    host.as_ptr(),
                    v.file_len.min(v.len) as usize,
                    None,
                )
            };
            return Ok((region, host));
        }
        let (fd, offset) = v.file.as_ref().ok_or(Errno::EFAULT)?;
        let raw = fd.as_raw_fd();
        let idle = spare.and_then(|slot| slot.idle.lock().unwrap().take());
        let mut region = if let Some(region) = idle {
            region
        } else {
            let mapped =
                appine_hal::map_file(raw, *offset, v.len as usize, false, true).map_err(Errno)?;
            HostRegion::file(mapped.base, mapped.len)
        };
        // The pool is per source VMA and file range. An active child owns its view
        // exclusively until the last VMA, loan, advice or stale translation releases it.
        Arc::get_mut(&mut region).unwrap().return_to = spare.map(Arc::downgrade);
        let delta = *offset as usize % appine_hal::page_size();
        // SAFETY: map_file rounded the requested offset down to a host page.
        let host = unsafe { region.base.add(delta) };
        if sampled.is_some_and(|bits| !bits.contains(&true))
            || (v.region.is_memfd() && !v.region.is_memfd_written())
            || v.pages
                .as_ref()
                .is_some_and(|pages| pages.copied.borrow().is_empty())
        {
            return Ok((region, host));
        }
        let len = v.file_len.min(file_extent(raw, *offset, v.len));
        let copy = |delta: u64| {
            // SAFETY: both views cover this page before rounded EOF, and the destination is private.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    v.host.as_ptr().add(delta as usize),
                    host.as_ptr().add(delta as usize),
                    PAGE_SIZE as usize,
                )
            };
        };
        if let Some(pages) = &v.pages {
            let grain = pages.page_size();
            let end = *offset + len;
            for &at in pages.copied.borrow().range(pages.page_start(*offset)..end) {
                for page in (at.max(*offset)..(at + grain).min(end)).step_by(PAGE_SIZE as usize) {
                    copy(page - offset);
                }
            }
        } else if let Some(bits) = sampled {
            for (i, private) in bits[..(len / PAGE_SIZE) as usize].iter().enumerate() {
                if *private {
                    copy(i as u64 * PAGE_SIZE);
                }
            }
        } else if v.written.get() {
            for start in (0..len).step_by(WINDOW_MAX as usize) {
                let size = (len - start).min(WINDOW_MAX) as usize;
                let pages =
                    appine_hal::private_pages(v.host.as_ptr().wrapping_add(start as usize), size)
                        .ok_or(Errno::EIO)?;
                for (index, private) in pages.into_iter().enumerate() {
                    if private {
                        copy(start + index as u64 * PAGE_SIZE);
                    }
                }
            }
        }
        Ok((region, host))
    }

    /// Whether a private file mapping with the given attributes is eligible for eager `memfd`
    /// backing so it can be coherently mirrored into a Direct Arena.
    #[inline]
    fn private_file_memfd_eligible(
        &self,
        backing: Backing,
        has_fill: bool,
        has_tmpfs: bool,
        len: u64,
    ) -> bool {
        self.direct_arena_eligible
            && backing == Backing::PrivateFile
            && !has_fill
            && !has_tmpfs
            && len <= WRITABLE_FILE_MEMFD_MAX
    }

    #[inline]
    fn vma_private_file_memfd_eligible(&self, v: &Vma) -> bool {
        self.private_file_memfd_eligible(v.backing, v.fill.is_some(), v.tmpfs().is_some(), v.len)
    }

    fn vma_has_private_writes(v: &Vma) -> bool {
        if !v.written.get() {
            return false;
        }
        if v.region.is_memfd() {
            return v.region.is_memfd_written();
        }
        if let Some(pages) = &v.pages {
            return !pages.copied.borrow().is_empty();
        }
        appine_hal::has_private_pages(v.region.base.as_ptr(), v.region.len).unwrap_or(true)
    }

    /// Gives a private file mapping that shares host memory with other address spaces a copy of
    /// its own.
    fn unshare(&mut self, start: u64) -> Result<(), Errno> {
        let v = &self.vmas[&start];
        let (region, host) = if self.vma_private_file_memfd_eligible(v)
            && let Some(m) = Self::make_private_file_memfd(
                v.host,
                v.len,
                v.contents_len(),
                Self::vma_has_private_writes(v),
            ) {
            m
        } else {
            Self::copy_private_file(v, None, None)?
        };
        // Remove entries for the shared piece before filling from the private copy. A partial
        // eager fill is usable once the VMA owns the copy. Missing entries fault in normally.
        let (eager, len) = (v.eager_len(), v.len);
        let p =
            if v.backing == Backing::PrivateFile && region.is_memfd() && !region.is_memfd_written()
            {
                v.prefill_prot() & !prot::WRITE
            } else {
                v.prefill_prot()
            };
        self.arena_unmirror(start, len);
        self.mmu.unmap(start, len).map_err(map_err)?;
        Self::prefill_pages(&mut self.mmu, start, host, eager, p, true);
        let v = self.vmas.get_mut(&start).unwrap();
        let old = std::mem::replace(&mut v.region, region);
        v.pages = v.pages.as_ref().map(|p| p.detached(v.offset(), v.len));
        v.host = host;
        v.cow = false;
        v.ro_prefilled.set(false);
        // Only re-mirror when backed by a coherent `memfd`; `unshare` callers are about to write
        // to `v.host` (or discard a written VMA), so a non-memfd `PrivateFile` must stay
        // unmirrored rather than installing a stale `MAP_PRIVATE` mirror of `fd`.
        let arena_eager = v.arena_eager_len(p);
        if v.region.is_memfd() && arena_eager != 0 {
            let v = &self.vmas[&start];
            self.arena_mirror_present_range(start, v, start, start + arena_eager, p);
        }
        // Other threads' TLBs may still hold stale translations: release only after the shootdown
        self.graveyard.push(old);
        self.dirty = true;
        Ok(())
    }

    /// Host memory for a new private anonymous mapping: a `PROT_NONE` one is only a reservation
    /// and takes no host address space ([`HostRegion::reserved`]); the rest as
    /// [`Mm::new_anonymous_for_mm`].
    fn private_anonymous_for_mm(
        &self,
        len: u64,
        prot: u32,
        reserve: bool,
    ) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        if mmu_prot(prot) == 0 {
            let region = HostRegion::reserved();
            let host = region.base;
            return Ok((region, host));
        }
        self.new_anonymous_for_mm(len, reserve)
    }

    fn new_anonymous_for_mm(
        &self,
        len: u64,
        reserve: bool,
    ) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        self.new_anonymous_with_for_mm(len, reserve, true)
    }

    /// Like [`Mm::new_anonymous_for_mm`] with `MAP_NORESERVE`, for oversized address-space
    /// reservations (stacks, heap) that only map a small slice up front: starts with an empty
    /// used range so [`recycled::put`] discards only the slice ever mapped or grown into.
    fn new_anonymous_reserved_for_mm(
        &self,
        len: u64,
    ) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        self.new_anonymous_with_for_mm(len, false, false)
    }

    fn new_anonymous_with_for_mm(
        &self,
        len: u64,
        reserve: bool,
        full: bool,
    ) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        // Linux `ftruncate` + `mmap(MAP_SHARED)` on a `memfd` skips host commit accounting
        // (`security_vm_enough_memory_mm`), behaving like `MAP_NORESERVE` regardless of flags.
        // When `reserve` is requested under default overcommit (`OVERCOMMIT_MEMORY != 1`),
        // enforce the single-allocation `ram + swap` bound matching `commit_too_big`.
        if reserve && OVERCOMMIT_MEMORY.load(Ordering::Relaxed) != 1 {
            let limit = appine_hal::ram_and_swap();
            if limit != 0 && len > limit {
                return Err(Errno::ENOMEM);
            }
        }
        if self.direct_arena_eligible
            && let Ok(host_len) = usize::try_from(len)
            && let Ok(alloc) = direct_arena::alloc_memfd_region_pooled(host_len)
        {
            let base = alloc.base();
            return Ok((HostRegion::memfd_alloc(alloc, host_len, full), base));
        }
        Self::new_anonymous_with(len, reserve, full)
    }

    fn make_private_file_memfd(
        src: NonNull<u8>,
        len: u64,
        copy_len: u64,
        initial_written: bool,
    ) -> Option<(Arc<HostRegion>, NonNull<u8>)> {
        let host_len = usize::try_from(len).ok()?;
        let alloc = direct_arena::alloc_memfd_region_pooled(host_len).ok()?;
        let base = alloc.base();
        let n = copy_len.min(len) as usize;
        if n > 0 {
            // SAFETY: src covers [0, n) of the file mapping and base covers host_len >= n bytes.
            unsafe { copy_nonzero_pages(src.as_ptr(), base.as_ptr(), n, None) };
        }
        let region = HostRegion::memfd_alloc(alloc, host_len, true);
        if initial_written {
            region.mark_memfd_written();
        }
        Some((region, base))
    }

    /// New anonymous host memory. Host memory is always readable and writable (the page table
    /// carries the guest permissions), so the caller decides `reserve` by Linux's commit rules:
    /// only writable private mappings are accounted, while `MAP_NORESERVE`, read-only and
    /// `PROT_NONE` ones are not. V8 reserves 8 GB of `PROT_NONE` for every wasm memory, which
    /// would fail outright on hosts with little memory if it were accounted.
    fn new_anonymous(len: u64, reserve: bool) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        Self::new_anonymous_with(len, reserve, true)
    }

    fn new_anonymous_with(
        len: u64,
        reserve: bool,
        full: bool,
    ) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        let host_len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
        let base = match recycled::take(host_len, reserve) {
            Some(base) => base,
            None => appine_hal::map_anonymous(host_len, reserve).map_err(|_| Errno::ENOMEM)?,
        };
        Ok((HostRegion::anonymous(base, host_len, reserve, full), base))
    }

    /// Maps a piece of host memory at `[start, start + len)`; the caller guarantees the range is
    /// free. For file mappings `file_len` is the number of bytes before the end of the file
    /// ([`Vma::file_len`]), and only that part gets entries: when a small file is mapped
    /// executable over a large range, the page table is only as large as the file.
    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        start: u64,
        len: u64,
        file_len: u64,
        prot: u32,
        backing: Backing,
        may_write: bool,
        region: Arc<HostRegion>,
        host: NonNull<u8>,
    ) -> Result<(), Errno> {
        let vma = self.new_vma(start, len, file_len, prot, backing, may_write, region, host);
        self.insert_vma(start, vma)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_vma(
        &self,
        start: u64,
        len: u64,
        file_len: u64,
        prot: u32,
        backing: Backing,
        may_write: bool,
        region: Arc<HostRegion>,
        host: NonNull<u8>,
    ) -> Vma {
        Vma {
            len,
            prot,
            backing,
            may_write,
            may_exec: true,
            region,
            name: None,
            anon_name: None,
            ino: 0,
            mnt: None,
            ovl_writable: None,
            host,
            file_len,
            cow: false,
            interp_open: None,
            file_id: None,
            content: None,
            disk_content: None,
            file: None,
            shm: None,
            locked: self.lock_future,
            sealed: false,
            droppable: false,
            written: Cell::new(backing != Backing::Anonymous && prot & prot::WRITE != 0),
            growsdown: false,
            dontdump: false,
            wipeonfork: false,
            dontfork: false,
            noreserve: false,
            anon: 0,
            accounted: backing != Backing::Shared && prot & prot::WRITE != 0,
            anon_pgoff: start / PAGE_SIZE,
            present_run: Cell::default(),
            probe_writes: Cell::new(false),
            has_anon_vma: Cell::new(false),
            fill: None,
            relro_hash: Cell::new(None),
            ro_prefilled: Cell::new(false),
            pages: None,
            snapshot: false,
            fork_view: None,
        }
    }

    /// Puts a whole VMA at `start`; the caller guarantees the range is free.
    fn insert_vma(&mut self, start: u64, v: Vma) -> Result<(), Errno> {
        self.room_for(1)?;
        let end = start + v.len;
        self.install_vma(start, v)?;
        self.join_anon_vmas_at(start);
        self.join_anon_vmas_at(end);
        Ok(())
    }

    /// Install a mapping after its VMA slot has been checked.
    fn install_vma(&mut self, start: u64, v: Vma) -> Result<(), Errno> {
        let shared_writable = v.backing == Backing::Shared && v.may_write;
        // Publish writable shared ranges before installing PTEs so concurrent threads on the
        // no-BKL futex fast path never observe a writable PTE before `shared_maps` sees it.
        let prev_shared_len = if shared_writable {
            let mut ranges = self
                .shared_maps
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let prev = ranges.len();
            ranges.push((start, start + v.len));
            Some(prev)
        } else {
            None
        };
        v.region.note_used(v.host, v.file_len as usize);
        let file = v.backing != Backing::Anonymous;
        if let Err(e) = Self::map_pages(
            &mut self.mmu,
            start,
            v.host,
            v.eager_len(),
            v.prefill_prot(),
            file,
        ) {
            // Evict any retained entry at `[start, start + v.len)` before pushing `v.region` into
            // `graveyard`, so a subsequent `mmap` cannot reuse it via `peek_retained_exact`.
            let v_len = v.len;
            self.arena_evict_retained(start, v_len);
            // Retain the backing until sync has flushed translations of any partial fill.
            if v.prot & prot::EXEC != 0 {
                self.code_ranges.push((start, v.len));
                self.exec_changes.mark_full();
            }
            self.graveyard.push(v.region);
            self.dirty = true;
            if let Some(prev) = prev_shared_len {
                self.shootdown();
                // `map_pages` already unmapped any partial PTEs; roll back the tentative range.
                self.shared_maps
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .truncate(prev);
            }
            return Err(e);
        }
        v.present_run.set(
            if v.backing == Backing::Anonymous && v.prefill_prot() != 0 && v.len <= EAGER_MAX {
                (start, start + v.len)
            } else {
                (0, 0)
            },
        );
        if v.prot & prot::EXEC != 0 {
            self.note_exec_vma(start, &v, false, true);
        }
        if Self::is_ro_source(&v) || self.overlaps_group_ro(start, v.len) {
            self.ro_changed = true;
        }
        let v_end = start.saturating_add(v.len);
        let prefill_p = v.prefill_prot();
        let eager = v.arena_eager_len(prefill_p);
        let skip_eager_ro_anon = v.backing == Backing::Anonymous
            && !v.written.get()
            && !v.probe_writes.get()
            && v.prot & prot::WRITE != 0;
        self.put_vma(start, v);
        if !self.demote_if_above_arena(v_end) && self.direct_arena.is_some() {
            let mirrored = if eager != 0 && !skip_eager_ro_anon {
                let v = &self.vmas[&start];
                self.arena_mirror_vma_range(start, v, start, start + eager, prefill_p)
            } else {
                false
            };
            if !mirrored {
                // Ensure a peeked or overlapped retained entry is not left pinned under a live VMA
                // when eager mirroring is skipped or unmirrorable (e.g. mergeable unwritten
                // neighbor, PROT_NONE, PROT_EXEC, tmpfs, vvar, or GPU mapping).
                self.arena_evict_retained(start, v_end - start);
            } else if eager < v_end - start {
                self.arena_evict_retained(start + eager, v_end - (start + eager));
            }
        }
        Ok(())
    }

    /// Inserts a VMA into `self.vmas` while keeping `self.ephemeral_inos` synchronized.
    #[inline]
    fn put_vma(&mut self, start: u64, v: Vma) {
        self.ephemeral_inos.add_vma(&v);
        let replaced = self.vmas.insert(start, v);
        debug_assert!(replaced.is_none());
    }

    /// Removes the VMA at `start` from `self.vmas` while keeping `self.ephemeral_inos`
    /// synchronized.
    #[inline]
    fn take_vma(&mut self, start: u64) -> Vma {
        let v = self.vmas.remove(&start).unwrap();
        self.ephemeral_inos.remove_vma(&v);
        v
    }

    /// [`Mm::insert_vma`] without the `vm.max_map_count` check, for a VMA whose entries were
    /// already moved by [`Mmu::move_entries`]: best-effort prefill so an allocation failure never
    /// drops the moved VMA or its existing entries.
    fn place_moved_vma(&mut self, start: u64, v: Vma) {
        v.present_run.set((0, 0));
        v.ro_prefilled.set(false);
        v.region.note_used(v.host, v.file_len as usize);
        let file = v.backing != Backing::Anonymous;
        Self::prefill_pages(
            &mut self.mmu,
            start,
            v.host,
            v.eager_len(),
            v.prefill_prot(),
            file,
        );
        if v.prot & prot::EXEC != 0 {
            self.exec_changes.mark_full();
        }
        if Self::is_ro_source(&v) || self.overlaps_group_ro(start, v.len) {
            self.ro_changed = true;
        }
        let end = start + v.len;
        let prefill_p = v.prefill_prot();
        let eager = v.arena_eager_len(prefill_p);
        self.put_vma(start, v);
        if !self.demote_if_above_arena(end) {
            self.arena_evict_retained(start, end - start);
            if self.direct_arena.is_some() && eager != 0 {
                let v = &self.vmas[&start];
                self.arena_mirror_present_range(start, v, start, start + eager, prefill_p);
            }
        }
        self.join_anon_vmas_at(start);
        self.join_anon_vmas_at(end);
    }

    /// The range check of msync(2): the range must be fully mapped.
    pub fn check_mapped(&self, addr: u64, len: u64) -> Result<(), Errno> {
        let end = page_up(len)
            .and_then(|l| addr.checked_add(l))
            .ok_or(Errno::ENOMEM)?;
        let mut cursor = addr;
        while cursor < end {
            let (&s, v) = self
                .vmas
                .range(..=cursor)
                .next_back()
                .filter(|&(&s, v)| s + v.len > cursor)
                .ok_or(Errno::ENOMEM)?;
            cursor = s + v.len;
        }
        Ok(())
    }

    /// How many more VMAs splitting at these addresses makes.
    fn splits(&self, addrs: &[u64]) -> usize {
        addrs
            .iter()
            .filter(|&&a| {
                self.vmas
                    .range(..a)
                    .next_back()
                    .is_some_and(|(&s, v)| s + v.len > a)
            })
            .count()
    }

    /// Splits the VMA that spans `addr` into two at `addr`.
    fn split_at(&mut self, addr: u64) {
        let (s, demote) = {
            let Some((&s, v)) = self.vmas.range(..addr).next_back() else {
                return;
            };
            if s + v.len <= addr {
                return;
            }
            (s, self.finish_write_probe(s, v))
        };
        if demote {
            self.demote_direct_arena();
        }
        let v = &self.vmas[&s];
        let mut tail = v.clone();
        let head_len = addr - s;
        tail.len -= head_len;
        tail.anon_pgoff = v.anon_pgoff_at(head_len);
        tail.file_len = v.file_len.saturating_sub(head_len);
        if let Some(f) = &mut tail.file_id {
            f.2 += head_len;
        }
        if let Some(f) = &mut tail.file {
            f.1 += head_len;
        }
        // Reservations and shared anonymous tails can have offsets beyond the host region.
        tail.host = NonNull::new(tail.host.as_ptr().wrapping_add(head_len as usize)).unwrap();
        let head = self.vmas.get_mut(&s).unwrap();
        let was_relro = Self::is_relro_ro(head);
        head.relro_hash.set(None);
        tail.relro_hash.set(None);
        head.ro_prefilled.set(false);
        tail.ro_prefilled.set(false);
        if let Some(pages) = &head.pages
            && pages.tmpfs.is_some()
        {
            let upper = pages.copied.borrow_mut().split_off(&tail.offset());
            tail.pages = Some(FilePages::new(pages.tmpfs.clone(), upper));
        }
        let (lo, hi) = head.present_run.get();
        head.present_run.set((lo, hi.min(addr)));
        tail.present_run.set((lo.max(addr), hi));
        head.len = head_len;
        head.file_len = head.file_len.min(head_len);
        self.put_vma(addr, tail);
        if was_relro {
            self.ro_changed = true;
        }
    }

    /// Whether there is room for `more` more VMAs (`vm.max_map_count`).
    fn room_for(&self, more: usize) -> Result<(), Errno> {
        if self.vmas.len() + more > MAX_MAP_COUNT.load(Ordering::Relaxed) {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// Puts part of a VMA into the page table: builds entries for the VMA's own host memory
    /// `[host, host + len)` at `[start, start + len)`, leaving existing entries alone (those
    /// changed by copy-on-write, or kept by mprotect with permission 0). `PROT_NONE` gets none:
    /// writing entries page by page for the large address ranges V8 and the JVM reserve takes a
    /// lot of memory (16 MB for 8 GB), so they are added when mprotect grants permissions
    /// ([`Mm::mprotect`]). Neither does anything over [`EAGER_MAX`], which is filled on demand at
    /// access ([`Mm::fault_in`]), except executable mappings that are not private anonymous
    /// (`file`: file mappings, shared anonymous memory, SysV shm), which are built anyway: when
    /// translations are shared, guest instruction words are checked against the page table (the
    /// DBT's recheck), and blocks without entries must be parked and restored page by page on
    /// first execution. For a file mapping their size is bounded by the file size.
    fn eager_fill_len(len: u64, prot: u32, file: bool) -> u64 {
        if mmu_prot(prot) == 0 || len == 0 {
            return 0;
        }
        if len > EAGER_MAX && !(file && prot & prot::EXEC != 0) {
            0
        } else {
            len
        }
    }

    fn fill_eager(
        mmu: &mut Mmu,
        start: u64,
        host: NonNull<u8>,
        len: u64,
        prot: u32,
        file: bool,
    ) -> Result<(), appine_engine::MapError> {
        let len = Self::eager_fill_len(len, prot, file);
        if len == 0 {
            return Ok(());
        }
        // SAFETY: the VMA holds the host memory, which lives at least as long as the mapping in
        // the page table
        unsafe { mmu.fill_shared(start, host, len, mmu_prot(prot)) }
    }

    fn map_pages(
        mmu: &mut Mmu,
        start: u64,
        host: NonNull<u8>,
        len: u64,
        prot: u32,
        file: bool,
    ) -> Result<(), Errno> {
        if let Err(e) = Self::fill_eager(mmu, start, host, len, prot, file) {
            let _ = mmu.unmap(start, len);
            return Err(map_err(e));
        }
        Ok(())
    }

    /// Best-effort eager entry fill for a VMA that already exists or already had its entries moved:
    /// leaves existing entries (such as prot-0 entries holding contents) intact on allocation
    /// failure, letting any unfilled pages fault in on demand ([`Mm::fault_in`]).
    fn prefill_pages(
        mmu: &mut Mmu,
        start: u64,
        host: NonNull<u8>,
        len: u64,
        prot: u32,
        file: bool,
    ) {
        let _ = Self::fill_eager(mmu, start, host, len, prot, file);
    }

    /// The ranges (guest addresses) of private anonymous VMA `start` that may have contents and may
    /// be resident, sorted by address, each at most [`WINDOW_MAX`]: fork's lending
    /// ([`Mm::lend`]) and resident-memory measurement look only at these, so a mapping of several
    /// TB with only a few pages touched need not be checked page by page.
    ///
    /// It rests on this rule: every page of private anonymous memory with contents has an entry.
    /// Guest accesses and kernel-layer reads and writes through the page table fill the entries
    /// first ([`Mm::fault_in`]); the kernel layer writing host memory directly
    /// ([`Mm::write_kernel`]) or populating it ([`Mm::populate`]) fills them too; mprotect to
    /// `PROT_NONE` keeps the entries with permissions cleared; mremap moves the entries along
    /// ([`Mm::move_range`]). Copy-on-write pages count as well (borrowed pages in a `PROT_NONE`
    /// VMA have no entries). So the result is the runs of leaf tables (2 MB) that have entries.
    fn touched_windows(&self, start: u64) -> Vec<(u64, u64)> {
        let v = &self.vmas[&start];
        let end = start + v.len;
        let cow = self.cow.borrow();
        let mut ranges = cow.cow_ranges(start, end).into_iter().peekable();
        let mut next = |from: u64| {
            while ranges.next_if(|&(s, n)| s + n <= from).is_some() {}
            self.mmu
                .next_present(from, end)
                .min(ranges.peek().map_or(end, |(s, _)| from.max(*s)))
        };
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut at = start;
        while at < end {
            let page = next(at);
            if page >= end {
                break;
            }
            let lo = (page & !(LEAF_SPAN - 1)).max(start);
            let hi = ((page | (LEAF_SPAN - 1)) + 1).min(end);
            match out.last_mut() {
                Some((s, e)) if *e == lo && hi - *s <= WINDOW_MAX => *e = hi,
                _ => out.push((lo, hi)),
            }
            at = hi;
        }
        out
    }
}

impl Default for Mm {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of queued `Mm::unmapped_fills` entries across all live address spaces; lets
/// `post_syscall_sweeps` skip borrowing `Mm` when no removed FUSE mapping awaits writeback.
static UNMAPPED_FILLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether any address space currently has removed FUSE mappings awaiting writeback.
#[inline]
pub(crate) fn has_unmapped_fills() -> bool {
    UNMAPPED_FILLS.load(Ordering::Relaxed) != 0
}

impl Mm {
    /// Whether this address space has removed FUSE mappings awaiting writeback.
    #[inline]
    pub(crate) fn has_unmapped_fills(&self) -> bool {
        !self.unmapped_fills.is_empty()
    }

    /// Drains any removed FUSE mappings queued on this address space for end-of-syscall writeback.
    pub(crate) fn take_unmapped_fills(&mut self) -> Vec<(Rc<Fill>, u64, u64)> {
        if self.unmapped_fills.is_empty() {
            return Vec::new();
        }
        let ranges = std::mem::take(&mut self.unmapped_fills);
        UNMAPPED_FILLS.fetch_sub(ranges.len(), Ordering::Relaxed);
        ranges
    }
}

impl Drop for Mm {
    fn drop(&mut self) {
        if !self.unmapped_fills.is_empty() {
            UNMAPPED_FILLS.fetch_sub(self.unmapped_fills.len(), Ordering::Relaxed);
        }
        if let Some(group) = self.code_group.take() {
            let remaining = group.members.get() - 1;
            group.members.set(remaining);
            group.claims.borrow_mut().retain(|c| c.0 != self.code_tag);
            // Record the group's registered file sources only when the last member drops and the
            // shared DbtSpace returns to the pool, so an exiting member never clobbers the space's
            // sources for surviving members or drops ranges registered by other members.
            if remaining == 0 {
                group.space.set_sources(&group.file_sources());
                self.persist_after_unlock(
                    &group.space,
                    group.disk_sources.borrow().iter().copied(),
                );
            }
        } else if let Some(cs) = &self.code_space {
            cs.space.set_sources(&self.code_sources());
            self.persist_after_unlock(&cs.space, self.disk_code_sources());
        }
        for v in self.vmas.values() {
            if v.ino != 0 && v.fill.is_none() {
                crate::syscall::tl_sweep::note_inode_released(v.ino);
            }
        }
        if !self.ephemeral_inos.is_empty() {
            crate::syscall::tl_sweep::note(crate::syscall::tl_sweep::EPHEMERAL_CLOSED);
        }
        self.release_cow();
        // SAFETY: self.mmu is not used afterwards
        let mmu = unsafe { ManuallyDrop::take(&mut self.mmu) };
        // While holding the BKL, release it after the BKL is released (release_unmapped)
        let mut mmu = Some(mmu);
        with_deferred(|u| u.mmus.push(mmu.take().unwrap()));
        drop(mmu);
    }
}

impl Mm {
    /// When the address space is destroyed: returns borrowed pages and leaves lent pages with the
    /// borrowers.
    fn release_cow(&mut self) {
        let cow = std::mem::take(self.cow.get_mut());
        // No thread uses this address space any more (exit, execve), so no TLB flush is needed
        // before returning borrowed pages
        self.return_loans(cow.borrowed, true);
        if cow.lent.is_empty() {
            return;
        }
        // Lent pages become orphans
        {
            let mut loans = self.loans.borrow_mut();
            for (&g, &n) in &cow.lent {
                for (s, v, at, len) in self.anon_parts(g, g + n) {
                    loans.orphan_range(Self::own_page(s, v, at).as_ptr() as usize, len);
                }
            }
        }
        self.discard_unlent(&cow.lent);
    }
}

// ---- Consistency and code (the kernel/mmu map) ----

/// Ranges invalidated in the last few code generations.
#[derive(Default)]
pub struct CodeLog {
    /// (code generation, start, length), in increasing generation order.
    entries: VecDeque<(u64, u64, u64)>,
}

impl CodeLog {
    /// Number of generations kept; threads further behind flush the whole translation cache. The
    /// JVM issues `ic ivau` over a run of cache lines for every compiled method it installs, and
    /// with only 64 kept, GC and compiler threads waking from a short sleep almost always had to
    /// flush everything: a Maven build flushed 2400 times and used 30% more user CPU time.
    const GENERATIONS: u64 = 4096;

    fn push(&mut self, generation: u64, ranges: &[(u64, u64)]) {
        self.entries
            .extend(ranges.iter().map(|&(start, len)| (generation, start, len)));
        while self
            .entries
            .front()
            .is_some_and(|e| e.0 + Self::GENERATIONS <= generation)
        {
            self.entries.pop_front();
        }
    }

    /// Ranges invalidated after generation `seen` up to `now`; None when the log no longer covers
    /// them.
    pub fn since(&self, seen: u64, now: u64) -> Option<Vec<(u64, u64)>> {
        if self.entries.front().is_none_or(|e| e.0 > seen + 1) {
            return None;
        }
        // Generations increase: binary-search the start and look only at the entries missed (the
        // whole log has tens of thousands of entries under the JVM)
        let first = self.entries.partition_point(|e| e.0 <= seen);
        Some(
            self.entries
                .range(first..)
                .take_while(|e| e.0 <= now)
                .map(|e| (e.1, e.2))
                .collect(),
        )
    }
}

/// Generations users check before re-entering guest code ([`Mm::sync`]).
pub struct Generations {
    /// TLB shootdown generation.
    pub tlb: Arc<AtomicU64>,
    /// Code generation: when it changes, Tier 1 translations are invalidated according to `log`.
    pub code: Arc<AtomicU64>,
    /// Ranges invalidated in each code generation.
    pub log: Arc<Mutex<CodeLog>>,
    /// The Tier 1 translations were replaced (the address space left its shared group,
    /// [`CodeGroup`]): users switch to the new ones before re-entering guest code.
    pub space: Arc<AtomicU64>,
}

/// An address space's Tier 1 translations, shared by the threads of that address space
/// ([`Mm::code_space_with_arenas`]).
pub struct CodeSpace {
    pub space: Arc<appine_engine::DbtSpace>,
    /// This address space's tag in its translation-sharing group ([`CodeGroup`]); 0 outside a
    /// group.
    pub tag: u16,
    /// When true, threads attach with `Dbt::attach_private` so they execute only private
    /// `(pc, tag)` non-RO blocks while relocating `GNU_RELRO`, without allocating a separate
    /// code cache or retiring shared `RELRO_FOLDED` blocks.
    pub private_only: bool,
    /// The code generation up to which the code-change log has been applied: the first thread to
    /// see a new generation invalidates once for all.
    pub seen: Mutex<u64>,
}

pub(crate) struct DiskLoads {
    pub space: Arc<CodeSpace>,
    pub regs: appine_engine::DbtRegs,
    pub cache: Arc<DbtDiskCache>,
    pub sources: Vec<DiskSource>,
}

/// Zero-allocation iterator adapter that coalesces adjacent contiguous [`DiskSource`] VMAs from
/// the same mapped file version and load base (for example, after V8's `mremap(MREMAP_DONTUNMAP)`
/// splits an executable segment into adjacent `PrivateFile` VMAs).
struct CoalesceDiskSources<I> {
    iter: I,
    pending: Option<DiskSource>,
}

impl<I: Iterator<Item = DiskSource>> CoalesceDiskSources<I> {
    fn new(iter: I) -> Self {
        Self {
            iter,
            pending: None,
        }
    }
}

impl<I: Iterator<Item = DiskSource>> Iterator for CoalesceDiskSources<I> {
    type Item = DiskSource;

    fn next(&mut self) -> Option<DiskSource> {
        let mut cur = match self.pending.take() {
            Some(src) => src,
            None => self.iter.next()?,
        };
        for next in self.iter.by_ref() {
            if cur.same_file(&next)
                && cur.dbt_source.start.checked_add(cur.dbt_source.len)
                    == Some(next.dbt_source.start)
            {
                cur.dbt_source.len += next.dbt_source.len;
            } else {
                self.pending = Some(next);
                break;
            }
        }
        Some(cur)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmitOutcome {
    Admitted,
    AdmittedNeedsShootdown,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivateExecChange {
    Added(u64, u64),
    Removed(u64, u64),
}

/// Pending executable-mapping changes reconciled at [`Mm::sync`].
///
/// File-backed (`Backing::PrivateFile`) and vDSO executable changes set `full = true` and trigger
/// full `CodeGroup` layout checks plus `DbtDiskCache` reconciliation. Non-vDSO anonymous and
/// shared executable transitions instead accumulate incremental `private` deltas so SpiderMonkey /
/// V8 W^X `mprotect` flips update `CodeGroup::claims` in place without scanning VMAs or re-hashing
/// `DbtDiskCache`.
#[derive(Default)]
struct ExecChanges {
    full: bool,
    private: Vec<PrivateExecChange>,
}

impl ExecChanges {
    #[inline]
    fn is_pending(&self) -> bool {
        self.full || !self.private.is_empty()
    }

    #[inline]
    fn mark_full(&mut self) {
        self.full = true;
    }

    /// Whether an executable VMA at `[start, start + v.len)` is guaranteed to be private
    /// (neither a trusted [`Mm::exec_source`] nor a persistent [`DiskSource`] nor a bundled-libc
    /// memop source): non-vDSO anonymous or shared mappings.
    #[inline]
    fn is_private_vma(vdso: Option<(u64, u64)>, start: u64, v: &Vma) -> bool {
        v.backing != Backing::PrivateFile
            && !vdso.is_some_and(|(lo, hi)| {
                CodeGroup::overlaps(start, start.saturating_add(v.len), lo, hi)
            })
    }

    fn record_vma(
        &mut self,
        grouped: bool,
        vdso: Option<(u64, u64)>,
        start: u64,
        v: &Vma,
        had_exec: bool,
        has_exec: bool,
    ) {
        if !Self::is_private_vma(vdso, start, v) {
            self.full = true;
            return;
        }
        if !grouped || self.full {
            return;
        }
        match (had_exec, has_exec) {
            (false, true) => self
                .private
                .push(PrivateExecChange::Added(start, start + v.len)),
            (true, false) => self
                .private
                .push(PrivateExecChange::Removed(start, start + v.len)),
            _ => {}
        }
    }

    /// Drains pending changes, applying incremental `private` updates to `group` when possible.
    /// Returns `true` when the caller must run a full `check_code_group()` +
    /// `record_disk_sources(true)` pass.
    fn take_needs_full(&mut self, group: Option<&CodeGroup>, tag: u16) -> bool {
        let full = std::mem::take(&mut self.full);
        let needs_full = full
            || (!self.private.is_empty()
                && !group.is_none_or(|g| g.apply_private_changes(tag, &self.private)));
        self.private.clear();
        needs_full
    }
}

/// Tier 1 translations shared by several address spaces of the same program
/// ([`Mm::code_space_with_arenas`]). With one set per process, four cc1 compiling in parallel took 35–40 MB of
/// code cache each, and 20 idle python3 processes 4 MB each.
///
/// A translation depends only on the pc and the instruction words, so when several address spaces
/// map the same code at the same addresses, the blocks are valid for all of them. A member's
/// trusted executable mappings (private file mappings never written that have a version, and the
/// vDSO) agree on registered `ranges`: one address range can only be the same piece of the same
/// version of a file (Appine has no ASLR, so processes of the same program map at the same
/// addresses). Blocks in `ranges` are shared by all members (`tag == 0`); other executable memory
/// (JIT output, code that was written, or bounded conflicting `.so` ranges demoted into `demoted`)
/// is private to each member: the engine keeps blocks there apart by member tag
/// ([`appine_engine::DbtSpace::share`], [`appine_engine::DbtSpace::unshare`]). `ranges` is kept
/// strictly disjoint from both `demoted` and `claims`. The check runs after every syscall
/// ([`Mm::sync`]): bounded conflicts in a member that still shares the group's core demote only
/// the conflicting range(s) in place; larger layout divergences make the member leave the group
/// (with bounded re-join/re-found attempts before marking `unshareable`).
///
/// Accessed only while holding the BKL.
pub struct CodeGroup {
    /// The program (the executable's inode, the same as the pool key).
    key: u64,
    space: Arc<appine_engine::DbtSpace>,
    members: Cell<usize>,
    /// Executable mappings shared across members, sorted by `start`; one identity is registered
    /// per address range ([`CodeGroup::admit`]). Disjoint from `demoted` and `claims`.
    ranges: RefCell<Vec<appine_engine::DbtSource>>,
    /// Parallel prefix-max of `r.start + r.len` over sorted `ranges` for O(log R) overlap queries.
    ranges_max_end: RefCell<Vec<u64>>,
    /// Merged sorted intervals `[start, end)` demoted out of `ranges` after members mapped
    /// conflicting code there; code here stays per-member private and is never re-registered.
    demoted: RefCell<Vec<(u64, u64)>>,
    disk_sources: RefCell<std::collections::HashSet<DiskSource>>,
    /// Monotonic generation bumped whenever `disk_sources` mutates.
    disk_sources_gen: Cell<u64>,
    /// Last `disk_sources_gen` published cleanly (without RWX overlap) to
    /// `space.set_immutable_sources` while `members > 1`.
    imm_published: Cell<Option<u64>>,
    /// Executable memory private to a member, `(tag, start, end)` (untrusted/JIT mappings plus
    /// trusted mappings outside `ranges`). Disjoint from `ranges`.
    claims: RefCell<Vec<(u16, u64, u64)>>,
    /// Known libc memop entry PCs inside `ranges` published to `space`.
    memops: RefCell<Vec<appine_engine::DbtMemop>>,
    /// Verified immutable read-only file mappings consistent across members, sorted by `start`.
    ro_ranges: RefCell<Vec<appine_engine::DbtSource>>,
    /// Merged sorted intervals demoted out of `ro_ranges` on non-same-inode or writable conflicts.
    ro_demoted: RefCell<Vec<(u64, u64)>>,
    /// No longer accepts new members.
    closed: Cell<bool>,
    /// Has had more than one member: blocks outside the registered ranges have been invalidated.
    shared: Cell<bool>,
}

impl CodeGroup {
    /// The most mappings registered (python's extension modules take one each).
    const MAX_RANGES: usize = 256;

    /// Maximum merged demoted intervals retained per group.
    const MAX_DEMOTED: usize = 64;

    /// Maximum concurrent open groups per executable inode so `join_group` stays bounded.
    const MAX_GROUPS_PER_KEY: usize = 4;

    /// Multi-member group leaves allowed per address space before marking `unshareable`.
    const MAX_GROUP_LEAVES: u8 = 2;

    /// Sentinel [`appine_engine::DbtSource::id`] for an unmodified vDSO mapping.
    const VDSO_ID: [u64; 5] = [u64::MAX; 5];

    #[inline]
    fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
        a_start < b_end && b_start < a_end
    }

    /// Whether sorted, disjoint `intervals` contains any interval overlapping `[start, end)`.
    #[inline]
    fn intervals_overlap(intervals: &[(u64, u64)], start: u64, end: u64) -> bool {
        let idx = intervals.partition_point(|&(_, ie)| ie <= start);
        intervals.get(idx).is_some_and(|&(is, _)| is < end)
    }

    fn merge_intervals(intervals: &mut Vec<(u64, u64)>) {
        intervals.retain(|&(s, e)| s < e);
        intervals.sort_unstable_by_key(|&(s, _)| s);
        let mut out = 0;
        for i in 0..intervals.len() {
            let (s, e) = intervals[i];
            if out > 0 && s <= intervals[out - 1].1 {
                intervals[out - 1].1 = intervals[out - 1].1.max(e);
            } else {
                intervals[out] = (s, e);
                out += 1;
            }
        }
        intervals.truncate(out);
    }

    fn intervals_bytes(intervals: &[(u64, u64)]) -> u64 {
        intervals
            .iter()
            .fold(0u64, |acc, &(s, e)| acc.saturating_add(e - s))
    }

    fn merged_span_bytes(mut spans: Vec<(u64, u64)>) -> u64 {
        Self::merge_intervals(&mut spans);
        Self::intervals_bytes(&spans)
    }

    fn ranges_bytes(ranges: &[appine_engine::DbtSource]) -> u64 {
        Self::merged_span_bytes(ranges.iter().map(|r| (r.start, r.start + r.len)).collect())
    }

    /// Whether a member matches enough of the group's shared core (`>= 50%` of group bytes or
    /// matched range count) to justify keeping conflicting or overflow mappings private.
    fn shares_group_core(
        shared_bytes: u64,
        group_bytes: u64,
        matched_ranges: usize,
        total_ranges: usize,
    ) -> bool {
        shared_bytes > 0
            && (u128::from(shared_bytes) * 2 >= u128::from(group_bytes)
                || (total_ranges > 0 && matched_ranges * 2 >= total_ranges))
    }

    /// Replaces `tag`'s entries in `claims` with the sub-intervals of `new_claims` outside
    /// `ranges`, preserving strict disjointness between `ranges` and `claims`.
    fn replace_claims(
        claims: &mut Vec<(u16, u64, u64)>,
        tag: u16,
        ranges: &[appine_engine::DbtSource],
        new_claims: impl IntoIterator<Item = (u64, u64)>,
    ) {
        claims.retain(|c| c.0 != tag);
        for (cs, ce) in new_claims {
            for (s, e) in Self::subtract_ranges(cs, ce, ranges) {
                claims.push((tag, s, e));
            }
        }
    }

    fn add_claim(claims: &mut Vec<(u16, u64, u64)>, tag: u16, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        if claims
            .iter()
            .any(|&(t, cs, ce)| t == tag && cs <= start && end <= ce)
        {
            return;
        }
        let mut i = 0;
        while i < claims.len() {
            let (t, cs, ce) = claims[i];
            if t == tag && cs <= end && start <= ce {
                start = start.min(cs);
                end = end.max(ce);
                claims.swap_remove(i);
                i = 0;
            } else {
                i += 1;
            }
        }
        claims.push((tag, start, end));
    }

    fn remove_claim(claims: &mut Vec<(u16, u64, u64)>, tag: u16, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut i = 0;
        while i < claims.len() {
            let (t, cs, ce) = claims[i];
            if t != tag || !Self::overlaps(cs, ce, start, end) {
                i += 1;
                continue;
            }
            match (cs < start, end < ce) {
                (false, false) => {
                    claims.swap_remove(i);
                }
                (true, false) => {
                    claims[i].2 = start;
                    i += 1;
                }
                (false, true) => {
                    claims[i].1 = end;
                    i += 1;
                }
                (true, true) => {
                    claims[i].2 = start;
                    claims.push((tag, end, ce));
                    i += 1;
                }
            }
        }
    }

    fn rebuild_ranges_index(ranges: &mut [appine_engine::DbtSource], max_end: &mut Vec<u64>) {
        ranges.sort_unstable_by_key(|r| r.start);
        max_end.clear();
        max_end.reserve(ranges.len());
        let mut hi = 0u64;
        for r in ranges.iter() {
            hi = hi.max(r.start.saturating_add(r.len));
            max_end.push(hi);
        }
    }

    #[inline]
    fn has_overlapping_range(
        ranges: &[appine_engine::DbtSource],
        max_end: &[u64],
        start: u64,
        end: u64,
    ) -> bool {
        let mut idx = ranges.partition_point(|r| r.start < end);
        while idx > 0 && max_end[idx - 1] > start {
            idx -= 1;
            let r = &ranges[idx];
            if r.start.saturating_add(r.len) > start {
                return true;
            }
        }
        false
    }

    /// Incrementally applies non-trusted executable range additions/removals for `tag`. Returns
    /// `true` after updating `claims` in place when no added range overlaps shared `ranges`, or
    /// `false` without mutating group state when a conflict requires a full
    /// [`Self::admit_or_demote`] check.
    fn apply_private_changes(&self, tag: u16, changes: &[PrivateExecChange]) -> bool {
        let ranges = self.ranges.borrow();
        let max_end = self.ranges_max_end.borrow();
        for &change in changes {
            if let PrivateExecChange::Added(s, e) = change
                && Self::has_overlapping_range(&ranges, &max_end, s, e)
            {
                return false;
            }
        }
        let mut claims = self.claims.borrow_mut();
        for &change in changes {
            match change {
                PrivateExecChange::Added(s, e) => Self::add_claim(&mut claims, tag, s, e),
                PrivateExecChange::Removed(s, e) => Self::remove_claim(&mut claims, tag, s, e),
            }
        }
        true
    }

    fn ranges_cover_indexed(
        ranges: &[appine_engine::DbtSource],
        max_end: &[u64],
        s: &appine_engine::DbtSource,
    ) -> bool {
        let Some(s_end) = s.start.checked_add(s.len) else {
            return false;
        };
        if s.len == 0 {
            return false;
        }
        let mut idx = ranges.partition_point(|r| r.start <= s.start);
        while idx > 0 && max_end[idx - 1] > s.start {
            idx -= 1;
            let r = &ranges[idx];
            let r_end = r.start + r.len;
            if r_end >= s_end && Self::same_file(r, s) {
                return true;
            }
        }
        let mut cur = s.start;
        while cur < s_end {
            let mut next = cur;
            let mut i = ranges.partition_point(|r| r.start <= cur);
            while i > 0 && max_end[i - 1] > next {
                i -= 1;
                let r = &ranges[i];
                let r_end = r.start + r.len;
                if r_end > next && Self::same_file(r, s) {
                    next = r_end;
                }
            }
            if next == cur {
                return false;
            }
            cur = next;
        }
        true
    }

    fn ranges_cover(ranges: &[appine_engine::DbtSource], s: &appine_engine::DbtSource) -> bool {
        let Some(s_end) = s.start.checked_add(s.len) else {
            return false;
        };
        if s.len == 0 {
            return false;
        }
        if ranges
            .iter()
            .any(|r| r.start <= s.start && s_end <= r.start + r.len && Self::same_file(r, s))
        {
            return true;
        }
        let mut cur = s.start;
        while cur < s_end {
            let mut next = cur;
            for r in ranges {
                let r_end = r.start + r.len;
                if r.start <= cur && r_end > next && Self::same_file(r, s) {
                    next = r_end;
                }
            }
            if next == cur {
                return false;
            }
            cur = next;
        }
        true
    }

    /// Unique bytes of `layout` covered by matching (`same_file`) entries in `ranges`.
    fn shared_member_bytes(
        layout: &[appine_engine::DbtSource],
        ranges: &[appine_engine::DbtSource],
    ) -> u64 {
        let mut covered = Vec::new();
        for l in layout {
            let l_end = l.start + l.len;
            for r in ranges {
                let r_end = r.start + r.len;
                if Self::overlaps(r.start, r_end, l.start, l_end) && Self::same_file(r, l) {
                    covered.push((r.start.max(l.start), r_end.min(l_end)));
                }
            }
        }
        Self::merged_span_bytes(covered)
    }

    /// Number of entries in `ranges` matched (`same_file`) by at least one mapping in `layout`.
    /// Unlike `ranges_bytes`, this is unaffected by wider pre-carve `PROT_EXEC` ELF spans that
    /// `ld-musl` registers before carving `.rodata`/`.data`.
    fn matched_range_count(
        layout: &[appine_engine::DbtSource],
        ranges: &[appine_engine::DbtSource],
    ) -> usize {
        ranges
            .iter()
            .filter(|r| {
                let r_end = r.start + r.len;
                layout.iter().any(|l| {
                    Self::overlaps(r.start, r_end, l.start, l.start + l.len)
                        && Self::same_file(r, l)
                })
            })
            .count()
    }

    /// Sub-intervals of `[start, end)` not covered by any range in `ranges`.
    fn subtract_ranges(
        start: u64,
        end: u64,
        ranges: &[appine_engine::DbtSource],
    ) -> Vec<(u64, u64)> {
        if start >= end {
            return Vec::new();
        }
        let mut holes: Vec<(u64, u64)> = ranges
            .iter()
            .filter_map(|r| {
                let r_end = r.start + r.len;
                Self::overlaps(start, end, r.start, r_end)
                    .then_some((r.start.max(start), r_end.min(end)))
            })
            .collect();
        if holes.is_empty() {
            return vec![(start, end)];
        }
        holes.sort_unstable_by_key(|&(s, _)| s);
        let mut out = Vec::new();
        let mut cur = start;
        for (hs, he) in holes {
            if hs > cur {
                out.push((cur, hs));
            }
            cur = cur.max(he);
        }
        if cur < end {
            out.push((cur, end));
        }
        out
    }

    fn admit_strict(
        &self,
        existing_tag: Option<u16>,
        layout: &[appine_engine::DbtSource],
        private: &[(u64, u64)],
    ) -> Option<u16> {
        let mut ranges = self.ranges.borrow_mut();
        let mut max_end = self.ranges_max_end.borrow_mut();
        if private
            .iter()
            .any(|&(s, e)| Self::has_overlapping_range(&ranges, &max_end, s, e))
        {
            return None;
        }
        let demoted = self.demoted.borrow();
        let mut claims = self.claims.borrow_mut();
        let mut new_ranges = Vec::new();
        let mut extra_claims = Vec::new();
        let mut shares_core_cache: Option<bool> = None;
        let mut shares_core = |ranges: &[appine_engine::DbtSource]| -> bool {
            *shares_core_cache.get_or_insert_with(|| {
                Self::shares_group_core(
                    Self::shared_member_bytes(layout, ranges),
                    Self::ranges_bytes(ranges),
                    Self::matched_range_count(layout, ranges),
                    ranges.len(),
                )
            })
        };
        for s in layout {
            let s_end = s.start + s.len;
            let mut covered = false;
            let mut idx = ranges.partition_point(|r| r.start < s_end);
            while idx > 0 && max_end[idx - 1] > s.start {
                idx -= 1;
                let r = &ranges[idx];
                let r_end = r.start + r.len;
                if r_end > s.start {
                    if !Self::same_file(r, s) {
                        return None;
                    }
                    covered |= r.start <= s.start && s_end <= r_end;
                }
            }
            if covered {
                continue;
            }
            if Self::intervals_overlap(&demoted, s.start, s_end) {
                extra_claims.extend(Self::subtract_ranges(s.start, s_end, &ranges));
                continue;
            }
            if claims.iter().any(|&(t, cs, ce)| {
                existing_tag != Some(t) && Self::overlaps(s.start, s_end, cs, ce)
            }) {
                if shares_core(&ranges) {
                    extra_claims.extend(Self::subtract_ranges(s.start, s_end, &ranges));
                    continue;
                }
                return None;
            }
            if ranges.len() + new_ranges.len() >= Self::MAX_RANGES {
                if shares_core(&ranges) {
                    extra_claims.extend(Self::subtract_ranges(s.start, s_end, &ranges));
                    continue;
                }
                return None;
            }
            new_ranges.push(*s);
        }
        let tag = match existing_tag {
            Some(t) => t,
            None => {
                let Some(t) = self.space.new_tag() else {
                    // Out of tags: accept no new members; later processes start another group
                    self.closed.set(true);
                    return None;
                };
                t
            }
        };
        let grew = !new_ranges.is_empty();
        if grew {
            ranges.extend(new_ranges);
            Self::rebuild_ranges_index(&mut ranges, &mut max_end);
        }
        Self::replace_claims(
            &mut claims,
            tag,
            &ranges,
            private.iter().copied().chain(extra_claims),
        );
        if grew {
            self.space.share(&ranges);
        }
        Some(tag)
    }

    /// Strict admission for a joining member: allocates a tag only when `(layout, private)` fits
    /// without demoting any registered range.
    fn admit_new(
        &self,
        layout: &[appine_engine::DbtSource],
        private: &[(u64, u64)],
    ) -> Option<u16> {
        self.admit_strict(None, layout, private)
    }

    /// All executable mappings of member `tag`: the trusted `layout` and the private `private`
    /// ([`Mm::exec_split`]). `layout` must agree with what is registered without demoting any
    /// range; if so, registers new non-conflicting mappings, installs this member's private
    /// claims and returns true; otherwise changes nothing.
    fn admit(&self, tag: u16, layout: &[appine_engine::DbtSource], private: &[(u64, u64)]) -> bool {
        self.admit_strict(Some(tag), layout, private).is_some()
    }

    /// Checks a live member's updated `(layout, private)` against the group. Fast-paths strict
    /// admission; if bounded mappings conflict with registered `ranges` while the member still
    /// shares the group's core (`>= 50%` of group shared bytes or matched range count, and
    /// `>= 50%` of its own trusted file-backed `layout` bytes — excluding anonymous/JIT `private`
    /// reservations that can never be shared — with cumulative demoted bytes `<= 25%`), demotes
    /// only the conflicting registered ranges to per-member private translations via
    /// [`appine_engine::DbtSpace::unshare`] instead of evicting the member.
    fn admit_or_demote(
        &self,
        tag: u16,
        layout: &[appine_engine::DbtSource],
        private: &[(u64, u64)],
    ) -> AdmitOutcome {
        if self.admit(tag, layout, private) {
            return AdmitOutcome::Admitted;
        }
        let ranges = self.ranges.borrow();
        let demoted = self.demoted.borrow();
        let claims = self.claims.borrow();

        let mut kept_ranges = Vec::with_capacity(ranges.len());
        let mut removed_ranges = Vec::new();
        for &r in ranges.iter() {
            let r_end = r.start + r.len;
            let conflicts_private = private
                .iter()
                .any(|&(s, e)| Self::overlaps(r.start, r_end, s, e));
            let conflicts_layout = !conflicts_private
                && layout.iter().any(|l| {
                    Self::overlaps(r.start, r_end, l.start, l.start + l.len)
                        && !Self::same_file(&r, l)
                });
            if conflicts_private || conflicts_layout {
                removed_ranges.push(r);
            } else {
                kept_ranges.push(r);
            }
        }
        if removed_ranges.is_empty() {
            return AdmitOutcome::Rejected;
        }

        let total_group_bytes = Self::ranges_bytes(&ranges);
        let prior_demoted_bytes = Self::intervals_bytes(&demoted);
        let kept_member_bytes = Self::shared_member_bytes(layout, &kept_ranges);
        let kept_ranges_matched = Self::matched_range_count(layout, &kept_ranges);
        let member_layout_bytes = Self::ranges_bytes(layout);

        let mut next_demoted = demoted.clone();
        next_demoted.extend(removed_ranges.iter().map(|r| (r.start, r.start + r.len)));
        Self::merge_intervals(&mut next_demoted);
        let next_demoted_bytes = Self::intervals_bytes(&next_demoted);
        let total_universe = total_group_bytes.saturating_add(prior_demoted_bytes);

        if !Self::shares_group_core(
            kept_member_bytes,
            total_group_bytes,
            kept_ranges_matched,
            ranges.len(),
        ) || u128::from(kept_member_bytes) * 2 < u128::from(member_layout_bytes)
            || next_demoted.len() > Self::MAX_DEMOTED
            || u128::from(next_demoted_bytes) * 4 > u128::from(total_universe)
        {
            return AdmitOutcome::Rejected;
        }

        let mut final_ranges = kept_ranges;
        let mut tag_claims: Vec<(u64, u64)> = private.to_vec();
        for l in layout {
            if Self::ranges_cover(&final_ranges, l) {
                continue;
            }
            let l_end = l.start + l.len;
            let blocked_by_demoted = Self::intervals_overlap(&next_demoted, l.start, l_end);
            let blocked_by_claim = !blocked_by_demoted
                && claims
                    .iter()
                    .any(|&(t, cs, ce)| t != tag && Self::overlaps(l.start, l_end, cs, ce));
            if blocked_by_demoted || blocked_by_claim || final_ranges.len() >= Self::MAX_RANGES {
                tag_claims.extend(Self::subtract_ranges(l.start, l_end, &final_ranges));
            } else {
                final_ranges.push(*l);
            }
        }
        drop(claims);
        drop(demoted);
        drop(ranges);

        let outcome = match self.space.unshare(&final_ranges) {
            appine_engine::UnshareResult::Ok => AdmitOutcome::Admitted,
            appine_engine::UnshareResult::FlushPending => AdmitOutcome::AdmittedNeedsShootdown,
            appine_engine::UnshareResult::OutOfMemory => return AdmitOutcome::Rejected,
        };

        let removed_count = removed_ranges.len();
        let remaining_ranges = final_ranges.len();
        {
            let mut ranges_mut = self.ranges.borrow_mut();
            let mut max_end_mut = self.ranges_max_end.borrow_mut();
            *ranges_mut = final_ranges;
            Self::rebuild_ranges_index(&mut ranges_mut, &mut max_end_mut);
        }
        *self.demoted.borrow_mut() = next_demoted;
        let ranges = self.ranges.borrow();
        let max_end = self.ranges_max_end.borrow();
        Self::replace_claims(&mut self.claims.borrow_mut(), tag, &ranges, tag_claims);
        let mut gdisk = self.disk_sources.borrow_mut();
        let disk_before = gdisk.len();
        gdisk.retain(|ds| Self::ranges_cover_indexed(&ranges, &max_end, &ds.group_source()));
        if gdisk.len() != disk_before {
            self.disk_sources_gen
                .set(self.disk_sources_gen.get().wrapping_add(1));
            self.imm_published.set(None);
            let imm: Vec<appine_engine::DbtSource> = gdisk.iter().map(|ds| ds.dbt_source).collect();
            self.space.set_immutable_sources(&imm);
        }
        drop(gdisk);
        let mut gops = self.memops.borrow_mut();
        let before = gops.len();
        gops.retain(|m| {
            ranges
                .iter()
                .any(|r| m.pc >= r.start && m.pc - r.start < r.len)
        });
        if gops.len() != before {
            self.space.set_memops(&gops);
        }
        crate::debug::log(format_args!(
            "Tier 1: demoted {} conflicting range(s) in code group of inode {} \
             ({} members, {} ranges remain)",
            removed_count,
            self.key,
            self.members.get(),
            remaining_ranges,
        ));
        outcome
    }

    /// The mappings in `layout` that agree with what is registered (every overlapping registration
    /// is the same piece of file): the group's blocks there are valid for this address space.
    fn consistent(&self, layout: &[appine_engine::DbtSource]) -> Vec<appine_engine::DbtSource> {
        let ranges = self.ranges.borrow();
        layout
            .iter()
            .filter(|s| {
                ranges.iter().all(|r| {
                    !Self::overlaps(r.start, r.start + r.len, s.start, s.start + s.len)
                        || Self::same_file(r, s)
                })
            })
            .copied()
            .collect()
    }

    /// Whether `s` is covered by a registered range of the same file version (matching
    /// [`CodeGroup::admit`], which skips narrower subranges already covered by a wider mapping).
    fn covers(&self, s: &appine_engine::DbtSource) -> bool {
        Self::ranges_cover_indexed(&self.ranges.borrow(), &self.ranges_max_end.borrow(), s)
    }

    /// Records `live` (already verified covered by `self.ranges`) into `self.disk_sources`,
    /// skipping already-registered entries in O(1) and replacing any wider pre-carve span.
    fn record_disk_sources_covered(&self, live: &[DiskSource]) {
        let mut registered = self.disk_sources.borrow_mut();
        let mut changed = false;
        for &src in live {
            if registered.contains(&src) {
                continue;
            }
            if registered.iter().any(|old| src.strictly_covers(old)) {
                continue;
            }
            registered.retain(|old| !old.strictly_covers(&src));
            registered.insert(src);
            changed = true;
        }
        if changed {
            self.disk_sources_gen
                .set(self.disk_sources_gen.get().wrapping_add(1));
        }
    }

    /// Two overlapping trusted mappings are the same version of the same file with the same
    /// address minus file offset.
    fn same_file(r: &appine_engine::DbtSource, s: &appine_engine::DbtSource) -> bool {
        let (ri, si) = (r.id, s.id);
        (ri[0], ri[1], ri[3], ri[4]) == (si[0], si[1], si[3], si[4])
            && r.start.wrapping_sub(ri[2]) == s.start.wrapping_sub(si[2])
    }

    /// File-backed registered sources to record on `space` when the last member drops and the
    /// translation space returns to the pool (excludes [`Self::VDSO_ID`], which
    /// [`Mm::code_sources`] never emits).
    fn file_sources(&self) -> Vec<appine_engine::DbtSource> {
        self.ranges
            .borrow()
            .iter()
            .filter(|r| r.id != Self::VDSO_ID)
            .take(appine_engine::DbtSpace::SOURCES)
            .copied()
            .collect()
    }
}

/// The groups ([`CodeGroup`]) that can be joined, kept in Kernel.
pub type CodeGroups = RefCell<Vec<Weak<CodeGroup>>>;

// ---- Copy-on-write ----

/// A handle to an address space ([`Mm::into_shared`]): during copy-on-write the address spaces of
/// one fork family find each other through it.
type MmRef = Weak<RefCell<Mm>>;

/// Borrowers share the same offsets throughout this host extent.
struct Loan {
    len: u64,
    /// Owner and corresponding guest start, cleared when the owner exits.
    owner: Option<(MmRef, u64)>,
    /// Store the common single borrower inline.
    first: Option<(MmRef, u64)>,
    others: Vec<(MmRef, u64)>,
}

impl Loan {
    fn new(len: u64, owner: Option<(MmRef, u64)>, borrower: (MmRef, u64)) -> Loan {
        Loan {
            len,
            owner,
            first: Some(borrower),
            others: Vec::new(),
        }
    }

    fn lend(&mut self, borrower: (MmRef, u64)) {
        match self.first {
            None => self.first = Some(borrower),
            Some(_) => self.others.push(borrower),
        }
    }

    /// Removes borrower `mm` (where the page is at `page`); returns whether other borrowers remain.
    fn give_back(&mut self, mm: &MmRef, page: u64) -> bool {
        let it = |(m, a): &(MmRef, u64)| *a == page && m.ptr_eq(mm);
        if self.first.as_ref().is_some_and(it) {
            self.first = self.others.pop();
        } else {
            self.others.retain(|b| !it(b));
        }
        self.first.is_some()
    }

    /// Keep the borrowers that still need this loan after a failed recall.
    fn recall_borrowers(&mut self) -> Result<(), Errno> {
        let len = self.len;
        let mut result = Ok(());
        let mut keep = |(mm, addr): &(MmRef, u64)| {
            if let Some(mm) = mm.upgrade()
                && let Err(err) = mm.borrow().materialize_range(*addr, len, false)
            {
                result = Err(err);
                return true;
            }
            false
        };
        self.first = self.first.take().filter(&mut keep);
        self.others.retain(keep);
        if self.first.is_none() {
            self.first = self.others.pop();
        }
        result
    }

    /// Number of address spaces mapping this page (Linux's mapcount): the owner (if still there)
    /// and the borrowers.
    fn users(&self) -> usize {
        usize::from(self.owner.is_some()) + usize::from(self.first.is_some()) + self.others.len()
    }
}

#[derive(Default)]
struct LoanTable {
    extents: BTreeMap<usize, Loan>,
}

type Loans = Rc<RefCell<LoanTable>>;
type OwnerReturns = Vec<(MmRef, Vec<(u64, u64)>)>;

fn join_range(prev: &mut (u64, u64), next: (u64, u64)) -> bool {
    if prev.0 + prev.1 != next.0 {
        return false;
    }
    prev.1 += next.1;
    true
}

fn push_range(ranges: &mut Vec<(u64, u64)>, start: u64, len: u64) {
    let next = (start, len);
    if !ranges.last_mut().is_some_and(|prev| join_range(prev, next)) {
        ranges.push(next);
    }
}

impl LoanTable {
    fn split_at(&mut self, host: usize) {
        let Some((&s, loan)) = self.extents.range_mut(..host).next_back() else {
            return;
        };
        let offset = (host - s) as u64;
        if offset >= loan.len {
            return;
        }
        let shift = |(mm, addr): &(MmRef, u64)| (mm.clone(), addr + offset);
        let right = Loan {
            len: loan.len - offset,
            owner: loan.owner.as_ref().map(shift),
            first: loan.first.as_ref().map(shift),
            others: loan.others.iter().map(shift).collect(),
        };
        loan.len = offset;
        self.extents.insert(host, right);
    }

    /// Isolate a host interval before changing its participants. Guest records stay intact.
    fn bounds(&mut self, host: usize, len: u64) -> std::ops::Range<usize> {
        debug_assert!(host.is_multiple_of(PAGE_SIZE as usize) && len.is_multiple_of(PAGE_SIZE));
        let end = host + len as usize;
        self.split_at(host);
        self.split_at(end);
        host..end
    }

    fn insert_new(
        &mut self,
        host: usize,
        len: u64,
        owner: Option<(MmRef, u64)>,
        borrower: (MmRef, u64),
    ) {
        self.reinsert(host, Loan::new(len, owner, borrower));
    }

    fn reinsert(&mut self, host: usize, loan: Loan) {
        debug_assert!(loan.len > 0 && loan.len.is_multiple_of(PAGE_SIZE));
        debug_assert!(
            self.extents
                .range(..host + loan.len as usize)
                .next_back()
                .is_none_or(|(&s, l)| s + l.len as usize <= host)
        );
        self.extents.insert(host, loan);
    }

    fn lend_range(&mut self, host: usize, len: u64, borrower: (MmRef, u64)) {
        let range = self.bounds(host, len);
        let mut cursor = host;
        for (&s, loan) in self.extents.range_mut(range) {
            debug_assert_eq!(s, cursor, "lent extent missing from loan table");
            loan.lend((borrower.0.clone(), borrower.1 + (s - host) as u64));
            cursor = s + loan.len as usize;
        }
        debug_assert_eq!(cursor, host + len as usize);
    }

    fn take_range(&mut self, host: usize, len: u64) -> Vec<(usize, Loan)> {
        let range = self.bounds(host, len);
        drain_extents(&mut self.extents, range)
    }

    fn orphan_range(&mut self, host: usize, len: u64) {
        let range = self.bounds(host, len);
        for (_, loan) in self.extents.range_mut(range) {
            loan.owner = None;
        }
    }

    /// Undo a split when every participant's guest range continues across the boundary.
    fn join_at(&mut self, edge: usize) {
        let Some(right) = self.extents.get(&edge) else {
            return;
        };
        let Some((&start, left)) = self.extents.range(..edge).next_back() else {
            return;
        };
        let continues = |a: &[(MmRef, u64)], b: &[(MmRef, u64)]| {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|((a, g), (b, h))| a.ptr_eq(b) && *g + left.len == *h)
        };
        if start + left.len as usize == edge
            && continues(left.owner.as_slice(), right.owner.as_slice())
            && continues(left.first.as_slice(), right.first.as_slice())
            && continues(&left.others, &right.others)
        {
            let n = right.len;
            self.extents.remove(&edge);
            self.extents.get_mut(&start).unwrap().len += n;
        }
    }

    /// Rejoin both edges that the failed recall split, where the participants still agree.
    fn restore_after_recall(&mut self, remaining: impl Iterator<Item = (usize, Loan)>) {
        for (host, loan) in remaining {
            let end = host + loan.len as usize;
            self.reinsert(host, loan);
            self.join_at(host);
            self.join_at(end);
        }
    }

    fn give_back_range(
        &mut self,
        host: usize,
        len: u64,
        mm: &MmRef,
        gva: u64,
        notify: bool,
        owners: &mut OwnerReturns,
    ) {
        let range = self.bounds(host, len);
        let mut at = range.start;
        while let Some((&s, loan)) = self.extents.range_mut(at..range.end).next() {
            at = s + loan.len as usize;
            if loan.give_back(mm, gva + (s - host) as u64) {
                self.join_at(s);
                if at == range.end {
                    self.join_at(at);
                }
                continue;
            }
            let loan = self.extents.remove(&s).unwrap();
            if notify && let Some((owner, addr)) = loan.owner {
                if let Some((_, ranges)) = owners.iter_mut().find(|(o, _)| o.ptr_eq(&owner)) {
                    push_range(ranges, addr, loan.len);
                } else {
                    owners.push((owner, vec![(addr, loan.len)]));
                }
            }
        }
    }

    fn shared_stats(&self, host: usize, len: u64) -> (u64, u64) {
        let end = host + len as usize;
        let mut pages = 0;
        let mut pss = 0;
        for (&s, loan) in extent_candidates(&self.extents, host, end) {
            let users = loan.users() as u64;
            if users > 1 {
                let count =
                    end.min(s + loan.len as usize).saturating_sub(s.max(host)) as u64 / PAGE_SIZE;
                pages += count;
                pss += count * (PAGE_SIZE / users);
            }
        }
        (pages, pss)
    }
}

/// A contiguous run in the page table: the start of its VMA, the guest address, the host address
/// and the length. Adjacent extents can share one page-table update. Runs
/// never cross VMAs: the VMAs an mprotect split off, or the host memory of two adjacent mmaps, may
/// be contiguous while their permissions differ.
#[derive(Default)]
struct Runs {
    runs: Vec<(u64, u64, NonNull<u8>, u64)>,
}

impl Runs {
    fn push_range(&mut self, vma: u64, page: u64, host: NonNull<u8>, size: u64) {
        if let Some((v, g, h, len)) = self.runs.last_mut()
            && *v == vma
            && *g + *len == page
            && h.as_ptr().wrapping_add(*len as usize) == host.as_ptr()
        {
            *len += size;
            return;
        }
        self.runs.push((vma, page, host, size));
    }
}

/// A contiguous borrowed host range.
struct Borrowed {
    len: u64,
    host: NonNull<u8>,
    /// Holds that host memory, so it is not released when the owner unmaps it or is destroyed.
    region: Arc<HostRegion>,
}

/// The copy-on-write pages of an address space (guest addresses). Only in private anonymous
/// mappings.
#[derive(Default)]
struct Cow {
    /// Lent pages: their entries have no write permission.
    lent: BTreeMap<u64, u64>,
    borrowed_pages: u64,
    /// Borrowed pages: their entries point at the owner's host page, without write permission.
    borrowed: BTreeMap<u64, Borrowed>,
}

/// Guest extents can be split independently of the fork family's host extents.
trait GuestExtent: Sized {
    fn len(&self) -> u64;
    fn split(&mut self, offset: u64) -> Self;
    fn joins(&self, next: &Self) -> bool;
    fn extend(&mut self, len: u64);
}

impl GuestExtent for u64 {
    fn len(&self) -> u64 {
        *self
    }
    fn split(&mut self, offset: u64) -> Self {
        std::mem::replace(self, offset) - offset
    }
    fn joins(&self, _: &Self) -> bool {
        true
    }
    fn extend(&mut self, len: u64) {
        *self += len;
    }
}

impl GuestExtent for Borrowed {
    fn len(&self) -> u64 {
        self.len
    }
    fn split(&mut self, offset: u64) -> Self {
        Self {
            len: std::mem::replace(&mut self.len, offset) - offset,
            host: unsafe { self.host.add(offset as usize) },
            region: self.region.clone(),
        }
    }
    fn joins(&self, next: &Self) -> bool {
        Arc::ptr_eq(&self.region, &next.region)
            && self.host.as_ptr().wrapping_add(self.len as usize) == next.host.as_ptr()
    }
    fn extend(&mut self, len: u64) {
        self.len += len;
    }
}

/// Candidate extents include the predecessor, which may cross the start of the range.
fn extent_candidates<K: Ord + Copy, T>(
    map: &BTreeMap<K, T>,
    start: K,
    end: K,
) -> impl Iterator<Item = (&K, &T)> {
    map.range(..start)
        .next_back()
        .into_iter()
        .chain(map.range(start..end))
}

fn clipped<T: GuestExtent>(
    map: &BTreeMap<u64, T>,
    lo: u64,
    hi: u64,
) -> impl Iterator<Item = (u64, u64, u64, &T)> {
    extent_candidates(map, lo, hi.max(lo)).filter_map(move |(&s, e)| {
        let start = lo.max(s);
        let end = hi.min(s + e.len());
        (start < end).then(|| (start, end - start, start - s, e))
    })
}

fn insert_extent<T: GuestExtent>(map: &mut BTreeMap<u64, T>, start: u64, mut extent: T) {
    debug_assert!(extent.len() > 0 && extent.len().is_multiple_of(PAGE_SIZE));
    let end = start + extent.len();
    debug_assert!(
        map.range(..end)
            .next_back()
            .is_none_or(|(&s, e)| s + e.len() <= start)
    );
    if let Some(next) = map.get(&end)
        && extent.joins(next)
    {
        extent.extend(next.len());
        map.remove(&end);
    }
    if let Some((&s, prev)) = map.range_mut(..start).next_back()
        && s + prev.len() == start
        && prev.joins(&extent)
    {
        prev.extend(extent.len());
        return;
    }
    map.insert(start, extent);
}

fn drain_extents<K: Ord + Copy, T>(
    map: &mut BTreeMap<K, T>,
    range: std::ops::Range<K>,
) -> Vec<(K, T)> {
    let mut drained = Vec::new();
    while let Some((&s, _)) = map.range(range.clone()).next() {
        drained.push(map.remove_entry(&s).unwrap());
    }
    drained
}

fn remove_extents<T: GuestExtent>(map: &mut BTreeMap<u64, T>, lo: u64, hi: u64) -> Vec<(u64, T)> {
    if lo >= hi {
        return Vec::new();
    }
    for at in [lo, hi] {
        if let Some((&s, e)) = map.range_mut(..at).next_back()
            && at - s < e.len()
        {
            let right = e.split(at - s);
            map.insert(at, right);
        }
    }
    drain_extents(map, lo..hi)
}

impl Cow {
    fn lent_in(&self, lo: u64, hi: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        clipped(&self.lent, lo, hi).map(|(s, n, _, _)| (s, n))
    }
    fn borrowed_in(
        &self,
        lo: u64,
        hi: u64,
    ) -> impl Iterator<Item = (u64, u64, NonNull<u8>, &Arc<HostRegion>)> {
        clipped(&self.borrowed, lo, hi)
            .map(|(s, n, off, b)| (s, n, unsafe { b.host.add(off as usize) }, &b.region))
    }
    fn own_runs(&self, lo: u64, hi: u64) -> impl Iterator<Item = (u64, u64)> {
        Mm::non_cow_runs(lo, hi, self.borrowed_in(lo, hi).map(|(g, n, _, _)| (g, n)))
    }

    fn contains_lent(&self, page: u64) -> bool {
        self.has_lent_in(page, page + 1)
    }
    fn has_lent_in(&self, lo: u64, hi: u64) -> bool {
        self.lent_in(lo, hi).next().is_some()
    }
    fn has_borrowed_in(&self, lo: u64, hi: u64) -> bool {
        self.first_borrowed_in(lo, hi).is_some()
    }
    fn borrowed_at(&self, page: u64) -> Option<(NonNull<u8>, &Arc<HostRegion>)> {
        self.borrowed_in(page, page + 1)
            .next()
            .map(|(_, _, h, r)| (h, r))
    }
    fn first_borrowed_in(&self, lo: u64, hi: u64) -> Option<(u64, NonNull<u8>)> {
        self.borrowed_in(lo, hi).next().map(|(s, _, h, _)| (s, h))
    }
    fn first_cow_in(&self, lo: u64, hi: u64) -> Option<u64> {
        self.first_borrowed_in(lo, hi)
            .map(|(s, _)| s)
            .into_iter()
            .chain(self.lent_in(lo, hi).next().map(|(s, _)| s))
            .min()
    }
    fn insert_lent(&mut self, start: u64, len: u64) {
        insert_extent(&mut self.lent, start, len);
    }
    fn remove_lent(&mut self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        remove_extents(&mut self.lent, lo, hi)
    }
    fn insert_borrowed(&mut self, start: u64, b: Borrowed) {
        self.borrowed_pages += b.len / PAGE_SIZE;
        insert_extent(&mut self.borrowed, start, b);
    }
    fn remove_borrowed(&mut self, lo: u64, hi: u64) -> Vec<(u64, Borrowed)> {
        let out = remove_extents(&mut self.borrowed, lo, hi);
        for (_, b) in &out {
            self.borrowed_pages -= b.len / PAGE_SIZE;
        }
        out
    }
    fn cow_ranges(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let mut ranges: Vec<_> = self
            .lent_in(lo, hi)
            .chain(self.borrowed_in(lo, hi).map(|(s, n, _, _)| (s, n)))
            .collect();
        ranges.sort_unstable();
        ranges.dedup_by(|next, prev| join_range(prev, *next));
        ranges
    }
}

#[cfg(test)]
thread_local! {
    /// One-based countdown to a single simulated page-table allocation failure.
    static COW_MAP_FAIL: Cell<usize> = const { Cell::new(0) };
}

/// # Safety
/// The host range must satisfy the lifetime and alignment requirements of [`Mmu::map_shared`].
#[inline]
unsafe fn cow_map_shared(
    mmu: &Mmu,
    gva: u64,
    host: NonNull<u8>,
    len: u64,
    prot: u32,
) -> Result<(), MapError> {
    #[cfg(test)]
    COW_MAP_FAIL.with(check_map_failpoint)?;
    unsafe { mmu.map_shared(gva, host, len, prot) }
}

#[derive(Default)]
struct LendingPlan {
    borrowed: Vec<(u64, Borrowed)>,
    lent: Vec<(u64, u64)>,
    child_runs: Runs,
    parent_runs: Runs,
}

struct StagedLeaf<'a> {
    addr: u64,
    len: u64,
    prot: u32,
    borrowed: NonNull<u8>,
    own: NonNull<u8>,
    region: &'a HostRegion,
}

/// A range update can fail after changing earlier leaves. Within one leaf all
/// page-table allocations precede the first PTE store.
fn leaf_chunks(mut start: u64, len: u64) -> impl Iterator<Item = (u64, u64)> {
    let end = start + len;
    std::iter::from_fn(move || {
        if start == end {
            return None;
        }
        let addr = start;
        let size = (LEAF_SPAN - start % LEAF_SPAN).min(end - start);
        start += size;
        Some((addr, size))
    })
}

/// Emits maximal touched runs of an own-backed gap. Without a pagemap sample the
/// whole gap may contain data.
fn touched_runs(
    window: u64,
    mut start: u64,
    end: u64,
    bits: Option<&[bool]>,
    mut emit: impl FnMut(u64, u64),
) {
    let Some(bits) = bits else {
        if start < end {
            emit(start, end - start);
        }
        return;
    };
    while start < end {
        let first = start;
        let dirty = bits[((start - window) / PAGE_SIZE) as usize];
        start += PAGE_SIZE;
        while start < end && bits[((start - window) / PAGE_SIZE) as usize] == dirty {
            start += PAGE_SIZE;
        }
        if dirty {
            emit(first, start - first);
        }
    }
}

impl LendingPlan {
    fn map(&self, parent: &mut Mm, child: &Mm) -> Result<(), Errno> {
        for &(s, page, host, len) in &self.child_runs.runs {
            // SAFETY: borrowed holds the regions until the child takes them or drops.
            unsafe { cow_map_shared(&child.mmu, page, host, len, Mm::read_only(&parent.vmas[&s])) }
                .map_err(|_| Errno::ENOMEM)?;
        }
        let runs = &self.parent_runs.runs;
        for (i, &(s, page, host, len)) in runs.iter().enumerate() {
            let ro = Mm::read_only(&parent.vmas[&s]);
            // SAFETY: these runs contain only pages owned by the parent VMA.
            if unsafe { cow_map_shared(&parent.mmu, page, host, len, ro) }.is_err() {
                // The failed run may have changed a prefix before reaching the next leaf.
                for &(s, page, _, len) in &runs[..=i] {
                    let full = mmu_prot(parent.vmas[&s].prot);
                    if parent.mmu.protect_shared(page, len, full).is_ok() {
                        parent.arena_protect(page, len, full);
                    }
                }
                return Err(Errno::ENOMEM);
            }
            parent.arena_protect(page, len, ro);
        }
        Ok(())
    }
}

/// Copy-on-write (module docs, the kernel/cow map). Done through shared borrows: when the kernel
/// writes into guest memory it has only `&Mm`, and an owner recalling pages must also change its
/// borrowers' page tables.
impl Mm {
    /// Copies a private anonymous VMA whose backing [`HostRegion`] has an active unlocked I/O
    /// write pin (`io_write_pins > 0`) directly into the child's fresh memory instead of lending
    /// it, installing child PTEs for the copied windows so future forks observe all contents.
    fn copy_pinned_anon(&self, start: u64, child: &Mm) -> Result<(), Errno> {
        let v = &self.vmas[&start];
        let cv = &child.vmas[&start];
        let end = start + v.len;
        let small = v.len <= LEND_ALL_MAX;
        let windows = if small {
            vec![(start, end)]
        } else {
            self.touched_windows(start)
        };
        let cow = self.cow.borrow();
        for (lo, hi) in windows {
            let touched = (!small)
                .then(|| {
                    v.region
                        .touched_pages(Self::own_page(start, v, lo), (hi - lo) as usize)
                })
                .flatten();
            let copy = |g, n, host: NonNull<u8>| {
                // SAFETY: each run lies within a retained source and the child's fresh VMA.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        host.as_ptr(),
                        Self::own_page(start, cv, g).as_ptr(),
                        n as usize,
                    );
                }
            };
            let copy_own = |g, n| copy(g, n, Self::own_page(start, v, g));
            let mut at = lo;
            for (g, n, h, _) in cow.borrowed_in(lo, hi) {
                touched_runs(lo, at, g, touched.as_deref(), copy_own);
                copy(g, n, h);
                at = g + n;
            }
            touched_runs(lo, at, hi, touched.as_deref(), copy_own);
            // Ensure the child's soft page table has entries for the copied window (including
            // prot-0 entries for PROT_NONE VMAs) so future forks' `touched_windows` find them.
            let dst_lo = Self::own_page(start, cv, lo);
            // SAFETY: `[lo, hi)` belongs to `cv` and uses its own host backing.
            unsafe {
                child
                    .mmu
                    .fill_shared(lo, dst_lo, hi - lo, cv.prefill_prot())
            }
            .map_err(map_err)?;
            cv.note_present(lo, hi);
        }
        Ok(())
    }

    /// Plan lending the written pages of one private anonymous VMA. The child borrows
    /// any pages we borrowed ourselves directly from their original owner.
    fn lend(&self, start: u64, plan: &mut LendingPlan) {
        let v = &self.vmas[&start];
        let end = start + v.len;
        // Look only at the spans that may have contents (Mm::touched_windows): untouched parts of
        // large on-demand mappings have no entries, so a mapping of several TB need not be walked
        // page by page. A page the host never touched is zero, and the child can use its own.
        // Small mappings are mostly touched, so pagemap is not read for them (one pread, over 30%
        // of fork's hold time) and everything is lent
        let small = v.len <= LEND_ALL_MAX;
        let windows = if small {
            vec![(start, end)]
        } else {
            self.touched_windows(start)
        };
        let ro = Self::read_only(v);
        let cow = self.cow.borrow();
        for (lo, hi) in windows {
            let mut borrowed = cow.borrowed_in(lo, hi).peekable();
            let mut lent = cow.lent_in(lo, hi).peekable();
            let touched = (!small)
                .then(|| {
                    v.region
                        .touched_pages(Self::own_page(start, v, lo), (hi - lo) as usize)
                })
                .flatten();
            let mut emit = |gva, len, host, region: &Arc<HostRegion>, new| {
                if new {
                    plan.lent.push((gva, len));
                    if ro != 0 {
                        plan.parent_runs.push_range(start, gva, host, len);
                    }
                }
                if ro != 0 {
                    plan.child_runs.push_range(start, gva, host, len);
                }
                plan.borrowed.push((
                    gva,
                    Borrowed {
                        len,
                        host,
                        region: region.clone(),
                    },
                ));
            };
            let mut at = lo;
            while at < hi {
                if let Some((g, n, h, r)) = borrowed.next_if(|b| b.0 == at) {
                    emit(g, n, h, r, false);
                    at += n;
                } else if let Some((g, n)) = lent.next_if(|l| l.0 == at) {
                    emit(g, n, Self::own_page(start, v, g), &v.region, false);
                    at += n;
                } else {
                    let stop = borrowed
                        .peek()
                        .map_or(hi, |b| b.0)
                        .min(lent.peek().map_or(hi, |l| l.0));
                    touched_runs(lo, at, stop, touched.as_deref(), |g, n| {
                        emit(g, n, Self::own_page(start, v, g), &v.region, true)
                    });
                    at = stop;
                }
            }
        }
    }

    /// Called before writing to `page` (a write fault, the kernel writing guest memory): a borrowed
    /// page is copied into our own, and borrowers of a lent page each copy theirs first. Returns
    /// true if the entry is now writable; false if the VMA is not writable or the page is not
    /// copy-on-write.
    pub fn cow_break(&self, page: u64) -> bool {
        let page = page & !(PAGE_SIZE - 1);
        if self
            .anon_vma(page)
            .is_none_or(|(_, v)| v.prot & prot::WRITE == 0)
        {
            return false;
        }
        let (borrowed, lent) = {
            let c = self.cow.borrow();
            (c.borrowed_at(page).is_some(), c.contains_lent(page))
        };
        if borrowed {
            return self.materialize_range(page, PAGE_SIZE, true).is_ok();
        }
        lent && self.recall_range(page, page + PAGE_SIZE).is_ok()
            && self.mmu.translate(page, prot::WRITE).is_some()
    }

    /// Pages in `[start, end)` stop being copy-on-write, keeping their contents in our own host
    /// memory: lent pages are recalled first, and borrowed ones are copied (before mremap moves,
    /// discarding, or the kernel writing host memory directly).
    fn cow_settle(&self, start: u64, end: u64) -> Result<(), Errno> {
        self.recall_range(start, end)?;
        self.materialize_range(start, end - start, true)
    }

    /// `[start, end)` is about to be unmapped: lent pages are recalled first; borrowed ones are
    /// taken out of the records and returned with [`Mm::give_back`] after the caller has changed
    /// the entries and flushed the TLB (their contents are no longer wanted, so no copy).
    fn cow_unmap(&self, start: u64, end: u64) -> Result<Vec<(u64, Borrowed)>, Errno> {
        self.recall_range(start, end)?;
        Ok(self.cow.borrow_mut().remove_borrowed(start, end))
    }

    /// Returns the pages [`Mm::cow_unmap`] took.
    fn give_back(&self, pages: Vec<(u64, Borrowed)>) {
        if pages.is_empty() {
            return;
        }
        self.shootdown();
        self.return_loans(pages, true);
    }

    /// Fill only unshared anonymous runs. A single empty leaf can still become a superpage.
    fn fill_anon_non_cow(&self, s: u64, v: &Vma, lo: u64, hi: u64) -> Result<(), MapError> {
        let pages = self.cow.borrow().cow_ranges(lo, hi);
        for (from, len) in Self::non_cow_runs(lo, hi, pages) {
            let host = Self::own_page(s, v, from);
            // SAFETY: the VMA holds the whole run and every page uses its own backing.
            unsafe { self.mmu.fill_shared(from, host, len, v.prefill_prot()) }?;
            v.note_present(from, from + len);
        }
        Ok(())
    }

    /// Install each CoW entry with the old non-writable permissions before mprotect grants access.
    fn cow_entries(
        mmu: &Mmu,
        c: &Cow,
        s: u64,
        v: &Vma,
        pages: &[(u64, u64)],
        prot: u32,
    ) -> Result<(), Errno> {
        let mut runs = Runs::default();
        for &(start, len) in pages {
            let end = start + len;
            let mut at = start;
            for (g, n, h, _) in c.borrowed_in(start, end) {
                if at < g {
                    runs.push_range(s, at, Self::own_page(s, v, at), g - at);
                }
                runs.push_range(s, g, h, n);
                at = g + n;
            }
            if at < end {
                runs.push_range(s, at, Self::own_page(s, v, at), end - at);
            }
        }
        for (_, g, h, n) in runs.runs {
            // SAFETY: the VMA and borrowed records retain every host page in the run.
            unsafe { cow_map_shared(mmu, g, h, n, prot) }.map_err(map_err)?;
        }
        Ok(())
    }

    /// Then the other pages of VMA `[s, s + len)`, around copy-on-write `pages` (in order), get
    /// page-table permissions `prot`, which include write permission.
    fn write_around(
        mmu: &mut Mmu,
        s: u64,
        len: u64,
        pages: &[(u64, u64)],
        prot: u32,
    ) -> Result<(), Errno> {
        for (from, len) in Self::non_cow_runs(s, s + len, pages.iter().copied()) {
            mmu.protect(from, len, prot).map_err(map_err)?;
        }
        Ok(())
    }

    /// Yields (start, length) for the gaps between the sorted CoW pages in `[from, end)`.
    fn non_cow_runs(
        mut from: u64,
        end: u64,
        pages: impl IntoIterator<Item = (u64, u64)>,
    ) -> impl Iterator<Item = (u64, u64)> {
        pages
            .into_iter()
            .chain([(end, 0)])
            .filter_map(move |(page, len)| {
                let start = from;
                from = page + len;
                (start < page).then(|| (start, page - start))
            })
    }

    /// When the address space is destroyed: pages of private anonymous memory that are not lent go
    /// back to the host. Lent pages stay with the borrowers, which hold that host memory, and are
    /// released only when the last borrower returns them; one piece of host memory may have been
    /// split into several VMAs, so each is checked (contents never written are all zero and
    /// untouched by the host, so those need no check).
    fn discard_unlent(&self, lent: &BTreeMap<u64, u64>) {
        for (&s, v) in self
            .vmas
            .iter()
            .filter(|(_, v)| v.backing == Backing::Anonymous && v.was_written())
        {
            self.discard_unlent_in(s, v, lent);
        }
    }

    /// Returns private anonymous pages to the host around any outstanding loans.
    fn discard_unlent_in(&self, s: u64, v: &Vma, retained: &BTreeMap<u64, u64>) {
        if v.region.has_io_write_pins() {
            return;
        }
        let end = s + v.len;
        for (start, len) in
            Self::non_cow_runs(s, end, clipped(retained, s, end).map(|(g, n, _, _)| (g, n)))
        {
            // The PTE stays readable after the host page starts returning zeros.
            self.mmu.invalidate_page_watches(start..start + len);
            // SAFETY: this run is private anonymous memory with no outstanding loans.
            unsafe { discard_region_host(&v.region, Self::own_page(s, v, start), len as usize) };
        }
    }

    /// Anonymous VMA intersections, including the VMA that starts before the range.
    fn anon_parts(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Vma, u64, u64)> {
        extent_candidates(&self.vmas, start, end).filter_map(move |(&s, v)| {
            let g = s.max(start);
            let stop = (s + v.len).min(end);
            (v.backing == Backing::Anonymous && g < stop).then(|| (s, v, g, stop - g))
        })
    }

    fn recall_range(&self, start: u64, end: u64) -> Result<(), Errno> {
        let ranges: Vec<_> = self.cow.borrow().lent_in(start, end).collect();
        for (g, n) in ranges {
            let mut at = g;
            for (s, v, base, len) in self.anon_parts(g, g + n) {
                if at < base {
                    self.cow.borrow_mut().remove_lent(at, base);
                }
                at = base + len;
                let host = Self::own_page(s, v, base).as_ptr() as usize;
                self.recall_loans(base, host, len)?;
            }
            if at < g + n {
                self.cow.borrow_mut().remove_lent(at, g + n);
            }
        }
        Ok(())
    }

    fn recall_loans(&self, base: u64, host: usize, len: u64) -> Result<(), Errno> {
        // Borrowers update the same table during materialization. Detach the loans first.
        let mut taken = self.loans.borrow_mut().take_range(host, len).into_iter();
        let mut done = Vec::new();
        while let Some((h, mut loan)) = taken.next() {
            if let Err(err) = loan.recall_borrowers() {
                self.loans
                    .borrow_mut()
                    .restore_after_recall(std::iter::once((h, loan)).chain(taken));
                self.repossess(&done);
                return Err(err);
            }
            push_range(&mut done, base + (h - host) as u64, loan.len);
        }
        self.repossess(&done);
        Ok(())
    }

    /// The final leaf was copied but its remap failed. Earlier leaves still point to private RAM.
    fn rollback_materialize(&self, staged: &[StagedLeaf<'_>]) {
        let mapped = &staged[..staged.len() - 1];
        for leaf in mapped {
            // SAFETY: the loan retains the backing and this leaf's page table already exists.
            unsafe {
                self.mmu
                    .map_shared(leaf.addr, leaf.borrowed, leaf.len, leaf.prot & !prot::WRITE)
            }
            .expect("restore borrowed mapping");
        }
        if !mapped.is_empty() {
            self.shootdown();
        }
        for run in staged.chunk_by(|a, b| {
            std::ptr::eq(a.region, b.region)
                && a.own.as_ptr().wrapping_add(a.len as usize) == b.own.as_ptr()
        }) {
            if !run[0].region.has_io_write_pins() {
                let len = run.iter().map(|leaf| leaf.len as usize).sum();
                // SAFETY: this contiguous run in one private region is unreachable by guest CPUs.
                unsafe { discard_region_host(run[0].region, run[0].own, len) };
            }
        }
    }

    /// Remap at leaf boundaries so each successful step has an allocation-free inverse.
    fn materialize_range(&self, gva: u64, len: u64, notify: bool) -> Result<(), Errno> {
        let cow = self.cow.borrow();
        let mut leaves = Vec::new();
        for (base, n, host, _) in cow.borrowed_in(gva, gva + len) {
            for (s, v, g, size) in self.anon_parts(base, base + n) {
                for (at, chunk) in leaf_chunks(g, size) {
                    let own = Self::own_page(s, v, at);
                    // SAFETY: the loan and VMA retain disjoint backing for this leaf chunk.
                    let borrowed = unsafe { host.add((at - base) as usize) };
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            borrowed.as_ptr(),
                            own.as_ptr(),
                            chunk as usize,
                        )
                    };
                    let full = mmu_prot(v.prot);
                    leaves.push(StagedLeaf {
                        addr: at,
                        len: chunk,
                        prot: full,
                        borrowed,
                        own,
                        region: &v.region,
                    });
                    // Keep a provisional copy read-only while a later leaf could still fail.
                    let staged = if len == PAGE_SIZE {
                        full
                    } else {
                        full & !prot::WRITE
                    };
                    if unsafe { cow_map_shared(&self.mmu, at, own, chunk, staged) }.is_err() {
                        self.rollback_materialize(&leaves);
                        return Err(Errno::ENOMEM);
                    }
                }
            }
        }
        drop(cow);
        if leaves.is_empty() {
            return Ok(());
        }
        if len > PAGE_SIZE {
            for leaf in leaves {
                if leaf.prot & prot::WRITE != 0 {
                    self.mmu
                        .protect_shared(leaf.addr, leaf.len, leaf.prot)
                        .expect("grant write to materialized leaf");
                }
            }
        }
        let returned = self.cow.borrow_mut().remove_borrowed(gva, gva + len);
        self.shootdown();
        self.return_loans(returned, notify);
        Ok(())
    }

    fn return_loans(&self, ranges: impl IntoIterator<Item = (u64, Borrowed)>, notify: bool) {
        let mut owners = Vec::new();
        {
            let mut loans = self.loans.borrow_mut();
            for (gva, borrowed) in ranges {
                loans.give_back_range(
                    borrowed.host.as_ptr() as usize,
                    borrowed.len,
                    &self.me,
                    gva,
                    notify,
                    &mut owners,
                );
            }
        }
        for (owner, ranges) in owners {
            if let Some(owner) = owner.upgrade() {
                owner.borrow().repossess(&ranges);
            }
        }
    }

    fn repossess(&self, ranges: &[(u64, u64)]) {
        let mut runs = Runs::default();
        for &(g, n) in ranges {
            for (base, size) in self.cow.borrow_mut().remove_lent(g, g + n) {
                for (s, v, at, len) in self.anon_parts(base, base + size) {
                    runs.push_range(s, at, Self::own_page(s, v, at), len);
                }
            }
        }
        for (s, g, _, n) in runs.runs {
            let full = mmu_prot(self.vmas[&s].prot);
            // If demotion fails, a later write fault retries with the loan gone.
            // Likewise, an arena permission-upgrade failure is benign (the page stays read-only
            // and refaults safely via `ensure_arena_mirrored`).
            if self.mmu.protect_shared(g, n, full).is_ok()
                && let Some(arena) = &self.direct_arena
            {
                let _ = arena.protect(g, n, full);
            }
        }
    }

    /// Kicks only users currently running guest code (`in_guest == true`) and waits until each has
    /// left, spinning briefly before yielding. Callers must have already bumped `self.generation`
    /// with `SeqCst` so any user observed with `in_guest == false` is guaranteed to observe the
    /// bumped generation and flush its TLB on its next guest entry. Unlike [`Mm::quiesce_except`],
    /// parked threads (futex/epoll/BKL waiters) are not spuriously sticky-kicked.
    fn shootdown_users(&self, current: Option<&Arc<TaskSync>>) {
        let others = self
            .users
            .iter()
            .filter(|u| current.is_none_or(|c| !Arc::ptr_eq(u, c)));
        for u in others.clone() {
            if u.in_guest.load(Ordering::SeqCst) {
                // SAFETY: a thread unregisters from users (holding the BKL) before destroying its
                // Cpu.
                unsafe { u.kicker.kick() };
            }
        }
        // Wait for every user found in guest code, including any that entered after the first pass
        // (such a thread may spin on another thread waiting for the BKL held here, LTP shmctl05,
        // so kick it on entry to the wait loop and after yielding).
        const SHOOTDOWN_SPINS: u32 = 64;
        for u in others {
            let mut spins = 0u32;
            while u.in_guest.load(Ordering::SeqCst) {
                if spins == 0 || spins >= SHOOTDOWN_SPINS {
                    // SAFETY: as above.
                    unsafe { u.kicker.kick() };
                }
                if spins < SHOOTDOWN_SPINS {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                spins = spins.saturating_add(1);
            }
        }
    }

    /// The immediate shootdown after a page-table entry is re-pointed: bump the generation first so
    /// users flush their TLBs before re-entering guest code; kick those running guest code and wait
    /// for them to leave (the approach of [`Mm::sync`], but the caller uses that page right after).
    /// It does not hold users back: one entering guest code after the wait has passed it runs with
    /// a flushed TLB while the caller still holds the BKL, so every step the caller takes must leave
    /// the page table valid for guest code.
    fn shootdown(&self) {
        if self.users.is_empty() {
            return;
        }
        // Pairs with the user's "mark, then read the generation": either it reads the new
        // generation, or this side sees it running
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.shootdown_users(None);
    }

    /// The private anonymous VMA containing page `page`, and its start.
    fn anon_vma(&self, page: u64) -> Option<(u64, &Vma)> {
        let (&s, v) = self.vmas.range(..=page).next_back()?;
        (page < s + v.len && v.backing == Backing::Anonymous).then_some((s, v))
    }

    /// The host page of page `page` in its own VMA.
    fn own_page(s: u64, v: &Vma, page: u64) -> NonNull<u8> {
        // SAFETY: page is inside this VMA, so the offset stays within the host mapping
        unsafe { v.host.add((page - s) as usize) }
    }

    /// The page-table permission of a copy-on-write page: no write permission.
    fn read_only(v: &Vma) -> u32 {
        mmu_prot(v.prot) & !prot::WRITE
    }
}

// ---- Introspection ----

/// One line of `/proc/<pid>/maps`.
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    pub shared: bool,
    pub mergeable: bool,
    pub name: Option<Rc<[u8]>>,
    /// File mappings: the file offset of the start and the file's inode.
    pub file: Option<(u64, u64)>,
    /// Locked by mlock.
    pub locked: bool,
    /// Write permission can be granted (smaps `mw`).
    pub may_write: bool,
    /// Execute permission can be granted (smaps `me`).
    pub may_exec: bool,
    /// `MADV_DONTDUMP` (smaps `dd`).
    pub dontdump: bool,
    /// `MADV_WIPEONFORK` (smaps `wf`).
    pub wipeonfork: bool,
    /// `MADV_DONTFORK` (smaps `dc`).
    pub dontfork: bool,
    /// May expand downwards (smaps `gd`).
    pub growsdown: bool,
    /// Protected by mseal (smaps `sl`).
    pub sealed: bool,
    /// Discardable anonymous memory (smaps `dp`).
    pub droppable: bool,
    /// Carries a commit charge (smaps `ac`).
    pub accounted: bool,
    /// Excluded from commit accounting (smaps `nr`).
    pub noreserve: bool,
}

/// One sample of resident memory ([`Mm::rss_plan`]).
/// A shared mapping of anonymous memory (shared anonymous, SysV shm, memfd, a deleted file):
/// Linux's shmem, as core dumps' `ANON_SHARED` and status's RssShmem count it.
fn shmem_like(v: &Vma) -> bool {
    v.backing == Backing::Shared
        && (v.file_id.is_none()
            || v.shm.is_some()
            || v.name
                .as_deref()
                .is_some_and(|n| n.starts_with(b"/memfd:") || n.ends_with(b" (deleted)")))
}

/// Contiguous owner host pages in guest page order, for per-Mm swap accounting.
fn borrowed_host_runs(cow: &Cow) -> impl Iterator<Item = (*const u8, usize)> + '_ {
    cow.borrowed
        .values()
        .map(|b| (b.host.as_ptr().cast_const(), b.len as usize))
}

fn nonresident_pages(host: *const u8, len: usize) -> u64 {
    (len as u64 / PAGE_SIZE).saturating_sub(appine_hal::resident_pages(host, len) as u64)
}

/// The resident memory of several address spaces together (a child cgroup's `memory.current`):
/// memory they share counts once, as Linux charges a page to one cgroup. Shared anonymous memory,
/// SysV shm, read-only private file mappings and pages lent for copy-on-write are the same host
/// pages in every address space using them, so the spans' union measures each once; file
/// mappings measured from the page cache count once per piece of file (device, inode, offset,
/// length), so overlapping but different pieces of one file count separately.
#[derive(Default)]
pub struct Usage {
    fixed: u64,
    spans: Vec<(usize, usize)>,
    counted: std::collections::HashSet<FilePiece>,
}

impl Usage {
    /// Adds address space `mm`; one used by several processes is to be added once.
    pub fn add(&mut self, mm: &Mm) {
        let plan = mm.plan(Some(&mut self.counted));
        self.fixed += plan.fixed;
        self.spans.extend(plan.spans);
    }

    /// Resident 4K pages of everything added.
    pub fn pages(mut self) -> u64 {
        self.spans.sort_unstable();
        // The union of the host ranges: overlapping ones merge, contiguous ones are merged by
        // the measurement
        let mut union: Vec<(usize, usize)> = Vec::with_capacity(self.spans.len());
        for (start, len) in self.spans {
            match union.last_mut() {
                Some((s, l)) if start < *s + *l => *l = (*l).max(start + len - *s),
                _ => union.push((start, len)),
            }
        }
        RssPlan {
            fixed: self.fixed,
            spans: union,
        }
        .measure()
    }
}

/// A piece of a file mapping as [`FileResidency`] caches it: device, inode, file offset, length.
type FilePiece = (u64, u64, u64, u64);

struct RssPlan {
    /// 4K pages known without mincore: borrowed pages and cached file mappings.
    fixed: u64,
    /// Host ranges to mincore, sorted by start.
    spans: Vec<(usize, usize)>,
}

/// Merges host-contiguous `(start, len)` spans in a sorted slice and sums `measure(start, len)`.
fn sum_merged_spans(
    spans: &[(usize, usize)],
    mut measure: impl FnMut(usize, usize) -> Option<u64>,
) -> Option<u64> {
    let mut total = 0u64;
    let mut rest = spans;
    while let Some(&(start, mut len)) = rest.first() {
        let n = rest[1..]
            .iter()
            .take_while(|&&(s, l)| {
                let next = s == start + len;
                len += if next { l } else { 0 };
                next
            })
            .count();
        total += measure(start, len)?;
        rest = &rest[1 + n..];
    }
    Some(total)
}

impl RssPlan {
    /// When the spans to measure total at most this many pages they are not measured but counted as
    /// fully resident ([`RssPlan::estimate`]).
    const SMALL: usize = 256;

    fn new(fixed: u64) -> Self {
        Self {
            fixed,
            spans: Vec::new(),
        }
    }

    /// Estimate used for the peak resident page count: when the spans to mincore total at most 1
    /// MB, count them as fully resident, overcounting by at most 1 MB. A short-lived process like
    /// `/bin/true` would measure 8 spans totalling 45 pages at exit and find 12, yet take 4 mincore
    /// calls while holding the BKL (and wait for the host mmap_lock). Processes that allocated a
    /// lot of memory are measured as usual.
    fn estimate(&self) -> u64 {
        let pages: usize = self.spans.iter().map(|&(_, len)| len.div_ceil(4096)).sum();
        if pages <= Self::SMALL {
            self.fixed + pages as u64
        } else {
            self.measure()
        }
    }

    fn sort_and_measure(&mut self) -> u64 {
        self.spans.sort_unstable();
        self.measure()
    }

    /// Resident 4K pages. Spans that are contiguous on the host are merged into one mincore.
    fn measure(&self) -> u64 {
        self.fixed
            + sum_merged_spans(&self.spans, |start, len| {
                Some(appine_hal::resident_pages(start as *const u8, len) as u64)
            })
            .unwrap()
    }
}

/// Cache of the resident page counts of file mappings ([`Mm::resident_pages`] and
/// [`Mm::resident_split`]), keyed by (device, inode, file offset, length).
struct FileResidency;

struct FileResidencySession<'a> {
    map: &'a mut HashMap<FilePiece, (u64, std::time::Instant)>,
    now: std::time::Instant,
}

impl FileResidencySession<'_> {
    fn get(&mut self, key: FilePiece, measure: impl FnOnce() -> u64) -> u64 {
        if let Some(&(n, at)) = self.map.get(&key)
            && self.now.duration_since(at) < FileResidency::TTL
        {
            return n;
        }
        if self.map.len() >= FileResidency::MAX {
            self.map.clear();
        }
        let n = measure();
        self.map.insert(key, (n, self.now));
        n
    }
}

impl FileResidency {
    /// How long a cached result is used: a file's pages in the page cache change slowly.
    const TTL: std::time::Duration = std::time::Duration::from_secs(1);
    /// The most spans cached; the cache is cleared when it is full.
    const MAX: usize = 4096;

    fn with<R>(now: std::time::Instant, f: impl FnOnce(&mut FileResidencySession<'_>) -> R) -> R {
        type Map = HashMap<FilePiece, (u64, std::time::Instant)>;
        static CACHE: Mutex<Option<Map>> = Mutex::new(None);
        let mut cache = CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let map = cache.get_or_insert_with(HashMap::new);
        let mut session = FileResidencySession { map, now };
        f(&mut session)
    }
}

/// One mapping in a core dump ([`Mm::dump_regions`]).
pub struct DumpRegion {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    /// Bytes from the start written to the core file.
    pub size: u64,
    /// Pages not resident in host memory were never touched (anonymous, shared memory) and are
    /// written as holes; untouched pages of private file mappings are file contents and must be
    /// read.
    pub sparse: bool,
    /// Include this page only if its contents start with the ELF magic.
    pub check_elf: bool,
    /// File mappings: the file offset of the start and the path (`NT_FILE`).
    pub file: Option<(u64, Rc<[u8]>)>,
}

/// Bits of `/proc/<pid>/coredump_filter` (Linux's `MMF_DUMP_*`); the default is
/// [`dump_filter::DEFAULT`].
pub mod dump_filter {
    pub const ANON_PRIVATE: u32 = 1;
    pub const ANON_SHARED: u32 = 2;
    pub const MAPPED_PRIVATE: u32 = 4;
    pub const MAPPED_SHARED: u32 = 8;
    pub const ELF_HEADERS: u32 = 16;
    /// Private and shared anonymous mappings, ELF headers, private huge pages.
    pub const DEFAULT: u32 = 0x33;
}

// ---- Host backing ----

/// The "host address" of a reserved ([`HostRegion::reserved`]) VMA: guest offsets are counted from
/// here only for arithmetic (splitting VMAs), never for access. Bit 55 is set, so it falls in the
/// host kernel's half (arm64 TBI ignores only the top 8 bits), and an access by mistake is a host
/// segmentation fault that cannot reach other memory.
const RESERVED_HOST: usize = 0x00f0_0000_0000_0000;

/// One reusable MAP_PRIVATE view of a particular offset and length in a pinned file.
struct ForkFileView {
    offset: u64,
    len: u64,
    idle: Mutex<Option<Arc<HostRegion>>>,
}

/// A piece of host memory held by an [`Mm`]. Shared through `Arc`: the host mappings of read-only
/// file mappings are shared by all address spaces ([`FileMaps`]), and execve also gets them while
/// building a new address space without the BKL.
struct HostRegion {
    return_to: Option<std::sync::Weak<ForkFileView>>,
    base: NonNull<u8>,
    len: usize,
    /// Private anonymous memory ([`Mm::new_anonymous`], [`spare`]) and whether it is
    /// commit-accounted: kept for reuse when returned ([`recycled`]).
    anonymous: Option<bool>,
    /// Sub-range `[used_start, used_end)` (byte offsets from `base`) of a private anonymous region
    /// that was exposed to any VMA. Oversized reservations (stacks, heaps) start empty (`len..0`)
    /// and widen monotonically on mapping or in-place growth so [`recycled::put`] discards only
    /// what could have been touched.
    used_start: AtomicUsize,
    used_end: AtomicUsize,
    /// Number of in-flight unlocked regular-file reads currently writing into this region via
    /// [`PinnedIo`]. While non-zero, [`Mm::fork`] copies instead of lending or sharing this region.
    io_write_pins: AtomicU32,
    /// Whether a Direct-Arena `memfd`-backed `PrivateFile` region has observed an actual write
    /// (guest store, kernel write, write-populate, or copied private pages across `unshare`).
    /// Starts `false` on fresh `Mm::map` so `Mm::fork` distinguishes CoW-modified private file
    /// mappings from untouched writable ones, matching Linux's `anon_vma_fork`.
    memfd_written: AtomicBool,
    /// No host memory ([`HostRegion::reserved`]).
    reserved: bool,
    /// Host memory the kernel layer does not own and only reads: the host's vvar page
    /// ([`Mm::map_vvar`]). Never unmapped or reused, and not counted as anyone's memory.
    foreign: bool,
    gpu: Option<Arc<dyn crate::gpu::Mapping>>,
    /// Backing fd + offset for Direct Arena mirroring (`memfd` or shared fd); `None` for plain
    /// soft-MMU anonymous/file/reserved/foreign/gpu regions.
    arena_backing: Option<ArenaBacking>,
}

impl HostRegion {
    fn has_io_write_pins(&self) -> bool {
        self.io_write_pins.load(Ordering::Acquire) != 0
    }

    #[inline]
    fn is_memfd(&self) -> bool {
        self.arena_backing.as_ref().is_some_and(|b| b.is_memfd)
    }

    #[inline]
    fn is_slab_memfd(&self) -> bool {
        self.arena_backing
            .as_ref()
            .is_some_and(|b| b.is_memfd && b.slab.is_some())
    }

    #[inline]
    fn is_memfd_written(&self) -> bool {
        self.memfd_written.load(Ordering::Acquire)
    }

    #[inline]
    fn mark_memfd_written(&self) -> bool {
        self.memfd_written.swap(true, Ordering::AcqRel)
    }

    fn memfd_backing_at(&self, host: NonNull<u8>) -> Option<(std::os::fd::RawFd, u64)> {
        use std::os::fd::AsRawFd;
        let backing = self.arena_backing.as_ref().filter(|b| b.is_memfd)?;
        let delta = (host.as_ptr() as usize).checked_sub(self.base.as_ptr() as usize)? as u64;
        Some((
            backing.fd.as_raw_fd(),
            backing.base_offset.checked_add(delta)?,
        ))
    }

    /// Returns per-4 KiB-page touched status for `[host, host + len)`, using `SEEK_DATA`/`SEEK_HOLE`
    /// for `memfd` regions (zRAM-safe and Direct-Arena-visible) and `/proc/self/pagemap` otherwise.
    fn touched_pages(&self, host: NonNull<u8>, len: usize) -> Option<Vec<bool>> {
        if let Some((fd, off)) = self.memfd_backing_at(host) {
            appine_hal::memfd_touched_pages(fd, off, len)
        } else if self.is_memfd() {
            None
        } else {
            appine_hal::touched_pages(host.as_ptr(), len)
        }
    }

    fn anonymous(base: NonNull<u8>, len: usize, reserve: bool, full: bool) -> Arc<HostRegion> {
        let (used_start, used_end) = if full { (0, len) } else { (len, 0) };
        Arc::new(HostRegion {
            return_to: None,
            base,
            len,
            anonymous: Some(reserve),
            used_start: AtomicUsize::new(used_start),
            used_end: AtomicUsize::new(used_end),
            io_write_pins: AtomicU32::new(0),
            memfd_written: AtomicBool::new(false),
            reserved: false,
            foreign: false,
            gpu: None,
            arena_backing: None,
        })
    }

    fn memfd_alloc(alloc: MemfdAlloc, len: usize, full: bool) -> Arc<HostRegion> {
        let (used_start, used_end) = if full { (0, len) } else { (len, 0) };
        let (base, fd, base_offset, slab) = match alloc {
            MemfdAlloc::Slab(lease) => {
                let base = lease.base();
                let fd = lease.fd();
                let off = lease.offset();
                (base, fd, off, Some(lease))
            }
            MemfdAlloc::Dedicated { fd, base } => (base, fd, 0, None),
        };
        Arc::new(HostRegion {
            return_to: None,
            base,
            len,
            anonymous: None,
            used_start: AtomicUsize::new(used_start),
            used_end: AtomicUsize::new(used_end),
            io_write_pins: AtomicU32::new(0),
            memfd_written: AtomicBool::new(false),
            reserved: false,
            foreign: false,
            gpu: None,
            arena_backing: Some(ArenaBacking {
                fd,
                base_offset,
                shared: true,
                is_memfd: true,
                slab,
            }),
        })
    }

    fn file(base: NonNull<u8>, len: usize) -> Arc<HostRegion> {
        Arc::new(HostRegion {
            return_to: None,
            base,
            len,
            anonymous: None,
            used_start: AtomicUsize::new(0),
            used_end: AtomicUsize::new(0),
            io_write_pins: AtomicU32::new(0),
            memfd_written: AtomicBool::new(false),
            reserved: false,
            foreign: false,
            gpu: None,
            arena_backing: None,
        })
    }

    /// A private anonymous mapping that has been `PROT_NONE` and empty since it was created takes
    /// neither host memory nor host address space. All guest processes live in one host process,
    /// and on devices whose host user address space is only 39 bits (512 GB; every 4K-page GKI
    /// kernel) each Chromium process reserves tens of GB (PartitionAlloc's pools) and a renderer 1
    /// TB more (V8's sandbox), which together do not fit. Such a VMA has no entries, so the guest
    /// cannot reach it; it gets its own host memory only when it becomes accessible (mprotect) or
    /// the kernel writes into it (ptrace) ([`Mm::back_reserved`]).
    fn reserved() -> Arc<HostRegion> {
        Arc::new(HostRegion {
            return_to: None,
            base: NonNull::new(RESERVED_HOST as *mut u8).unwrap(),
            len: 0,
            anonymous: None,
            used_start: AtomicUsize::new(0),
            used_end: AtomicUsize::new(0),
            io_write_pins: AtomicU32::new(0),
            memfd_written: AtomicBool::new(false),
            reserved: true,
            foreign: false,
            gpu: None,
            arena_backing: None,
        })
    }

    /// Records that `[host, host + len)` inside this region may be accessed.
    fn note_used(&self, host: NonNull<u8>, len: usize) {
        if (self.anonymous.is_none() && !self.is_memfd()) || len == 0 {
            return;
        }
        let start = (host.as_ptr() as usize)
            .checked_sub(self.base.as_ptr() as usize)
            .expect("host pointer before region base");
        let end = start.checked_add(len).expect("host slice overflow");
        debug_assert!(end <= self.len);
        self.used_start.fetch_min(start, Ordering::Relaxed);
        self.used_end
            .fetch_max(end.min(self.len), Ordering::Relaxed);
    }

    /// Returns the tracked `[start, end)` byte offsets inside this region, or `(0, 0)` when
    /// nothing was exposed.
    fn used_range(&mut self) -> (usize, usize) {
        let start = *self.used_start.get_mut();
        let end = *self.used_end.get_mut();
        if start < end { (start, end) } else { (0, 0) }
    }
}

// SAFETY: it is only a host address range, used only when it is released (Drop)
unsafe impl Send for HostRegion {}
unsafe impl Sync for HostRegion {}

impl Drop for HostRegion {
    fn drop(&mut self) {
        if self.reserved || self.foreign || self.gpu.is_some() {
            return;
        }
        if let Some(slab) = self.arena_backing.as_mut().and_then(|b| b.slab.take()) {
            let (used_start, used_end) = self.used_range();
            let slab_len = slab.len();
            let mut slab = Some(slab);
            if with_deferred(|u| {
                u.memfd_slabs
                    .push((slab.take().unwrap(), used_start, used_end));
            }) {
                UNMAPPING.fetch_add(slab_len, Ordering::Relaxed);
            } else if let Some(slab) = slab {
                direct_arena::release_memfd_slab(slab, used_start, used_end);
            }
            return;
        }
        let (base, len, anonymous) = (self.base, self.len, self.anonymous);
        if let Some(reserve) = anonymous {
            let (used_start, used_end) = self.used_range();
            if with_deferred(|u| u.anonymous.push((base, len, reserve, used_start, used_end))) {
                UNMAPPING.fetch_add(len, Ordering::Relaxed);
            } else {
                // SAFETY: this private anonymous host memory belongs to this HostRegion and is no
                // longer used by anyone
                unsafe { recycled::put(base, len, reserve, used_start, used_end) }
            }
            return;
        }
        if let Some(slot) = self.return_to.take().and_then(|s| s.upgrade()) {
            if with_deferred(|u| u.file_views.push((base, len, slot.clone()))) {
                UNMAPPING.fetch_add(len, Ordering::Relaxed);
                return;
            }
            if return_fork_file_view(base, len, &slot) {
                return;
            }
        }
        if with_deferred(|u| u.regions.push((base, len))) {
            UNMAPPING.fetch_add(len, Ordering::Relaxed);
        } else {
            // SAFETY: this host memory belongs to this HostRegion and is no longer used by anyone
            unsafe { appine_hal::unmap(base, len) }
        }
    }
}

/// Host memory that can be mapped into several address spaces (a System V shared memory segment).
#[derive(Clone)]
pub(crate) struct SharedMemory {
    region: Arc<HostRegion>,
}

impl SharedMemory {
    /// Creates zeroed memory, its length rounded up to a page.
    #[cfg(test)]
    pub fn new(len: u64) -> Result<SharedMemory, Errno> {
        Self::new_with_arena(len, false)
    }

    /// Creates zeroed memory, using `memfd` backing when `direct_arena` is enabled on a 4 KiB-page
    /// host so attached processes can mirror the segment into their Direct Arena.
    pub fn new_with_arena(len: u64, direct_arena: bool) -> Result<SharedMemory, Errno> {
        let len = page_up(len).ok_or(Errno::ENOMEM)?;
        let (region, _) = if direct_arena
            && direct_arena::host_page_eligible()
            && let Ok(host_len) = usize::try_from(len)
            && let Ok(alloc) = direct_arena::alloc_memfd_region_pooled(host_len)
        {
            let base = alloc.base();
            (HostRegion::memfd_alloc(alloc, host_len, true), base)
        } else {
            Mm::new_anonymous(len, true)?
        };
        Ok(SharedMemory { region })
    }

    /// Length (a multiple of the page size).
    pub fn len(&self) -> u64 {
        self.region.len as u64
    }
}

/// Host mappings of read-only private file mappings (the code segments of programs and libraries),
/// shared by all address spaces in the kernel: mapping the same piece of the same version
/// ([`content::version`]) of a file again reuses one directly, with its host page tables intact,
/// so there is no re-mapping or page fault, and no teardown at exit (once each for the program's
/// and the dynamic linker's code segments every time the shell spawns a process). VMAs using one
/// are marked `cow`, like parent and child sharing host memory after fork, and copy their own
/// before writing. On the host it is a read-only mapping, so a place that forgets to copy fails
/// outright instead of silently changing someone else's code.
#[derive(Clone, Default)]
pub(crate) struct FileMaps(Arc<Mutex<Vec<FileMap>>>);

impl FileMaps {
    /// The most pieces kept. They take only host address space; the pages are in the page cache
    /// and can be reclaimed when host memory is short.
    const MAX: usize = 128;

    fn get(&self, key: &[u64; 6]) -> Option<(Arc<HostRegion>, NonNull<u8>)> {
        let mut maps = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = maps.iter().map(|m| m.used).max().unwrap_or(0) + 1;
        let m = maps.iter_mut().find(|m| m.key == *key)?;
        m.used = next;
        Some((m.region.clone(), m.host))
    }

    fn insert(&self, key: [u64; 6], region: Arc<HostRegion>, host: NonNull<u8>) {
        let mut maps = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let used = maps.iter().map(|m| m.used).max().unwrap_or(0) + 1;
        if maps.len() >= Self::MAX
            && let Some(old) = (0..maps.len()).min_by_key(|&i| maps[i].used)
        {
            maps.swap_remove(old);
        }
        maps.push(FileMap {
            key,
            region,
            host,
            used,
        });
    }

    /// Drops everything (when host memory is short). Mappings still in use are held by the VMAs
    /// using them and are unaffected.
    pub fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

struct FileMap {
    /// (device, inode, file offset, length, ctime, size).
    key: [u64; 6],
    region: Arc<HostRegion>,
    host: NonNull<u8>,
    /// Sequence number of the most recent use; when full, the least recently used is dropped.
    used: u64,
}

// SAFETY: host points into host memory that region holds
unsafe impl Send for FileMap {}

/// The version of a host file's contents ([`content::version`]), None when there is no trusted
/// version.
pub(crate) fn content_version(st: &libc::stat, dev: u64, ino: u64) -> Option<(u64, u64)> {
    content::version(st, dev, ino)
}

#[cfg(test)]
pub(crate) use content::has_writably_shared;
pub(crate) use content::try_enter_fast_unlink;

/// Drops any `WRITABLY_SHARED` tracking for a host object that has just been unlinked.
///
/// Once the host object's link count reaches zero, [`content::version`] rejects it unconditionally
/// via `st_nlink == 0`, so forgetting `(dev, ino)` here never re-trusts open descriptors or active
/// mappings of the deleted file while allowing a later file that reuses `(dev, ino)` to share
/// through [`FileMaps`] and [`CodeGroup`].
pub(crate) fn forget_writably_shared(dev: u64, ino: u64) {
    content::forget(dev, ino);
}

/// Telling whether two file mappings have the same contents ([`Mm::code_sources`]).
mod content {
    use std::collections::HashSet;
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// Linked host files `(device, inode)` that have had a writable shared mapping: contents
    /// written through a shared mapping do not necessarily change ctime (a page that stays dirty
    /// no longer goes through `page_mkwrite`), so ctime is no longer trusted for such files until
    /// their host object is unlinked ([`forget`]).
    static WRITABLY_SHARED: Mutex<Option<HashSet<(u64, u64)>>> = Mutex::new(None);

    // TRACKED counts registered inodes and in-progress registrations. Each side increments
    // its own counter before checking the other with SeqCst ordering, so registration waits
    // for an active unpinned unlink or the unlink sees TRACKED and drops its guard.
    static TRACKED: AtomicUsize = AtomicUsize::new(0);
    static FAST_UNLINKS: AtomicUsize = AtomicUsize::new(0);

    pub(crate) struct FastUnlinkGuard;

    impl Drop for FastUnlinkGuard {
        fn drop(&mut self) {
            FAST_UNLINKS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub(crate) fn try_enter_fast_unlink() -> Option<FastUnlinkGuard> {
        if TRACKED.load(Ordering::Acquire) != 0 {
            return None;
        }
        FAST_UNLINKS.fetch_add(1, Ordering::SeqCst);
        let guard = FastUnlinkGuard;
        if TRACKED.load(Ordering::SeqCst) != 0 {
            return None;
        }
        Some(guard)
    }

    #[cfg(test)]
    pub(crate) fn has_writably_shared() -> bool {
        TRACKED.load(Ordering::SeqCst) != 0
    }

    fn lock() -> MutexGuard<'static, Option<HashSet<(u64, u64)>>> {
        WRITABLY_SHARED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// File (`dev`, `ino`) got a writable shared mapping.
    ///
    /// Re-checks `fstat(fd)` under the lock so a concurrent object unlink (`unlink_at` followed by
    /// [`forget`]) cannot leave a stale `(dev, ino)` behind once `st_nlink == 0`.
    pub(super) fn writably_shared(fd: RawFd, dev: u64, ino: u64) {
        let mut set = lock();
        struct Registration;
        impl Drop for Registration {
            fn drop(&mut self) {
                TRACKED.fetch_sub(1, Ordering::SeqCst);
            }
        }

        TRACKED.fetch_add(1, Ordering::SeqCst);
        let registration = Registration;
        let mut spins = 0;
        while FAST_UNLINKS.load(Ordering::SeqCst) != 0 {
            if spins < 64 {
                spins += 1;
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        if appine_hal::fstat(fd).is_ok_and(|st| st.st_nlink > 0)
            && set.get_or_insert_with(HashSet::new).insert((dev, ino))
        {
            // The new entry owns the count until forget removes it.
            std::mem::forget(registration);
        }
    }

    /// Removes (`dev`, `ino`) after its host object has been unlinked.
    pub(super) fn forget(dev: u64, ino: u64) {
        if TRACKED.load(Ordering::Acquire) != 0
            && lock().as_mut().is_some_and(|s| s.remove(&(dev, ino)))
        {
            TRACKED.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    pub(super) fn contains(dev: u64, ino: u64) -> bool {
        lock().as_ref().is_some_and(|s| s.contains(&(dev, ino)))
    }

    pub(super) fn disk_version(st: &libc::stat, dev: u64, ino: u64) -> Option<(u64, u64, u64)> {
        if st.st_nlink == 0
            || (TRACKED.load(Ordering::Acquire) != 0
                && lock().as_ref().is_some_and(|s| s.contains(&(dev, ino))))
        {
            return None;
        }
        let ns = |sec, nsec| (i128::from(sec) * 1_000_000_000 + i128::from(nsec)) as u64;
        Some((
            ns(st.st_ctime, st.st_ctime_nsec),
            ns(st.st_mtime, st.st_mtime_nsec),
            st.st_size as u64,
        ))
    }

    pub(super) fn outside_racy_window((ctime, _, size): (u64, u64, u64)) -> Option<(u64, u64)> {
        const RACY_NS: u128 = 2_000_000_000;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos();
        (u128::from(ctime) + RACY_NS <= now).then_some((ctime, size))
    }

    /// The version of a host file's contents: ctime (nanoseconds) and size. Every change to the
    /// contents (write, truncate, fallocate…) sets ctime to the current time on the host, and
    /// utimensat cannot set it back, so two equal versions mean no change in between. Host
    /// timestamps come from a coarse clock, and when ctime is too close to now a change right
    /// after may get the same ctime, so no version is given then; nor for unlinked host files
    /// (`st_nlink == 0`, including memfds and deleted objects) or files that have had a writable
    /// shared mapping.
    #[allow(clippy::unnecessary_cast)]
    pub(super) fn version(st: &libc::stat, dev: u64, ino: u64) -> Option<(u64, u64)> {
        disk_version(st, dev, ino).and_then(outside_racy_window)
    }
}

/// What [`Mm::carve`] carves: each VMA's start → its piece of host memory and its host address.
type Carved = BTreeMap<u64, (Arc<HostRegion>, NonNull<u8>)>;

/// Several pieces of the anonymous host memory fork needs (the address space reserved for the heap
/// and the stack, the pieces small mappings are carved from) are mapped in advance, and fork takes
/// them directly while holding the BKL. A program forking repeatedly always wants the same few
/// lengths, and a used piece is replaced after the BKL is released ([`refill`](spare::refill)):
/// host mmap used to take 40% of fork's hold time, and four processes spawning at once had less
/// total throughput than one.
pub(crate) mod spare {
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::HostRegion;
    use crate::errno::Errno;

    /// The most pieces kept per length.
    const PER_LEN: usize = 2;
    /// The most lengths remembered.
    const LENS: usize = 8;

    struct Spares {
        /// (length, start): `MAP_NORESERVE` anonymous host memory, never touched.
        maps: Vec<(usize, usize)>,
        /// Lengths to replace, most recently used last.
        wanted: Vec<usize>,
    }

    static SPARES: Mutex<Spares> = Mutex::new(Spares {
        maps: Vec::new(),
        wanted: Vec::new(),
    });

    /// Set under `SPARES` whenever `anonymous_with` consumes a piece or adds a wanted length, and
    /// cleared under `SPARES` once `refill` sees every wanted length filled. Lets `Bkl::drop`
    /// skip taking `SPARES` on the common path.
    static NEED_REFILL: AtomicBool = AtomicBool::new(false);

    /// `len` bytes of zeroed anonymous host memory, not commit-accounted (`MAP_NORESERVE`): a piece
    /// mapped in advance if there is one, otherwise mapped on the spot.
    pub(super) fn anonymous(len: u64) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        anonymous_with(len, true)
    }

    /// Like [`anonymous`], starting with an empty used range for oversized stack/heap reservations.
    pub(super) fn anonymous_reserved(len: u64) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        anonymous_with(len, false)
    }

    fn anonymous_with(len: u64, full: bool) -> Result<(Arc<HostRegion>, NonNull<u8>), Errno> {
        let host_len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
        let mut evicted = Vec::new();
        let found = {
            let mut s = SPARES.lock().unwrap_or_else(PoisonError::into_inner);
            s.wanted.retain(|&l| l != host_len);
            s.wanted.push(host_len);
            if s.wanted.len() > LENS {
                let old = s.wanted.remove(0);
                // Collect pieces for the evicted length so unmapping happens outside SPARES/BKL.
                s.maps.retain(|&(l, base)| {
                    if l == old {
                        evicted.push((NonNull::new(base as *mut u8).unwrap(), l));
                    }
                    l != old
                });
            }
            let found = s
                .maps
                .iter()
                .position(|&(l, _)| l == host_len)
                .map(|i| s.maps.swap_remove(i).1);
            NEED_REFILL.store(true, Ordering::Release);
            found
        };
        for (base, l) in evicted {
            if super::with_deferred(|u| u.regions.push((base, l))) {
                super::UNMAPPING.fetch_add(l, Ordering::Relaxed);
            } else {
                // SAFETY: host memory mapped in advance and never used
                unsafe { appine_hal::unmap(base, l) };
            }
        }
        let base = match found
            .and_then(|b| NonNull::new(b as *mut u8))
            .or_else(|| super::recycled::take(host_len, false))
        {
            Some(base) => base,
            None => appine_hal::map_anonymous(host_len, false).map_err(|_| Errno::ENOMEM)?,
        };
        Ok((HostRegion::anonymous(base, host_len, false, full), base))
    }

    /// Replaces the pieces used. Called after the BKL is released.
    pub(crate) fn refill() {
        if !NEED_REFILL.load(Ordering::Acquire) {
            return;
        }
        loop {
            let need = {
                let s = SPARES.lock().unwrap_or_else(PoisonError::into_inner);
                let need = s
                    .wanted
                    .iter()
                    .copied()
                    .find(|&l| s.maps.iter().filter(|m| m.0 == l).count() < PER_LEN);
                if need.is_none() {
                    NEED_REFILL.store(false, Ordering::Release);
                }
                need
            };
            let Some(len) = need else {
                return;
            };
            let Ok(base) = appine_hal::map_anonymous(len, false) else {
                return;
            };
            let mut s = SPARES.lock().unwrap_or_else(PoisonError::into_inner);
            if s.wanted.contains(&len) && s.maps.iter().filter(|m| m.0 == len).count() < PER_LEN {
                s.maps.push((len, base.as_ptr() as usize));
            } else {
                drop(s);
                // SAFETY: just mapped and never used
                unsafe { appine_hal::unmap(base, len) };
            }
        }
    }
}

/// Discards private pages of a released fork child's file view and returns it to its parent VMA's
/// single-slot pool. Returns `true` if retained, `false` if the caller must unmap it.
fn return_fork_file_view(base: NonNull<u8>, len: usize, slot: &ForkFileView) -> bool {
    let mut idle = slot.idle.lock().unwrap();
    // SAFETY: this was the last reference to a whole private file view.
    // Returning it to the file drops all private pages, including same-value writes.
    if idle.is_none() && unsafe { appine_hal::discard(base, len) }.is_ok() {
        *idle = Some(HostRegion::file(base, len));
        true
    } else {
        false
    }
}

/// Things freed while holding the BKL and returned after it is released.
#[derive(Default)]
struct Unmapped {
    disk_cache: Option<Arc<DbtDiskCache>>,
    /// Host memory: (start, length).
    regions: Vec<(NonNull<u8>, usize)>,
    /// Private anonymous host memory kept for reuse ([`recycled`]): (start, length,
    /// commit-accounted, used start, used end).
    anonymous: Vec<(NonNull<u8>, usize, bool, usize, usize)>,
    /// Pooled Direct Arena `memfd` slab extents to hole-punch and return outside the BKL.
    memfd_slabs: Vec<(MemfdSlabLease, usize, usize)>,
    /// Released child private file views kept for the next fork: (start, length, target slot).
    file_views: Vec<(NonNull<u8>, usize, Arc<ForkFileView>)>,
    /// Page tables of destroyed address spaces: freeing the intermediate tables one by one takes
    /// several microseconds.
    mmus: Vec<Mmu>,
    /// Host audio streams closed during fd drop under the BKL: closed immediately after BKL
    /// release so AAudio Binder IPC never runs under the BKL.
    audio_streams: Vec<Arc<dyn crate::audio::AudioStream>>,
}

/// Whether the current thread is deferring host memory releases until [`release_unmapped`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum DeferState {
    /// Outside the BKL: releases run immediately.
    Off,
    /// Inside the BKL with nothing deferred yet (`UNMAPPED` untouched).
    Empty,
    /// Inside the BKL with at least one deferred item in `UNMAPPED`.
    Pending,
}

thread_local! {
    /// Cheap thread-local gate so BKL holds that free no host memory skip touching [`UNMAPPED`].
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static DEFERRING: std::cell::Cell<DeferState> = const { std::cell::Cell::new(DeferState::Off) };
    /// Host memory freed while holding the BKL, lazily created on the first deferred item and
    /// returned to the host only after the BKL is released ([`release_unmapped`]).
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static UNMAPPED: std::cell::RefCell<Option<Unmapped>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` on the thread-local [`Unmapped`] batch if BKL deferral is active, lazily initializing
/// the batch on the first deferred item. Returns `false` when outside the BKL.
fn with_deferred(f: impl FnOnce(&mut Unmapped)) -> bool {
    match DEFERRING.get() {
        DeferState::Off => return false,
        DeferState::Empty => DEFERRING.set(DeferState::Pending),
        DeferState::Pending => {}
    }
    UNMAPPED.with_borrow_mut(|u| f(u.get_or_insert_with(Unmapped::default)));
    true
}

/// Bytes freed but not yet returned to the host: the OOM killer waits for them to be returned
/// before it measures.
pub(crate) static UNMAPPING: AtomicUsize = AtomicUsize::new(0);

/// Starts holding the BKL: host memory freed from now on is returned after the BKL is released
/// ([`release_unmapped`]).
pub(crate) fn defer_unmaps() {
    if DEFERRING.get() == DeferState::Off {
        DEFERRING.set(DeferState::Empty);
    }
}

/// Closes `stream` outside the BKL: immediately if the BKL is not held, otherwise right after
/// the current BKL hold releases in [`release_unmapped`].
pub(crate) fn defer_audio_close(stream: Arc<dyn crate::audio::AudioStream>) {
    if DEFERRING.get() != DeferState::Off {
        with_deferred(|u| u.audio_streams.push(stream));
    } else {
        stream.close();
    }
}

/// The BKL was released: return the host memory freed while it was held. Process exit and execve
/// free ten or twenty mappings at once, and the host takes tens of microseconds to tear down page
/// tables and flush TLBs; threads waiting for the BKL (the shell waiting to reap it, the process
/// at the other end of a pipe) need not wait for that too. Contiguous pieces are returned
/// together, saving TLB flushes.
pub(crate) fn release_unmapped() {
    if DEFERRING.replace(DeferState::Off) != DeferState::Pending {
        return;
    }
    let Some(Unmapped {
        disk_cache,
        regions: mut list,
        anonymous,
        memfd_slabs,
        file_views,
        mmus,
        audio_streams,
    }) = UNMAPPED.with_borrow_mut(Option::take)
    else {
        return;
    };
    // Free the page tables first, then return the host memory they point at
    drop(mmus);
    if !memfd_slabs.is_empty() {
        let slab_total: usize = memfd_slabs.iter().map(|(s, _, _)| s.len()).sum();
        for (slab, used_start, used_end) in memfd_slabs {
            direct_arena::release_memfd_slab(slab, used_start, used_end);
        }
        if slab_total != 0 {
            UNMAPPING.fetch_sub(slab_total, Ordering::Release);
        }
    }
    if !anonymous.is_empty() {
        let reused: usize = anonymous.iter().map(|&(_, len, _, _, _)| len).sum();
        for (base, len, reserve, used_start, used_end) in anonymous {
            // SAFETY: private anonymous host memory recorded when its HostRegion was dropped, and
            // no longer used by anyone
            unsafe { recycled::put(base, len, reserve, used_start, used_end) };
        }
        if reused != 0 {
            UNMAPPING.fetch_sub(reused, Ordering::Release);
        }
    }
    let mut returned_views = 0usize;
    for (base, len, slot) in file_views {
        if return_fork_file_view(base, len, &slot) {
            returned_views += len;
        } else {
            list.push((base, len));
        }
    }
    if returned_views != 0 {
        UNMAPPING.fetch_sub(returned_views, Ordering::Release);
    }
    if !list.is_empty() {
        list.sort_unstable_by_key(|&(base, _)| base);
        let total: usize = list.iter().map(|&(_, len)| len).sum();
        let mut run = list[0];
        for &(base, len) in &list[1..] {
            // SAFETY: both are returned host memory; on the host the previous piece ends exactly at
            // base (when host pages are larger than 4K the length rounds up, and pieces that do not
            // adjoin cannot be equal by chance)
            if unsafe { run.0.add(run.1) } == base {
                run.1 += len;
            } else {
                unsafe { appine_hal::unmap(run.0, run.1) };
                run = (base, len);
            }
        }
        unsafe { appine_hal::unmap(run.0, run.1) };
        UNMAPPING.fetch_sub(total, Ordering::Release);
    }
    // Close deferred audio streams outside the BKL before disk I/O.
    for stream in audio_streams {
        stream.close();
    }
    // Flush disk cache writes last so exiting host memory and UNMAPPING accounting are released
    // before any host file I/O or directory lock wait.
    if let Some(cache) = disk_cache {
        cache.flush_pending();
    }
}

/// Private anonymous host memory kept for reuse after it is returned ([`HostRegion::anonymous`]).
/// All guest processes live in one host process, and every host mmap and munmap takes that one
/// process's mmap_lock for write (natively each process has its own): musl's malloc and gcc's
/// garbage collector map and unmap blocks of the same sizes over and over, more than a hundred
/// thousand times when `xargs -P4` compiles Lua, each time waiting on the host mmap while holding
/// the BKL. Returning only discards the contents (`MADV_DONTNEED`, which takes the lock only for
/// read), and the next request of the same size and the same commit accounting takes it directly.
mod recycled {
    use std::collections::HashMap;
    use std::ptr::NonNull;
    use std::sync::Mutex;

    /// The most host address space kept: the pages have gone back to the host, so it costs only
    /// address space and a little page table.
    const MAX_BYTES: usize = 256 << 20;
    /// The most ranges kept per size.
    const MAX_EACH: usize = 32;
    /// Strict upper bound on the host-page-aligned discard span accepted for reuse: below one 2 MB
    /// arm64 4K-page PMD so `MADV_DONTNEED` never zaps a full PMD (which triggers a Linux
    /// 6.18-7.x arm64 minor page-fault livelock on subsequent reuse when empty PTE tables are
    /// reclaimed). Regions whose used span reaches this limit are unmapped instead of recycled.
    pub(super) const MAX_DISCARD: usize = 2 << 20;

    struct Cache {
        /// (length, commit-accounted) → starts.
        free: HashMap<(usize, bool), Vec<usize>>,
        bytes: usize,
    }

    static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

    /// Takes a kept piece of private anonymous host memory whose contents are zero.
    pub(super) fn take(len: usize, reserve: bool) -> Option<NonNull<u8>> {
        let mut cache = CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let c = cache.as_mut()?;
        let base = c.free.get_mut(&(len, reserve))?.pop()?;
        c.bytes -= len;
        NonNull::new(base as *mut u8)
    }

    /// Returns a piece of private anonymous host memory: discards its used sub-range
    /// `[used_start, used_end)` and keeps it for reuse when that discard stays below
    /// [`MAX_DISCARD`], or returns it to the host otherwise.
    ///
    /// # Safety
    ///
    /// The host memory was allocated by [`appine_hal::map_anonymous`], nobody uses it any more,
    /// and no byte outside `[used_start, used_end)` was modified since it was zeroed.
    pub(super) unsafe fn put(
        base: NonNull<u8>,
        len: usize,
        reserve: bool,
        used_start: usize,
        used_end: usize,
    ) {
        let page = appine_hal::page_size();
        let (discard_start, host_discard_len) = if used_start < used_end {
            let end = used_end.min(len);
            let start = used_start.min(end) & !(page - 1);
            let host_len = end
                .checked_next_multiple_of(page)
                .map_or(usize::MAX, |host_end| host_end - start);
            (start, host_len)
        } else {
            (0, 0)
        };
        if host_discard_len < MAX_DISCARD {
            let mut cache = CACHE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let c = cache.get_or_insert_with(|| Cache {
                free: HashMap::new(),
                bytes: 0,
            });
            let list = c.free.entry((len, reserve)).or_default();
            if c.bytes + len <= MAX_BYTES && list.len() < MAX_EACH {
                // SAFETY: guaranteed by the caller; `base` and `discard_start` are aligned to host
                // pages and `[discard_start, discard_start + host_discard_len)` covers every
                // exposed byte within the host-aligned mapping. After discarding it reads as zero,
                // like a new mapping.
                let ok = host_discard_len == 0
                    || unsafe { appine_hal::discard(base.add(discard_start), host_discard_len) }
                        .is_ok();
                if ok {
                    list.push(base.as_ptr() as usize);
                    c.bytes += len;
                    return;
                }
            }
        }
        // SAFETY: guaranteed by the caller
        unsafe { appine_hal::unmap(base, len) }
    }
}

fn page_up(v: u64) -> Option<u64> {
    v.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1))
}

/// The page-table permission for a guest permission: arm64 has no write-only pages, so writable
/// implies readable.
fn mmu_prot(p: u32) -> u32 {
    let mut r = p & (prot::READ | prot::WRITE | prot::EXEC);
    if r & prot::WRITE != 0 {
        r |= prot::READ;
    }
    r
}

/// Bytes of the file that still have contents from `offset`, rounded up to a page, at most `len`.
fn file_extent(fd: i32, offset: u64, len: u64) -> u64 {
    extent(appine_hal::fstat(fd).map_or(0, |s| s.st_size), offset, len)
}

/// Bytes of a file of size `size` that still have contents from `offset` ([`file_extent`]).
fn extent(size: i64, offset: u64, len: u64) -> u64 {
    (size.max(0) as u64)
        .saturating_sub(offset)
        .next_multiple_of(PAGE_SIZE)
        .min(len)
}

/// Triggers a host write fault on each host page covering `[ptr, ptr + len)` without modifying
/// any bytes or racing concurrent guest stores.
///
/// # Safety
///
/// `[ptr, ptr + len)` must lie inside a live writable host mapping within EOF.
unsafe fn populate_write_host(ptr: *const u8, len: usize) {
    let page = appine_hal::page_size();
    let mut at = ptr as usize & !(page - 1);
    let stop = ptr as usize + len;
    while at < stop {
        let target = at.max(ptr as usize) as *const AtomicU8;
        // SAFETY: guaranteed by the caller; atomic OR of 0 leaves bytes unchanged while faulting
        // writable host pages.
        unsafe { (*target).fetch_or(0, Ordering::Relaxed) };
        at += page;
    }
}

/// Discards the contents of private anonymous host memory: whole pages go back to the host, and
/// when host pages are larger than 4K the partial pages at both ends are zeroed. It used to zero
/// everything, so the GCs of Go, the JVM and V8 touched every page they were giving back.
///
/// # Safety
///
/// `[ptr, ptr + len)` is private anonymous host memory held by an [`Mm`].
unsafe fn discard_host(ptr: NonNull<u8>, len: usize) {
    // SAFETY: the caller's guarantee; what the host keeps is zeroed
    unsafe {
        for (off, l) in discard_file_host(ptr, len) {
            std::ptr::write_bytes(ptr.as_ptr().add(off), 0, l);
        }
    }
}

/// Discards `[ptr, ptr + len)` inside `region`: uses `MADV_REMOVE` (with `FALLOC_FL_PUNCH_HOLE`
/// fallback and zeroing fallback) for `memfd`-backed Direct Arena regions so pages are zeroed and
/// reclaimed across both `region.base` and `[H_BASE + gva, ...)`, and standard `discard_host` for
/// private anonymous mappings.
///
/// # Safety
///
/// `[ptr, ptr + len)` lies inside `region` and is owned/unshared by this `Mm`.
unsafe fn discard_region_host(region: &HostRegion, ptr: NonNull<u8>, len: usize) {
    if len == 0 {
        return;
    }
    if let Some(backing) = &region.arena_backing
        && backing.is_memfd
    {
        use std::os::fd::AsRawFd;
        let page = appine_hal::page_size();
        let start = ptr.as_ptr() as usize;
        let end = start + len;
        let lo = start.next_multiple_of(page);
        let hi = end & !(page - 1);
        let mut punched = false;
        if lo < hi {
            let whole = unsafe { NonNull::new_unchecked(lo as *mut u8) };
            let whole_len = hi - lo;
            let off = backing.base_offset + (lo - region.base.as_ptr() as usize) as u64;
            if appine_hal::punch_hole(backing.fd.as_raw_fd(), off, whole_len as u64).is_ok()
                || unsafe { appine_hal::remove(whole, whole_len) }.is_ok()
            {
                punched = true;
            }
        }
        if punched {
            if lo > start {
                unsafe { std::ptr::write_bytes(ptr.as_ptr(), 0, lo - start) };
            }
            if end > hi {
                unsafe { std::ptr::write_bytes(hi as *mut u8, 0, end - hi) };
            }
        } else {
            unsafe { std::ptr::write_bytes(ptr.as_ptr(), 0, len) };
        }
        return;
    }
    unsafe { discard_host(ptr, len) };
}

/// Gives the whole host pages of `[ptr, ptr + len)` back to the host (`MADV_DONTNEED`: zeros for
/// anonymous memory, the file's contents for a private file mapping) and returns the pieces it
/// could not, as (offset, length): the partial host pages at both ends when host pages are larger
/// than 4K, or everything when the host refuses.
///
/// # Safety
///
/// `[ptr, ptr + len)` is private host memory (anonymous or a private file mapping) held by an
/// [`Mm`].
unsafe fn discard_file_host(ptr: NonNull<u8>, len: usize) -> impl Iterator<Item = (usize, usize)> {
    // SAFETY: the caller supplies a live private host mapping.
    let discarded = unsafe { discard_whole_host_pages(ptr, len) };
    [(0, discarded.start), (discarded.end, len - discarded.end)]
        .into_iter()
        .filter(|&(_, size)| size != 0)
}

/// Returns the byte offsets of the whole host pages successfully discarded within the mapping.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be a live private host mapping.
unsafe fn discard_whole_host_pages(ptr: NonNull<u8>, len: usize) -> Range<usize> {
    let page = appine_hal::page_size();
    let addr = ptr.as_ptr() as usize;
    let head = (addr.next_multiple_of(page) - addr).min(len);
    let tail = ((addr + len) & !(page - 1)).max(addr + head) - addr;
    // SAFETY: all offsets are in [0, len]; [head, tail) is aligned to host pages
    if head < tail && unsafe { appine_hal::discard(ptr.add(head), tail - head) }.is_ok() {
        head..tail
    } else {
        0..0
    }
}

/// Frees the contents of shared host memory (`MADV_REMOVE`): the whole host pages are punched
/// out of the file or shared memory behind them, and the partial host pages at both ends when
/// host pages are larger than 4K, or everything when the host refuses, are zeroed.
///
/// # Safety
///
/// `[ptr, ptr + len)` is writable shared host memory held by an [`Mm`].
unsafe fn remove_host(ptr: *mut u8, len: usize) {
    let page = appine_hal::page_size();
    let addr = ptr as usize;
    let head = (addr.next_multiple_of(page) - addr).min(len);
    let tail = ((addr + len) & !(page - 1)).max(addr + head) - addr;
    // SAFETY: all offsets are in [0, len]; [head, tail) is aligned to host pages
    unsafe {
        let removed = head < tail
            && NonNull::new(ptr.add(head))
                .is_some_and(|p| appine_hal::remove(p, tail - head).is_ok());
        if removed {
            std::ptr::write_bytes(ptr, 0, head);
            std::ptr::write_bytes(ptr.add(tail), 0, len - tail);
        } else {
            std::ptr::write_bytes(ptr, 0, len);
        }
    }
}

fn map_err(e: MapError) -> Errno {
    match e {
        MapError::InvalidArgument => Errno::EINVAL,
        MapError::OutOfMemory => Errno::ENOMEM,
    }
}

/// Copies page by page, skipping all-zero pages (the destination is already zeroed).
///
/// # Safety
///
/// `src` and `dst` must both point to at least `len` bytes of accessible, non-overlapping memory,
/// and `len` must be a multiple of the page size. `touched` tells whether each page was touched
/// ([`appine_hal::touched_pages`]); untouched pages are not looked at.
unsafe fn copy_nonzero_pages(src: *const u8, dst: *mut u8, len: usize, touched: Option<&[bool]>) {
    const PAGE: usize = PAGE_SIZE as usize;
    for (i, off) in (0..len).step_by(PAGE).enumerate() {
        if touched.is_some_and(|t| !t[i]) {
            continue;
        }
        let page = unsafe { std::slice::from_raw_parts(src.add(off), PAGE) };
        let (head, words, tail) = unsafe { page.align_to::<u64>() };
        let zero = head.iter().all(|&b| b == 0)
            && words.iter().all(|&w| w == 0)
            && tail.iter().all(|&b| b == 0);
        if !zero {
            unsafe { std::ptr::copy_nonoverlapping(src.add(off), dst.add(off), PAGE) };
        }
    }
}

#[cfg(test)]
impl Mm {
    pub(crate) fn code_space(
        &mut self,
        groups: &CodeGroups,
        disk_cache: Option<&Arc<DbtDiskCache>>,
    ) -> Option<Arc<CodeSpace>> {
        self.code_space_with_arenas(groups, disk_cache, None)
    }

    pub(crate) fn attach_direct_arena_for_test(&mut self, lease: ArenaLease) {
        self.direct_arena = Some(lease);
        self.arena_mirror_all_vmas();
    }

    pub(crate) fn arena_is_mirrored_for_test(&self, gva: u64, len: u64) -> bool {
        self.direct_arena
            .as_ref()
            .is_some_and(|a| a.is_mirrored(gva, len))
    }

    pub(crate) fn arena_is_mirrored_with_prot_for_test(
        &self,
        gva: u64,
        len: u64,
        guest_prot: u32,
    ) -> bool {
        self.direct_arena
            .as_ref()
            .is_some_and(|a| a.is_mirrored_with_prot(gva, len, guest_prot))
    }

    pub(crate) fn arena_retained_count_for_test(&self) -> usize {
        self.direct_arena.as_ref().map_or(0, |a| a.retained_count())
    }

    pub(crate) fn vma_is_memfd_for_test(&self, addr: u64) -> bool {
        self.vmas
            .range(..=addr)
            .next_back()
            .is_some_and(|(&s, v)| addr < s + v.len && v.region.is_memfd())
    }

    pub(crate) fn enable_file_pages_for_test(&mut self, addr: u64) {
        let (&s, v) = self
            .vmas
            .range_mut(..=addr)
            .next_back()
            .filter(|(s, v)| addr < **s + v.len)
            .expect("VMA at addr");
        v.pages = Some(FilePages::new(None, BTreeSet::new()));
        let ro = mmu_prot(v.prot) & !prot::WRITE;
        let len = v.len;
        let _ = self.mmu.protect(s, len, ro);
    }

    pub(crate) fn mmap_top_for_test(&self) -> u64 {
        self.mmap_top
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const RW: u32 = prot::READ | prot::WRITE;
    const DROPPABLE: u32 = flags::MAP_DROPPABLE | flags::MAP_ANONYMOUS;

    #[test]
    fn anon_names_follow_vma_splits_moves_forks_and_gaps() {
        let mut mm = Mm::new();
        let (s, p) = (0x200000, PAGE_SIZE);
        mm.map_anonymous(s, 5 * p, RW).unwrap();
        let name: Option<Rc<[u8]>> = Some(Rc::from(b"work".as_slice()));
        mm.set_vma_anon_name(s + p, s + 3 * p, name.clone())
            .unwrap();
        assert_eq!(mm.regions().len(), 3);
        mm.set_vma_anon_name(s, s + 5 * p, name.clone()).unwrap();
        assert_eq!(mm.regions().len(), 1);
        mm.mprotect(s + p, p, prot::READ).unwrap();
        assert!(
            mm.regions()
                .iter()
                .all(|r| r.name.as_deref() == Some(b"[anon:work]"))
        );
        let moved = mm.mremap(s + p, p, p, true, Some(s + 10 * p)).unwrap();
        let child = mm.fork().unwrap();
        assert_eq!(child.borrow().vmas[&moved].anon_name, name);
        assert_eq!(mm.set_vma_anon_name(s, s + 6 * p, None), Err(Errno::ENOMEM));
        assert!(
            mm.vmas
                .range(s..s + 5 * p)
                .all(|(_, v)| v.anon_name.is_none())
        );
        assert_eq!(mm.vmas[&moved].anon_name, name);
    }

    #[test]
    fn anon_names_on_heap_and_split_stack() {
        let mut mm = Mm::new();
        let p = PAGE_SIZE;
        let heap = 0x200000;
        mm.set_brk(heap);
        assert_eq!(mm.brk(heap + p, false), heap + p);
        mm.map_stack(2 * p, 2 * p).unwrap();
        mm.set_start_stack(STACK_TOP - 1);
        let name = Some(Rc::<[u8]>::from(b"work".as_slice()));
        mm.set_vma_anon_name(heap, heap + p, name.clone()).unwrap();
        mm.set_vma_anon_name(STACK_TOP - 2 * p, STACK_TOP - p, name)
            .unwrap();
        let regions = mm.regions();
        let labels: Vec<_> = regions.iter().map(|r| r.name.as_deref().unwrap()).collect();
        assert_eq!(labels, [b"[heap]".as_slice(), b"[anon:work]", b"[stack]"]);
    }

    #[test]
    fn anon_name_checks_split_headroom_and_backing() {
        use std::os::fd::AsRawFd;
        let mut mm = Mm::new();
        let p = PAGE_SIZE;
        let a = 0x200000;
        mm.map_anonymous(a, 3 * p, RW).unwrap();
        let file = appine_hal::memfd(c"names").unwrap();
        file.set_len(p).unwrap();
        let f = mm
            .mmap(
                0,
                p,
                RW,
                flags::MAP_SHARED,
                Some((file.as_raw_fd(), 0, true)),
            )
            .unwrap();
        let shm = mm
            .attach_shm(None, &SharedMemory::new(p).unwrap(), RW, false, (1, 7))
            .unwrap();
        let gpu = mm
            .mmap_gpu(0, p, RW, flags::MAP_SHARED, mock_gpu(p as usize))
            .unwrap();
        let vdso = 0x400000;
        mm.map_anonymous(vdso, p, prot::READ).unwrap();
        mm.vdso = vdso;
        let vvar = vdso - 2 * p;
        let backing = vec![0_u8; 3 * p as usize];
        let host = (backing.as_ptr() as usize).next_multiple_of(p as usize);
        mm.map_vvar(vvar, 2 * p, host, 0).unwrap();
        let name = Some(Rc::<[u8]>::from(b"x".as_slice()));
        mm.label(f, p, Some(Rc::from(b"/file".as_slice())), 42);
        for start in [f, shm, gpu] {
            for value in [name.clone(), None] {
                assert_eq!(
                    mm.set_vma_anon_name(start, start + p, value),
                    Err(Errno::EBADF)
                );
            }
            let region = mm.regions().into_iter().find(|r| r.start == start).unwrap();
            assert_ne!(
                region.name.as_deref(),
                Some(b"/dev/zero (deleted)".as_slice())
            );
            if start == f {
                assert_eq!(region.name.as_deref(), Some(b"/file".as_slice()));
            }
        }
        assert_eq!(mm.set_vma_anon_name(vvar, vvar + p, None), Ok(()));
        assert_eq!(
            mm.set_vma_anon_name(vvar, vvar + p, name.clone()),
            Err(Errno::EINVAL)
        );
        for (start, len, label) in [(vvar, 2 * p, "[vvar]"), (vdso, p, "[vdso]")] {
            for value in [name.clone(), None] {
                mm.set_vma_anon_name(start, start + len, value).unwrap();
                assert_eq!(
                    mm.regions()
                        .iter()
                        .find(|r| r.start == start)
                        .unwrap()
                        .name
                        .as_deref(),
                    Some(label.as_bytes())
                );
            }
        }
        leave_map_slots(&mut mm, 0x1_0000_0000, 1);
        assert_eq!(mm.set_vma_anon_name(a + p, a + 2 * p, None), Ok(()));
        assert_eq!(
            mm.set_vma_anon_name(a + p, a + 2 * p, Some(Rc::from(b"x".as_slice()))),
            Err(Errno::EAGAIN)
        );
        assert_eq!(mm.vmas[&a].len, 3 * p);
    }

    #[test]
    fn mseal_checks_the_whole_range_before_splitting() {
        let mut mm = Mm::new();
        let (base, p) = (0x2000_0000, PAGE_SIZE);
        mm.map_anonymous(base, 5 * p, RW).unwrap();
        mm.munmap(base + 2 * p, p).unwrap();
        for (start, len) in [(base - p, 2 * p), (base + p, 3 * p), (base + 4 * p, 2 * p)] {
            assert_eq!(mm.mseal(start, len), Err(Errno::ENOMEM));
            assert_eq!(mm.vmas.len(), 2);
            assert!(mm.vmas.values().all(|v| !v.sealed));
        }

        mm.mseal(base, 2 * p).unwrap();
        mm.mseal(base + p, p).unwrap();
        assert_eq!(mm.vmas.len(), 2);
        mm.mseal(base + 4 * p, p).unwrap();
        assert!(!mm.vmas[&(base + 3 * p)].sealed);
        assert!(mm.vmas[&(base + 4 * p)].sealed);
        mm.write_kernel(base + 4 * p, b"s").unwrap();
        mm.mseal(base + 3 * p, p).unwrap();
        let regions = mm.regions();
        assert_eq!(regions.len(), 2);
        assert_eq!(
            (regions[1].start, regions[1].end),
            (base + 3 * p, base + 5 * p)
        );
    }

    #[test]
    fn sealed_ranges_prevent_replacement_but_mprotect_keeps_earlier_changes() {
        let mut mm = Mm::new();
        let p = PAGE_SIZE;
        let base = mm.mmap(0, 3 * p, RW, flags::MAP_PRIVATE, None).unwrap();
        let sealed = base + p;
        mm.mseal(sealed, p).unwrap();
        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        for (start, len) in [(base, 2 * p), (sealed, 2 * p), (base - p, 3 * p)] {
            assert_eq!(mm.munmap(start, len), Err(Errno::EPERM));
            assert_eq!(mm.mmap(start, len, 0, fixed, None), Err(Errno::EPERM));
            assert_eq!(mm.check_mapped(base, 3 * p), Ok(()));
        }
        assert_eq!(
            mm.mmap(base, 2 * p, 0, fixed | flags::MAP_FIXED_NOREPLACE, None),
            Err(Errno::EEXIST)
        );
        mm.mdwe = mdwe::REFUSE_EXEC_GAIN;
        assert_eq!(mm.mprotect(base, 3 * p, prot::READ), Err(Errno::EPERM));
        assert_eq!(mm.vmas[&base].prot, prot::READ);
        assert_eq!(mm.vmas[&sealed].prot, RW);
        assert_eq!(mm.vmas[&(base + 2 * p)].prot, RW);
        assert_eq!(mm.mprotect(sealed, p, RW), Err(Errno::EPERM));
        assert_eq!(mm.mprotect(sealed, p, prot::EXEC), Err(Errno::EPERM));
    }

    #[test]
    fn mremap_checks_sealed_sources_and_fixed_destinations() {
        let mut mm = Mm::new();
        let p = PAGE_SIZE;
        let base = mm.mmap(0, 2 * p, RW, flags::MAP_SHARED, None).unwrap();
        let other = mm.mmap(0, 2 * p, RW, flags::MAP_PRIVATE, None).unwrap();
        mm.mseal(base, 2 * p).unwrap();
        for (old, from, to, movable, dst) in [
            (base, 2 * p, p, false, None),
            (base, p, p, false, None),
            (base, 2 * p, 3 * p, false, None),
            (base, 2 * p, 3 * p, true, None),
            (base, p, p, true, Some(other)),
            (base, 0, p, true, Some(other)),
            (other, 2 * p, p, true, Some(base)),
        ] {
            assert_eq!(mm.mremap(old, from, to, movable, dst), Err(Errno::EPERM));
            assert!(mm.check_mapped(base, 2 * p).is_ok() && mm.check_mapped(other, 2 * p).is_ok());
        }
        for (old, dst) in [(base, None), (base, Some(other)), (other, Some(base))] {
            assert_eq!(mm.mremap_dontunmap(old, p, dst).err(), Some(Errno::EPERM));
            assert!(mm.check_mapped(base, 2 * p).is_ok() && mm.check_mapped(other, 2 * p).is_ok());
        }
    }

    #[test]
    fn mseal_reserves_both_splits_and_remap_checks_seals_before_map_count() {
        let mut mm = Mm::new();
        let (src, dst, p) = (0x200000, 0x300000, PAGE_SIZE);
        mm.map_anonymous(src, 3 * p, RW).unwrap();
        mm.map_anonymous(dst, 2 * p, RW).unwrap();
        leave_map_slots(&mut mm, 0x1_0000_0000, 1);
        let count = mm.vmas.len();
        assert_eq!(mm.mseal(src + p, p), Err(Errno::ENOMEM));
        assert_eq!(mm.vmas.len(), count);
        assert!(!mm.vmas[&src].sealed);
        mm.mseal(dst, 2 * p).unwrap();
        mm.mseal(dst, p).unwrap();
        assert_eq!(mm.vmas.len(), count);
        assert_eq!(mm.mremap(src, p, p, true, Some(dst)), Err(Errno::EPERM));
        assert_eq!(
            mm.mremap_dontunmap(src, p, Some(dst)).err(),
            Some(Errno::EPERM)
        );
    }

    #[test]
    fn brk_grows_a_new_unsealed_tail_and_preserves_a_sealed_heap() {
        let mut mm = Mm::new();
        let (base, p) = (0x4000_0000, PAGE_SIZE);
        mm.set_brk(base);
        assert_eq!(mm.brk(base + p, false), base + p);
        mm.mseal(base, p).unwrap();
        assert_eq!(mm.brk(base, false), base + p);
        assert_eq!(mm.brk(base + 2 * p, false), base + 2 * p);
        assert!(mm.vmas[&base].sealed);
        assert!(!mm.vmas[&(base + p)].sealed);
        assert_eq!(mm.brk(base + p, false), base + p);
    }

    #[test]
    fn fixed_file_gpu_and_shm_mappings_respect_seals_and_mdwe() {
        use std::os::fd::AsRawFd;

        let p = PAGE_SIZE;
        let len = 2 * p;
        let fixed = flags::MAP_FIXED | flags::MAP_SHARED;
        let file = appine_hal::memfd(c"sealed-map").unwrap();
        file.set_len(len).unwrap();
        let mut mm = Mm::new();
        let fd = file.as_raw_fd();
        let a = mm
            .mmap(0, len, prot::READ, flags::MAP_SHARED, Some((fd, 0, true)))
            .unwrap();
        mm.mseal(a + p, p).unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let fill = Fill::new(file.try_clone().unwrap(), len, source);
        let gpu = mock_gpu(len as usize);
        let shm = SharedMemory::new(len).unwrap();
        assert_eq!(mm.remap_file_pages(a, len, 0), Err(Errno::EPERM));
        assert_eq!(
            mm.mmap_fill(a, len, prot::READ, fixed, (fill.clone(), 0)),
            Err(Errno::EPERM)
        );
        assert_eq!(
            mm.mmap_gpu(a, len, RW, fixed, gpu.clone()),
            Err(Errno::EPERM)
        );
        assert_eq!(
            mm.attach_shm(Some(a), &shm, RW, true, (1, 7)),
            Err(Errno::EPERM)
        );

        mm.mdwe = mdwe::REFUSE_EXEC_GAIN;
        let rwx = RW | prot::EXEC;
        assert_eq!(
            mm.mmap(0, p, rwx, flags::MAP_PRIVATE, Some((fd, 0, true))),
            Err(Errno::EACCES)
        );
        assert_eq!(
            mm.mmap_fill(0, p, rwx, flags::MAP_PRIVATE, (fill, 0)),
            Err(Errno::EACCES)
        );
        assert_eq!(
            mm.mmap_gpu(0, p, rwx, flags::MAP_SHARED, gpu),
            Err(Errno::EACCES)
        );
        assert_eq!(mm.vmas[&a].len, p);
        assert!(mm.vmas[&(a + p)].sealed);
        assert_eq!(mm.vmas[&a].offset(), 0);
        assert_eq!(mm.vmas[&(a + p)].offset(), p);
    }

    #[test]
    fn sealed_discard_advice_obeys_backing_and_write_permission() {
        use std::os::fd::AsRawFd;

        let p = PAGE_SIZE;
        let mut mm = Mm::new();
        let file = appine_hal::memfd(c"sealed-advice").unwrap();
        file.set_len(p).unwrap();
        for (kind, prot, fd) in [
            (flags::MAP_PRIVATE, 0, None),
            (flags::MAP_PRIVATE, prot::READ, None),
            (flags::MAP_PRIVATE, RW, None),
            (flags::MAP_SHARED, prot::READ, None),
            (
                flags::MAP_PRIVATE,
                prot::READ,
                Some((file.as_raw_fd(), 0, true)),
            ),
            (
                flags::MAP_SHARED,
                prot::READ,
                Some((file.as_raw_fd(), 0, true)),
            ),
        ] {
            let a = mm.mmap(0, p, prot, kind, fd).unwrap();
            mm.mseal(a, p).unwrap();
            let private_anon = kind == flags::MAP_PRIVATE && fd.is_none();
            let discard = if private_anon && prot & prot::WRITE == 0 {
                Err(Errno::EPERM)
            } else {
                Ok(())
            };
            for locked in [false, true] {
                assert_eq!(mm.discard_range(a, p, locked).1, discard);
            }
            let free = if private_anon {
                discard
            } else {
                Err(Errno::EINVAL)
            };
            assert_eq!(mm.check_free(a, p), free);
            assert_eq!(mm.set_wipeonfork(a, p, true), free);
            let remove = match (private_anon, kind) {
                (true, _) => discard.and(Err(Errno::EINVAL)),
                (_, flags::MAP_SHARED) => Ok(()),
                _ => Err(Errno::EACCES),
            };
            assert_eq!(mm.remove(a, p).result, remove);
            assert_eq!(mm.set_dontfork(a, p, true), discard);
            mm.set_dontfork(a, p, false).unwrap();
            mm.set_wipeonfork(a, p, false).unwrap();
            mm.set_locked(a, p, true).unwrap();
            mm.set_locked(a, p, false).unwrap();
        }
    }

    #[test]
    fn droppable_fork_wipes_contents_and_preserves_seals() {
        for policy in [
            mdwe::REFUSE_EXEC_GAIN,
            mdwe::REFUSE_EXEC_GAIN | mdwe::NO_INHERIT,
        ] {
            let parent = Mm::new().into_shared();
            let mut mm = parent.borrow_mut();
            mm.mdwe = policy;
            mm.lock_future = true;
            let p = PAGE_SIZE;
            let addr = mm.mmap(0, p, RW, DROPPABLE, None).unwrap();
            let mem = UserSlice::new(addr, 1);
            mm.write(mem, &[42]).unwrap();
            mm.mseal(addr, p).unwrap();
            mm.set_locked(addr, p, true).unwrap();
            mm.set_all_locked(true);
            assert_eq!(mm.locked_bytes(), 0);
            assert_eq!(mm.set_wipeonfork(addr, p, false), Err(Errno::EINVAL));
            assert_eq!(mm.set_dontdump(addr, p, false), Err(Errno::EINVAL));
            let child = mm.fork().unwrap();
            let child = child.borrow();
            let v = &child.vmas[&addr];
            assert!(v.droppable && v.sealed && v.noreserve && v.wipeonfork && v.dontdump);
            assert!(!v.accounted && !v.locked);
            assert_eq!(
                child.mdwe,
                if policy == mdwe::REFUSE_EXEC_GAIN {
                    policy
                } else {
                    0
                }
            );
            let mut b = [1];
            child.read(mem, &mut b).unwrap();
            assert_eq!(b, [0]);
            mm.read(mem, &mut b).unwrap();
            assert_eq!(b, [42]);
        }
    }

    #[test]
    fn reclaim_droppable_invalidates_sealed_executable_pages() {
        let mut mm = Mm::new();
        let len = 16 * PAGE_SIZE;
        let addr = mm.mmap(0, len, RW, DROPPABLE, None).unwrap();
        let mem = UserSlice::new(addr, 1);
        mm.write(mem, b"X").unwrap();
        mm.mprotect(addr, len, prot::READ | prot::EXEC).unwrap();
        mm.mseal(addr, len).unwrap();
        mm.sync_except(None);
        let code = mm.code_generation.load(Ordering::Relaxed);
        let watch = mm.mmu.watch_readable_page(addr).unwrap();
        assert_ne!(mm.vmas[&addr].present_run.get(), (0, 0));

        assert!(mm.reclaim_droppable());
        assert!(mm.code_generation.load(Ordering::Relaxed) > code);
        assert!(!watch.is_current());
        assert_eq!(mm.mmu.next_present(addr, addr + len), addr + len);
        assert_eq!(mm.vmas[&addr].present_run.get(), (0, 0));
        assert_eq!(mm.swappable_nonresident_pages(), 0);
        let generation = mm.generation.load(Ordering::Relaxed);
        assert!(!mm.reclaim_droppable());
        assert_eq!(mm.generation.load(Ordering::Relaxed), generation);
        assert!(mm.vmas[&addr].sealed);
        let mut byte = [1];
        mm.read(mem, &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    #[test]
    fn reclaim_droppable_skips_io_write_pinned_backing() {
        let mut mm = Mm::new();
        let addr = mm.mmap(0, PAGE_SIZE, RW, DROPPABLE, None).unwrap();
        let mem = UserSlice::new(addr, 1);
        mm.write(mem, b"P").unwrap();
        let pin = mm.pin_io(addr, 1, true);
        assert_eq!(pin.len, 1);
        assert!(!mm.reclaim_droppable());
        let mut byte = [0];
        mm.read(mem, &mut byte).unwrap();
        assert_eq!(&byte, b"P");
        drop(pin);
        assert!(mm.reclaim_droppable());
        mm.read(mem, &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    #[test]
    fn reclaim_droppable_after_growing_an_eager_mapping() {
        if anon_pagemap().is_none() {
            return;
        }
        let mut mm = Mm::new();
        let base = 4 * LEAF_SPAN;
        let flags = DROPPABLE | flags::MAP_FIXED;
        mm.mmap(base, PAGE_SIZE, RW, flags, None).unwrap();
        mm.write_kernel(base, b"X").unwrap();
        // The adjacent eager mapping inherits the first piece's anon_vma and probes for stores.
        mm.mmap(base + PAGE_SIZE, PAGE_SIZE, RW, flags, None)
            .unwrap();
        assert!(mm.vmas[&(base + PAGE_SIZE)].probe_writes.get());
        let len = 2 * PAGE_SIZE;
        mm.mremap(base, len, len + LEAF_SPAN, false, None).unwrap();
        assert!(!mm.vmas[&(base + len)].probe_writes.get());
        mm.mprotect(base, PAGE_SIZE, 0).unwrap();
        assert!(mm.reclaim_droppable());
        mm.mprotect(base, PAGE_SIZE, prot::READ).unwrap();
        let mut byte = [1];
        mm.read(UserSlice::new(base, 1), &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    #[test]
    fn reclaim_droppable_observes_eager_guest_store() {
        if anon_pagemap().is_none() {
            return;
        }
        let mut mm = Mm::new();
        let addr = mm.mmap(0, PAGE_SIZE, RW, DROPPABLE, None).unwrap();
        let host = mm.mmu.translate(addr, prot::WRITE).unwrap();
        // SAFETY: the writable PTE points into live private anonymous backing owned by mm.
        unsafe { host.as_ptr().write_volatile(42) };
        assert!(!mm.vmas[&addr].written.get());
        assert!(mm.vmas[&addr].probe_writes.get());
        assert!(mm.reclaim_droppable());
        let v = &mm.vmas[&addr];
        assert!(v.written.get() && v.has_anon_vma.get());
        assert!(!v.probe_writes.get());
        let mut byte = [42];
        mm.read(UserSlice::new(addr, 1), &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    fn mock_gpu(len: usize) -> Arc<dyn crate::gpu::Mapping> {
        struct MockGpu {
            base: NonNull<u8>,
            len: usize,
        }
        unsafe impl Send for MockGpu {}
        unsafe impl Sync for MockGpu {}
        unsafe impl crate::gpu::Mapping for MockGpu {
            fn base(&self) -> NonNull<u8> {
                self.base
            }
            fn size(&self) -> usize {
                self.len
            }
        }
        impl Drop for MockGpu {
            fn drop(&mut self) {
                // SAFETY: allocated by appine_hal::map_anonymous below.
                unsafe { appine_hal::unmap(self.base, self.len) };
            }
        }
        let base = appine_hal::map_anonymous(len, false).unwrap();
        Arc::new(MockGpu { base, len })
    }

    fn test_code_group(
        key: u64,
        members: usize,
        mut ranges: Vec<appine_engine::DbtSource>,
    ) -> Option<CodeGroup> {
        let space = appine_engine::DbtSpace::new(0, appine_engine::DbtRegs::Default)?;
        let mut ranges_max_end = Vec::new();
        CodeGroup::rebuild_ranges_index(&mut ranges, &mut ranges_max_end);
        if members > 1 {
            space.share(&ranges);
        }
        Some(CodeGroup {
            key,
            space,
            members: Cell::new(members),
            ranges: RefCell::new(ranges),
            ranges_max_end: RefCell::new(ranges_max_end),
            demoted: RefCell::default(),
            disk_sources: RefCell::default(),
            disk_sources_gen: Cell::new(0),
            imm_published: Cell::new(None),
            claims: RefCell::new(Vec::new()),
            memops: RefCell::new(Vec::new()),
            ro_ranges: RefCell::new(Vec::new()),
            ro_demoted: RefCell::new(Vec::new()),
            closed: Cell::new(false),
            shared: Cell::new(members > 1),
        })
    }

    #[test]
    fn code_groups_register_only_consistent_mappings() {
        let src = |start: u64, len: u64, ino: u64, offset: u64| appine_engine::DbtSource {
            start,
            len,
            id: [1, ino, offset, 7, 8],
        };
        let lib = 0x7000_0000;
        // Without Tier 1 support on the host there are no translations to share
        let Some(group) = test_code_group(1, 1, vec![src(lib, 0x22000, 5, 0)]) else {
            return;
        };
        let count = || group.ranges.borrow().len();
        // The dynamic linker maps the whole file first, then maps the later segments over it: the
        // same file with the same base, already covered
        assert!(group.admit(1, &[src(lib, 0x18000, 5, 0)], &[]));
        // A later piece of the same file with the same base: consistent, so it is registered
        assert!(group.admit(1, &[src(lib + 0x30000, 0x1000, 5, 0x30000)], &[]));
        assert_eq!(count(), 2);
        // Another file at the same address, another offset of the same file, another version of
        // the same file: all conflict and change nothing
        assert!(!group.admit(1, &[src(lib, 0x1000, 6, 0)], &[]));
        assert!(!group.admit(1, &[src(lib + 0x1000, 0x1000, 5, 0)], &[]));
        let mut other_version = src(lib, 0x1000, 5, 0);
        other_version.id[3] = 9;
        assert!(!group.admit(1, &[other_version], &[]));
        // If one piece conflicts, none of the layout is registered
        assert!(!group.admit(
            1,
            &[src(0x9000_0000, 0x1000, 9, 0), src(lib, 0x1000, 6, 0)],
            &[]
        ));
        assert_eq!(count(), 2);
        // Ranges whose blocks stay when the last member leaves the group: ones consistent with the
        // registration and unregistered ones stay; registered addresses holding another file do
        // not (the blocks there were translated by other members)
        let (same, other, new) = (
            src(lib, 0x18000, 5, 0),
            src(lib + 0x30000, 0x1000, 6, 0x30000),
            src(0x9000_0000, 0x1000, 9, 0),
        );
        let kept: Vec<_> = group
            .consistent(&[same, other, new])
            .iter()
            .map(|s| (s.start, s.id[1]))
            .collect();
        assert_eq!(kept, [(lib, 5), (0x9000_0000, 9)]);
        // Disjoint new mappings are registered, and once registration is full no more are accepted
        let more: Vec<_> = (0..CodeGroup::MAX_RANGES as u64)
            .map(|i| src(0x1_0000_0000 + i * 0x10000, 0x1000, 100 + i, 0))
            .collect();
        assert!(!group.admit(1, &more, &[]));
        assert!(group.admit(1, &more[..CodeGroup::MAX_RANGES - 2], &[]));
        assert_eq!(count(), CodeGroup::MAX_RANGES);
    }

    #[test]
    fn code_groups_keep_private_code_apart_from_registered_files() {
        let src = |start: u64, len: u64, ino: u64| appine_engine::DbtSource {
            start,
            len,
            id: [1, ino, 0, 7, 8],
        };
        let lib = 0x7000_0000;
        let Some(group) = test_code_group(1, 1, vec![src(lib, 0x10000, 5)]) else {
            return;
        };
        group
            .claims
            .borrow_mut()
            .push((1, 0x9000_0000, 0x9010_0000));
        // Another member (tag 2) also has JIT code at the same address: private ranges may overlap
        // each other
        let jit = [(0x9000_0000, 0x9001_0000), (0xb000_0000, 0xb001_0000)];
        assert!(group.admit(2, &[src(lib, 0x10000, 5)], &jit));
        // JIT code over a registered file, or a file over another member's JIT code: both refused,
        // changing nothing
        assert!(!group.admit(2, &[], &[(lib + 0x8000, lib + 0x9000)]));
        assert!(!group.admit(2, &[src(0x9000_8000, 0x1000, 6)], &[]));
        assert_eq!(group.ranges.borrow().len(), 1);
        assert_eq!(group.claims.borrow().len(), 3);
        // A file now where it used to have JIT code: registered, with the new private ranges
        // installed
        assert!(group.admit(
            2,
            &[src(0xb000_0000, 0x1000, 6)],
            &[(0xa000_0000, 0xa000_1000)]
        ));
        assert_eq!(group.ranges.borrow().len(), 2);
        assert_eq!(
            *group.claims.borrow(),
            [(1, 0x9000_0000, 0x9010_0000), (2, 0xa000_0000, 0xa000_1000)]
        );
    }

    #[test]
    fn code_groups_demote_small_conflicts_and_enforce_policy_gates() {
        let src = |start: u64, len: u64, ino: u64| appine_engine::DbtSource {
            start,
            len,
            id: [1, ino, 0, 7, 8],
        };
        const CORE: u64 = 0x7000_0000;
        const CORE_LEN: u64 = 4 * 1024 * 1024;
        const OPT_A: u64 = 0x7100_0000;
        const OPT_LEN: u64 = 256 * 1024;
        let core = src(CORE, CORE_LEN, 10);
        let opt_a = src(OPT_A, OPT_LEN, 11);
        let opt_b = src(OPT_A + 0x1000, OPT_LEN, 12);

        let Some(group) = test_code_group(1, 2, vec![core, opt_a]) else {
            return;
        };
        *group.memops.borrow_mut() = vec![
            appine_engine::DbtMemop {
                pc: CORE + 0x100,
                kind: appine_engine::MEMOP_MEMCPY,
                reserved: 0,
            },
            appine_engine::DbtMemop {
                pc: OPT_A + 0x100,
                kind: appine_engine::MEMOP_MEMSET,
                reserved: 0,
            },
        ];

        // Member 2 shares the 4 MiB core and loads a conflicting 256 KiB library over `opt_a`:
        // demote only `opt_a`, keep `core` shared, prune the demoted memop, and claim `opt_b`.
        assert_eq!(
            group.admit_or_demote(2, &[core, opt_b], &[]),
            AdmitOutcome::Admitted
        );
        assert_eq!(*group.ranges.borrow(), [core]);
        assert_eq!(*group.demoted.borrow(), [(OPT_A, OPT_A + OPT_LEN)]);
        assert_eq!(
            *group.claims.borrow(),
            [(2, opt_b.start, opt_b.start + opt_b.len)]
        );
        assert_eq!(group.memops.borrow().len(), 1);
        assert_eq!(group.memops.borrow()[0].pc, CORE + 0x100);

        // Member 1 still maps `opt_a`: strict admit succeeds without re-registering `opt_a`,
        // placing `opt_a` in Member 1's private claims instead.
        assert!(group.admit(1, &[core, opt_a], &[]));
        assert_eq!(*group.ranges.borrow(), [core]);
        assert!(group.claims.borrow().contains(&(1, OPT_A, OPT_A + OPT_LEN)));

        // A new Member 3 joining with `[core, opt_b]` fits via `admit_new` without mutating
        // `ranges`.
        let tag3 = group.admit_new(&[core, opt_b], &[]).unwrap();
        assert_eq!(*group.ranges.borrow(), [core]);
        assert!(
            group
                .claims
                .borrow()
                .contains(&(tag3, opt_b.start, opt_b.start + opt_b.len))
        );

        // A member conflicting on the 4 MiB core itself (>25% demotion / <50% kept) is rejected
        // without mutating `ranges`, `demoted`, or `claims`.
        let bad_core = src(CORE, CORE_LEN, 99);
        assert_eq!(
            group.admit_or_demote(2, &[bad_core], &[]),
            AdmitOutcome::Rejected
        );
        assert_eq!(*group.ranges.borrow(), [core]);
        assert_eq!(*group.demoted.borrow(), [(OPT_A, OPT_A + OPT_LEN)]);

        // A member with a small JIT range overlapping a small registered library demotes only that
        // library while keeping the core shared.
        let opt_c = src(0x7200_0000, 64 * 1024, 13);
        assert!(group.admit(1, &[core, opt_a, opt_c], &[]));
        assert_eq!(group.ranges.borrow().len(), 2);
        assert_eq!(
            group.admit_or_demote(2, &[core, opt_b], &[(0x7200_1000, 0x7200_2000)]),
            AdmitOutcome::Admitted
        );
        assert_eq!(*group.ranges.borrow(), [core]);
        assert!(
            group
                .demoted
                .borrow()
                .contains(&(0x7200_0000, 0x7200_0000 + 64 * 1024))
        );

        // Pre-carve wide span test: a group with a 100 MiB pre-carve span + 9 small libraries
        // still admits a post-carve member whose live `.text` matches 9/10 ranges and conflicts
        // on only 1 small library.
        let wide_core = src(0x6000_0000, 100 * 1024 * 1024, 200);
        let carved_core = src(0x6000_0000, 20 * 1024 * 1024, 200);
        let mut init_ranges = vec![wide_core];
        let mut member_layout = vec![carved_core];
        for i in 0..8u64 {
            let r = src(0x7000_0000 + i * 0x10_0000, 64 * 1024, 201 + i);
            init_ranges.push(r);
            member_layout.push(r);
        }
        let conflict_old = src(0x7900_0000, 256 * 1024, 250);
        let conflict_new = src(0x7900_0000, 256 * 1024, 251);
        init_ranges.push(conflict_old);
        member_layout.push(conflict_new);
        let Some(precarve_group) = test_code_group(2, 2, init_ranges) else {
            return;
        };
        assert_eq!(
            precarve_group.admit_or_demote(2, &member_layout, &[]),
            AdmitOutcome::Admitted
        );
        assert_eq!(precarve_group.ranges.borrow().len(), 9);
        assert_eq!(
            *precarve_group.demoted.borrow(),
            [(0x7900_0000, 0x7900_0000 + 256 * 1024)]
        );

        // Freshly exec'd member sharing only 1 tiny mapping against a 10-range group is rejected
        // rather than demoting the group's ranges.
        let tiny_other = src(0x7000_0000, 64 * 1024, 999);
        assert_eq!(
            precarve_group.admit_or_demote(3, &[carved_core, tiny_other], &[]),
            AdmitOutcome::Rejected
        );
        assert_eq!(precarve_group.ranges.borrow().len(), 9);
    }

    #[test]
    fn code_groups_demote_with_large_private_jit_reservation() {
        let src = |start: u64, len: u64, ino: u64| appine_engine::DbtSource {
            start,
            len,
            id: [1, ino, 0, 7, 8],
        };
        const CORE: u64 = 0x5555_5000_0000;
        const CORE_LEN: u64 = 4 * 1024 * 1024;
        const JIT_BASE: u64 = 0x5555_f000_0000;
        const JIT_LEN: u64 = 8 * 1024 * 1024;
        const BUILTINS: u64 = JIT_BASE + 0x20_0000;
        const BUILTINS_LEN: u64 = 64 * 1024;
        const OPT_A: u64 = 0x7fff_b000_0000;
        const OPT_LEN: u64 = 64 * 1024;
        const OPT_C: u64 = 0x7fff_c000_0000;
        const BIG_OPT: u64 = 0x7fff_d000_0000;
        const BIG_OPT_LEN: u64 = 2 * 1024 * 1024;

        let core = src(CORE, CORE_LEN, 10);
        let builtins = src(BUILTINS, BUILTINS_LEN, 10);
        let opt_a = src(OPT_A, OPT_LEN, 11);
        let opt_b = src(OPT_A, OPT_LEN, 12);
        let opt_c = src(OPT_C, OPT_LEN, 13);

        let Some(group) = test_code_group(3, 2, vec![core, builtins, opt_a, opt_c]) else {
            return;
        };

        // A V8-like member reserves an 8 MiB `rwxp` JIT range (> `core`'s 4 MiB) that overlaps the
        // 64 KiB `builtins` slice while also colliding on a 64 KiB `.so` (`opt_b` over `opt_a`).
        // The member still shares >50% of its file-backed `layout` and demotes <25% of the group,
        // so it must stay admitted with only `builtins` and `opt_a` demoted.
        assert_eq!(
            group.admit_or_demote(2, &[core, opt_b, opt_c], &[(JIT_BASE, JIT_BASE + JIT_LEN)]),
            AdmitOutcome::Admitted
        );
        assert_eq!(*group.ranges.borrow(), [core, opt_c]);
        assert_eq!(
            *group.demoted.borrow(),
            [
                (BUILTINS, BUILTINS + BUILTINS_LEN),
                (OPT_A, OPT_A + OPT_LEN),
            ]
        );
        assert!(
            group
                .claims
                .borrow()
                .contains(&(2, JIT_BASE, JIT_BASE + JIT_LEN))
        );
        assert!(group.claims.borrow().contains(&(2, OPT_A, OPT_A + OPT_LEN)));

        // File-backed member-layout gate still rejects a member whose unshared file-backed code
        // exceeds 50% of its own `layout`.
        let huge_unshared = src(OPT_C, 5 * 1024 * 1024, 99);
        assert_eq!(
            group.admit_or_demote(3, &[core, huge_unshared], &[]),
            AdmitOutcome::Rejected
        );
        assert_eq!(*group.ranges.borrow(), [core, opt_c]);

        // Demotion budget gate (<= 25% of shared universe) still rejects a private JIT range that
        // overlaps a large registered library.
        let big_opt = src(BIG_OPT, BIG_OPT_LEN, 14);
        assert!(group.admit(1, &[core, opt_c, big_opt], &[]));
        assert_eq!(
            group.admit_or_demote(4, &[core, opt_c], &[(BIG_OPT, BIG_OPT + BIG_OPT_LEN)]),
            AdmitOutcome::Rejected
        );
        assert!(group.ranges.borrow().contains(&big_opt));
    }

    #[test]
    fn code_group_demotion_and_rejoin_end_to_end() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        if appine_engine::DbtSpace::new(0, appine_engine::DbtRegs::Default).is_none() {
            return;
        }
        let make_prog = |name: &std::ffi::CStr, size: u64, imm: u16| {
            let mut f = appine_hal::memfd(name).unwrap();
            let mut buf = vec![0u8; size as usize];
            let insns = [0xd280_0000u32 | ((imm as u32) << 5), 0xd400_0001u32];
            for (i, w) in insns.iter().enumerate() {
                buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
            f.write_all(&buf).unwrap();
            f
        };
        const CORE_SIZE: u64 = 16 * PAGE_SIZE;
        const CORE_ADDR: u64 = 0x4100_0000;
        const LIB_ADDR: u64 = 0x5100_0000;
        let core_f = make_prog(c"cg-e2e-core", CORE_SIZE, 10);
        let lib_a = make_prog(c"cg-e2e-liba", PAGE_SIZE, 42);
        let lib_b = make_prog(c"cg-e2e-libb", PAGE_SIZE, 99);
        let lib_c = make_prog(c"cg-e2e-libc", PAGE_SIZE, 77);

        let rx = prot::READ | prot::EXEC;
        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        let map_trusted = |mm: &mut Mm, addr: u64, len: u64, fd: i32, ino: u64, file_size: u64| {
            mm.mmap(addr, len, rx, fixed, Some((fd, 0, false))).unwrap();
            let v = mm.vmas.get_mut(&addr).unwrap();
            v.file_id = Some((88, ino, 0));
            v.content = Some((1234, file_size));
            v.disk_content = Some((1234, 5678, file_size));
        };
        let run_at = |mm: &Mm, cs: &CodeSpace, pc: u64| -> (u64, appine_engine::DbtStats) {
            let mut cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
            cpu.state_mut().pc = pc;
            let mut dbt = appine_engine::Dbt::attach(&cs.space, cs.tag).unwrap();
            assert_eq!(dbt.run(&mut cpu), appine_engine::Exit::Svc { imm: 0 });
            (cpu.state().x[0], dbt.stats())
        };

        let key = 0x5a5a_0000_0000_8802u64;
        let groups: CodeGroups = RefCell::new(Vec::new());

        // Part 1: Two members share `core` + `lib_a`; member 2 replaces `lib_a` with `lib_b`
        // (1/16 of shared bytes). Member 2 stays in the group, `lib_a` is demoted, and both
        // members execute their own code at `LIB_ADDR` while still sharing `CORE_ADDR`.
        let mut mm1 = Mm::new();
        mm1.exe = Some(key);
        map_trusted(
            &mut mm1,
            CORE_ADDR,
            CORE_SIZE,
            core_f.as_raw_fd(),
            201,
            CORE_SIZE,
        );
        map_trusted(
            &mut mm1,
            LIB_ADDR,
            PAGE_SIZE,
            lib_a.as_raw_fd(),
            202,
            PAGE_SIZE,
        );
        let cs1 = mm1.code_space(&groups, None).unwrap();
        let lib_a_disk = Mm::disk_source(LIB_ADDR, &mm1.vmas[&LIB_ADDR]).unwrap();
        let core_disk = Mm::disk_source(CORE_ADDR, &mm1.vmas[&CORE_ADDR]).unwrap();
        assert!(mm1.accepts_disk_load(&cs1, core_disk));
        assert!(mm1.accepts_disk_load(&cs1, lib_a_disk));
        assert_eq!(run_at(&mm1, &cs1, CORE_ADDR).0, 10);
        assert_eq!(run_at(&mm1, &cs1, LIB_ADDR).0, 42);

        let mut mm2 = Mm::new();
        mm2.exe = Some(key);
        map_trusted(
            &mut mm2,
            CORE_ADDR,
            CORE_SIZE,
            core_f.as_raw_fd(),
            201,
            CORE_SIZE,
        );
        map_trusted(
            &mut mm2,
            LIB_ADDR,
            PAGE_SIZE,
            lib_a.as_raw_fd(),
            202,
            PAGE_SIZE,
        );
        let cs2 = mm2.code_space(&groups, None).unwrap();
        assert!(Arc::ptr_eq(&cs1.space, &cs2.space));
        let (x2_core, st2_core) = run_at(&mm2, &cs2, CORE_ADDR);
        assert_eq!((x2_core, st2_core.blocks), (10, 0));
        let (x2_lib0, st2_lib0) = run_at(&mm2, &cs2, LIB_ADDR);
        assert_eq!((x2_lib0, st2_lib0.blocks), (42, 0));

        // Member 2 remaps `LIB_ADDR` to `lib_b` and syncs.
        map_trusted(
            &mut mm2,
            LIB_ADDR,
            PAGE_SIZE,
            lib_b.as_raw_fd(),
            203,
            PAGE_SIZE,
        );
        mm2.sync_except(None);
        assert!(mm2.code_group.is_some(), "member 2 must remain grouped");
        assert!(Arc::ptr_eq(
            &cs1.space,
            &mm2.code_space(&groups, None).unwrap().space
        ));
        // Demoted `lib_a` is no longer accepted for shared disk-cache prewarm, while `core` is.
        assert!(mm1.accepts_disk_load(&cs1, core_disk));
        assert!(!mm1.accepts_disk_load(&cs1, lib_a_disk));
        let (x1_lib, _) = run_at(&mm1, &cs1, LIB_ADDR);
        let (x2_lib, _) = run_at(&mm2, &cs2, LIB_ADDR);
        assert_eq!(x1_lib, 42);
        assert_eq!(x2_lib, 99);
        // Core remained shared (zero new blocks translated at CORE_ADDR).
        assert_eq!(run_at(&mm2, &cs2, CORE_ADDR).1.blocks, 0);

        // Part 2: An early-diverging process (`mm3`) joins group 1 with only 1 tiny page of
        // `core`, then maps a conflicting library at `CORE_ADDR` (>25%): it leaves group 1
        // WITHOUT becoming `unshareable`, founds group 2, and a sibling (`mm4`) with the same
        // layout joins group 2.
        let mut mm3 = Mm::new();
        mm3.exe = Some(key);
        map_trusted(
            &mut mm3,
            CORE_ADDR,
            PAGE_SIZE,
            core_f.as_raw_fd(),
            201,
            CORE_SIZE,
        );
        let cs3_a = mm3.code_space(&groups, None).unwrap();
        assert!(Arc::ptr_eq(&cs1.space, &cs3_a.space));
        map_trusted(
            &mut mm3,
            CORE_ADDR,
            PAGE_SIZE,
            lib_c.as_raw_fd(),
            204,
            PAGE_SIZE,
        );
        mm3.sync_except(None);
        assert!(mm3.code_group.is_none());
        assert!(
            !mm3.unshareable,
            "first multi-member leave must allow founding a new group"
        );
        assert_eq!(mm3.group_leaves, 1);
        let cs3_b = mm3.code_space(&groups, None).unwrap();
        assert!(!Arc::ptr_eq(&cs1.space, &cs3_b.space));
        assert!(mm3.code_group.is_some(), "mm3 must found a second group");

        let mut mm4 = Mm::new();
        mm4.exe = Some(key);
        map_trusted(
            &mut mm4,
            CORE_ADDR,
            PAGE_SIZE,
            lib_c.as_raw_fd(),
            204,
            PAGE_SIZE,
        );
        let cs4 = mm4.code_space(&groups, None).unwrap();
        assert!(
            Arc::ptr_eq(&cs3_b.space, &cs4.space),
            "mm4 must join group 2"
        );
        assert_eq!(mm4.code_group.as_ref().unwrap().members.get(), 2);

        // Part 3: Leaving a second multi-member group latches `unshareable = true` so a process
        // cannot churn through groups indefinitely.
        map_trusted(
            &mut mm3,
            CORE_ADDR,
            PAGE_SIZE,
            lib_b.as_raw_fd(),
            203,
            PAGE_SIZE,
        );
        mm3.sync_except(None);
        assert!(mm3.code_group.is_none());
        assert_eq!(mm3.group_leaves, CodeGroup::MAX_GROUP_LEAVES);
        assert!(mm3.unshareable);
    }

    #[test]
    fn private_exec_mprotect_bypasses_full_sync_while_updating_code_group_claims() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        if appine_engine::DbtSpace::new(0, appine_engine::DbtRegs::Default).is_none() {
            return;
        }
        let make_prog = |name: &std::ffi::CStr, size: u64, imm: u16| {
            let mut f = appine_hal::memfd(name).unwrap();
            let mut buf = vec![0u8; size as usize];
            let insns = [0xd280_0000u32 | ((imm as u32) << 5), 0xd400_0001u32];
            for (i, w) in insns.iter().enumerate() {
                buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
            f.write_all(&buf).unwrap();
            f
        };
        let write_jit = |mm: &mut Mm, addr: u64, imm: u16| {
            let insns = [0xd280_0000u32 | ((imm as u32) << 5), 0xd400_0001u32];
            let mut bytes = [0u8; 8];
            bytes[0..4].copy_from_slice(&insns[0].to_le_bytes());
            bytes[4..8].copy_from_slice(&insns[1].to_le_bytes());
            mm.write(UserSlice::new(addr, 8), &bytes).unwrap();
        };
        const CORE_SIZE: u64 = 16 * PAGE_SIZE;
        const CORE_ADDR: u64 = 0x4200_0000;
        const LIB_ADDR: u64 = 0x5200_0000;
        const JIT_ADDR: u64 = 0x6200_0000;
        const JIT_LEN: u64 = 4 * PAGE_SIZE;
        const VDSO_ADDR: u64 = 0x6300_0000;
        let core_f = make_prog(c"jit-bypass-core", CORE_SIZE, 10);
        let lib_a = make_prog(c"jit-bypass-liba", PAGE_SIZE, 42);
        let lib_b = make_prog(c"jit-bypass-libb", PAGE_SIZE, 77);

        let rx = prot::READ | prot::EXEC;
        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        let map_trusted = |mm: &mut Mm, addr: u64, len: u64, fd: i32, ino: u64, file_size: u64| {
            mm.mmap(addr, len, rx, fixed, Some((fd, 0, false))).unwrap();
            let v = mm.vmas.get_mut(&addr).unwrap();
            v.file_id = Some((89, ino, 0));
            v.content = Some((1234, file_size));
            v.disk_content = Some((1234, 5678, file_size));
        };

        let key = 0x5a5a_0000_0000_8803u64;
        let groups: CodeGroups = RefCell::new(Vec::new());
        let cache = Arc::new(DbtDiskCache::new(
            std::env::temp_dir().join(format!("appine-mm-jit-bypass-{}", std::process::id())),
        ));
        let make_member = || {
            let mut mm = Mm::new();
            mm.exe = Some(key);
            map_trusted(
                &mut mm,
                CORE_ADDR,
                CORE_SIZE,
                core_f.as_raw_fd(),
                301,
                CORE_SIZE,
            );
            map_trusted(
                &mut mm,
                LIB_ADDR,
                PAGE_SIZE,
                lib_a.as_raw_fd(),
                302,
                PAGE_SIZE,
            );
            mm
        };

        let mut mm1 = make_member();
        let cs1 = mm1.code_space(&groups, Some(&cache)).unwrap();
        let group = mm1.code_group.clone().unwrap();
        let tag1 = mm1.code_tag;
        assert_eq!(mm1.take_disk_loads().map(|d| d.sources.len()), Some(2));
        mm1.sync_except(None);
        assert!(group.claims.borrow().is_empty());

        // 1. SpiderMonkey-style anonymous RW -> RX mprotect bypasses full `exec_changes.full`
        // while preserving `code_ranges` invalidation and updating `group.claims` incrementally.
        mm1.map_anonymous(JIT_ADDR, JIT_LEN, RW).unwrap();
        write_jit(&mut mm1, JIT_ADDR, 11);
        mm1.mprotect(JIT_ADDR, JIT_LEN, rx).unwrap();
        assert!(!mm1.exec_changes.full);
        assert_eq!(
            mm1.exec_changes.private,
            [PrivateExecChange::Added(JIT_ADDR, JIT_ADDR + JIT_LEN)]
        );
        assert_eq!(mm1.code_ranges, [(JIT_ADDR, JIT_LEN)]);
        assert!(mm1.needs_sync());

        let code_gen0 = mm1.generations().code.load(Ordering::SeqCst);
        mm1.sync_except(None);
        assert!(!mm1.needs_sync());
        assert_eq!(mm1.generations().code.load(Ordering::SeqCst), code_gen0 + 1);
        assert!(mm1.take_disk_loads().is_none());
        assert_eq!(
            *group.claims.borrow(),
            [(tag1, JIT_ADDR, JIT_ADDR + JIT_LEN)]
        );

        // Execute JIT block, flip RX -> RW, rewrite instructions, flip RW -> RX, invalidate, and
        // verify Tier 1 runs the updated code.
        let mut cpu = unsafe { appine_engine::Cpu::new(mm1.mmu()) };
        let mut dbt = appine_engine::Dbt::attach(&cs1.space, cs1.tag).unwrap();
        cpu.state_mut().pc = JIT_ADDR;
        assert_eq!(dbt.run(&mut cpu), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[0], 11);

        // Partial split RX -> RW on the middle two pages splits the claim cleanly.
        let mid = JIT_ADDR + PAGE_SIZE;
        mm1.mprotect(mid, 2 * PAGE_SIZE, RW).unwrap();
        assert!(!mm1.exec_changes.full);
        assert_eq!(
            mm1.exec_changes.private,
            [PrivateExecChange::Removed(mid, mid + 2 * PAGE_SIZE)]
        );
        mm1.sync_except(None);
        let mut claims: Vec<_> = group.claims.borrow().clone();
        claims.sort_unstable();
        assert_eq!(
            claims,
            [
                (tag1, JIT_ADDR, mid),
                (tag1, mid + 2 * PAGE_SIZE, JIT_ADDR + JIT_LEN),
            ]
        );

        // Re-enabling RX coalesces back into a single claim interval.
        mm1.mprotect(mid, 2 * PAGE_SIZE, rx).unwrap();
        assert!(!mm1.exec_changes.full);
        mm1.sync_except(None);
        assert_eq!(
            *group.claims.borrow(),
            [(tag1, JIT_ADDR, JIT_ADDR + JIT_LEN)]
        );

        // Rewrite JIT_ADDR via RX -> RW -> RX and verify code_log invalidates the cached block.
        let gen_before = mm1.generations().code.load(Ordering::SeqCst);
        mm1.mprotect(JIT_ADDR, PAGE_SIZE, RW).unwrap();
        mm1.sync_except(None);
        write_jit(&mut mm1, JIT_ADDR, 55);
        mm1.mprotect(JIT_ADDR, PAGE_SIZE, rx).unwrap();
        assert!(!mm1.exec_changes.full);
        mm1.sync_except(None);
        let gen_after = mm1.generations().code.load(Ordering::SeqCst);
        assert!(gen_after > gen_before);
        for (start, len) in mm1
            .code_log
            .lock()
            .unwrap()
            .since(gen_before, gen_after)
            .unwrap()
        {
            dbt.invalidate(&cpu, start, len);
        }
        cpu.state_mut().pc = JIT_ADDR;
        assert_eq!(dbt.run(&mut cpu), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[0], 55);
        drop(dbt);

        // 2. Cross-member claim protection: member 2 joins and maps a trusted file at `JIT_ADDR`
        // (overlapping member 1's incrementally-added claim). `JIT_ADDR` must NOT enter `ranges`.
        let mut mm2 = make_member();
        let cs2 = mm2.code_space(&groups, Some(&cache)).unwrap();
        assert!(Arc::ptr_eq(&cs1.space, &cs2.space));
        let tag2 = mm2.code_tag;
        map_trusted(
            &mut mm2,
            JIT_ADDR,
            PAGE_SIZE,
            lib_b.as_raw_fd(),
            303,
            PAGE_SIZE,
        );
        assert!(
            mm2.exec_changes.full,
            "PrivateFile mmap must trigger full check"
        );
        mm2.sync_except(None);
        assert!(
            group.ranges.borrow().iter().all(|r| r.start != JIT_ADDR),
            "trusted mapping overlapping peer's incremental JIT claim must not enter shared ranges"
        );
        assert!(
            group
                .claims
                .borrow()
                .contains(&(tag2, JIT_ADDR, JIT_ADDR + PAGE_SIZE))
        );

        // 3. Conflict fallback: member 2 replaces `LIB_ADDR` (a registered shared range) with an
        // anonymous JIT mapping and flips it RX. `apply_private_changes` must detect the overlap
        // with `group.ranges` and fall back to full `admit_or_demote`, demoting `LIB_ADDR`.
        mm2.munmap(LIB_ADDR, PAGE_SIZE).unwrap();
        assert!(mm2.exec_changes.full);
        mm2.sync_except(None);
        mm2.map_anonymous(LIB_ADDR, PAGE_SIZE, RW).unwrap();
        mm2.mprotect(LIB_ADDR, PAGE_SIZE, rx).unwrap();
        assert!(!mm2.exec_changes.full);
        assert_eq!(
            mm2.exec_changes.private,
            [PrivateExecChange::Added(LIB_ADDR, LIB_ADDR + PAGE_SIZE)]
        );
        mm2.sync_except(None);
        assert!(mm2.code_group.is_some());
        assert!(
            group.ranges.borrow().iter().all(|r| r.start != LIB_ADDR),
            "conflicting private JIT range must demote the overlapped shared range"
        );
        assert!(
            group
                .demoted
                .borrow()
                .contains(&(LIB_ADDR, LIB_ADDR + PAGE_SIZE))
        );
        assert!(
            group
                .claims
                .borrow()
                .iter()
                .any(|&(t, s, e)| t == tag2 && s <= LIB_ADDR && LIB_ADDR + PAGE_SIZE <= e)
        );

        // 4. vDSO and PrivateFile mprotect MUST still set `exec_changes.full = true`.
        let vdso_len = (crate::vdso::image().len() as u64).next_multiple_of(PAGE_SIZE);
        mm1.map_anonymous(VDSO_ADDR, vdso_len, rx).unwrap();
        mm1.vdso = VDSO_ADDR;
        mm1.sync_except(None);
        mm1.mprotect(VDSO_ADDR, vdso_len, RW).unwrap();
        assert!(mm1.exec_changes.full, "vDSO mprotect must set full check");
        mm1.sync_except(None);

        mm1.mprotect(CORE_ADDR, PAGE_SIZE, prot::READ).unwrap();
        assert!(
            mm1.exec_changes.full,
            "PrivateFile mprotect must set full check"
        );
        mm1.sync_except(None);
    }

    #[test]
    fn read_back_across_pages() {
        let mut mm = Mm::new();
        mm.map_anonymous(0x10000, 2 * PAGE_SIZE, RW).unwrap();
        let data: Vec<u8> = (0..100).collect();
        let addr = 0x10000 + PAGE_SIZE - 50;
        mm.write_kernel(addr, &data).unwrap();
        let mut back = vec![0; data.len()];
        mm.read(UserSlice::new(addr, data.len()), &mut back)
            .unwrap();
        assert_eq!(back, data);
        mm.write_kernel(addr, b"hello\0").unwrap();
        assert_eq!(mm.read_cstr(addr, 64).unwrap(), b"hello");
        assert_eq!(mm.read_cstr(addr, 3), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn read_requires_mapping_and_permission() {
        let mut mm = Mm::new();
        mm.map_anonymous(0x10000, PAGE_SIZE, prot::EXEC).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            mm.read(UserSlice::new(0x10000, 8), &mut buf),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            mm.read(UserSlice::new(0x20000, 8), &mut buf),
            Err(Errno::EFAULT)
        );
    }

    #[test]
    fn mmap_munmap_mprotect_split_vmas() {
        let mut mm = Mm::new();
        let a = mm
            .mmap(
                0,
                4 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        assert!(a + 4 * PAGE_SIZE <= mm.mmap_top);
        mm.write_kernel(a + 3 * PAGE_SIZE, b"tail").unwrap();

        // Punch out a page in the middle: both sides stay usable with their data intact; the host
        // memory is released only after the shootdown
        mm.munmap(a + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert!(std::mem::take(&mut mm.dirty));
        assert_eq!(mm.graveyard.len(), 1);
        // Almost the whole address space is unmapped: succeeds at once and does nothing
        mm.munmap(mmap_min(), a - mmap_min()).unwrap();
        assert!(!mm.dirty);
        assert_eq!(mm.vmas.len(), 2);
        assert!(mm.mmu().translate(a + PAGE_SIZE, 0).is_none());
        let mut buf = [0u8; 4];
        mm.read(UserSlice::new(a + 3 * PAGE_SIZE, 4), &mut buf)
            .unwrap();
        assert_eq!(&buf, b"tail");

        // mprotect across a hole fails; carve a read-only page out of a complete mapping
        assert_eq!(
            mm.mprotect(a, 3 * PAGE_SIZE, prot::READ),
            Err(Errno::ENOMEM)
        );
        mm.mprotect(a + 2 * PAGE_SIZE, PAGE_SIZE, prot::READ)
            .unwrap();
        assert!(mm.mmu().translate(a + 2 * PAGE_SIZE, prot::WRITE).is_none());
        assert!(mm.mmu().translate(a + 3 * PAGE_SIZE, prot::WRITE).is_some());
        assert_eq!(mm.vmas.len(), 3);

        // MAP_FIXED replaces existing mappings; NOREPLACE does not
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        assert_eq!(mm.mmap(a, 2 * PAGE_SIZE, RW, fixed, None).unwrap(), a);
        let noreplace = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED_NOREPLACE;
        assert_eq!(
            mm.mmap(a, PAGE_SIZE, RW, noreplace, None),
            Err(Errno::EEXIST)
        );
    }

    #[test]
    fn munmap_demotes_only_partial_superpages_across_vma_splits() {
        let p = PAGE_SIZE;
        let leaf = LEAF_SPAN;
        let base = leaf;
        for (span, lo, hi, tables) in [
            (leaf, 0, p, 1),
            (leaf, leaf - p, leaf, 1),
            (leaf, p, 3 * p, 1),
            (3 * leaf, p, 3 * leaf - p, 2),
            (leaf, 0, leaf, 0),
        ] {
            let mut mm = Mm::new();
            mm.map_anonymous(base, span, RW).unwrap();
            for offset in (0..span).step_by(leaf as usize) {
                assert!(mm.fault_in(base + offset, prot::WRITE));
            }
            let host = mm.vmas[&base].host;
            let before = mm.mmu.table_bytes();
            if lo == 0 && hi == leaf {
                mm.set_dontdump(base + p, p, true).unwrap();
                assert_eq!(mm.vmas.len(), 3);
            }
            mm.munmap(base + lo, hi - lo).unwrap();
            assert_eq!(mm.mmu.table_bytes(), before + tables * p);
            let kept: Vec<_> = [(base, lo), (base + hi, span - hi)]
                .into_iter()
                .filter(|&(_, len)| len != 0)
                .collect();
            assert_eq!(
                mm.vmas.iter().map(|(&s, v)| (s, v.len)).collect::<Vec<_>>(),
                kept
            );
            for offset in (0..span).step_by(p as usize) {
                let va = base + offset;
                if (lo..hi).contains(&offset) {
                    assert_eq!(mm.mmu.next_present(va, va + p), va + p);
                } else {
                    assert_eq!(
                        mm.mmu.translate(va, RW),
                        Some(unsafe { host.add(offset as usize) })
                    );
                }
            }
        }
    }

    #[test]
    fn only_executable_changes_invalidate_translations() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let rx = prot::READ | prot::EXEC;
        let data = mm.mmap(0, 2 * PAGE_SIZE, RW, anon, None).unwrap();
        let code = mm.mmap(0, 2 * PAGE_SIZE, rx, anon, None).unwrap();
        // Changes to data pages need only a TLB flush
        mm.munmap(data, PAGE_SIZE).unwrap();
        mm.mprotect(data + PAGE_SIZE, PAGE_SIZE, prot::READ)
            .unwrap();
        mm.mprotect(code, PAGE_SIZE, rx).unwrap();
        assert!(std::mem::take(&mut mm.dirty) && mm.code_ranges.is_empty());
        // Only adding permissions: no TLB flush needed
        mm.mprotect(data + PAGE_SIZE, PAGE_SIZE, RW).unwrap();
        assert!(!mm.dirty);
        // A code page loses execute permission (before a W^X JIT rewrites code) or is torn down:
        // the translations of those pages must be invalidated
        mm.mprotect(code, PAGE_SIZE, RW).unwrap();
        assert_eq!(std::mem::take(&mut mm.code_ranges), [(code, PAGE_SIZE)]);
        mm.munmap(code + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(mm.code_ranges, [(code + PAGE_SIZE, PAGE_SIZE)]);
    }

    #[test]
    fn code_log_reports_missed_ranges() {
        let mut log = CodeLog::default();
        log.push(1, &[(0x1000, 0x1000)]);
        log.push(2, &[(0x5000, 0x2000), (0x9000, 0x1000)]);
        assert_eq!(log.since(0, 2).unwrap().len(), 3);
        assert_eq!(
            log.since(1, 2),
            Some(vec![(0x5000, 0x2000), (0x9000, 0x1000)])
        );
        // Ranges recorded after the generation read do not count
        assert_eq!(log.since(0, 1), Some(vec![(0x1000, 0x1000)]));
        let last = CodeLog::GENERATIONS + 36;
        for g in 3..=last {
            log.push(g, &[(g << 12, 0x1000)]);
        }
        // Records too old have been pushed out: only a full flush is possible
        assert_eq!(log.since(0, last), None);
        assert_eq!(log.since(last - 1, last), Some(vec![(last << 12, 0x1000)]));
    }

    #[test]
    fn fork_copies_private_and_shares_shared_mappings() {
        let mut mm = Mm::new();
        let private = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        let shared = mm
            .mmap(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_SHARED | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        mm.write_kernel(private + PAGE_SIZE, b"parent").unwrap();
        let child = mm.fork().unwrap();
        let child = child.borrow();
        mm.write_kernel(private + PAGE_SIZE, b"PARENT").unwrap();
        mm.write_kernel(shared, b"both").unwrap();
        let mut buf = [0u8; 6];
        child
            .read(UserSlice::new(private + PAGE_SIZE, 6), &mut buf)
            .unwrap();
        assert_eq!(&buf, b"parent");
        child
            .read(UserSlice::new(shared, 4), &mut buf[..4])
            .unwrap();
        assert_eq!(&buf[..4], b"both");
        // Mappings are allocated top down: right above private is the upper bound of the mmap
        // area, with nothing mapped
        assert!(child.is_mapped(private) && !child.is_mapped(private + 2 * PAGE_SIZE));
    }

    #[test]
    fn usage_counts_shared_memory_once() {
        let mut mm = Mm::new();
        let private = mm
            .mmap(
                0,
                8 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        let shared = mm
            .mmap(
                0,
                4 * PAGE_SIZE,
                RW,
                flags::MAP_SHARED | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        for i in 0..8 {
            mm.write_kernel(private + i * PAGE_SIZE, b"p").unwrap();
        }
        for i in 0..4 {
            mm.write_kernel(shared + i * PAGE_SIZE, b"s").unwrap();
        }
        let usage = |spaces: &[&Mm]| {
            let mut u = Usage::default();
            for &mm in spaces {
                u.add(mm);
            }
            u.pages()
        };
        let alone = usage(&[&mm]);
        assert_eq!(alone, mm.resident_pages());
        assert!(alone >= 12);
        // After fork the child borrows the private pages and maps the same shared memory: each
        // process counts them, together they count once
        let child = mm.fork().unwrap();
        assert!(mm.resident_pages() + child.borrow().resident_pages() >= 2 * alone);
        assert_eq!(usage(&[&mm, &child.borrow()]), alone);
        // A page the child writes becomes its own copy, which counts as well
        child
            .borrow_mut()
            .write_kernel(private + 3 * PAGE_SIZE, b"c")
            .unwrap();
        assert_eq!(usage(&[&mm, &child.borrow()]), alone + 1);
    }

    #[test]
    fn fork_skips_only_never_written_anonymous_mappings() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        // A V8-style reservation: PROT_NONE plus MAP_NORESERVE, then part of it made writable
        let reserved = mm
            .mmap(0, 1 << 33, 0, anon | flags::MAP_NORESERVE, None)
            .unwrap();
        mm.mprotect(reserved, PAGE_SIZE, RW).unwrap();
        mm.write_kernel(reserved, b"heap").unwrap();
        // Permissions removed after writing: the contents remain, so fork must copy them
        let hidden = mm.mmap(0, PAGE_SIZE, RW, anon, None).unwrap();
        mm.write_kernel(hidden, b"kept").unwrap();
        mm.mprotect(hidden, PAGE_SIZE, 0).unwrap();
        // Mapped read-only like the loader does, then written by the kernel
        let text = mm.mmap(0, PAGE_SIZE, prot::READ, anon, None).unwrap();
        mm.write_kernel(text, b"code").unwrap();
        let child = mm.fork().unwrap();
        let mut child = child.borrow_mut();
        let mut buf = [0u8; 4];
        child.read(UserSlice::new(reserved, 4), &mut buf).unwrap();
        assert_eq!(&buf, b"heap");
        child.read(UserSlice::new(text, 4), &mut buf).unwrap();
        assert_eq!(&buf, b"code");
        // PROT_NONE pages are not in the page table, and the contents are still there once
        // permissions are added back
        assert!(child.mmu().translate(hidden, 0).is_none());
        assert!(child.mmu().translate(reserved + PAGE_SIZE, 0).is_none());
        child.mprotect(hidden, PAGE_SIZE, prot::READ).unwrap();
        child.read(UserSlice::new(hidden, 4), &mut buf).unwrap();
        assert_eq!(&buf, b"kept");
        assert!(!child.vmas[&(reserved + PAGE_SIZE)].written.get());
    }

    #[test]
    fn fill_reads_ahead_after_pages_read() {
        let host = appine_hal::memfd(c"appine-mm-fill").unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let f = Fill::new(host, 2048 * PAGE_SIZE, source);
        let window = |page: u64| {
            let (off, len) = f.window(page).unwrap();
            f.store((off, len), &vec![0u8; len as usize], false)
                .unwrap();
            (off / PAGE_SIZE, len / PAGE_SIZE)
        };
        // Around the first fault, then twice as much where it ended
        assert_eq!(window(0), (0, 32));
        assert_eq!(window(32), (32, 64));
        assert_eq!(window(500), (484, 32));
        // Right after 96 pages read: twice that, though the last read was elsewhere
        assert_eq!(window(96), (96, 192));
        // Up to the pages read further on
        assert_eq!(window(288), (288, 196));
        assert_eq!(window(1000), (984, 32));
        assert_eq!(f.window(100), None);
        assert_eq!(f.window(2048), None);
    }

    #[test]
    fn mapped_writeback_acknowledges_only_the_bytes_sent() {
        use std::os::unix::fs::FileExt;
        let host = appine_hal::memfd(c"appine-fill-writeback").unwrap();
        host.set_len(4).unwrap();
        let pages = FillPages::new(host, 4);
        pages.store((0, PAGE_SIZE), b"abcd", false).unwrap();
        pages.track(0, 1).unwrap();
        pages.host.write_all_at(b"ABCD", 0).unwrap();
        let sent = pages.dirty_runs(0).unwrap();
        assert_eq!(sent, [(0, b"ABCD".to_vec())]);
        // A short reply, with another mapped store while the request was outstanding.
        pages.host.write_all_at(b"X", 0).unwrap();
        pages.acknowledge(0, &sent[0].1[..2]);
        let mut daemon = *b"ABcd";
        pages.overlay(0, &mut daemon).unwrap();
        assert_eq!(&daemon, b"XBCD");
        let retry = pages.dirty_runs(0).unwrap();
        assert_eq!(retry, [(0, b"X".to_vec()), (2, b"CD".to_vec())]);
        for (offset, bytes) in retry {
            pages.acknowledge(offset, &bytes);
        }
        assert!(pages.dirty_runs(0).unwrap().is_empty());
        // Ordinary reads retain a fresh daemon reply for clean bytes.
        let mut external = *b"1234";
        pages.overlay(0, &mut external).unwrap();
        assert_eq!(&external, b"1234");
    }

    #[test]
    fn invalidated_pages_merge_pending_stores_with_short_refills() {
        use std::os::unix::fs::FileExt;
        let host = appine_hal::memfd(c"appine-fill-invalidate").unwrap();
        let size = 3 * PAGE_SIZE;
        host.set_len(size).unwrap();
        let pages = FillPages::new(host, size);
        pages
            .store((0, size), &vec![1; size as usize], false)
            .unwrap();
        pages.track(1, 2).unwrap();
        pages.host.write_all_at(b"abcdef", PAGE_SIZE).unwrap();
        pages.invalidate(1, 2);
        assert_eq!(pages.runs(0, 3), [(0, 1), (2, 3)]);
        // A descriptor write and a hole supersede local stores even while the page is stale.
        pages.written(PAGE_SIZE + 1, b"B").unwrap();
        pages.punch(PAGE_SIZE + 2, PAGE_SIZE + 3).unwrap();
        pages.store((PAGE_SIZE, PAGE_SIZE), b"XB", true).unwrap();
        let mut merged = [0; 8];
        pages.host.read_exact_at(&mut merged, PAGE_SIZE).unwrap();
        assert_eq!(&merged, b"aB\0def\0\0");
        assert_eq!(
            pages.dirty_runs(1).unwrap(),
            [(PAGE_SIZE, b"a".to_vec()), (PAGE_SIZE + 3, b"def".to_vec()),]
        );
        assert_eq!(pages.runs(0, 3), [(0, 3)]);
    }

    #[test]
    fn fill_short_read_records_only_complete_pages() {
        let size = 16 * PAGE_SIZE;
        let host = appine_hal::memfd(c"appine-mm-fill-short").unwrap();
        host.set_len(size).unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let f = Fill::new(host, size, source);
        let window = f.window(0).unwrap();
        assert_eq!(window, (0, 16 * PAGE_SIZE));
        // Short reply (2 pages + 500 bytes, not at EOF): only pages 0 and 1 become filled
        let short = vec![0x42u8; (2 * PAGE_SIZE + 500) as usize];
        f.store(window, &short, false).unwrap();
        assert!(f.has(0));
        assert!(f.has(1));
        assert!(!f.has(2));
        assert!(!f.has(15));
        assert_eq!(f.window_from(2), Some((2 * PAGE_SIZE, 14 * PAGE_SIZE)));
        // Partial-page reply with confirmed EOF marks only that page, not the rest of the window
        f.store((2 * PAGE_SIZE, 14 * PAGE_SIZE), &[0x77u8; 100], true)
            .unwrap();
        assert!(f.has(2));
        assert!(!f.has(3));
    }

    #[test]
    fn mremap_updates_shm_base_and_vdso_address() {
        let mut mm = Mm::new();
        let mem = SharedMemory::new(PAGE_SIZE).unwrap();
        let a = mm.attach_shm(None, &mem, RW, false, (1, 7)).unwrap();
        let dst = a - 4 * PAGE_SIZE;
        let moved = mm
            .mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, true, Some(dst))
            .unwrap();
        assert_eq!(moved, dst);
        assert_eq!(mm.fault_past_eof(dst + PAGE_SIZE, prot::READ), Some(true));
        assert_eq!(mm.shm_attachments((1, 7)), 1);
        assert_eq!(mm.detach_shm(a), Err(Errno::EINVAL));
        assert_eq!(mm.detach_shm(dst), Ok((1, 7)));
        assert!(!mm.is_mapped(dst + PAGE_SIZE));

        let vdso_len = (crate::vdso::image().len() as u64).next_multiple_of(PAGE_SIZE);
        let v0 = mm
            .mmap(
                0,
                vdso_len,
                prot::READ | prot::EXEC,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        mm.vdso = v0;
        let v1 = v0 - 4 * vdso_len;
        assert_eq!(
            mm.mremap(v0, vdso_len, vdso_len, true, Some(v1)).unwrap(),
            v1
        );
        assert_eq!(mm.vdso, v1);
        assert!(
            mm.regions()
                .iter()
                .any(|r| r.start == v1 && r.name.as_deref() == Some(b"[vdso]".as_slice()))
        );
        mm.munmap(v1, vdso_len).unwrap();
        assert_eq!(mm.vdso, 0);
    }

    #[test]
    fn prefill_pages_preserves_existing_entries_on_failure() {
        let mut mm = Mm::new();
        let a = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        mm.write(UserSlice::new(a, 4), b"keep").unwrap();
        mm.mprotect(a, 2 * PAGE_SIZE, 0).unwrap();
        // Simulate a failing prefill (unaligned host pointer returns EINVAL from fill_shared)
        let bad_host = NonNull::dangling();
        Mm::prefill_pages(&mut mm.mmu, a, bad_host, 2 * PAGE_SIZE, RW, false);
        // Existing prot-0 entry must still be in the page table (protect updates only present entries)
        mm.mmu
            .protect(a, 2 * PAGE_SIZE, appine_engine::prot::READ)
            .unwrap();
        assert!(mm.mmu().translate(a, appine_engine::prot::READ).is_some());
        mm.mprotect(a, 2 * PAGE_SIZE, prot::READ).unwrap();
        let mut buf = [0u8; 4];
        mm.read(UserSlice::new(a, 4), &mut buf).unwrap();
        assert_eq!(&buf, b"keep");
    }

    #[test]
    fn pagemap_marks_cow_lent_pages_non_exclusive() {
        const PRESENT: u64 = 1 << 63;
        const EXCLUSIVE: u64 = 1 << 56;
        let parent = Mm::new().into_shared();
        let a = parent
            .borrow_mut()
            .mmap(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        parent
            .borrow()
            .write(UserSlice::new(a, 4), b"abcd")
            .unwrap();
        assert_eq!(parent.borrow().pagemap(a, 1)[0], PRESENT | EXCLUSIVE);
        let child = parent.borrow_mut().fork().unwrap();
        // While lent to child, parent's pagemap entry must not report EXCLUSIVE
        let entry = parent.borrow().pagemap(a, 1)[0];
        assert_eq!(entry & PRESENT, PRESENT);
        assert_eq!(entry & EXCLUSIVE, 0);
        // Once child breaks CoW (writes its own copy), parent's page is exclusive again
        child.borrow().write(UserSlice::new(a, 4), b"wxyz").unwrap();
        assert_eq!(parent.borrow().pagemap(a, 1)[0], PRESENT | EXCLUSIVE);
    }

    #[test]
    fn remapped_fuse_pages_keep_the_daemon_offset() {
        let size = 2 * PAGE_SIZE;
        let host = appine_hal::memfd(c"appine-mm-fill").unwrap();
        host.set_len(size).unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let fill = Fill::new(host, size, source);
        let mut mm = Mm::new();
        let a = mm
            .mmap_fill(0, PAGE_SIZE, prot::READ, flags::MAP_SHARED, (fill, 0))
            .unwrap();
        mm.label(a, PAGE_SIZE, None, 42);
        mm.remap_file_pages(a, PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(mm.fill_wanted(a, prot::READ).unwrap().1, 1);
    }

    #[test]
    fn mappings_read_on_demand_map_only_pages_read() {
        let size = 100 * PAGE_SIZE + 100;
        let host = appine_hal::memfd(c"appine-mm-fill").unwrap();
        host.set_len(size).unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let fill = Fill::new(host, size, source);
        // The daemon's part: file page p holds p + 1
        let read = |f: &Fill, page: u64| {
            let (off, len) = f.window(page).unwrap();
            let mut data: Vec<u8> = (off / PAGE_SIZE..(off + len) / PAGE_SIZE)
                .flat_map(|p| [(p + 1) as u8; PAGE_SIZE as usize])
                .collect();
            data.truncate((size - off).min(len) as usize);
            f.store((off, len), &data, false).unwrap();
        };
        let mut mm = Mm::new();
        let len = 103 * PAGE_SIZE;
        let a = mm
            .mmap_fill(0, len, RW, flags::MAP_PRIVATE, (fill.clone(), 0))
            .unwrap();
        // Nothing has entries yet; a kernel access asks for the page it needs
        assert!(!mm.fault_in(a + 50 * PAGE_SIZE, prot::READ));
        let mut b = [0u8; 6];
        let at = |p: u64| UserSlice::new(a + p * PAGE_SIZE, 6);
        assert_eq!(mm.read(at(50), &mut b), Err(Errno::FUSE_RETRY));
        let (f, page) = take_wanted().unwrap();
        assert_eq!(page, 50);
        // Read-around: 32 pages centred on the fault
        assert_eq!(f.window(50), Some((34 * PAGE_SIZE, 32 * PAGE_SIZE)));
        read(&f, 50);
        mm.read(at(50), &mut b).unwrap();
        assert_eq!(b, [51; 6]);
        assert!(mm.fill_wanted(a + 65 * PAGE_SIZE, prot::READ).is_none());
        assert_eq!(
            mm.fill_wanted(a + 66 * PAGE_SIZE, prot::READ).unwrap().1,
            66
        );
        // A fault where the last read ended reads twice as much, up to the end of the file
        assert_eq!(fill.window(66), Some((66 * PAGE_SIZE, 35 * PAGE_SIZE)));
        read(&fill, 66);
        mm.read(UserSlice::new(a + 100 * PAGE_SIZE + 95, 6), &mut b)
            .unwrap();
        assert_eq!(b, [101, 101, 101, 101, 101, 0]);
        // Past the end of the file there is nothing to read: SIGBUS
        assert!(mm.fill_wanted(a + 101 * PAGE_SIZE, prot::READ).is_none());
        assert_eq!(
            mm.fault_past_eof(a + 101 * PAGE_SIZE, prot::READ),
            Some(true)
        );
        assert_eq!(mm.fault_past_eof(a + 10 * PAGE_SIZE, prot::READ), None);
        // Writes stay private and fork copies them; what either side reads reaches both
        mm.write(at(40), b"parent").unwrap();
        let child = mm.fork().unwrap();
        child.borrow().read(at(40), &mut b).unwrap();
        assert_eq!(&b, b"parent");
        assert_eq!(child.borrow().read(at(10), &mut b), Err(Errno::FUSE_RETRY));
        read(&take_wanted().unwrap().0, 10);
        child.borrow().read(at(10), &mut b).unwrap();
        assert_eq!(b, [11; 6]);
        mm.read(at(10), &mut b).unwrap();
        assert_eq!(b, [11; 6]);
        child.borrow().write(at(41), b"child!").unwrap();
        mm.read(at(41), &mut b).unwrap();
        assert_eq!(b, [42; 6]);
        // MADV_DONTNEED brings back what was read
        assert!(
            mm.discard(a + 40 * PAGE_SIZE, PAGE_SIZE)
                .unwrap()
                .is_empty()
        );
        mm.read(at(40), &mut b).unwrap();
        assert_eq!(b, [41; 6]);
        child.borrow().read(at(40), &mut b).unwrap();
        assert_eq!(&b, b"parent");
        // Grown by mremap, it goes on reading the same file
        let moved = mm
            .mremap(a + 90 * PAGE_SIZE, PAGE_SIZE, 8 * PAGE_SIZE, true, None)
            .unwrap();
        mm.read(UserSlice::new(moved + 5 * PAGE_SIZE, 6), &mut b)
            .unwrap();
        assert_eq!(b, [96; 6]);
        // A kernel write into a page not read asks for it first
        assert_eq!(
            mm.write_kernel(a + 33 * PAGE_SIZE, b"x"),
            Err(Errno::FUSE_RETRY)
        );
        assert_eq!(take_wanted().unwrap().1, 33);
    }

    #[test]
    fn private_store_mapping_keeps_its_pin_after_an_unpinned_elf_mapping() {
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("appine-mapping-pin-{}", std::process::id()));
        let object = std::fs::File::create_new(&path).unwrap();
        let pin = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        object.set_len(PAGE_SIZE).unwrap();
        let mut mm = Mm::new();
        mm.mmap(
            0,
            PAGE_SIZE,
            prot::READ,
            flags::MAP_PRIVATE,
            Some((object.as_raw_fd(), 0, false)),
        )
        .unwrap();
        appine_hal::flock(pin.as_raw_fd(), false, true).unwrap();
        let addr = mm
            .map(
                0,
                PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((pin.as_raw_fd(), 0, false)),
                Some(FileSource::PinnedStore),
            )
            .unwrap();
        drop(pin);
        let child = mm.fork().unwrap();
        mm.munmap(addr, PAGE_SIZE).unwrap();
        assert_eq!(
            appine_hal::flock(object.as_raw_fd(), true, false),
            Err(libc::EWOULDBLOCK)
        );
        child.borrow_mut().munmap(addr, PAGE_SIZE).unwrap();
        mm.sync_except(None);
        child.borrow_mut().sync_except(None);
        appine_hal::flock(object.as_raw_fd(), true, false).unwrap();
    }

    #[test]
    fn fork_never_reads_private_file_mappings_past_the_end() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("appine-mm-{}", std::process::id()));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&[7u8; 5000]).unwrap();
        let f = std::fs::File::open(&path).unwrap();
        let mut mm = Mm::new();
        // Map 3 pages of a file of only 5000 bytes: the last page lies entirely past the end of the
        // file, and touching it is SIGBUS
        let ro = mm
            .mmap(
                0,
                3 * PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, false)),
            )
            .unwrap();
        let rw = mm
            .mmap(
                0,
                3 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, false)),
            )
            .unwrap();
        mm.write_kernel(rw, b"parent").unwrap();
        let child = mm.fork().unwrap();
        let mut child = child.borrow_mut();
        let mut b = [0u8; 6];
        child
            .read(UserSlice::new(ro + 4000, 1), &mut b[..1])
            .unwrap();
        assert_eq!(b[0], 7);
        child.read(UserSlice::new(rw, 6), &mut b).unwrap();
        assert_eq!(&b, b"parent");
        // A shared read-only mapping copies first before becoming writable: the parent writes and
        // the child does not see it
        mm.mprotect(ro, PAGE_SIZE, RW).unwrap();
        mm.write(UserSlice::new(ro, 1), &[1]).unwrap();
        child.read(UserSlice::new(ro, 1), &mut b[..1]).unwrap();
        assert_eq!(b[0], 7);
        // Pages past the end of the file are not in the page table, and stay so after the copy
        for m in [&mut mm, &mut child] {
            for base in [ro, rw] {
                assert!(m.mmu().translate(base + PAGE_SIZE, prot::READ).is_some());
                assert!(m.mmu().translate(base + 2 * PAGE_SIZE, 0).is_none());
                assert_eq!(
                    m.fault_past_eof(base + 2 * PAGE_SIZE, prot::READ),
                    Some(true)
                );
                assert_eq!(m.fault_past_eof(base + PAGE_SIZE, prot::READ), None);
            }
        }
        // An executable file mapping gets its entries at once, but only up to the end of the file:
        // a 1 GB mapping has only two pages
        let exec = mm
            .mmap(
                0,
                1 << 30,
                prot::READ | prot::EXEC,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert!(mm.mmu().translate(exec + PAGE_SIZE, prot::EXEC).is_some());
        let end = exec + (1 << 30);
        assert_eq!(mm.mmu().next_present(exec + 2 * PAGE_SIZE, end), end);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fork_reuses_only_released_private_file_views() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        let page = appine_hal::page_size() as u64;
        let file = appine_hal::memfd(c"fork-view").unwrap();
        file.set_len(2 * page).unwrap();
        let mut mm = Mm::new();
        let addr = mm
            .mmap(
                0,
                2 * page,
                RW,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, true)),
            )
            .unwrap();
        mm.write(UserSlice::new(addr, 1), b"P").unwrap();
        let first = mm.fork().unwrap();
        let host = first.borrow().vmas[&addr].host;
        poke(&first, addr + page, b'C');
        let live = mm.fork().unwrap();
        assert_ne!(live.borrow().vmas[&addr].host, host);
        drop(first);
        file.write_at(b"F", page).unwrap();
        let next = mm.fork().unwrap();
        assert_eq!(next.borrow().vmas[&addr].host, host);
        for child in [&live, &next] {
            assert_eq!(byte(child, addr), b'P');
            assert_eq!(byte(child, addr + page), b'F');
        }
        // Deferred teardown (BKL path) returns the child's view only on release_unmapped.
        let before = UNMAPPING.load(Ordering::Relaxed);
        defer_unmaps();
        // Lazy UNMAPPED stays None until something is actually deferred.
        assert!(UNMAPPED.with_borrow(Option::is_none));
        drop(next);
        assert!(UNMAPPED.with_borrow(Option::is_some));
        assert!(UNMAPPING.load(Ordering::Relaxed) >= before + (2 * page) as usize);
        release_unmapped();
        assert_eq!(UNMAPPING.load(Ordering::Relaxed), before);
        assert!(UNMAPPED.with_borrow(Option::is_none));
        // An empty BKL hold never initializes UNMAPPED or mutates UNMAPPING.
        defer_unmaps();
        assert!(UNMAPPED.with_borrow(Option::is_none));
        release_unmapped();
        assert!(UNMAPPED.with_borrow(Option::is_none));
        assert_eq!(UNMAPPING.load(Ordering::Relaxed), before);
        let reused = mm.fork().unwrap();
        assert_eq!(reused.borrow().vmas[&addr].host, host);
    }

    #[test]
    fn eager_anon_adjacent_to_faulted_or_nonmergeable_stays_writable() {
        let page = appine_hal::page_size() as u64;
        let base = 4 * LEAF_SPAN;
        let mut mm = Mm::new();
        let map_page = |mm: &mut Mm, addr, prot| {
            let flags = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
            mm.mmap(addr, page, prot, flags, None).unwrap();
        };
        // Faulted RW anonymous mapping (like a library .bss).
        map_page(&mut mm, base + 2 * page, RW);
        mm.write(UserSlice::new(base + 2 * page, 1), b"B").unwrap();

        // New RW mapping immediately below the faulted one observes the neighbour's write,
        // inherits has_anon_vma and starts writable without a first-write trap.
        map_page(&mut mm, base + page, RW);
        assert!(mm.vmas[&(base + 2 * page)].has_anon_vma.get());
        assert!(mm.vmas[&(base + page)].has_anon_vma.get());
        assert_eq!(
            mm.mmu.translate(base + page, prot::WRITE).is_some(),
            anon_pagemap().is_some()
        );

        // New RW mapping adjacent only to a non-mergeable PROT_READ anon VMA also starts writable.
        map_page(&mut mm, base + 4 * page, prot::READ);
        map_page(&mut mm, base + 5 * page, RW);
        assert!(!mm.vmas[&(base + 5 * page)].has_anon_vma.get());
        assert_eq!(
            mm.mmu.translate(base + 5 * page, prot::WRITE).is_some(),
            anon_pagemap().is_some()
        );

        // Adding a second untouched mergeable RW neighbour freezes write probing on both so a
        // first write to either propagates has_anon_vma across both pieces.
        map_page(&mut mm, base + 6 * page, RW);
        assert!(mm.mmu.translate(base + 5 * page, prot::WRITE).is_none());
        assert!(mm.mmu.translate(base + 6 * page, prot::WRITE).is_none());
        mm.write(UserSlice::new(base + 6 * page, 1), b"X").unwrap();
        assert!(mm.vmas[&(base + 5 * page)].has_anon_vma.get());
        assert!(mm.vmas[&(base + 6 * page)].has_anon_vma.get());
    }

    #[test]
    fn eager_anon_read_and_zero_store_have_distinct_fork_identities() {
        let page = appine_hal::page_size() as u64;
        for store in [false, true] {
            let mut mm = Mm::new();
            let addr = mm
                .mmap(
                    0,
                    2 * page,
                    RW,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            let writable = mm.mmu.translate(addr, prot::WRITE);
            assert_eq!(writable.is_some(), anon_pagemap().is_some());
            let mut byte = [1];
            mm.read(UserSlice::new(addr, 1), &mut byte).unwrap();
            assert_eq!(byte, [0]);
            if store {
                if let Some(ptr) = writable {
                    // SAFETY: emulate a guest store directly through its writable PTE.
                    unsafe { ptr.as_ptr().write_volatile(0) };
                } else {
                    mm.write(UserSlice::new(addr, 1), &[0]).unwrap();
                }
            }
            // Splitting away the touched host page must retain its logical anon_vma.
            mm.mprotect(addr + page, page, prot::READ).unwrap();
            mm.discard(addr, page).unwrap();
            let child = mm.fork().unwrap();
            for s in [addr, addr + page] {
                assert_eq!(child.borrow().vmas[&s].anon != 0, store);
            }
        }
    }

    #[test]
    fn tracked_file_mprotect_preserves_watches_and_traps_clean_writes() {
        use std::os::fd::AsRawFd;
        let p = appine_hal::page_size() as u64;
        let file = appine_hal::memfd(c"tracked-mprotect").unwrap();
        file.set_len(2 * p).unwrap();
        let mut mm = Mm::new();
        let addr = mm
            .mmap(
                0,
                2 * p,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, true)),
            )
            .unwrap();
        let pages = FilePages::new(None, BTreeSet::new());
        mm.vmas.get_mut(&addr).unwrap().pages = Some(pages.clone());
        let watch = mm.mmu.watch_readable_page(addr).unwrap();
        mm.mprotect(addr, 2 * p, RW).unwrap();
        assert!(watch.is_current() && !mm.dirty);
        mm.write(UserSlice::new(addr, 1), &[0]).unwrap();
        assert!(mm.mmu.translate(addr + p, prot::WRITE).is_none());
        assert_eq!(*pages.copied.borrow(), [0].into());
        mm.mprotect(addr, 2 * p, prot::READ).unwrap();
        assert!(watch.is_current() && mm.dirty);
        assert!(mm.mmu.translate(addr, prot::WRITE).is_none());
    }

    #[test]
    fn dump_filter_excludes_page_zero_without_a_vdso() {
        let mut mm = Mm::new();
        mm.map_anonymous(0, PAGE_SIZE, RW).unwrap();
        assert_eq!(mm.dump_regions(0)[0].size, 0);
    }

    #[test]
    fn page_zero_with_vdso_bytes_is_private_code() {
        let mut mm = Mm::new();
        let image = crate::vdso::image();
        let len = (image.len() as u64).next_multiple_of(PAGE_SIZE);
        mm.map_anonymous(0, len, prot::READ | prot::EXEC).unwrap();
        mm.write_kernel(0, image).unwrap();
        assert!(mm.exec_source(0, &mm.vmas[&0]).is_none());
    }

    #[test]
    fn discard_page_zero_without_a_vdso() {
        for pagemap in [false, true] {
            let mut mm = Mm::new();
            mm.map_anonymous(0, PAGE_SIZE, RW).unwrap();
            mm.write(UserSlice::new(0, 1), b"D").unwrap();
            let watch = mm.mmu.watch_readable_page(0).unwrap();
            mm.discard_with_pagemap(0, PAGE_SIZE, false, pagemap)
                .1
                .unwrap();
            assert_eq!(mm.mmu.translate(0, prot::READ).is_some(), pagemap);
            assert!(!watch.is_current());
            let mut byte = [1];
            mm.read(UserSlice::new(0, 1), &mut byte).unwrap();
            assert_eq!(byte, [0]);
        }
    }

    #[test]
    fn pagemap_discard_keeps_translations_and_expires_page_watch() {
        let mut mm = Mm::new();
        let base = LEAF_SPAN;
        mm.map_anonymous(base, LEAF_SPAN, RW).unwrap();
        let addr = base + PAGE_SIZE;
        mm.write(UserSlice::new(addr, 1), b"D").unwrap();
        mm.sync_except(None);
        let before = mm.pgtables_bytes();
        let host = mm.mmu.translate(addr, RW).unwrap();
        let watch = mm.mmu.watch_readable_page(addr).unwrap();
        assert_eq!(
            mm.discard_with_pagemap(addr, PAGE_SIZE, false, true).1,
            Ok(())
        );
        assert_eq!(mm.mmu.translate(addr, RW), Some(host));
        assert_eq!(before, mm.pgtables_bytes());
        assert!(!mm.dirty && !watch.is_current());
        let mut byte = [1];
        mm.read(UserSlice::new(addr, 1), &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    #[test]
    fn tmpfs_fault_batch_stops_at_quota_and_rounded_eof() {
        use crate::vfs::TmpfsMapping;
        use std::os::fd::AsRawFd;
        let (vfs, mount, dir) = crate::vfs::tests::tmpfs_at_root_dev_boundary("mm-fault-batch");
        let vfs = Rc::new(vfs);
        let (dev, root) = (mount.dev, mount.root.ino().unwrap());
        vfs.tmpfs_reconfigure(dev, |params, _, _| {
            params.blocks = 3;
            Ok(())
        })
        .unwrap();
        let (ino, file) = vfs.store().create_file(root, b"file", 0o600, 0, 0).unwrap();
        let p = PAGE_SIZE;
        file.set_len(4 * p - 1).unwrap();
        let mapping = TmpfsMapping::new(vfs.clone(), dev, ino, file.as_raw_fd()).unwrap();
        // A speculative fault only instantiates its actual page. A known access
        // can consume the rest of the quota, skipping the already charged page.
        assert_eq!(mapping.fault_range(p, p, 3 * p, false), Ok(p));
        assert_eq!(vfs.tmpfs_usage(dev, false).unwrap().1, 1);
        let mut mm = Mm::new();
        let addr = mm
            .map(
                0,
                5 * p,
                RW,
                flags::MAP_SHARED,
                Some((file.as_raw_fd(), 0, true)),
                Some(FileSource::Tmpfs(mapping.clone())),
            )
            .unwrap();
        assert_eq!(
            mm.write(
                UserSlice::new(addr, 4 * p as usize),
                &vec![7; 4 * p as usize]
            ),
            Err(Errno::EFAULT)
        );
        assert!(mm.mmu.translate(addr + 2 * p, RW).is_some());
        assert!(mm.mmu.translate(addr + 3 * p, RW).is_none());
        assert_eq!(vfs.tmpfs_usage(dev, false).unwrap().1, 3);
        assert_eq!(
            mm.try_fault_in(addr + 3 * p, prot::WRITE),
            Err(Errno::ENOSPC)
        );
        assert_eq!(mm.fault_past_eof(addr + 4 * p, prot::READ), Some(true));
        vfs.tmpfs_reconfigure(dev, |params, _, _| {
            params.blocks = 4;
            Ok(())
        })
        .unwrap();
        assert_eq!(mapping.fault_range(3 * p, 2 * p, 2 * p, true), Ok(p));
        assert_eq!(mapping.fault_range(4 * p, p, p, false), Err(Errno::EFAULT));
        // A second view can read the already populated extent with a single
        // fault. Its neighbours still trap on a private write and past EOF.
        let view = mm
            .map(
                2 * LEAF_SPAN,
                5 * p,
                RW,
                flags::MAP_PRIVATE | flags::MAP_FIXED,
                Some((file.as_raw_fd(), 0, true)),
                Some(FileSource::Tmpfs(mapping.clone())),
            )
            .unwrap();
        assert_eq!(mm.try_fault_in(view, prot::READ), Ok(true));
        assert!(mm.mmu.translate(view + 2 * p, prot::READ).is_some());
        assert!(mm.mmu.translate(view + 2 * p, prot::WRITE).is_none());
        assert!(mm.mmu.translate(view + 4 * p, prot::READ).is_none());
        drop(mm);
        drop(mapping);
        drop(file);
        vfs.store().unlink(root, b"file").unwrap();
        drop(vfs);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fork_keeps_clean_file_pages_and_same_value_private_writes() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        let page = appine_hal::page_size() as u64;
        let path = std::env::temp_dir().join(format!("appine-fork-clean-{}", std::process::id()));
        let f = std::fs::File::create_new(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        f.set_len(3 * page).unwrap();
        for readonly in [false, true] {
            f.write_all_at(b"A", page).unwrap();
            f.write_all_at(b"A", 2 * page).unwrap();
            let mut parent = Mm::new();
            let addr = parent
                .mmap(
                    0,
                    2 * page,
                    RW,
                    flags::MAP_PRIVATE,
                    Some((f.as_raw_fd(), page, true)),
                )
                .unwrap();
            // Split a host page into two VMAs before the first private write.
            if page > PAGE_SIZE {
                f.write_all_at(b"S", page + PAGE_SIZE).unwrap();
                parent
                    .mprotect(addr + PAGE_SIZE, PAGE_SIZE, prot::READ)
                    .unwrap();
            }
            parent.write(UserSlice::new(addr, 1), b"A").unwrap();
            if page > PAGE_SIZE {
                f.write_all_at(b"T", page + PAGE_SIZE).unwrap();
            }
            if readonly {
                parent.mprotect(addr, 2 * page, prot::READ).unwrap();
            }
            let child = parent.fork().unwrap();
            let mut child = child.borrow_mut();
            if readonly {
                child.mprotect(addr, 2 * page, RW).unwrap();
            }
            if page > PAGE_SIZE {
                let mut value = [0];
                child
                    .read(UserSlice::new(addr + PAGE_SIZE, 1), &mut value)
                    .unwrap();
                assert_eq!(value, *b"S");
            }
            f.write_all_at(b"B", page).unwrap();
            f.write_all_at(b"B", 2 * page).unwrap();
            for (offset, expected) in [(0, b'A'), (page, b'B')] {
                let mut value = [0];
                child
                    .read(UserSlice::new(addr + offset, 1), &mut value)
                    .unwrap();
                assert_eq!(value[0], expected);
            }
        }
    }

    #[test]
    fn private_file_growth_after_fork_preserves_private_data() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        let path = std::env::temp_dir().join(format!("appine-private-eof-{}", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(path).unwrap();
        f.set_len(PAGE_SIZE).unwrap();
        let mut mm = Mm::new();
        let a = mm
            .mmap(
                0,
                3 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, true)),
            )
            .unwrap();
        let b = mm
            .mmap(
                0,
                PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert!(Rc::ptr_eq(
            &mm.vmas[&a].file.as_ref().unwrap().0,
            &mm.vmas[&b].file.as_ref().unwrap().0
        ));
        mm.write_kernel(a, b"p").unwrap();
        let child = mm.fork().unwrap();
        f.write_at(b"g", PAGE_SIZE).unwrap();
        drop(f);
        assert!(mm.grow_for(a, PAGE_SIZE as usize + 1, u64::MAX));
        assert_eq!(
            child.borrow_mut().fault_past_eof(a + PAGE_SIZE, prot::READ),
            Some(false)
        );
        for m in [&mut mm, &mut *child.borrow_mut()] {
            for (addr, byte) in [(a, b'p'), (a + PAGE_SIZE, b'g')] {
                let mut data = [0];
                m.read(UserSlice::new(addr, 1), &mut data).unwrap();
                assert_eq!(data, [byte]);
            }
            m.write_kernel(a + PAGE_SIZE, b"x").unwrap();
            assert_eq!(m.fault_past_eof(a + 2 * PAGE_SIZE, prot::READ), Some(true));
        }
    }

    #[test]
    fn shared_file_mappings_follow_the_end_of_the_file() {
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("appine-eof-{}", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        f.set_len(100).unwrap();
        let mut mm = Mm::new();
        let a = mm
            .mmap(
                0,
                4 * PAGE_SIZE,
                RW,
                flags::MAP_SHARED,
                Some((f.as_raw_fd(), 0, true)),
            )
            .unwrap();
        assert!(mm.mmu().translate(a, prot::WRITE).is_some());
        assert!(mm.mmu().translate(a + PAGE_SIZE, 0).is_none());
        assert_eq!(mm.fault_past_eof(a + PAGE_SIZE, prot::WRITE), Some(true));
        // After the file grows, accessing the new part only needs re-execution
        f.set_len(2 * PAGE_SIZE + 1).unwrap();
        assert_eq!(
            mm.fault_past_eof(a + 2 * PAGE_SIZE, prot::WRITE),
            Some(false)
        );
        assert!(mm.mmu().translate(a + 2 * PAGE_SIZE, prot::WRITE).is_some());
        assert_eq!(
            mm.fault_past_eof(a + 3 * PAGE_SIZE, prot::WRITE),
            Some(true)
        );
        // An address outside every mapping is left to ordinary SIGSEGV handling
        assert_eq!(mm.fault_past_eof(a + 4 * PAGE_SIZE, prot::WRITE), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn truncation_removes_pages_past_the_new_end() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let path = std::env::temp_dir().join(format!("appine-trunc-{}", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        f.set_len(3 * PAGE_SIZE).unwrap();
        let mut mm = Mm::new();
        let file = |shared| Some((f.as_raw_fd(), 0, shared));
        let shared = mm
            .mmap(0, 3 * PAGE_SIZE, RW, flags::MAP_SHARED, file(true))
            .unwrap();
        let private = mm
            .mmap(
                0,
                3 * PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE,
                file(false),
            )
            .unwrap();
        let hidden = mm
            .mmap(0, 3 * PAGE_SIZE, 0, flags::MAP_PRIVATE, file(false))
            .unwrap();
        let meta = f.metadata().unwrap();
        // Another file getting shorter does not affect these mappings
        assert!(!mm.file_truncated(meta.dev(), meta.ino() + 1, 0));
        f.set_len(PAGE_SIZE + 10).unwrap();
        assert!(mm.file_truncated(meta.dev(), meta.ino(), PAGE_SIZE + 10));
        for a in [shared, private] {
            // The page containing the end of the file stays, and the pages after it get SIGBUS on
            // access
            assert!(mm.mmu().translate(a + PAGE_SIZE, prot::READ).is_some());
            assert!(mm.mmu().translate(a + 2 * PAGE_SIZE, 0).is_none());
            assert_eq!(mm.fault_past_eof(a + 2 * PAGE_SIZE, prot::READ), Some(true));
        }
        // A mapping without permissions made readable also gets only the pages before the end of
        // the file
        mm.mprotect(hidden, 3 * PAGE_SIZE, prot::READ).unwrap();
        assert!(mm.mmu().translate(hidden + PAGE_SIZE, prot::READ).is_some());
        assert!(mm.mmu().translate(hidden + 2 * PAGE_SIZE, 0).is_none());
        // Truncating again to the same length changes nothing; after a shared mapping's file grows
        // it can be accessed further
        assert!(!mm.file_truncated(meta.dev(), meta.ino(), PAGE_SIZE + 10));
        f.set_len(3 * PAGE_SIZE).unwrap();
        assert_eq!(
            mm.fault_past_eof(shared + 2 * PAGE_SIZE, prot::READ),
            Some(false)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn prot_none_stays_out_of_the_page_table() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_NORESERVE;
        // The size V8 reserves for one wasm memory: not a single page enters the page table
        let a = mm.mmap(0, 1 << 33, 0, anon, None).unwrap();
        let page = a + (1 << 32);
        assert!(mm.mmu().translate(page, 0).is_none());
        mm.mprotect(page, PAGE_SIZE, RW).unwrap();
        mm.write(UserSlice::new(page, 2), b"hi").unwrap();
        assert!(mm.mmu().translate(page + PAGE_SIZE, 0).is_none());
        // Remove permissions and add them back: the contents remain
        mm.mprotect(page, PAGE_SIZE, 0).unwrap();
        assert!(mm.mmu().translate(page, 0).is_none());
        mm.mprotect(page, PAGE_SIZE, prot::READ).unwrap();
        let mut buf = [0u8; 2];
        mm.read(UserSlice::new(page, 2), &mut buf).unwrap();
        assert_eq!(&buf, b"hi");
        // Kernel writes ignore the page table: pages without permissions can be written too
        mm.write_kernel(a, b"k").unwrap();
        mm.munmap(a, 1 << 33).unwrap();
        assert!(mm.mmu().translate(page, 0).is_none());
    }

    /// 39-bit host address space (HostRegion::reserved): PROT_NONE reservations take no host
    /// memory; only the parts that became accessible or were written by the kernel have some; fork,
    /// mincore, pagemap, mremap growth and discarding leave them alone.
    #[test]
    fn prot_none_reservations_take_no_host_memory() {
        let mm = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        // V8's sandbox: 1 TB
        let len = 1 << 40;
        let a = mm.borrow_mut().mmap(0, len, 0, anon, None).unwrap();
        let backed = |m: &Rc<RefCell<Mm>>| -> Vec<(u64, u64)> {
            m.borrow()
                .vmas
                .iter()
                .filter(|(_, v)| !v.reserved())
                .map(|(&s, v)| (s, v.len))
                .collect()
        };
        assert!(mm.borrow().vmas[&a].reserved());
        // Two pages in the middle become writable: only they have host memory
        let p = a + (1 << 39);
        mm.borrow_mut().mprotect(p, 2 * PAGE_SIZE, RW).unwrap();
        assert_eq!(backed(&mm), [(p, 2 * PAGE_SIZE)]);
        poke(&mm, p + 1, b'p');
        assert_eq!(byte(&mm, p + 1), b'p');
        // No contents, not resident
        let m = mm.borrow();
        assert_eq!(m.residency(a, 4 * PAGE_SIZE).unwrap(), [false; 4]);
        assert_eq!(m.pagemap(a, 2), [0, 0]);
        assert_eq!(m.resident_in(a, len), 1);
        drop(m);
        mm.borrow_mut().discard(a, p - a).unwrap();
        // The kernel writes into a page without permissions (PTRACE_POKEDATA): only the page
        // written gets host memory
        let q = a + 5 * PAGE_SIZE + 3;
        mm.borrow_mut().write_kernel(q, b"q").unwrap();
        assert_eq!(
            backed(&mm),
            [(a + 5 * PAGE_SIZE, PAGE_SIZE), (p, 2 * PAGE_SIZE)]
        );
        // fork: still only a reservation in the child, and what was written is still visible
        let child = mm.borrow_mut().fork().unwrap();
        assert_eq!(backed(&child).len(), 2);
        assert_eq!(byte(&child, p + 1), b'p');
        child
            .borrow_mut()
            .mprotect(q & !(PAGE_SIZE - 1), PAGE_SIZE, prot::READ)
            .unwrap();
        assert_eq!(byte(&child, q), b'q');
        // mremap grows a reservation in place: the added part is only a reservation too
        let r = 1 << 41;
        let fixed = anon | flags::MAP_FIXED;
        mm.borrow_mut().mmap(r, PAGE_SIZE, 0, fixed, None).unwrap();
        assert_eq!(
            mm.borrow_mut().mremap(r, PAGE_SIZE, 1 << 30, false, None),
            Ok(r)
        );
        assert!(mm.borrow().vmas[&r].reserved());
        assert_eq!(mm.borrow().vmas[&r].len, 1 << 30);
        assert_eq!(backed(&mm).len(), 2);
        mm.borrow_mut().munmap(r, 1 << 30).unwrap();
        mm.borrow_mut().munmap(a, len).unwrap();
        assert!(mm.borrow().vmas.is_empty());
        assert_eq!(byte(&child, p + 1), b'p');
    }

    #[test]
    fn growsdown_mappings_grow_until_the_guard_gap() {
        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let base = 0x4000_0000;
        let top = base + 1024 * PAGE_SIZE;
        mm.mmap(top - PAGE_SIZE, PAGE_SIZE, RW, fixed, None)
            .unwrap();
        mm.set_growsdown(top - PAGE_SIZE);
        // Access an address a few pages below: it grows all the way there, and the grown part can
        // keep growing
        assert!(mm.grow_down(top - 5 * PAGE_SIZE + 8, u64::MAX));
        mm.write(UserSlice::new(top - 5 * PAGE_SIZE, 2), b"ok")
            .unwrap();
        assert!(mm.grow_down(top - 6 * PAGE_SIZE, u64::MAX));
        // No growth at an address already mapped, or below a mapping that does not grow down
        assert!(!mm.grow_down(top - 6 * PAGE_SIZE, u64::MAX));
        mm.mmap(base, PAGE_SIZE, RW, fixed, None).unwrap();
        assert!(!mm.grow_down(base - PAGE_SIZE, u64::MAX));
        // Less than 256 pages from the mapping below: no growth; it does not count when it is
        // PROT_NONE
        let guard_end = base + PAGE_SIZE + STACK_GUARD_GAP;
        assert!(!mm.grow_down(guard_end - PAGE_SIZE, u64::MAX));
        mm.mprotect(base, PAGE_SIZE, 0).unwrap();
        assert!(mm.grow_down(guard_end - PAGE_SIZE, u64::MAX));
        // After fork it grows in the child as well
        let child = mm.fork().unwrap();
        let mut child = child.borrow_mut();
        assert!(child.grow_down(guard_end - 2 * PAGE_SIZE, u64::MAX));
    }

    fn prot_at(mm: &Mm, addr: u64) -> u32 {
        mm.vmas.range(..=addr).next_back().unwrap().1.prot
    }

    /// Around a grows-down mapping as on Linux: a kernel access below it grows it; mprotect with
    /// `PROT_GROWSDOWN` reaches down to the bottom of the mapping it grew into and stops at a part
    /// with other permissions, and is EINVAL on a mapping that does not grow down; a hint in the
    /// guard gap below it is not taken.
    #[test]
    fn growsdown_mappings_behave_as_one_vma() {
        const PROT_GROWSDOWN: u32 = 0x0100_0000;
        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let low = 0x4000_0000 + 1024 * PAGE_SIZE;
        mm.mmap(low, 2 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.set_growsdown(low);
        assert!(mm.grow_for(low - 3 * PAGE_SIZE, 8, u64::MAX));
        assert!(!mm.grow_for(low - 3 * PAGE_SIZE, 8, u64::MAX));
        mm.mprotect(low - 2 * PAGE_SIZE, PAGE_SIZE, prot::READ)
            .unwrap();
        mm.protect(low, PAGE_SIZE, prot::READ, PROT_GROWSDOWN, false)
            .unwrap();
        let prots: Vec<u32> = (-3..2)
            .map(|i: i64| prot_at(&mm, low.wrapping_add_signed(i * PAGE_SIZE as i64)))
            .collect();
        let r = prot::READ;
        assert_eq!(prots, [RW, r, r, r, RW]);
        let other = mm.mmap(0x1000_0000, PAGE_SIZE, RW, fixed, None).unwrap();
        assert_eq!(
            mm.protect(other, PAGE_SIZE, r, PROT_GROWSDOWN, false),
            Err(Errno::EINVAL)
        );
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let hint = low - 3 * PAGE_SIZE - 16 * PAGE_SIZE;
        assert_ne!(mm.mmap(hint, PAGE_SIZE, RW, anon, None), Ok(hint));
    }

    /// mprotect changes the VMAs in turn and stops at the first one that refuses, leaving the ones
    /// before it changed, as Linux does.
    #[test]
    fn mprotect_keeps_what_it_changed_before_an_error() {
        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let a = 0x100000;
        for i in 0..3 {
            mm.mmap(a + i * PAGE_SIZE, PAGE_SIZE, 0, fixed, None)
                .unwrap();
        }
        mm.deny_write(a + PAGE_SIZE, PAGE_SIZE);
        assert_eq!(mm.mprotect(a, 3 * PAGE_SIZE, RW), Err(Errno::EACCES));
        assert_eq!(
            [0, 1, 2].map(|i| prot_at(&mm, a + i * PAGE_SIZE)),
            [RW, 0, 0]
        );
        mm.munmap(a + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(
            mm.mprotect(a, 3 * PAGE_SIZE, prot::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            [0, 2].map(|i| prot_at(&mm, a + i * PAGE_SIZE)),
            [prot::READ, 0]
        );
    }

    /// After fork the child's VMAs with contents of their own no longer join their neighbours in
    /// maps (on Linux each has its own anon_vma), while the parent's pieces join again.
    #[test]
    fn forked_mappings_stay_apart_in_the_child() {
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, 3 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        parent.borrow().write(UserSlice::new(a, 1), b"x").unwrap();
        parent
            .borrow_mut()
            .mprotect(a + PAGE_SIZE, PAGE_SIZE, prot::READ)
            .unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        let entries = |mm: &Rc<RefCell<Mm>>| {
            mm.borrow_mut()
                .mprotect(a + PAGE_SIZE, PAGE_SIZE, RW)
                .unwrap();
            let r = mm.borrow().regions();
            r.iter()
                .filter(|r| r.start >= a && r.end <= a + 3 * PAGE_SIZE)
                .count()
        };
        assert_eq!(entries(&parent), 1);
        assert_eq!(entries(&child), 3);
    }

    #[test]
    fn stack_grows_in_place_until_its_reservation_runs_out() {
        let mut mm = Mm::new();
        mm.map_stack(2 * PAGE_SIZE, 16 * PAGE_SIZE).unwrap();
        mm.set_start_stack(STACK_TOP - 16);
        mm.write(UserSlice::new(STACK_TOP - 4, 4), b"top!").unwrap();
        // Within the reserved range: still the same VMA, with the old contents unchanged
        assert!(mm.grow_down(STACK_TOP - 10 * PAGE_SIZE + 100, u64::MAX));
        assert_eq!(mm.vmas.len(), 1);
        assert_eq!(mm.stack_low(), STACK_TOP - 10 * PAGE_SIZE);
        mm.write(UserSlice::new(STACK_TOP - 10 * PAGE_SIZE, 2), b"lo")
            .unwrap();
        let mut buf = [0u8; 4];
        mm.read(UserSlice::new(STACK_TOP - 4, 4), &mut buf).unwrap();
        assert_eq!(&buf, b"top!");
        assert!(mm.grow_down(STACK_TOP - 16 * PAGE_SIZE, u64::MAX));
        assert_eq!(mm.vmas.len(), 1);
        // Beyond the reservation: a new piece, reserving below it as much as the stack again, then
        // growing in place
        assert!(mm.grow_down(STACK_TOP - 17 * PAGE_SIZE, u64::MAX));
        assert!(mm.grow_down(STACK_TOP - 32 * PAGE_SIZE, u64::MAX));
        assert_eq!(mm.vmas.len(), 2);
        assert!(mm.grow_down(STACK_TOP - 33 * PAGE_SIZE, u64::MAX));
        assert_eq!(mm.vmas.len(), 3);
        // Still one [stack] line in maps
        let regions = mm.regions();
        assert_eq!(regions.len(), 1);
        assert_eq!(
            (regions[0].start, regions[0].end),
            (STACK_TOP - 33 * PAGE_SIZE, STACK_TOP)
        );
        assert_eq!(regions[0].name.as_deref(), Some(&b"[stack]"[..]));
    }

    #[test]
    fn stack_growth_stops_at_the_limit() {
        let mut mm = Mm::new();
        mm.map_stack(2 * PAGE_SIZE, 4 * PAGE_SIZE).unwrap();
        // The size after growing counts the separate pieces together
        assert!(!mm.grow_down(STACK_TOP - 9 * PAGE_SIZE, 8 * PAGE_SIZE));
        assert!(mm.grow_down(STACK_TOP - 6 * PAGE_SIZE, 8 * PAGE_SIZE));
        assert!(!mm.grow_down(STACK_TOP - 9 * PAGE_SIZE, 8 * PAGE_SIZE));
        assert!(mm.grow_down(STACK_TOP - 8 * PAGE_SIZE, 8 * PAGE_SIZE));
        assert_eq!(mm.vmas.len(), 3);
        // Keeps growing after the limit is raised
        assert!(mm.grow_down(STACK_TOP - 9 * PAGE_SIZE, 9 * PAGE_SIZE));
    }

    #[test]
    fn fork_keeps_the_reservation_below_the_stack() {
        let mut mm = Mm::new();
        mm.map_stack(2 * PAGE_SIZE, 16 * PAGE_SIZE).unwrap();
        mm.write(UserSlice::new(STACK_TOP - 2, 2), b"hi").unwrap();
        let child = mm.fork().unwrap();
        let mut child = child.borrow_mut();
        assert_eq!(child.stack_low(), STACK_TOP - 2 * PAGE_SIZE);
        assert!(child.grow_down(STACK_TOP - 16 * PAGE_SIZE, u64::MAX));
        assert_eq!(child.vmas.len(), 1);
        let mut buf = [0u8; 2];
        child
            .read(UserSlice::new(STACK_TOP - 2, 2), &mut buf)
            .unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[test]
    fn mmap_area_leaves_room_for_the_stack_limit() {
        let mut mm = Mm::new();
        let default = mm.mmap_top;
        mm.set_layout(STACK_SIZE);
        assert_eq!(mm.mmap_top, default);
        mm.set_layout(4 << 30);
        assert_eq!(mm.mmap_top, STACK_TOP - (4 << 30) - STACK_GUARD_GAP);
        mm.set_layout(u64::MAX);
        assert_eq!(mm.mmap_top, (STACK_TOP - MAX_GAP) & !(PAGE_SIZE - 1));
    }

    #[test]
    fn discard_zeroes_private_anonymous_memory() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let len = 8 * PAGE_SIZE;
        let a = mm.mmap(0, len, RW, anon, None).unwrap();
        mm.write(UserSlice::new(a, len as usize), &vec![7u8; len as usize])
            .unwrap();
        // A range not aligned to host pages: the middle goes to the host, both ends are zeroed
        mm.discard(a + PAGE_SIZE, 5 * PAGE_SIZE).unwrap();
        let mut buf = vec![0u8; len as usize];
        mm.read(UserSlice::new(a, len as usize), &mut buf).unwrap();
        let p = PAGE_SIZE as usize;
        assert!(buf[..p].iter().all(|&b| b == 7));
        assert!(buf[p..6 * p].iter().all(|&b| b == 0));
        assert!(buf[6 * p..].iter().all(|&b| b == 7));
    }

    #[test]
    fn anonymous_move_offsets_follow_the_logical_vma() {
        let p = PAGE_SIZE;
        let (src, dst) = (0x200000, 0x400000);
        let mut mm = Mm::new();
        mm.map_anonymous(src, p, RW).unwrap();
        mm.map_anonymous(src + p, p, RW).unwrap();
        mm.map_anonymous(dst - p, p, RW).unwrap();
        mm.map_anonymous(dst + 3 * p, p, RW).unwrap();
        mm.write(UserSlice::new(src + p, 1), b"x").unwrap();
        assert_eq!(mm.mremap(src, 2 * p, 2 * p, true, Some(dst)), Ok(dst));
        assert_eq!(mm.mremap(dst, 2 * p, 3 * p, false, None), Ok(dst));
        assert!(mm.in_one_vma(dst, dst + 3 * p));
        assert_eq!(mm.vmas[&dst].anon_pgoff, src / p);
        assert_eq!(mm.vmas[&(dst + 2 * p)].anon_pgoff, src / p + 2);
        assert!(
            mm.regions()
                .iter()
                .any(|r| r.start == dst && r.end == dst + 3 * p)
        );
        assert_eq!(
            mm.mremap(dst - p, 2 * p, 2 * p, true, Some(src)),
            Err(Errno::EFAULT)
        );
        assert_eq!(mm.mremap(dst, 4 * p, 5 * p, true, None), Err(Errno::EFAULT));
        assert!(!mm.commit_too_big(3 * p));

        // Moving only the unwritten first host piece still preserves the logical identity.
        assert_eq!(mm.mremap(dst, p, p, true, Some(src)), Ok(src));
        assert_eq!(mm.vmas[&src].anon_pgoff, src / p);
        assert_eq!(mm.mremap(src, p, p, true, Some(dst)), Ok(dst));
        assert_eq!(mm.vmas[&dst].anon_pgoff, src / p);
        assert!(mm.in_one_vma(dst, dst + 3 * p));

        let fresh = dst + 8 * p;
        mm.map_anonymous(src, p, RW).unwrap();
        assert!(mm.translate(src, prot::READ).is_some());
        mm.map_anonymous(fresh + p, p, RW).unwrap();
        assert_eq!(mm.mremap(src, p, p, true, Some(fresh)), Ok(fresh));
        assert!(mm.in_one_vma(fresh, fresh + 2 * p));
        assert_eq!(mm.vmas[&fresh].anon_pgoff, fresh / p);
    }

    #[test]
    fn anonymous_first_write_and_fork_identity() {
        let p = PAGE_SIZE;
        let a = 0x400000;
        let parent = Mm::new().into_shared();
        let mut mm = parent.borrow_mut();
        mm.map_anonymous(a, p, RW).unwrap();
        mm.map_anonymous(a + p, p, prot::READ).unwrap();
        mm.mprotect(a + p, p, RW).unwrap();
        assert!(mm.mmu().translate(a, prot::READ).is_some());
        assert!(mm.mmu().translate(a + p, prot::WRITE).is_none());
        let clean = mm.fork().unwrap();
        {
            let mut child = clean.borrow_mut();
            assert!(child.cow.borrow().borrowed.is_empty());
            assert_eq!(child.vmas[&a].anon, 0);
            child.map_anonymous(a + 2 * p, p, RW).unwrap();
            assert!(child.in_one_vma(a, a + 3 * p));
        }
        // A guest write fault grants write only in its host piece. The next fork
        // assigns both pieces one identity and lends only the one that took the fault.
        assert!(mm.try_fault_in(a + p, prot::WRITE).unwrap());
        assert!(mm.mmu().translate(a + p, prot::WRITE).is_some());
        assert!(mm.mmu().translate(a, prot::WRITE).is_none());
        mm.write(UserSlice::new(a + p, 1), b"x").unwrap();
        mm.discard(a + p, p).unwrap();
        let forked = mm.fork().unwrap();
        let mut child = forked.borrow_mut();
        assert_eq!(child.cow.borrow().borrowed.len(), 1);
        assert_ne!(child.vmas[&a].anon, 0);
        assert_eq!(child.vmas[&a].anon, child.vmas[&(a + p)].anon);
        assert!(child.translate(a + p, prot::WRITE).is_none());
        child.map_anonymous(a + 2 * p, p, RW).unwrap();
        assert!(!child.in_one_vma(a, a + 3 * p));
        let id = child.vmas[&a].anon;
        // Release the parent borrow before settling a borrower.
        drop(mm);
        let (dst, _) = child.mremap_dontunmap(a, 2 * p, None).unwrap();
        assert_eq!(child.vmas[&dst].anon, id);
        let remnant = &child.vmas[&a];
        assert_eq!(
            (remnant.len, remnant.anon_pgoff, remnant.anon),
            (2 * p, a / p, 0)
        );
        assert!(!remnant.written.get() && !remnant.has_anon_vma.get());
        assert!(remnant.accounted);
    }

    #[test]
    fn partial_dontunmap_retains_anon_vma_and_clears_lock() {
        let (a, dst, dst2) = (0x400000, 0x600000, 0x700000);
        let p = PAGE_SIZE;
        let mut mm = Mm::new();
        mm.map_anonymous(a, 3 * p, RW).unwrap();
        mm.write_kernel(a, b"A").unwrap();
        mm.write_kernel(a + p, b"B").unwrap();
        mm.write_kernel(a + 2 * p, b"C").unwrap();
        mm.set_locked(a, 3 * p, true).unwrap();

        mm.mremap_dontunmap(a + p, p, Some(dst)).unwrap();

        // Data moved out; the remnant is zeroed while siblings keep their contents.
        let mut buf = [0u8; 4];
        mm.read(UserSlice::new(a, 1), &mut buf[0..1]).unwrap();
        mm.read(UserSlice::new(a + p, 1), &mut buf[1..2]).unwrap();
        mm.read(UserSlice::new(a + 2 * p, 1), &mut buf[2..3])
            .unwrap();
        mm.read(UserSlice::new(dst, 1), &mut buf[3..4]).unwrap();
        assert_eq!(&buf, b"A\0CB");

        // Partial move retains the source anon_vma and anon_pgoff, clears VM_LOCKED across the
        // entire old VMA (while the destination stays locked), and keeps [a, a + 3p) one VMA.
        assert!(mm.in_one_vma(a, a + 3 * p));
        assert!(
            mm.regions()
                .iter()
                .any(|r| r.start == a && r.end == a + 3 * p && !r.locked)
        );
        assert!(mm.vmas[&dst].locked);
        for off in [0, p, 2 * p] {
            let v = &mm.vmas[&(a + off)];
            assert!(!v.locked);
            assert!(v.has_anon_vma.get());
            assert_eq!(v.anon_pgoff, (a + off) / p);
        }
        assert!(!mm.vmas[&(a + p)].written.get());

        // Core dump ANON_PRIVATE still selects the entire logical VMA (including the remnant).
        let dumped: u64 = mm
            .dump_regions(dump_filter::ANON_PRIVATE)
            .into_iter()
            .filter(|r| r.start >= a && r.end <= a + 3 * p)
            .map(|r| r.size)
            .sum();
        assert_eq!(dumped, 3 * p);

        // Fork assigns one shared child anon identity across all 3 pieces, lending only the
        // written siblings (not the zeroed remnant).
        let parent = mm.into_shared();
        let child = parent.borrow_mut().fork().unwrap();
        {
            let mut c = child.borrow_mut();
            let cid = c.vmas[&a].anon;
            assert_ne!(cid, 0);
            assert_eq!(c.vmas[&(a + p)].anon, cid);
            assert_eq!(c.vmas[&(a + 2 * p)].anon, cid);
            assert!(c.in_one_vma(a, a + 3 * p));
            assert!(c.cow.borrow().borrowed_at(a + p).is_none());
            assert!(c.cow.borrow().borrowed_at(a).is_some());
            assert!(c.cow.borrow().borrowed_at(a + 2 * p).is_some());
            // Fresh neighbour does not merge with the forked child VMA.
            c.map_anonymous(a + 3 * p, p, RW).unwrap();
            assert!(!c.in_one_vma(a, a + 4 * p));

            // Partial DONTUNMAP inside the forked child also retains its child anon identity.
            c.mremap_dontunmap(a, p, Some(dst2)).unwrap();
            assert_eq!(c.vmas[&a].anon, cid);
            assert!(c.vmas[&a].has_anon_vma.get());
            assert!(c.in_one_vma(a, a + 3 * p));
            assert!(!c.in_one_vma(a, a + 4 * p));
        }

        // Moving the partial remnant preserves its old anon_pgoff and does not merge with a
        // fresh neighbour, while mremap over the whole [a, a + 3p) succeeds as one VMA.
        let mut mm = parent.borrow_mut();
        mm.map_anonymous(dst2 + p, p, RW).unwrap();
        mm.mremap(a + p, p, p, true, Some(dst2)).unwrap();
        assert_eq!(mm.vmas[&dst2].anon_pgoff, a / p + 1);
        assert!(!mm.in_one_vma(dst2, dst2 + 2 * p));
        // Move it back so [a, a + 3p) is contiguous again, then mremap all 3 pages together.
        mm.mremap(dst2, p, p, true, Some(a + p)).unwrap();
        assert!(mm.in_one_vma(a, a + 3 * p));
        assert_eq!(
            mm.mremap(a, 3 * p, 3 * p, true, Some(dst2 + 4 * p)),
            Ok(dst2 + 4 * p)
        );

        // PROT_NONE partial DONTUNMAP leaves a reserved remnant with has_anon_vma == true;
        // dump_page must treat it as absent rather than dereferencing RESERVED_HOST.
        let prot_none = dst2 + 4 * p;
        mm.mprotect(prot_none, 3 * p, 0).unwrap();
        mm.mremap_dontunmap(prot_none + p, p, Some(a)).unwrap();
        assert!(mm.vmas[&(prot_none + p)].reserved());
        assert!(mm.vmas[&(prot_none + p)].has_anon_vma.get());
        let mut page = vec![0u8; p as usize];
        assert!(!mm.dump_page(prot_none + p, &mut page));
    }

    #[test]
    fn whole_and_partial_dontunmap_of_relocated_mapping_preserve_pgoff() {
        let p = PAGE_SIZE;
        let (a, b, c, d) = (0x200000, 0x400000, 0x600000, 0x800000);
        let mut mm = Mm::new();

        // Map [a, a + 2p), write to attach anon_vma, then relocate to b (anon_pgoff stays a/p).
        mm.map_anonymous(a, 2 * p, RW).unwrap();
        mm.write_kernel(a, b"1").unwrap();
        assert_eq!(mm.mremap(a, 2 * p, 2 * p, true, Some(b)), Ok(b));
        assert_eq!(mm.vmas[&b].anon_pgoff, a / p);
        assert!(mm.vmas[&b].has_anon_vma.get());

        // Whole-VMA DONTUNMAP of relocated [b, b + 2p) -> c unlinks anon_vma and keeps anon_pgoff.
        mm.mremap_dontunmap(b, 2 * p, Some(c)).unwrap();
        let rem = &mm.vmas[&b];
        assert!(!rem.has_anon_vma.get());
        assert!(!rem.written.get());
        assert_eq!(rem.anon, 0);
        assert_eq!(rem.anon_pgoff, a / p);

        // Excluded from ANON_PRIVATE core dumps because anon_vma was unlinked.
        let rem_dump: u64 = mm
            .dump_regions(dump_filter::ANON_PRIVATE)
            .into_iter()
            .filter(|r| r.start == b)
            .map(|r| r.size)
            .sum();
        assert_eq!(rem_dump, 0);

        // Fresh mapping at b + 2p has linear anon_pgoff (b + 2p)/p != a/p + 2, so it does not
        // join even after mprotect.
        mm.map_anonymous(b + 2 * p, p, RW).unwrap();
        assert!(!mm.in_one_vma(b, b + 3 * p));
        mm.mprotect(b, 3 * p, prot::READ).unwrap();
        mm.mprotect(b, 3 * p, RW).unwrap();
        assert!(!mm.in_one_vma(b, b + 3 * p));
        mm.munmap(b + 2 * p, p).unwrap();

        // Fork preserves the unlinked state and old anon_pgoff; moving the unlinked remnant in the
        // child resets anon_pgoff to the destination and merges with a fresh neighbour.
        let child = mm.fork().unwrap();
        {
            let mut ch = child.borrow_mut();
            assert_eq!(ch.vmas[&b].anon, 0);
            assert!(!ch.vmas[&b].has_anon_vma.get());
            assert_eq!(ch.vmas[&b].anon_pgoff, a / p);
            ch.map_anonymous(d + 2 * p, p, RW).unwrap();
            ch.mremap(b, 2 * p, 2 * p, true, Some(d)).unwrap();
            assert_eq!(ch.vmas[&d].anon_pgoff, d / p);
            assert!(ch.in_one_vma(d, d + 3 * p));
        }

        // Writing to the unlinked relocated remnant re-attaches anon_vma while keeping anon_pgoff
        // = a/p: moving back to `a` joins a fresh neighbour at a + 2p, while moving to `d` does not.
        mm.write(UserSlice::new(b, 1), b"W").unwrap();
        assert!(mm.vmas[&b].has_anon_vma.get());
        assert_eq!(mm.vmas[&b].anon_pgoff, a / p);
        mm.mremap(b, 2 * p, 2 * p, true, Some(d)).unwrap();
        mm.map_anonymous(d + 2 * p, p, RW).unwrap();
        assert!(!mm.in_one_vma(d, d + 3 * p));
        mm.munmap(d + 2 * p, p).unwrap();
        mm.mremap(d, 2 * p, 2 * p, true, Some(a)).unwrap();
        mm.map_anonymous(a + 2 * p, p, RW).unwrap();
        assert!(mm.in_one_vma(a, a + 3 * p));
        mm.munmap(a, 3 * p).unwrap();
        mm.munmap(c, 2 * p).unwrap();

        // Partial DONTUNMAP of a previously relocated mapping [b, b + 3p) keeps has_anon_vma and
        // anon_pgoff across the whole VMA.
        mm.map_anonymous(a, 3 * p, RW).unwrap();
        mm.write_kernel(a, b"x").unwrap();
        mm.mremap(a, 3 * p, 3 * p, true, Some(b)).unwrap();
        mm.mremap_dontunmap(b + p, p, Some(c)).unwrap();
        assert!(mm.in_one_vma(b, b + 3 * p));
        assert!(mm.vmas[&(b + p)].has_anon_vma.get());
        assert_eq!(mm.vmas[&(b + p)].anon_pgoff, a / p + 1);
        mm.munmap(b, 3 * p).unwrap();
        mm.munmap(c, p).unwrap();

        // Multi-piece logical VMA: partial DONTUNMAP of one piece retains anon_vma, while
        // whole-VMA DONTUNMAP spanning both pieces unlinks it; MREMAP_FIXED unmapping the sibling
        // turns the remaining slice into a whole-VMA move.
        mm.map_anonymous(a, p, RW).unwrap();
        mm.map_anonymous(a + p, p, RW).unwrap();
        mm.write_kernel(a, b"m").unwrap();
        assert!(mm.in_one_vma(a, a + 2 * p));
        mm.mremap_dontunmap(a, p, Some(c)).unwrap();
        assert!(mm.vmas[&a].has_anon_vma.get());
        assert!(mm.in_one_vma(a, a + 2 * p));
        mm.munmap(c, p).unwrap();
        // Fixed target unmaps [a + p, a + 2p), leaving [a, a + p) as the entire source VMA.
        mm.mremap_dontunmap(a, p, Some(a + p)).unwrap();
        assert!(!mm.vmas[&a].has_anon_vma.get());
        assert_eq!(mm.vmas[&a].anon, 0);
        assert!(mm.vmas[&(a + p)].has_anon_vma.get());
    }

    #[test]
    fn brk_growth_charges_pages_after_a_noreserve_replacement() {
        let p = PAGE_SIZE;
        let a = 0x400000;
        let mut mm = Mm::new();
        mm.set_brk(a);
        assert_eq!(mm.brk(a + 2 * p, false), a + 2 * p);
        mm.mmap(
            a,
            2 * p,
            RW,
            flags::MAP_FIXED | flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_NORESERVE,
            None,
        )
        .unwrap();
        assert_eq!(mm.brk(a + p, false), a + p);
        mm.sync_except(None);
        assert_eq!(mm.brk(a + 2 * p, false), a + 2 * p);
        assert!(!mm.vmas[&a].accounted);
        assert!(mm.vmas[&(a + p)].accounted);
        assert!(mm.commit_too_big(p - 1));
    }

    #[test]
    fn fork_commit_charge_survives_permission_changes() {
        let p = PAGE_SIZE;
        let a = 0x400000;
        for prot in [0, prot::READ] {
            let mut mm = Mm::new();
            mm.map_anonymous(a, p, RW).unwrap();
            mm.mprotect(a, p, prot).unwrap();
            mm.map_anonymous(a + p, p, prot).unwrap();
            assert!(!mm.in_one_vma(a, a + 2 * p));
            assert!(mm.commit_too_big(p - 1));
            assert!(!mm.commit_too_big(p));
            mm.set_dontfork(a, p, true).unwrap();
            mm.write_kernel(a + p, b"x").unwrap();
            assert!(mm.vmas[&(a + p)].has_anon_vma.get());
            assert!(!mm.commit_too_big(p - 1));
            mm.mprotect(a + p, p, RW).unwrap();
            mm.mprotect(a + p, p, prot).unwrap();
            assert!(mm.fork().unwrap().borrow().commit_too_big(p - 1));
            mm.munmap(a + p, p).unwrap();
            mm.mmap(
                a + p,
                p,
                prot,
                flags::MAP_ANONYMOUS | flags::MAP_PRIVATE | flags::MAP_NORESERVE | flags::MAP_FIXED,
                None,
            )
            .unwrap();
            mm.mprotect(a + p, p, RW).unwrap();
            assert!(!mm.commit_too_big(p - 1));
        }
    }

    /// Leave a given number of free slots without changing the process-wide test limit.
    fn leave_map_slots(mm: &mut Mm, start: u64, free: usize) {
        let limit = MAX_MAP_COUNT.load(Ordering::Relaxed) - free;
        for i in 0..limit - mm.vmas.len() {
            let at = start + i as u64 * 2 * PAGE_SIZE;
            mm.map_anonymous(at, PAGE_SIZE, 0).unwrap();
        }
    }

    #[test]
    fn dontunmap_charges_backing_runs_at_the_map_limit() {
        use std::os::fd::AsRawFd;
        let p = PAGE_SIZE;
        let len = 8 * p;
        let mut mm = Mm::new();
        let (anon, file, fuse, shared) = (0x200000, 0x300000, 0x400000, 0x500000);
        let object = appine_hal::memfd(c"remnant").unwrap();
        object.set_len(len + p).unwrap();
        let fd = object.as_raw_fd();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let cache = appine_hal::memfd(c"remnant-fill").unwrap();
        cache.set_len(len + p).unwrap();
        let fill = Fill::new(cache, len + p, source);
        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        mm.map_anonymous(anon, len, RW).unwrap();
        mm.mmap(file, len, RW, fixed, Some((fd, p, true))).unwrap();
        mm.mmap_fill(fuse, len, RW, fixed, (fill.clone(), p))
            .unwrap();
        mm.mmap(
            shared,
            len,
            RW,
            flags::MAP_FIXED | flags::MAP_ANONYMOUS | flags::MAP_SHARED,
            None,
        )
        .unwrap();
        for a in [anon, file, fuse, shared] {
            for page in 1..8 {
                mm.split_at(a + page * p);
            }
        }
        let dst = 0x700000;
        leave_map_slots(&mut mm, 0x1_0000_0000, 6);
        for a in [anon, file, fuse, shared] {
            let (_, refills) = mm.mremap_dontunmap(a, len, Some(dst)).unwrap();
            if a == file {
                assert_eq!(refills.len(), 1);
                let r = &refills[0];
                assert_eq!((r.start, r.len, r.offset), (a, len, p));
                assert!(Rc::ptr_eq(
                    r.file.as_ref().unwrap(),
                    &mm.vmas[&dst].file.as_ref().unwrap().0
                ));
            } else {
                assert!(refills.is_empty());
                assert_eq!(mm.vmas[&a].len, len);
                assert_eq!(mm.vmas.range(a..a + len).count(), 1);
                if a == fuse {
                    assert_eq!(mm.vmas[&a].file_len, 0);
                    assert_eq!(mm.fill_wanted(a + 7 * p, prot::READ).unwrap().1, 8);
                } else if a == shared {
                    mm.write_kernel(dst + 7 * p, b"x").unwrap();
                    let mut byte = [0];
                    mm.read(UserSlice::new(a + 7 * p, 1), &mut byte).unwrap();
                    assert_eq!(&byte, b"x");
                }
            }
            // Keep the next move at the same map pressure.
            mm.munmap(dst, len).unwrap();
            if a != shared {
                leave_map_slots(&mut mm, a + len, 6);
            }
        }
    }

    #[test]
    fn dontunmap_preserves_distinct_mount_pins_and_shared_host_regions() {
        use std::os::fd::AsRawFd;
        let p = PAGE_SIZE;
        let (src, dst) = (0x100000, 0x200000);
        let object = appine_hal::memfd(c"remnant-runs").unwrap();
        object.set_len(2 * p).unwrap();
        let file = Some((object.as_raw_fd(), 0, true));
        let mut mm = Mm::new();
        mm.mmap(src, 2 * p, RW, flags::MAP_PRIVATE | flags::MAP_FIXED, file)
            .unwrap();
        mm.split_at(src + p);
        mm.set_mnt(src, p, 41);
        mm.set_mnt(src + p, p, 42);
        let (_, refills) = mm.mremap_dontunmap(src, 2 * p, Some(dst)).unwrap();
        assert_eq!(
            refills
                .iter()
                .map(|r| (r.offset, r.len, r.mnt))
                .collect::<Vec<_>>(),
            [(0, p, Some(41)), (p, p, Some(42))]
        );
        let child = mm.fork().unwrap();
        assert_eq!(child.borrow().vmas[&(dst + p)].mnt.as_ref().unwrap().0, 42);

        mm.mmap(src, p, RW, flags::MAP_SHARED | flags::MAP_FIXED, file)
            .unwrap();
        mm.mremap(src, p, 2 * p, false, None).unwrap();
        mm.mremap_dontunmap(src, 2 * p, Some(dst)).unwrap();
        assert_eq!(mm.vmas.range(src..src + 2 * p).count(), 2);
        for at in [0, p] {
            assert!(Arc::ptr_eq(
                &mm.vmas[&(src + at)].region,
                &mm.vmas[&(dst + at)].region
            ));
        }
    }

    #[test]
    fn private_regrowth_keeps_other_host_views_and_shared_failure_rolls_back() {
        let p = PAGE_SIZE;
        let (a, dst) = (0x100000, 0x200000);
        let mut mm = Mm::new();
        mm.map_anonymous(a, 2 * p, RW).unwrap();
        mm.write_kernel(a + p, b"x").unwrap();
        mm.mremap(a + p, p, p, true, Some(dst)).unwrap();
        mm.mremap(a, p, 2 * p, false, None).unwrap();
        assert!(!Arc::ptr_eq(&mm.vmas[&a].region, &mm.vmas[&(a + p)].region));
        let mut b = [0];
        mm.read(UserSlice::new(dst, 1), &mut b).unwrap();
        assert_eq!(&b, b"x");

        // Exercise map_pages rollback on a shared extension beyond the MMU address limit.
        let segment = SharedMemory::new(2 * p).unwrap();
        let src = mm.attach_shm(None, &segment, RW, false, (1, 6)).unwrap();
        let last = (1 << VA_BITS) - p;
        mm.mremap(src, 0, p, true, Some(last)).unwrap();
        let before = mm.shared_maps.read().unwrap().clone();
        assert!(mm.grow_tail(last, p).is_err());
        assert_eq!(mm.vmas[&last].len, p);
        // A recount can reorder the classification ranges.
        let mut after = mm.shared_maps.read().unwrap().clone();
        let mut before = before;
        before.sort_unstable();
        after.sort_unstable();
        assert_eq!(after, before);
        assert!(mm.mmu().translate(last, prot::WRITE).is_some());
    }

    #[test]
    fn growth_reuses_safe_backing_at_the_map_limit() {
        let p = PAGE_SIZE;
        let (reserved, private, shared, sysv) = (0x200000, 0x300000, 0x400000, 0x500000);
        let mut mm = Mm::new();
        mm.map_anonymous(reserved, p, 0).unwrap();
        mm.map_anonymous(private, 2 * p, RW).unwrap();
        mm.write_kernel(private + p, b"old").unwrap();
        mm.mremap(private, 2 * p, p, false, None).unwrap();
        mm.sync_except(None);
        mm.mmap(
            shared,
            p,
            RW,
            flags::MAP_FIXED | flags::MAP_SHARED | flags::MAP_ANONYMOUS,
            None,
        )
        .unwrap();
        let segment = SharedMemory::new(2 * p).unwrap();
        mm.attach_shm(Some(sysv), &segment, RW, false, (1, 5))
            .unwrap();
        mm.mremap(sysv, 2 * p, p, false, None).unwrap();
        leave_map_slots(&mut mm, 0x1_0000_0000, 0);
        for a in [reserved, private, shared, sysv] {
            assert_eq!(mm.mremap(a, p, 2 * p, false, None), Ok(a));
            assert_eq!(mm.vmas[&a].len, 2 * p);
        }
        let mut byte = [1];
        mm.read(UserSlice::new(private + p, 1), &mut byte).unwrap();
        assert_eq!(byte, [0]);
        assert!(mm.mmu().translate(reserved + p, 0).is_none());
        assert_eq!(mm.fault_past_eof(shared + p, prot::READ), Some(true));
        assert!(mm.mmu().translate(sysv + p, prot::WRITE).is_some());
        for base in [shared, sysv] {
            assert!(
                mm.shared_maps
                    .read()
                    .unwrap()
                    .contains(&(base, base + 2 * p))
            );
        }
    }

    #[test]
    fn mremap_grows_moves_and_shrinks() {
        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let a = mm.mmap(0x100000, 2 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.write_kernel(a, b"keep").unwrap();
        // Free space behind it: extend in place
        let b = mm
            .mremap(a, 2 * PAGE_SIZE, 3 * PAGE_SIZE, false, None)
            .unwrap();
        assert_eq!(b, a);
        mm.write_kernel(a + 2 * PAGE_SIZE, b"x").unwrap();
        // Space behind it taken: fails if moving is not allowed, otherwise moves elsewhere with the
        // contents unchanged
        mm.mmap(a + 3 * PAGE_SIZE, PAGE_SIZE, RW, fixed, None)
            .unwrap();
        assert_eq!(
            mm.mremap(a, 3 * PAGE_SIZE, 5 * PAGE_SIZE, false, None),
            Err(Errno::ENOMEM)
        );
        let c = mm
            .mremap(a, 3 * PAGE_SIZE, 5 * PAGE_SIZE, true, None)
            .unwrap();
        assert_ne!(c, a);
        assert!(!mm.is_mapped(a));
        let mut buf = [0u8; 4];
        mm.read(UserSlice::new(c, 4), &mut buf).unwrap();
        assert_eq!(&buf, b"keep");
        mm.read(UserSlice::new(c + 4 * PAGE_SIZE, 4), &mut buf)
            .unwrap();
        assert_eq!(buf, [0; 4]);
        // Shrink: drop the tail
        assert_eq!(mm.mremap(c, 5 * PAGE_SIZE, PAGE_SIZE, false, None), Ok(c));
        assert!(!mm.is_mapped(c + PAGE_SIZE));
        // A range not fully mapped: shrinking only unmaps the tail (Linux looks up only the
        // mapping at the old address), growing needs the old range in one VMA
        assert_eq!(
            mm.mremap(c, 2 * PAGE_SIZE, 3 * PAGE_SIZE, true, None),
            Err(Errno::EFAULT)
        );
        assert_eq!(mm.mremap(c, 2 * PAGE_SIZE, PAGE_SIZE, true, None), Ok(c));
        assert_eq!(mm.check_mapped(c, 2 * PAGE_SIZE), Err(Errno::ENOMEM));
        assert_eq!(mm.check_mapped(c, PAGE_SIZE), Ok(()));
        // Two mappings Linux would not merge (different permissions) cannot be moved as one
        let d = mm.mmap(0x400000, 2 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.mprotect(d, PAGE_SIZE, prot::READ).unwrap();
        assert_eq!(
            mm.mremap(d, 2 * PAGE_SIZE, 2 * PAGE_SIZE, true, Some(0x800000)),
            Err(Errno::EFAULT)
        );
        mm.mprotect(d, PAGE_SIZE, RW).unwrap();
        assert_eq!(
            mm.mremap(d, 2 * PAGE_SIZE, 2 * PAGE_SIZE, true, Some(0x800000)),
            Ok(0x800000)
        );
    }

    #[test]
    fn mremap_at_the_map_count_limit_changes_nothing() {
        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let a = mm.mmap(0x100000, 4 * PAGE_SIZE, RW, fixed, None).unwrap();
        let w = mm.mmap(0x200000, 2 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.write_kernel(a + PAGE_SIZE, b"keep").unwrap();
        mm.write_kernel(w, b"keep").unwrap();
        // `w` cannot grow in place
        mm.mmap(w + 2 * PAGE_SIZE, PAGE_SIZE, 0, fixed, None)
            .unwrap();
        let kept = |mm: &Mm, at: u64| {
            let mut buf = [0u8; 4];
            mm.read(UserSlice::new(at, 4), &mut buf).is_ok() && &buf == b"keep"
        };
        // Single-page reservations with gaps between them, up to the limit
        let max = MAX_MAP_COUNT.load(Ordering::Relaxed);
        let fillers = 0x1000_0000;
        let mut at = fillers;
        while mm.vmas.len() < max {
            mm.mmap(at, PAGE_SIZE, 0, fixed, None).unwrap();
            at += 2 * PAGE_SIZE;
        }
        // Moving the middle of `a` (split in three), a whole mapping that cannot grow in place, to
        // a fixed target or with MREMAP_DONTUNMAP: refused before anything changes
        let cases: [(u64, u64, u64, Option<u64>); 3] = [
            (a + PAGE_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE, None),
            (w, 2 * PAGE_SIZE, 4 * PAGE_SIZE, None),
            (a + PAGE_SIZE, 2 * PAGE_SIZE, 2 * PAGE_SIZE, Some(0x800000)),
        ];
        for (old, old_len, new_len, target) in cases {
            assert_eq!(
                mm.mremap(old, old_len, new_len, true, target),
                Err(Errno::ENOMEM)
            );
        }
        assert_eq!(
            mm.mremap_dontunmap(a + PAGE_SIZE, 2 * PAGE_SIZE, None)
                .map(|r| r.0),
            Err(Errno::ENOMEM)
        );
        assert!(kept(&mm, a + PAGE_SIZE) && kept(&mm, w));
        assert_eq!(mm.vmas.len(), max);
        // A bad target is EINVAL before the margin, and splits nothing
        mm.munmap(fillers, 20 * PAGE_SIZE).unwrap();
        let before = mm.vmas.len();
        assert_eq!(
            mm.mremap_dontunmap(a + PAGE_SIZE, 2 * PAGE_SIZE, Some(a + 2 * PAGE_SIZE))
                .map(|r| r.0),
            Err(Errno::EINVAL)
        );
        assert_eq!(mm.vmas.len(), before);
        // With room again the move goes ahead
        let b = mm
            .mremap(a + PAGE_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE, true, None)
            .unwrap();
        assert!(kept(&mm, b) && !mm.is_mapped(a + PAGE_SIZE));
    }

    #[test]
    fn mremap_shared_anonymous_regrowth_keeps_aliases_and_the_original_extent() {
        let mut mm = Mm::new();
        let p = PAGE_SIZE;
        let fixed = flags::MAP_SHARED | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let a = mm.mmap(0x100000, 3 * p, RW, fixed, None).unwrap();
        // Keep an alias of the last page while shrinking and regrowing the original in place.
        let alias = mm.mremap(a + 2 * p, 0, p, true, None).unwrap();
        mm.mremap(a, 3 * p, p, false, None).unwrap();
        mm.write_kernel(alias, b"x").unwrap();
        for n in 1..5 {
            assert_eq!(mm.mremap(a, n * p, (n + 1) * p, false, None), Ok(a));
        }
        let mut byte = [0];
        mm.read(UserSlice::new(a + 2 * p, 1), &mut byte).unwrap();
        assert_eq!(&byte, b"x");
        assert_eq!(mm.futex_key(a + 2 * p, false), mm.futex_key(alias, false));
        assert_eq!(mm.fault_past_eof(a + 3 * p, prot::READ), Some(true));
        assert_eq!(
            mm.residency(a + 2 * p, 3 * p).unwrap(),
            [true, false, false]
        );
        assert_eq!(mm.pagemap(a + 3 * p, 2), [0, 0]);
        assert_eq!(mm.resident_in(a + 3 * p, 2 * p), 0);

        // An independent shared mapping at the next address still starts a different Linux VMA.
        mm.mmap(a + 5 * p, p, RW, fixed, None).unwrap();
        assert_eq!(mm.mremap(a, 6 * p, 7 * p, true, None), Err(Errno::EFAULT));
    }

    #[test]
    fn mremap_extends_shared_file_mappings_with_the_file() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("appine-mremap-{}", std::process::id()));
        let mut f = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        f.write_all(&vec![1u8; PAGE_SIZE as usize]).unwrap();
        f.write_all(&vec![2u8; PAGE_SIZE as usize]).unwrap();
        let mut mm = Mm::new();
        let a = mm
            .mmap(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_SHARED,
                Some((f.as_raw_fd(), 0, true)),
            )
            .unwrap();
        drop(f);
        let b = mm.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, true, None).unwrap();
        let mut buf = [0u8; 1];
        mm.read(UserSlice::new(b + PAGE_SIZE, 1), &mut buf).unwrap();
        assert_eq!(buf, [2]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn brk_grows_and_shrinks() {
        let mut mm = Mm::new();
        mm.set_brk(0x50_0123);
        assert_eq!(mm.brk(0, false), 0x50_0123);
        assert_eq!(mm.brk(0x50_3000, false), 0x50_3000);
        mm.write_kernel(0x50_2ff0, &[1; 16]).unwrap();
        assert_eq!(mm.brk(0x50_1000, false), 0x50_1000);
        assert!(mm.mmu().translate(0x50_2000, 0).is_none());
    }

    #[test]
    fn brk_extends_one_vma_and_zeroes_regrown_pages() {
        let mut mm = Mm::new();
        mm.set_brk(0x50_0000);
        for i in 1..=64 {
            assert_eq!(
                mm.brk(0x50_0000 + i * PAGE_SIZE, false),
                0x50_0000 + i * PAGE_SIZE
            );
        }
        assert_eq!(mm.vmas.len(), 1);
        mm.write_kernel(0x53_f000, b"old").unwrap();
        mm.brk(0x52_0000, false);
        mm.brk(0x54_0000, false);
        assert_eq!(mm.vmas.len(), 1);
        let mut buf = [1u8; 3];
        mm.read(UserSlice::new(0x53_f000, 3), &mut buf).unwrap();
        assert_eq!(buf, [0; 3]);
        // Growing further in the child is still one VMA, with the contents copied over
        mm.write_kernel(0x50_0000, b"heap").unwrap();
        let child = mm.fork().unwrap();
        let mut buf = [0u8; 4];
        {
            let mut child = child.borrow_mut();
            assert_eq!(child.brk(0x58_0000, false), 0x58_0000);
            assert_eq!(child.vmas.len(), 1);
            child.read(UserSlice::new(0x50_0000, 4), &mut buf).unwrap();
            assert_eq!(&buf, b"heap");
        }
        // After a page in the middle of the heap is replaced, the part after it can still grow; the
        // page the child borrowed is copied for it first
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        mm.mmap(0x50_0000, PAGE_SIZE, 0, anon, None).unwrap();
        child
            .borrow()
            .read(UserSlice::new(0x50_0000, 4), &mut buf)
            .unwrap();
        assert_eq!(&buf, b"heap");
        assert_eq!(mm.brk(0x60_0000, false), 0x60_0000);
        assert_eq!(mm.vmas.len(), 2);
        let regions = mm.regions();
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[1].name.as_deref(), Some(&b"[heap]"[..]));
    }

    /// Reads one byte at `addr`.
    fn byte(mm: &Rc<RefCell<Mm>>, addr: u64) -> u8 {
        let mut b = [0u8];
        mm.borrow().read(UserSlice::new(addr, 1), &mut b).unwrap();
        b[0]
    }

    fn poke(mm: &Rc<RefCell<Mm>>, addr: u64, b: u8) {
        mm.borrow().write(UserSlice::new(addr, 1), &[b]).unwrap();
    }

    fn writable(mm: &Rc<RefCell<Mm>>, addr: u64) -> bool {
        mm.borrow().mmu().translate(addr, prot::WRITE).is_some()
    }

    /// Fail the nth operation and restore the previous countdown even on unwind.
    fn with_failpoint<T>(countdown: &Cell<usize>, nth: usize, f: impl FnOnce() -> T) -> T {
        struct Reset<'a> {
            countdown: &'a Cell<usize>,
            previous: usize,
        }
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.countdown.set(self.previous);
            }
        }
        assert!(nth > 0);
        let _guard = Reset {
            countdown,
            previous: countdown.replace(nth),
        };
        let result = f();
        assert_eq!(countdown.get(), 0, "failpoint was not reached");
        result
    }

    fn with_unmap_prepare_failure<T>(nth: usize, f: impl FnOnce() -> T) -> T {
        UNMAP_PREPARE_FAIL.with(|countdown| with_failpoint(countdown, nth, f))
    }

    #[test]
    fn munmap_prepare_failure_preserves_mappings_and_loans_until_retry() {
        fn page_state(mm: &Mm, va: u64) -> ([Option<NonNull<u8>>; 3], u8) {
            let translations =
                [prot::READ, prot::WRITE, prot::EXEC].map(|p| mm.mmu.translate(va, p));
            assert!(translations[0].is_some());
            let mut byte = [0];
            mm.read(UserSlice::new(va, 1), &mut byte).unwrap();
            (translations, byte[0])
        }
        let p = PAGE_SIZE;
        let first = LEAF_SPAN;
        let last = 3 * LEAF_SPAN;
        let loan = last - 2 * p;
        let lo = first + p;
        let hi = last + p;
        for nth in [1, 2] {
            let parent = Mm::new().into_shared();
            parent.borrow_mut().map_anonymous(loan, 2 * p, RW).unwrap();
            poke(&parent, loan, b'A');
            poke(&parent, loan + p, b'B');
            let child = parent.borrow_mut().fork().unwrap();
            let mut mm = child.borrow_mut();
            let shared = flags::MAP_FIXED | flags::MAP_SHARED | flags::MAP_ANONYMOUS;
            mm.mmap(first, LEAF_SPAN, RW | prot::EXEC, shared, None)
                .unwrap();
            mm.map_anonymous(last, LEAF_SPAN, RW).unwrap();
            mm.write(UserSlice::new(lo, 1), b"S").unwrap();
            mm.write(UserSlice::new(last, 1), b"T").unwrap();
            mm.vdso = loan;
            mm.sync_except(None);

            let layout = |mm: &Mm| {
                mm.vmas
                    .iter()
                    .map(|(&s, v)| (s, v.len, v.host, Arc::as_ptr(&v.region)))
                    .collect::<Vec<_>>()
            };
            let original = layout(&mm);
            let mut entries = Vec::new();
            for (&s, v) in &mm.vmas {
                for va in (s..s + v.len).step_by(p as usize) {
                    let watch = mm.mmu.watch_readable_page(va).unwrap();
                    entries.push((va, page_state(&mm, va), watch));
                }
            }
            let before = mm.mmu.table_bytes();
            assert_eq!(
                with_unmap_prepare_failure(nth, || mm.munmap(lo, hi - lo)),
                Err(Errno::ENOMEM)
            );
            assert_eq!(mm.mmu.table_bytes(), before + (nth as u64 - 1) * p);
            assert_eq!(layout(&mm), original);
            assert!(mm.graveyard.is_empty() && !mm.dirty);
            assert!(mm.code_ranges.is_empty() && !mm.exec_changes.is_pending());
            assert_eq!(
                *mm.shared_maps.read().unwrap(),
                [(first, first + LEAF_SPAN)]
            );
            assert_eq!(mm.vdso, loan);
            for (va, state, watch) in &entries {
                assert_eq!(page_state(&mm, *va), *state);
                assert!(watch.is_current());
            }
            for va in [loan, loan + p] {
                let owner = parent.borrow();
                let host = owner.mmu.translate(va, prot::READ).unwrap();
                assert_eq!(mm.cow.borrow().borrowed_at(va).unwrap().0, host);
                assert!(owner.cow.borrow().contains_lent(va));
                assert_eq!(
                    owner.loans.borrow().shared_stats(host.as_ptr() as usize, p),
                    (1, p / 2)
                );
            }
            drop(mm);
            poke(&child, loan, b'C');
            assert_eq!((byte(&child, loan), byte(&parent, loan)), (b'C', b'A'));
            assert!(!writable(&parent, loan + p));

            let mut mm = child.borrow_mut();
            mm.munmap(lo, hi - lo).unwrap();
            assert_eq!(mm.mmu.next_present(lo, hi), hi);
            assert_eq!(mm.graveyard.len(), 3);
            assert!(mm.dirty);
            assert!(!mm.exec_changes.is_pending());
            assert_eq!(mm.code_ranges, [(lo, LEAF_SPAN - p)]);
            assert_eq!(*mm.shared_maps.read().unwrap(), [(first, lo)]);
            assert_eq!(mm.vdso, 0);
            assert!(mm.cow.borrow().borrowed.is_empty());
            assert!(parent.borrow().cow.borrow().lent.is_empty());
            assert!(parent.borrow().loans.borrow().extents.is_empty());
            assert!(writable(&parent, loan + p));
            for (va, _, watch) in entries {
                assert_eq!(watch.is_current(), !(lo..hi).contains(&va));
            }
        }
    }

    #[test]
    fn discard_prepare_failure_preserves_anonymous_contents_and_translations() {
        let mut mm = Mm::new();
        let base = LEAF_SPAN;
        let addr = base + PAGE_SIZE;
        let rwx = RW | prot::EXEC;
        mm.map_anonymous(base, LEAF_SPAN, rwx).unwrap();
        mm.write(UserSlice::new(addr, 1), b"D").unwrap();
        mm.sync_except(None);
        let host = mm.mmu.translate(addr, rwx).unwrap();
        let watch = mm.mmu.watch_readable_page(addr).unwrap();
        let before = mm.mmu.table_bytes();
        let (rereads, res) = with_unmap_prepare_failure(1, || {
            mm.discard_with_pagemap(addr, PAGE_SIZE, false, false)
        });
        assert_eq!(res, Err(Errno::ENOMEM));
        assert!(rereads.is_empty() && mm.code_ranges.is_empty() && !mm.dirty);
        assert_eq!(mm.mmu.translate(addr, rwx), Some(host));
        assert!(watch.is_current());
        let mut byte = [0];
        mm.read(UserSlice::new(addr, 1), &mut byte).unwrap();
        assert_eq!(byte, *b"D");
        assert_eq!(
            mm.discard_with_pagemap(addr, PAGE_SIZE, false, false).1,
            Ok(())
        );
        assert_eq!(mm.mmu.table_bytes(), before + PAGE_SIZE);
        assert_eq!(
            mm.mmu.next_present(addr, addr + PAGE_SIZE),
            addr + PAGE_SIZE
        );
        assert!(!watch.is_current());
        mm.read(UserSlice::new(addr, 1), &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    #[test]
    fn discard_prepare_failure_preserves_private_file_copies() {
        use std::os::fd::AsRawFd;

        let mut mm = Mm::new();
        let file = appine_hal::memfd(c"discard-private-copy").unwrap();
        let len = appine_hal::page_size() as u64;
        file.set_len(len).unwrap();
        let addr = mm
            .mmap(
                0,
                len,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        // Exercise the software tracking path even on hosts with readable pagemap.
        let pages = FilePages::new(None, BTreeSet::new());
        mm.vmas.get_mut(&addr).unwrap().pages = Some(pages.clone());
        mm.mprotect(addr, len, RW).unwrap();
        mm.write(UserSlice::new(addr, 1), b"F").unwrap();
        let host = mm.mmu.translate(addr, RW).unwrap();
        let watch = mm.mmu.watch_readable_page(addr).unwrap();
        assert!(pages.copied.borrow().contains(&0));
        assert_eq!(
            with_unmap_prepare_failure(1, || mm.discard_range(addr, len, false)).1,
            Err(Errno::ENOMEM)
        );
        assert!(pages.copied.borrow().contains(&0));
        assert_eq!(mm.mmu.translate(addr, RW), Some(host));
        assert!(watch.is_current());
        let mut byte = [0];
        mm.read(UserSlice::new(addr, 1), &mut byte).unwrap();
        assert_eq!(byte, *b"F");
        assert_eq!(mm.discard_range(addr, len, false).1, Ok(()));
        assert!(pages.copied.borrow().is_empty());
        assert!(!watch.is_current());
    }

    #[test]
    fn truncate_and_fill_invalidation_expire_watches_on_prepare_failure() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let mut mm = Mm::new();
        let file = appine_hal::memfd(c"truncate-watch-oom").unwrap();
        file.set_len(2 * PAGE_SIZE).unwrap();
        let meta = file.metadata().unwrap();
        let shared = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                RW,
                flags::MAP_SHARED,
                Some((file.as_raw_fd(), 0, true)),
            )
            .unwrap();
        let kept_file_watch = mm.mmu.watch_readable_page(shared).unwrap();
        let tail_file_watch = mm.mmu.watch_readable_page(shared + PAGE_SIZE).unwrap();
        assert!(with_unmap_prepare_failure(1, || {
            mm.file_truncated(meta.dev(), meta.ino(), PAGE_SIZE)
        }));
        assert_eq!(mm.vmas[&shared].file_len, PAGE_SIZE);
        assert!(mm.dirty);
        assert!(mm.mmu.translate(shared, prot::READ).is_some());
        assert!(mm.mmu.translate(shared + PAGE_SIZE, 0).is_none());
        assert!(kept_file_watch.is_current());
        assert!(!tail_file_watch.is_current());

        let host = appine_hal::memfd(c"fill-invalidate-watch-oom").unwrap();
        host.set_len(2 * PAGE_SIZE).unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let fill = Fill::new(host, 2 * PAGE_SIZE, source);
        fill.store(
            (0, 2 * PAGE_SIZE),
            &vec![b'Z'; 2 * PAGE_SIZE as usize],
            false,
        )
        .unwrap();
        let fa = mm
            .mmap_fill(0, 2 * PAGE_SIZE, RW, flags::MAP_PRIVATE, (fill.clone(), 0))
            .unwrap();
        assert!(mm.fault_in(fa, prot::READ));
        assert!(mm.mmu.translate(fa + PAGE_SIZE, prot::READ).is_some());
        let kept_fill_watch = mm.mmu.watch_readable_page(fa).unwrap();
        let stale_fill_watch = mm.mmu.watch_readable_page(fa + PAGE_SIZE).unwrap();
        mm.dirty = false;
        assert!(with_unmap_prepare_failure(1, || {
            mm.invalidate_fill(&fill.pages, 1, 2)
        }));
        assert!(mm.dirty);
        assert!(mm.mmu.translate(fa, prot::READ).is_some());
        assert!(mm.mmu.translate(fa + PAGE_SIZE, 0).is_none());
        assert!(kept_fill_watch.is_current());
        assert!(!stale_fill_watch.is_current());
    }

    fn read4(mm: &Mm, addr: u64) -> [u8; 4] {
        let mut buf = [0u8; 4];
        mm.read(UserSlice::new(addr, 4), &mut buf).unwrap();
        buf
    }

    #[test]
    fn file_truncated_superpage_oom_clears_enclosing_superpage_and_refaults_valid_pages() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{FileExt, MetadataExt};

        fn memfd_with(len: u64, writes: &[(u64, &[u8])]) -> (std::fs::File, u64, u64) {
            let file = appine_hal::memfd(c"truncate-oom").unwrap();
            file.set_len(len).unwrap();
            for &(off, data) in writes {
                file.write_all_at(data, off).unwrap();
            }
            let meta = file.metadata().unwrap();
            (file, meta.dev(), meta.ino())
        }

        let p = PAGE_SIZE;
        let rwx = RW | prot::EXEC;
        let mut mm = Mm::new();

        // 1. Shared executable file spanning two 2 MiB superpages; truncate into the second on OOM.
        let (shared_file, dev, ino) = memfd_with(
            2 * LEAF_SPAN,
            &[(0, b"SP0!"), (LEAF_SPAN, b"SP1!"), (LEAF_SPAN + p, b"TAIL")],
        );
        let base = LEAF_SPAN;
        mm.mmap(
            base,
            2 * LEAF_SPAN,
            rwx,
            flags::MAP_FIXED | flags::MAP_SHARED,
            Some((shared_file.as_raw_fd(), 0, true)),
        )
        .unwrap();
        assert!(mm.mmu.translate(base, rwx).is_some());
        assert!(mm.mmu.translate(base + LEAF_SPAN + p, rwx).is_some());
        let watch_sp0 = mm.mmu.watch_readable_page(base).unwrap();
        let watch_valid = mm.mmu.watch_readable_page(base + LEAF_SPAN).unwrap();
        let watch_tail = mm.mmu.watch_readable_page(base + LEAF_SPAN + p).unwrap();
        mm.dirty = false;
        mm.code_ranges.clear();
        let before = mm.mmu.table_bytes();

        assert!(with_unmap_prepare_failure(1, || {
            mm.file_truncated(dev, ino, LEAF_SPAN + p)
        }));
        shared_file.set_len(LEAF_SPAN + p).unwrap();

        assert_eq!(mm.mmu.table_bytes(), before);
        assert!(mm.dirty);
        assert_eq!(mm.code_ranges, [(base + LEAF_SPAN + p, LEAF_SPAN - p)]);
        assert_eq!(mm.vmas[&base].file_len, LEAF_SPAN + p);
        assert!(mm.mmu.translate(base, rwx).is_some());
        assert!(watch_sp0.is_current());
        assert_eq!(
            mm.mmu.next_present(base + LEAF_SPAN, base + 2 * LEAF_SPAN),
            base + 2 * LEAF_SPAN
        );
        assert!(!watch_valid.is_current() && !watch_tail.is_current());

        // Valid page in the cleared superpage faults back in; truncated tail gives guest SIGBUS.
        assert!(mm.fault_in(base + LEAF_SPAN, prot::READ));
        assert!(mm.mmu.translate(base + LEAF_SPAN, rwx).is_some());
        assert_eq!(&read4(&mm, base + LEAF_SPAN), b"SP1!");
        assert!(!mm.fault_in(base + LEAF_SPAN + p, prot::READ));
        assert_eq!(
            mm.fault_past_eof(base + LEAF_SPAN + p, prot::READ),
            Some(true)
        );
        assert_eq!(
            mm.mmu
                .next_present(base + LEAF_SPAN + p, base + 2 * LEAF_SPAN),
            base + 2 * LEAF_SPAN
        );

        // 2. Private file mapping as a 2 MiB superpage with a private CoW write in page 0.
        let (priv_file, dev, ino) = memfd_with(LEAF_SPAN, &[(0, b"ORIG"), (p, b"GONE")]);
        let priv_base = 4 * LEAF_SPAN;
        mm.mmap(
            priv_base,
            LEAF_SPAN,
            RW,
            flags::MAP_FIXED | flags::MAP_PRIVATE,
            Some((priv_file.as_raw_fd(), 0, false)),
        )
        .unwrap();
        // Force normal pagemap-backed superpage path so writing page 0 keeps the L2 superpage.
        mm.vmas.get_mut(&priv_base).unwrap().pages = None;
        let tables_before_fault = mm.mmu.table_bytes();
        assert!(mm.fault_in(priv_base, prot::WRITE));
        assert_eq!(mm.mmu.table_bytes(), tables_before_fault);
        mm.write(UserSlice::new(priv_base, 4), b"COW!").unwrap();
        let priv_watch_kept = mm.mmu.watch_readable_page(priv_base).unwrap();
        let priv_watch_tail = mm.mmu.watch_readable_page(priv_base + p).unwrap();
        let before = mm.mmu.table_bytes();

        assert!(with_unmap_prepare_failure(1, || mm.file_truncated(dev, ino, p)));
        priv_file.set_len(p).unwrap();

        assert_eq!(mm.mmu.table_bytes(), before);
        assert_eq!(
            mm.mmu.next_present(priv_base, priv_base + LEAF_SPAN),
            priv_base + LEAF_SPAN
        );
        assert!(!priv_watch_kept.is_current() && !priv_watch_tail.is_current());

        assert!(mm.fault_in(priv_base, prot::WRITE));
        assert!(mm.mmu.translate(priv_base, RW).is_some());
        assert_eq!(&read4(&mm, priv_base), b"COW!");
        assert!(!mm.fault_in(priv_base + p, prot::READ));
        assert_eq!(mm.fault_past_eof(priv_base + p, prot::READ), Some(true));

        // 3. Adjacent private anonymous VMA in the same 2 MiB L3 table is untouched by OOM fallback.
        let l3_base = 6 * LEAF_SPAN;
        let (small_file, dev, ino) = memfd_with(2 * p, &[]);
        mm.mmap(
            l3_base,
            2 * p,
            RW,
            flags::MAP_FIXED | flags::MAP_SHARED,
            Some((small_file.as_raw_fd(), 0, true)),
        )
        .unwrap();
        let anon = l3_base + 2 * p;
        mm.map_anonymous(anon, p, RW).unwrap();
        mm.write(UserSlice::new(anon, 4), b"ANON").unwrap();
        let anon_watch = mm.mmu.watch_readable_page(anon).unwrap();
        let anon_host = mm.mmu.translate(anon, RW).unwrap();
        assert!(with_unmap_prepare_failure(1, || mm.file_truncated(dev, ino, p)));
        assert!(mm.mmu.translate(l3_base + p, 0).is_none());
        assert_eq!(mm.mmu.translate(anon, RW), Some(anon_host));
        assert!(anon_watch.is_current());
        assert_eq!(&read4(&mm, anon), b"ANON");
    }

    #[test]
    fn invalidate_fill_superpage_oom_clears_enclosing_superpage_and_refaults_valid_pages() {
        let p = PAGE_SIZE;
        let mut mm = Mm::new();

        let mut data = vec![b'F'; LEAF_SPAN as usize];
        data[..4].copy_from_slice(b"PG00");
        data[p as usize..p as usize + 4].copy_from_slice(b"PG01");
        data[(2 * p) as usize..(2 * p) as usize + 4].copy_from_slice(b"PG02");

        for (shared, base, mapping_prot, fault_prot, written) in [
            (false, LEAF_SPAN, RW | prot::EXEC, prot::READ, *b"MINE"),
            (true, 3 * LEAF_SPAN, RW, prot::WRITE, *b"DIRT"),
        ] {
            let host = appine_hal::memfd(c"fuse-superpage-oom").unwrap();
            host.set_len(LEAF_SPAN).unwrap();
            let oflags = if shared { crate::fd::oflags::O_RDWR } else { 0 };
            let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), oflags);
            let fill = Rc::new(Fill {
                shared,
                source,
                pages: FillPages::new(host, LEAF_SPAN),
            });
            fill.store((0, LEAF_SPAN), &data, false).unwrap();
            let map_flags = flags::MAP_FIXED
                | if shared {
                    flags::MAP_SHARED
                } else {
                    flags::MAP_PRIVATE
                };
            mm.mmap_fill(base, LEAF_SPAN, mapping_prot, map_flags, (fill.clone(), 0))
                .unwrap();
            assert!(mm.fault_in(base, fault_prot));
            assert!(mm.mmu.translate(base + 511 * p, mapping_prot).is_some());
            mm.write(UserSlice::new(base, 4), &written).unwrap();
            let watches = [0, 1, 2].map(|i| mm.mmu.watch_readable_page(base + i * p).unwrap());
            mm.dirty = false;
            mm.code_ranges.clear();
            let before = mm.mmu.table_bytes();

            assert!(with_unmap_prepare_failure(1, || {
                mm.invalidate_fill(&fill.pages, 1, 2)
            }));
            fill.pages.invalidate(1, 2);

            assert_eq!(mm.mmu.table_bytes(), before);
            assert!(mm.dirty);
            let expected_code = if mapping_prot & prot::EXEC != 0 {
                vec![(base + p, p)]
            } else {
                Vec::new()
            };
            assert_eq!(mm.code_ranges, expected_code);
            assert_eq!(
                mm.mmu.next_present(base, base + LEAF_SPAN),
                base + LEAF_SPAN
            );
            assert!(watches.iter().all(|w| !w.is_current()));

            // Invalidated page 1 requests a daemon fill; valid pages 0 and 2 fault back in intact.
            assert!(!mm.fault_in(base + p, prot::READ));
            assert!(mm.fill_wanted(base + p, prot::READ).is_some());
            assert!(mm.fault_in(base, fault_prot));
            assert!(mm.mmu.translate(base, mapping_prot).is_some());
            assert!(mm.mmu.translate(base + p, 0).is_none());
            assert!(mm.mmu.translate(base + 2 * p, mapping_prot).is_some());
            assert_eq!(read4(&mm, base), written);
            assert_eq!(&read4(&mm, base + 2 * p), b"PG02");
            if shared {
                assert_eq!(
                    fill.pages.dirty_runs(0).unwrap(),
                    vec![(0, written.to_vec())]
                );
            }
        }
    }

    fn with_cow_map_failure<T>(nth: usize, f: impl FnOnce() -> T) -> T {
        COW_MAP_FAIL.with(|countdown| with_failpoint(countdown, nth, f))
    }

    #[test]
    fn try_fault_in_never_exposes_borrower_backing_for_borrowed_page() {
        let parent = Mm::new().into_shared();
        let a = LEAF_SPAN;
        let sibling = a + PAGE_SIZE;
        parent
            .borrow_mut()
            .map_anonymous(a, 2 * PAGE_SIZE, RW)
            .unwrap();
        poke(&parent, a, b'p');
        let owner = parent.borrow().mmu.translate(a, prot::READ).unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        assert!(child.borrow().cow_break(sibling));
        assert_ne!(child.borrow().vmas[&a].host, owner);

        for mm in [&child, &parent] {
            let mut mm = mm.borrow_mut();
            mm.mmu.unmap(a, 2 * PAGE_SIZE).unwrap();
            assert_eq!(mm.try_fault_in(a, prot::WRITE), Ok(false));
            assert_eq!(mm.mmu.next_present(a, sibling), sibling);
            assert_eq!(mm.try_fault_in(sibling, prot::READ), Ok(true));
            assert!(mm.mmu.translate(sibling, prot::READ).is_some());
            assert_eq!(mm.mmu.next_present(a, sibling), sibling);

            mm.mmu.unmap(sibling, PAGE_SIZE).unwrap();
            let mut walk = PopulateWalk::new(a, 2 * PAGE_SIZE);
            assert!(matches!(
                mm.populate_step(&mut walk, false),
                Ok(PopulateStep::Done)
            ));
            assert!(mm.mmu.translate(sibling, prot::READ).is_some());
            assert_eq!(mm.mmu.next_present(a, sibling), sibling);
            assert_eq!(
                with_cow_map_failure(1, || mm.try_fault_in(a, prot::READ)),
                Ok(false)
            );
            assert_eq!(mm.try_fault_in(a, prot::READ), Ok(true));
            assert_eq!(mm.mmu.translate(a, prot::READ), Some(owner));
            assert!(mm.mmu.translate(a, prot::WRITE).is_none());
        }
        assert_eq!(byte(&child, a), b'p');
        // Repossession cannot upgrade an absent PTE. The ordinary write fault must finish it.
        parent.borrow_mut().mmu.unmap(a, PAGE_SIZE).unwrap();
        assert!(!parent.borrow().cow_break(a));
        assert!(parent.borrow().cow.borrow().lent.is_empty());
        assert_eq!(parent.borrow().try_fault_in(a, prot::WRITE), Ok(true));
        assert!(writable(&parent, a));
    }

    #[test]
    fn fork_lend_map_shared_failure_rolls_back_and_preserves_isolation() {
        let parent = Mm::new().into_shared();
        let (a, b) = (LEAF_SPAN, 2 * LEAF_SPAN);
        for page in [a, b] {
            parent
                .borrow_mut()
                .map_anonymous(page, PAGE_SIZE, RW)
                .unwrap();
            poke(&parent, page, b'p');
        }
        parent.borrow_mut().dirty = false;
        // Two child runs, then two parent runs. Fail each, including after the first downgrade.
        for nth in 1..=4 {
            assert!(matches!(
                with_cow_map_failure(nth, || parent.borrow_mut().fork()),
                Err(Errno::ENOMEM)
            ));
            let mm = parent.borrow();
            assert!(mm.cow.borrow().lent.is_empty());
            assert!(mm.loans.borrow().extents.is_empty());
            assert!(!mm.dirty);
            for page in [a, b] {
                assert!(mm.mmu.translate(page, prot::WRITE).is_some());
            }
        }

        let child = parent.borrow_mut().fork().unwrap();
        poke(&child, b, b'c');
        // Only a remains lent. A failed downgrade of b must preserve the first child's loan.
        assert!(matches!(
            with_cow_map_failure(3, || parent.borrow_mut().fork()),
            Err(Errno::ENOMEM)
        ));
        assert_eq!(
            parent.borrow().cow.borrow().lent,
            BTreeMap::from([(a, PAGE_SIZE)])
        );
        let key = parent.borrow().vmas[&a].host.as_ptr() as usize;
        assert_eq!(parent.borrow().loans.borrow().extents[&key].users(), 2);
        assert!(!writable(&parent, a));
        assert!(writable(&parent, b));
        poke(&parent, a, b'q');
        assert_eq!((byte(&child, a), byte(&child, b)), (b'p', b'c'));
        assert!(parent.borrow().loans.borrow().extents.is_empty());
    }

    #[test]
    fn mprotect_cow_entries_failure_preserves_cow_isolation() {
        let parent = Mm::new().into_shared();
        let a = LEAF_SPAN;
        let len = 3 * PAGE_SIZE;
        parent.borrow_mut().map_anonymous(a, len, RW).unwrap();
        parent.borrow().write(UserSlice::new(a, 2), b"ab").unwrap();
        parent.borrow_mut().mprotect(a, len, 0).unwrap();
        for new in [RW, prot::WRITE] {
            let child = parent.borrow_mut().fork().unwrap();
            {
                let mut mm = child.borrow_mut();
                assert_eq!(mm.mmu.next_present(a, a + len), a + len);
                mm.materialize_range(a + PAGE_SIZE, PAGE_SIZE, true)
                    .unwrap();
                assert_eq!(
                    with_cow_map_failure(2, || mm.mprotect(a, len, new)),
                    Err(Errno::ENOMEM)
                );
                assert_eq!(mm.vmas[&a].prot, 0);
                // The first entry was installed with prot 0. The failed second one is still absent.
                assert_eq!(mm.mmu.next_present(a, a + len), a);
                assert_eq!(mm.mmu.next_present(a + 2 * PAGE_SIZE, a + len), a + len);
                for page in [a, a + 2 * PAGE_SIZE] {
                    assert!(mm.mmu.translate(page, 0).is_none());
                }
                // Inspect the host address retained by the prot-0 entry without invoking a fault.
                mm.mmu.protect(a, PAGE_SIZE, prot::READ).unwrap();
                assert_eq!(
                    mm.mmu.translate(a, prot::READ),
                    Some(parent.borrow().vmas[&a].host)
                );
                mm.mmu.protect(a, PAGE_SIZE, 0).unwrap();
                mm.mprotect(a, len, new).unwrap();
                assert_eq!(mm.vmas[&a].prot, new);
                assert_eq!(
                    mm.mmu.translate(a, prot::READ),
                    Some(parent.borrow().vmas[&a].host)
                );
                assert!(mm.mmu.translate(a, prot::WRITE).is_none());
            }
            assert_eq!(byte(&child, a), b'a');
            poke(&child, a, b'x');
            assert_eq!((byte(&child, a), byte(&child, a + 1)), (b'x', b'b'));
        }
        parent.borrow_mut().mprotect(a, len, RW).unwrap();
        assert_eq!((byte(&parent, a), byte(&parent, a + 1)), (b'a', b'b'));
    }

    #[test]
    fn extent_fork_touch_drop_preserves_superpages() {
        let base = 8 * LEAF_SPAN;
        let len = 8 * LEAF_SPAN;
        let parent = Mm::new().into_shared();
        parent.borrow_mut().map_anonymous(base, len, RW).unwrap();
        let data = vec![0x5a; len as usize];
        parent
            .borrow()
            .write(UserSlice::new(base, data.len()), &data)
            .unwrap();
        let initial = parent.borrow().mmu.table_pages();
        assert!(initial < 8);
        for iteration in 0..100 {
            let offset = [0, len / 2, len - PAGE_SIZE][iteration % 3];
            let page = base + offset;
            let before = parent.borrow().mmu.table_pages();
            let child = parent.borrow_mut().fork().unwrap();
            assert_eq!(parent.borrow().cow.borrow().lent.len(), 1);
            assert_eq!(parent.borrow().loans.borrow().extents.len(), 1);
            assert_eq!(child.borrow().cow.borrow().borrowed.len(), 1);
            assert_eq!(child.borrow().cow.borrow().borrowed_pages, len / PAGE_SIZE);
            assert_eq!(parent.borrow().mmu.table_pages(), before);
            assert_eq!(child.borrow().mmu.table_pages(), initial);
            let (writer, reader) = if iteration % 2 == 0 {
                (&child, &parent)
            } else {
                (&parent, &child)
            };
            poke(writer, page, 0xa5);
            assert_eq!(byte(reader, page), 0x5a);
            let pieces = if offset == len / 2 { 2 } else { 1 };
            assert_eq!(parent.borrow().loans.borrow().extents.len(), pieces);
            assert_eq!(child.borrow().cow.borrow().borrowed.len(), pieces);
            assert_eq!(child.borrow().mmu.table_pages(), initial + 1);
            drop(child);
            assert!(parent.borrow().loans.borrow().extents.is_empty());
            assert!(parent.borrow().cow.borrow().lent.is_empty());
            assert!(writable(&parent, base) && writable(&parent, base + len - PAGE_SIZE));
            assert!(parent.borrow().mmu.table_pages() <= initial + 3);
            poke(&parent, page, 0x5a);
        }
    }

    #[test]
    fn extent_recall_and_materialize_roll_back_across_leaves() {
        let base = 4 * LEAF_SPAN;
        let len = 2 * LEAF_SPAN;
        let parent = Mm::new().into_shared();
        parent.borrow_mut().map_anonymous(base, len, RW).unwrap();
        let bytes = vec![0x39; len as usize];
        parent
            .borrow()
            .write(UserSlice::new(base, bytes.len()), &bytes)
            .unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        for (recall, leaf) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
            let result = with_cow_map_failure(leaf, || {
                if recall {
                    parent.borrow().recall_range(base, base + len)
                } else {
                    child.borrow().materialize_range(base, len, true)
                }
            });
            assert_eq!(result, Err(Errno::ENOMEM));
            assert_eq!(
                appine_hal::resident_pages(child.borrow().vmas[&base].host.as_ptr(), len as usize),
                0
            );
            assert_eq!(child.borrow().cow.borrow().borrowed_pages, len / PAGE_SIZE);
            assert_eq!(child.borrow().resident_split(), (len / PAGE_SIZE, 0, 0));
            assert_eq!(child.borrow().resident_pages(), len / PAGE_SIZE);
            assert_eq!(
                parent.borrow().cow_shared(base, base + len),
                (len / PAGE_SIZE, len / 2)
            );
            for g in [base, base + LEAF_SPAN, base + len - PAGE_SIZE] {
                assert_eq!(
                    child.borrow().mmu.translate(g, prot::READ),
                    parent.borrow().mmu.translate(g, prot::READ)
                );
                assert!(!writable(&parent, g) && !writable(&child, g));
            }
        }
        // Split the host loan into three different borrower sets. Failure in the
        // middle must return the successful prefix and reinsert the untouched tail.
        let sibling = parent.borrow_mut().fork().unwrap();
        poke(&sibling, base + PAGE_SIZE, 0x41);
        assert_eq!(
            with_cow_map_failure(3, || parent.borrow().recall_range(base, base + len)),
            Err(Errno::ENOMEM)
        );
        // Only the host page containing the successfully recalled prefix remains resident.
        assert_eq!(
            appine_hal::resident_pages(child.borrow().vmas[&base].host.as_ptr(), len as usize),
            appine_hal::page_size() / PAGE_SIZE as usize
        );
        assert!(writable(&parent, base));
        assert!(!writable(&parent, base + PAGE_SIZE));
        assert_eq!(
            parent.borrow().cow_shared(base, base + len).0,
            len / PAGE_SIZE - 1
        );
        parent.borrow().recall_range(base, base + len).unwrap();
        assert!(parent.borrow().loans.borrow().extents.is_empty());
        assert_eq!(byte(&sibling, base + PAGE_SIZE), 0x41);
        assert_eq!(byte(&child, base + PAGE_SIZE), 0x39);
    }

    #[test]
    fn materialize_failure_stages_only_the_attempted_leaf_in_a_pinned_region() {
        let host_page = appine_hal::page_size();
        let base = LEAF_SPAN - 2 * host_page as u64;
        let len = 3 * host_page;
        let parent = Mm::new().into_shared();
        parent
            .borrow_mut()
            .map_anonymous(base, len as u64, RW)
            .unwrap();
        let bytes = vec![0x39; len];
        parent
            .borrow()
            .write(UserSlice::new(base, len), &bytes)
            .unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        let mm = child.borrow();
        let pin = mm.pin_io(base, host_page, true);
        assert_eq!(pin.len, host_page);
        assert_eq!(
            with_cow_map_failure(1, || mm.materialize_range(
                base + host_page as u64,
                2 * host_page as u64,
                true
            )),
            Err(Errno::ENOMEM)
        );
        // The pinned page and failed copy stay resident. The following leaf was never staged.
        assert_eq!(
            appine_hal::resident_pages(mm.vmas[&base].host.as_ptr(), len),
            2 * host_page / PAGE_SIZE as usize
        );
    }

    #[test]
    fn extent_failed_interior_recall_rejoins_the_loan() {
        let base = LEAF_SPAN;
        let len = 5 * PAGE_SIZE;
        let parent = Mm::new().into_shared();
        parent.borrow_mut().map_anonymous(base, len, RW).unwrap();
        poke(&parent, base, 1);
        let child = parent.borrow_mut().fork().unwrap();
        for i in [1, 2, 3, 2] {
            let addr = base + i * PAGE_SIZE;
            assert_eq!(
                with_cow_map_failure(1, || parent.borrow().recall_range(addr, addr + PAGE_SIZE)),
                Err(Errno::ENOMEM)
            );
            let mm = parent.borrow();
            let loans = mm.loans.borrow();
            assert_eq!(loans.extents.len(), 1);
            assert_eq!(
                loans.extents[&(mm.vmas[&base].host.as_ptr() as usize)].len,
                len
            );
        }
        assert_eq!(child.borrow().cow.borrow().borrowed_pages, len / PAGE_SIZE);

        // The untouched tail of a failed recall can still have multiple borrowers.
        let sibling = parent.borrow_mut().fork().unwrap();
        let middle = base + 2 * PAGE_SIZE;
        poke(&sibling, middle, 2);
        assert_eq!(parent.borrow().loans.borrow().extents.len(), 3);
        assert_eq!(
            with_cow_map_failure(1, || parent
                .borrow()
                .recall_range(middle, middle + 2 * PAGE_SIZE)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(parent.borrow().loans.borrow().extents.len(), 3);
    }

    #[test]
    fn extent_orphans_and_returns_across_three_generations() {
        let base = LEAF_SPAN;
        let p = PAGE_SIZE;
        for child_first in [true, false] {
            let parent = Mm::new().into_shared();
            parent.borrow_mut().map_anonymous(base, 5 * p, RW).unwrap();
            for i in 0..5 {
                poke(&parent, base + i * p, 0x55);
            }
            let child = parent.borrow_mut().fork().unwrap();
            let grandchild = child.borrow_mut().fork().unwrap();
            let middle = base + 2 * p;
            poke(&grandchild, middle, 0x66);
            assert_eq!(child.borrow().cow.borrow().borrowed.len(), 1);
            assert!(!writable(&parent, middle));
            poke(&child, middle, 0x77);
            assert!(writable(&parent, middle));
            drop(parent);
            let (first, last) = if child_first {
                (child, grandchild)
            } else {
                (grandchild, child)
            };
            assert_eq!(
                last.borrow().cow_shared(base, base + 5 * p),
                (4, 4 * (p / 2))
            );
            let mut usage = Usage::default();
            usage.add(&first.borrow());
            usage.add(&last.borrow());
            assert_eq!(usage.pages(), 6);
            drop(first);
            let mm = last.borrow();
            assert_eq!(mm.cow_shared(base, base + 5 * p), (0, 0));
            assert_eq!(mm.resident_in(base + p, 3 * p), 3);
            assert_eq!(mm.resident_split(), (5, 0, 0));
            assert_eq!(
                mm.pagemap(base + p, 3),
                [1 << 63, (1 << 63) | (1 << 56), 1 << 63]
            );
            assert_eq!(mm.cow.borrow().borrowed_pages, 4);
        }
    }

    #[test]
    fn resident_split_merges_spans_across_buckets_and_matches_resident_pages() {
        let mm = Mm::new().into_shared();
        let page = appine_hal::page_size() as u64;
        let pages_per_host = page / PAGE_SIZE;
        let base = 0x4000_0000u64;
        // Two adjacent anonymous VMAs (split via mprotect) + a shared anonymous VMA.
        mm.borrow_mut().map_anonymous(base, 4 * page, RW).unwrap();
        mm.borrow_mut()
            .protect(base + 2 * page, 2 * page, prot::READ, 0, false)
            .unwrap();
        mm.borrow_mut()
            .protect(base + 2 * page, 2 * page, RW, 0, false)
            .unwrap();
        let shmem = mm
            .borrow_mut()
            .mmap(
                base + 8 * page,
                2 * page,
                RW,
                flags::MAP_SHARED | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                None,
            )
            .unwrap();
        poke(&mm, base, 1);
        poke(&mm, base + 2 * page, 2);
        poke(&mm, shmem, 3);
        let mm = mm.borrow();
        let (anon, file, shm) = mm.resident_split();
        assert_eq!(file, 0);
        assert!(anon >= 2 * pages_per_host);
        assert!(shm >= pages_per_host);
        assert_eq!(anon + file + shm, mm.resident_pages());
        if appine_hal::pagemap_readable() && appine_hal::host_swap_bytes() == Some(0) {
            assert_eq!(mm.exact_swap_pages(), Some(0));
        }
    }

    #[test]
    fn extent_transient_grandchildren_rejoin_the_surviving_loan() {
        let base = LEAF_SPAN;
        let parent = Mm::new().into_shared();
        parent
            .borrow_mut()
            .map_anonymous(base, 16 * PAGE_SIZE, RW)
            .unwrap();
        poke(&parent, base, 1);
        let child = parent.borrow_mut().fork().unwrap();
        for i in 1..15 {
            let grandchild = child.borrow_mut().fork().unwrap();
            poke(&grandchild, base + i * PAGE_SIZE, 2);
            drop(grandchild);
            assert_eq!(parent.borrow().loans.borrow().extents.len(), 1);
            assert_eq!(child.borrow().cow.borrow().borrowed_pages, 16);
        }
    }

    #[test]
    fn extent_release_retries_non_executable_pieces_of_split_vma() {
        let base = LEAF_SPAN;
        let p = PAGE_SIZE;
        let parent = Mm::new().into_shared();
        parent.borrow_mut().map_anonymous(base, 5 * p, RW).unwrap();
        for i in 0..5 {
            poke(&parent, base + i * p, 3);
        }
        let child = parent.borrow_mut().fork().unwrap();
        child
            .borrow_mut()
            .mprotect(base + 2 * p, p, prot::READ | prot::EXEC)
            .unwrap();
        with_cow_map_failure(1, || child.borrow_mut().release());
        assert_eq!(child.borrow().cow.borrow().borrowed_pages, 1);
        for i in 0..5 {
            let g = base + i * p;
            assert_eq!(byte(&child, g), if i == 2 { 3 } else { 0 });
            assert_eq!(writable(&parent, g), i != 2);
            assert_eq!(byte(&parent, g), 3);
        }
    }

    #[test]
    fn extent_release_keeps_only_the_failed_leaf_tail() {
        let base = 4 * LEAF_SPAN;
        let tail = base + LEAF_SPAN;
        let len = LEAF_SPAN + PAGE_SIZE;
        let parent = Mm::new().into_shared();
        parent.borrow_mut().map_anonymous(base, len, RW).unwrap();
        let data = vec![0x33; len as usize];
        parent
            .borrow()
            .write(UserSlice::new(base, data.len()), &data)
            .unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        with_cow_map_failure(2, || child.borrow_mut().release());
        assert_eq!(child.borrow().cow.borrow().borrowed_pages, 1);
        assert_eq!(
            parent.borrow().cow.borrow().lent,
            BTreeMap::from([(tail, PAGE_SIZE)])
        );
        assert_eq!(byte(&child, base), 0);
        assert_eq!(byte(&child, tail), 0x33);
        assert!(writable(&parent, base));
        assert!(!writable(&parent, tail));
        child.borrow_mut().release();
        assert_eq!(byte(&child, tail), 0);
        assert!(writable(&parent, tail));
    }

    #[test]
    fn extent_pinned_copy_uses_borrowed_neighbors() {
        let base = LEAF_SPAN;
        let parent = Mm::new().into_shared();
        let len = 7 * PAGE_SIZE;
        parent.borrow_mut().map_anonymous(base, len, RW).unwrap();
        let data = vec![0x55; len as usize];
        parent
            .borrow()
            .write(UserSlice::new(base, data.len()), &data)
            .unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        let middle = base + 3 * PAGE_SIZE;
        let pin = child.borrow().pin_io(middle, 1, true);
        assert_eq!(pin.len, 1);
        poke(&child, middle, 0x34);
        let grandchild = child.borrow_mut().fork().unwrap();
        assert_eq!(grandchild.borrow().cow.borrow().borrowed_pages, 0);
        drop(pin);
        drop(parent);
        drop(child);
        for i in 0..7 {
            assert_eq!(
                byte(&grandchild, base + i * PAGE_SIZE),
                if i == 3 { 0x34 } else { 0x55 }
            );
        }
    }

    #[test]
    fn extent_fork_advice_and_unmapped_prot_none_windows() {
        let base = 4 * LEAF_SPAN;
        let len = 3 * LEAF_SPAN;
        let parent = Mm::new().into_shared();
        parent.borrow_mut().map_anonymous(base, len, RW).unwrap();
        let data = vec![0x47; len as usize];
        parent
            .borrow()
            .write(UserSlice::new(base, data.len()), &data)
            .unwrap();
        parent.borrow_mut().mprotect(base, len, 0).unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        assert_eq!(
            child.borrow().mmu.next_present(base, base + len),
            base + len
        );
        assert_eq!(child.borrow().touched_windows(base), [(base, base + len)]);
        child
            .borrow_mut()
            .set_wipeonfork(base + PAGE_SIZE, PAGE_SIZE, true)
            .unwrap();
        child
            .borrow_mut()
            .set_dontfork(base + 2 * PAGE_SIZE, PAGE_SIZE, true)
            .unwrap();
        let grandchild = child.borrow_mut().fork().unwrap();
        let mut mm = grandchild.borrow_mut();
        assert!(!mm.is_mapped(base + 2 * PAGE_SIZE));
        assert_eq!(mm.cow.borrow().borrowed_pages, len / PAGE_SIZE - 2);
        mm.mprotect(base, 2 * PAGE_SIZE, RW).unwrap();
        mm.mprotect(base + len - PAGE_SIZE, PAGE_SIZE, RW).unwrap();
        drop(mm);
        assert_eq!(byte(&grandchild, base), 0x47);
        assert_eq!(byte(&grandchild, base + PAGE_SIZE), 0);
        assert_eq!(byte(&grandchild, base + len - 1), 0x47);
    }

    #[test]
    fn materialize_map_shared_failure_preserves_loan_and_isolation() {
        let parent = Mm::new().into_shared();
        let a = LEAF_SPAN;
        parent.borrow_mut().map_anonymous(a, PAGE_SIZE, RW).unwrap();
        poke(&parent, a, b'p');
        let child = parent.borrow_mut().fork().unwrap();
        let key = parent.borrow().vmas[&a].host.as_ptr() as usize;
        let check_loan = || {
            assert!(child.borrow().cow.borrow().borrowed_at(a).is_some());
            assert!(parent.borrow().cow.borrow().contains_lent(a));
            assert_eq!(parent.borrow().loans.borrow().extents[&key].users(), 2);
            assert!(!writable(&parent, a) && !writable(&child, a));
            assert_eq!((byte(&parent, a), byte(&child, a)), (b'p', b'p'));
        };
        assert!(!with_cow_map_failure(1, || child.borrow().cow_break(a)));
        check_loan();
        with_cow_map_failure(1, || child.borrow_mut().release());
        check_loan();
        let other = parent.borrow_mut().fork().unwrap();
        assert!(!with_cow_map_failure(1, || parent.borrow().cow_break(a)));
        // Recall succeeded for the second borrower. Only the failed borrower remains.
        assert!(writable(&other, a));
        check_loan();
        assert_eq!(
            with_cow_map_failure(1, || parent.borrow_mut().discard_range(a, PAGE_SIZE, false)).1,
            Err(Errno::ENOMEM)
        );
        check_loan();
        assert_eq!(
            with_cow_map_failure(1, || parent.borrow_mut().munmap(a, PAGE_SIZE)),
            Err(Errno::ENOMEM)
        );
        check_loan();
        assert!(parent.borrow().cow_break(a));
        poke(&parent, a, b'q');
        assert_eq!(
            (byte(&parent, a), byte(&child, a), byte(&other, a)),
            (b'q', b'p', b'p')
        );
        assert!(parent.borrow().loans.borrow().extents.is_empty());
    }

    #[test]
    fn fork_shares_written_pages_until_either_side_writes() {
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, 4 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        for i in 0..4 {
            poke(&parent, a + i * PAGE_SIZE, b'p');
        }
        let child = parent.borrow_mut().fork().unwrap();
        // Both page tables point at the parent's host page, and neither can write
        let host = |mm: &Rc<RefCell<Mm>>, addr| mm.borrow().mmu().translate(addr, prot::READ);
        assert_eq!(host(&parent, a), host(&child, a));
        assert!(!writable(&parent, a) && !writable(&child, a));
        // The child writes: it copies its own; the parent is now the only user and gets write
        // permission back at once
        poke(&child, a, b'c');
        assert_eq!((byte(&parent, a), byte(&child, a)), (b'p', b'c'));
        assert!(writable(&parent, a) && writable(&child, a));
        // The parent writes: the child copies first
        poke(&parent, a + PAGE_SIZE, b'q');
        assert_eq!(byte(&child, a + PAGE_SIZE), b'p');
        // The grandchild borrows page 0 from the child and page 2 from the original owner
        let grandchild = child.borrow_mut().fork().unwrap();
        assert_eq!(
            host(&grandchild, a + 2 * PAGE_SIZE),
            host(&parent, a + 2 * PAGE_SIZE)
        );
        poke(&parent, a + 2 * PAGE_SIZE, b'r');
        assert_eq!(byte(&child, a + 2 * PAGE_SIZE), b'p');
        assert_eq!(byte(&grandchild, a + 2 * PAGE_SIZE), b'p');
        poke(&child, a, b'd');
        assert_eq!(byte(&grandchild, a), b'c');
        // The owner's address space is destroyed: lent pages stay with the descendants, contents
        // unchanged, and they can still write
        drop(parent);
        poke(&grandchild, a + 3 * PAGE_SIZE, b'g');
        assert_eq!(byte(&child, a + 3 * PAGE_SIZE), b'p');
        assert_eq!(byte(&grandchild, a + 3 * PAGE_SIZE), b'g');
        // The child unmaps: pages the grandchild borrowed from it are copied first
        child.borrow_mut().munmap(a, 4 * PAGE_SIZE).unwrap();
        assert_eq!(byte(&grandchild, a), b'c');
        assert_eq!(byte(&grandchild, a + PAGE_SIZE), b'p');
        drop(child);
        let g = grandchild.borrow();
        assert!(g.cow.borrow().borrowed.is_empty() && g.cow.borrow().lent.is_empty());
        assert!(g.loans.borrow().extents.is_empty());
    }

    #[test]
    fn large_mappings_build_page_tables_on_demand() {
        let mm = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_NORESERVE;
        // 64 GB: building entries page by page would take 128 MB. The start is aligned to a leaf
        // table
        let len = 64 << 30;
        let fixed = anon | flags::MAP_FIXED;
        let a = mm.borrow_mut().mmap(1 << 40, len, RW, fixed, None).unwrap();
        // This test measures two individual host page faults. A host with THP enabled
        // can otherwise satisfy each fault with an entire huge page.
        let host = mm.borrow().vmas[&a].host;
        // SAFETY: this page-aligned anonymous mapping stays live through the call.
        let _ = unsafe { appine_hal::advise(host, len as usize, libc::MADV_NOHUGEPAGE) };
        let present = |mm: &Rc<RefCell<Mm>>, from| mm.borrow().mmu().next_present(from, a + len);
        assert_eq!(present(&mm, a), a + len);
        // A fault fills the pages in the same leaf table (2 MB), not those that already have
        // entries
        assert!(mm.borrow().fault_in(a + 5 * PAGE_SIZE + 7, prot::WRITE));
        assert!(!mm.borrow().fault_in(a + 6 * PAGE_SIZE, prot::READ));
        assert!(writable(&mm, a + LEAF_SPAN - PAGE_SIZE));
        assert_eq!(present(&mm, a + LEAF_SPAN), a + len);
        // Kernel-layer reads and writes also fill entries on demand
        let far = a + len / 2 + 3 * PAGE_SIZE;
        poke(&mm, far, b'x');
        assert_eq!(byte(&mm, far), b'x');
        assert_eq!(present(&mm, a + LEAF_SPAN), far & !(LEAF_SPAN - 1));
        // Nothing is filled outside the mapping or without the permission
        assert!(!mm.borrow().fault_in(a + len, prot::READ));
        assert!(!mm.borrow().fault_in(a, prot::EXEC));
        // Resident memory measures only the spans with entries
        poke(&mm, a, b'p');
        assert!(mm.borrow().resident_pages() < 16);
        assert!(mm.borrow().resident_in(a, len) <= 2);
        // fork lends only the pages touched
        let child = mm.borrow_mut().fork().unwrap();
        assert_eq!((byte(&child, a), byte(&child, far)), (b'p', b'x'));
        assert!(child.borrow().cow.borrow().borrowed_pages <= 2 * 512);
        poke(&child, far, b'c');
        assert_eq!((byte(&mm, far), byte(&child, far)), (b'x', b'c'));
        assert_eq!(byte(&child, a + len - 1), 0);
    }

    #[test]
    fn written_pages_keep_entries_through_prot_none_mremap_and_kernel_writes() {
        // In large on-demand mappings every page with contents has an entry: fork's lending looks
        // only at the spans with entries
        let mm = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let len = 64 * LEAF_SPAN;
        let fixed = anon | flags::MAP_FIXED;
        let a = mm.borrow_mut().mmap(1 << 40, len, RW, fixed, None).unwrap();
        let (guest, kernel) = (a + 3 * LEAF_SPAN, a + 9 * LEAF_SPAN + 5);
        poke(&mm, guest, b'g');
        // The kernel layer writes host memory directly (loading programs, PTRACE_POKEDATA)
        mm.borrow_mut().write_kernel(kernel, b"k").unwrap();
        // PROT_NONE: the entries stay with permissions cleared, so they are inaccessible
        mm.borrow_mut().mprotect(a, len, 0).unwrap();
        assert!(mm.borrow().mmu().translate(guest, 0).is_none());
        assert_eq!(
            mm.borrow().mmu().next_present(a, a + len),
            a + 3 * LEAF_SPAN
        );
        mm.borrow_mut()
            .write_kernel(a + 20 * LEAF_SPAN, b"n")
            .unwrap();
        let child = mm.borrow_mut().fork().unwrap();
        for m in [&mm, &child] {
            m.borrow_mut().mprotect(a, len, RW).unwrap();
            assert_eq!(byte(m, guest), b'g');
            assert_eq!(byte(m, kernel), b'k');
            assert_eq!(byte(m, a + 20 * LEAF_SPAN), b'n');
        }
        assert!(!writable(&mm, guest) && !writable(&child, guest));
        // mremap moves it: the entries move along, and a child forked later still sees them
        let dst = 0x1000_0000_0000;
        let moved = mm
            .borrow_mut()
            .mremap(a, len, len, true, Some(dst))
            .unwrap();
        assert_eq!(mm.borrow().mmu().next_present(a, a + len), a + len);
        let grandchild = mm.borrow_mut().fork().unwrap();
        assert_eq!(byte(&grandchild, moved + 3 * LEAF_SPAN), b'g');
        assert_eq!(byte(&grandchild, moved + 9 * LEAF_SPAN + 5), b'k');
        assert_eq!(byte(&child, guest), b'g');
    }

    #[test]
    fn copy_on_write_survives_mprotect_discard_and_mremap() {
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, 3 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        for i in 0..3 {
            poke(&parent, a + i * PAGE_SIZE, b'p');
        }
        let child = parent.borrow_mut().fork().unwrap();
        // Remove permissions and add them back (including PROT_NONE, when the page is not in the
        // page table): still borrowed, still not writable
        for mm in [&parent, &child] {
            for p in [prot::READ, 0, RW] {
                mm.borrow_mut().mprotect(a, 3 * PAGE_SIZE, p).unwrap();
            }
            assert_eq!(byte(mm, a), b'p');
            assert!(!writable(mm, a));
        }
        // Discard: the other side's contents are unchanged
        parent.borrow_mut().discard(a, PAGE_SIZE).unwrap();
        child
            .borrow_mut()
            .discard(a + PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        assert_eq!((byte(&parent, a), byte(&child, a)), (0, b'p'));
        assert_eq!(
            (byte(&parent, a + PAGE_SIZE), byte(&child, a + PAGE_SIZE)),
            (b'p', 0)
        );
        // After mremap moves it, each side writes its own
        let moved = parent
            .borrow_mut()
            .mremap(
                a + 2 * PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE,
                true,
                Some(0x1000_0000),
            )
            .unwrap();
        poke(&parent, moved, b'q');
        assert_eq!(byte(&child, a + 2 * PAGE_SIZE), b'p');
        poke(&child, a + 2 * PAGE_SIZE, b'c');
        assert_eq!(byte(&parent, moved), b'q');
    }

    #[test]
    fn release_frees_private_memory_but_keeps_vmas_and_lent_pages() {
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, 4 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        for i in 0..4 {
            poke(&parent, a + i * PAGE_SIZE, b'p');
        }
        let regions = |mm: &Rc<RefCell<Mm>>| -> Vec<(u64, u64, u32)> {
            let m = mm.borrow();
            m.regions()
                .iter()
                .map(|r| (r.start, r.end, r.prot))
                .collect()
        };
        // The child copies page 0 and borrows pages 1 to 3
        let child = parent.borrow_mut().fork().unwrap();
        poke(&child, a, b'c');
        let maps = regions(&child);
        child.borrow_mut().release();
        // Its own page and its borrowed ones read zero, without copying: the parent is the only
        // user of its pages again and can write them, contents unchanged
        assert_eq!(regions(&child), maps);
        for i in 0..4 {
            assert_eq!(byte(&child, a + i * PAGE_SIZE), 0);
            assert_eq!(byte(&parent, a + i * PAGE_SIZE), b'p');
            assert!(writable(&parent, a + i * PAGE_SIZE));
        }
        assert!(child.borrow().cow.borrow().borrowed.is_empty());
        assert!(parent.borrow().cow.borrow().lent.is_empty());
        // Releasing a lender leaves the pages it lent: the borrower still reads them, while the
        // pages it had copied for itself read zero
        let child = parent.borrow_mut().fork().unwrap();
        poke(&parent, a, b'q');
        let discarded = parent.borrow().mmu.watch_readable_page(a).unwrap();
        let lent = parent
            .borrow()
            .mmu
            .watch_readable_page(a + PAGE_SIZE)
            .unwrap();
        parent.borrow_mut().release();
        assert!(!discarded.is_current());
        assert!(lent.is_current());
        assert_eq!((byte(&parent, a), byte(&child, a)), (0, b'p'));
        assert_eq!(byte(&child, a + PAGE_SIZE), b'p');
        assert_eq!(byte(&parent, a + PAGE_SIZE), b'p');
        poke(&child, a + PAGE_SIZE, b'c');
        assert_eq!(byte(&parent, a + PAGE_SIZE), b'p');
    }

    #[test]
    fn returned_loans_restore_each_vma_its_own_protection() {
        // The host memory of the VMAs an mprotect split off is contiguous: when the child returns
        // borrowed pages, the parent restores each page with its own VMA's permissions, not with
        // those of the first page in the contiguous run
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, 3 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        for i in 0..3 {
            poke(&parent, a + i * PAGE_SIZE, b'p');
        }
        let child = parent.borrow_mut().fork().unwrap();
        parent.borrow_mut().mprotect(a, PAGE_SIZE, 0).unwrap();
        parent
            .borrow_mut()
            .mprotect(a + 2 * PAGE_SIZE, PAGE_SIZE, prot::READ)
            .unwrap();
        drop(child);
        let readable = |addr| parent.borrow().mmu().translate(addr, prot::READ).is_some();
        assert!(!readable(a));
        assert!(writable(&parent, a + PAGE_SIZE));
        assert!(readable(a + 2 * PAGE_SIZE) && !writable(&parent, a + 2 * PAGE_SIZE));
        assert!(parent.borrow().cow.borrow().lent.is_empty());
    }

    #[test]
    fn cow_shared_counts_page_starts_in_unaligned_ranges() {
        let a = LEAF_SPAN;
        let parent = Mm::new().into_shared();
        parent
            .borrow_mut()
            .map_anonymous(a, 2 * PAGE_SIZE, RW)
            .unwrap();
        poke(&parent, a, 1);
        let child = parent.borrow_mut().fork().unwrap();
        for mm in [&parent, &child] {
            let mm = mm.borrow();
            for (start, end, pages) in [
                (a, a + 1, 1),
                (a + 1, a + PAGE_SIZE, 0),
                (a + 1, a + PAGE_SIZE + 1, 1),
                (a, a, 0),
                (a + PAGE_SIZE, a, 0),
                (a, u64::MAX, 2),
                (u64::MAX - 1, u64::MAX, 0),
            ] {
                assert_eq!(mm.cow_shared(start, end), (pages, pages * (PAGE_SIZE / 2)));
            }
        }
    }

    #[test]
    fn cow_shared_counts_pages_mapped_by_others() {
        // smaps Shared_Dirty and Pss: the number of address spaces sharing a page matches Linux's
        // mapcount
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, 2 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        poke(&parent, a, b'p');
        poke(&parent, a + PAGE_SIZE, b'p');
        let shared = |mm: &Rc<RefCell<Mm>>| mm.borrow().cow_shared(a, a + 2 * PAGE_SIZE);
        assert_eq!(shared(&parent), (0, 0));
        let child = parent.borrow_mut().fork().unwrap();
        assert_eq!(shared(&parent), (2, PAGE_SIZE));
        assert_eq!(shared(&child), (2, PAGE_SIZE));
        // The grandchild borrows too: each of the three address spaces gets a third
        let grandchild = child.borrow_mut().fork().unwrap();
        assert_eq!(shared(&grandchild), (2, 2 * (PAGE_SIZE / 3)));
        // The child wrote page 0, which is now shared only by the parent and the grandchild
        poke(&child, a, b'c');
        assert_eq!(shared(&child), (1, PAGE_SIZE / 3));
        assert_eq!(shared(&parent), (2, PAGE_SIZE / 2 + PAGE_SIZE / 3));
        // After the parent's address space is destroyed, an orphan page with one borrower counts
        // as private
        drop(parent);
        drop(child);
        assert_eq!(shared(&grandchild), (0, 0));
    }

    #[test]
    fn futex_keys_of_private_memory_follow_the_address() {
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = parent
            .borrow_mut()
            .mmap(0, PAGE_SIZE, RW, anon, None)
            .unwrap();
        poke(&parent, a, 1);
        let child = parent.borrow_mut().fork().unwrap();
        // A borrowed page has the child's own key, which copy-on-write does not change
        let key = child.borrow().futex_key(a, false).unwrap();
        assert!(key != parent.borrow().futex_key(a, false).unwrap());
        poke(&child, a, 2);
        assert!(child.borrow().futex_key(a, false).unwrap() == key);
        assert_eq!(byte(&parent, a), 1);
        // New memory at the same address keeps the key; a private operation has its own
        let fixed = anon | flags::MAP_FIXED;
        child
            .borrow_mut()
            .mmap(a, PAGE_SIZE, RW, fixed, None)
            .unwrap();
        assert!(child.borrow().futex_key(a, false).unwrap() == key);
        assert!(child.borrow().futex_key(a, true).unwrap() != key);
        // Shared anonymous memory is the same in both after fork
        let shared = flags::MAP_SHARED | flags::MAP_ANONYMOUS;
        let s = parent
            .borrow_mut()
            .mmap(0, PAGE_SIZE, RW, shared, None)
            .unwrap();
        let child = parent.borrow_mut().fork().unwrap();
        assert!(child.borrow().futex_key(s, false) == parent.borrow().futex_key(s, false));
        assert!(child.borrow().futex_key(s, true) != parent.borrow().futex_key(s, true));
    }

    #[test]
    fn regions_join_adjacent_anonymous_mappings() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = mm.mmap(0, PAGE_SIZE, RW, anon, None).unwrap();
        let b = mm.mmap(0, PAGE_SIZE, RW, anon, None).unwrap();
        let c = mm.mmap(0, PAGE_SIZE, prot::READ, anon, None).unwrap();
        assert_eq!((a - b, b - c), (PAGE_SIZE, PAGE_SIZE));
        let r = mm.regions();
        assert_eq!(r.len(), 2);
        assert_eq!((r[1].start, r[1].end), (b, a + PAGE_SIZE));
        let shared = flags::MAP_SHARED | flags::MAP_ANONYMOUS;
        mm.mmap(0, PAGE_SIZE, RW, shared, None).unwrap();
        mm.mmap(0, PAGE_SIZE, RW, shared, None).unwrap();
        assert_eq!(mm.regions().len(), 4);
    }

    /// The commit check before fork counts VMAs merged as on Linux: adjacent writable private
    /// anonymous mappings count only when together they exceed the limit; a read-only,
    /// `MAP_NORESERVE` or shared mapping in between breaks the run, and does not count itself.
    #[test]
    fn fork_counts_the_commit_of_merged_mappings() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let fixed = anon | flags::MAP_FIXED;
        let base = 0x1000_0000;
        let mb = 1 << 20;
        // 4 MB + 4 MB back to back: 8 MB
        mm.mmap(base, 4 * mb, RW, fixed, None).unwrap();
        mm.mmap(base + 4 * mb, 4 * mb, RW, fixed, None).unwrap();
        assert!(!mm.commit_too_big(8 * mb));
        assert!(mm.commit_too_big(8 * mb - PAGE_SIZE));
        assert!(!mm.commit_too_big(0));
        // Second half made read-only: broken into 4 MB each
        mm.mprotect(base + 4 * mb, 4 * mb, prot::READ).unwrap();
        assert!(!mm.commit_too_big(5 * mb));
        assert!(mm.commit_too_big(4 * mb - PAGE_SIZE));
        mm.mprotect(base + 4 * mb, 4 * mb, RW).unwrap();
        assert!(mm.commit_too_big(5 * mb));
        // A MAP_NORESERVE piece in between: not counted, and breaks the run
        mm.munmap(base + 4 * mb, 4 * mb).unwrap();
        mm.mmap(
            base + 4 * mb,
            4 * mb,
            RW,
            fixed | flags::MAP_NORESERVE,
            None,
        )
        .unwrap();
        mm.mmap(base + 8 * mb, 4 * mb, RW, fixed, None).unwrap();
        assert!(!mm.commit_too_big(5 * mb));
        // Shared ones are not counted
        let shared = flags::MAP_SHARED | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        mm.mmap(base + 12 * mb, 64 * mb, RW, shared, None).unwrap();
        assert!(!mm.commit_too_big(5 * mb));
        // Mappings with a gap between them are not merged
        mm.mmap(base + 77 * mb, 4 * mb, RW, fixed, None).unwrap();
        assert!(!mm.commit_too_big(5 * mb));
        mm.mmap(base + 76 * mb, mb, RW, fixed, None).unwrap();
        assert!(mm.commit_too_big(5 * mb - PAGE_SIZE));
        assert!(!mm.commit_too_big(5 * mb));
        // The child keeps MAP_NORESERVE too
        let child = mm.fork().unwrap();
        assert!(child.borrow().vmas[&(base + 4 * mb)].noreserve);
    }

    #[test]
    fn memops_pruned_on_unmap_mprotect_and_write_force() {
        let mut mm = Mm::new();
        let base = 0x2000_0000;
        let rx = prot::READ | prot::EXEC;
        mm.map_anonymous(base, 3 * PAGE_SIZE, rx).unwrap();
        let pc0 = base + 0x100;
        let pc1 = base + PAGE_SIZE + 0x100;
        let pc2 = base + 2 * PAGE_SIZE + 0x100;
        mm.memops = vec![
            appine_engine::DbtMemop {
                pc: pc0,
                kind: appine_engine::MEMOP_MEMCPY,
                reserved: 0,
            },
            appine_engine::DbtMemop {
                pc: pc1,
                kind: appine_engine::MEMOP_MEMSET,
                reserved: 0,
            },
            appine_engine::DbtMemop {
                pc: pc2,
                kind: appine_engine::MEMOP_MEMMOVE,
                reserved: 0,
            },
        ];
        let cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        let sync = Arc::new(TaskSync {
            in_guest: std::sync::atomic::AtomicBool::new(false),
            kicker: cpu.kicker(),
            entry: crate::task::KernelEntry::default(),
            native_host_ids: std::sync::atomic::AtomicU64::new(0),
        });
        // Removing EXEC on page 0 prunes pc0.
        mm.mprotect(base, PAGE_SIZE, prot::READ).unwrap();
        mm.sync(&sync);
        assert_eq!(
            mm.memops.iter().map(|m| m.pc).collect::<Vec<_>>(),
            vec![pc1, pc2]
        );

        // Unmapping page 1 prunes pc1.
        mm.munmap(base + PAGE_SIZE, PAGE_SIZE).unwrap();
        mm.sync(&sync);
        assert_eq!(
            mm.memops.iter().map(|m| m.pc).collect::<Vec<_>>(),
            vec![pc2]
        );

        // Forcing a write (ptrace breakpoint) into page 2 prunes pc2.
        mm.write_force(pc2, &0xd420_0000u32.to_le_bytes(), &sync)
            .unwrap();
        assert!(mm.memops.is_empty());
    }

    #[test]
    fn recycled_stack_tracks_used_range_and_zeroes_on_reuse() {
        let reserve = (3 << 20) + 5 * PAGE_SIZE;
        let initial = 33 * PAGE_SIZE;
        let grow = 4 * PAGE_SIZE;

        let first_base = {
            let mut mm = Mm::new();
            mm.map_stack(initial, reserve).unwrap();
            let start = STACK_TOP - initial;
            {
                let v = &mm.vmas[&start];
                assert_eq!(
                    v.region.used_start.load(Ordering::Relaxed),
                    (reserve - initial) as usize
                );
                assert_eq!(v.region.used_end.load(Ordering::Relaxed), reserve as usize);
            }
            mm.write_kernel(STACK_TOP - 16, &[0x5a; 16]).unwrap();
            mm.write_kernel(start, &[0xa5; 16]).unwrap();

            let grown_start = start - grow;
            assert!(mm.grow_down(grown_start, reserve));
            {
                let v = &mm.vmas[&grown_start];
                assert_eq!(
                    v.region.used_start.load(Ordering::Relaxed),
                    (reserve - initial - grow) as usize
                );
                assert_eq!(v.region.used_end.load(Ordering::Relaxed), reserve as usize);
            }
            mm.write_kernel(grown_start, &[0x3c; 16]).unwrap();
            mm.vmas[&grown_start].region.base.as_ptr() as usize
        };

        let mut mm2 = Mm::new();
        let total = initial + grow;
        mm2.map_stack(total, reserve).unwrap();
        let start = STACK_TOP - total;
        assert_eq!(mm2.vmas[&start].region.base.as_ptr() as usize, first_base);
        let mut buf = [0xffu8; 16];
        mm2.read(UserSlice::new(STACK_TOP - 16, 16), &mut buf)
            .unwrap();
        assert_eq!(buf, [0; 16]);
        mm2.read(UserSlice::new(STACK_TOP - initial, 16), &mut buf)
            .unwrap();
        assert_eq!(buf, [0; 16]);
        mm2.read(UserSlice::new(start, 16), &mut buf).unwrap();
        assert_eq!(buf, [0; 16]);
    }

    #[test]
    fn recycled_unmaps_regions_at_or_above_max_discard() {
        // An oversized stack that actually grows to MAX_DISCARD is unmapped instead of recycled.
        let reserve = (3 << 20) + 7 * PAGE_SIZE;
        let initial = 33 * PAGE_SIZE;
        {
            let mut mm = Mm::new();
            mm.map_stack(initial, reserve).unwrap();
            let target = STACK_TOP - recycled::MAX_DISCARD as u64;
            assert!(mm.grow_down(target, reserve));
            let v = &mm.vmas[&target];
            assert_eq!(
                v.region.used_end.load(Ordering::Relaxed)
                    - v.region.used_start.load(Ordering::Relaxed),
                recycled::MAX_DISCARD
            );
        }
        assert!(recycled::take(reserve as usize, false).is_none());

        // An ordinary anonymous mapping of >= MAX_DISCARD is also unmapped rather than recycled.
        let large = recycled::MAX_DISCARD as u64 + 9 * PAGE_SIZE;
        {
            let mut mm = Mm::new();
            mm.map_anonymous(0x2000_0000, large, RW).unwrap();
        }
        assert!(recycled::take(large as usize, true).is_none());
    }

    #[test]
    fn fork_and_brk_track_used_range_on_reserved_regions() {
        let mut parent = Mm::new();
        let stack_len = 33 * PAGE_SIZE;
        parent.map_stack(stack_len, STACK_SIZE).unwrap();
        parent.set_brk(0x50_0000);
        assert_eq!(parent.brk(0x50_2000, false), 0x50_2000);
        assert_eq!(parent.brk(0x50_5000, false), 0x50_5000);

        let stack_start = STACK_TOP - stack_len;
        let heap_len = 0x5000usize;
        assert_eq!(
            parent.vmas[&stack_start]
                .region
                .used_start
                .load(Ordering::Relaxed),
            (STACK_SIZE - stack_len) as usize
        );
        assert_eq!(
            parent.vmas[&stack_start]
                .region
                .used_end
                .load(Ordering::Relaxed),
            STACK_SIZE as usize
        );
        assert_eq!(
            parent.vmas[&0x50_0000]
                .region
                .used_start
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            parent.vmas[&0x50_0000]
                .region
                .used_end
                .load(Ordering::Relaxed),
            heap_len
        );

        let child = parent.fork().unwrap();
        let child = child.borrow();
        assert_eq!(
            child.vmas[&stack_start]
                .region
                .used_start
                .load(Ordering::Relaxed),
            (STACK_SIZE - stack_len) as usize
        );
        assert_eq!(
            child.vmas[&stack_start]
                .region
                .used_end
                .load(Ordering::Relaxed),
            STACK_SIZE as usize
        );
        assert_eq!(
            child.vmas[&0x50_0000]
                .region
                .used_start
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            child.vmas[&0x50_0000]
                .region
                .used_end
                .load(Ordering::Relaxed),
            heap_len
        );
    }

    #[test]
    fn find_free_respects_mmap_min_in_intermediate_gaps() {
        let floor = mmap_min();
        for len in [PAGE_SIZE, LEAF_SPAN] {
            for (upper, expected) in [
                (floor - PAGE_SIZE, None),
                (floor + len - PAGE_SIZE, None),
                (floor + len, Some(floor)),
            ] {
                let mut mm = Mm::new();
                mm.map_anonymous(0, PAGE_SIZE, 0).unwrap();
                mm.map_anonymous(upper, PAGE_SIZE, 0).unwrap();
                // The only gap is between the two VMAs.
                mm.mmap_top = upper + PAGE_SIZE;
                assert_eq!(mm.find_free(len), expected);
            }
        }
    }

    #[test]
    fn find_free_aligns_large_mappings_to_superpage() {
        let mut mm = Mm::new();
        // A small mapping first shifts the top-down frontier off a 2 MiB boundary.
        let small = mm
            .mmap(
                0,
                PAGE_SIZE,
                prot::READ | prot::WRITE,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        assert_ne!(small % LEAF_SPAN, 0);
        // A >= 2 MiB mapping is still placed on an exact 2 MiB boundary.
        let big = mm
            .mmap(
                0,
                LEAF_SPAN + 0x86000,
                prot::READ | prot::WRITE,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        assert_eq!(big % LEAF_SPAN, 0);
        // Fragmented fallback: if the only gap is >= LEAF_SPAN wide but contains no 2 MiB-aligned
        // range of length LEAF_SPAN, find_free still returns a page-aligned address.
        let base = (mmap_min() + LEAF_SPAN) & !(LEAF_SPAN - 1);
        mm.mmap_top = base + LEAF_SPAN + PAGE_SIZE;
        mm.vmas.clear();
        let _ = mm
            .mmap(
                mmap_min(),
                (base + PAGE_SIZE) - mmap_min(),
                0,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED | flags::MAP_NORESERVE,
                None,
            )
            .unwrap();
        let fallback = mm.find_free(LEAF_SPAN).unwrap();
        assert_eq!(fallback, base + PAGE_SIZE);
        assert_ne!(fallback % LEAF_SPAN, 0);
    }

    /// Builds a minimal AArch64 `ET_DYN` shared library image with optional `-z separate-code`
    /// (`PT_LOAD[0]` `PF_R` only, `PT_LOAD[1]` `PF_R | PF_X`), optional `NT_GNU_BUILD_ID`, and
    /// configurable `PT_LOAD` `p_align`.
    pub(crate) fn make_test_so_aligned(
        build_id: Option<&[u8]>,
        separate_code: bool,
        exec: bool,
        p_align: u64,
    ) -> (Vec<u8>, u64) {
        const ELF_PHDR: usize = 56;
        let phnum: u16 = 1 + u16::from(separate_code) + u16::from(build_id.is_some());
        let span = if separate_code {
            2 * PAGE_SIZE
        } else {
            PAGE_SIZE
        };
        let mut buf = vec![0u8; span as usize];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&(ELF_PHDR as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        let mut next_ph = 64usize;
        let mut write_ph =
            |p_type: u32, flags: u32, off: u64, vaddr: u64, fsz: u64, msz: u64, align: u64| {
                buf[next_ph..next_ph + 4].copy_from_slice(&p_type.to_le_bytes());
                buf[next_ph + 4..next_ph + 8].copy_from_slice(&flags.to_le_bytes());
                buf[next_ph + 8..next_ph + 16].copy_from_slice(&off.to_le_bytes());
                buf[next_ph + 16..next_ph + 24].copy_from_slice(&vaddr.to_le_bytes());
                buf[next_ph + 32..next_ph + 40].copy_from_slice(&fsz.to_le_bytes());
                buf[next_ph + 40..next_ph + 48].copy_from_slice(&msz.to_le_bytes());
                buf[next_ph + 48..next_ph + 56].copy_from_slice(&align.to_le_bytes());
                next_ph += ELF_PHDR;
            };
        if separate_code {
            write_ph(1, 4, 0, 0, PAGE_SIZE, PAGE_SIZE, p_align); // PF_R
            write_ph(
                1,
                if exec { 5 } else { 4 },
                PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE,
                p_align,
            );
        } else {
            write_ph(
                1,
                if exec { 5 } else { 4 },
                0,
                0,
                PAGE_SIZE,
                PAGE_SIZE,
                p_align,
            );
        }
        if let Some(id) = build_id {
            let note_off = 64 + usize::from(phnum) * ELF_PHDR;
            let mut note = Vec::new();
            note.extend_from_slice(&4u32.to_le_bytes());
            note.extend_from_slice(&(id.len() as u32).to_le_bytes());
            note.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
            note.extend_from_slice(b"GNU\0");
            note.extend_from_slice(id);
            while !note.len().is_multiple_of(4) {
                note.push(0);
            }
            write_ph(
                4,
                4,
                note_off as u64,
                note_off as u64,
                note.len() as u64,
                note.len() as u64,
                4,
            );
            buf[note_off..note_off + note.len()].copy_from_slice(&note);
        }
        (buf, span)
    }

    fn make_test_so(build_id: Option<&[u8]>, separate_code: bool, exec: bool) -> (Vec<u8>, u64) {
        make_test_so_aligned(build_id, separate_code, exec, PAGE_SIZE)
    }

    #[test]
    fn canonical_shared_library_placement_and_collision_fallback() {
        use std::os::fd::AsRawFd;

        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDir(std::env::temp_dir().join(format!("appine-d9a-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let write_so = |name: &str, bytes: &[u8]| {
            let p = dir.0.join(name);
            std::fs::write(&p, bytes).unwrap();
            std::fs::File::open(&p).unwrap()
        };
        let map_priv = |mm: &mut Mm, file: &std::fs::File, len: u64, prot: u32| {
            mm.mmap(
                0,
                len,
                prot,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap()
        };

        // 1. Separate-code `.so` (PT_LOAD[0] is PF_R only, like libxul.so): initial PROT_READ-only
        //    mmap(NULL, span, PROT_READ, MAP_PRIVATE, fd, 0) must still land in the canonical slot
        //    regardless of prior anonymous mmaps in each process.
        let (sep_bytes, sep_span) = make_test_so(Some(&[0x11; 20]), true, true);
        let sep_file = write_so("libsep.so", &sep_bytes);
        let mut mm_a = Mm::new();
        let mut mm_b = Mm::new();
        for _ in 0..5 {
            mm_b.mmap(
                0,
                LEAF_SPAN,
                prot::READ | prot::WRITE,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        }
        let addr_a = map_priv(&mut mm_a, &sep_file, sep_span, prot::READ);
        let addr_b = map_priv(&mut mm_b, &sep_file, sep_span, prot::READ);
        assert_eq!(addr_a, addr_b);
        assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&addr_a));
        assert_eq!(addr_a % LEAF_SPAN, 0);

        // 2. Non-span length, MAP_SHARED, and FileSource::Ephemeral must NOT use canonical slots.
        let mut mm_c = Mm::new();
        assert!(map_priv(&mut mm_c, &sep_file, PAGE_SIZE, prot::READ) >= CANONICAL_LIB_END);
        let shared_map = mm_c
            .mmap(
                0,
                sep_span,
                prot::READ,
                flags::MAP_SHARED,
                Some((sep_file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert!(shared_map >= CANONICAL_LIB_END);
        let ephem = mm_c
            .map(
                0,
                sep_span,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((sep_file.as_raw_fd(), 0, false)),
                Some(FileSource::Ephemeral),
            )
            .unwrap();
        assert!(ephem >= CANONICAL_LIB_END);

        // 3. Collision probing: mapping the same library twice probes to a distinct canonical slot;
        //    blocking all CANONICAL_PROBE_LIMIT slots falls back to top-down find_free.
        let second = map_priv(&mut mm_a, &sep_file, sep_span, prot::READ);
        assert_ne!(second, addr_a);
        assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&second));
        assert_eq!(second % LEAF_SPAN, 0);

        let mut mm_full = Mm::new();
        let mut seen = Vec::new();
        for _ in 0..CANONICAL_PROBE_LIMIT {
            let a = map_priv(&mut mm_full, &sep_file, sep_span, prot::READ);
            assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&a));
            assert!(!seen.contains(&a));
            seen.push(a);
        }
        assert!(map_priv(&mut mm_full, &sep_file, sep_span, prot::READ) >= CANONICAL_LIB_END);

        // 4. Unlimited stack lowers mmap_top below CANONICAL_LIB_START: clean fallback to find_free.
        let mut mm_unlim = Mm::new();
        mm_unlim.set_layout(u64::MAX);
        assert!(map_priv(&mut mm_unlim, &sep_file, sep_span, prot::READ) < CANONICAL_LIB_START);

        // 5. Stripped Build-ID-less executable `.so` falls back to deterministic header hash.
        let (nobid_bytes, nobid_span) = make_test_so(None, false, true);
        let nobid_file = write_so("libnobid.so", &nobid_bytes);
        let nb1 = map_priv(
            &mut Mm::new(),
            &nobid_file,
            nobid_span,
            prot::READ | prot::EXEC,
        );
        let nb2 = map_priv(&mut mm_b, &nobid_file, nobid_span, prot::READ | prot::EXEC);
        assert_eq!(nb1, nb2);
        assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&nb1));

        // 6. Non-executable ET_DYN (e.g. libicudata.so) stays on normal top-down find_free.
        let (data_bytes, data_span) = make_test_so(Some(&[0x99; 20]), false, false);
        let data_file = write_so("libdata.so", &data_bytes);
        assert!(map_priv(&mut Mm::new(), &data_file, data_span, prot::READ) >= CANONICAL_LIB_END);

        // 7. glibc 64 KiB-aligned reservation (`span + 0x10000` or `span + 0x10000 - PAGE_SIZE`):
        //    canonical_reserve_key_for_fd accepts valid 64 KiB-aligned executable ELFs and
        //    rejects 4 KiB-aligned, > LEAF_SPAN-aligned, non-exec, and wrong-length reservations.
        const ALIGN_64K: u64 = 0x1_0000;
        let reserve_key = |file: &std::fs::File, len: u64| {
            Mm::canonical_reserve_key_for_fd(file.as_raw_fd(), len)
        };
        let (g64_bytes, g64_span) = make_test_so_aligned(Some(&[0x22; 20]), true, true, ALIGN_64K);
        let g64_file = write_so("libg64.so", &g64_bytes);
        let key_plus_align = reserve_key(&g64_file, g64_span + ALIGN_64K);
        assert!(key_plus_align.is_some());
        assert_eq!(
            key_plus_align,
            reserve_key(&g64_file, g64_span + ALIGN_64K - PAGE_SIZE)
        );
        assert_eq!(reserve_key(&g64_file, g64_span), None);
        assert_eq!(reserve_key(&g64_file, g64_span + 2 * ALIGN_64K), None);
        assert_eq!(reserve_key(&sep_file, sep_span + ALIGN_64K), None);

        let (huge_align_bytes, huge_span) =
            make_test_so_aligned(Some(&[0x33; 20]), false, true, 2 * LEAF_SPAN);
        let huge_file = write_so("libhuge.so", &huge_align_bytes);
        assert_eq!(reserve_key(&huge_file, huge_span + 2 * LEAF_SPAN), None);

        let (g64_data_bytes, g64_data_span) =
            make_test_so_aligned(Some(&[0x44; 20]), false, false, ALIGN_64K);
        let g64_data_file = write_so("libg64data.so", &g64_data_bytes);
        assert_eq!(reserve_key(&g64_data_file, g64_data_span + ALIGN_64K), None);
    }

    #[test]
    fn fault_in_widens_read_only_file_mappings_only() {
        use std::os::fd::AsRawFd;

        let file = appine_hal::memfd(c"mm-fault-span").unwrap();
        let file_len = 20 * LEAF_SPAN; // 40 MiB
        file.set_len(file_len).unwrap();
        let map_len = file_len + 2 * LEAF_SPAN; // 4 MiB past EOF

        let mut mm = Mm::new();
        // Read-only PrivateFile: fault_in fills a full FILE_FAULT_SPAN (16 MiB) and stops at EOF.
        let ro_priv = mm
            .mmap(
                0,
                map_len,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert_eq!(ro_priv % LEAF_SPAN, 0);
        assert_eq!(
            mm.mmu().next_present(ro_priv, ro_priv + map_len),
            ro_priv + map_len
        );
        assert!(mm.fault_in(ro_priv + PAGE_SIZE, prot::READ));
        let first_end = ((ro_priv + PAGE_SIZE) | (FILE_FAULT_SPAN - 1)) + 1;
        assert!(
            mm.mmu()
                .translate(first_end - PAGE_SIZE, prot::READ)
                .is_some()
        );
        assert_eq!(
            mm.mmu().next_present(first_end, ro_priv + map_len),
            ro_priv + map_len
        );
        // Faulting near EOF clips strictly at file_len (pages past EOF remain unmapped).
        assert!(mm.fault_in(ro_priv + file_len - PAGE_SIZE, prot::READ));
        assert!(
            mm.mmu()
                .translate(ro_priv + file_len - PAGE_SIZE, prot::READ)
                .is_some()
        );
        assert_eq!(
            mm.mmu().next_present(ro_priv + file_len, ro_priv + map_len),
            ro_priv + map_len
        );

        // Read-only Shared file: also fills FILE_FAULT_SPAN.
        let ro_shared = mm
            .mmap(
                0,
                file_len,
                prot::READ,
                flags::MAP_SHARED,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert!(mm.fault_in(ro_shared + PAGE_SIZE, prot::READ));
        let shared_end = ((ro_shared + PAGE_SIZE) | (FILE_FAULT_SPAN - 1)) + 1;
        assert!(
            mm.mmu()
                .translate(shared_end - PAGE_SIZE, prot::READ)
                .is_some()
        );
        assert_eq!(
            mm.mmu().next_present(shared_end, ro_shared + file_len),
            ro_shared + file_len
        );

        // Writable PrivateFile: keeps 2 MiB LEAF_SPAN granularity.
        let rw_priv = mm
            .mmap(
                0,
                file_len,
                RW,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert!(mm.fault_in(rw_priv + PAGE_SIZE, prot::READ));
        let last = rw_priv + LEAF_SPAN - PAGE_SIZE;
        assert!(mm.mmu().translate(last, prot::READ).is_some());
        assert_eq!(
            mm.mmu().translate(last, prot::WRITE).is_some(),
            appine_hal::pagemap_readable()
        );
        assert!(mm.translate(last, prot::WRITE).is_some());
        assert_eq!(
            mm.mmu()
                .next_present(rw_priv + LEAF_SPAN, rw_priv + file_len),
            rw_priv + file_len
        );
    }

    #[test]
    fn madvise_prefill_and_ranges_respect_vma_kinds_and_eof() {
        use std::os::fd::AsRawFd;

        let file = appine_hal::memfd(c"mm-advise").unwrap();
        let file_len = 12 * LEAF_SPAN; // 24 MiB
        file.set_len(file_len).unwrap();
        let map_len = file_len + 2 * LEAF_SPAN; // 4 MiB past EOF

        let mut mm = Mm::new();
        let ro_file = mm
            .mmap(
                0,
                map_len,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        // Split the read-only file mapping with set_dontdump so two adjacent VMAs share one
        // HostRegion and must coalesce in advise_ranges.
        mm.set_dontdump(ro_file, 2 * LEAF_SPAN, true).unwrap();

        let rw_file = mm
            .mmap(
                0,
                4 * LEAF_SPAN,
                RW,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        let anon_untouched = mm
            .mmap(
                0,
                2 * LEAF_SPAN,
                prot::READ,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        let anon_written = mm
            .mmap(
                0,
                2 * LEAF_SPAN,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        mm.write_kernel(anon_written, b"x").unwrap();
        let reserved = mm
            .mmap(
                0,
                2 * LEAF_SPAN,
                0,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();

        // prefill_file_ptes fills only read-only non-FUSE file VMAs up to file_len.
        mm.prefill_file_ptes(ro_file, map_len);
        assert!(mm.mmu().translate(ro_file, prot::READ).is_some());
        assert!(
            mm.mmu()
                .translate(ro_file + file_len - PAGE_SIZE, prot::READ)
                .is_some()
        );
        assert_eq!(
            mm.mmu().next_present(ro_file + file_len, ro_file + map_len),
            ro_file + map_len
        );

        mm.prefill_file_ptes(rw_file, 4 * LEAF_SPAN);
        assert_eq!(
            mm.mmu().next_present(rw_file, rw_file + 4 * LEAF_SPAN),
            rw_file + 4 * LEAF_SPAN
        );
        mm.prefill_file_ptes(anon_untouched, 2 * LEAF_SPAN);
        assert_eq!(
            mm.mmu()
                .next_present(anon_untouched, anon_untouched + 2 * LEAF_SPAN),
            anon_untouched + 2 * LEAF_SPAN
        );

        // advise_ranges(file_only = true): coalesces the split read-only file VMAs into one host
        // slice clipped at file_len, and skips anonymous and reserved VMAs.
        let file_ranges = mm.advise_ranges(ro_file, map_len, true);
        assert_eq!(file_ranges.len(), 1);
        assert_eq!(file_ranges[0].len, file_len as usize);
        for r in file_ranges {
            r.apply(libc::MADV_SEQUENTIAL);
        }
        assert!(
            mm.advise_ranges(anon_untouched, 2 * LEAF_SPAN, true)
                .is_empty()
        );
        assert!(
            mm.advise_ranges(anon_written, 2 * LEAF_SPAN, true)
                .is_empty()
        );
        assert!(mm.advise_ranges(reserved, 2 * LEAF_SPAN, true).is_empty());

        // advise_ranges(file_only = false): includes file and written anonymous VMAs, skips
        // untouched anonymous and reserved VMAs, and applies MADV_WILLNEED cleanly.
        assert!(
            mm.advise_ranges(anon_untouched, 2 * LEAF_SPAN, false)
                .is_empty()
        );
        assert!(mm.advise_ranges(reserved, 2 * LEAF_SPAN, false).is_empty());
        let written_ranges = mm.advise_ranges(anon_written, 2 * LEAF_SPAN, false);
        assert_eq!(written_ranges.len(), 1);
        for r in written_ranges {
            r.apply(libc::MADV_WILLNEED);
        }
        let willneed_file = mm.advise_ranges(ro_file, map_len, false);
        assert_eq!(willneed_file.len(), 1);
        assert_eq!(willneed_file[0].len, file_len as usize);
        for r in willneed_file {
            r.apply(libc::MADV_WILLNEED);
        }
    }

    #[test]
    fn fault_past_eof_allows_reads_of_write_only_files() {
        use std::os::fd::AsRawFd;

        let file = appine_hal::memfd(c"mm-write-only-eof").unwrap();
        file.set_len(PAGE_SIZE).unwrap();
        let mut mm = Mm::new();
        let base = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                prot::WRITE,
                flags::MAP_SHARED,
                Some((file.as_raw_fd(), 0, true)),
            )
            .unwrap();
        let tail = base + PAGE_SIZE;
        assert_eq!(mm.fault_past_eof(tail, prot::READ), Some(true));
        file.set_len(2 * PAGE_SIZE).unwrap();
        assert_eq!(mm.fault_past_eof(tail, prot::EXEC), None);
        assert_eq!(mm.vmas[&base].file_len, PAGE_SIZE);
        assert_eq!(mm.fault_past_eof(tail, prot::READ), Some(false));
        assert_eq!(mm.vmas[&base].file_len, 2 * PAGE_SIZE);
        assert!(mm.mmu.translate(tail, prot::READ).is_some());
    }

    #[test]
    fn fault_past_eof_checks_permissions_before_eof() {
        use std::os::fd::AsRawFd;

        let file = appine_hal::memfd(c"mm-eof-perm").unwrap();
        file.set_len(PAGE_SIZE).unwrap();
        let mut mm = Mm::new();

        // PROT_NONE past EOF: must return None (SIGSEGV/SEGV_ACCERR), not SIGBUS.
        let none_map = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                0,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert_eq!(mm.fault_past_eof(none_map + PAGE_SIZE, prot::READ), None);
        assert_eq!(mm.fault_past_eof(none_map + PAGE_SIZE, prot::WRITE), None);

        // Read-only past EOF: write returns None (SIGSEGV), read returns Some(true) (SIGBUS).
        let ro_map = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert_eq!(mm.fault_past_eof(ro_map + PAGE_SIZE, prot::WRITE), None);
        assert_eq!(
            mm.fault_past_eof(ro_map + PAGE_SIZE, prot::READ),
            Some(true)
        );
    }

    #[test]
    fn mlock_stops_at_prot_none_and_avoids_ro_and_cow_rss_inflation() {
        let mut mm = Mm::new();
        let base = mm
            .mmap(
                0,
                3 * PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        mm.mprotect(base + PAGE_SIZE, PAGE_SIZE, 0).unwrap();

        // Locking across [RW, PROT_NONE, RW] stops populating at PROT_NONE and returns ENOMEM.
        mm.set_locked(base, 3 * PAGE_SIZE, true).unwrap();
        assert_eq!(mm.populate_mlock(base, 3 * PAGE_SIZE), Err(Errno::ENOMEM));
        assert!(mm.resident_in(base, PAGE_SIZE) >= 1);
        assert_eq!(mm.resident_in(base + 2 * PAGE_SIZE, PAGE_SIZE), 0);

        // Read-only anonymous mlock does not inflate RSS.
        let ro = mm
            .mmap(
                0,
                PAGE_SIZE,
                prot::READ,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        mm.set_locked(ro, PAGE_SIZE, true).unwrap();
        assert_eq!(mm.populate_mlock(ro, PAGE_SIZE), Ok(()));
        assert_eq!(mm.resident_in(ro, PAGE_SIZE), 0);

        // Writable anonymous mlock after fork breaks CoW without double-counting RSS.
        let parent_rc = Mm::new().into_shared();
        let cow_page = {
            let mut parent = parent_rc.borrow_mut();
            let p = parent
                .mmap(
                    0,
                    PAGE_SIZE,
                    RW,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            parent.write(UserSlice::new(p, 4), b"abcd").unwrap();
            p
        };
        let child_rc = parent_rc.borrow_mut().fork().unwrap();
        assert!(parent_rc.borrow().cow.borrow().contains_lent(cow_page));
        {
            let mut child = child_rc.borrow_mut();
            assert_eq!(child.cow_shared(cow_page, cow_page + PAGE_SIZE).0, 1);
            child.set_locked(cow_page, PAGE_SIZE, true).unwrap();
            assert_eq!(child.populate_mlock(cow_page, PAGE_SIZE), Ok(()));
            assert_eq!(child.cow_shared(cow_page, cow_page + PAGE_SIZE).0, 0);
            assert_eq!(child.resident_in(cow_page, PAGE_SIZE), 1);
        }
        // Returning child's loans repossesses them cleanly in the owner.
        drop(child_rc);
        assert!(parent_rc.borrow().cow.borrow().lent.is_empty());
    }

    #[test]
    fn discard_reverts_written_readonly_cow_private_file_without_corrupting_peer() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let mut file = appine_hal::memfd(c"mm-cow-file-discard").unwrap();
        file.write_all(&[b'A'; PAGE_SIZE as usize]).unwrap();

        let mut parent = Mm::new();
        let addr = parent
            .mmap(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE,
                Some((file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        parent.write(UserSlice::new(addr, 4), b"BBBB").unwrap();
        // Make read-only before fork so fork marks the written PrivateFile VMA `cow = true`.
        parent.mprotect(addr, PAGE_SIZE, prot::READ).unwrap();

        let child_rc = parent.fork().unwrap();
        {
            let mut child = child_rc.borrow_mut();
            assert!(child.vmas[&addr].cow);
            let rereads = child.discard(addr, PAGE_SIZE).unwrap();
            assert!(!child.vmas[&addr].cow);
            // Simulate kernel reread if the host did not discard the entire page (anonymous copy).
            for r in rereads {
                child.fill_private(r.addr, &vec![b'A'; r.len as usize]);
            }
            let mut cbuf = [0u8; 4];
            child.read(UserSlice::new(addr, 4), &mut cbuf).unwrap();
            assert_eq!(&cbuf, b"AAAA");
        }
        let mut pbuf = [0u8; 4];
        parent.read(UserSlice::new(addr, 4), &mut pbuf).unwrap();
        assert_eq!(&pbuf, b"BBBB");
    }

    #[test]
    fn shared_maps_published_before_ptes_and_rolled_back_on_failure() {
        let has_range = |mm: &Mm, addr: u64| {
            mm.shared_maps()
                .read()
                .unwrap()
                .iter()
                .any(|&(s, e)| (s..e).contains(&addr))
        };

        let mut mm = Mm::new();
        // 1. Writable shared anonymous mmap publishes in shared_maps.
        let sh = mm
            .mmap(
                0,
                2 * PAGE_SIZE,
                RW,
                flags::MAP_SHARED | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        assert!(has_range(&mm, sh));
        assert!(has_range(&mm, sh + PAGE_SIZE));

        // 2. Private anonymous mmap does not enter shared_maps.
        let priv_a = mm
            .mmap(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                None,
            )
            .unwrap();
        assert!(!has_range(&mm, priv_a));

        // 3. attach_shm publishes in shared_maps, even when mapped read-only (may_write is true).
        let shm = SharedMemory::new(PAGE_SIZE).unwrap();
        let shm_a = mm
            .attach_shm(None, &shm, prot::READ, false, (1, 1))
            .unwrap();
        assert!(has_range(&mm, shm_a));

        // 4. mmap_gpu publishes in shared_maps; deny_write removes it when non-writable.
        let gpu_a = mm
            .mmap_gpu(
                0,
                PAGE_SIZE,
                prot::READ,
                flags::MAP_SHARED,
                mock_gpu(PAGE_SIZE as usize),
            )
            .unwrap();
        assert!(has_range(&mm, gpu_a));
        mm.deny_write(gpu_a, PAGE_SIZE);
        assert!(!has_range(&mm, gpu_a));

        // 5. insert_vma rollback: if map_pages fails (out-of-range guest address), shared_maps is
        //    rolled back cleanly with no stale entry left behind.
        let before = mm.shared_maps().read().unwrap().clone();
        let (region, host) = Mm::new_anonymous(PAGE_SIZE, false).unwrap();
        let bad_vma = mm.new_vma(
            1 << VA_BITS,
            PAGE_SIZE,
            PAGE_SIZE,
            RW,
            Backing::Shared,
            true,
            region,
            host,
        );
        assert!(mm.insert_vma(1 << VA_BITS, bad_vma).is_err());
        assert_eq!(*mm.shared_maps().read().unwrap(), before);

        // 6. mremap move updates shared_maps to the destination and drops the old address.
        let fixed_dst = 0x2000_0000;
        let moved = mm
            .mremap(sh, PAGE_SIZE, 2 * PAGE_SIZE, true, Some(fixed_dst))
            .unwrap();
        assert_eq!(moved, fixed_dst);
        assert!(!has_range(&mm, sh));
        assert!(has_range(&mm, sh + PAGE_SIZE));
        assert!(has_range(&mm, fixed_dst));
        assert!(has_range(&mm, fixed_dst + PAGE_SIZE));

        // 7. mremap_dontunmap keeps both the moved destination and the shared alias at old.
        let (du_dst, refills) = mm.mremap_dontunmap(fixed_dst, PAGE_SIZE, None).unwrap();
        assert!(refills.is_empty());
        assert!(has_range(&mm, fixed_dst));
        assert!(has_range(&mm, du_dst));

        // 8. mremap duplication (old_len == 0) adds the duplicate range.
        let dup_dst = mm.mremap(du_dst, 0, PAGE_SIZE, true, None).unwrap();
        assert!(has_range(&mm, dup_dst));

        // 9. fork populates child's shared_maps directly via insert_vma.
        let child_rc = mm.fork().unwrap();
        assert!(has_range(&child_rc.borrow(), dup_dst));
        assert!(has_range(&child_rc.borrow(), shm_a));
        assert!(!has_range(&child_rc.borrow(), priv_a));

        // 10. munmap removes torn-down ranges from shared_maps.
        mm.munmap(dup_dst, PAGE_SIZE).unwrap();
        assert!(!has_range(&mm, dup_dst));
        assert!(has_range(&mm, du_dst));
    }

    #[test]
    fn madvise_gap_semantics_match_linux() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let base = 0x3000_0000;
        // Layout: [p0: anon, p1: gap, p2: anon]
        mm.mmap(base, 3 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.munmap(base + PAGE_SIZE, PAGE_SIZE).unwrap();

        // MADV_DONTNEED across [p0, gap, p2]: zeroes both p0 and p2, returns ENOMEM.
        mm.write(UserSlice::new(base, 4), b"AAAA").unwrap();
        mm.write(UserSlice::new(base + 2 * PAGE_SIZE, 4), b"BBBB")
            .unwrap();
        let (rereads, res) = mm.discard_range(base, 3 * PAGE_SIZE, false);
        assert!(rereads.is_empty());
        assert_eq!(res, Err(Errno::ENOMEM));
        let mut b0 = [1u8; 4];
        let mut b2 = [1u8; 4];
        mm.read(UserSlice::new(base, 4), &mut b0).unwrap();
        mm.read(UserSlice::new(base + 2 * PAGE_SIZE, 4), &mut b2)
            .unwrap();
        assert_eq!(&b0, &[0; 4]);
        assert_eq!(&b2, &[0; 4]);

        // MADV_DONTNEED across [gap, locked p2]: EINVAL takes precedence over earlier gap ENOMEM.
        mm.write(UserSlice::new(base + 2 * PAGE_SIZE, 4), b"CCCC")
            .unwrap();
        mm.set_locked(base + 2 * PAGE_SIZE, PAGE_SIZE, true)
            .unwrap();
        let (_, res) = mm.discard_range(base + PAGE_SIZE, 2 * PAGE_SIZE, false);
        assert_eq!(res, Err(Errno::EINVAL));
        mm.read(UserSlice::new(base + 2 * PAGE_SIZE, 4), &mut b2)
            .unwrap();
        assert_eq!(&b2, b"CCCC");
        mm.set_locked(base + 2 * PAGE_SIZE, PAGE_SIZE, false)
            .unwrap();

        // Flag advice (MADV_DONTDUMP / MADV_DONTFORK / MADV_WIPEONFORK) across [p0, gap, p2]:
        // sets flag on both p0 and p2, returns ENOMEM.
        assert_eq!(
            mm.set_dontdump(base, 3 * PAGE_SIZE, true),
            Err(Errno::ENOMEM)
        );
        assert!(mm.vmas[&base].dontdump);
        assert!(mm.vmas[&(base + 2 * PAGE_SIZE)].dontdump);

        assert_eq!(
            mm.set_dontfork(base, 3 * PAGE_SIZE, true),
            Err(Errno::ENOMEM)
        );
        assert!(mm.vmas[&base].dontfork);
        assert!(mm.vmas[&(base + 2 * PAGE_SIZE)].dontfork);

        assert_eq!(
            mm.set_wipeonfork(base, 3 * PAGE_SIZE, true),
            Err(Errno::ENOMEM)
        );
        assert!(mm.vmas[&base].wipeonfork);
        assert!(mm.vmas[&(base + 2 * PAGE_SIZE)].wipeonfork);

        // MADV_WIPEONFORK on [anon p0, file p1, anon p2]: sets p0, stops at file p1 with EINVAL,
        // leaves p2 unchanged.
        mm.set_wipeonfork(base, 3 * PAGE_SIZE, false).unwrap_err();
        let mut f = appine_hal::memfd(c"mm-madvise-gap").unwrap();
        f.write_all(&[b'X'; 3 * PAGE_SIZE as usize]).unwrap();
        mm.mmap(
            base + PAGE_SIZE,
            PAGE_SIZE,
            RW,
            flags::MAP_PRIVATE | flags::MAP_FIXED,
            Some((f.as_raw_fd(), 0, true)),
        )
        .unwrap();
        assert_eq!(
            mm.set_wipeonfork(base, 3 * PAGE_SIZE, true),
            Err(Errno::EINVAL)
        );
        assert!(mm.vmas[&base].wipeonfork);
        assert!(!mm.vmas[&(base + 2 * PAGE_SIZE)].wipeonfork);

        // MADV_FREE on [gap, file p1]: EINVAL overrides earlier gap ENOMEM.
        mm.munmap(base, PAGE_SIZE).unwrap();
        assert_eq!(mm.check_free(base, 2 * PAGE_SIZE), Err(Errno::EINVAL));

        // MADV_REMOVE on [shared p0, gap, shared p2]: zeroes both shared pages, returns ENOMEM.
        let sbase = 0x3100_0000;
        mm.mmap(
            sbase,
            3 * PAGE_SIZE,
            RW,
            flags::MAP_SHARED | flags::MAP_FIXED,
            Some((f.as_raw_fd(), 0, true)),
        )
        .unwrap();
        mm.munmap(sbase + PAGE_SIZE, PAGE_SIZE).unwrap();
        let plan = mm.remove(sbase, 3 * PAGE_SIZE);
        assert!(plan.tmpfs.is_empty() && plan.fuse.is_empty());
        assert_eq!(plan.result, Err(Errno::ENOMEM));
        mm.read(UserSlice::new(sbase, 4), &mut b0).unwrap();
        mm.read(UserSlice::new(sbase + 2 * PAGE_SIZE, 4), &mut b2)
            .unwrap();
        assert_eq!(&b0, &[0; 4]);
        assert_eq!(&b2, &[0; 4]);

        // MADV_REMOVE on [gap, read-only shared p2]: EACCES overrides earlier gap ENOMEM.
        let ro_base = 0x3200_0000;
        mm.mmap(
            ro_base + PAGE_SIZE,
            PAGE_SIZE,
            prot::READ,
            flags::MAP_SHARED | flags::MAP_FIXED,
            Some((f.as_raw_fd(), 0, false)),
        )
        .unwrap();
        let plan = mm.remove(ro_base, 2 * PAGE_SIZE);
        assert_eq!(plan.result, Err(Errno::EACCES));
    }

    #[test]
    fn mlock_munlock_mincore_and_msync_gap_semantics() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let base = 0x3400_0000;
        // Layout: [p0, gap, p2]
        mm.mmap(base, 3 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.munmap(base + PAGE_SIZE, PAGE_SIZE).unwrap();

        // mlock stops at the first gap: p0 locked, p2 untouched, returns ENOMEM.
        assert_eq!(mm.set_locked(base, 3 * PAGE_SIZE, true), Err(Errno::ENOMEM));
        assert!(mm.vmas[&base].locked);
        assert!(!mm.vmas[&(base + 2 * PAGE_SIZE)].locked);

        // mlock starting in a gap locks nothing.
        assert_eq!(
            mm.set_locked(base + PAGE_SIZE, 2 * PAGE_SIZE, true),
            Err(Errno::ENOMEM)
        );
        assert!(!mm.vmas[&(base + 2 * PAGE_SIZE)].locked);

        // munlock stops at the first gap: p0 unlocked, p2 remains locked, returns ENOMEM.
        mm.set_locked(base + 2 * PAGE_SIZE, PAGE_SIZE, true)
            .unwrap();
        assert_eq!(
            mm.set_locked(base, 3 * PAGE_SIZE, false),
            Err(Errno::ENOMEM)
        );
        assert!(!mm.vmas[&base].locked);
        assert!(mm.vmas[&(base + 2 * PAGE_SIZE)].locked);

        // mincore residency_chunk reads p0, then stops with ENOMEM at the gap.
        mm.write(UserSlice::new(base, 4), b"1234").unwrap();
        let mut buf = Vec::new();
        let next = mm
            .residency_chunk(base, base + 3 * PAGE_SIZE, &mut buf)
            .unwrap();
        assert_eq!(next, base + PAGE_SIZE);
        assert_eq!(buf, [1]);
        assert_eq!(
            mm.residency_chunk(next, base + 3 * PAGE_SIZE, &mut buf),
            Err(Errno::ENOMEM)
        );

        // next_msync skips gaps and reports locked VMAs and shared file sync targets.
        let mut f = appine_hal::memfd(c"mm-msync-gap").unwrap();
        f.write_all(&[b'M'; 3 * PAGE_SIZE as usize]).unwrap();
        let fbase = 0x3500_0000;
        mm.mmap(
            fbase,
            3 * PAGE_SIZE,
            RW,
            flags::MAP_SHARED | flags::MAP_FIXED,
            Some((f.as_raw_fd(), 0, true)),
        )
        .unwrap();
        mm.munmap(fbase + PAGE_SIZE, PAGE_SIZE).unwrap();
        mm.set_locked(fbase + 2 * PAGE_SIZE, PAGE_SIZE, true)
            .unwrap();

        match mm.next_msync(fbase, fbase + 3 * PAGE_SIZE, true) {
            MsyncStep::Vma {
                start,
                stop,
                locked,
                target,
            } => {
                assert_eq!((start, stop, locked), (fbase, fbase + PAGE_SIZE, false));
                assert!(matches!(target, Some(MsyncTarget::Host(_))));
            }
            MsyncStep::Unmapped => panic!("expected first shared file VMA"),
        }
        match mm.next_msync(fbase + PAGE_SIZE, fbase + 3 * PAGE_SIZE, true) {
            MsyncStep::Vma {
                start,
                stop,
                locked,
                target,
            } => {
                assert_eq!(
                    (start, stop, locked),
                    (fbase + 2 * PAGE_SIZE, fbase + 3 * PAGE_SIZE, true)
                );
                assert!(matches!(target, Some(MsyncTarget::Host(_))));
            }
            MsyncStep::Unmapped => panic!("expected second shared file VMA after gap"),
        }
        assert!(matches!(
            mm.next_msync(fbase + 3 * PAGE_SIZE, fbase + 4 * PAGE_SIZE, true),
            MsyncStep::Unmapped
        ));
    }

    #[test]
    fn madvise_dontneed_locked_and_lru_locked_checks() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let read4 = |mm: &Mm, addr: u64| {
            let mut b = [1u8; 4];
            mm.read(UserSlice::new(addr, 4), &mut b).unwrap();
            b
        };

        let mut mm = Mm::new();
        let fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let base = 0x3600_0000;
        // [p0: anon, p1: gap, p2: anon]
        mm.mmap(base, 3 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.munmap(base + PAGE_SIZE, PAGE_SIZE).unwrap();
        mm.write(UserSlice::new(base, 4), b"LOCK").unwrap();
        mm.write(UserSlice::new(base + 2 * PAGE_SIZE, 4), b"DATA")
            .unwrap();
        mm.set_locked(base, PAGE_SIZE, true).unwrap();
        mm.set_locked(base + 2 * PAGE_SIZE, PAGE_SIZE, true)
            .unwrap();

        // Locked anon refuses MADV_DONTNEED, MADV_FREE, and MADV_COLD/MADV_PAGEOUT (check_lru).
        assert_eq!(
            mm.discard_range(base, PAGE_SIZE, false).1,
            Err(Errno::EINVAL)
        );
        assert_eq!(mm.check_free(base, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(mm.check_lru(base, PAGE_SIZE), Err(Errno::EINVAL));
        // EINVAL on locked VMA overrides an earlier unmapped gap.
        assert_eq!(
            mm.check_free(base + PAGE_SIZE, 2 * PAGE_SIZE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.check_lru(base + PAGE_SIZE, 2 * PAGE_SIZE),
            Err(Errno::EINVAL)
        );

        // MADV_DONTNEED_LOCKED across [locked p0, gap, locked p2]: zeroes both, returns ENOMEM,
        // and keeps both VMAs locked.
        let (rereads, res) = mm.discard_range(base, 3 * PAGE_SIZE, true);
        assert!(rereads.is_empty());
        assert_eq!(res, Err(Errno::ENOMEM));
        assert_eq!(read4(&mm, base), [0; 4]);
        assert_eq!(read4(&mm, base + 2 * PAGE_SIZE), [0; 4]);
        assert!(mm.vmas[&base].locked);
        assert!(mm.vmas[&(base + 2 * PAGE_SIZE)].locked);
        // Subsequent MADV_DONTNEED still returns EINVAL because MADV_DONTNEED_LOCKED did not unlock.
        assert_eq!(
            mm.discard_range(base, PAGE_SIZE, false).1,
            Err(Errno::EINVAL)
        );

        // Unlocked private anon passes check_free and check_lru, and MADV_DONTNEED_LOCKED works on
        // unlocked ranges too.
        mm.set_locked(base, PAGE_SIZE, false).unwrap();
        mm.set_locked(base + 2 * PAGE_SIZE, PAGE_SIZE, false)
            .unwrap();
        assert_eq!(mm.check_free(base, PAGE_SIZE), Ok(()));
        assert_eq!(mm.check_lru(base, PAGE_SIZE), Ok(()));
        assert_eq!(mm.check_free(base, 3 * PAGE_SIZE), Err(Errno::ENOMEM));
        assert_eq!(mm.check_lru(base, 3 * PAGE_SIZE), Err(Errno::ENOMEM));
        mm.write(UserSlice::new(base, 4), b"UNLK").unwrap();
        assert_eq!(mm.discard_range(base, PAGE_SIZE, true).1, Ok(()));
        assert_eq!(read4(&mm, base), [0; 4]);

        // MADV_DONTNEED_LOCKED on locked CoW anonymous memory settles CoW without corrupting peer.
        let parent_rc = Mm::new().into_shared();
        let cow_addr = {
            let mut p = parent_rc.borrow_mut();
            let a = p
                .mmap(
                    0,
                    PAGE_SIZE,
                    RW,
                    flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            p.write(UserSlice::new(a, 4), b"PEEK").unwrap();
            a
        };
        let child_rc = parent_rc.borrow_mut().fork().unwrap();
        {
            let mut child = child_rc.borrow_mut();
            child.set_locked(cow_addr, PAGE_SIZE, true).unwrap();
            assert_eq!(
                child.discard_range(cow_addr, PAGE_SIZE, false).1,
                Err(Errno::EINVAL)
            );
            assert_eq!(child.discard_range(cow_addr, PAGE_SIZE, true).1, Ok(()));
            assert!(child.vmas[&cow_addr].locked);
            assert_eq!(read4(&child, cow_addr), [0; 4]);
        }
        assert_eq!(&read4(&parent_rc.borrow(), cow_addr), b"PEEK");

        // Locked private file: MADV_DONTNEED_LOCKED reverts written data to file contents.
        let mut f = appine_hal::memfd(c"mm-dontneed-locked-file").unwrap();
        f.write_all(&[b'F'; PAGE_SIZE as usize]).unwrap();
        let pf = mm
            .mmap(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, true)),
            )
            .unwrap();
        mm.write(UserSlice::new(pf, 4), b"EDIT").unwrap();
        mm.set_locked(pf, PAGE_SIZE, true).unwrap();
        assert_eq!(mm.check_lru(pf, PAGE_SIZE), Err(Errno::EINVAL));
        let (rereads, res) = mm.discard_range(pf, PAGE_SIZE, true);
        assert_eq!(res, Ok(()));
        for r in rereads {
            mm.fill_private(r.addr, &vec![b'F'; r.len as usize]);
        }
        assert!(mm.vmas[&pf].locked);
        assert_eq!(&read4(&mm, pf), b"FFFF");
        mm.set_locked(pf, PAGE_SIZE, false).unwrap();
        assert_eq!(mm.check_lru(pf, PAGE_SIZE), Ok(()));
        assert_eq!(mm.check_free(pf, PAGE_SIZE), Err(Errno::EINVAL));

        // GPU (VM_PFNMAP) mapping refuses DONTNEED, DONTNEED_LOCKED, FREE, and COLD/PAGEOUT.
        let gpu_a = mm
            .mmap_gpu(
                0,
                PAGE_SIZE,
                RW,
                flags::MAP_SHARED,
                mock_gpu(PAGE_SIZE as usize),
            )
            .unwrap();
        assert_eq!(
            mm.discard_range(gpu_a, PAGE_SIZE, false).1,
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.discard_range(gpu_a, PAGE_SIZE, true).1,
            Err(Errno::EINVAL)
        );
        assert_eq!(mm.check_free(gpu_a, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(mm.check_lru(gpu_a, PAGE_SIZE), Err(Errno::EINVAL));
    }

    #[test]
    fn madvise_populate_read_and_write_semantics() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        fn run_populate(mm: &mut Mm, addr: u64, len: u64, write: bool) -> Result<(), Errno> {
            let mut walk = PopulateWalk::new(addr, len);
            loop {
                match mm.populate_step(&mut walk, write)? {
                    PopulateStep::Done => break,
                    PopulateStep::Advise(range) => range.apply(libc::MADV_WILLNEED),
                    PopulateStep::Fill(_, _) => panic!("unexpected FUSE fill in non-FUSE test"),
                }
            }
            if walk.has_gap {
                Err(Errno::ENOMEM)
            } else {
                Ok(())
            }
        }

        let mut mm = Mm::new();
        let priv_anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let fixed = priv_anon | flags::MAP_FIXED;

        // Permission checks: EINVAL when VMA lacks PROT_READ (POPULATE_READ) or PROT_WRITE
        // (POPULATE_WRITE).
        for (prot, read_res, write_res) in [
            (0, Err(Errno::EINVAL), Err(Errno::EINVAL)),
            (prot::READ, Ok(()), Err(Errno::EINVAL)),
            (prot::WRITE, Err(Errno::EINVAL), Ok(())),
            (prot::EXEC, Err(Errno::EINVAL), Err(Errno::EINVAL)),
        ] {
            let a = mm.mmap(0, PAGE_SIZE, prot, priv_anon, None).unwrap();
            assert_eq!(run_populate(&mut mm, a, PAGE_SIZE, false), read_res);
            assert_eq!(run_populate(&mut mm, a, PAGE_SIZE, true), write_res);
        }

        // Large (> EAGER_MAX) anonymous mapping: POPULATE_READ installs PTEs and makes pages
        // resident.
        let big_ro = mm.mmap(0, 2 * LEAF_SPAN, RW, priv_anon, None).unwrap();
        assert_eq!(
            mm.mmu().next_present(big_ro, big_ro + 2 * LEAF_SPAN),
            big_ro + 2 * LEAF_SPAN
        );
        run_populate(&mut mm, big_ro, 2 * PAGE_SIZE, false).unwrap();
        assert!(mm.mmu().translate(big_ro, prot::READ).is_some());
        assert!(mm.mmu().translate(big_ro + PAGE_SIZE, prot::READ).is_some());
        assert_eq!(
            mm.residency(big_ro, 2 * PAGE_SIZE).unwrap(),
            vec![true, true]
        );

        assert!(!mm.vmas[&big_ro].has_anon_vma.get());
        run_populate(&mut mm, big_ro, PAGE_SIZE, true).unwrap();
        assert!(mm.vmas[&big_ro].has_anon_vma.get());
        assert!(
            mm.mmu()
                .translate(big_ro + PAGE_SIZE, prot::WRITE)
                .is_some()
        );

        // Fork + CoW: POPULATE_READ preserves CoW sharing; POPULATE_WRITE breaks CoW.
        let parent_rc = Mm::new().into_shared();
        let cow = {
            let mut p = parent_rc.borrow_mut();
            let a = p.mmap(0, 2 * PAGE_SIZE, RW, priv_anon, None).unwrap();
            p.write(UserSlice::new(a, 4), b"ONE1").unwrap();
            p.write(UserSlice::new(a + PAGE_SIZE, 4), b"TWO2").unwrap();
            a
        };
        let child_rc = parent_rc.borrow_mut().fork().unwrap();
        {
            let mut child = child_rc.borrow_mut();
            assert_eq!(child.cow_shared(cow, cow + 2 * PAGE_SIZE).0, 2);
            run_populate(&mut child, cow, PAGE_SIZE, false).unwrap();
            assert_eq!(child.cow_shared(cow, cow + 2 * PAGE_SIZE).0, 2);
            run_populate(&mut child, cow + PAGE_SIZE, PAGE_SIZE, true).unwrap();
            assert_eq!(child.cow_shared(cow, cow + PAGE_SIZE).0, 1);
            assert_eq!(child.cow_shared(cow + PAGE_SIZE, cow + 2 * PAGE_SIZE).0, 0);
            assert!(
                child
                    .mmu()
                    .translate(cow + PAGE_SIZE, prot::WRITE)
                    .is_some()
            );
            let mut buf = [0u8; 4];
            child
                .read(UserSlice::new(cow + PAGE_SIZE, 4), &mut buf)
                .unwrap();
            assert_eq!(&buf, b"TWO2");
        }
        drop(child_rc);
        assert!(parent_rc.borrow().cow.borrow().lent.is_empty());

        // Gaps: [rw p0, gap, rw p2] populates both and returns ENOMEM; [gap, PROT_NONE] -> EINVAL.
        let gbase = 0x3700_0000;
        mm.mmap(gbase, 3 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.munmap(gbase + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(
            run_populate(&mut mm, gbase, 3 * PAGE_SIZE, true),
            Err(Errno::ENOMEM)
        );
        assert_eq!(mm.residency(gbase, PAGE_SIZE).unwrap(), vec![true]);
        assert_eq!(
            mm.residency(gbase + 2 * PAGE_SIZE, PAGE_SIZE).unwrap(),
            vec![true]
        );
        mm.mprotect(gbase + 2 * PAGE_SIZE, PAGE_SIZE, 0).unwrap();
        assert_eq!(
            run_populate(&mut mm, gbase + PAGE_SIZE, 2 * PAGE_SIZE, false),
            Err(Errno::EINVAL)
        );

        // File mappings: Advise step on large (>= 64 KB) file, EFAULT past EOF with partial
        // population, EINVAL on PROT_NONE past EOF, and extent refresh after file growth.
        let mut f = appine_hal::memfd(c"mm-populate-file").unwrap();
        let file_bytes = 20 * PAGE_SIZE; // 80 KB >= ADVISE_MIN (64 KB)
        f.write_all(&vec![b'P'; file_bytes as usize]).unwrap();
        let fm = mm
            .mmap(
                0,
                file_bytes + PAGE_SIZE,
                RW,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, true)),
            )
            .unwrap();
        // First step on a >= 64 KB file requests unlocked MADV_WILLNEED readahead.
        let mut walk = PopulateWalk::new(fm, file_bytes);
        match mm.populate_step(&mut walk, false).unwrap() {
            PopulateStep::Advise(range) => {
                assert_eq!(walk.cursor, fm);
                assert_eq!(walk.warmed_until, fm + file_bytes);
                assert!(!walk.has_gap);
                range.apply(libc::MADV_WILLNEED);
                assert!(matches!(
                    mm.populate_step(&mut walk, false).unwrap(),
                    PopulateStep::Done
                ));
                assert!(!walk.has_gap);
            }
            _ => panic!("expected Advise step for >= 64 KB regular file"),
        }
        // Past EOF returns EFAULT.
        assert_eq!(
            run_populate(&mut mm, fm, file_bytes + PAGE_SIZE, false),
            Err(Errno::EFAULT)
        );
        // PROT_NONE past EOF checks permissions first -> EINVAL.
        let pnf = mm
            .mmap(
                0,
                file_bytes + PAGE_SIZE,
                0,
                flags::MAP_PRIVATE,
                Some((f.as_raw_fd(), 0, true)),
            )
            .unwrap();
        assert_eq!(
            run_populate(&mut mm, pnf + file_bytes, PAGE_SIZE, false),
            Err(Errno::EINVAL)
        );
        // After extending the file, the previously past-EOF page populates cleanly.
        f.set_len(file_bytes + PAGE_SIZE).unwrap();
        assert_eq!(
            run_populate(&mut mm, fm + file_bytes, PAGE_SIZE, true),
            Ok(())
        );

        // Partial failure across VMAs: [rw p0, past-EOF file p1, rw p2] populates p0, returns
        // EFAULT at p1, and leaves p2 unpopulated.
        let small = appine_hal::memfd(c"mm-populate-eof").unwrap();
        small.set_len(PAGE_SIZE).unwrap();
        let pbase = 0x3800_0000;
        mm.mmap(pbase, 3 * PAGE_SIZE, RW, fixed, None).unwrap();
        mm.mmap(
            pbase + PAGE_SIZE,
            PAGE_SIZE,
            RW,
            flags::MAP_PRIVATE | flags::MAP_FIXED,
            Some((small.as_raw_fd(), PAGE_SIZE, true)),
        )
        .unwrap();
        assert_eq!(
            run_populate(&mut mm, pbase, 3 * PAGE_SIZE, true),
            Err(Errno::EFAULT)
        );
        assert_eq!(mm.residency(pbase, PAGE_SIZE).unwrap(), vec![true]);
        assert_eq!(
            mm.residency(pbase + 2 * PAGE_SIZE, PAGE_SIZE).unwrap(),
            vec![false]
        );

        // FUSE Fill mapping: requests Fill for unread pages, installs PTEs once filled, and
        // returns EFAULT past EOF.
        let fuse_host = appine_hal::memfd(c"mm-populate-fuse").unwrap();
        fuse_host.set_len(PAGE_SIZE).unwrap();
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let fill = Fill::new(fuse_host, PAGE_SIZE, source);
        let fa = mm
            .mmap_fill(0, 2 * PAGE_SIZE, RW, flags::MAP_PRIVATE, (fill.clone(), 0))
            .unwrap();
        let mut fwalk = PopulateWalk::new(fa, 2 * PAGE_SIZE);
        match mm.populate_step(&mut fwalk, true).unwrap() {
            PopulateStep::Fill(_, page) => {
                assert_eq!(fwalk.cursor, fa);
                assert_eq!(page, 0);
                assert!(!fwalk.has_gap);
            }
            _ => panic!("expected Fill step for unread FUSE page"),
        }
        fill.store((0, PAGE_SIZE), &vec![b'U'; PAGE_SIZE as usize], true)
            .unwrap();
        // Now page 0 succeeds and page 1 (past EOF) fails with EFAULT.
        assert_eq!(
            mm.populate_step(&mut fwalk, true).err(),
            Some(Errno::EFAULT)
        );
        assert!(mm.mmu().translate(fa, prot::WRITE).is_some());
        let mut fbuf = [0u8; 4];
        mm.read(UserSlice::new(fa, 4), &mut fbuf).unwrap();
        assert_eq!(&fbuf, b"UUUU");
    }

    #[test]
    fn code_group_drop_preserves_sources_for_surviving_and_pooled_members() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        if appine_engine::DbtSpace::new(0, appine_engine::DbtRegs::Default).is_none() {
            return;
        }
        // Build two code files with valid aarch64 instructions: movz x0, #imm; svc #0.
        let mut exe_file = appine_hal::memfd(c"cg-exe").unwrap();
        let mut lib_file = appine_hal::memfd(c"cg-lib").unwrap();
        let write_prog = |f: &mut std::fs::File, imm: u16| {
            let mut page = vec![0u8; PAGE_SIZE as usize];
            let insns = [0xd280_0000u32 | ((imm as u32) << 5), 0xd400_0001u32];
            for (i, w) in insns.iter().enumerate() {
                page[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
            f.write_all(&page).unwrap();
        };
        write_prog(&mut exe_file, 11);
        write_prog(&mut lib_file, 42);

        const EXE_ADDR: u64 = 0x4000_0000;
        const LIB_ADDR: u64 = 0x5000_0000;
        let rx = prot::READ | prot::EXEC;
        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        let map_trusted = |mm: &mut Mm, addr: u64, fd: i32, ino: u64| {
            mm.mmap(addr, PAGE_SIZE, rx, fixed, Some((fd, 0, false)))
                .unwrap();
            let v = mm.vmas.get_mut(&addr).unwrap();
            v.file_id = Some((77, ino, 0));
            v.content = Some((999, PAGE_SIZE));
        };

        // Pick a unique exe key so this test never collides with pooled instances from other tests.
        let key = 0x5a5a_0000_0000_7701u64;
        let groups: CodeGroups = RefCell::new(Vec::new());

        // Member 1 maps both exe and lib, founds the group, and translates both blocks.
        let mut mm1 = Mm::new();
        mm1.exe = Some(key);
        map_trusted(&mut mm1, EXE_ADDR, exe_file.as_raw_fd(), 101);
        map_trusted(&mut mm1, LIB_ADDR, lib_file.as_raw_fd(), 102);
        let cs1 = mm1.code_space(&groups, None).unwrap();
        assert_eq!(mm1.code_group.as_ref().unwrap().file_sources().len(), 2);

        let run_at = |mm: &Mm, cs: &CodeSpace, pc: u64| -> (u64, appine_engine::DbtStats) {
            let mut cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
            cpu.state_mut().pc = pc;
            let mut dbt = appine_engine::Dbt::attach(&cs.space, cs.tag).unwrap();
            assert_eq!(dbt.run(&mut cpu), appine_engine::Exit::Svc { imm: 0 });
            (cpu.state().x[0], dbt.stats())
        };
        assert_eq!(run_at(&mm1, &cs1, EXE_ADDR).0, 11);
        assert_eq!(run_at(&mm1, &cs1, LIB_ADDR).0, 42);

        // Member 2 joins the same group mapping only exe (not lib).
        let mut mm2 = Mm::new();
        mm2.exe = Some(key);
        map_trusted(&mut mm2, EXE_ADDR, exe_file.as_raw_fd(), 101);
        let cs2 = mm2.code_space(&groups, None).unwrap();
        assert!(Arc::ptr_eq(&cs1.space, &cs2.space));
        assert_eq!(mm2.code_group.as_ref().unwrap().members.get(), 2);

        // Verify CodeGroup::file_sources excludes the vDSO sentinel.
        mm2.code_group
            .as_ref()
            .unwrap()
            .ranges
            .borrow_mut()
            .push(appine_engine::DbtSource {
                start: 0x6000_0000,
                len: PAGE_SIZE,
                id: CodeGroup::VDSO_ID,
            });
        assert_eq!(mm2.code_group.as_ref().unwrap().file_sources().len(), 2);

        // Drop member 1 first (surviving member 2 still owns the group), then drop member 2 last.
        // Previously member 2's drop called set_sources(&mm2.code_sources()) which lacked lib,
        // so pooled reuse invalidated lib's block instead of parking and reviving it.
        drop(cs1);
        drop(mm1);
        assert_eq!(mm2.code_group.as_ref().unwrap().members.get(), 1);
        drop(cs2);
        drop(mm2);

        // Member 3 starts with only exe mapped (like a freshly exec'd process before ld.so maps
        // shared libraries): it pulls the pooled DbtSpace, trusts exe, and parks lib's block.
        let mut mm3 = Mm::new();
        mm3.exe = Some(key);
        map_trusted(&mut mm3, EXE_ADDR, exe_file.as_raw_fd(), 101);
        let cs3 = mm3.code_space(&groups, None).unwrap();
        let (x0_exe, st_exe) = run_at(&mm3, &cs3, EXE_ADDR);
        assert_eq!(x0_exe, 11);
        assert_eq!(st_exe.blocks, 0, "exe block should be reused from pool");

        // Now map lib into member 3: lib's parked block must revive without retranslation.
        map_trusted(&mut mm3, LIB_ADDR, lib_file.as_raw_fd(), 102);
        let (x0_lib, st_lib) = run_at(&mm3, &cs3, LIB_ADDR);
        assert_eq!(x0_lib, 42);
        assert_eq!(
            st_lib.blocks, 0,
            "lib block should revive from parked group sources instead of being clobbered on mm2 drop"
        );
    }

    #[test]
    fn mcl_future_and_locked_growth_respect_memlock_limit() {
        let mut mm = Mm::new();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let shared = flags::MAP_SHARED | flags::MAP_ANONYMOUS;

        // An unlocked mapping created before MCL_FUTURE stays unlocked when grown by mremap.
        let unlk = mm.mmap(0, PAGE_SIZE, RW, anon, None).unwrap();
        assert!(!mm.is_locked_at(unlk));
        mm.lock_future = true;

        // brk_limited enforces RLIMIT_MEMLOCK on growth, allows shrinking and same-page growth.
        mm.set_brk(0x2000_0000);
        let limit = 2 * PAGE_SIZE;
        assert_eq!(
            mm.brk_limited(0x2000_0000 + 2 * PAGE_SIZE, false, limit),
            0x2000_0000 + 2 * PAGE_SIZE
        );
        assert_eq!(mm.locked_bytes(), 2 * PAGE_SIZE);
        // Exceeding limit returns the old break unchanged.
        assert_eq!(
            mm.brk_limited(0x2000_0000 + 3 * PAGE_SIZE, false, limit),
            0x2000_0000 + 2 * PAGE_SIZE
        );
        // Shrinking back frees locked bytes.
        assert_eq!(mm.brk_limited(0x2000_0000, false, limit), 0x2000_0000);
        assert_eq!(mm.locked_bytes(), 0);

        // mremap_limited enforces RLIMIT_MEMLOCK on growing/duplicating locked VMAs, not unlocked.
        let lk = mm.mmap(0, 2 * PAGE_SIZE, RW, anon, None).unwrap();
        assert_eq!(mm.locked_bytes(), 2 * PAGE_SIZE);
        assert_eq!(
            mm.mremap_limited(lk, 2 * PAGE_SIZE, 4 * PAGE_SIZE, true, None, 3 * PAGE_SIZE),
            Err(Errno::EAGAIN)
        );
        // Growing the unlocked VMA created before MCL_FUTURE still succeeds.
        let unlk = mm
            .mremap_limited(unlk, PAGE_SIZE, 4 * PAGE_SIZE, true, None, 3 * PAGE_SIZE)
            .unwrap();
        assert!(!mm.is_locked_at(unlk));
        // Duplicating a locked shared VMA (old_len == 0) enforces RLIMIT_MEMLOCK. Place `sh` at a
        // disjoint hint so the 3-page MREMAP_FIXED below cannot overlap `lk`.
        let sh = mm.mmap(0x3000_0000, PAGE_SIZE, RW, shared, None).unwrap();
        assert_eq!(mm.locked_bytes(), 3 * PAGE_SIZE);
        assert_eq!(
            mm.mremap_limited(sh, 0, PAGE_SIZE, true, None, 3 * PAGE_SIZE),
            Err(Errno::EAGAIN)
        );
        // MREMAP_FIXED over `sh` (1 page locked) frees its locked page before checking growth.
        let moved = mm
            .mremap_limited(
                lk,
                2 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                Some(sh),
                3 * PAGE_SIZE,
            )
            .unwrap();
        assert_eq!(moved, sh);
        assert_eq!(mm.locked_bytes(), 3 * PAGE_SIZE);
        mm.munmap(moved, 3 * PAGE_SIZE).unwrap();
        assert_eq!(mm.locked_bytes(), 0);

        // grow_down_limited enforces RLIMIT_MEMLOCK on locked grows-down VMAs only.
        mm.map_stack(PAGE_SIZE, 8 * PAGE_SIZE).unwrap();
        assert_eq!(mm.locked_bytes(), PAGE_SIZE);
        assert!(mm.grow_down_limited(STACK_TOP - 2 * PAGE_SIZE, 8 * PAGE_SIZE, 2 * PAGE_SIZE));
        assert_eq!(mm.locked_bytes(), 2 * PAGE_SIZE);
        assert!(!mm.grow_down_limited(STACK_TOP - 3 * PAGE_SIZE, 8 * PAGE_SIZE, 2 * PAGE_SIZE));
        // Unlocked grows-down VMA is not restricted by RLIMIT_MEMLOCK.
        mm.set_all_locked(false);
        assert!(mm.grow_down_limited(STACK_TOP - 4 * PAGE_SIZE, 8 * PAGE_SIZE, PAGE_SIZE));
    }

    // Other tests can map linked files concurrently. Check process-wide counts in isolation.
    fn isolated_unlink_test() -> bool {
        if std::env::var_os("APPINE_TEST_UNLINK_CHILD").is_some() {
            return true;
        }
        let thread = std::thread::current();
        let name = thread.name().unwrap();
        assert!(name.starts_with("mm::tests::"));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env("APPINE_TEST_UNLINK_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        false
    }

    #[test]
    fn writably_shared_cleared_on_store_delete_and_skips_unlinked_files() {
        use crate::vfs::store::{ROOT, Store};
        use std::io::Write;
        use std::os::fd::AsRawFd;

        if !isolated_unlink_test() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "appine-writably-shared-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::create(&dir).unwrap();

        let trusted = |mut st: libc::stat| {
            st.st_ctime = 1_000_000;
            st.st_ctime_nsec = 0;
            content_version(&st, st.st_dev, st.st_ino).is_some()
        };
        let map_shared = |mm: &mut Mm, fd, off| {
            mm.mmap(0, PAGE_SIZE, RW, flags::MAP_SHARED, Some((fd, off, true)))
        };

        assert!(try_enter_fast_unlink().is_some());
        let (_, plain) = store.create_file(ROOT, b"plain", 0o600, 0, 0).unwrap();
        store.unlink(ROOT, b"plain").unwrap();
        drop(store);
        assert_eq!(appine_hal::fstat(plain.as_raw_fd()).unwrap().st_nlink, 0);
        let store = Store::open(&dir, &[]).unwrap();

        // 1. A failed writable MAP_SHARED (misaligned offset) must not poison WRITABLY_SHARED.
        let (_, mut failed_file) = store.create_file(ROOT, b"failed", 0o600, 0, 0).unwrap();
        failed_file.write_all(&[0u8; PAGE_SIZE as usize]).unwrap();
        let failed_st = appine_hal::fstat(failed_file.as_raw_fd()).unwrap();
        let mut mm = Mm::new();
        assert_eq!(
            map_shared(&mut mm, failed_file.as_raw_fd(), 1),
            Err(Errno::EINVAL)
        );
        assert!(!content::contains(failed_st.st_dev, failed_st.st_ino));
        assert!(trusted(failed_st));

        // 2. An anonymous memfd (st_nlink == 0) is never inserted into WRITABLY_SHARED and never
        //    receives a trusted content version.
        let (_, mut memfd) = store.create_anonymous(0o600, 0, 0).unwrap();
        memfd.write_all(&[1u8; PAGE_SIZE as usize]).unwrap();
        let memfd_st = appine_hal::fstat(memfd.as_raw_fd()).unwrap();
        assert_eq!(memfd_st.st_nlink, 0);
        let _m = map_shared(&mut mm, memfd.as_raw_fd(), 0).unwrap();
        assert!(!content::contains(memfd_st.st_dev, memfd_st.st_ino));
        assert!(!trusted(memfd_st));

        // 3. A linked regular file mapped MAP_SHARED writable is recorded in WRITABLY_SHARED and
        //    suppresses content_version while linked.
        let (_, mut shared_file) = store.create_file(ROOT, b"shared", 0o600, 0, 0).unwrap();
        shared_file.write_all(&[2u8; PAGE_SIZE as usize]).unwrap();
        let shared_st = appine_hal::fstat(shared_file.as_raw_fd()).unwrap();
        assert_eq!(shared_st.st_nlink, 1);
        let mapped = map_shared(&mut mm, shared_file.as_raw_fd(), 0).unwrap();
        assert!(content::contains(shared_st.st_dev, shared_st.st_ino));
        assert!(has_writably_shared());
        assert!(try_enter_fast_unlink().is_none());
        content::writably_shared(shared_file.as_raw_fd(), shared_st.st_dev, shared_st.st_ino);
        assert!(!trusted(shared_st));

        // 4. Unlinking the file and letting the reaper delete its host object clears
        //    WRITABLY_SHARED while keeping the still-open unlinked fd untrusted (st_nlink == 0).
        store.unlink(ROOT, b"shared").unwrap();
        drop(store); // commits and joins the reaper thread
        assert!(!content::contains(shared_st.st_dev, shared_st.st_ino));

        assert!(!has_writably_shared());
        assert!(try_enter_fast_unlink().is_some());

        let unlinked_st = appine_hal::fstat(shared_file.as_raw_fd()).unwrap();
        assert_eq!(unlinked_st.st_nlink, 0);
        assert!(!trusted(unlinked_st));

        // 5. A new linked file reusing the same (dev, ino) is no longer poisoned.
        mm.munmap(mapped, PAGE_SIZE).unwrap();
        drop(shared_file);
        assert!(trusted(shared_st));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writable_registration_races_unpinned_unlink_and_store_reaping() {
        use crate::vfs::store::{ROOT, Store};
        use std::os::fd::AsRawFd;

        if !isolated_unlink_test() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("appine-unlink-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::create(&dir).unwrap();

        // Hold a fast unlink open while registration starts. It must recheck nlink after the
        // guard drops. No new unpinned unlink may enter while it waits.
        let host_path = dir.join("registration-race");
        let host = std::fs::File::create(&host_path).unwrap();
        let st = appine_hal::fstat(host.as_raw_fd()).unwrap();
        let guard = try_enter_fast_unlink().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| content::writably_shared(host.as_raw_fd(), st.st_dev, st.st_ino));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !has_writably_shared() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "registration did not start"
                );
                std::thread::yield_now();
            }
            assert!(try_enter_fast_unlink().is_none());
            std::fs::remove_file(&host_path).unwrap();
            drop(guard);
        });
        assert!(!has_writably_shared());

        // Race registration on live descriptors against the real store reaper, including
        // registrations attempted again after the background unlink has completed.
        let mut files = Vec::new();
        for i in 0..64 {
            let name = i.to_string();
            let (_, file) = store
                .create_file(ROOT, name.as_bytes(), 0o600, 0, 0)
                .unwrap();
            let st = appine_hal::fstat(file.as_raw_fd()).unwrap();
            files.push((file, st));
        }
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                for (file, st) in &files {
                    content::writably_shared(file.as_raw_fd(), st.st_dev, st.st_ino);
                }
            });
            start.wait();
            for i in 0..files.len() {
                store.unlink(ROOT, i.to_string().as_bytes()).unwrap();
            }
            drop(store);
        });
        for (file, st) in files {
            assert_eq!(appine_hal::fstat(file.as_raw_fd()).unwrap().st_nlink, 0);
            content::writably_shared(file.as_raw_fd(), st.st_dev, st.st_ino);
            assert!(!content::contains(st.st_dev, st.st_ino));
        }
        assert!(!has_writably_shared());
        assert!(try_enter_fast_unlink().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pgtables_and_swappable_nonresident_exclude_dontneed_and_unmapped() {
        let mut mm = Mm::new();
        let initial_pgtables = mm.pgtables_bytes();
        assert!(initial_pgtables >= PAGE_SIZE);

        let rw = prot::READ | prot::WRITE;
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let a = mm.mmap(0, 64 * PAGE_SIZE, rw, anon, None).unwrap();
        // Eager mapping created page tables and mapped 64 private anonymous pages; untouched pages
        // are non-resident.
        assert!(mm.pgtables_bytes() > initial_pgtables);
        assert_eq!(mm.swappable_nonresident_pages(), 0);

        // Dirtying half the range makes those 32 pages resident, leaving 32 non-resident.
        mm.write_kernel(a, &vec![0xab; 32 * PAGE_SIZE as usize])
            .unwrap();
        assert_eq!(mm.swappable_nonresident_pages(), 32);

        // MADV_DONTNEED discards the pages and zaps their soft-MMU entries so they are not
        // miscounted as swapped candidates.
        let (_, res) = mm.discard_with_pagemap(a, 64 * PAGE_SIZE, false, false);
        res.unwrap();
        assert_eq!(mm.swappable_nonresident_pages(), 0);
        assert_eq!(mm.resident_pages(), 0);

        // Never-written anonymous VMA (PROT_READ only) contributes 0 swap candidates.
        let ro = mm.mmap(0, 16 * PAGE_SIZE, prot::READ, anon, None).unwrap();
        assert_eq!(mm.swappable_nonresident_pages(), 0);
        mm.munmap(ro, 16 * PAGE_SIZE).unwrap();
        mm.munmap(a, 64 * PAGE_SIZE).unwrap();
        assert_eq!(mm.swappable_nonresident_pages(), 0);
    }

    #[test]
    fn swap_walk_counts_sparse_leaves_and_skips_discarded_holes() {
        let mut mm = Mm::new();
        let base = LEAF_SPAN;
        let end = base + 4 * LEAF_SPAN;
        mm.map_anonymous(base, end - base, RW).unwrap();
        for at in [base, end - PAGE_SIZE] {
            assert!(mm.fault_in(at, prot::WRITE));
        }
        let per_page = |mm: &Mm| {
            let v = &mm.vmas[&base];
            (base..end)
                .step_by(PAGE_SIZE as usize)
                .filter(|&p| {
                    mm.mmu.next_present(p, p + PAGE_SIZE) == p
                        && nonresident_pages(Mm::own_page(base, v, p).as_ptr(), PAGE_SIZE as usize)
                            != 0
                })
                .count() as u64
        };
        assert_eq!(mm.swappable_nonresident_pages(), per_page(&mm));
        let grain = appine_hal::page_size() as u64;
        let at = end - 5 * grain;
        assert_eq!(
            mm.discard_with_pagemap(at, 2 * grain, false, false).1,
            Ok(())
        );
        mm.sync_except(None);
        with_unmap_prepare_failure(1, || {
            // The empty range leaves the failpoint armed for the next live entry.
            assert_eq!(
                mm.discard_with_pagemap(at, 2 * grain, false, false).1,
                Ok(())
            );
            assert_eq!(
                mm.discard_with_pagemap(base, PAGE_SIZE, false, false).1,
                Err(Errno::ENOMEM)
            );
        });
        assert!(!mm.dirty);
        assert_eq!(mm.swappable_nonresident_pages(), per_page(&mm));
        assert_eq!(per_page(&mm), (2 * LEAF_SPAN - 2 * grain) / PAGE_SIZE);
    }

    #[test]
    fn swap_candidates_include_disjoint_runs_of_borrowed_pages() {
        let parent = Mm::new().into_shared();
        let anon = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS;
        let addr = parent
            .borrow_mut()
            .mmap(0, 5 * PAGE_SIZE, RW, anon, None)
            .unwrap();
        // Stop at the first write fault, before the retried guest store touches host memory.
        assert!(parent.borrow().fault_in(addr, prot::WRITE));
        let child = parent.borrow_mut().fork().unwrap();
        let mut child = child.borrow_mut();
        assert_eq!(child.swappable_nonresident_pages(), 5);
        child.munmap(addr + PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
        assert_eq!(child.cow.borrow().borrowed_pages, 3);
        assert_eq!(child.swappable_nonresident_pages(), 3);
    }

    #[test]
    fn brk_limited_rejects_growth_past_va_bits() {
        let limit = 1u64 << VA_BITS;

        // Small growth right up to 1 << VA_BITS succeeds; one page past fails without mapping.
        let mut mm = Mm::new();
        let base = limit - 2 * PAGE_SIZE;
        mm.set_brk(base);
        assert_eq!(mm.brk(limit, false), limit);
        assert_eq!(mm.brk(limit + PAGE_SIZE, false), limit);
        assert!(!mm.is_mapped(limit));

        // Large (> 1 MiB, lazy PTEs) growth past 1 << VA_BITS must also fail instead of inserting
        // an untranslatable VMA above VA_BITS.
        let mut mm = Mm::new();
        let base = limit - (2 << 20);
        mm.set_brk(base);
        assert_eq!(mm.brk(limit + (4 << 20), false), base);
        assert!(mm.vmas.is_empty());
        assert_eq!(mm.brk(u64::MAX, false), base);
        assert!(mm.vmas.is_empty());
        assert_eq!(
            mm.map_anonymous(limit - PAGE_SIZE, 2 * PAGE_SIZE, RW),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn mremap_in_place_growth_respects_va_bits_and_guard_gap() {
        let limit = 1u64 << VA_BITS;
        let anon_fixed = flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED;
        let mut mm = Mm::new();

        // A MAP_FIXED mapping above STACK_TOP (and mmap_top) can grow in place when space is free.
        let high = STACK_TOP + 0x1000_0000;
        assert_eq!(
            mm.mmap(high, PAGE_SIZE, RW, anon_fixed, None).unwrap(),
            high
        );
        mm.write_kernel(high, b"hi").unwrap();
        assert_eq!(
            mm.mremap(high, PAGE_SIZE, 3 * PAGE_SIZE, false, None)
                .unwrap(),
            high
        );
        let mut buf = [0u8; 2];
        mm.read(UserSlice::new(high, 2), &mut buf).unwrap();
        assert_eq!(&buf, b"hi");

        // An adjacent mapping above high prevents in-place growth.
        let blocker = high + 3 * PAGE_SIZE;
        mm.mmap(blocker, PAGE_SIZE, RW, anon_fixed, None).unwrap();
        assert_eq!(
            mm.mremap(high, 3 * PAGE_SIZE, 4 * PAGE_SIZE, false, None),
            Err(Errno::ENOMEM)
        );
        mm.munmap(blocker, PAGE_SIZE).unwrap();
        mm.munmap(high, 3 * PAGE_SIZE).unwrap();

        // A MAP_FIXED mapping near 1 << VA_BITS grows in place up to 1 << VA_BITS, not past it.
        let top = limit - 2 * PAGE_SIZE;
        mm.mmap(top, PAGE_SIZE, RW, anon_fixed, None).unwrap();
        assert_eq!(
            mm.mremap(top, PAGE_SIZE, 2 * PAGE_SIZE, false, None)
                .unwrap(),
            top
        );
        assert_eq!(
            mm.mremap(top, 2 * PAGE_SIZE, 3 * PAGE_SIZE, false, None),
            Err(Errno::ENOMEM)
        );
        // Overflowing new_len must also fail cleanly without panicking.
        assert_eq!(
            mm.mremap(top, 2 * PAGE_SIZE, u64::MAX - PAGE_SIZE + 1, false, None),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            mm.mremap(top, 2 * PAGE_SIZE, u64::MAX - PAGE_SIZE + 1, true, None),
            Err(Errno::ENOMEM)
        );
        // With MREMAP_MAYMOVE, a valid growth past 1 << VA_BITS relocates below mmap_top.
        let moved = mm
            .mremap(top, 2 * PAGE_SIZE, 3 * PAGE_SIZE, true, None)
            .unwrap();
        assert!(moved + 3 * PAGE_SIZE <= mm.mmap_top);
        mm.munmap(moved, 3 * PAGE_SIZE).unwrap();

        // In-place growth respects STACK_GUARD_GAP below a grows-down VMA above it (including above
        // mmap_top).
        let grows = STACK_TOP + 0x2000_0000;
        mm.mmap(
            grows,
            PAGE_SIZE,
            RW,
            anon_fixed | flags::MAP_GROWSDOWN,
            None,
        )
        .unwrap();
        let below = grows - STACK_GUARD_GAP - 2 * PAGE_SIZE;
        mm.mmap(below, PAGE_SIZE, RW, anon_fixed, None).unwrap();
        // Growing up to the exact guard boundary succeeds in place.
        assert_eq!(
            mm.mremap(below, PAGE_SIZE, 2 * PAGE_SIZE, false, None)
                .unwrap(),
            below
        );
        // Crossing into STACK_GUARD_GAP fails without MREMAP_MAYMOVE and moves with MREMAP_MAYMOVE.
        assert_eq!(
            mm.mremap(below, 2 * PAGE_SIZE, 3 * PAGE_SIZE, false, None),
            Err(Errno::ENOMEM)
        );
        let relocated = mm
            .mremap(below, 2 * PAGE_SIZE, 3 * PAGE_SIZE, true, None)
            .unwrap();
        assert!(relocated + 3 * PAGE_SIZE <= mm.mmap_top);
    }

    #[test]
    fn sync_except_skips_parked_threads_while_flushing_in_guest_threads() {
        let mut mm = Mm::new();
        let code_addr = 0x2000_0000u64;
        let data_addr = 0x2001_0000u64;
        mm.map_anonymous(code_addr, PAGE_SIZE, prot::READ | prot::EXEC)
            .unwrap();
        mm.map_anonymous(data_addr, PAGE_SIZE, RW).unwrap();
        // `svc #0` (0xd400_0001) so an unkicked cpu exits with Svc instead of Kick.
        mm.write_kernel(code_addr, &0xd400_0001u32.to_le_bytes())
            .unwrap();

        let current_cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        let mut parked_cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        let mut active_cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        parked_cpu.state_mut().pc = code_addr;
        active_cpu.state_mut().pc = code_addr;

        let make_sync = |cpu: &appine_engine::Cpu, in_guest: bool| {
            Arc::new(TaskSync {
                in_guest: std::sync::atomic::AtomicBool::new(in_guest),
                kicker: cpu.kicker(),
                entry: crate::task::KernelEntry::default(),
                native_host_ids: std::sync::atomic::AtomicU64::new(0),
            })
        };
        let current = make_sync(&current_cpu, false);
        let parked = make_sync(&parked_cpu, false);
        let active = make_sync(&active_cpu, true);
        mm.add_user(current.clone());
        mm.add_user(parked.clone());
        mm.add_user(active.clone());

        // Non-vDSO anonymous RX mapping outside a CodeGroup needs no sync work.
        assert!(!mm.needs_sync());
        mm.sync(&current);
        assert!(!mm.needs_sync());

        // munmap marks dirty + graveyard; sync must bump generation, kick only the in_guest thread
        // and wait for it to leave before clearing the graveyard, while leaving parked unkicked.
        mm.munmap(data_addr, PAGE_SIZE).unwrap();
        assert!(mm.needs_sync());
        assert!(!mm.graveyard.is_empty());
        let region_weak = Arc::downgrade(&mm.graveyard[0]);
        let gen_before = mm.generations().tlb.load(Ordering::SeqCst);

        // Background thread simulates the active guest thread leaving guest mode after seeing
        // `generation` advance; until it leaves, the graveyard region must still be alive.
        let active_bg = active.clone();
        let region_bg = region_weak.clone();
        let tlb_gen = mm.generations().tlb;
        let observed_alive_before_exit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed_bg = observed_alive_before_exit.clone();
        let handle = std::thread::spawn(move || {
            while tlb_gen.load(Ordering::SeqCst) == gen_before {
                std::hint::spin_loop();
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            observed_bg.store(region_bg.strong_count() >= 1, Ordering::SeqCst);
            active_bg.in_guest.store(false, Ordering::SeqCst);
        });

        mm.sync(&current);
        handle.join().unwrap();

        assert!(observed_alive_before_exit.load(Ordering::SeqCst));
        assert!(!mm.needs_sync());
        assert!(mm.graveyard.is_empty());
        assert_eq!(region_weak.strong_count(), 0);
        assert_eq!(mm.generations().tlb.load(Ordering::SeqCst), gen_before + 1);

        // Active thread was kicked -> its next run returns Kick immediately.
        assert!(matches!(active_cpu.run(), appine_engine::Exit::Kick));
        // Parked thread was NOT kicked -> its next run executes `svc #0` rather than Kick.
        assert!(matches!(parked_cpu.run(), appine_engine::Exit::Svc { .. }));

        // By contrast, `quiesce` (used by fork and membarrier) MUST still sticky-kick parked
        // threads so they stop before re-entering guest code.
        parked_cpu.state_mut().pc = code_addr;
        mm.quiesce(&current);
        assert!(matches!(parked_cpu.run(), appine_engine::Exit::Kick));

        mm.remove_user(&active);
        mm.remove_user(&parked);
        mm.remove_user(&current);
    }

    #[test]
    fn munmap_and_mprotect_skip_shootdown_when_range_has_no_ptes() {
        let mut mm = Mm::new();
        let code_addr = 0x2000_0000u64;
        mm.map_anonymous(code_addr, PAGE_SIZE, prot::READ | prot::EXEC)
            .unwrap();
        // `svc #0` so an unkicked cpu exits with Svc instead of Kick.
        mm.write_kernel(code_addr, &0xd400_0001u32.to_le_bytes())
            .unwrap();

        let current_cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        let mut active_cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        active_cpu.state_mut().pc = code_addr;
        let current = Arc::new(TaskSync {
            in_guest: std::sync::atomic::AtomicBool::new(false),
            kicker: current_cpu.kicker(),
            entry: crate::task::KernelEntry::default(),
            native_host_ids: std::sync::atomic::AtomicU64::new(0),
        });
        let active = Arc::new(TaskSync {
            in_guest: std::sync::atomic::AtomicBool::new(true),
            kicker: active_cpu.kicker(),
            entry: crate::task::KernelEntry::default(),
            native_host_ids: std::sync::atomic::AtomicU64::new(0),
        });
        mm.add_user(current.clone());
        mm.add_user(active.clone());
        mm.sync(&current);
        assert!(!mm.needs_sync());

        let gen0 = mm.generations().tlb.load(Ordering::SeqCst);

        // 1. Unmapping a PROT_NONE reservation (no PTEs) skips dirty/graveyard/shootdown.
        let guard = mm
            .mmap(
                0x3000_0000,
                4 * PAGE_SIZE,
                0,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                None,
            )
            .unwrap();
        mm.munmap(guard, 4 * PAGE_SIZE).unwrap();
        assert!(!mm.needs_sync());
        assert!(mm.graveyard.is_empty());

        // 2. Unfaulted >EAGER_MAX anonymous VMA: mprotect permission downgrade and munmap both
        // have zero soft PTEs and must skip shootdown and graveyard pinning.
        let large_len = 2 * EAGER_MAX;
        let large = mm
            .mmap(
                0x4000_0000,
                large_len,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                None,
            )
            .unwrap();
        mm.mprotect(large, large_len, prot::READ).unwrap();
        assert!(!mm.needs_sync());
        mm.mprotect(large, large_len, 0).unwrap();
        assert!(!mm.needs_sync());
        mm.munmap(large, large_len).unwrap();
        assert!(!mm.needs_sync());
        assert!(mm.graveyard.is_empty());
        assert_eq!(mm.generations().tlb.load(Ordering::SeqCst), gen0);
        // Active thread was never kicked -> runs `svc #0`.
        assert!(matches!(active_cpu.run(), appine_engine::Exit::Svc { .. }));

        // 3. Control: once a page is faulted in, mprotect downgrade and munmap MUST set dirty,
        // populate graveyard, bump generation, and kick the active thread.
        let faulted = mm
            .mmap(
                0x5000_0000,
                large_len,
                RW,
                flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
                None,
            )
            .unwrap();
        let mut sync_and_expect_kick = |mm: &mut Mm, expected_before: u64| {
            let active_bg = active.clone();
            let tlb_gen = mm.generations().tlb;
            let handle = std::thread::spawn(move || {
                while tlb_gen.load(Ordering::SeqCst) == expected_before {
                    std::hint::spin_loop();
                }
                active_bg.in_guest.store(false, Ordering::SeqCst);
            });
            mm.sync(&current);
            handle.join().unwrap();
            assert_eq!(
                mm.generations().tlb.load(Ordering::SeqCst),
                expected_before + 1
            );
            active_cpu.state_mut().pc = code_addr;
            assert!(matches!(active_cpu.run(), appine_engine::Exit::Kick));
        };

        assert!(mm.fault_in(faulted, prot::WRITE));
        mm.mprotect(faulted, PAGE_SIZE, prot::READ).unwrap();
        assert!(mm.needs_sync());
        sync_and_expect_kick(&mut mm, gen0);

        active.in_guest.store(true, Ordering::SeqCst);
        mm.munmap(faulted, PAGE_SIZE).unwrap();
        assert!(mm.needs_sync());
        assert!(!mm.graveyard.is_empty());
        sync_and_expect_kick(&mut mm, gen0 + 1);
        assert!(mm.graveyard.is_empty());

        mm.remove_user(&active);
        mm.remove_user(&current);
    }

    #[test]
    fn for_each_page_coalesces_across_contiguous_spans_and_cow_boundaries() {
        let mut mm = Mm::new();
        let base = 0x3000_0000u64;
        let len = 3 * 1024 * 1024usize; // 3 MiB (> EAGER_MAX, lazy demand-paged)
        mm.mmap(
            base,
            len as u64,
            RW,
            flags::MAP_PRIVATE | flags::MAP_ANONYMOUS | flags::MAP_FIXED,
            None,
        )
        .unwrap();

        // A 3 MiB write across one anonymous VMA coalesces into a single span callback and
        // populates soft-MMU entries + written/has_anon_vma state for fork.
        let mut spans = Vec::new();
        mm.for_each_page(base, len, prot::WRITE, |host, done, chunk| {
            spans.push((done, chunk));
            unsafe { std::ptr::write_bytes(host, 0x5a, chunk) };
        })
        .unwrap();
        assert_eq!(spans, vec![(0, len)]);
        assert!(mm.vmas[&base].written.get());
        assert!(mm.vmas[&base].has_anon_vma.get());
        assert_eq!(mm.mmu.next_present(base, base + len as u64), base);

        // Reading the entire 3 MiB span also coalesces into one callback.
        spans.clear();
        mm.for_each_page(base, len, prot::READ, |host, done, chunk| {
            spans.push((done, chunk));
            let s = unsafe { std::slice::from_raw_parts(host, chunk) };
            assert_eq!(s[0], 0x5a);
            assert_eq!(s[chunk - 1], 0x5a);
        })
        .unwrap();
        assert_eq!(spans, vec![(0, len)]);

        // Adjacent distinct VMAs coalesce per VMA (2 callbacks total) and stop at unmapped gaps.
        let adj_a = 0x4000_0000u64;
        let adj_b = adj_a + 4 * PAGE_SIZE;
        mm.map_anonymous(adj_a, 4 * PAGE_SIZE, RW).unwrap();
        mm.map_anonymous(adj_b, 4 * PAGE_SIZE, RW).unwrap();
        spans.clear();
        mm.for_each_page(
            adj_a,
            (8 * PAGE_SIZE) as usize,
            prot::WRITE,
            |host, done, chunk| {
                spans.push((done, chunk));
                unsafe { std::ptr::write_bytes(host, 0x33, chunk) };
            },
        )
        .unwrap();
        assert_eq!(
            spans,
            vec![
                (0, (4 * PAGE_SIZE) as usize),
                ((4 * PAGE_SIZE) as usize, (4 * PAGE_SIZE) as usize)
            ]
        );
        // Crossing into an unmapped page after `adj_b` delivers valid prefix then returns EFAULT.
        spans.clear();
        assert_eq!(
            mm.for_each_page(
                adj_a,
                (9 * PAGE_SIZE) as usize,
                prot::READ,
                |_, done, chunk| {
                    spans.push((done, chunk));
                }
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            spans,
            vec![
                (0, (4 * PAGE_SIZE) as usize),
                ((4 * PAGE_SIZE) as usize, (4 * PAGE_SIZE) as usize)
            ]
        );

        // Fork and verify CoW-borrowed reads and CoW-breaking writes preserve isolation.
        let shared = mm.into_shared();
        let child = shared.borrow_mut().fork().unwrap();
        let mut buf = vec![0u8; (4 * PAGE_SIZE) as usize];
        child
            .borrow()
            .read(UserSlice::new(adj_a, buf.len()), &mut buf)
            .unwrap();
        assert!(buf.iter().all(|&b| b == 0x33));
        let new_data = vec![0x77u8; (4 * PAGE_SIZE) as usize];
        child
            .borrow()
            .write(UserSlice::new(adj_a, new_data.len()), &new_data)
            .unwrap();
        let mut parent_buf = vec![0u8; (4 * PAGE_SIZE) as usize];
        shared
            .borrow()
            .read(UserSlice::new(adj_a, parent_buf.len()), &mut parent_buf)
            .unwrap();
        assert!(parent_buf.iter().all(|&b| b == 0x33));
    }

    #[test]
    fn fork_copies_instead_of_lending_region_with_active_io_write_pin() {
        let mut mm = Mm::new();
        let base = 0x3800_0000u64;
        let len = (16 * PAGE_SIZE) as usize;
        mm.map_anonymous(base, len as u64, RW).unwrap();
        let initial = vec![0x11u8; len];
        mm.write(UserSlice::new(base, len), &initial).unwrap();

        let shared = mm.into_shared();
        // Pin `base..base+len` as an in-flight unlocked read destination.
        let mut pinned = shared.borrow().pin_io(base, len, true);
        assert_eq!(pinned.len, len);
        assert!(!pinned.faulted);
        assert!(shared.borrow().vmas[&base].region.has_io_write_pins());

        // Forking while `pinned` is held must copy instead of CoW-lending the pinned region.
        let child = shared.borrow_mut().fork().unwrap();
        assert!(child.borrow().cow.borrow().borrowed.is_empty());
        assert!(shared.borrow().cow.borrow().lent.is_empty());

        // Simulate the in-flight unlocked host `pread` overwriting the pinned host pages.
        let memfd = appine_hal::memfd(c"pin-fork-test").unwrap();
        let memfd_fd = std::os::fd::AsRawFd::as_raw_fd(&memfd);
        let updated = vec![0x22u8; len];
        assert_eq!(appine_hal::pwrite(memfd_fd, &updated, 0).unwrap(), len);
        assert_eq!(pinned.io.pread(memfd_fd, 0).unwrap(), len);

        // Parent sees the newly read bytes; child retains its pre-fork snapshot intact.
        let mut parent_out = vec![0u8; len];
        let mut child_out = vec![0u8; len];
        shared
            .borrow()
            .read(UserSlice::new(base, len), &mut parent_out)
            .unwrap();
        child
            .borrow()
            .read(UserSlice::new(base, len), &mut child_out)
            .unwrap();
        assert!(parent_out.iter().all(|&b| b == 0x22));
        assert!(child_out.iter().all(|&b| b == 0x11));

        // After releasing the pin, `io_write_pins` drops to 0 and a subsequent fork lends normally.
        drop(pinned);
        assert!(!shared.borrow().vmas[&base].region.has_io_write_pins());
        let child2 = shared.borrow_mut().fork().unwrap();
        assert!(!child2.borrow().cow.borrow().borrowed.is_empty());
    }

    #[test]
    fn ro_sources_sync_revoke_on_mprotect_write_force_and_code_group_conflict() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        if appine_engine::DbtSpace::new(0, appine_engine::DbtRegs::Default).is_none() {
            return;
        }
        let adrp = |rd: u32, pc: u64, target: u64| -> u32 {
            let delta = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
            let imm = (delta as u32) & 0x1f_ffff;
            0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5) | rd
        };

        const RO_VA: u64 = 0x4400_0000;
        const TEXT_VA: u64 = 0x4402_0000;
        const FILE_LEN: u64 = 3 * PAGE_SIZE;

        let mut f = appine_hal::memfd(c"ro-sources-test").unwrap();
        let mut buf = vec![0u8; FILE_LEN as usize];
        buf[0..8].copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
        let prog = [adrp(0, TEXT_VA, RO_VA), 0xf940_0001u32, 0xd400_0001u32]; // adrp x0; ldr x1,[x0]; svc
        for (i, w) in prog.iter().enumerate() {
            let off = PAGE_SIZE as usize + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        f.write_all(&buf).unwrap();

        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        let map_seg = |mm: &mut Mm, addr: u64, len: u64, prot: u32, off: u64, ino: u64| {
            mm.mmap(addr, len, prot, fixed, Some((f.as_raw_fd(), off, false)))
                .unwrap();
            let v = mm.vmas.get_mut(&addr).unwrap();
            v.file_id = Some((77, ino, off));
            v.content = Some((1234, FILE_LEN));
            v.disk_content = Some((1234, 5678, FILE_LEN));
            mm.ro_changed = true;
        };

        let groups: CodeGroups = RefCell::new(Vec::new());
        let mut mm1 = Mm::new();
        mm1.exe = Some(7701);
        map_seg(&mut mm1, RO_VA, PAGE_SIZE, prot::READ, 0, 7701);
        map_seg(
            &mut mm1,
            TEXT_VA,
            PAGE_SIZE,
            prot::READ | prot::EXEC,
            PAGE_SIZE,
            7701,
        );
        let cs1 = mm1.code_space(&groups, None).unwrap();
        let mut dbt1 = appine_engine::Dbt::attach(&cs1.space, cs1.tag).unwrap();
        let mut cpu1 = unsafe { appine_engine::Cpu::new(&mm1.mmu) };
        cpu1.state_mut().pc = TEXT_VA;
        assert_eq!(dbt1.run(&mut cpu1), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu1.state().x[1], 0x1234_5678_9abc_def0);

        // 1. mprotect(PROT_READ | PROT_WRITE) revokes ro_sources and retires folded blocks in place
        //    so subsequent execution observes the newly written value without a full cache flush.
        mm1.mprotect(RO_VA, PAGE_SIZE, prot::READ | prot::WRITE)
            .unwrap();
        assert!(mm1.needs_sync());
        mm1.sync_except(None);
        mm1.write(
            UserSlice::new(RO_VA, 8),
            &0xfeed_face_dead_beefu64.to_le_bytes(),
        )
        .unwrap();
        cpu1.state_mut().pc = TEXT_VA;
        assert_eq!(dbt1.run(&mut cpu1), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(dbt1.stats().flushes, 0);
        assert_eq!(cpu1.state().x[1], 0xfeed_face_dead_beef);

        // 2. CodeGroup multi-member: Member 2 mapping an anonymous VMA over Member 1's ro_range
        //    demotes only the overlapping range and flushes safely.
        let mut mma = Mm::new();
        mma.exe = Some(7702);
        map_seg(&mut mma, RO_VA, PAGE_SIZE, prot::READ, 0, 7702);
        map_seg(
            &mut mma,
            TEXT_VA,
            PAGE_SIZE,
            prot::READ | prot::EXEC,
            PAGE_SIZE,
            7702,
        );
        let csa = mma.code_space(&groups, None).unwrap();
        let mut dbta = appine_engine::Dbt::attach(&csa.space, csa.tag).unwrap();
        let mut cpua = unsafe { appine_engine::Cpu::new(&mma.mmu) };
        cpua.state_mut().pc = TEXT_VA;
        assert_eq!(dbta.run(&mut cpua), appine_engine::Exit::Svc { imm: 0 });

        let mut mmb = Mm::new();
        mmb.exe = Some(7702);
        map_seg(
            &mut mmb,
            TEXT_VA,
            PAGE_SIZE,
            prot::READ | prot::EXEC,
            PAGE_SIZE,
            7702,
        );
        mmb.map_anonymous(RO_VA, PAGE_SIZE, RW).unwrap();
        mmb.write(
            UserSlice::new(RO_VA, 8),
            &0x0011_2233_4455_6677u64.to_le_bytes(),
        )
        .unwrap();
        let csb = mmb.code_space(&groups, None).unwrap();
        assert!(Arc::ptr_eq(&csa.space, &csb.space));
        assert!(
            mmb.code_group
                .as_ref()
                .unwrap()
                .ro_demoted
                .borrow()
                .contains(&(RO_VA, RO_VA + PAGE_SIZE))
        );
        let mut dbtb = appine_engine::Dbt::attach(&csb.space, csb.tag).unwrap();
        let mut cpub = unsafe { appine_engine::Cpu::new(&mmb.mmu) };
        cpub.state_mut().pc = TEXT_VA;
        assert_eq!(dbtb.run(&mut cpub), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpub.state().x[1], 0x0011_2233_4455_6677);

        // 3. Large (> EAGER_MAX) immutable ELF `.rodata` VMA is eagerly prefilled into the MMU
        //    by `sync_ro_sources` so cold Tier 1 translations can fold immediately without waiting
        //    for a demand page fault.
        const BIG_RO_LEN: u64 = EAGER_MAX + PAGE_SIZE;
        const BIG_RO_VA: u64 = 0x5000_0000;
        const BIG_TEXT_VA: u64 = BIG_RO_VA + BIG_RO_LEN + PAGE_SIZE;
        let big_file = appine_hal::memfd(c"big-ro-test").unwrap();
        let big_len = BIG_RO_LEN + PAGE_SIZE;
        big_file.set_len(big_len).unwrap();
        let mut mm_big = Mm::new();
        mm_big.exe = Some(7703);
        mm_big
            .mmap(
                BIG_RO_VA,
                BIG_RO_LEN,
                prot::READ,
                fixed,
                Some((big_file.as_raw_fd(), 0, false)),
            )
            .unwrap();
        assert_eq!(
            mm_big.mmu.next_present(BIG_RO_VA, BIG_RO_VA + BIG_RO_LEN),
            BIG_RO_VA + BIG_RO_LEN,
            "large read-only mmap should skip initial fill_eager"
        );
        mm_big
            .mmap(
                BIG_TEXT_VA,
                PAGE_SIZE,
                prot::READ | prot::EXEC,
                fixed,
                Some((big_file.as_raw_fd(), BIG_RO_LEN, false)),
            )
            .unwrap();
        for (va, off) in [(BIG_RO_VA, 0), (BIG_TEXT_VA, BIG_RO_LEN)] {
            let v = mm_big.vmas.get_mut(&va).unwrap();
            v.file_id = Some((77, 7703, off));
            v.content = Some((1234, big_len));
            v.disk_content = Some((1234, 5678, big_len));
        }
        mm_big.ro_changed = true;
        let _ = mm_big.code_space(&groups, None).unwrap();
        assert_eq!(
            mm_big.mmu.next_present(BIG_RO_VA, BIG_RO_VA + BIG_RO_LEN),
            BIG_RO_VA,
            "sync_ro_sources should eagerly prefill large ELF .rodata into the MMU"
        );
    }

    #[test]
    fn gnu_relro_folding_fork_revocation_and_deferred_code_group_join() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        if appine_engine::DbtSpace::new(0, appine_engine::DbtRegs::Default).is_none() {
            return;
        }
        let adrp = |rd: u32, pc: u64, target: u64| -> u32 {
            let delta = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
            let imm = (delta as u32) & 0x1f_ffff;
            0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5) | rd
        };

        const TEXT_VA: u64 = 0x4600_0000;
        const RELRO_VA: u64 = 0x4602_0000; // RELRO above .text (standard ELF layout)
        const FILE_LEN: u64 = 2 * PAGE_SIZE;

        let mut f = appine_hal::memfd(c"relro-test").unwrap();
        let mut buf = vec![0u8; FILE_LEN as usize];
        let prog = [adrp(8, TEXT_VA, RELRO_VA), 0xf940_0101u32, 0xd400_0001u32]; // adrp x8; ldr x1,[x8]; svc
        for (i, w) in prog.iter().enumerate() {
            buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        f.write_all(&buf).unwrap();

        let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
        let map_elf = |mm: &mut Mm, ino: u64| {
            mm.mmap(
                TEXT_VA,
                PAGE_SIZE,
                prot::READ | prot::EXEC,
                fixed,
                Some((f.as_raw_fd(), 0, false)),
            )
            .unwrap();
            mm.mmap(
                RELRO_VA,
                PAGE_SIZE,
                prot::READ | prot::WRITE,
                fixed,
                Some((f.as_raw_fd(), PAGE_SIZE, false)),
            )
            .unwrap();
            for (va, off) in [(TEXT_VA, 0), (RELRO_VA, PAGE_SIZE)] {
                let v = mm.vmas.get_mut(&va).unwrap();
                v.file_id = Some((88, ino, off));
                v.content = Some((1234, FILE_LEN));
                v.disk_content = Some((1234, 5678, FILE_LEN));
            }
            mm.ro_changed = true;
        };

        // 1. Browser (mm1): maps TEXT (RX) + RELRO (RW), writes relocated GOT value, protects
        //    RELRO to PROT_READ -> publishes content-hashed RO_RELRO_FLAG source and folds!
        let groups: CodeGroups = RefCell::new(Vec::new());
        let mut mm1 = Mm::new();
        mm1.exe = Some(8801);
        map_elf(&mut mm1, 8801);
        let cs1 = mm1.code_space(&groups, None).unwrap();
        assert!(
            mm1.ro_sources().iter().all(|s| s.start != RELRO_VA),
            "writable RELRO must not be published before mprotect(PROT_READ)"
        );
        mm1.write(
            UserSlice::new(RELRO_VA, 8),
            &0xaaaa_bbbb_cccc_dddd_u64.to_le_bytes(),
        )
        .unwrap();
        mm1.mprotect(RELRO_VA, PAGE_SIZE, prot::READ).unwrap();
        assert!(mm1.needs_sync());
        mm1.sync_except(None);
        let relro_hash1 = mm1.vmas[&RELRO_VA]
            .relro_hash
            .get()
            .expect("sync_ro_sources must cache relro_hash");
        assert!(
            mm1.code_group
                .as_ref()
                .unwrap()
                .ro_ranges
                .borrow()
                .iter()
                .any(|r| r.start == RELRO_VA
                    && r.id[2] == appine_engine::DbtSpace::RO_RELRO_FLAG
                    && r.id[3] == relro_hash1)
        );
        let mut dbt1 = appine_engine::Dbt::attach(&cs1.space, cs1.tag).unwrap();
        let mut cpu1 = unsafe { appine_engine::Cpu::new(&mm1.mmu) };
        cpu1.state_mut().pc = TEXT_VA;
        assert_eq!(dbt1.run(&mut cpu1), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu1.state().x[1], 0xaaaa_bbbb_cccc_dddd);
        assert_eq!(cs1.space.block_count(), 1);

        // 2. Child execve (mm2): joins while RELRO is STILL RW (ld-musl relocating) -> MUST join
        //    mm1's CodeGroup immediately in `private_only` mode (zero extra code caches!) without
        //    demoting mm1's RELRO, retiring mm1's folded block, or executing mm1's folded block!
        let mut mm2 = Mm::new();
        mm2.exe = Some(8801);
        map_elf(&mut mm2, 8801);
        let cs2_priv = mm2.code_space(&groups, None).unwrap();
        assert!(
            mm2.code_group.is_some(),
            "child with writable RELRO must join CodeGroup immediately in private_only mode"
        );
        assert!(cs2_priv.private_only);
        assert!(!mm2.deferred_relro_spans.is_empty());
        assert!(Arc::ptr_eq(&cs1.space, &cs2_priv.space));
        assert_eq!(
            cs1.space.block_count(),
            1,
            "private_only join must not retire Browser's RELRO-folded block"
        );
        assert!(
            mm1.code_group
                .as_ref()
                .unwrap()
                .ro_demoted
                .borrow()
                .is_empty()
        );
        // Soundness check: even if mm2 executes TEXT_VA while RELRO is still RW and holds a
        // different value (0xdead_beef), private_only runs a private non-RELRO block and reads
        // mm2's own live GOT value instead of Browser's folded 0xaaaa_bbbb_cccc_dddd!
        mm2.write(
            UserSlice::new(RELRO_VA, 8),
            &0xdead_beef_0000_1111_u64.to_le_bytes(),
        )
        .unwrap();
        {
            let mut dbt2_priv =
                appine_engine::Dbt::attach_private(&cs2_priv.space, cs2_priv.tag).unwrap();
            let mut cpu2_priv = unsafe { appine_engine::Cpu::new(&mm2.mmu) };
            cpu2_priv.state_mut().pc = TEXT_VA;
            assert_eq!(
                dbt2_priv.run(&mut cpu2_priv),
                appine_engine::Exit::Svc { imm: 0 }
            );
            assert_eq!(
                cpu2_priv.state().x[1],
                0xdead_beef_0000_1111,
                "private_only mode must never execute Browser's shared RELRO-folded block"
            );
        }

        // Once mm2 writes the SAME relocated GOT value and calls mprotect(PROT_READ),
        // sync_ro_sources retires mm2's temporary private blocks, promotes CodeSpace to
        // `private_only = false`, and bumps space_generation with zero flushes!
        let sp_gen0 = mm2.generations().space.load(Ordering::SeqCst);
        mm2.write(
            UserSlice::new(RELRO_VA, 8),
            &0xaaaa_bbbb_cccc_dddd_u64.to_le_bytes(),
        )
        .unwrap();
        mm2.mprotect(RELRO_VA, PAGE_SIZE, prot::READ).unwrap();
        mm2.sync_except(None);
        assert!(mm2.deferred_relro_spans.is_empty());
        assert_eq!(mm2.generations().space.load(Ordering::SeqCst), sp_gen0 + 1);
        let cs2 = mm2.code_space(&groups, None).unwrap();
        assert!(!cs2.private_only);
        assert!(
            Arc::ptr_eq(&cs1.space, &cs2.space),
            "after mprotect(PROT_READ), child must share Browser's CodeGroup"
        );
        assert_eq!(dbt1.stats().flushes, 0);
        assert!(
            mm1.code_group
                .as_ref()
                .unwrap()
                .ro_demoted
                .borrow()
                .is_empty()
        );

        // 3. Fork from mm2 (Zygote -> Renderer): child inherits cached relro_hash directly!
        let mm2_shared = mm2.into_shared();
        let mm2_child = mm2_shared.borrow_mut().fork().unwrap();
        assert_eq!(
            mm2_child.borrow().vmas[&RELRO_VA].relro_hash.get(),
            Some(relro_hash1),
            "fork must preserve cached relro_hash for zero-cost CoW inheritance"
        );

        // 4. Conflicting member (mm3) with DIFFERENT relocated GOT value joins -> demotes RELRO
        //    out of the shared CodeGroup and retires stale RELRO-folded block cleanly!
        let mut mm3 = Mm::new();
        mm3.exe = Some(8801);
        map_elf(&mut mm3, 8801);
        mm3.write(
            UserSlice::new(RELRO_VA, 8),
            &0x1111_2222_3333_4444_u64.to_le_bytes(),
        )
        .unwrap();
        mm3.mprotect(RELRO_VA, PAGE_SIZE, prot::READ).unwrap();
        let cs3 = mm3.code_space(&groups, None).unwrap();
        assert!(Arc::ptr_eq(&cs1.space, &cs3.space));
        assert!(
            mm3.code_group
                .as_ref()
                .unwrap()
                .ro_demoted
                .borrow()
                .contains(&(RELRO_VA, RELRO_VA + PAGE_SIZE)),
            "mismatched relro_hash must demote RELRO out of shared CodeGroup"
        );
        let mut dbt3 = appine_engine::Dbt::attach(&cs3.space, cs3.tag).unwrap();
        let mut cpu3 = unsafe { appine_engine::Cpu::new(&mm3.mmu) };
        cpu3.state_mut().pc = TEXT_VA;
        assert_eq!(dbt3.run(&mut cpu3), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu3.state().x[1], 0x1111_2222_3333_4444);

        // 5. Revocation via write_force & MADV_DONTNEED clears relro_hash and updates folded value!
        let mut mm4 = Mm::new();
        mm4.exe = Some(8802);
        map_elf(&mut mm4, 8802);
        mm4.write(
            UserSlice::new(RELRO_VA, 8),
            &0x5555_6666_7777_8888_u64.to_le_bytes(),
        )
        .unwrap();
        mm4.mprotect(RELRO_VA, PAGE_SIZE, prot::READ).unwrap();
        let cs4 = mm4.code_space(&groups, None).unwrap();
        let mut dbt4 = appine_engine::Dbt::attach(&cs4.space, cs4.tag).unwrap();
        let mut cpu4 = unsafe { appine_engine::Cpu::new(&mm4.mmu) };
        cpu4.state_mut().pc = TEXT_VA;
        assert_eq!(dbt4.run(&mut cpu4), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu4.state().x[1], 0x5555_6666_7777_8888);

        let sync4 = Arc::new(TaskSync {
            in_guest: std::sync::atomic::AtomicBool::new(false),
            kicker: cpu4.kicker(),
            entry: crate::task::KernelEntry::default(),
            native_host_ids: std::sync::atomic::AtomicU64::new(0),
        });
        mm4.write_force(RELRO_VA, &0x9999_aaaa_bbbb_cccc_u64.to_le_bytes(), &sync4)
            .unwrap();
        cpu4.tlb_flush();
        cpu4.state_mut().pc = TEXT_VA;
        assert_eq!(dbt4.run(&mut cpu4), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu4.state().x[1], 0x9999_aaaa_bbbb_cccc);

        // MADV_DONTNEED reverts private file page back to zeroed backing file -> must retire!
        assert!(
            mm4.discard_with_pagemap(RELRO_VA, PAGE_SIZE, false, true)
                .1
                .is_ok()
        );
        assert!(mm4.vmas[&RELRO_VA].relro_hash.get().is_none());
        mm4.sync_except(None);
        cpu4.tlb_flush();
        cpu4.state_mut().pc = TEXT_VA;
        assert_eq!(dbt4.run(&mut cpu4), appine_engine::Exit::Svc { imm: 0 });
        assert_eq!(cpu4.state().x[1], 0);
    }

    #[test]
    fn code_group_indexed_ranges_and_ro_prefill_skip_redundant_work() {
        let src = |start: u64, len: u64, ino: u64, off: u64| appine_engine::DbtSource {
            start,
            len,
            id: [1, ino, off, 7, 1024 * 1024],
        };
        // Out-of-order ranges including a wider pre-carve span + contiguous split pieces.
        let wide = src(0x5000_0000, 0x40_0000, 10, 0);
        let p1 = src(0x7000_0000, 0x1_0000, 20, 0);
        let p2 = src(0x7001_0000, 0x2_0000, 20, 0x1_0000);
        let early = src(0x4000_0000, 0x1_0000, 30, 0);
        let Some(group) = test_code_group(10, 2, vec![p2, wide, p1]) else {
            return;
        };
        // Contiguous multi-piece coverage across [p1, p2] and sub-range inside wide pre-carve.
        assert!(group.covers(&src(0x5000_0000, 0x10_0000, 10, 0)));
        assert!(group.covers(&src(0x7000_0000, 0x3_0000, 20, 0)));
        assert!(!group.covers(&src(0x7000_0000, 0x4_0000, 20, 0)));

        // Inserting an earlier range keeps `ranges` sorted and `ranges_max_end` monotone.
        assert!(group.admit(1, &[early, wide, p1, p2], &[]));
        {
            let r = group.ranges.borrow();
            let m = group.ranges_max_end.borrow();
            assert_eq!(r.len(), 4);
            assert_eq!(r[0].start, 0x4000_0000);
            assert!(r.windows(2).all(|w| w[0].start <= w[1].start));
            assert!(m.windows(2).all(|w| w[0] <= w[1]));
        }
        assert!(group.covers(&early));

        // `record_disk_sources_covered` bumps `disk_sources_gen` only when the set mutates.
        let ds_wide = DiskSource::new(0x5000_0000, 0x40_0000, (1, 10, 0), (7, 7, 1024 * 1024));
        let ds_narrow = DiskSource::new(0x5000_0000, 0x10_0000, (1, 10, 0), (7, 7, 1024 * 1024));
        group.record_disk_sources_covered(&[ds_wide]);
        assert_eq!(group.disk_sources_gen.get(), 1);
        group.record_disk_sources_covered(&[ds_wide]);
        assert_eq!(group.disk_sources_gen.get(), 1);
        // Narrower carved segment replaces wider pre-carve span and bumps gen.
        group.record_disk_sources_covered(&[ds_narrow]);
        assert_eq!(group.disk_sources_gen.get(), 2);
        assert_eq!(group.disk_sources.borrow().len(), 1);
        assert!(group.disk_sources.borrow().contains(&ds_narrow));
        // Re-observing the wider pre-carve span leaves gen unchanged.
        group.record_disk_sources_covered(&[ds_wide]);
        assert_eq!(group.disk_sources_gen.get(), 2);
    }

    #[test]
    fn ephemeral_inos_tracks_splits_moves_forks_relabels_and_queries() {
        use std::os::fd::AsRawFd;

        let check = |mm: &Mm| {
            let mut expected: BTreeMap<u64, u32> = BTreeMap::new();
            for v in mm.vmas.values() {
                if v.fill.is_none() && is_ephemeral_ino(v.ino) {
                    *expected.entry(v.ino).or_insert(0) += 1;
                }
            }
            assert_eq!(mm.ephemeral_inos.0, expected);
        };
        let collect = |mm: &Mm, lo: u64, hi: u64, stop: bool| {
            let mut out = Vec::new();
            let hit = mm.visit_mapped_inos(lo, hi, |i| {
                out.push(i);
                stop
            });
            (hit, out)
        };

        let mut mm = Mm::new();
        let p = PAGE_SIZE;
        let persistent_ino = 42_u64;
        let eph1 = (1_u64 << 61) + 10;
        let eph2 = (1_u64 << 61) + 20;
        let eph3 = (1_u64 << 61) + 30;
        let fuse_ephemeral_like_ino = (1_u64 << 61) + 99;
        assert!(is_ephemeral_ino(eph1));
        assert!(is_ephemeral_ino(fuse_ephemeral_like_ino));
        assert!(!is_ephemeral_ino(persistent_ino));

        // Empty address space.
        assert!(!mm.maps_ino(0));
        assert!(!mm.maps_ino(eph1));
        assert!(!mm.visit_mapped_inos(eph1, eph3, |_| true));
        assert!(!mm.visit_mapped_inos(eph3, eph1, |_| true));
        check(&mm);

        let mk_file = |name: &std::ffi::CStr, len: u64| {
            let f = appine_hal::memfd(name).unwrap();
            f.set_len(len).unwrap();
            f
        };
        let f_persist = mk_file(c"eph-test-persist", 2 * p);
        let f_eph1 = mk_file(c"eph-test-1", 4 * p);
        let f_eph2 = mk_file(c"eph-test-2", 2 * p);
        let f_fuse = mk_file(c"eph-test-fuse", p);

        // Persistent file is NOT indexed in ephemeral_inos, yet remains visible to queries.
        let a_persist = mm
            .mmap(
                0,
                2 * p,
                prot::READ,
                flags::MAP_PRIVATE,
                Some((f_persist.as_raw_fd(), 0, false)),
            )
            .unwrap();
        mm.label(a_persist, 2 * p, None, persistent_ino);
        assert!(mm.ephemeral_inos.is_empty());
        assert!(mm.maps_ino(persistent_ino));
        assert_eq!(
            collect(&mm, persistent_ino, persistent_ino, false),
            (false, vec![persistent_ino])
        );
        check(&mm);

        // FUSE VMA with an inode in the ephemeral numeric range must be excluded from the index
        // and from `maps_ino` / `visit_mapped_inos`.
        let source = crate::fd::OpenFile::new(crate::fd::FileKind::Host(-1), 0);
        let fill = Fill::new(f_fuse.try_clone().unwrap(), p, source);
        let a_fuse = mm
            .mmap_fill(0, p, prot::READ, flags::MAP_PRIVATE, (fill, 0))
            .unwrap();
        mm.label(a_fuse, p, None, fuse_ephemeral_like_ino);
        assert!(mm.ephemeral_inos.is_empty());
        assert!(!mm.maps_ino(fuse_ephemeral_like_ino));
        assert_eq!(
            collect(&mm, fuse_ephemeral_like_ino, fuse_ephemeral_like_ino, true),
            (false, vec![])
        );
        check(&mm);

        // Ephemeral shared mapping: split via mprotect, partial munmap, grow, duplicate, move.
        let a1 = mm
            .mmap(
                0,
                3 * p,
                RW,
                flags::MAP_SHARED,
                Some((f_eph1.as_raw_fd(), 0, true)),
            )
            .unwrap();
        mm.label(a1, 3 * p, None, eph1);
        assert_eq!(mm.ephemeral_inos.0.get(&eph1), Some(&1));
        assert!(mm.maps_ino(eph1));
        check(&mm);

        // Splitting middle page creates 3 pieces for eph1.
        mm.mprotect(a1 + p, p, prot::READ).unwrap();
        assert_eq!(mm.ephemeral_inos.0.get(&eph1), Some(&3));
        check(&mm);

        // Unmapping middle piece leaves 2 pieces; eph1 remains mapped.
        mm.munmap(a1 + p, p).unwrap();
        assert_eq!(mm.ephemeral_inos.0.get(&eph1), Some(&2));
        assert!(mm.maps_ino(eph1));
        check(&mm);

        // mremap(old_len == 0) duplicates a shared VMA and increments the refcount.
        let dup = mm.mremap(a1, 0, p, true, None).unwrap();
        assert_eq!(mm.ephemeral_inos.0.get(&eph1), Some(&3));
        check(&mm);

        // Growing the duplicate via mremap adds an extension piece (or grows in place).
        let grown = mm.mremap(dup, p, 2 * p, true, None).unwrap();
        assert!(mm.maps_ino(eph1));
        check(&mm);

        // Fixed move via move_range preserves exact count.
        let moved_dst = 0x5100_0000_u64;
        let moved = mm.mremap(a1 + 2 * p, p, p, true, Some(moved_dst)).unwrap();
        assert_eq!(moved, moved_dst);
        check(&mm);

        // Map second ephemeral file, test relabel transitions (eph2 -> eph3 -> eph2).
        let a2 = mm
            .mmap(
                0,
                2 * p,
                RW,
                flags::MAP_PRIVATE,
                Some((f_eph2.as_raw_fd(), 0, false)),
            )
            .unwrap();
        mm.label(a2, 2 * p, None, eph2);
        assert!(mm.maps_ino(eph2));
        check(&mm);
        mm.label(a2, 2 * p, None, eph3);
        assert!(!mm.maps_ino(eph2));
        assert!(mm.maps_ino(eph3));
        check(&mm);
        mm.label(a2, 2 * p, None, eph2);
        assert!(mm.maps_ino(eph2));
        assert!(!mm.maps_ino(eph3));
        check(&mm);

        // visit_mapped_inos: exact match, range match, early stop, and mixed persistent+ephemeral.
        assert_eq!(collect(&mm, eph1, eph1, true), (true, vec![eph1]));
        assert_eq!(collect(&mm, eph1, eph3, false), (false, vec![eph1, eph2]));
        assert_eq!(collect(&mm, eph1, eph3, true), (true, vec![eph1]));
        let (mixed_hit, mut mixed) = collect(&mm, persistent_ino, eph3, false);
        assert!(!mixed_hit);
        mixed.sort_unstable();
        mixed.dedup();
        assert_eq!(mixed, vec![persistent_ino, eph1, eph2]);

        // Fork inherits non-DONTFORK ephemeral mappings and drops DONTFORK ones.
        mm.set_dontfork(a2, 2 * p, true).unwrap();
        let parent = mm.into_shared();
        let child = parent.borrow_mut().fork().unwrap();
        check(&parent.borrow());
        check(&child.borrow());
        assert!(child.borrow().maps_ino(eph1));
        assert!(!child.borrow().maps_ino(eph2));

        // Unmapping all eph1 pieces in parent leaves child's index intact and empties parent's.
        {
            let mut pmm = parent.borrow_mut();
            pmm.munmap(a1, p).unwrap();
            pmm.munmap(grown, 2 * p).unwrap();
            pmm.munmap(moved, p).unwrap();
            assert!(!pmm.maps_ino(eph1));
            assert!(pmm.maps_ino(eph2));
            check(&pmm);
            pmm.munmap(a2, 2 * p).unwrap();
            assert!(!pmm.maps_ino(eph2));
            assert!(pmm.ephemeral_inos.is_empty());
            check(&pmm);
        }
        assert!(child.borrow().maps_ino(eph1));
        check(&child.borrow());
    }
}
