//! Rust bindings for the Appine engine (implemented in C).
//!
//! The engine executes guest instructions and the soft-MMU fast path (the engine and engine/mmu
//! maps). The kernel layer drives execution with [`Cpu::run`] and then handles syscalls,
//! exceptions and other events according to the returned [`Exit`].

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{c_int, c_uint, c_void};
use std::fmt;
use std::mem::offset_of;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::Arc;

/// Guest page size, fixed at 4K (the kernel/mm map).
pub const PAGE_SIZE: u64 = 4096;
/// Number of guest virtual address bits.
pub const VA_BITS: u32 = 48;
/// Number of software data TLB entries per CPU.
pub const TLB_ENTRIES: usize = 4096;
/// Number of software instruction-fetch TLB entries per CPU.
pub const ITLB_ENTRIES: usize = 512;
/// Number of software 2 MiB superpage data TLB entries per CPU.
pub const STLB_ENTRIES: usize = 1024;

/// Page permissions, with the same values as Linux's `PROT_*`.
pub mod prot {
    /// Readable.
    pub const READ: u32 = 1;
    /// Writable.
    pub const WRITE: u32 = 2;
    /// Executable.
    pub const EXEC: u32 = 4;
}

#[repr(C)]
struct RawMmu {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TlbEntry {
    tag_read: u64,
    addend_read: u64,
    tag_write: u64,
    addend_write: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ItlbEntry {
    tag: u64,
    addend: u64,
}

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Stlb([TlbEntry; STLB_ENTRIES]);

/// Maximum number of hardware breakpoints, and of watchpoints (C's `APPINE_HW_SLOTS`).
pub const HW_SLOTS: usize = 16;
/// Watchpoint kinds: read and write (can be combined).
pub const WATCH_LOAD: u32 = 1;
pub const WATCH_STORE: u32 = 2;

/// C's `struct appine_watch`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
struct WatchSlot {
    lo: u64,
    hi: u64,
    ty: u32,
    reserved: u32,
}

/// Guest CPU state, mirroring C's `struct appine_cpu` field by field.
#[repr(C)]
pub struct CpuState {
    /// General registers X0–X30.
    pub x: [u64; 31],
    /// Stack pointer.
    pub sp: u64,
    /// Program counter.
    pub pc: u64,
    /// Condition flags; only bits 31..28 are used.
    pub nzcv: u64,
    /// Floating-point control register.
    pub fpcr: u64,
    /// Floating-point status register.
    pub fpsr: u64,
    /// User-mode thread pointer.
    pub tpidr_el0: u64,
    /// The original X0 restored when a syscall restarts, maintained by the kernel layer.
    pub orig_x0: u64,
    fault_addr: u64,
    fault_access: u32,
    fault_kind: u32,
    exit_info: u32,
    dbt_lookup_seq: u32,
    pending: u64,
    mmu: *mut RawMmu,
    excl_addr: u64,
    excl_value: [u64; 2],
    excl_size: u32,
    dbt_tag: u32,
    dbt_fp_loaded: u32,
    nwatch: u32,
    dbt_site: u64,
    dbt_jump_cache: *mut c_void,
    dbt_rs: *mut c_void,
    /// The page recorded by `ic ivau` in Tier 1 whose translations are not invalidated yet (0
    /// means none). [`Dbt::run`] invalidates it in place at the next dsb or isb; when an exit
    /// leaves it set, the caller collects and invalidates it.
    pub ivau_page: u64,
    dbt_groups: [u64; 8],
    tlb: [TlbEntry; TLB_ENTRIES],
    itlb: [ItlbEntry; ITLB_ENTRIES],
    /// V0–V31, the low 64 bits of each register first.
    pub v: [[u64; 2]; 32],
    tlb_used: [u64; TLB_ENTRIES / 64],
    nbrk: u32,
    /// PSTATE.DIT (0 or 1); bit 24 of pstate in signal frames and ptrace.
    pub dit: u32,
    brk: [u64; HW_SLOTS],
    watch: [WatchSlot; HW_SLOTS],
    stlb_used: [u64; STLB_ENTRIES / 64],
    itlb_used: [u64; ITLB_ENTRIES / 64],
    stlb: Stlb,
}

impl CpuState {
    /// Clears the local exclusive monitor on a guest exception return.
    pub fn clear_exclusive(&mut self) {
        self.excl_size = 0;
    }

    /// Sets hardware breakpoints (instruction addresses) and watchpoints (start, end,
    /// [`WATCH_LOAD`]/[`WATCH_STORE`]), at most [`HW_SLOTS`] of each. Only the interpreter checks
    /// them ([`Cpu::run`], [`Cpu::step`]): a hit exits with [`FaultKind::HwBreakpoint`] or
    /// [`FaultKind::Watchpoint`], and the instruction has not executed. A thread with breakpoints
    /// can only run under the interpreter ([`CpuState::hw_breakpoints_active`]); with watchpoints,
    /// watched pages stay out of the TLB and Tier 1 hands an access to them to the interpreter for
    /// that one instruction, so the TLB must be flushed when the watched ranges change.
    pub fn set_hw_debug(&mut self, breakpoints: &[u64], watchpoints: &[(u64, u64, u32)]) {
        assert!(breakpoints.len() <= HW_SLOTS && watchpoints.len() <= HW_SLOTS);
        let before = (self.nwatch, self.watch);
        self.brk[..breakpoints.len()].copy_from_slice(breakpoints);
        for (slot, &(lo, hi, ty)) in self.watch.iter_mut().zip(watchpoints) {
            *slot = WatchSlot {
                lo,
                hi,
                ty,
                reserved: 0,
            };
        }
        self.nbrk = breakpoints.len() as u32;
        self.nwatch = watchpoints.len() as u32;
        let n = self.nwatch as usize;
        // The tracer sets them again every time it resumes the thread; do not flush when unchanged
        if before.0 != self.nwatch || before.1[..n] != self.watch[..n] {
            unsafe { appine_cpu_tlb_flush(self) }
        }
    }

    /// Hardware breakpoints are set: this thread can only run under the interpreter (Tier 1 does
    /// not compare pc before every instruction).
    pub fn hw_breakpoints_active(&self) -> bool {
        self.nbrk != 0
    }
}

unsafe extern "C" {
    fn appine_mmu_new() -> *mut RawMmu;
    fn appine_mmu_free(mmu: *mut RawMmu);
    fn appine_mmu_table_bytes(mmu: *const RawMmu) -> u64;
    fn appine_mmu_map(mmu: *mut RawMmu, gva: u64, host: *mut c_void, len: u64, prot: u32) -> c_int;
    fn appine_mmu_prepare_unmap(mmu: *mut RawMmu, gva: u64, len: u64) -> c_int;
    fn appine_mmu_unmap(mmu: *mut RawMmu, gva: u64, len: u64) -> c_int;
    fn appine_mmu_unmap_noalloc(
        mmu: *mut RawMmu,
        gva: u64,
        len: u64,
        out_start: *mut u64,
        out_end: *mut u64,
    ) -> c_int;
    fn appine_mmu_protect(mmu: *mut RawMmu, gva: u64, len: u64, prot: u32) -> c_int;
    fn appine_mmu_fill(mmu: *mut RawMmu, gva: u64, host: *mut c_void, len: u64, prot: u32)
    -> c_int;
    fn appine_mmu_move(mmu: *mut RawMmu, from: u64, to: u64, len: u64) -> c_int;
    fn appine_mmu_next_present(mmu: *const RawMmu, gva: u64, end: u64) -> u64;
    fn appine_mmu_translate(mmu: *const RawMmu, gva: u64, required_prot: u32) -> *mut c_void;

    fn appine_cpu_new(mmu: *mut RawMmu) -> *mut CpuState;
    fn appine_cpu_free(cpu: *mut CpuState);
    fn appine_cpu_init(cpu: *mut CpuState, mmu: *mut RawMmu);
    fn appine_cpu_tlb_flush(cpu: *mut CpuState);
    fn appine_cpu_run(cpu: *mut CpuState) -> c_int;
    fn appine_cpu_exec_insn(cpu: *mut CpuState, insn: u32) -> c_int;
    fn appine_cpu_step(cpu: *mut CpuState) -> c_int;
    fn appine_cpu_kick(cpu: *mut CpuState);
    fn appine_cpu_layout_check(
        size: usize,
        off_x: usize,
        off_pc: usize,
        off_tpidr: usize,
        off_pending: usize,
        off_mmu: usize,
        off_jump_cache: usize,
        off_tlb: usize,
        off_v: usize,
        off_stlb: usize,
    ) -> c_int;

    fn appine_fault_guard_install();
    fn appine_host_fault_last(out: *mut RawHostFault);

    fn appine_guest_hwcap() -> u64;
    fn appine_guest_hwcap2() -> u64;
    fn appine_guest_midr() -> u64;
    fn appine_fpcr_write_mask() -> u64;

    fn appine_dbt_new(key: u64, regs: DbtRegs) -> *mut RawDbt;
    fn appine_dbt_new_arena(key: u64, regs: DbtRegs, arena_base: u64) -> *mut RawDbt;
    fn appine_dbt_arena_base(dbt: *const RawDbt) -> u64;
    fn appine_dbt_cache_fingerprint(regs: DbtRegs, out: *mut u64);
    fn appine_dbt_image_entries(buf: *const u8, len: usize) -> usize;
    fn appine_dbt_block_count(dbt: *const RawDbt) -> usize;
    fn appine_dbt_has_blocks(dbt: *const RawDbt) -> bool;
    fn appine_dbt_source_block_count(dbt: *mut RawDbt, source: *const DbtSource) -> usize;
    fn appine_dbt_source_block_counts(
        dbt: *mut RawDbt,
        sources: *const DbtSource,
        counts: *mut usize,
        count: usize,
    );
    fn appine_dbt_source_persist_counts(
        dbt: *mut RawDbt,
        sources: *const DbtSource,
        total_counts: *mut usize,
        new_counts: *mut usize,
        count: usize,
    );
    fn appine_dbt_source_has_blocks(dbt: *mut RawDbt, source: *const DbtSource) -> bool;
    fn appine_dbt_mark_source_from_disk(dbt: *mut RawDbt, source: *const DbtSource) -> usize;
    fn appine_dbt_export_source(
        dbt: *mut RawDbt,
        source: *const DbtSource,
        base: *const u8,
        base_len: usize,
        min_blocks: usize,
        min_host_bytes: usize,
        out: *mut *mut u8,
        len: *mut usize,
    ) -> c_int;
    fn appine_dbt_export_new_source(
        dbt: *mut RawDbt,
        source: *const DbtSource,
        min_blocks: usize,
        min_host_bytes: usize,
        out: *mut *mut u8,
        len: *mut usize,
    ) -> c_int;
    fn appine_dbt_merge_images(
        a: *const u8,
        a_len: usize,
        b: *const u8,
        b_len: usize,
        source: *const DbtSource,
        regs: DbtRegs,
        out: *mut *mut u8,
        len: *mut usize,
    ) -> c_int;
    fn appine_dbt_import_templates(
        buf: *const u8,
        len: usize,
        source: *const DbtSource,
        regs: DbtRegs,
        out: *mut usize,
    ) -> c_int;
    fn appine_dbt_validate_image(
        buf: *const u8,
        len: usize,
        source: *const DbtSource,
        regs: DbtRegs,
    ) -> c_int;
    fn appine_dbt_prewarm_source(
        dbt: *mut RawDbt,
        mmu: *const RawMmu,
        buf: *const u8,
        len: usize,
        source: *const DbtSource,
        out: *mut usize,
    ) -> c_int;
    fn appine_dbt_prewarm_validated(
        dbt: *mut RawDbt,
        mmu: *const RawMmu,
        buf: *const u8,
        len: usize,
        source: *const DbtSource,
        out: *mut usize,
    ) -> c_int;
    fn appine_dbt_prewarm_mapped(
        dbt: *mut RawDbt,
        source: *const DbtSource,
        max_host_bytes: usize,
        out: *mut usize,
    ) -> c_int;
    fn appine_dbt_cancel_bg_prewarm(dbt: *mut RawDbt);
    fn appine_dbt_seal_startup(dbt: *mut RawDbt);
    fn appine_dbt_buf_free(buf: *mut u8, len: usize);
    fn appine_dbt_mmap_ro(
        fd: c_int,
        len: usize,
        out_buf: *mut *mut u8,
        out_map_len: *mut usize,
    ) -> c_int;
    fn appine_dbt_munmap_ro(buf: *mut c_void, map_len: usize);
    fn appine_dbt_import_mapped_templates(
        buf: *const u8,
        len: usize,
        map_len: usize,
        owns_mmap: bool,
        source: *const DbtSource,
        regs: DbtRegs,
        expected_gen: u64,
        out_loaded: *mut usize,
        out_gen: *mut u64,
    ) -> c_int;
    fn appine_dbt_trim();
    fn appine_dbt_trim_anon_templates();
    fn appine_dbt_template_stats(out_anon_bytes: *mut usize, out_stores: *mut u64);
    fn appine_dbt_template_generation() -> u64;
    fn appine_dbt_unmap_written();
    fn appine_dbt_written_bytes() -> u64;
    fn appine_dbt_free(dbt: *mut RawDbt, key: u64);
    fn appine_dbt_set_sources(dbt: *mut RawDbt, s: *const DbtSource, n: usize);
    fn appine_dbt_set_memops(dbt: *mut RawDbt, ops: *const DbtMemop, n: usize);
    fn appine_dbt_set_immutable_sources(dbt: *mut RawDbt, s: *const DbtSource, n: usize);
    fn appine_dbt_set_ro_sources(dbt: *mut RawDbt, s: *const DbtSource, n: usize) -> c_int;
    fn appine_dbt_retire_tag(dbt: *mut RawDbt, tag: c_uint);
    fn appine_dbt_relro_spans(
        dbt: *mut RawDbt,
        starts: *mut u64,
        lens: *mut u64,
        cap: usize,
    ) -> usize;
    fn appine_dbt_reserve_table(dbt: *mut RawDbt, min_blocks: usize);
    fn appine_dbt_trust(dbt: *mut RawDbt, s: *const DbtSource, n: usize);
    fn appine_dbt_retire_outside(dbt: *mut RawDbt, s: *const DbtSource, n: usize);
    fn appine_dbt_share(dbt: *mut RawDbt, s: *const DbtSource, n: usize);
    fn appine_dbt_unshare(dbt: *mut RawDbt, s: *const DbtSource, n: usize) -> c_int;
    fn appine_dbt_new_tag(dbt: *mut RawDbt) -> c_uint;
    fn appine_dbt_attach(dbt: *mut RawDbt, tag: c_uint) -> *mut RawDbtThread;
    fn appine_dbt_attach_private(dbt: *mut RawDbt, tag: c_uint) -> *mut RawDbtThread;
    fn appine_dbt_detach(t: *mut RawDbtThread);
    fn appine_dbt_flush(t: *mut RawDbtThread);
    fn appine_dbt_invalidate(t: *mut RawDbtThread, cpu: *const CpuState, start: u64, len: u64);
    fn appine_dbt_run(t: *mut RawDbtThread, cpu: *mut CpuState) -> c_int;
    fn appine_dbt_get_stats(t: *const RawDbtThread, out: *mut DbtStats);
}

#[repr(C)]
struct RawDbt {
    _private: [u8; 0],
}

#[repr(C)]
struct RawDbtThread {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Default)]
struct RawHostFault {
    signo: i32,
    code: i32,
    addr: u64,
    pc: u64,
}

// ---- Page table ----

/// Invalid argument or out of memory while modifying the page table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// Address or length not 4K-aligned, beyond the 48-bit address space, or invalid permission
    /// bits.
    InvalidArgument,
    /// Failed to allocate a page table.
    OutOfMemory,
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MapError::InvalidArgument => f.write_str("invalid mapping argument"),
            MapError::OutOfMemory => f.write_str("out of memory for page tables"),
        }
    }
}

impl std::error::Error for MapError {}

/// The software page table of one guest address space (the engine/mmu map).
pub struct Mmu {
    raw: NonNull<RawMmu>,
    watched: RefCell<WatchedPages>,
}

#[derive(Default)]
struct WatchedPages {
    pages: BTreeMap<u64, Arc<()>>,
    next_sweep: usize,
}

impl WatchedPages {
    fn watch(&mut self, page: u64) -> PageWatch {
        // A pipe can release its last slot without an MMU mutation. Sweep on growth
        // so registering another watch on the same page stays cheap.
        if self.pages.len() >= self.next_sweep && !self.pages.contains_key(&page) {
            self.pages.retain(|_, token| Arc::weak_count(token) != 0);
            self.next_sweep = (self.pages.len() * 2).max(16);
        }
        let token = self.pages.entry(page).or_default();
        PageWatch(Arc::downgrade(token))
    }

    fn invalidate(&mut self, pages: Range<u64>) {
        while let Some((&page, _)) = self.pages.range(pages.clone()).next() {
            self.pages.remove(&page);
        }
    }

    fn finish_edit(&mut self, rc: c_int, starts: &[u64], len: u64) -> Result<(), MapError> {
        let result = map_result(rc);
        // Invalid arguments leave the table untouched. ENOMEM can follow a partial edit.
        if result != Err(MapError::InvalidArgument) {
            for &start in starts {
                self.invalidate(start..start + len);
            }
        }
        result
    }
}

/// A page-table entry observed by a caller that keeps a fallback copy of its bytes.
#[derive(Clone)]
pub struct PageWatch(std::sync::Weak<()>);

impl PageWatch {
    /// Whether the original entry can still be used, subject to its current permissions.
    pub fn is_current(&self) -> bool {
        self.0.strong_count() != 0
    }
}

impl Mmu {
    /// Creates an empty page table.
    pub fn new() -> Self {
        let raw = unsafe { appine_mmu_new() };
        Mmu {
            raw: NonNull::new(raw).expect("appine_mmu_new: out of memory"),
            watched: RefCell::default(),
        }
    }

    /// Observes a readable page without pinning its backing. The weak token expires when
    /// the entry is removed, moved or overwritten. Check read permission again on use.
    pub fn watch_readable_page(&self, addr: u64) -> Option<PageWatch> {
        self.translate(addr, prot::READ)?;
        let page = addr & !(PAGE_SIZE - 1);
        Some(self.watched.borrow_mut().watch(page))
    }

    /// Expires watches in a page-aligned guest range whose backing is discarded in place.
    pub fn invalidate_page_watches(&self, pages: Range<u64>) {
        self.watched.borrow_mut().invalidate(pages);
    }

    /// Maps guest `[gva, gva + len)` to host `[host, host + len)`, replacing existing mappings.
    ///
    /// # Safety
    ///
    /// The `len` bytes at `host` must be readable and writable, and stay valid while the mapping
    /// exists (until unmap, until it is replaced, or until the `Mmu` is destroyed).
    pub unsafe fn map(
        &mut self,
        gva: u64,
        host: NonNull<u8>,
        len: u64,
        prot: u32,
    ) -> Result<(), MapError> {
        unsafe { self.map_shared(gva, host, len, prot) }
    }

    /// Demotes superpages partially covered by the page-aligned range `[gva, gva + len)`.
    /// Translations, permissions and page watches survive even if allocation fails. After
    /// success, unmapping this range needs no allocation unless a boundary is promoted again.
    pub fn prepare_unmap(&mut self, gva: u64, len: u64) -> Result<(), MapError> {
        map_result(unsafe { appine_mmu_prepare_unmap(self.raw.as_ptr(), gva, len) })
    }

    /// Unmaps `[gva, gva + len)`. On error all translations and page watches survive.
    pub fn unmap(&mut self, gva: u64, len: u64) -> Result<(), MapError> {
        map_result(unsafe { appine_mmu_unmap(self.raw.as_ptr(), gva, len) })?;
        self.watched.get_mut().invalidate(gva..gva + len);
        Ok(())
    }

    /// Unmaps `[gva, gva + len)` without allocating page tables. Any partially covered 2 MiB
    /// superpage is cleared whole instead of demoted. Returns the guest range actually unmapped
    /// (widened to 2 MiB boundaries only where a superpage was cleared whole) and expires page
    /// watches across that range.
    pub fn unmap_noalloc(&mut self, gva: u64, len: u64) -> Result<Range<u64>, MapError> {
        let mut start = gva;
        let mut end = gva;
        map_result(unsafe {
            appine_mmu_unmap_noalloc(self.raw.as_ptr(), gva, len, &mut start, &mut end)
        })?;
        self.watched.get_mut().invalidate(start..end);
        Ok(start..end)
    }

    /// Changes the permissions of existing entries, possibly to 0 (the host page is kept but
    /// cannot be accessed); pages without entries are unchanged.
    pub fn protect(&mut self, gva: u64, len: u64, prot: u32) -> Result<(), MapError> {
        map_result(unsafe { appine_mmu_protect(self.raw.as_ptr(), gva, len, prot) })
    }

    /// Moves the existing entries in `[from, from + len)` unchanged to the same positions starting
    /// at `to`, clearing the originals; the two ranges must not overlap.
    pub fn move_entries(&mut self, from: u64, to: u64, len: u64) -> Result<(), MapError> {
        let rc = unsafe { appine_mmu_move(self.raw.as_ptr(), from, to, len) };
        self.watched.get_mut().finish_edit(rc, &[from, to], len)
    }

    /// Same as [`Mmu::map_shared`], but pages with existing entries (including ones with
    /// permission 0) stay unchanged: on-demand filling fills pages that have no entry yet and
    /// leaves the ones copy-on-write has changed alone.
    ///
    /// # Safety
    ///
    /// Same as [`Mmu::map`].
    pub unsafe fn fill_shared(
        &self,
        gva: u64,
        host: NonNull<u8>,
        len: u64,
        prot: u32,
    ) -> Result<(), MapError> {
        map_result(unsafe {
            appine_mmu_fill(self.raw.as_ptr(), gva, host.as_ptr().cast(), len, prot)
        })
    }

    /// The first page in `[gva, end)` with an entry (including ones with permission 0); `end` if
    /// there is none. Spans without tables are skipped whole, so it is fast even when only a few
    /// pages of a multi-TB mapping were touched.
    pub fn next_present(&self, gva: u64, end: u64) -> u64 {
        unsafe { appine_mmu_next_present(self.raw.as_ptr(), gva, end) }
    }

    /// Same as [`Mmu::map`], but needs only `&self`: during copy-on-write the kernel layer modifies
    /// another address space's page table through a shared borrow. `Mmu` cannot be shared across
    /// threads, so modifications are still serial; other threads may still walk it at the same
    /// time.
    ///
    /// # Safety
    ///
    /// Same as [`Mmu::map`].
    pub unsafe fn map_shared(
        &self,
        gva: u64,
        host: NonNull<u8>,
        len: u64,
        prot: u32,
    ) -> Result<(), MapError> {
        let rc = unsafe { appine_mmu_map(self.raw.as_ptr(), gva, host.as_ptr().cast(), len, prot) };
        self.watched.borrow_mut().finish_edit(rc, &[gva], len)
    }

    /// Same as [`Mmu::protect`], but needs only `&self` (see [`Mmu::map_shared`]).
    pub fn protect_shared(&self, gva: u64, len: u64, prot: u32) -> Result<(), MapError> {
        map_result(unsafe { appine_mmu_protect(self.raw.as_ptr(), gva, len, prot) })
    }

    /// Looks up the host pointer for a guest address; every permission in `required_prot` must be
    /// present, and passing 0 only requires an accessible entry (ones with permission 0 do not
    /// count).
    pub fn translate(&self, gva: u64, required_prot: u32) -> Option<NonNull<u8>> {
        NonNull::new(unsafe { appine_mmu_translate(self.raw.as_ptr(), gva, required_prot) }.cast())
    }

    /// Total bytes of allocated soft-MMU page tables (root, intermediate, active and retired L3
    /// tables; grows monotonically until the `Mmu` is dropped).
    pub fn table_bytes(&self) -> u64 {
        unsafe { appine_mmu_table_bytes(self.raw.as_ptr()) }
    }

    /// Allocated soft-MMU page tables in 4 KiB pages.
    pub fn table_pages(&self) -> u64 {
        self.table_bytes() / PAGE_SIZE
    }
}

impl Default for Mmu {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Mmu {
    fn drop(&mut self) {
        unsafe { appine_mmu_free(self.raw.as_ptr()) }
    }
}

fn map_result(rc: c_int) -> Result<(), MapError> {
    match rc {
        0 => Ok(()),
        -2 => Err(MapError::OutOfMemory),
        _ => Err(MapError::InvalidArgument),
    }
}

// ---- CPU state and exits ----

/// Memory access type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Data read.
    Read,
    /// Data write.
    Write,
    /// Instruction fetch.
    Exec,
}

/// Kind of memory access failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// Unmapped or wrong permissions; corresponds to SIGSEGV.
    Page,
    /// The PC, or a data access that requires alignment (exclusive access, atomics), is
    /// misaligned; corresponds to SIGBUS.
    Alignment,
    /// SP misaligned on an SP-based memory access (`addr` is SP); corresponds to SIGBUS.
    StackAlignment,
    /// The access hit a hardware watchpoint (`addr` is the start of the access); corresponds to
    /// SIGTRAP; the instruction has not executed.
    Watchpoint,
    /// The pc hit a hardware breakpoint (`addr` is the pc); corresponds to SIGTRAP.
    HwBreakpoint,
}

/// Exit reasons returned by [`Cpu::run`]: events that need the kernel layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// `svc #imm`; pc already points at the next instruction.
    Svc {
        /// The svc immediate; Linux only uses 0.
        imm: u16,
    },
    /// An undefined instruction, or one outside the whitelist; pc points at the instruction.
    Undefined {
        /// Instruction encoding.
        insn: u32,
    },
    /// `brk #imm`; pc points at the instruction.
    Breakpoint {
        /// The brk immediate.
        imm: u16,
    },
    /// Memory access failure. The local exclusive monitor is clear and pc points at the
    /// faulting instruction.
    Fault {
        /// The faulting guest address (TBI tag removed).
        addr: u64,
        /// Memory access type.
        access: Access,
        /// Failure kind.
        kind: FaultKind,
    },
    /// Interrupted by a kick from another thread.
    Kick,
    /// `ic ivau`: the guest modified the code at `addr`; pc already points at the next
    /// instruction. Every [`Dbt`] sharing this address space must invalidate its translations
    /// there.
    InvalidateCode {
        /// The instruction's address operand (TBI tag removed).
        addr: u64,
    },
    /// A bug in the engine itself made the host receive a fault signal (only after
    /// [`install_fault_guard`]): guest state cannot be trusted and this guest process should be
    /// ended. The [`Dbt`] that was in use is already poisoned and is released directly when
    /// dropped.
    HostFault {
        /// The signal the host received: SIGSEGV, SIGBUS or SIGILL.
        signal: i32,
        /// The host's `si_code`.
        code: i32,
        /// The host's `si_addr`.
        addr: u64,
        /// The faulting host instruction.
        pc: u64,
    },
}

/// A guest hardware thread.
///
/// `Cpu` holds a raw pointer to the [`Mmu`] it is bound to, and the caller must ensure that the
/// `Mmu` outlives the `Cpu`; after changing the `Mmu`'s mappings, [`Cpu::tlb_flush`] must be
/// called.
pub struct Cpu {
    /// Allocated (mmap) by `appine_cpu_new`, released on `Drop`.
    state: NonNull<CpuState>,
}

// SAFETY: only one thread runs a Cpu at a time (`&mut self`), but it can be handed over between
// threads; the caller keeps the Mmu it points to alive, and the page table itself allows
// concurrent walks
unsafe impl Send for Cpu {}

impl Cpu {
    /// Creates a CPU with all registers 0, bound to `mmu`.
    ///
    /// # Safety
    ///
    /// `mmu` must outlive the returned `Cpu`.
    pub unsafe fn new(mmu: &Mmu) -> Self {
        let state =
            NonNull::new(unsafe { appine_cpu_new(mmu.raw.as_ptr()) }).unwrap_or_else(|| {
                std::alloc::handle_alloc_error(std::alloc::Layout::new::<CpuState>())
            });
        Cpu { state }
    }

    /// A handle for interrupting this Cpu.
    pub fn kicker(&self) -> Kicker {
        Kicker(self.state)
    }

    /// Executes from the current pc until the kernel layer is needed.
    pub fn run(&mut self) -> Exit {
        let rc = unsafe { appine_cpu_run(self.state.as_ptr()) };
        self.decode_exit(rc)
            .expect("appine_cpu_run returned EXIT_NONE")
    }

    /// Executes the given instruction at the current pc (without fetching). Returns `None` when
    /// it completes normally.
    pub fn exec_insn(&mut self, insn: u32) -> Option<Exit> {
        let rc = unsafe { appine_cpu_exec_insn(self.state.as_ptr(), insn) };
        self.decode_exit(rc)
    }

    /// Executes the instruction at pc under the interpreter (ptrace single-step), ignoring kicks.
    /// Returns `None` when it completes normally.
    pub fn step(&mut self) -> Option<Exit> {
        let rc = unsafe { appine_cpu_step(self.state.as_ptr()) };
        self.decode_exit(rc)
    }

    pub(crate) fn decode_exit(&self, rc: c_int) -> Option<Exit> {
        let s = self.state();
        Some(match rc {
            0 => return None,
            1 => Exit::Svc {
                imm: s.exit_info as u16,
            },
            2 => Exit::Undefined { insn: s.exit_info },
            3 => Exit::Breakpoint {
                imm: s.exit_info as u16,
            },
            4 => Exit::Fault {
                addr: s.fault_addr,
                access: match s.fault_access {
                    1 => Access::Read,
                    2 => Access::Write,
                    _ => Access::Exec,
                },
                kind: match s.fault_kind {
                    2 => FaultKind::Alignment,
                    3 => FaultKind::StackAlignment,
                    4 => FaultKind::Watchpoint,
                    5 => FaultKind::HwBreakpoint,
                    _ => FaultKind::Page,
                },
            },
            5 => Exit::Kick,
            6 => Exit::InvalidateCode { addr: s.fault_addr },
            7 => {
                let mut f = RawHostFault::default();
                unsafe { appine_host_fault_last(&mut f) };
                Exit::HostFault {
                    signal: f.signo,
                    code: f.code,
                    addr: f.addr,
                    pc: f.pc,
                }
            }
            _ => panic!("unknown appine_exit {rc}"),
        })
    }

    /// Looks up the host pointer for a guest address through the bound page table
    /// ([`Mmu::translate`]); returns None when no page table is bound. The page table may be
    /// walked while another thread modifies it; the caller guarantees how long the memory the
    /// pointer refers to stays valid.
    pub fn translate(&self, gva: u64, required_prot: u32) -> Option<NonNull<u8>> {
        let mmu = self.state().mmu;
        if mmu.is_null() {
            return None;
        }
        // SAFETY: the bound mmu outlives the Cpu (Cpu::new, Cpu::reset)
        NonNull::new(unsafe { appine_mmu_translate(mmu, gva, required_prot) }.cast())
    }

    /// Invalidates the whole software TLB.
    pub fn tlb_flush(&mut self) {
        unsafe { appine_cpu_tlb_flush(self.state.as_ptr()) }
    }

    /// Clears all state and rebinds to `mmu` (used by execve); the [`Kicker`] stays valid.
    ///
    /// # Safety
    ///
    /// `mmu` must outlive this `Cpu`.
    pub unsafe fn reset(&mut self, mmu: &Mmu) {
        unsafe { appine_cpu_init(self.state.as_ptr(), mmu.raw.as_ptr()) }
    }

    /// Guest registers.
    pub fn state(&self) -> &CpuState {
        // SAFETY: state is valid while the Cpu is alive, and &self enforces the borrow rules
        unsafe { self.state.as_ref() }
    }

    /// Mutable guest registers.
    pub fn state_mut(&mut self) -> &mut CpuState {
        // SAFETY: as above; &mut self guarantees exclusive access
        unsafe { self.state.as_mut() }
    }
}

impl Drop for Cpu {
    fn drop(&mut self) {
        unsafe { appine_cpu_free(self.state.as_ptr()) }
    }
}

/// A handle for interrupting a [`Cpu`] from other threads ([`Cpu::kicker`]).
#[derive(Clone, Copy)]
pub struct Kicker(NonNull<CpuState>);

// SAFETY: kick only does an atomic write to the CpuState's pending field
unsafe impl Send for Kicker {}
unsafe impl Sync for Kicker {}

impl Kicker {
    /// Makes the corresponding Cpu return [`Exit::Kick`] at the next instruction boundary (the
    /// next block entry in Tier 1); if it is not running now, its next run returns immediately.
    ///
    /// # Safety
    ///
    /// The Cpu that created this handle must still be alive.
    pub unsafe fn kick(&self) {
        unsafe { appine_cpu_kick(self.0.as_ptr()) }
    }
}

// ---- Tier 1 ----

/// Tier 1 translation and run statistics (the engine/dbt and engine/dbt-cache maps).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DbtStats {
    /// Blocks translated.
    pub blocks: u64,
    /// Guest instructions translated.
    pub insns: u64,
    /// Instructions copied verbatim.
    pub insns_copied: u64,
    /// Instructions rewritten before execution because they involve a stolen register or SP.
    pub insns_remapped: u64,
    /// Memory access instructions rewritten into the inline TLB fast path.
    pub insns_memory: u64,
    /// Instructions handed to Tier 0 (static count).
    pub insns_fallback: u64,
    /// Exits to the dispatcher for block linking (once per link point).
    pub exits_chain: u64,
    /// Indirect branches that missed the jump cache.
    pub exits_lookup: u64,
    /// Times one instruction was handed to Tier 0 (TLB refill failure, misaligned SP, unsupported
    /// instruction, and so on).
    pub exits_interp: u64,
    /// Exits for syscalls.
    pub exits_svc: u64,
    /// Exits for kicks.
    pub exits_kick: u64,
    /// Times the code cache was flushed.
    pub flushes: u64,
    /// Blocks invalidated by [`Dbt::invalidate`].
    pub invalidated: u64,
    /// Blocks among `blocks` obtained by copying a translation template directly (the same code
    /// translated by another instance).
    pub blocks_shared: u64,
    /// Accesses among `insns_memory` that share one TLB check with an earlier access in the same
    /// block based on the same register.
    pub insns_grouped: u64,
    /// Times a shared check failed and the block was invalidated and retranslated without
    /// grouping.
    pub ungrouped: u64,
    /// Blocks compiled with a strip-mined in-page fast loop.
    pub fast_loops: u64,
    /// Hot multi-block traces compiled.
    pub traces: u64,
}

/// Which host registers Tier 1's translated code takes for itself (the guest registers with the
/// same numbers are kept in [`CpuState`] instead, and instructions referring to them need an
/// extra load or store). Only affects speed.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DbtRegs {
    /// x16, x17, x26–x28: rarely used in compiler-generated code.
    #[default]
    Default,
    /// x21–x25: Go programs use x16 and x26–x28 heavily (stack checks, closure context, the
    /// assembler's temporary register, the current goroutine) and these hardly at all.
    Go,
}

/// A known libc memory primitive entry PC registered with [`DbtSpace::set_memops`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbtMemop {
    pub pc: u64,
    pub kind: u32,
    pub reserved: u32,
}

pub const MEMOP_MEMCPY: u32 = 1;
pub const MEMOP_MEMSET: u32 = 2;
pub const MEMOP_MEMMOVE: u32 = 3;
pub const MEMOP_MEMCMP: u32 = 4;
pub const MEMOP_MEMCHR: u32 = 5;
pub const MEMOP_STRNCMP: u32 = 6;
pub const MEMOP_STRLEN: u32 = 7;
pub const MEMOP_STRCMP: u32 = 8;

/// A mapping that translations come from ([`DbtSpace::set_sources`]): a guest address range, and
/// an identity (the file and its version) from which identical content can be concluded.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DbtSource {
    pub start: u64,
    pub len: u64,
    pub id: [u64; 5],
}

struct EngineBuf {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: EngineBuf owns an immutable heap allocation freed via appine_dbt_buf_free.
unsafe impl Send for EngineBuf {}
unsafe impl Sync for EngineBuf {}

impl Drop for EngineBuf {
    fn drop(&mut self) {
        unsafe { appine_dbt_buf_free(self.ptr.as_ptr(), self.len) };
    }
}

struct MappedBuf {
    ptr: NonNull<u8>,
    len: usize,
    map_len: usize,
}

// SAFETY: MappedBuf owns an immutable read-only MAP_PRIVATE file mapping.
unsafe impl Send for MappedBuf {}
unsafe impl Sync for MappedBuf {}

impl Drop for MappedBuf {
    fn drop(&mut self) {
        unsafe { appine_dbt_munmap_ro(self.ptr.as_ptr().cast(), self.map_len) };
    }
}

enum CacheImageBacking {
    Owned(Vec<u8>),
    Engine(EngineBuf),
    Mapped(MappedBuf),
}

/// An engine-produced cache image. Import validates format, compatibility and integrity.
pub struct DbtCacheImage(CacheImageBacking);

/// Outcome of [`import_dbt_mapped_templates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappedTemplateImport {
    /// Image validated and published zero-copy into the global mapped template store.
    Loaded { entries: usize, generation: u64 },
    /// The global template generation changed during validation (e.g. concurrent OOM trim),
    /// so publication was skipped cleanly without marking the image invalid.
    StaleGeneration,
}

/// Error returned by [`import_dbt_mapped_templates`].
pub enum MappedTemplateError {
    /// Format, checksum, or record validation failed; returns the original image for rejection
    /// digest computation.
    Invalid(DbtCacheImage),
    /// Failed to allocate the open-addressed index table.
    OutOfMemory,
}

/// A [`DbtCacheImage`] whose format, build/runtime fingerprint, source header, XXH64 checksum,
/// and records have been validated for `(source, regs)`. Because the image bytes are immutable,
/// [`DbtSpace::prewarm_validated_source`] can install it without re-running byte validation.
pub struct ValidatedDbtCacheImage {
    image: DbtCacheImage,
    source: DbtSource,
    regs: DbtRegs,
}

impl ValidatedDbtCacheImage {
    pub fn as_image(&self) -> &DbtCacheImage {
        &self.image
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.image.as_bytes()
    }

    pub fn source(&self) -> &DbtSource {
        &self.source
    }

    pub fn regs(&self) -> DbtRegs {
        self.regs
    }

    pub fn into_inner(self) -> DbtCacheImage {
        self.image
    }
}

impl DbtCacheImage {
    /// Wraps bytes read from the host's private executable cache.
    ///
    /// # Safety
    /// The producer must be trusted to supply engine-generated host instructions. The cache
    /// checksum detects accidental damage but cannot authenticate the producer.
    pub unsafe fn from_trusted_storage(bytes: Vec<u8>) -> Self {
        Self(CacheImageBacking::Owned(bytes))
    }

    /// Maps an immutable cache image read-only (`PROT_READ`, `MAP_PRIVATE`) from an open file
    /// descriptor in trusted host storage.
    ///
    /// # Safety
    /// Same trust requirement as [`Self::from_trusted_storage`]. Additionally, the underlying
    /// inode must remain immutable and at least `len` bytes long while the returned image (or any
    /// mapped template import taking ownership of it) stays live.
    #[cfg(unix)]
    pub unsafe fn from_trusted_file(fd: std::os::fd::RawFd, len: usize) -> std::io::Result<Self> {
        if len == 0 {
            return Ok(Self(CacheImageBacking::Owned(Vec::new())));
        }
        let mut ptr = std::ptr::null_mut();
        let mut map_len = 0;
        let err = unsafe { appine_dbt_mmap_ro(fd, len, &mut ptr, &mut map_len) };
        if err != 0 {
            return Err(std::io::Error::from_raw_os_error(err));
        }
        let Some(ptr) = NonNull::new(ptr) else {
            return Err(std::io::ErrorKind::OutOfMemory.into());
        };
        Ok(Self(CacheImageBacking::Mapped(MappedBuf {
            ptr,
            len,
            map_len,
        })))
    }

    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            CacheImageBacking::Owned(v) => v,
            // SAFETY: EngineBuf and MappedBuf own `len` readable initialized bytes.
            CacheImageBacking::Engine(b) => unsafe {
                std::slice::from_raw_parts(b.ptr.as_ptr(), b.len)
            },
            CacheImageBacking::Mapped(m) => unsafe {
                std::slice::from_raw_parts(m.ptr.as_ptr(), m.len)
            },
        }
    }

    /// Number of block entries recorded in the image header, or `0` if malformed.
    pub fn entry_count(&self) -> usize {
        let buf = self.as_bytes();
        // SAFETY: `buf` is a live byte slice of length `buf.len()`.
        unsafe { appine_dbt_image_entries(buf.as_ptr(), buf.len()) }
    }

    /// Validates format, fingerprint, source header, XXH64 checksum, and all records for
    /// `(source, regs)`. Pure-byte validation; safe to call off the kernel BKL.
    pub fn validate(
        self,
        source: DbtSource,
        regs: DbtRegs,
    ) -> Result<ValidatedDbtCacheImage, Self> {
        let buf = self.as_bytes();
        let rc = unsafe { appine_dbt_validate_image(buf.as_ptr(), buf.len(), &source, regs) };
        if rc == 0 {
            Ok(ValidatedDbtCacheImage {
                image: self,
                source,
                regs,
            })
        } else {
            Err(self)
        }
    }

    /// Validates and merges two images for the same source and register set.
    /// Entries from `self` win on duplicate PCs. The merge requires no template arena.
    pub fn merge(&self, other: &Self, source: &DbtSource, regs: DbtRegs) -> Option<Self> {
        let a = self.as_bytes();
        let b = other.as_bytes();
        let mut out = std::ptr::null_mut();
        let mut len = 0;
        unsafe {
            let rc = appine_dbt_merge_images(
                a.as_ptr(),
                a.len(),
                b.as_ptr(),
                b.len(),
                source,
                regs,
                &mut out,
                &mut len,
            );
            Self::from_engine_output(rc, out, len)
        }
    }

    /// # Safety
    /// A successful non-null output must contain `len` initialized bytes and be
    /// releasable with `appine_dbt_buf_free`.
    unsafe fn from_engine_output(rc: c_int, out: *mut u8, len: usize) -> Option<Self> {
        if rc != 0 {
            return None;
        }
        let ptr = NonNull::new(out)?;
        Some(Self(CacheImageBacking::Engine(EngineBuf { ptr, len })))
    }
}

pub fn dbt_cache_fingerprint(regs: DbtRegs) -> [u64; 4] {
    let mut fp = [0; 4];
    unsafe { appine_dbt_cache_fingerprint(regs, fp.as_mut_ptr()) };
    fp
}

/// Imports validated clean templates into the process-global arena.
#[allow(clippy::result_unit_err)]
pub fn import_dbt_templates(
    image: &DbtCacheImage,
    source: &DbtSource,
    regs: DbtRegs,
) -> Result<usize, ()> {
    let mut loaded = 0;
    let buf = image.as_bytes();
    let rc =
        unsafe { appine_dbt_import_templates(buf.as_ptr(), buf.len(), source, regs, &mut loaded) };
    (rc == 0).then_some(loaded).ok_or(())
}

/// Validates and publishes a read-only file-mapped cache image zero-copy into the process-global
/// mapped template store (falling back to [`import_dbt_templates`] for non-mapped images).
///
/// When `expected_gen` is `Some(gen)`, publication is skipped cleanly with
/// [`MappedTemplateImport::StaleGeneration`] if [`dbt_template_generation`] changed while
/// validating (for example due to an OOM trim).
pub fn import_dbt_mapped_templates(
    image: DbtCacheImage,
    source: &DbtSource,
    regs: DbtRegs,
    expected_gen: Option<u64>,
) -> Result<MappedTemplateImport, MappedTemplateError> {
    match image.0 {
        CacheImageBacking::Mapped(m) => {
            let mut loaded = 0usize;
            let mut out_gen = 0u64;
            let expected = expected_gen.unwrap_or(u64::MAX);
            let rc = unsafe {
                appine_dbt_import_mapped_templates(
                    m.ptr.as_ptr(),
                    m.len,
                    m.map_len,
                    true,
                    source,
                    regs,
                    expected,
                    &mut loaded,
                    &mut out_gen,
                )
            };
            match rc {
                0 => {
                    if loaded > 0 {
                        // Engine took ownership of `(m.ptr, m.map_len)` and will munmap it on
                        // replacement, fault clear, or trim.
                        std::mem::forget(m);
                    }
                    Ok(MappedTemplateImport::Loaded {
                        entries: loaded,
                        generation: out_gen,
                    })
                }
                1 => Ok(MappedTemplateImport::StaleGeneration),
                -2 => Err(MappedTemplateError::OutOfMemory),
                _ => Err(MappedTemplateError::Invalid(DbtCacheImage(
                    CacheImageBacking::Mapped(m),
                ))),
            }
        }
        other => {
            let image = DbtCacheImage(other);
            if let Some(exp) = expected_gen
                && dbt_template_generation() != exp
            {
                return Ok(MappedTemplateImport::StaleGeneration);
            }
            match import_dbt_templates(&image, source, regs) {
                Ok(entries) => Ok(MappedTemplateImport::Loaded {
                    entries,
                    generation: dbt_template_generation(),
                }),
                Err(()) => Err(MappedTemplateError::Invalid(image)),
            }
        }
    }
}

/// Result of shrinking a shared translation space's registered ranges ([`DbtSpace::unshare`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnshareResult {
    /// New ranges were published and every tag-0 block and trace outside them was retired.
    Ok,
    /// New ranges were published, but retirement ran out of stub space and requested a full flush.
    FlushPending,
    /// Host allocation failed; the previous shared ranges remain active unchanged.
    OutOfMemory,
}

/// The Tier 1 translations of one address space (code cache, translation table), shared by all
/// threads in that address space: each thread gets its own [`Dbt`] through [`Dbt::attach`]. Once
/// the last [`Dbt`] and the references here are gone, it goes back to the pool; when there are
/// not many translations they are kept, and checked block by block before the next user runs.
pub struct DbtSpace {
    raw: NonNull<RawDbt>,
    key: u64,
    regs: DbtRegs,
}

// SAFETY: the C side protects the shared parts with its own lock (dbt.c's struct appine_dbt)
unsafe impl Send for DbtSpace {}
unsafe impl Sync for DbtSpace {}

impl DbtSpace {
    pub fn block_count(&self) -> usize {
        unsafe { appine_dbt_block_count(self.raw.as_ptr()) }
    }

    /// O(1) equivalent of `self.block_count() > 0` without scanning capacity-flushed shadows.
    pub fn has_blocks(&self) -> bool {
        unsafe { appine_dbt_has_blocks(self.raw.as_ptr()) }
    }

    /// Counts live shared blocks contained in a single source, without reading the template arena.
    pub fn source_block_count(&self, source: &DbtSource) -> usize {
        unsafe { appine_dbt_source_block_count(self.raw.as_ptr(), source) }
    }

    /// Counts live shared blocks contained in each source in a single pass over the block table.
    pub fn source_block_counts(&self, sources: &[DbtSource]) -> Vec<usize> {
        let mut counts = vec![0; sources.len()];
        if !sources.is_empty() {
            unsafe {
                appine_dbt_source_block_counts(
                    self.raw.as_ptr(),
                    sources.as_ptr(),
                    counts.as_mut_ptr(),
                    sources.len(),
                );
            }
        }
        counts
    }

    /// Counts live shared blocks (including blocks preserved across pure capacity flushes)
    /// contained in each source in a single pass, returning `(total_counts, new_counts)` where
    /// `new_counts` excludes blocks materialized from disk-imported templates or prewarming.
    pub fn source_persist_counts(&self, sources: &[DbtSource]) -> (Vec<usize>, Vec<usize>) {
        let mut total = vec![0; sources.len()];
        let mut new = vec![0; sources.len()];
        if !sources.is_empty() {
            unsafe {
                appine_dbt_source_persist_counts(
                    self.raw.as_ptr(),
                    sources.as_ptr(),
                    total.as_mut_ptr(),
                    new.as_mut_ptr(),
                    sources.len(),
                );
            }
        }
        (total, new)
    }

    /// Reports whether any live or parked shared block lies inside a single source.
    pub fn has_source_blocks(&self, source: &DbtSource) -> bool {
        unsafe { appine_dbt_source_has_blocks(self.raw.as_ptr(), source) }
    }

    /// Marks live and capacity-flushed tag-0 blocks in `source` whose exact `(pc, guest words)`
    /// are present in the currently mapped `.dbt` template image as `from_disk = 1`.
    pub fn mark_source_from_disk(&self, source: &DbtSource) -> usize {
        unsafe { appine_dbt_mark_source_from_disk(self.raw.as_ptr(), source) }
    }

    /// Exports clean templates for live blocks and carries forward previously persisted entries.
    pub fn export_source(
        &self,
        source: &DbtSource,
        base: Option<&DbtCacheImage>,
        min_blocks: usize,
        min_host_bytes: usize,
    ) -> Option<DbtCacheImage> {
        let base = base.map_or(&[][..], DbtCacheImage::as_bytes);
        let mut out = std::ptr::null_mut();
        let mut len = 0;
        unsafe {
            let rc = appine_dbt_export_source(
                self.raw.as_ptr(),
                source,
                base.as_ptr(),
                base.len(),
                min_blocks,
                min_host_bytes,
                &mut out,
                &mut len,
            );
            DbtCacheImage::from_engine_output(rc, out, len)
        }
    }

    /// Exports clean templates only for newly translated blocks (excluding blocks materialized
    /// from disk-imported templates or prewarming), for merging into an existing on-disk base.
    pub fn export_new_source(
        &self,
        source: &DbtSource,
        min_blocks: usize,
        min_host_bytes: usize,
    ) -> Option<DbtCacheImage> {
        let mut out = std::ptr::null_mut();
        let mut len = 0;
        unsafe {
            let rc = appine_dbt_export_new_source(
                self.raw.as_ptr(),
                source,
                min_blocks,
                min_host_bytes,
                &mut out,
                &mut len,
            );
            DbtCacheImage::from_engine_output(rc, out, len)
        }
    }

    /// Raw engine handle for engine-internal test hooks.
    #[doc(hidden)]
    pub fn as_raw_ptr(&self) -> *mut c_void {
        self.raw.as_ptr().cast()
    }

    /// Verifies the saved guest words and installs matching blocks in one batch.
    #[allow(clippy::result_unit_err)]
    pub fn prewarm_source(
        &self,
        mmu: &Mmu,
        source: &DbtSource,
        image: &DbtCacheImage,
    ) -> Result<usize, ()> {
        let mut installed = 0;
        let buf = image.as_bytes();
        let rc = unsafe {
            appine_dbt_prewarm_source(
                self.raw.as_ptr(),
                mmu.raw.as_ptr(),
                buf.as_ptr(),
                buf.len(),
                source,
                &mut installed,
            )
        };
        (rc == 0).then_some(installed).ok_or(())
    }

    /// Verifies the saved guest words and installs matching blocks in one batch for an image that
    /// already passed [`DbtCacheImage::validate`], skipping redundant XXH64 checksumming and
    /// per-record format validation.
    #[allow(clippy::result_unit_err)]
    pub fn prewarm_validated_source(
        &self,
        mmu: &Mmu,
        image: &ValidatedDbtCacheImage,
    ) -> Result<usize, ()> {
        if self.regs != image.regs {
            return Err(());
        }
        let mut installed = 0;
        let buf = image.as_bytes();
        let rc = unsafe {
            appine_dbt_prewarm_validated(
                self.raw.as_ptr(),
                mmu.raw.as_ptr(),
                buf.as_ptr(),
                buf.len(),
                &image.source,
                &mut installed,
            )
        };
        (rc == 0).then_some(installed).ok_or(())
    }

    /// The most ranges [`DbtSpace::set_sources`] records.
    pub const SOURCES: usize = 256;
    /// The most ranges [`DbtSpace::set_ro_sources`] and [`DbtSpace::set_immutable_sources`] record.
    pub const RO_SOURCES: usize = 512;
    /// `DbtSource::id[2]` marker bit for a content-hashed relocated read-only (`GNU_RELRO`)
    /// segment in [`DbtSpace::set_ro_sources`]. Unmodified file-backed segments have page-aligned
    /// offsets (`id[2] & 1 == 0`).
    pub const RO_RELRO_FLAG: u64 = 1;

    /// Creates an instance (or takes one from the pool); returns `None` when the host is not
    /// aarch64 Linux. `key` distinguishes programs (0 means no distinction): when the pool holds
    /// translations left with the same key and the same `regs`, those are taken back first, and
    /// the instance is also recorded under it when it goes back to the pool.
    pub fn new(key: u64, regs: DbtRegs) -> Option<Arc<Self>> {
        NonNull::new(unsafe { appine_dbt_new(key, regs) })
            .map(|raw| Arc::new(DbtSpace { raw, key, regs }))
    }

    /// Creates a Direct-Arena-enabled instance (or takes a matching one from the pool) whose Tier 1
    /// loads/stores lower directly against `[arena_base, arena_base + 32 GiB)`. Passing `0` is
    /// identical to [`Self::new`] (soft-MMU).
    ///
    /// # Safety
    ///
    /// When `arena_base != 0`, the caller must reserve 64 KiB `PROT_NONE` guard bands at
    /// `[arena_base - 64 KiB, arena_base)` and `[arena_base + 32 GiB, arena_base + 32 GiB + 64 KiB)`
    /// and keep the entire `[arena_base - 64 KiB, arena_base + 32 GiB + 64 KiB)` virtual address
    /// span reserved for the lifetime of Tier 1 execution against this `DbtSpace`.
    pub unsafe fn new_with_arena(key: u64, regs: DbtRegs, arena_base: u64) -> Option<Arc<Self>> {
        NonNull::new(unsafe { appine_dbt_new_arena(key, regs, arena_base) })
            .map(|raw| Arc::new(DbtSpace { raw, key, regs }))
    }

    /// Returns the Direct Arena `H_BASE` configured for this space (`0` for soft-MMU).
    pub fn arena_base(&self) -> u64 {
        unsafe { appine_dbt_arena_base(self.raw.as_ptr()) }
    }

    /// Before translations taken from the pool first run in a new address space: blocks in
    /// mappings of the new address space that are exactly the same as the recorded ones
    /// ([`Self::set_sources`]) need not be checked block by block.
    pub fn trust(&self, sources: &[DbtSource]) {
        unsafe { appine_dbt_trust(self.raw.as_ptr(), sources.as_ptr(), sources.len()) }
    }

    /// Allocates a tag for one address space sharing this instance (not repeated until the
    /// instance goes back to the pool); returns `None` when they run out (60-some thousand).
    pub fn new_tag(&self) -> Option<u16> {
        match unsafe { appine_dbt_new_tag(self.raw.as_ptr()) } {
            0 => None,
            tag => Some(tag as u16),
        }
    }

    /// Retires blocks whose guest pc is not in these mappings (parked ones included), except
    /// those valid only for one address space (tagged, see [`DbtSpace::share`]): before several
    /// address spaces share it, drops the translations valid only for the original address
    /// space. Other threads may be running.
    pub fn retire_outside(&self, sources: &[DbtSource]) {
        unsafe { appine_dbt_retire_outside(self.raw.as_ptr(), sources.as_ptr(), sources.len()) }
    }

    /// When several address spaces share this instance, the trusted file mappings they all map
    /// identically (all of them given every time, only growing): blocks in these mappings are
    /// shared by all address spaces, and blocks elsewhere (JIT-generated code) are only for the
    /// address space that translated them, told apart by the tag given at [`Dbt::attach`].
    pub fn share(&self, sources: &[DbtSource]) {
        unsafe { appine_dbt_share(self.raw.as_ptr(), sources.as_ptr(), sources.len()) }
    }

    /// Replaces the shared mappings (shrinking when a conflicting range is demoted to per-member
    /// private translations) and atomically retires every tag-0 block and trace outside them.
    pub fn unshare(&self, sources: &[DbtSource]) -> UnshareResult {
        match unsafe { appine_dbt_unshare(self.raw.as_ptr(), sources.as_ptr(), sources.len()) } {
            0 => UnshareResult::Ok,
            1 => UnshareResult::FlushPending,
            _ => UnshareResult::OutOfMemory,
        }
    }

    /// The address space is no longer in use (the translations go back to the pool): records the
    /// mappings the translations come from, at most [`Self::SOURCES`] ranges. The caller
    /// guarantees that mappings with the same identity have the same content.
    pub fn set_sources(&self, sources: &[DbtSource]) {
        unsafe { appine_dbt_set_sources(self.raw.as_ptr(), sources.as_ptr(), sources.len()) }
    }

    pub fn set_memops(&self, ops: &[DbtMemop]) {
        unsafe { appine_dbt_set_memops(self.raw.as_ptr(), ops.as_ptr(), ops.len()) }
    }

    /// Replaces the verified immutable read-only file mappings currently live in this space.
    ///
    /// Mapped `.dbt` template images whose [`DbtSource`] matches an entry identically may elide
    /// per-block guest-word `memcmp` while still enforcing soft-MMU execute permissions and
    /// revoking trust on any overlapping `ic ivau` invalidation.
    pub fn set_immutable_sources(&self, sources: &[DbtSource]) {
        unsafe {
            appine_dbt_set_immutable_sources(self.raw.as_ptr(), sources.as_ptr(), sources.len())
        }
    }

    /// Replaces the verified immutable read-only private file mappings eligible for compile-time
    /// `.rodata` constant folding.
    ///
    /// When a previously used range is removed or altered, affected folded blocks are retired in
    /// place (`UnshareResult::Ok`); returns [`UnshareResult::FlushPending`] when a full flush was
    /// required instead (requiring the caller to shoot down running threads).
    pub fn set_ro_sources(&self, sources: &[DbtSource]) -> UnshareResult {
        match unsafe {
            appine_dbt_set_ro_sources(self.raw.as_ptr(), sources.as_ptr(), sources.len())
        } {
            0 => UnshareResult::Ok,
            1 => UnshareResult::FlushPending,
            _ => UnshareResult::OutOfMemory,
        }
    }

    /// Retires all live blocks belonging to private member `tag` without disturbing shared
    /// tag-0 blocks or other members' private blocks.
    pub fn retire_tag(&self, tag: u16) {
        if tag != 0 {
            unsafe { appine_dbt_retire_tag(self.raw.as_ptr(), tag.into()) }
        }
    }

    /// Returns the `(start, end)` guest spans of active `GNU_RELRO` entries registered in this
    /// space's `ro_immutable` table.
    pub fn relro_spans(&self) -> Vec<(u64, u64)> {
        let mut starts = [0u64; Self::RO_SOURCES];
        let mut lens = [0u64; Self::RO_SOURCES];
        let n = unsafe {
            appine_dbt_relro_spans(
                self.raw.as_ptr(),
                starts.as_mut_ptr(),
                lens.as_mut_ptr(),
                Self::RO_SOURCES,
            )
        };
        (0..n)
            .map(|i| (starts[i], starts[i].saturating_add(lens[i])))
            .collect()
    }

    /// Pre-sizes the translation table to hold at least `min_blocks` live blocks without
    /// intermediate doublings (clamped to `TABLE_LIMIT`, no-op if already large enough).
    pub fn reserve_table(&self, min_blocks: usize) {
        unsafe { appine_dbt_reserve_table(self.raw.as_ptr(), min_blocks) }
    }

    /// Background-prewarms startup-tagged blocks from an already-imported mapped `.dbt` template
    /// image matching `source` up to a cumulative per-space ceiling of `max_host_bytes` of host
    /// code since the last flush. Requires `source` to be registered and untainted via
    /// [`Self::set_immutable_sources`].
    #[allow(clippy::result_unit_err)]
    pub fn prewarm_mapped_source(
        &self,
        source: &DbtSource,
        max_host_bytes: usize,
    ) -> Result<usize, ()> {
        let mut installed = 0;
        let rc = unsafe {
            appine_dbt_prewarm_mapped(self.raw.as_ptr(), source, max_host_bytes, &mut installed)
        };
        (rc == 0).then_some(installed).ok_or(())
    }

    /// Requests any in-flight [`Self::prewarm_mapped_source`] call on this space to abort promptly.
    pub fn cancel_bg_prewarm(&self) {
        unsafe { appine_dbt_cancel_bg_prewarm(self.raw.as_ptr()) }
    }

    /// Closes the startup-tagging window on this space so subsequently translated blocks are
    /// persisted as non-startup (Tier 3) until the space is reused from the pool.
    pub fn seal_startup(&self) {
        unsafe { appine_dbt_seal_startup(self.raw.as_ptr()) }
    }
}

impl Drop for DbtSpace {
    fn drop(&mut self) {
        // Every attached Dbt holds an Arc, so by the time we get here they are all detached
        unsafe { appine_dbt_free(self.raw.as_ptr(), self.key) }
    }
}

/// Tier 1: one thread's part of a same-ISA pass-through DBT (jump cache, shadow return stack,
/// statistics), attached to a [`DbtSpace`].
///
/// [`Dbt::run`] handles `ic ivau` in place: it invalidates the page recorded in
/// [`CpuState::ivau_page`] at the next dsb or isb, and the page of an `ic ivau` it hands to Tier 0
/// as soon as Tier 0 runs it. Otherwise translations never invalidate themselves: after
/// [`Exit::InvalidateCode`], after an exit that leaves `ivau_page` set, or after an executable
/// mapping is torn down or changes permissions, [`Dbt::invalidate`] or [`Dbt::flush`] must be
/// called (once, through any one thread attached to the same [`DbtSpace`]). Only aarch64 Linux
/// hosts are supported.
pub struct Dbt {
    raw: NonNull<RawDbtThread>,
    space: Arc<DbtSpace>,
}

// SAFETY: the thread's part is used only by the thread holding this Dbt; the C side locks the
// shared part
unsafe impl Send for Dbt {}

impl Dbt {
    /// Whether Tier 1 is supported by the host (arm64 Linux, including Android).
    pub const fn is_supported() -> bool {
        cfg!(all(
            target_arch = "aarch64",
            any(target_os = "linux", target_os = "android")
        ))
    }

    /// Creates an instance used only by this thread; returns `None` when the host is not aarch64
    /// Linux.
    pub fn new() -> Option<Self> {
        Self::with_regs(DbtRegs::Default)
    }

    /// Same as [`Dbt::new`], with the translated code taking the `regs` set of registers.
    pub fn with_regs(regs: DbtRegs) -> Option<Self> {
        Self::attach(&DbtSpace::new(0, regs)?, 0)
    }

    /// Attaches to `space`. `tag` is the tag of the thread's address space
    /// ([`DbtSpace::new_tag`]), 0 when the instance is not shared by several address spaces.
    pub fn attach(space: &Arc<DbtSpace>, tag: u16) -> Option<Self> {
        NonNull::new(unsafe { appine_dbt_attach(space.raw.as_ptr(), tag.into()) }).map(|raw| Dbt {
            raw,
            space: space.clone(),
        })
    }

    /// Like [`Dbt::attach`], isolating this thread to private `(pc, tag)` blocks (skipping
    /// shared tag-0 blocks and rodata/RELRO folding) while `tag != 0` is relocating `GNU_RELRO`.
    pub fn attach_private(space: &Arc<DbtSpace>, tag: u16) -> Option<Self> {
        NonNull::new(unsafe { appine_dbt_attach_private(space.raw.as_ptr(), tag.into()) }).map(
            |raw| Dbt {
                raw,
                space: space.clone(),
            },
        )
    }

    /// Same semantics as [`Cpu::run`], but executes in translated code.
    pub fn run(&mut self, cpu: &mut Cpu) -> Exit {
        let rc = unsafe { appine_dbt_run(self.raw.as_ptr(), cpu.state.as_ptr()) };
        cpu.decode_exit(rc)
            .expect("appine_dbt_run returned EXIT_NONE")
    }

    /// Discards all translations: this has to wait until every thread has left translated code,
    /// and is completed by the next [`Dbt::run`].
    pub fn flush(&mut self) {
        unsafe { appine_dbt_flush(self.raw.as_ptr()) }
    }

    /// Invalidates, among the blocks starting in the pages covered by `[start, start + len)`,
    /// those whose guest instruction words differ from the current ones in `cpu`'s address space
    /// (a translation depends only on the pc and the instruction words); when there is no room,
    /// it is the same as [`Dbt::flush`].
    pub fn invalidate(&mut self, cpu: &Cpu, start: u64, len: u64) {
        unsafe { appine_dbt_invalidate(self.raw.as_ptr(), cpu.state.as_ptr(), start, len) }
    }

    /// The attached instance.
    pub fn space(&self) -> &Arc<DbtSpace> {
        &self.space
    }

    /// This thread's statistics: how many times it exited, and the translations and
    /// invalidations it did.
    pub fn stats(&self) -> DbtStats {
        let mut stats = DbtStats::default();
        unsafe { appine_dbt_get_stats(self.raw.as_ptr(), &mut stats) };
        stats
    }
}

impl Drop for Dbt {
    fn drop(&mut self) {
        unsafe { appine_dbt_detach(self.raw.as_ptr()) }
    }
}

/// Releases pooled Tier 1 instances, spare thread workspaces and resident translation-template
/// pages under memory pressure. Live spaces keep their installed translations.
pub fn trim_dbt_pool() {
    unsafe { appine_dbt_trim() }
}

/// Releases only the anonymous translation-template arena and its bucket/tag index via
/// `MADV_DONTNEED`, keeping zero-copy mapped `.dbt` images and [`dbt_template_generation`] intact.
pub fn trim_anon_templates() {
    unsafe { appine_dbt_trim_anon_templates() }
}

/// Returns `(anon_bytes, stores)` for the process-global anonymous template arena: current used
/// bytes in `templates.arena` and the monotonic count of newly published anonymous templates.
pub fn dbt_template_stats() -> (usize, u64) {
    let mut anon_bytes = 0;
    let mut stores = 0;
    unsafe { appine_dbt_template_stats(&mut anon_bytes, &mut stores) };
    (anon_bytes, stores)
}

/// Monotonic generation bumped whenever the global translation template arena is reset.
pub fn dbt_template_generation() -> u64 {
    unsafe { appine_dbt_template_generation() }
}

/// Unmaps the pages of Tier 1's code cache that were written through the writable view (content
/// kept). The code cache is mapped twice for W^X, the host's RSS counts pages per mapping, and
/// pages touched through both views count twice; writing again later only faults them back in.
/// Must be called periodically: the kernel layer's timer thread does it once a second.
pub fn unmap_written_code() {
    unsafe { appine_dbt_unmap_written() }
}

/// How many bytes in total were written through the writable view and not yet unmapped
/// ([`unmap_written_code`]): they count twice in the host's RSS.
pub fn written_code_bytes() -> u64 {
    unsafe { appine_dbt_written_bytes() }
}

// ---- Process-wide ----

/// Installs the host-side fault guard (the engine map, design doc §12 item 5); may be called
/// repeatedly. Afterwards, SIGSEGV, SIGBUS and SIGILL received by the host while [`Cpu::run`] or
/// [`Dbt::run`] runs become [`Exit::HostFault`] and affect only the guest running at the time;
/// other faults first write a one-line report to stderr and are then passed to the original
/// handling (on Android, debuggerd produces a tombstone from it).
pub fn install_fault_guard() {
    unsafe { appine_fault_guard_install() }
}

/// The `AT_HWCAP` advertised to the guest: host support ∩ implemented by Tier 0 ∩ the whitelist
/// (the engine map).
pub fn guest_hwcap() -> u64 {
    unsafe { appine_guest_hwcap() }
}

/// The `AT_HWCAP2` advertised to the guest, by the same rule as [`guest_hwcap`].
pub fn guest_hwcap2() -> u64 {
    unsafe { appine_guest_hwcap2() }
}

/// The synthetic generic ARMv8 `MIDR_EL1` the guest reads (also exposed via `/proc/cpuinfo` and
/// sysfs; never the host's microarchitecture ID).
pub fn guest_midr() -> u64 {
    unsafe { appine_guest_midr() }
}

/// FPCR bits writable by the guest (`AHP`, `DN`, `FZ`, `RMode` and, with FP16, `FZ16`), matching
/// Tier 0's `msr fpcr` mask.
pub fn fpcr_write_mask() -> u64 {
    unsafe { appine_fpcr_write_mask() }
}

/// HWCAP bits, with the same values as Linux's `HWCAP_*`.
pub mod hwcap {
    /// Floating point.
    pub const FP: u64 = 1 << 0;
    /// Advanced SIMD.
    pub const ASIMD: u64 = 1 << 1;
    /// AES instructions.
    pub const AES: u64 = 1 << 3;
    /// The 1Q form of PMULL.
    pub const PMULL: u64 = 1 << 4;
    /// SHA1 instructions.
    pub const SHA1: u64 = 1 << 5;
    /// SHA256 instructions.
    pub const SHA2: u64 = 1 << 6;
    /// CRC32 instructions.
    pub const CRC32: u64 = 1 << 7;
    /// LSE atomic instructions.
    pub const ATOMICS: u64 = 1 << 8;
    /// Scalar half-precision floating point (FP16).
    pub const FPHP: u64 = 1 << 9;
    /// Advanced SIMD half-precision floating point (FP16).
    pub const ASIMDHP: u64 = 1 << 10;
    /// EL0 may read ID registers.
    pub const CPUID: u64 = 1 << 11;
    /// RDM: SQRDMLAH, SQRDMLSH.
    pub const ASIMDRDM: u64 = 1 << 12;
    /// FJCVTZS (double to int32 with JavaScript semantics).
    pub const JSCVT: u64 = 1 << 13;
    /// FCMA: complex multiply-add and add (FCMLA, FCADD).
    pub const FCMA: u64 = 1 << 14;
    /// RCpc load-acquire (LDAPR, LDAPRB, LDAPRH).
    pub const LRCPC: u64 = 1 << 15;
    /// DC CVAP (clean to the point of persistence).
    pub const DCPOP: u64 = 1 << 16;
    /// SHA3 instructions (EOR3, RAX1, XAR, BCAX).
    pub const SHA3: u64 = 1 << 17;
    /// Advanced SIMD dot product instructions (SDOT, UDOT).
    pub const ASIMDDP: u64 = 1 << 20;
    /// SHA512 instructions.
    pub const SHA512: u64 = 1 << 21;
    /// FHM: half-precision multiply, accumulating into single precision (FMLAL, FMLSL).
    pub const ASIMDFHM: u64 = 1 << 23;
    /// DIT: "data independent timing" in PSTATE (MSR, MRS DIT).
    pub const DIT: u64 = 1 << 24;
    /// LRCPC2: LDAPUR, STLUR and the like, with an offset.
    pub const ILRCPC: u64 = 1 << 26;
    /// FlagM: CFINV, RMIF, SETF8, SETF16.
    pub const FLAGM: u64 = 1 << 27;
    /// The speculation barrier SB.
    pub const SB: u64 = 1 << 29;
}

/// `AT_HWCAP2` bits, with the same values as Linux's `HWCAP2_*`.
pub mod hwcap2 {
    /// DC CVADP (clean to the point of deep persistence).
    pub const DCPODP: u64 = 1 << 0;
    /// FlagM2: AXFLAG, XAFLAG.
    pub const FLAGM2: u64 = 1 << 7;
    /// FRINTTS: FRINT32Z, FRINT32X, FRINT64Z, FRINT64X.
    pub const FRINT: u64 = 1 << 8;
    /// int8 matrix multiply (SMMLA, UMMLA, USMMLA, USDOT, SUDOT).
    pub const I8MM: u64 = 1 << 13;
    /// BFloat16 (BFDOT, BFMMLA, BFMLALB/T, BFCVT, BFCVTN).
    pub const BF16: u64 = 1 << 14;
    /// Enhanced Counter Virtualization (`CNTVCTSS_EL0`).
    pub const ECV: u64 = 1 << 19;
}

/// Checks whether [`CpuState`]'s layout matches the C struct.
pub fn layout_matches() -> bool {
    unsafe {
        appine_cpu_layout_check(
            size_of::<CpuState>(),
            offset_of!(CpuState, x),
            offset_of!(CpuState, pc),
            offset_of!(CpuState, tpidr_el0),
            offset_of!(CpuState, pending),
            offset_of!(CpuState, mmu),
            offset_of!(CpuState, dbt_jump_cache),
            offset_of!(CpuState, tlb),
            offset_of!(CpuState, v),
            offset_of!(CpuState, stlb),
        ) == 1
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn layout_matches_c() {
        assert!(super::layout_matches());
    }

    #[test]
    fn fpcr_write_mask_matches_tier0_msr() {
        let mmu = super::Mmu::new();
        let mut cpu = unsafe { super::Cpu::new(&mmu) };
        cpu.state_mut().x[0] = u64::MAX;
        // msr fpcr, x0
        assert_eq!(cpu.exec_insn(0xd51b_4400), None);
        assert_eq!(cpu.state().fpcr, super::fpcr_write_mask());
    }

    /// A failed internal check (an engine bug found without a host fault) under the guard ends
    /// the run as a host fault with SIGABRT, so only the guest process is ended, instead of
    /// aborting the app; the registered locks are released, nested ones beyond the four recorded
    /// included in the pairing.
    #[test]
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "aarch64"
    ))]
    fn failed_internal_checks_end_only_the_run() {
        unsafe extern "C" {
            fn appine_guard_selftest() -> i32;
        }
        super::install_fault_guard();
        assert_eq!(unsafe { appine_guard_selftest() }, libc::SIGABRT);
    }
}
