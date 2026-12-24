//! `32 GiB` hardware-sandboxed Direct Arena for 4 KiB-page ARM64 hosts.
//!
//! Reserves up to [`MAX_SLOTS`] contiguous `32 GiB + 128 KiB` `PROT_NONE` host VA windows
//! (64 KiB low guard + `32 GiB` guest window + 64 KiB high guard) at ARM64 logical-immediate
//! aligned bases inside Android's 39-bit (`512 GiB`) host VA space. An eligible guest process
//! mirrors its fd-backed (`memfd` / file) VMAs 1:1 into `[H_BASE, H_BASE + 32 GiB)` via
//! `mmap(MAP_FIXED)` so Tier 1 translated loads/stores bypass the 4 KiB software TLB.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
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
pub(crate) const GUARD_BYTES: u64 = 64 << 10;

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
pub(crate) const MAX_SLOTS: usize = 4;

/// Candidate `H_BASE` addresses: every entry has bits `[34:0] == 0`, is disjoint from all earlier
/// primary slots by at least `32 GiB + 128 KiB`, and is a contiguous bit run encodable as a
/// single-cycle ARM64 64-bit `ORR Xd, Xn, #imm` logical immediate.
const CANDIDATE_BASES: &[u64] = &[
    0x40_0000_0000, // 256 GiB..288 GiB (1 << 38: 1-bit run)
    0x60_0000_0000, // 384 GiB..416 GiB (3 << 37: 2-bit run)
    0x30_0000_0000, // 192 GiB..224 GiB (3 << 36: 2-bit run)
    0x20_0000_0000, // 128 GiB..160 GiB (1 << 37: 1-bit run)
    // Fallbacks if an earlier address collides with ART/Bionic or ASLR on a given host:
    0x38_0000_0000, // 224 GiB..256 GiB (7 << 35: 3-bit run)
    0x18_0000_0000, //  96 GiB..128 GiB (3 << 35: 2-bit run)
    0x10_0000_0000, //  64 GiB.. 96 GiB (1 << 36: 1-bit run)
];

/// Backing file descriptor + base offset carried by a mirrorable `HostRegion`.
pub(crate) struct ArenaBacking {
    pub(crate) fd: Arc<OwnedFd>,
    pub(crate) base_offset: u64,
    /// `true` for `memfd` and `MAP_SHARED` files; `false` for read-only `MAP_PRIVATE` files.
    pub(crate) shared: bool,
    /// `true` iff `fd` is an anonymous `memfd` owned by Appine (requires `MADV_REMOVE` /
    /// `FALLOC_FL_PUNCH_HOLE` instead of `MADV_DONTNEED`, and `mincore` for touched-page checks).
    pub(crate) is_memfd: bool,
}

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

fn parse_toggle(val: &[u8]) -> Option<bool> {
    let val = val.strip_suffix(b"\0").unwrap_or(val);
    if val.is_empty() {
        return None;
    }
    if val == b"0" || val.eq_ignore_ascii_case(b"false") || val.eq_ignore_ascii_case(b"off") {
        return Some(false);
    }
    if val == b"1" || val.eq_ignore_ascii_case(b"true") || val.eq_ignore_ascii_case(b"on") {
        return Some(true);
    }
    None
}

#[cfg(target_os = "android")]
fn android_prop_toggle() -> Option<bool> {
    unsafe extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
    }
    let mut buf = [0u8; 92];
    let n = unsafe {
        __system_property_get(
            c"debug.appine.direct_arena".as_ptr(),
            buf.as_mut_ptr().cast(),
        )
    };
    if n <= 0 {
        return None;
    }
    parse_toggle(&buf[..n as usize])
}

#[cfg(not(target_os = "android"))]
fn android_prop_toggle() -> Option<bool> {
    None
}

fn host_env_toggle() -> Option<bool> {
    let val = std::env::var_os("APPINE_DIRECT_ARENA")?;
    parse_toggle(val.as_encoded_bytes())
}

/// Evaluates whether Direct Arena should be enabled for a process starting with `envp`.
///
/// Precedence:
/// 1. Host page size must be `4096` (hard requirement; 16 KiB hosts always use soft-MMU).
/// 2. Guest `envp` `APPINE_DIRECT_ARENA=0|1` (allows zero-restart interleaved A/B benchmarks).
/// 3. Android system property `debug.appine.direct_arena` (0|1).
/// 4. Host environment variable `APPINE_DIRECT_ARENA` (0|1).
/// 5. Default: enabled on 4 KiB-page `aarch64` hosts, disabled on non-`aarch64` unless explicitly
///    requested (allowing unit tests on x86_64 hosts to exercise the arena pool and VMA mirror).
pub(crate) fn enabled_for_envp(envp: &[Vec<u8>]) -> bool {
    if appine_hal::page_size() != PAGE_SIZE as usize {
        return false;
    }
    for entry in envp {
        if let Some(val) = entry.strip_prefix(b"APPINE_DIRECT_ARENA=")
            && let Some(b) = parse_toggle(val)
        {
            return b;
        }
    }
    if let Some(b) = android_prop_toggle() {
        return b;
    }
    if let Some(b) = host_env_toggle() {
        return b;
    }
    cfg!(target_arch = "aarch64")
}

/// Global enabled check (without a per-process `envp`, e.g., for SysV `SharedMemory` backing).
pub(crate) fn enabled_global() -> bool {
    if appine_hal::page_size() != PAGE_SIZE as usize {
        return false;
    }
    if let Some(b) = android_prop_toggle() {
        return b;
    }
    if let Some(b) = host_env_toggle() {
        return b;
    }
    cfg!(target_arch = "aarch64")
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
        unsafe { libc::munmap(ptr, total) };
        return false;
    }
    true
}

impl ArenaPool {
    fn ensure_init(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        if appine_hal::page_size() != PAGE_SIZE as usize {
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
            let bases: Vec<String> = self.slots.iter().map(|s| format!("{:#x}", s.base)).collect();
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
pub(crate) fn reserved_slot_count() -> usize {
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.ensure_init();
    pool.slots.len()
}

/// Exclusive ownership of one `32 GiB` hardware-sandboxed Direct Arena slot.
///
/// Tracks mirrored `[start, end)` guest VA intervals so teardown (`Drop`) and `unmirror` only
/// remap intervals that were actually mirrored back to `PROT_NONE`, never `munmap`ping the
/// reserved slot.
pub(crate) struct ArenaLease {
    slot_idx: usize,
    base: u64,
    /// Disjoint sorted `[start, end)` guest VA intervals currently mapped non-`PROT_NONE`,
    /// paired with their active host `PROT_*` bits.
    mirrored: RefCell<BTreeMap<u64, (u64, libc::c_int)>>,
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
            self.unmirror(gva, len);
            return true;
        }
        let target = (self.base + gva) as *mut libc::c_void;
        let flags = if shared {
            libc::MAP_SHARED | libc::MAP_FIXED
        } else {
            libc::MAP_PRIVATE | libc::MAP_FIXED
        };
        let ptr = unsafe { libc::mmap(target, len as usize, hp, flags, fd, fd_offset as libc::off_t) };
        if ptr == libc::MAP_FAILED {
            return false;
        }
        self.note_mirrored(gva, end, hp);
        true
    }

    /// Changes host protection on **already-mirrored** sub-intervals of `[gva, gva + len)`.
    /// Unmirrored (`PROT_NONE`) sub-intervals are left untouched so anonymous guard pages are
    /// never accidentally exposed without backing!
    pub(crate) fn protect(&self, gva: u64, len: u64, guest_prot: u32) {
        if len == 0 {
            return;
        }
        let Some(end) = gva.checked_add(len).map(|e| e.min(ARENA_SIZE)) else {
            return;
        };
        if gva >= end {
            return;
        }
        let hp = Self::host_prot(guest_prot);
        if hp == 0 {
            self.unmirror(gva, end - gva);
            return;
        }
        let mut updated = Vec::new();
        {
            let map = self.mirrored.borrow();
            let first = map.range(..=gva).next_back().map_or(gva, |(&s, _)| s);
            for (&s, &(e, old_hp)) in map.range(first..end) {
                let lo = gva.max(s);
                let hi = end.min(e);
                if lo < hi && old_hp != hp {
                    let rc = unsafe {
                        libc::mprotect((self.base + lo) as *mut libc::c_void, (hi - lo) as usize, hp)
                    };
                    if rc == 0 {
                        updated.push((lo, hi));
                    }
                }
            }
        }
        for (lo, hi) in updated {
            self.note_mirrored(lo, hi, hp);
        }
    }

    /// Unmaps mirrored sub-intervals of `[gva, gva + len)` back to `PROT_NONE`, preserving the
    /// underlying `32 GiB` arena reservation.
    pub(crate) fn unmirror(&self, gva: u64, len: u64) {
        if len == 0 {
            return;
        }
        let Some(end) = gva.checked_add(len).map(|e| e.min(ARENA_SIZE)) else {
            return;
        };
        if gva >= end {
            return;
        }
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
            if lo < hi {
                unsafe {
                    libc::mmap(
                        (self.base + lo) as *mut libc::c_void,
                        (hi - lo) as usize,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE
                            | libc::MAP_ANONYMOUS
                            | libc::MAP_NORESERVE
                            | libc::MAP_FIXED,
                        -1,
                        0,
                    );
                }
            }
            if s < lo {
                map.insert(s, (lo, hp));
            }
            if hi < e {
                map.insert(hi, (e, hp));
            }
        }
    }

    /// Resets every mirrored range in this slot back to `PROT_NONE`.
    pub(crate) fn unmirror_all(&self) {
        let mut map = self.mirrored.borrow_mut();
        for (s, (e, _)) in std::mem::take(&mut *map) {
            if s < e {
                unsafe {
                    libc::mmap(
                        (self.base + s) as *mut libc::c_void,
                        (e - s) as usize,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE
                            | libc::MAP_ANONYMOUS
                            | libc::MAP_NORESERVE
                            | libc::MAP_FIXED,
                        -1,
                        0,
                    );
                }
            }
        }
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
        let first = map.range(..=lo).next_back().map_or(lo, |(&s, _)| s);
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
        self.unmirror_all();
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        pool.release(self.slot_idx);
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
    pub(crate) fn record(&mut self, slot_idx: usize, mm_id: u64, mm: Weak<crate::cell::RefCell<Mm>>) {
        let seq = OWNER_SEQ.fetch_add(1, Ordering::Relaxed);
        self.owners.retain(|e| e.slot_idx != slot_idx && e.mm.strong_count() > 0);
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

    #[cfg(test)]
    pub(crate) fn remove(&mut self, mm_id: u64) {
        self.owners.retain(|e| e.mm_id != mm_id && e.mm.strong_count() > 0);
    }

    /// Acquires a free arena slot, or evicts the least-recently-used sleeping (`!any_user_in_guest`)
    /// owner whose `mm_id != requester_id` and acquires its freshly released slot.
    pub(crate) fn acquire_or_evict(&mut self, requester_id: u64) -> Option<ArenaLease> {
        self.owners.retain(|e| e.mm.strong_count() > 0);
        if let Some(lease) = ArenaLease::try_acquire() {
            return Some(lease);
        }
        // Pick oldest sleeping owner (0 threads currently in guest mode).
        let victim_pos = self
            .owners
            .iter()
            .enumerate()
            .filter(|(_, e)| e.mm_id != requester_id)
            .filter_map(|(i, e)| {
                let rc = e.mm.upgrade()?;
                let mm = rc.try_borrow().ok()?;
                (!mm.any_user_in_guest()).then_some((i, e.seq))
            })
            .min_by_key(|&(_, seq)| seq)
            .map(|(i, _)| i)?;
        let victim = self.owners.remove(victim_pos);
        if let Some(rc) = victim.mm.upgrade()
            && let Ok(mut mm) = rc.try_borrow_mut()
        {
            mm.demote_direct_arena();
        }
        ArenaLease::try_acquire()
    }
}

/// Allocates a `memfd`-backed `HostRegion` buffer of `len` bytes (`ftruncate` + `MAP_SHARED`).
pub(crate) fn alloc_memfd_region(len: usize) -> Result<(Arc<OwnedFd>, std::ptr::NonNull<u8>), i32> {
    let file = appine_hal::memfd(c"appine-arena")?;
    let fd: OwnedFd = file.into();
    let ptr = appine_hal::map_memfd(fd.as_raw_fd(), len)?;
    Ok((Arc::new(fd), ptr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::flags;
    use crate::uaccess::UserSlice;

    /// Serialize arena pool tests since `POOL` is process-global.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn toggle_precedence_honors_guest_env_override() {
        if appine_hal::page_size() != PAGE_SIZE as usize {
            assert!(!enabled_for_envp(&[b"APPINE_DIRECT_ARENA=1".to_vec()]));
            return;
        }
        assert!(!enabled_for_envp(&[b"APPINE_DIRECT_ARENA=0".to_vec()]));
        assert!(!enabled_for_envp(&[b"APPINE_DIRECT_ARENA=false".to_vec()]));
        assert!(!enabled_for_envp(&[b"APPINE_DIRECT_ARENA=off".to_vec()]));
        assert!(enabled_for_envp(&[b"APPINE_DIRECT_ARENA=1".to_vec()]));
        assert!(enabled_for_envp(&[b"APPINE_DIRECT_ARENA=true".to_vec()]));
        assert!(enabled_for_envp(&[b"APPINE_DIRECT_ARENA=on".to_vec()]));
    }

    #[test]
    fn pool_reserves_and_reuses_slots_cleanly() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let n = reserved_slot_count();
        assert!(n >= 1 && n <= MAX_SLOTS, "expected 1..={MAX_SLOTS} slots, got {n}");
        let mut leases = Vec::new();
        for _ in 0..n {
            let lease = ArenaLease::try_acquire().expect("free slot");
            assert_eq!(lease.base() & (ARENA_SIZE - 1), 0);
            leases.push(lease);
        }
        assert!(ArenaLease::try_acquire().is_none(), "pool should be exhausted");
        let freed_base = leases.pop().unwrap().base();
        let reacquired = ArenaLease::try_acquire().expect("released slot reused");
        assert_eq!(reacquired.base(), freed_base);
    }

    #[test]
    fn vma_mirroring_brk_mprotect_mremap_munmap_and_discard() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let mut owners = ArenaOwners::default();
        let mm_rc = Mm::new().into_shared();
        {
            let mut mm = mm_rc.borrow_mut();
            mm.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(mm.id).expect("arena slot");
            owners.record(lease.slot_idx(), mm.id, std::rc::Rc::downgrade(&mm_rc));
            let base = lease.base();
            // Attach lease directly to verify mirroring on x86_64 as well as aarch64.
            mm.attach_direct_arena_for_test(lease);

            // 1. Anonymous mmap mirrored coherently between H_BASE+gva and kernel read/write.
            let rw = prot::READ | prot::WRITE;
            let addr = mm
                .mmap(0, 4 * PAGE_SIZE, rw, flags::MAP_PRIVATE | flags::MAP_ANONYMOUS, None)
                .unwrap();
            assert!(addr + 4 * PAGE_SIZE <= ARENA_SIZE);
            assert_eq!(mm.ensure_arena_mirrored(addr, prot::WRITE), ArenaMirrorOutcome::Mirrored);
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
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let mut owners = ArenaOwners::default();
        let parent_rc = Mm::new().into_shared();
        let rw = prot::READ | prot::WRITE;
        let len = 256 * 1024; // > LEND_ALL_MAX (64 KiB): exercises memfd_resident_pages!
        let (addr, base) = {
            let mut parent = parent_rc.borrow_mut();
            parent.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(parent.id).expect("arena slot");
            let base = lease.base();
            owners.record(lease.slot_idx(), parent.id, std::rc::Rc::downgrade(&parent_rc));
            parent.attach_direct_arena_for_test(lease);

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
            (addr, base)
        };

        let child_rc = parent_rc.borrow_mut().fork().expect("fork");
        assert_eq!(child_rc.borrow().direct_arena_base(), 0, "forked child starts on soft-MMU");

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
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let mut owners = ArenaOwners::default();
        let mm_rc = Mm::new().into_shared();
        {
            let mut mm = mm_rc.borrow_mut();
            mm.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(mm.id).expect("slot");
            owners.record(lease.slot_idx(), mm.id, std::rc::Rc::downgrade(&mm_rc));
            mm.attach_direct_arena_for_test(lease);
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
            let s_rc = Mm::new().into_shared();
            {
                let mut s = s_rc.borrow_mut();
                s.enable_direct_arena_layout();
                let lease = owners.acquire_or_evict(s.id).expect("slot");
                owners.record(lease.slot_idx(), s.id, std::rc::Rc::downgrade(&s_rc));
                s.attach_direct_arena_for_test(lease);
            }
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
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let mut owners = ArenaOwners::default();
        let parent_rc = Mm::new().into_shared();
        let rw = prot::READ | prot::WRITE;
        let len = 8 * crate::mm::LEAF_SPAN;
        let num_pages = len / PAGE_SIZE;

        let (addr, base, fault_count) = {
            let mut parent = parent_rc.borrow_mut();
            parent.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(parent.id).expect("arena slot");
            let base = lease.base();
            owners.record(lease.slot_idx(), parent.id, std::rc::Rc::downgrade(&parent_rc));
            parent.attach_direct_arena_for_test(lease);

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
            (addr, base, fault_count)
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
        if appine_hal::page_size() != PAGE_SIZE as usize {
            return;
        }
        let mut owners = ArenaOwners::default();
        let parent_rc = Mm::new().into_shared();
        let rw = prot::READ | prot::WRITE;
        let len = 8 * crate::mm::LEAF_SPAN;
        let page512_off = crate::mm::LEAF_SPAN;

        let (addr, base) = {
            let mut parent = parent_rc.borrow_mut();
            parent.enable_direct_arena_layout();
            let lease = owners.acquire_or_evict(parent.id).expect("arena slot");
            let base = lease.base();
            owners.record(lease.slot_idx(), parent.id, std::rc::Rc::downgrade(&parent_rc));
            parent.attach_direct_arena_for_test(lease);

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
                parent.mmu().translate(addr + page512_off, prot::WRITE).is_some(),
                "page 512 must have a writable soft-MMU entry before fork"
            );
            unsafe {
                ((base + addr + page512_off) as *mut u64).write_volatile(0x4444_5555_6666_0200);
            }
            (addr, base)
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
            parent_rc.borrow().mmu().translate(addr, prot::WRITE).is_none(),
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
}
