//! Native Execution Backend (`APPINE_NATIVE_EXEC=auto|1|0`, default `auto`).
//!
//! Reuses Appine's Rust `core/kernel` (VFS, FDs, pipes, sockets, procfs, signals, process tree)
//! while executing unmodified ARM64 Linux binaries natively inside a freestanding Bionic-free
//! static-PIE helper (`libappine_native_guest.so`) with IP-filtered stacked `seccomp-bpf`
//! (`SECCOMP_RET_TRAP` for `pc < 0x40_0000_0000`), load-time Fast-SVC trampoline rewriting, and
//! adaptive short-spin-then-futex shared-memory RPC.

use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use appine_engine::{Cpu, CpuState, PAGE_SIZE};

use crate::errno::Errno;
use crate::kernel::{Cx, Doing, Entry, Shared};
use crate::loader::{self, Args, LoadError, NativeElfPlan, Prepared};
use crate::process::Signal;
use crate::signal::{self, SigInfo, code};
use crate::syscall::{self, Flow};
use crate::task::Task;

// ---- Shared ABI constants (must match core/kernel/native_guest/protocol.h) ----

const NATIVE_SHM_MAGIC: u32 = 0x4150_4E56;
const NATIVE_SHM_VERSION: u32 = 1;
pub(crate) const NATIVE_MAX_SLOTS: usize = 128;

pub(crate) const GUEST_VA_LIMIT: u64 = 0x40_0000_0000;
pub(crate) const ET_DYN_BASE: u64 = 0x04_0000_0000;
pub(crate) const MMAP_TOP: u64 = 0x37_0000_0000;
pub(crate) const INTERP_BASE: u64 = 0x38_0000_0000;
pub(crate) const STACK_TOP: u64 = 0x3f_f000_0000;
pub(crate) const STACK_SIZE: u64 = 8 << 20;
pub(crate) const SIGRET_STUB_VA: u64 = 0x3f_f800_0000;

const NATIVE_FD_SHM: RawFd = 3;
const NATIVE_FD_CTRL: RawFd = 4;

const SLOT_IDLE: u32 = 1;
const SLOT_REQ_READY: u32 = 2;
const SLOT_RESP_READY: u32 = 3;

const RPC_SYSCALL: u32 = 1;
const RPC_KICK: u32 = 2;
const RPC_FAULT: u32 = 3;
const RPC_MAP_DONE: u32 = 7;

const ACT_RESUME: u32 = 1;
const ACT_EXIT_THREAD: u32 = 2;
const ACT_EXIT_GROUP: u32 = 3;
const ACT_MAP_FD: u32 = 4;
const ACT_MAP_ANON: u32 = 5;
const ACT_CLONE_THREAD: u32 = 6;
const ACT_FORK_PROC: u32 = 7;
const ACT_DELIVER_SIG: u32 = 8;
const ACT_SIGRETURN: u32 = 9;

const MAP_FD_FLAG_PINNED: u32 = 1 << 8;
const MAP_FD_FLAG_ACK_VA: u32 = 1 << 9;
const MAP_FD_FLAG_NO_REWRITE: u32 = 1 << 10;
const MAP_FD_FLAG_EXEC_MEMFD: u32 = 1 << 11;

const NATIVE_INLINE_PATH_MAX: usize = 256;
const NATIVE_INLINE_IN_MAX: usize = 2048;
const NATIVE_INLINE_OUT_MAX: usize = 4096;
const NATIVE_FAST_OUT_MAX: usize = 512;
const NATIVE_INLINE_MAX_SLICES: usize = 4;
const INLINE_FLAG_PATH_VALID: u32 = 1 << 0;
const INLINE_FLAG_OUT_VALID: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct NativeInlineSlice {
    pub va: u64,
    pub off: u16,
    pub len: u16,
    pub _pad: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct NativeInlineIo {
    pub in_cnt: u8,
    pub out_cap_cnt: u8,
    pub out_cnt: u8,
    pub out_used: u16,
    pub in_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub out_caps: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub out_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub in_ptr: *const u8,
    pub out_ptr: *mut u8,
}

impl Default for NativeInlineIo {
    fn default() -> Self {
        Self {
            in_cnt: 0,
            out_cap_cnt: 0,
            out_cnt: 0,
            out_used: 0,
            in_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            out_caps: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            out_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            in_ptr: std::ptr::null(),
            out_ptr: std::ptr::null_mut(),
        }
    }
}

impl NativeInlineIo {
    fn from_slot(slot: &mut NativeSlot) -> Self {
        let mut io = Self {
            in_ptr: slot.inline_in.as_ptr(),
            out_ptr: slot.inline_out.as_mut_ptr(),
            ..Self::default()
        };
        let in_raw = (slot.inline_in_cnt as usize).min(NATIVE_INLINE_MAX_SLICES);
        for s in &slot.inline_in_slices[..in_raw] {
            if s.len > 0
                && (s.off as usize)
                    .checked_add(s.len as usize)
                    .is_some_and(|e| e <= NATIVE_INLINE_IN_MAX)
            {
                io.in_slices[io.in_cnt as usize] = *s;
                io.in_cnt += 1;
            }
        }
        let cap_raw = (slot.inline_out_cap_cnt as usize).min(NATIVE_INLINE_MAX_SLICES);
        for s in &slot.inline_out_caps[..cap_raw] {
            if s.len > 0 && (s.len as usize) <= NATIVE_INLINE_OUT_MAX {
                io.out_caps[io.out_cap_cnt as usize] = *s;
                io.out_cap_cnt += 1;
            }
        }
        io
    }

    pub(crate) fn try_read(&self, addr: u64, dst: &mut [u8]) -> bool {
        if self.in_ptr.is_null() {
            return false;
        }
        for s in &self.in_slices[..self.in_cnt as usize] {
            if let Some(off) = addr.checked_sub(s.va).and_then(|d| usize::try_from(d).ok())
                && off
                    .checked_add(dst.len())
                    .is_some_and(|e| e <= s.len as usize)
            {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.in_ptr.add(s.off as usize + off),
                        dst.as_mut_ptr(),
                        dst.len(),
                    );
                }
                return true;
            }
        }
        false
    }

    pub(crate) fn try_stage_write(&mut self, addr: u64, data: &[u8]) -> bool {
        self.in_cnt = 0;
        if self.out_cap_cnt == 0 || self.out_ptr.is_null() || data.is_empty() {
            return false;
        }
        let covered = self.out_caps[..self.out_cap_cnt as usize].iter().any(|c| {
            addr.checked_sub(c.va)
                .and_then(|d| usize::try_from(d).ok())
                .and_then(|off| off.checked_add(data.len()))
                .is_some_and(|e| e <= c.len as usize)
        });
        if !covered {
            return false;
        }
        let used = self.out_used as usize;
        if used
            .checked_add(data.len())
            .is_none_or(|e| e > NATIVE_INLINE_OUT_MAX)
        {
            return false;
        }
        if self.out_cnt > 0 {
            let last = &mut self.out_slices[(self.out_cnt - 1) as usize];
            if last.va.checked_add(u64::from(last.len)) == Some(addr)
                && (last.off as usize) + (last.len as usize) == used
            {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        data.as_ptr(),
                        self.out_ptr.add(used),
                        data.len(),
                    );
                }
                last.len += data.len() as u16;
                self.out_used = (used + data.len()) as u16;
                return true;
            }
        }
        if (self.out_cnt as usize) >= NATIVE_INLINE_MAX_SLICES {
            return false;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.out_ptr.add(used), data.len());
        }
        self.out_slices[self.out_cnt as usize] = NativeInlineSlice {
            va: addr,
            off: used as u16,
            len: data.len() as u16,
            _pad: 0,
        };
        self.out_cnt += 1;
        self.out_used = (used + data.len()) as u16;
        true
    }
}

fn flush_staged_inline_out(
    host_pid: i32,
    buf: &[u8; NATIVE_INLINE_OUT_MAX],
    slices: &[NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    cnt: u8,
) -> Result<(), Errno> {
    for s in &slices[..cnt as usize] {
        let start = s.off as usize;
        let end = start + s.len as usize;
        vm_write(host_pid, s.va, &buf[start..end])?;
    }
    Ok(())
}

struct InlineIoGuard<'a>(&'a Task);

impl Drop for InlineIoGuard<'_> {
    fn drop(&mut self) {
        self.0.native_inline_active.set(false);
        *self.0.native_inline_io.borrow_mut() = NativeInlineIo::default();
    }
}

const BOOT_GO_FLAG_FAST_SVC: u32 = 1 << 0;

const BOOT_CMD_MAP_SEG: u32 = 1;
const BOOT_CMD_MAP_STACK: u32 = 2;
const BOOT_CMD_GO: u32 = 3;

const ZYGOTE_MAGIC: u32 = 0x4150_5A47;
const ZYGOTE_CMD_SPAWN: u32 = 1;

const DEFAULT_MAX_NATIVE_PROCS: usize = 16;

// Mask out BTI (bit 17) and MTE (bit 18) from guest AT_HWCAP2 while preserving SME1 and all other
// hardware capabilities natively.
const HWCAP2_BTI: u64 = 1 << 17;
const HWCAP2_MTE: u64 = 1 << 18;
const HWCAP2_MTE3: u64 = 1 << 22;

const AT_SYSINFO_EHDR: u64 = 33;
const AT_MINSIGSTKSZ: u64 = 51;
const AT_HWCAP: u64 = 16;
const AT_PAGESZ: u64 = 6;
const AT_CLKTCK: u64 = 17;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;
const AT_PLATFORM: u64 = 15;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ZygoteReq {
    magic: u32,
    cmd: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ZygoteResp {
    child_pid: i32,
    err: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct BootHello {
    magic: u32,
    version: u32,
    host_pid: i32,
    host_tid: i32,
    hwcap: u64,
    hwcap2: u64,
    host_vdso: u64,
    helper_base: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct BootMsg {
    cmd: u32,
    prot: u32,
    vaddr: u64,
    memsz: u64,
    file_off: u64,
    filesz: u64,
    aux0: u64,
    aux1: u64,
}

#[repr(C)]
struct NativeShmHeader {
    magic: u32,
    version: u32,
    max_slots: u32,
    id_valid: AtomicU32,
    ids: [AtomicU32; 6],
    reserved: [u64; 3],
}

#[repr(C)]
struct NativeSlot {
    state: AtomicU32,
    host_wait: AtomicU32,
    guest_wait: AtomicU32,
    op: u32,
    action: u32,
    aux_u32: u32,
    host_tid: AtomicI32,
    guest_tid: i32,
    nr: u64,
    ret: u64,
    _pad0: [u64; 2],

    args: [u64; 6],
    aux0: u64,
    aux1: u64,

    aux2: u64,
    aux3: u64,
    aux4: u64,
    aux5: u64,
    pc: u64,
    sp: u64,
    tpidr: u64,
    pstate: u64,

    x: [u64; 31],
    fpcr: u32,
    fpsr: u32,
    regs_valid: u32,
    _pad1: u32,
    _align_v: u64,
    v: [u64; 64],
    last_map_seq: AtomicU64,
    last_map_va: u64,
    last_map_len: u64,
    _pad2: [u64; 3],

    inline_path_len: u16,
    _pad_inline0: u16,
    inline_in_cnt: u8,
    inline_out_cap_cnt: u8,
    inline_out_cnt: u8,
    _pad_inline1: u8,
    inline_flags: u32,
    _pad_inline2: u32,
    inline_in_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_out_caps: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_out_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_path: [u8; NATIVE_INLINE_PATH_MAX],
    inline_in: [u8; NATIVE_INLINE_IN_MAX],
    inline_out: [u8; NATIVE_INLINE_OUT_MAX],
    _pad3: [u8; 8192 - 7632],
}

#[repr(C)]
struct NativeShm {
    hdr: NativeShmHeader,
    slots: [NativeSlot; NATIVE_MAX_SLOTS],
}

const _: () = assert!(std::mem::size_of::<NativeShmHeader>() == 64);
const _: () = assert!(std::mem::size_of::<NativeInlineSlice>() == 16);
const _: () = assert!(std::mem::size_of::<NativeSlot>() == 8192);
const _: () = assert!(std::mem::size_of::<BootHello>() == 48);
const _: () = assert!(std::mem::size_of::<BootMsg>() == 56);
const _: () = assert!(std::mem::size_of::<ZygoteReq>() == 8);
const _: () = assert!(std::mem::size_of::<ZygoteResp>() == 8);

// ---- Global native backend state ----

static ACTIVE_PROCS: AtomicUsize = AtomicUsize::new(0);
static HOST_HWCAP: AtomicU64 = AtomicU64::new(0);
static HOST_HWCAP2: AtomicU64 = AtomicU64::new(0);

// ---- Persistent sealed memfd cache for unpatched PROT_EXEC shared-library segments ----

const EXEC_CACHE_MAX_ENTRIES: usize = 512;
const EXEC_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;
const EXEC_CACHE_MAX_SEG_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExecCacheKey {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    file_size: u64,
    seg_off: u64,
    seg_len: u64,
    copy_len: u64,
}

struct ExecCacheEntry {
    fd: Arc<OwnedFd>,
    bytes: u64,
    last_use: u64,
}

struct ExecMemfdCache {
    entries: HashMap<ExecCacheKey, ExecCacheEntry>,
    max_entries: usize,
    max_bytes: u64,
    total_bytes: u64,
    clock: u64,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    misses: u64,
}

impl ExecMemfdCache {
    fn new(max_entries: usize, max_bytes: u64) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            max_bytes,
            total_bytes: 0,
            clock: 0,
            #[cfg(test)]
            hits: 0,
            #[cfg(test)]
            misses: 0,
        }
    }

    fn key_for(host_fd: RawFd, seg_off: u64, seg_len: u64) -> Result<(ExecCacheKey, u64), Errno> {
        let aligned = seg_len
            .checked_next_multiple_of(PAGE_SIZE)
            .filter(|&l| l > 0 && l <= EXEC_CACHE_MAX_SEG_BYTES)
            .ok_or(Errno::EINVAL)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(host_fd, &mut st) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EBADF);
            return Err(Errno(err));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(Errno::EINVAL);
        }
        let file_size = st.st_size.max(0) as u64;
        // Linux mmap(2) maps whole pages up to EOF and zero-fills only past file_size.
        let copy_len = aligned.min(file_size.saturating_sub(seg_off));
        #[allow(clippy::unnecessary_cast)]
        let key = ExecCacheKey {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            mtime_sec: st.st_mtime as i64,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime_sec: st.st_ctime as i64,
            ctime_nsec: st.st_ctime_nsec as i64,
            file_size,
            seg_off,
            seg_len: aligned,
            copy_len,
        };
        Ok((key, copy_len))
    }

    fn get_locked(&mut self, key: &ExecCacheKey) -> Option<Arc<OwnedFd>> {
        if let Some(entry) = self.entries.get_mut(key) {
            self.clock += 1;
            entry.last_use = self.clock;
            #[cfg(test)]
            {
                self.hits += 1;
            }
            return Some(Arc::clone(&entry.fd));
        }
        None
    }

    fn insert_locked(&mut self, key: ExecCacheKey, fd: Arc<OwnedFd>, bytes: u64) -> Arc<OwnedFd> {
        if let Some(existing) = self.entries.get_mut(&key) {
            self.clock += 1;
            existing.last_use = self.clock;
            return Arc::clone(&existing.fd);
        }
        #[cfg(test)]
        {
            self.misses += 1;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(bytes) > self.max_bytes)
        {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_use)
                .map(|(&k, _)| k)
                && let Some(removed) = self.entries.remove(&victim)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            } else {
                break;
            }
        }
        if bytes <= self.max_bytes && self.max_entries > 0 {
            self.clock += 1;
            self.total_bytes += bytes;
            self.entries.insert(
                key,
                ExecCacheEntry {
                    fd: Arc::clone(&fd),
                    bytes,
                    last_use: self.clock,
                },
            );
        }
        fd
    }

    #[cfg(test)]
    fn get_or_create(
        &mut self,
        host_fd: RawFd,
        seg_off: u64,
        seg_len: u64,
    ) -> Result<Arc<OwnedFd>, Errno> {
        let (key, copy_len) = Self::key_for(host_fd, seg_off, seg_len)?;
        if let Some(hit) = self.get_locked(&key) {
            return Ok(hit);
        }
        let mfd = Arc::new(build_sealed_exec_memfd(
            host_fd,
            seg_off,
            copy_len,
            key.seg_len,
        )?);
        Ok(self.insert_locked(key, mfd, key.seg_len))
    }

    #[cfg(test)]
    fn stats(&self) -> (u64, u64, usize, u64) {
        (self.hits, self.misses, self.entries.len(), self.total_bytes)
    }
}

fn build_sealed_exec_memfd(
    host_fd: RawFd,
    seg_off: u64,
    copy_len: u64,
    aligned_len: u64,
) -> Result<OwnedFd, Errno> {
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"appine-exec-cache".as_ptr(),
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOMEM);
        return Err(Errno(err));
    }
    let mfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    if unsafe { libc::ftruncate(mfd.as_raw_fd(), aligned_len as libc::off_t) } != 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOMEM);
        return Err(Errno(err));
    }
    let mut buf = [0u8; 64 * 1024];
    let mut done = 0u64;
    while done < copy_len {
        let want = (copy_len - done).min(buf.len() as u64) as usize;
        let nr = unsafe {
            libc::pread(
                host_fd,
                buf.as_mut_ptr().cast(),
                want,
                (seg_off + done) as libc::off_t,
            )
        };
        if nr < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(Errno(err));
        }
        if nr == 0 {
            break;
        }
        let n = nr as usize;
        let mut written = 0usize;
        while written < n {
            let nw = unsafe {
                libc::pwrite(
                    mfd.as_raw_fd(),
                    buf[written..n].as_ptr().cast(),
                    n - written,
                    (done + written as u64) as libc::off_t,
                )
            };
            if nw < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if err == libc::EINTR {
                    continue;
                }
                return Err(Errno(err));
            }
            written += nw as usize;
        }
        done += n as u64;
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(mfd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(Errno(err));
    }
    Ok(mfd)
}

fn global_exec_cache() -> &'static Mutex<ExecMemfdCache> {
    static CACHE: OnceLock<Mutex<ExecMemfdCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(ExecMemfdCache::new(
            EXEC_CACHE_MAX_ENTRIES,
            EXEC_CACHE_MAX_BYTES,
        ))
    })
}

fn exec_memfd_try_get(host_fd: RawFd, seg_off: u64, seg_len: u64) -> Option<Arc<OwnedFd>> {
    let (key, _) = ExecMemfdCache::key_for(host_fd, seg_off, seg_len).ok()?;
    let mut cache = global_exec_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    cache.get_locked(&key)
}

/// Populates or fetches a sealed executable `memfd` strictly outside the kernel BKL.
fn exec_memfd_get_or_create(
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
) -> Result<Arc<OwnedFd>, Errno> {
    let (key, copy_len) = ExecMemfdCache::key_for(host_fd, seg_off, seg_len)?;
    {
        let mut cache = global_exec_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(hit) = cache.get_locked(&key) {
            return Ok(hit);
        }
    }
    // Build and seal the memfd outside the cache lock so concurrent threads don't stall.
    let mfd = Arc::new(build_sealed_exec_memfd(
        host_fd,
        seg_off,
        copy_len,
        key.seg_len,
    )?);
    let mut cache = global_exec_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(cache.insert_locked(key, mfd, key.seg_len))
}

/// How `/proc/<pid>/maps` labels and pinned GPU/audio mappings are acknowledged on `ACT_MAP_FD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MapAckMode {
    /// No label or pinned resource needs tracking.
    None,
    /// Fixed guest VA already known in `mem.rs`: recorded inline without a 2nd RPC.
    InlineFixed,
    /// Non-fixed file label: helper writes VA into `NativeSlot` and resumes with 0 extra RPC;
    /// host records it lazily on the next BKL entry.
    DeferredPiggyback,
    /// Pinned GPU/audio mapping: synchronous `RPC_MAP_DONE` so `Arc<dyn Mapping>` binds immediately.
    SyncRpc,
}

const GUEST_VA_MIN: u64 = 0x0000_010000;

pub(crate) fn map_fd_ack_mode(
    flags: u32,
    addr: u64,
    aligned_len: u64,
    has_pinned: bool,
    has_label: bool,
) -> MapAckMode {
    if has_pinned {
        return MapAckMode::SyncRpc;
    }
    if !has_label {
        return MapAckMode::None;
    }
    // MAP_FIXED_NOREPLACE can fail with EEXIST, so keep it on DeferredPiggyback (recorded only on
    // success) instead of recording optimistically before the helper runs mmap.
    let fixed = (flags & crate::mm::flags::MAP_FIXED) != 0
        && (flags & crate::mm::flags::MAP_FIXED_NOREPLACE) == 0;
    if fixed
        && aligned_len > 0
        && addr.is_multiple_of(PAGE_SIZE)
        && addr >= GUEST_VA_MIN
        && addr
            .checked_add(aligned_len)
            .is_some_and(|e| e <= GUEST_VA_LIMIT)
        && !(addr < SIGRET_STUB_VA + PAGE_SIZE && addr + aligned_len > SIGRET_STUB_VA)
    {
        MapAckMode::InlineFixed
    } else {
        MapAckMode::DeferredPiggyback
    }
}

/// Returns the real host `AT_HWCAP` observed from a spawned native helper (falls back to host
/// `getauxval` or engine `guest_hwcap`).
pub(crate) fn host_hwcap() -> u64 {
    let cached = HOST_HWCAP.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v = unsafe { libc::getauxval(libc::AT_HWCAP) };
        if v != 0 {
            HOST_HWCAP.store(v, Ordering::Relaxed);
            return v;
        }
    }
    appine_engine::guest_hwcap()
}

/// Returns the real host `AT_HWCAP2` (with BTI/MTE masked off, SME1 preserved).
pub(crate) fn host_hwcap2() -> u64 {
    let cached = HOST_HWCAP2.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v =
            unsafe { libc::getauxval(libc::AT_HWCAP2) } & !(HWCAP2_BTI | HWCAP2_MTE | HWCAP2_MTE3);
        if v != 0 {
            HOST_HWCAP2.store(v, Ordering::Relaxed);
            return v;
        }
    }
    appine_engine::guest_hwcap2()
}

/// `APPINE_NATIVE_EXEC` mode:
/// - `Auto` (`auto`, default): run compute, compiler, runtime, and GUI ELFs natively within
///   `APPINE_NATIVE_MAX_PROCS` while keeping lightweight shells, coreutils, and system/session
///   plumbing daemons in DBT.
/// - `Always` (`1`, `true`, `on`, `all`): run all eligible processes natively within
///   `APPINE_NATIVE_MAX_PROCS`.
/// - `Disabled` (`0`, `false`, `off`, `disabled`): force pure DBT execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeMode {
    Disabled,
    Always,
    Auto,
}

fn parse_mode(val: &[u8]) -> Option<NativeMode> {
    let val = val.strip_suffix(b"\0").unwrap_or(val).trim_ascii();
    if val == b"1"
        || val.eq_ignore_ascii_case(b"true")
        || val.eq_ignore_ascii_case(b"on")
        || val.eq_ignore_ascii_case(b"all")
    {
        Some(NativeMode::Always)
    } else if val == b"0"
        || val.eq_ignore_ascii_case(b"false")
        || val.eq_ignore_ascii_case(b"off")
        || val.eq_ignore_ascii_case(b"disabled")
    {
        Some(NativeMode::Disabled)
    } else if val.eq_ignore_ascii_case(b"auto") {
        Some(NativeMode::Auto)
    } else {
        None
    }
}

fn parse_toggle(val: &[u8]) -> Option<bool> {
    match parse_mode(val) {
        Some(NativeMode::Always) => Some(true),
        Some(NativeMode::Disabled) => Some(false),
        _ => None,
    }
}

/// Resolves `APPINE_NATIVE_EXEC` from guest `envp` (or host env override when guest `envp` does
/// not explicitly set a non-empty value). Defaults to `NativeMode::Auto`.
pub(crate) fn mode_for_envp(envp: &[Vec<u8>]) -> NativeMode {
    let mut found = None;
    for entry in envp {
        if let Some(val) = entry.strip_prefix(b"APPINE_NATIVE_EXEC=") {
            found = parse_mode(val);
        }
    }
    if let Some(m) = found {
        return m;
    }
    if let Some(val) = std::env::var_os("APPINE_NATIVE_EXEC")
        && let Some(m) = parse_mode(val.as_encoded_bytes())
    {
        return m;
    }
    NativeMode::Auto
}

/// Whether `APPINE_NATIVE_EXEC` enables native execution (`auto` or `1`).
#[cfg(test)]
pub(crate) fn enabled_for_envp(envp: &[Vec<u8>]) -> bool {
    mode_for_envp(envp) != NativeMode::Disabled
}

/// Whether Phase 2 Fast-SVC load-time ELF `.text` rewriting is enabled (default `true`; set
/// `APPINE_NATIVE_FAST_SVC=0` to force `SIGSYS`-only mode for A/B benchmarking or debugging).
pub(crate) fn fast_svc_enabled(envp: &[Vec<u8>]) -> bool {
    let mut found = None;
    for entry in envp {
        if let Some(val) = entry.strip_prefix(b"APPINE_NATIVE_FAST_SVC=") {
            found = parse_toggle(val);
        }
    }
    if let Some(b) = found {
        return b;
    }
    if let Some(val) = std::env::var_os("APPINE_NATIVE_FAST_SVC")
        && let Some(b) = parse_toggle(val.as_encoded_bytes())
    {
        return b;
    }
    true
}

/// In `APPINE_NATIVE_EXEC=auto`, keep tiny shells, short-lived coreutils, and background
/// init/container/session plumbing daemons in DBT so the `APPINE_NATIVE_MAX_PROCS` helper pool is
/// reserved for compilers, language runtimes, benchmarks, and Wayland/Vulkan/GUI applications.
pub(crate) fn is_auto_eligible(exe_path: &[u8]) -> bool {
    let base = exe_path.rsplit(|&b| b == b'/').next().unwrap_or(exe_path);
    if base.is_empty() {
        return false;
    }
    const LIGHTWEIGHT: &[&[u8]] = &[
        // Shells and multi-call shell binaries
        b"sh",
        b"dash",
        b"ash",
        b"bash",
        b"zsh",
        b"fish",
        b"csh",
        b"tcsh",
        b"ksh",
        b"busybox",
        b"toybox",
        // Trivial coreutils, text/file filters, and short-lived procps/util-linux commands
        b"env",
        b"true",
        b"false",
        b"echo",
        b"printf",
        b"cat",
        b"ls",
        b"dir",
        b"vdir",
        b"mkdir",
        b"rm",
        b"rmdir",
        b"cp",
        b"mv",
        b"chmod",
        b"chown",
        b"chgrp",
        b"ln",
        b"touch",
        b"mktemp",
        b"install",
        b"sync",
        b"dd",
        b"stat",
        b"readlink",
        b"realpath",
        b"dirname",
        b"basename",
        b"sed",
        b"awk",
        b"mawk",
        b"gawk",
        b"grep",
        b"egrep",
        b"fgrep",
        b"cut",
        b"tr",
        b"head",
        b"tail",
        b"wc",
        b"sort",
        b"uniq",
        b"tee",
        b"xargs",
        b"find",
        b"diff",
        b"cmp",
        b"comm",
        b"paste",
        b"join",
        b"fold",
        b"fmt",
        b"nl",
        b"od",
        b"hexdump",
        b"xxd",
        b"test",
        b"[",
        b"expr",
        b"seq",
        b"yes",
        b"date",
        b"sleep",
        b"timeout",
        b"watch",
        b"nice",
        b"nohup",
        b"setsid",
        b"flock",
        b"id",
        b"whoami",
        b"groups",
        b"uname",
        b"hostname",
        b"nproc",
        b"pwd",
        b"tty",
        b"stty",
        b"clear",
        b"tput",
        b"reset",
        b"ps",
        b"pgrep",
        b"pkill",
        b"kill",
        b"killall",
        b"pidof",
        b"which",
        b"whereis",
        b"getent",
        b"mount",
        b"umount",
        b"mountpoint",
        b"ip",
        b"ss",
        b"chroot",
        b"nsenter",
        b"unshare",
        // Init, login/auth wrappers, and system/container plumbing daemons
        b"init",
        b"openrc",
        b"openrc-init",
        b"openrc-run",
        b"openrc-shutdown",
        b"supervise-daemon",
        b"start-stop-daemon",
        b"rc-service",
        b"rc-status",
        b"agetty",
        b"getty",
        b"login",
        b"su",
        b"sudo",
        b"doas",
        b"runuser",
        b"dbus-daemon",
        b"dbus-launch",
        b"dbus-run-session",
        b"dbus-broker",
        b"dbus-broker-launch",
        b"systemd",
        b"udevd",
        b"syslogd",
        b"klogd",
        b"udhcpc",
        b"cron",
        b"crond",
        b"sshd",
        b"sftp-server",
        b"ssh-agent",
        b"gpg-agent",
        b"docker",
        b"dockerd",
        b"docker-init",
        b"docker-proxy",
        b"containerd",
        b"runc",
        b"crun",
        b"conmon",
        b"podman",
        b"bwrap",
        // Idle desktop session, portal, accessibility, and audio plumbing daemons
        b"dconf-service",
        b"gvfsd",
        b"pipewire",
        b"pipewire-pulse",
        b"wireplumber",
        b"pulseaudio",
        b"xdg-desktop-portal",
        b"xdg-document-portal",
        b"xdg-permission-store",
        b"at-spi-bus-launcher",
        b"at-spi2-registryd",
        b"startplasma-wayland",
        b"plasma_session",
        b"kwin_wayland_wrapper",
        b"kded5",
        b"kded6",
        b"ksmserver",
        b"kglobalacceld",
        b"kactivitymanagerd",
        b"ksecretd",
        b"kwalletd5",
        b"kwalletd6",
        b"kscreen_backend_launcher",
        b"kaccess",
        b"kclockd",
        b"org_kde_powerdevil",
        b"gmenudbusmenuproxy",
        b"xembedsniproxy",
        b"ksystemstats",
        b"kiod5",
        b"kiod6",
        b"kioworker",
        b"baloo_file",
        b"baloo_file_extractor",
        b"polkit-kde-authentication-agent-1",
        b"polkitd",
        b"udisksd",
        b"geoclue",
        b"fusermount3",
    ];
    if LIGHTWEIGHT.contains(&base) {
        return false;
    }
    if base == b"agent"
        && exe_path
            .windows(b"/geoclue-".len())
            .any(|w| w == b"/geoclue-")
    {
        return false;
    }
    const LIGHTWEIGHT_PREFIXES: &[&[u8]] = &[
        b"systemd-",
        b"containerd-shim",
        b"gvfsd-",
        b"xdg-desktop-portal-",
        b"at-spi",
    ];
    if LIGHTWEIGHT_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return false;
    }
    true
}

/// Returns true only for libc and dynamic-linker shared objects where syscall wrappers live.
/// All other shared libraries skip load-time `.text` `svc #0` scanning; `seccomp-bpf` stays
/// 100% armed as fallback for any rare inline `svc #0`.
pub(crate) fn should_scan_fast_svc_lib(path: Option<&[u8]>) -> bool {
    let Some(path) = path else {
        return false;
    };
    let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    base.starts_with(b"libc.so")
        || (base.starts_with(b"libc-") && base.ends_with(b".so"))
        || base.starts_with(b"ld-linux")
        || base.starts_with(b"ld-musl")
        || base.starts_with(b"libpthread.so")
}

fn max_native_procs(envp: &[Vec<u8>]) -> usize {
    for entry in envp {
        if let Some(val) = entry.strip_prefix(b"APPINE_NATIVE_MAX_PROCS=")
            && let Ok(s) = std::str::from_utf8(val)
            && let Ok(n) = s.trim().parse::<usize>()
        {
            return n;
        }
    }
    if let Ok(s) = std::env::var("APPINE_NATIVE_MAX_PROCS")
        && let Ok(n) = s.trim().parse::<usize>()
    {
        return n;
    }
    DEFAULT_MAX_NATIVE_PROCS
}

/// Race-free reservation of one active native helper slot against `APPINE_NATIVE_MAX_PROCS`.
/// Dropping without calling `into_proc()` automatically releases the slot.
pub(crate) struct ProcReservation {
    committed: bool,
}

impl ProcReservation {
    fn try_acquire(cap: usize) -> Option<Self> {
        if cap == 0 {
            ACTIVE_PROCS.fetch_add(1, Ordering::AcqRel);
            return Some(Self { committed: false });
        }
        let mut cur = ACTIVE_PROCS.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return None;
            }
            match ACTIVE_PROCS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self { committed: false }),
                Err(actual) => cur = actual,
            }
        }
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ProcReservation {
    fn drop(&mut self) {
        if !self.committed {
            ACTIVE_PROCS.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn helper_path_anchor() {}

/// Resolves the path to `libappine_native_guest.so`.
/// Checks `APPINE_NATIVE_HELPER` env var first, then `dladdr` on `libappine.so`'s directory.
pub(crate) fn helper_binary_path() -> Option<&'static CString> {
    static PATH: OnceLock<Option<CString>> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Ok(p) = std::env::var("APPINE_NATIVE_HELPER")
            && !p.is_empty()
            && let Ok(c) = CString::new(p)
            && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0
        {
            return Some(c);
        }
        // Discover nativeLibraryDir from the loaded library containing this function.
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        if unsafe { libc::dladdr(helper_path_anchor as *const libc::c_void, &mut info) } != 0
            && !info.dli_fname.is_null()
            && let Ok(so_path) = unsafe { CStr::from_ptr(info.dli_fname) }.to_str()
            && let Some(dir) = PathBuf::from(so_path).parent()
        {
            let candidate = dir.join("libappine_native_guest.so");
            if let Ok(c) = CString::new(candidate.as_os_str().as_encoded_bytes())
                && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0
            {
                return Some(c);
            }
        }
        None
    })
    .as_ref()
}

/// Checks whether a given `execve` should launch under the Native Execution Backend and atomically
/// reserves a slot in the bounded helper pool (returning `None` for seamless DBT fallback).
pub(crate) fn reserve_for_exec(
    envp: &[Vec<u8>],
    exe_path: &[u8],
    task: &Task,
) -> Option<ProcReservation> {
    if !cfg!(target_arch = "aarch64") && std::env::var_os("APPINE_NATIVE_HELPER").is_none() {
        return None;
    }
    match mode_for_envp(envp) {
        NativeMode::Disabled => return None,
        NativeMode::Always => {}
        NativeMode::Auto => {
            if !is_auto_eligible(exe_path) {
                return None;
            }
        }
    }
    if crate::ptrace::traced(task) || task.seccomp_on.load(Ordering::Relaxed) {
        return None;
    }
    helper_binary_path()?;
    let cap = max_native_procs(envp);
    let Some(reservation) = ProcReservation::try_acquire(cap) else {
        crate::debug::log(format_args!(
            "native_exec: active cap ({cap}) reached; falling back to DBT"
        ));
        return None;
    };
    Some(reservation)
}

/// Sends `SIGUSR2` to a native helper thread to interrupt user code or host futex/sleep.
pub(crate) fn kick_thread(host_pid: i32, host_tid: i32) {
    if host_pid > 0 && host_tid > 0 {
        unsafe {
            libc::syscall(libc::SYS_tgkill, host_pid, host_tid, libc::SIGUSR2);
        }
    }
}

// ---- Cross-process guest memory access (process_vm_readv / process_vm_writev) ----

pub(crate) fn vm_read(host_pid: i32, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
    if dst.is_empty() {
        return Ok(());
    }
    let mut done = 0usize;
    while done < dst.len() {
        let local = libc::iovec {
            iov_base: dst[done..].as_mut_ptr().cast(),
            iov_len: dst.len() - done,
        };
        let remote = libc::iovec {
            iov_base: addr.checked_add(done as u64).ok_or(Errno::EFAULT)? as *mut libc::c_void,
            iov_len: dst.len() - done,
        };
        let n = unsafe { libc::process_vm_readv(host_pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return Err(Errno::EFAULT);
        }
        done += n as usize;
    }
    Ok(())
}

pub(crate) fn vm_write(host_pid: i32, addr: u64, data: &[u8]) -> Result<(), Errno> {
    if data.is_empty() {
        return Ok(());
    }
    let mut done = 0usize;
    while done < data.len() {
        let local = libc::iovec {
            iov_base: data[done..].as_ptr().cast_mut().cast(),
            iov_len: data.len() - done,
        };
        let remote = libc::iovec {
            iov_base: addr.checked_add(done as u64).ok_or(Errno::EFAULT)? as *mut libc::c_void,
            iov_len: data.len() - done,
        };
        let n = unsafe { libc::process_vm_writev(host_pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return Err(Errno::EFAULT);
        }
        done += n as usize;
    }
    Ok(())
}

pub(crate) fn vm_read_cstr_into(
    host_pid: i32,
    addr: u64,
    buf: &mut [u8],
    max: usize,
) -> Result<Option<usize>, Errno> {
    let cap = buf.len().min(max);
    let mut out_len = 0usize;
    let mut cur = addr;
    let mut page_buf = [0u8; PAGE_SIZE as usize];
    loop {
        let chunk = (PAGE_SIZE - cur % PAGE_SIZE) as usize;
        vm_read(host_pid, cur, &mut page_buf[..chunk])?;
        let bytes = &page_buf[..chunk];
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

pub(crate) fn vm_read_cstr(host_pid: i32, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::new();
    let mut cur = addr;
    let mut page_buf = [0u8; PAGE_SIZE as usize];
    loop {
        let chunk = (PAGE_SIZE - cur % PAGE_SIZE) as usize;
        vm_read(host_pid, cur, &mut page_buf[..chunk])?;
        let bytes = &page_buf[..chunk];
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

// ---- Low-level futex & SCM_RIGHTS helpers ----

fn futex_wake(addr: &AtomicU32, n: i32) {
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr as *const AtomicU32,
            libc::FUTEX_WAKE,
            n,
            std::ptr::null::<libc::timespec>(),
            std::ptr::null::<u32>(),
            0u32,
        );
    }
}

fn send_ctrl_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> Result<(), Errno> {
    let iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cbuf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let fd_bytes = std::mem::size_of_val(fds);
        let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
        assert!(space <= cbuf.len());
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        unsafe {
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cm), fd_bytes);
        }
    }

    loop {
        let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
        if n == payload.len() as isize {
            return Ok(());
        }
        if n < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(Errno(err));
        }
        return Err(Errno::EIO);
    }
}

fn recv_ctrl_exact(sock: RawFd, dst: &mut [u8]) -> Result<(), Errno> {
    let iov = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: dst.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;
    loop {
        let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
        if n == dst.len() as isize {
            return Ok(());
        }
        if n < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(Errno(err));
        }
        return Err(Errno::EIO);
    }
}

// ---- Shared memory allocation ----

struct ShmMapping {
    fd: OwnedFd,
    ptr: NonNull<NativeShm>,
    map_len: usize,
}

unsafe impl Send for ShmMapping {}
unsafe impl Sync for ShmMapping {}

impl ShmMapping {
    fn create() -> Result<Self, Errno> {
        let map_len = std::mem::size_of::<NativeShm>().next_multiple_of(PAGE_SIZE as usize);
        let fd: OwnedFd = appine_hal::memfd(c"appine-native-shm")
            .map_err(Errno)?
            .into();
        if unsafe { libc::ftruncate(fd.as_raw_fd(), map_len as libc::off_t) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM);
            return Err(Errno(err));
        }
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM);
            return Err(Errno(err));
        }
        let ptr = NonNull::new(raw.cast::<NativeShm>()).ok_or(Errno::ENOMEM)?;
        unsafe {
            let shm = ptr.as_ptr();
            (*shm).hdr.magic = NATIVE_SHM_MAGIC;
            (*shm).hdr.version = NATIVE_SHM_VERSION;
            (*shm).hdr.max_slots = NATIVE_MAX_SLOTS as u32;
            (*shm).hdr.id_valid.store(0, Ordering::Release);
        }
        Ok(Self { fd, ptr, map_len })
    }

    fn hdr(&self) -> &NativeShmHeader {
        unsafe { &(*self.ptr.as_ptr()).hdr }
    }

    fn slot(&self, idx: usize) -> &NativeSlot {
        debug_assert!(idx < NATIVE_MAX_SLOTS);
        unsafe { &(*self.ptr.as_ptr()).slots[idx] }
    }

    #[allow(clippy::mut_from_ref)]
    unsafe fn slot_mut(&self, idx: usize) -> &mut NativeSlot {
        debug_assert!(idx < NATIVE_MAX_SLOTS);
        unsafe { &mut (*self.ptr.as_ptr()).slots[idx] }
    }
}

impl Drop for ShmMapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.map_len);
        }
    }
}

// ---- NativeProc & NativeThread ----

/// Shared ownership of one running helper process (`libappine_native_guest.so`).
pub(crate) struct NativeProc {
    host_pid: i32,
    direct_child: bool,
    reaped: AtomicBool,
    exit_status: AtomicI32,
    shm: ShmMapping,
    ctrl: Mutex<OwnedFd>,
    slot_alloc: Mutex<[bool; NATIVE_MAX_SLOTS]>,
}

impl NativeProc {
    fn build(host_pid: i32, direct_child: bool, shm: ShmMapping, ctrl: OwnedFd) -> Arc<Self> {
        let mut slots = [false; NATIVE_MAX_SLOTS];
        slots[0] = true;
        Arc::new(Self {
            host_pid,
            direct_child,
            reaped: AtomicBool::new(false),
            exit_status: AtomicI32::new(-1),
            shm,
            ctrl: Mutex::new(ctrl),
            slot_alloc: Mutex::new(slots),
        })
    }

    fn new_with_reservation(
        host_pid: i32,
        direct_child: bool,
        shm: ShmMapping,
        ctrl: OwnedFd,
        reservation: ProcReservation,
    ) -> Arc<Self> {
        reservation.commit();
        Self::build(host_pid, direct_child, shm, ctrl)
    }

    fn new_forked(host_pid: i32, shm: ShmMapping, ctrl: OwnedFd) -> Arc<Self> {
        ACTIVE_PROCS.fetch_add(1, Ordering::AcqRel);
        Self::build(host_pid, false, shm, ctrl)
    }

    /// Populates the shared immutable ID cache (`[pid, ppid, uid, euid, gid, egid]`) and enables
    /// lock-free userspace Fast-SVC reads.
    pub(crate) fn set_ids(&self, ids: [u32; 6]) {
        let hdr = self.shm.hdr();
        hdr.id_valid.store(0, Ordering::Release);
        for (slot, val) in hdr.ids.iter().zip(ids) {
            slot.store(val, Ordering::Relaxed);
        }
        hdr.id_valid.store(1, Ordering::Release);
    }

    /// Updates cached `ppid` (e.g. when the parent exits and the process is reparented).
    pub(crate) fn update_ppid(&self, ppid: u32) {
        self.shm.hdr().ids[1].store(ppid, Ordering::Release);
    }

    /// Updates cached credential IDs (`uid`, `euid`, `gid`, `egid`) after a cred-mutating syscall.
    pub(crate) fn update_creds(&self, uid: u32, euid: u32, gid: u32, egid: u32) {
        let hdr = self.shm.hdr();
        hdr.ids[2].store(uid, Ordering::Release);
        hdr.ids[3].store(euid, Ordering::Release);
        hdr.ids[4].store(gid, Ordering::Release);
        hdr.ids[5].store(egid, Ordering::Release);
    }

    /// Temporarily disables/enables the process-global ID cache (e.g. while a `CLONE_VFORK` child
    /// borrows its parent's helper process).
    pub(crate) fn set_id_valid(&self, valid: bool) {
        self.shm
            .hdr()
            .id_valid
            .store(u32::from(valid), Ordering::Release);
    }

    pub(crate) fn host_pid(&self) -> i32 {
        self.host_pid
    }

    fn alloc_slot(&self) -> Option<usize> {
        let mut slots = self
            .slot_alloc
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (i, used) in slots.iter_mut().enumerate() {
            if !*used {
                *used = true;
                self.shm.slot(i).state.store(SLOT_IDLE, Ordering::Release);
                return Some(i);
            }
        }
        None
    }

    fn free_slot(&self, idx: usize) {
        let mut slots = self
            .slot_alloc
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(used) = slots.get_mut(idx) {
            *used = false;
        }
    }

    fn send_ctrl(&self, payload: &[u8], fds: &[RawFd]) -> Result<(), Errno> {
        let sock = self.ctrl.lock().unwrap_or_else(PoisonError::into_inner);
        send_ctrl_fds(sock.as_raw_fd(), payload, fds)
    }
}

impl Drop for NativeProc {
    fn drop(&mut self) {
        ACTIVE_PROCS.fetch_sub(1, Ordering::Relaxed);
        if self.host_pid > 0 && !self.reaped.swap(true, Ordering::AcqRel) {
            // Ensure helper process does not outlive its last Rust reference.
            unsafe {
                libc::kill(self.host_pid, libc::SIGKILL);
            }
            if self.direct_child {
                let mut status: libc::c_int = 0;
                loop {
                    let r = unsafe { libc::waitpid(self.host_pid, &mut status, 0) };
                    if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                    {
                        continue;
                    }
                    break;
                }
            }
        }
    }
}

pub(crate) enum MapFdSource {
    CachedExec(Arc<OwnedFd>),
    DeferredExec(OwnedFd),
    Direct(OwnedFd),
}

/// Pending specialized reply queued by a syscall handler (`mmap`, `clone`) to be delivered to the
/// helper by `run_loop`.
pub(crate) enum PendingAction {
    MapFd {
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        offset: u64,
        label: Option<(Option<Vec<u8>>, u64)>,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
        scan_fast_svc: bool,
        source: MapFdSource,
        record_seq: u64,
    },
    MapAnon {
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
    },
    CloneThread {
        child_slot: usize,
        stack: u64,
        tls: u64,
        flags: u64,
        child_vtid: i32,
        vfork_done: Option<Rc<Cell<bool>>>,
    },
}

/// Per-thread native execution handle stored in `TaskState::native`.
pub(crate) struct NativeThread {
    proc: Arc<NativeProc>,
    slot_idx: usize,
    /// True when this thread is a `CLONE_VFORK` child borrowing its parent's helper process.
    is_vfork_child: bool,
    /// True if this thread was created by `fork()` and must first receive child's `RPC_FORK_DONE`
    /// and reply `ACT_RESUME(0)`.
    pending_fork_resume: bool,
    /// True if this thread currently has a helper thread blocked waiting for an RPC reply.
    in_rpc: bool,
    pending_action: Option<PendingAction>,
    deferred_map_label: Option<(u64, u64, Option<Vec<u8>>, u64)>,
    next_map_seq: u64,
}

impl NativeThread {
    pub(crate) fn new_main(proc: Arc<NativeProc>) -> Self {
        Self {
            proc,
            slot_idx: 0,
            is_vfork_child: false,
            pending_fork_resume: false,
            in_rpc: false,
            pending_action: None,
            deferred_map_label: None,
            next_map_seq: 0,
        }
    }

    pub(crate) fn new_fork_child(proc: Arc<NativeProc>) -> Self {
        Self {
            proc,
            slot_idx: 0,
            is_vfork_child: false,
            pending_fork_resume: true,
            in_rpc: false,
            pending_action: None,
            deferred_map_label: None,
            next_map_seq: 0,
        }
    }

    pub(crate) fn new_clone_child(
        proc: Arc<NativeProc>,
        slot_idx: usize,
        is_vfork_child: bool,
    ) -> Self {
        Self {
            proc,
            slot_idx,
            is_vfork_child,
            pending_fork_resume: false,
            in_rpc: false,
            pending_action: None,
            deferred_map_label: None,
            next_map_seq: 0,
        }
    }

    pub(crate) fn proc(&self) -> &Arc<NativeProc> {
        &self.proc
    }

    pub(crate) fn alloc_child_slot(&self) -> Option<usize> {
        self.proc.alloc_slot()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_map_fd(
        &mut self,
        host_fd: RawFd,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        offset: u64,
        mut label: Option<(Option<Vec<u8>>, u64)>,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
        scan_fast_svc: bool,
    ) -> Result<(), Errno> {
        let aligned = len.checked_next_multiple_of(PAGE_SIZE).unwrap_or(0);
        let ack_mode = map_fd_ack_mode(flags, addr, aligned, pinned.is_some(), label.is_some());
        let mut record_seq = 0u64;
        if ack_mode == MapAckMode::DeferredPiggyback
            && let Some((name, ino)) = label.take()
        {
            self.next_map_seq = self.next_map_seq.wrapping_add(1).max(1);
            record_seq = self.next_map_seq;
            self.deferred_map_label = Some((record_seq, offset, name, ino));
        }

        let want_exec_memfd = pinned.is_none()
            && !scan_fast_svc
            && (prot & appine_engine::prot::EXEC) != 0
            && (flags & libc::MAP_PRIVATE as u32) != 0
            && aligned > 0
            && aligned <= EXEC_CACHE_MAX_SEG_BYTES;

        let mut effective_off = offset;
        let source = if want_exec_memfd {
            if let Some(cached) = exec_memfd_try_get(host_fd, offset, len) {
                effective_off = 0;
                MapFdSource::CachedExec(cached)
            } else {
                // Dup host_fd so cache population runs outside the kernel BKL in run_loop.
                let duped = unsafe { libc::fcntl(host_fd, libc::F_DUPFD_CLOEXEC, 0) };
                if duped < 0 {
                    return Err(Errno::EMFILE);
                }
                MapFdSource::DeferredExec(unsafe { OwnedFd::from_raw_fd(duped) })
            }
        } else {
            let duped = unsafe { libc::fcntl(host_fd, libc::F_DUPFD_CLOEXEC, 0) };
            if duped < 0 {
                return Err(Errno::EMFILE);
            }
            MapFdSource::Direct(unsafe { OwnedFd::from_raw_fd(duped) })
        };

        self.pending_action = Some(PendingAction::MapFd {
            addr,
            len,
            prot,
            flags,
            offset: effective_off,
            label,
            pinned,
            scan_fast_svc,
            source,
            record_seq,
        });
        Ok(())
    }

    pub(crate) fn stage_map_anon(&mut self, addr: u64, len: u64, prot: u32, flags: u32) {
        self.pending_action = Some(PendingAction::MapAnon {
            addr,
            len,
            prot,
            flags,
        });
    }

    pub(crate) fn stage_clone_thread(
        &mut self,
        child_slot: usize,
        stack: u64,
        tls: u64,
        flags: u64,
        child_vtid: i32,
        vfork_done: Option<Rc<Cell<bool>>>,
    ) {
        self.pending_action = Some(PendingAction::CloneThread {
            child_slot,
            stack,
            tls,
            flags,
            child_vtid,
            vfork_done,
        });
    }

    pub(crate) fn slot_idx(&self) -> usize {
        self.slot_idx
    }

    /// Terminates the old helper cleanly when `execve` replaces this task's address space.
    pub(crate) fn finish_for_exec(&mut self) {
        if self.in_rpc {
            let act = if self.is_vfork_child {
                ACT_EXIT_THREAD
            } else {
                ACT_EXIT_GROUP
            };
            self.reply_simple(act, 0, 0);
            self.in_rpc = false;
        }
    }

    fn reply_simple(&self, action: u32, ret: u64, aux0: u64) {
        let slot = unsafe { self.proc.shm.slot_mut(self.slot_idx) };
        slot.action = action;
        slot.ret = ret;
        slot.aux0 = aux0;
        slot.aux1 = 0;
        slot.aux2 = 0;
        slot.aux3 = 0;
        slot.aux_u32 = 0;
        wake_guest_slot(slot);
    }
}

/// Performs the synchronous `fork()` handshake with the parent helper (called outside BKL).
pub(crate) fn execute_fork(
    proc: &NativeProc,
    slot_idx: usize,
) -> Result<(Arc<NativeProc>, i32), Errno> {
    let child_shm = ShmMapping::create()?;
    let mut pair = [-1i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return Err(Errno::EAGAIN);
    }
    let child_host_ctrl = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let child_guest_ctrl = unsafe { OwnedFd::from_raw_fd(pair[1]) };

    proc.send_ctrl(
        &[0u8],
        &[child_shm.fd.as_raw_fd(), child_guest_ctrl.as_raw_fd()],
    )?;
    drop(child_guest_ctrl);

    // Tell parent helper to call host fork()
    {
        let slot = unsafe { proc.shm.slot_mut(slot_idx) };
        slot.action = ACT_FORK_PROC;
        slot.ret = 0;
        slot.aux0 = 0;
        slot.aux1 = 0;
        slot.aux2 = 0;
        slot.aux3 = 0;
        slot.aux_u32 = 0;
        wake_guest_slot(slot);
    }
    // Wait for parent helper's RPC_FORK_DONE carrying child_host_pid in aux0
    if !wait_slot_req(proc, slot_idx) {
        return Err(Errno::EAGAIN);
    }
    let slot = proc.shm.slot(slot_idx);
    let child_host_pid = slot.aux0 as i64;
    if child_host_pid <= 0 {
        let err = if child_host_pid < 0 {
            Errno((-child_host_pid) as i32)
        } else {
            Errno::EAGAIN
        };
        return Err(err);
    }
    let child_proc = NativeProc::new_forked(child_host_pid as i32, child_shm, child_host_ctrl);
    Ok((child_proc, child_host_pid as i32))
}

impl Drop for NativeThread {
    fn drop(&mut self) {
        if self.in_rpc {
            self.reply_simple(ACT_EXIT_THREAD, 0, 0);
            self.in_rpc = false;
        }
        self.proc.free_slot(self.slot_idx);
    }
}

fn wake_guest_slot(slot: &NativeSlot) {
    slot.state.store(SLOT_RESP_READY, Ordering::Release);
    if slot.guest_wait.load(Ordering::Acquire) != 0 {
        futex_wake(&slot.state, 1);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn host_cntvct() -> u64 {
    let v: u64;
    unsafe {
        std::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags));
    }
    v
}

#[cfg(target_arch = "aarch64")]
fn host_spin_ticks_us(us: u64) -> u64 {
    static FREQ: OnceLock<u64> = OnceLock::new();
    let frq = *FREQ.get_or_init(|| {
        let v: u64;
        unsafe {
            std::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        if v == 0 { 19_200_000 } else { v }
    });
    ((frq.saturating_mul(us)) / 1_000_000).max(32)
}

fn wait_slot_req(proc: &NativeProc, slot_idx: usize) -> bool {
    let slot = proc.shm.slot(slot_idx);
    #[cfg(target_arch = "aarch64")]
    let mut spin_ticks = host_spin_ticks_us(150);
    loop {
        if slot.state.load(Ordering::Acquire) == SLOT_REQ_READY {
            return true;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let deadline = host_cntvct().wrapping_add(spin_ticks);
            loop {
                for _ in 0..64 {
                    if slot.state.load(Ordering::Acquire) == SLOT_REQ_READY {
                        return true;
                    }
                    std::hint::spin_loop();
                }
                if host_cntvct().wrapping_sub(deadline) < (1u64 << 63) {
                    break;
                }
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            for _ in 0..2000 {
                if slot.state.load(Ordering::Acquire) == SLOT_REQ_READY {
                    return true;
                }
                std::hint::spin_loop();
            }
        }
        slot.host_wait.store(1, Ordering::Release);
        if slot.state.load(Ordering::Acquire) == SLOT_REQ_READY {
            slot.host_wait.store(0, Ordering::Relaxed);
            return true;
        }
        // Check if helper process is still alive before sleeping
        if proc.direct_child && !proc.reaped.load(Ordering::Acquire) {
            let mut st: libc::c_int = 0;
            let wr = unsafe { libc::waitpid(proc.host_pid, &mut st, libc::WNOHANG) };
            if wr == proc.host_pid {
                proc.exit_status.store(st, Ordering::Release);
                proc.reaped.store(true, Ordering::Release);
                slot.host_wait.store(0, Ordering::Relaxed);
                return slot.state.load(Ordering::Acquire) == SLOT_REQ_READY;
            }
        } else if proc.reaped.load(Ordering::Acquire)
            || unsafe { libc::kill(proc.host_pid, 0) } != 0
        {
            slot.host_wait.store(0, Ordering::Relaxed);
            return slot.state.load(Ordering::Acquire) == SLOT_REQ_READY;
        }
        // Bounded futex wait (200 ms) so an unexpected helper death never hangs forever
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 200_000_000,
        };
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                &slot.state as *const AtomicU32,
                libc::FUTEX_WAIT,
                SLOT_IDLE,
                &ts as *const libc::timespec,
                std::ptr::null::<u32>(),
                0u32,
            );
        }
        slot.host_wait.store(0, Ordering::Relaxed);
        #[cfg(target_arch = "aarch64")]
        {
            spin_ticks = host_spin_ticks_us(5);
        }
    }
}

// ---- Pre-forked single-threaded Zygote spawner ----

struct ZygoteClient {
    pid: i32,
    sock: OwnedFd,
    /// Keeps the dedicated parent thread alive for the lifetime of `ZygoteClient` so Linux's
    /// `PR_SET_PDEATHSIG` on the Zygote fires only when Appine exits or `ZygoteClient` drops,
    /// never when a transient task-pool worker thread exits.
    owner_tx: Option<std::sync::mpsc::SyncSender<()>>,
    owner_join: Option<std::thread::JoinHandle<()>>,
}

impl ZygoteClient {
    #[cfg(test)]
    fn from_parts(
        pid: i32,
        sock: OwnedFd,
        owner_tx: Option<std::sync::mpsc::SyncSender<()>>,
        owner_join: Option<std::thread::JoinHandle<()>>,
    ) -> Self {
        Self {
            pid,
            sock,
            owner_tx,
            owner_join,
        }
    }

    fn start(helper_cstr: &CStr) -> Result<Self, Errno> {
        let helper_owned = helper_cstr.to_owned();
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(i32, OwnedFd), Errno>>(1);
        let (stop_tx, stop_rx) = std::sync::mpsc::sync_channel::<()>(0);
        let handle = std::thread::Builder::new()
            .name("appine-zygote-owner".to_string())
            .spawn(move || {
                let mut pair = [-1i32; 2];
                if unsafe {
                    libc::socketpair(
                        libc::AF_UNIX,
                        libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                        0,
                        pair.as_mut_ptr(),
                    )
                } != 0
                {
                    let _ = init_tx.send(Err(Errno::EAGAIN));
                    return;
                }
                let host_sock = unsafe { OwnedFd::from_raw_fd(pair[0]) };
                let z_sock = unsafe { OwnedFd::from_raw_fd(pair[1]) };
                let z_raw = z_sock.as_raw_fd();
                let arg_zygote = c"--zygote";
                let argv: [*const libc::c_char; 3] =
                    [helper_owned.as_ptr(), arg_zygote.as_ptr(), std::ptr::null()];
                let envp: [*const libc::c_char; 1] = [std::ptr::null()];

                let pid = unsafe { libc::fork() };
                if pid < 0 {
                    let _ = init_tx.send(Err(Errno::EAGAIN));
                    return;
                }
                if pid == 0 {
                    if z_raw != NATIVE_FD_CTRL {
                        unsafe { libc::dup2(z_raw, NATIVE_FD_CTRL) };
                    } else {
                        unsafe { libc::fcntl(NATIVE_FD_CTRL, libc::F_SETFD, 0) };
                    }
                    unsafe { libc::close(NATIVE_FD_SHM) };
                    let cr = unsafe {
                        libc::syscall(436 /* SYS_close_range */, 5u32, u32::MAX, 0u32)
                    };
                    if cr != 0 {
                        for fd in 5..1024 {
                            unsafe { libc::close(fd) };
                        }
                    }
                    unsafe {
                        libc::execve(helper_owned.as_ptr(), argv.as_ptr(), envp.as_ptr());
                        libc::_exit(127);
                    }
                }
                drop(z_sock);
                if init_tx.send(Ok((pid, host_sock))).is_ok() {
                    // Stay alive until ZygoteClient drops so PR_SET_PDEATHSIG stays armed safely.
                    let _ = stop_rx.recv();
                }
            })
            .map_err(|_| Errno::EAGAIN)?;

        match init_rx.recv() {
            Ok(Ok((pid, sock))) => Ok(Self {
                pid,
                sock,
                owner_tx: Some(stop_tx),
                owner_join: Some(handle),
            }),
            Ok(Err(e)) => {
                drop(stop_tx);
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                drop(stop_tx);
                let _ = handle.join();
                Err(Errno::EAGAIN)
            }
        }
    }

    fn spawn(&self, shm_fd: RawFd, ctrl_fd: RawFd) -> Result<i32, Errno> {
        let req = ZygoteReq {
            magic: ZYGOTE_MAGIC,
            cmd: ZYGOTE_CMD_SPAWN,
        };
        let req_bytes = unsafe {
            std::slice::from_raw_parts(
                (&req as *const ZygoteReq).cast::<u8>(),
                std::mem::size_of::<ZygoteReq>(),
            )
        };
        send_ctrl_fds(self.sock.as_raw_fd(), req_bytes, &[shm_fd, ctrl_fd])?;
        let mut resp = ZygoteResp::default();
        let resp_bytes = unsafe {
            std::slice::from_raw_parts_mut(
                (&mut resp as *mut ZygoteResp).cast::<u8>(),
                std::mem::size_of::<ZygoteResp>(),
            )
        };
        recv_ctrl_exact(self.sock.as_raw_fd(), resp_bytes)?;
        if resp.child_pid > 0 {
            Ok(resp.child_pid)
        } else {
            Err(Errno(if resp.err > 0 { resp.err } else { libc::EAGAIN }))
        }
    }
}

impl Drop for ZygoteClient {
    fn drop(&mut self) {
        if self.pid > 0 {
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
            }
            let mut st: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(self.pid, &mut st, 0) };
                if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
        drop(self.owner_tx.take());
        if let Some(h) = self.owner_join.take() {
            let _ = h.join();
        }
    }
}

static ZYGOTE_SPAWNER: Mutex<Option<ZygoteClient>> = Mutex::new(None);

fn zygote_enabled() -> bool {
    if let Some(val) = std::env::var_os("APPINE_NATIVE_ZYGOTE")
        && let Some(b) = parse_toggle(val.as_encoded_bytes())
    {
        return b;
    }
    true
}

fn spawn_helper_direct(helper_cstr: &CStr, shm_raw: RawFd, gctrl_raw: RawFd) -> Result<i32, Errno> {
    let argv: [*const libc::c_char; 2] = [helper_cstr.as_ptr(), std::ptr::null()];
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(Errno::EAGAIN);
    }
    if pid == 0 {
        let mut c_fd = gctrl_raw;
        if c_fd == NATIVE_FD_SHM {
            c_fd = unsafe { libc::dup2(gctrl_raw, 10) };
        }
        if shm_raw != NATIVE_FD_SHM {
            unsafe { libc::dup2(shm_raw, NATIVE_FD_SHM) };
        } else {
            unsafe { libc::fcntl(NATIVE_FD_SHM, libc::F_SETFD, 0) };
        }
        if c_fd != NATIVE_FD_CTRL {
            unsafe { libc::dup2(c_fd, NATIVE_FD_CTRL) };
        } else {
            unsafe { libc::fcntl(NATIVE_FD_CTRL, libc::F_SETFD, 0) };
        }
        let cr = unsafe {
            libc::syscall(436 /* SYS_close_range */, 5u32, u32::MAX, 0u32)
        };
        if cr != 0 {
            for fd in 5..1024 {
                unsafe { libc::close(fd) };
            }
        }
        unsafe {
            libc::execve(helper_cstr.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    Ok(pid)
}

/// Spawns a fresh helper process via the pre-forked single-threaded Zygote (falling back to
/// direct `fork+execve` if disabled or unavailable). Returns `(host_pid, is_direct_child)`.
fn spawn_helper_process(
    helper_cstr: &CStr,
    shm_raw: RawFd,
    gctrl_raw: RawFd,
) -> Result<(i32, bool), Errno> {
    if zygote_enabled() {
        let mut guard = ZYGOTE_SPAWNER
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for _attempt in 0..2 {
            if guard.is_none() {
                match ZygoteClient::start(helper_cstr) {
                    Ok(client) => *guard = Some(client),
                    Err(_) => break,
                }
            }
            if let Some(client) = guard.as_ref() {
                match client.spawn(shm_raw, gctrl_raw) {
                    Ok(child_pid) => return Ok((child_pid, false)),
                    Err(_) => {
                        // Zygote died or socket broke: kill/reap it and retry once cleanly.
                        *guard = None;
                    }
                }
            }
        }
    }
    spawn_helper_direct(helper_cstr, shm_raw, gctrl_raw).map(|pid| (pid, true))
}

// ---- Spawning and bootstrapping a new native helper process ----

pub(crate) struct SpawnedNative {
    pub proc: Arc<NativeProc>,
    pub host_pid: i32,
    pub host_tid: i32,
    pub entry: u64,
    pub sp: u64,
    pub main_range: (u64, u64),
    pub interp: Option<(Vec<u8>, u64, u64)>,
    pub code: (u64, u64),
    pub data: (u64, u64),
    pub args_range: (u64, u64),
    pub env_range: (u64, u64),
    pub auxv: Rc<[u64]>,
}

/// Spawns `libappine_native_guest.so`, maps ELF + interpreter segments, builds and writes the
/// initial stack with real host `AT_HWCAP`/`AT_HWCAP2` (including SME1!), populates the immutable
/// ID cache, and arms seccomp (plus Fast-SVC load-time ELF `.text` rewriting when enabled).
/// Called OUTSIDE the BKL.
pub(crate) fn spawn_and_load(
    prepared: &Prepared<'_>,
    args: &Args<'_>,
    guest_tid: i32,
    initial_ids: [u32; 6],
    fast_svc: bool,
    reservation: ProcReservation,
) -> Result<SpawnedNative, LoadError> {
    let plan: NativeElfPlan = prepared.plan_native()?;
    let helper_cstr = helper_binary_path().ok_or(LoadError::Memory(Errno::ENOENT))?;

    let shm = ShmMapping::create().map_err(LoadError::Memory)?;
    let mut pair = [-1i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return Err(LoadError::Memory(Errno::EAGAIN));
    }
    let host_ctrl = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let guest_ctrl = unsafe { OwnedFd::from_raw_fd(pair[1]) };

    let shm_raw = shm.fd.as_raw_fd();
    let gctrl_raw = guest_ctrl.as_raw_fd();

    let (pid, direct_child) =
        spawn_helper_process(helper_cstr, shm_raw, gctrl_raw).map_err(LoadError::Memory)?;
    drop(guest_ctrl);

    // Wrap immediately in NativeProc so any early error kills/reaps `pid` and releases the reservation.
    let proc = NativeProc::new_with_reservation(pid, direct_child, shm, host_ctrl, reservation);
    proc.set_ids(initial_ids);
    let fast_flag = u64::from(fast_svc) * u64::from(BOOT_GO_FLAG_FAST_SVC);

    // 1. Receive BootHello from helper
    let mut hello = BootHello::default();
    let hello_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut hello as *mut BootHello).cast::<u8>(),
            std::mem::size_of::<BootHello>(),
        )
    };
    {
        let sock = proc.ctrl.lock().unwrap_or_else(PoisonError::into_inner);
        recv_ctrl_exact(sock.as_raw_fd(), hello_bytes).map_err(LoadError::Memory)?;
    }
    if hello.magic != NATIVE_SHM_MAGIC
        || hello.version != NATIVE_SHM_VERSION
        || hello.helper_base < GUEST_VA_LIMIT
    {
        crate::debug::log(format_args!(
            "native_exec: invalid BootHello (magic={:#x} base={:#x})",
            hello.magic, hello.helper_base
        ));
        return Err(LoadError::Memory(Errno::EINVAL));
    }

    let guest_hwcap = hello.hwcap;
    let guest_hwcap2 = hello.hwcap2 & !(HWCAP2_BTI | HWCAP2_MTE | HWCAP2_MTE3);
    HOST_HWCAP.store(guest_hwcap, Ordering::Relaxed);
    HOST_HWCAP2.store(guest_hwcap2, Ordering::Relaxed);

    // 2. Map every PT_LOAD segment of main ELF and interpreter ELF
    for seg in &plan.segments {
        let mut temp_memfd: Option<OwnedFd> = None;
        let send_fd = if seg.filesz > 0 {
            if let Some(ref f) = seg.host_file {
                Some(f.as_raw_fd())
            } else if let Some(ref data) = seg.fallback_bytes {
                let mfd: OwnedFd = appine_hal::memfd(c"appine-native-seg")
                    .map_err(|e| LoadError::Memory(Errno(e)))?
                    .into();
                let mut written = 0;
                while written < data.len() {
                    let n = appine_hal::pwrite(mfd.as_raw_fd(), &data[written..], written as u64)
                        .map_err(|e| LoadError::Memory(Errno(e)))?;
                    written += n;
                }
                let raw = mfd.as_raw_fd();
                temp_memfd = Some(mfd);
                Some(raw)
            } else {
                None
            }
        } else {
            None
        };

        let scan_seg = fast_svc && (seg.is_interp || seg.filesz <= 4 * 1024 * 1024);
        let msg = BootMsg {
            cmd: BOOT_CMD_MAP_SEG,
            prot: seg.prot,
            vaddr: seg.vaddr,
            memsz: seg.memsz,
            file_off: if temp_memfd.is_some() {
                0
            } else {
                seg.file_off
            },
            filesz: seg.filesz,
            aux0: if temp_memfd.is_some() || !scan_seg {
                0
            } else {
                fast_flag
            },
            aux1: 0,
        };
        send_boot_cmd(&proc, &msg, send_fd).map_err(LoadError::Memory)?;
        drop(temp_memfd);
    }

    // 3. Map main guest stack [STACK_TOP - STACK_SIZE, STACK_TOP)
    let stack_base = STACK_TOP - STACK_SIZE;
    let stack_msg = BootMsg {
        cmd: BOOT_CMD_MAP_STACK,
        prot: 3, // RW
        vaddr: stack_base,
        memsz: STACK_SIZE,
        ..BootMsg::default()
    };
    send_boot_cmd(&proc, &stack_msg, None).map_err(LoadError::Memory)?;

    // 4. Build initial stack + auxv with REAL host AT_HWCAP / AT_HWCAP2 (SME1!) & host vDSO
    let mut random = [0u8; 16];
    appine_hal::fill_random(&mut random).map_err(|e| LoadError::Memory(Errno(e)))?;

    let mut auxv = Vec::with_capacity(21);
    if hello.host_vdso != 0 {
        auxv.push((AT_SYSINFO_EHDR, hello.host_vdso));
    }
    auxv.extend_from_slice(&[
        (AT_MINSIGSTKSZ, crate::signal::MIN_SIGSTKSZ),
        (AT_HWCAP, guest_hwcap),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_CLKTCK, loader::CLOCK_TICKS),
        (AT_PHDR, plan.main_phdr),
        (AT_PHENT, 56),
        (AT_PHNUM, plan.main_phnum),
        (AT_BASE, plan.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, plan.main_entry),
        (AT_UID, args.ids[0] as u64),
        (AT_EUID, args.ids[1] as u64),
        (AT_GID, args.ids[2] as u64),
        (AT_EGID, args.ids[3] as u64),
        (AT_SECURE, args.secure as u64),
        (AT_RANDOM, 0),
        (AT_HWCAP2, guest_hwcap2),
        (AT_EXECFN, 0),
        (AT_PLATFORM, 0),
    ]);

    let stack_img = loader::build_native_stack(STACK_TOP, args, &auxv, &random)?;
    if stack_img.sp < stack_base {
        return Err(LoadError::ArgumentsTooLong);
    }
    vm_write(pid, stack_img.sp, &stack_img.bytes).map_err(LoadError::Memory)?;

    // 5. Send BOOT_CMD_GO -> helper arms sigaltstack, signal handlers, seccomp, and jumps to guest!
    let go_msg = BootMsg {
        cmd: BOOT_CMD_GO,
        prot: fast_flag as u32,
        vaddr: plan.entry,
        memsz: stack_img.sp,
        file_off: plan.main_end,
        filesz: MMAP_TOP,
        aux0: guest_tid as u64,
        aux1: SIGRET_STUB_VA,
    };
    send_boot_cmd(&proc, &go_msg, None).map_err(LoadError::Memory)?;

    Ok(SpawnedNative {
        proc,
        host_pid: pid,
        host_tid: hello.host_tid,
        entry: plan.entry,
        sp: stack_img.sp,
        main_range: (plan.main_start, plan.main_end),
        interp: plan
            .interp_path
            .zip(plan.interp_range)
            .map(|(p, (s, e))| (p, s, e)),
        code: plan.main_code,
        data: plan.main_data,
        args_range: stack_img.args,
        env_range: stack_img.env,
        auxv: stack_img.auxv,
    })
}

fn send_boot_cmd(proc: &NativeProc, msg: &BootMsg, fd: Option<RawFd>) -> Result<(), Errno> {
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (msg as *const BootMsg).cast::<u8>(),
            std::mem::size_of::<BootMsg>(),
        )
    };
    let sock = proc.ctrl.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(f) = fd {
        send_ctrl_fds(sock.as_raw_fd(), bytes, &[f])?;
    } else {
        send_ctrl_fds(sock.as_raw_fd(), bytes, &[])?;
    }
    let mut status = 0i32;
    let st_bytes =
        unsafe { std::slice::from_raw_parts_mut((&mut status as *mut i32).cast::<u8>(), 4) };
    recv_ctrl_exact(sock.as_raw_fd(), st_bytes)?;
    if status < 0 {
        return Err(Errno(-status));
    }
    Ok(())
}

// ---- Main per-thread Native Execution RPC Loop ----

pub(crate) enum NativeExit {
    Exit,
    ToDbt,
}

fn load_slot_into_cpu(slot: &NativeSlot, st: &mut CpuState) {
    if slot.regs_valid != 0 {
        st.x = slot.x;
        st.fpcr = slot.fpcr as u64;
        st.fpsr = slot.fpsr as u64;
        for i in 0..32 {
            st.v[i] = [slot.v[i * 2], slot.v[i * 2 + 1]];
        }
    } else {
        st.x[..6].copy_from_slice(&slot.args);
        st.x[8] = slot.nr;
    }
    st.sp = slot.sp;
    st.pc = slot.pc;
    st.tpidr_el0 = slot.tpidr;
    st.nzcv = slot.pstate & 0xf000_0000;
}

fn store_cpu_into_slot(st: &CpuState, slot: &mut NativeSlot) {
    slot.x = st.x;
    slot.sp = st.sp;
    slot.pc = st.pc;
    slot.tpidr = st.tpidr_el0;
    slot.pstate = crate::ptrace::pstate_of(st);
    slot.fpcr = st.fpcr as u32;
    slot.fpsr = st.fpsr as u32;
    for i in 0..32 {
        slot.v[i * 2] = st.v[i][0];
        slot.v[i * 2 + 1] = st.v[i][1];
    }
    slot.regs_valid = 1;
}

fn fault_sig_info(sig_nr: i32, addr: u64, si_code: i32, esr: u64) -> (Signal, SigInfo) {
    let sig = Signal::new(sig_nr).unwrap_or(Signal::SEGV);
    let c = if si_code != 0 {
        si_code
    } else {
        match sig {
            Signal::SEGV => code::SEGV_MAPERR,
            Signal::BUS => code::BUS_ADRERR,
            Signal::ILL => code::ILL_ILLOPC,
            Signal::TRAP => code::TRAP_BRKPT,
            _ => code::SI_KERNEL,
        }
    };
    (sig, SigInfo::fault(c, addr, esr))
}

struct MapAck {
    offset: u64,
    label: Option<(Option<Vec<u8>>, u64)>,
    pinned: Option<Arc<dyn crate::gpu::Mapping>>,
}

/// Runs a native guest thread until it exits or execs back into DBT.
pub(crate) fn run_loop(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    cpu: &mut Cpu,
    fast: &mut crate::syscall::fast::Fast,
) -> NativeExit {
    let entry = |doing, pc| Entry {
        tid: task.tid.get(),
        tgid: task.tgid,
        comm: task.comm.get(),
        doing,
        pc,
    };

    loop {
        let (proc, slot_idx, pending_fork) = {
            let mut nb = task.native.borrow_mut();
            let Some(nt) = nb.as_mut() else {
                return NativeExit::ToDbt;
            };
            let pf = std::mem::take(&mut nt.pending_fork_resume);
            (nt.proc.clone(), nt.slot_idx, pf)
        };

        // If this is a newly forked child, wait for its RPC_FORK_DONE, populate its immutable ID
        // cache, and reply ACT_RESUME(0).
        if pending_fork {
            if !wait_slot_req(&proc, slot_idx) {
                return NativeExit::Exit;
            }
            let htid = proc.shm.slot(slot_idx).host_tid.load(Ordering::Acquire);
            task.sync.set_native_ids(proc.host_pid(), htid);
            {
                let _k = shared.lock();
                let st = task.state.borrow();
                let g = st.group.borrow();
                let pid = g.pid_ns.vnr(g.tgid).unwrap_or(g.tgid) as u32;
                let ppid = g.pid_ns.vnr(g.ppid).unwrap_or(0) as u32;
                let c = &g.cred;
                proc.set_ids([
                    pid,
                    ppid,
                    c.uid_out(c.ruid),
                    c.uid_out(c.euid),
                    c.gid_out(c.rgid),
                    c.gid_out(c.egid),
                ]);
                fast.refresh(shared, task, &st);
            }
            let slot = unsafe { proc.shm.slot_mut(slot_idx) };
            slot.inline_flags = 0;
            slot.action = ACT_RESUME;
            slot.ret = 0;
            wake_guest_slot(slot);
        }

        // Wait outside the BKL for the helper thread to trap a syscall / kick / fault
        shared.resume_checks();
        task.sync.entry.leave();
        if !wait_slot_req(&proc, slot_idx) {
            // Helper process exited or was killed unexpectedly
            let wstatus = proc.exit_status.load(Ordering::Acquire);
            let slot = proc.shm.slot(slot_idx);
            let k = shared.lock();
            if !task.killed.get() {
                eprintln!(
                    "appine: native_exec: helper pid {} died (wstatus={:#x} last_op={} last_nr={} last_pc={:#x} last_sp={:#x}) for tid {}",
                    proc.host_pid(),
                    wstatus,
                    slot.op,
                    slot.nr,
                    slot.pc,
                    slot.sp,
                    task.tid.get()
                );
                let sig = if wstatus >= 0 && libc::WIFSIGNALED(wstatus) {
                    Signal::new(libc::WTERMSIG(wstatus)).unwrap_or(Signal::KILL)
                } else {
                    Signal::SEGV
                };
                task.exit_status.set(crate::process::ExitStatus::Signaled {
                    signal: sig,
                    core_dumped: false,
                    fault_addr: None,
                    pc: Some(slot.pc),
                });
            }
            drop(k);
            return NativeExit::Exit;
        }

        // Refresh host_tid (especially on first RPC of a cloned thread)
        let htid = proc.shm.slot(slot_idx).host_tid.load(Ordering::Acquire);
        if htid > 0 {
            task.sync.set_native_ids(proc.host_pid(), htid);
        }

        // BKL-free fast path for native path-stat and read-only fstat syscalls using inline buffers.
        {
            let slot = proc.shm.slot(slot_idx);
            if slot.op == RPC_SYSCALL
                && matches!(slot.nr, 48 | 78 | 79 | 80 | 291 | 439)
                && !task.killed.get()
            {
                let args = slot.args;
                let nr = slot.nr;
                let inline_path = if (slot.inline_flags & INLINE_FLAG_PATH_VALID) != 0
                    && (slot.inline_path_len as usize) < NATIVE_INLINE_PATH_MAX
                {
                    Some(&slot.inline_path[..slot.inline_path_len as usize])
                } else {
                    None
                };
                let mut out_buf = [0u8; NATIVE_FAST_OUT_MAX];
                if let Some((res, out)) =
                    fast.native_syscall(shared, task, nr, &args, inline_path, &mut out_buf)
                {
                    let slot_mut = unsafe { proc.shm.slot_mut(slot_idx) };
                    slot_mut.ret = match res {
                        Ok(v) => v,
                        Err(e) => e.to_syscall_return(),
                    };
                    match out {
                        crate::syscall::fast::NativeFastOut::Inline { va, len }
                            if res.is_ok() && len > 0 && len <= NATIVE_FAST_OUT_MAX =>
                        {
                            slot_mut.inline_out[..len].copy_from_slice(&out_buf[..len]);
                            slot_mut.inline_out_slices[0] = NativeInlineSlice {
                                va,
                                off: 0,
                                len: len as u16,
                                _pad: 0,
                            };
                            slot_mut.inline_out_cnt = 1;
                            slot_mut.inline_flags = INLINE_FLAG_OUT_VALID;
                        }
                        _ => {
                            slot_mut.inline_out_cnt = 0;
                            slot_mut.inline_flags = 0;
                        }
                    }
                    slot_mut.action = ACT_RESUME;
                    wake_guest_slot(slot_mut);
                    continue;
                }
            }
        }

        let (op, nr, fault_addr, fault_code, fault_esr, kick_restart, old_pc, old_sp, inline_hint) = {
            let slot = proc.shm.slot(slot_idx);
            load_slot_into_cpu(slot, cpu.state_mut());
            let hint = if slot.op == RPC_SYSCALL
                && (slot.inline_flags & INLINE_FLAG_PATH_VALID) != 0
                && (slot.inline_path_len as usize) < NATIVE_INLINE_PATH_MAX
                && matches!(slot.nr, 48 | 56 | 78 | 79 | 291 | 439)
            {
                Some((slot.args[1], slot.inline_path, slot.inline_path_len))
            } else {
                None
            };
            (
                slot.op,
                slot.nr,
                slot.args[0],
                slot.args[1] as i32,
                slot.args[2],
                slot.aux0,
                slot.pc,
                slot.sp,
                hint,
            )
        };

        let doing = match op {
            RPC_SYSCALL => Doing::Syscall(nr),
            RPC_FAULT => Doing::Fault,
            _ => Doing::Kick,
        };
        crate::kernel::doing(entry(doing, old_pc));
        task.sync.entry.enter(cpu.state(), op == RPC_SYSCALL);

        let mut clear_tid_for_exit = 0u64;
        let mut exit_is_group = false;
        let mut pending_action: Option<PendingAction> = None;
        let mut staged_inline_out: Option<([NativeInlineSlice; NATIVE_INLINE_MAX_SLICES], u8)> =
            None;

        let flow = crate::bug::catch(|| {
            let k = shared.lock();
            let mut deferred_label = None;
            if let Some(nt) = task.native.borrow_mut().as_mut() {
                nt.in_rpc = true;
                if let Some((seq, _, _, _)) = &nt.deferred_map_label
                    && proc.shm.slot(slot_idx).last_map_seq.load(Ordering::Acquire) == *seq
                {
                    deferred_label = nt.deferred_map_label.take();
                }
            }
            let mut state = task.state.borrow_mut();
            if let Some((_, off, name, ino)) = deferred_label {
                let slot = proc.shm.slot(slot_idx);
                let va = slot.last_map_va as i64;
                if va >= 0 {
                    state.mm.borrow_mut().native_record_map(
                        va as u64,
                        slot.last_map_len,
                        off,
                        name,
                        ino,
                        None,
                    );
                }
            }
            let mut cx = Cx::new(shared, k, task, &mut state);
            let flow = if cx.task.killed.get() {
                Flow::Exit
            } else {
                match op {
                    RPC_SYSCALL => {
                        *cx.task.native_inline_path.borrow_mut() = inline_hint;
                        *cx.task.native_last_stat_out.borrow_mut() = None;
                        cx.task.native_last_stat_ovl_mnt.set(None);
                        let inline_io =
                            NativeInlineIo::from_slot(unsafe { proc.shm.slot_mut(slot_idx) });
                        *cx.task.native_inline_io.borrow_mut() = inline_io;
                        cx.task.native_inline_active.set(true);
                        let _inline_guard = InlineIoGuard(cx.task);
                        let f = syscall::dispatch(&mut cx, cpu);
                        {
                            let io_after = cx.task.native_inline_io.borrow();
                            if io_after.out_cnt > 0 {
                                staged_inline_out = Some((io_after.out_slices, io_after.out_cnt));
                            }
                        }
                        drop(_inline_guard);
                        *cx.task.native_inline_path.borrow_mut() = None;
                        let stat_out = cx.task.native_last_stat_out.borrow_mut().take();
                        let stat_ovl_mnt = cx.task.native_last_stat_ovl_mnt.take();
                        let cache_eligible = !fast.is_traced()
                            && !cx.task.syscall_traced.load(Ordering::Relaxed)
                            && !cx.task.stepping.load(Ordering::Relaxed)
                            && !cx.task.seccomp_on.load(Ordering::Relaxed);
                        if cache_eligible
                            && matches!(f, Flow::Continue)
                            && nr == 80
                            && cpu.state().x[0] == 0
                            && cx.cred().in_init_user_ns()
                            && let Some(bytes) = stat_out.as_deref()
                            && let Ok(arr) = <[u8; 128]>::try_from(bytes)
                            && let Ok(file) = cx.fds().get(proc.shm.slot(slot_idx).args[0] as i32)
                        {
                            let fb = file.borrow();
                            if !fb.pseudo
                                && !fb.writable()
                                && matches!(fb.kind, crate::fd::FileKind::Regular { .. })
                                && let Some(ovl) = fb.ovl
                            {
                                shared.ovl_stat().insert_fstat(u64::from(fb.mnt), ovl, arr);
                            }
                        }
                        if cache_eligible
                            && matches!(f, Flow::Continue)
                            && matches!(nr, 48 | 78 | 79 | 291 | 439)
                            && let Some((_, ref pbuf, plen)) = inline_hint
                            && let Some(key) = fast.ovl_cache_key(
                                nr,
                                &proc.shm.slot(slot_idx).args,
                                Some(&pbuf[..plen as usize]),
                            )
                        {
                            let raw_ret = cpu.state().x[0] as i64;
                            if (-4095..0).contains(&raw_ret) {
                                let err = Errno((-raw_ret) as i32);
                                if matches!(
                                    err,
                                    Errno::ENOENT
                                        | Errno::ENOTDIR
                                        | Errno::EACCES
                                        | Errno::EINVAL
                                        | Errno::ELOOP
                                ) {
                                    shared
                                        .ovl_stat()
                                        .insert(key, crate::syscall::fast::OvlStatVal::Err(err));
                                }
                            } else if raw_ret >= 0 && stat_ovl_mnt == Some(key.root_mnt) {
                                match nr {
                                    48 | 439 if raw_ret == 0 => {
                                        shared
                                            .ovl_stat()
                                            .insert(key, crate::syscall::fast::OvlStatVal::OkNoOut);
                                    }
                                    78 | 79 | 291 => {
                                        if let Some(bytes) = stat_out {
                                            shared.ovl_stat().insert(
                                                key,
                                                crate::syscall::fast::OvlStatVal::OkBytes(
                                                    bytes.into_boxed_slice(),
                                                ),
                                            );
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        // Refresh cached credential IDs after any cred/ns-mutating syscall.
                        if matches!(nr, 144..=152 | 97 | 268)
                            && let Some(nt) = cx.task.native.borrow().as_ref()
                        {
                            let c = cx.cred();
                            nt.proc().update_creds(
                                c.uid_out(c.ruid),
                                c.uid_out(c.euid),
                                c.gid_out(c.rgid),
                                c.gid_out(c.egid),
                            );
                        }
                        f
                    }
                    RPC_KICK => {
                        if kick_restart != 0 {
                            let st = cpu.state_mut();
                            st.orig_x0 = fault_addr;
                            st.x[0] = Errno::ERESTARTSYS.to_syscall_return();
                            signal::deliver(&mut cx, cpu, true)
                        } else {
                            signal::deliver(&mut cx, cpu, false)
                        }
                    }
                    RPC_FAULT => {
                        let (sig, info) =
                            fault_sig_info(nr as i32, fault_addr, fault_code, fault_esr);
                        signal::show_unhandled(&mut cx, cpu, sig, info.esr, "native fault");
                        signal::force(&mut cx, sig, info);
                        signal::deliver(&mut cx, cpu, false)
                    }
                    _ => Flow::Continue,
                }
            };
            if let Flow::Exit = flow {
                clear_tid_for_exit = cx.t.clear_child_tid;
                exit_is_group = cx.t.group.borrow().threads.len() <= 1
                    && cx
                        .task
                        .native
                        .borrow()
                        .as_ref()
                        .is_none_or(|n| !n.is_vfork_child);
                crate::syscall::flush_at_exit(&mut cx);
            } else if let Flow::Continue = flow {
                fast.refresh(shared, cx.task, cx.t);
                if let Some(nt) = cx.task.native.borrow_mut().as_mut() {
                    pending_action = nt.pending_action.take();
                }
            } else if let Flow::Exec = flow {
                fast.refresh(shared, cx.task, cx.t);
            }
            flow
        });

        let flow = flow.unwrap_or_else(|| {
            task.sleeping.store(false, Ordering::SeqCst);
            crate::bug::kill(
                &shared.lock(),
                task,
                old_pc,
                format_args!("kernel panic in native syscall {nr}"),
            );
            Flow::Exit
        });

        match flow {
            Flow::Exit => {
                // Reply ACT_EXIT_THREAD (waking clear_child_tid host futex!) or ACT_EXIT_GROUP
                if let Some(nt) = task.native.borrow_mut().as_mut()
                    && nt.in_rpc
                {
                    let act = if exit_is_group {
                        ACT_EXIT_GROUP
                    } else {
                        ACT_EXIT_THREAD
                    };
                    nt.reply_simple(act, 0, clear_tid_for_exit);
                    nt.in_rpc = false;
                }
                task.sync.clear_native_ids();
                return NativeExit::Exit;
            }
            Flow::Exec => {
                // `execve` already replied ACT_EXIT_* to the old helper and installed the new one
                // (or cleared `native` if switching back to DBT).
                if !task.native_exec.get() {
                    task.sync.clear_native_ids();
                    return NativeExit::ToDbt;
                }
                continue;
            }
            Flow::Continue => {
                let mut vfork_wait: Option<(Rc<Cell<bool>>, i32)> = None;
                let mut map_ack: Option<MapAck> = None;
                {
                    if let Some(nt) = task.native.borrow_mut().as_mut() {
                        nt.in_rpc = false;
                    }
                    let slot = unsafe { proc.shm.slot_mut(slot_idx) };
                    if pending_action.is_some()
                        && let Some((slices, cnt)) = staged_inline_out.take()
                    {
                        let _ = flush_staged_inline_out(
                            proc.host_pid(),
                            &slot.inline_out,
                            &slices,
                            cnt,
                        );
                    }
                    match pending_action {
                        Some(PendingAction::MapFd {
                            addr,
                            len,
                            prot,
                            flags,
                            mut offset,
                            label,
                            pinned,
                            scan_fast_svc,
                            source,
                            record_seq,
                        }) => {
                            let (cached_keep, direct_keep, fd_to_send, exec_memfd) = match source {
                                MapFdSource::CachedExec(cached) => {
                                    let raw = cached.as_raw_fd();
                                    (Some(cached), None, raw, true)
                                }
                                MapFdSource::DeferredExec(src_fd) => {
                                    // Populate sealed memfd strictly outside the kernel BKL!
                                    match exec_memfd_get_or_create(src_fd.as_raw_fd(), offset, len)
                                    {
                                        Ok(cached) => {
                                            offset = 0;
                                            let raw = cached.as_raw_fd();
                                            (Some(cached), None, raw, true)
                                        }
                                        Err(_) => {
                                            let raw = src_fd.as_raw_fd();
                                            (None, Some(src_fd), raw, false)
                                        }
                                    }
                                }
                                MapFdSource::Direct(src_fd) => {
                                    let raw = src_fd.as_raw_fd();
                                    (None, Some(src_fd), raw, false)
                                }
                            };
                            let mut aux_flags = prot & 7;
                            if pinned.is_some() {
                                aux_flags |= MAP_FD_FLAG_PINNED
                                    | MAP_FD_FLAG_NO_REWRITE
                                    | MAP_FD_FLAG_ACK_VA;
                                map_ack = Some(MapAck {
                                    offset,
                                    label,
                                    pinned,
                                });
                            } else {
                                if !scan_fast_svc {
                                    aux_flags |= MAP_FD_FLAG_NO_REWRITE;
                                }
                                if exec_memfd {
                                    aux_flags |= MAP_FD_FLAG_EXEC_MEMFD;
                                }
                            }
                            // Hold proc.ctrl across send_ctrl_fds + wake_guest_slot so multithreaded
                            // mmap() calls enqueue FDs and wake slots in matching order, and never
                            // issue ACT_MAP_FD if send_ctrl_fds fails.
                            let send_res = {
                                let sock = proc.ctrl.lock().unwrap_or_else(PoisonError::into_inner);
                                let res = send_ctrl_fds(sock.as_raw_fd(), &[0u8], &[fd_to_send]);
                                if res.is_ok() {
                                    slot.action = ACT_MAP_FD;
                                    slot.aux_u32 = aux_flags;
                                    slot.aux0 = addr;
                                    slot.aux1 = len;
                                    slot.aux2 = offset;
                                    slot.aux3 = flags as u64;
                                    slot.aux4 = record_seq;
                                    wake_guest_slot(slot);
                                }
                                res
                            };
                            drop(cached_keep);
                            drop(direct_keep);
                            if let Err(err) = send_res {
                                map_ack = None;
                                slot.action = ACT_RESUME;
                                slot.ret = (-(err.0 as i64)) as u64;
                                slot.aux0 = 0;
                                slot.aux1 = 0;
                                slot.aux2 = 0;
                                slot.aux3 = 0;
                                slot.aux_u32 = 0;
                                wake_guest_slot(slot);
                            }
                        }
                        Some(PendingAction::MapAnon {
                            addr,
                            len,
                            prot,
                            flags,
                        }) => {
                            slot.action = ACT_MAP_ANON;
                            slot.aux_u32 = prot;
                            slot.aux0 = addr;
                            slot.aux1 = len;
                            slot.aux3 = flags as u64;
                            wake_guest_slot(slot);
                        }
                        Some(PendingAction::CloneThread {
                            child_slot,
                            stack,
                            tls,
                            flags,
                            child_vtid,
                            vfork_done,
                        }) => {
                            if vfork_done.is_some() {
                                // vfork child has a distinct guest pid while sharing parent's helper.
                                proc.set_id_valid(false);
                            }
                            slot.action = ACT_CLONE_THREAD;
                            slot.aux_u32 = child_slot as u32;
                            slot.aux0 = stack;
                            slot.aux1 = tls;
                            slot.aux2 = flags;
                            slot.aux3 = u64::from(vfork_done.is_some());
                            slot.ret = child_vtid as u64;
                            wake_guest_slot(slot);
                            if let Some(done) = vfork_done {
                                vfork_wait = Some((done, child_vtid));
                            }
                        }
                        None => {
                            let cur = cpu.state();
                            let redirected = (op == RPC_SYSCALL && nr == 139)
                                || cur.pc != old_pc
                                || cur.sp != old_sp;
                            if redirected {
                                if let Some((slices, cnt)) = staged_inline_out.take()
                                    && flush_staged_inline_out(
                                        proc.host_pid(),
                                        &slot.inline_out,
                                        &slices,
                                        cnt,
                                    )
                                    .is_err()
                                {
                                    cpu.state_mut().x[0] = Errno::EFAULT.to_syscall_return();
                                }
                                slot.inline_flags = 0;
                                slot.inline_out_cnt = 0;
                                store_cpu_into_slot(cpu.state(), slot);
                                slot.action = if op == RPC_SYSCALL && nr == 139 {
                                    ACT_SIGRETURN
                                } else {
                                    ACT_DELIVER_SIG
                                };
                            } else {
                                if let Some((slices, cnt)) = staged_inline_out.take() {
                                    slot.inline_out_slices = slices;
                                    slot.inline_out_cnt = cnt;
                                    slot.inline_flags = INLINE_FLAG_OUT_VALID;
                                } else {
                                    slot.inline_flags = 0;
                                    slot.inline_out_cnt = 0;
                                }
                                slot.action = ACT_RESUME;
                                slot.ret = cur.x[0];
                            }
                            wake_guest_slot(slot);
                        }
                    }
                }

                // Wait for helper's RPC_MAP_DONE to record exact VA label + pinned GPU/audio mapping.
                if let Some(MapAck {
                    offset,
                    label,
                    pinned,
                }) = map_ack
                {
                    if !wait_slot_req(&proc, slot_idx) {
                        return NativeExit::Exit;
                    }
                    let (map_op, map_res, map_len) = {
                        let slot = proc.shm.slot(slot_idx);
                        (slot.op, slot.aux0 as i64, slot.aux1)
                    };
                    if map_op == RPC_MAP_DONE && map_res >= 0 {
                        let _k = shared.lock();
                        let (name, ino) = label.unwrap_or((None, 0));
                        task.state.borrow_mut().mm.borrow_mut().native_record_map(
                            map_res as u64,
                            map_len,
                            offset,
                            name,
                            ino,
                            pinned,
                        );
                    }
                    let slot = unsafe { proc.shm.slot_mut(slot_idx) };
                    slot.inline_flags = 0;
                    slot.action = ACT_RESUME;
                    slot.ret = map_res as u64;
                    wake_guest_slot(slot);
                }

                // If CLONE_VFORK: wait for helper's RPC_VFORK_WAIT (child thread spawned), then
                // sleep under BKL until child calls execve or _exit, then resume parent!
                if let Some((done, child_vtid)) = vfork_wait {
                    if !wait_slot_req(&proc, slot_idx) {
                        proc.set_id_valid(true);
                        return NativeExit::Exit;
                    }
                    let waited = {
                        let k = shared.lock();
                        let mut state = task.state.borrow_mut();
                        let mut cx = Cx::new(shared, k, task, &mut state);
                        crate::cgroup::enter_frozen(&cx);
                        let r = loop {
                            if done.get() || cx.task.killed.get() {
                                break Ok(());
                            }
                            if let Err(e) = cx.wait_alone(None) {
                                break Err(e);
                            }
                        };
                        if !cx.t.group.borrow().frozen {
                            cx.task.frozen.set(false);
                        }
                        r
                    };
                    proc.set_id_valid(true);
                    if task.killed.get() || waited.is_err() {
                        let slot = unsafe { proc.shm.slot_mut(slot_idx) };
                        slot.action = ACT_EXIT_THREAD;
                        slot.aux0 = 0;
                        wake_guest_slot(slot);
                        return NativeExit::Exit;
                    }
                    let slot = unsafe { proc.shm.slot_mut(slot_idx) };
                    slot.inline_flags = 0;
                    slot.action = ACT_RESUME;
                    slot.ret = child_vtid as u64;
                    wake_guest_slot(slot);
                }
            }
        }
    }
}

// ---- Unified /proc/<pid>/maps mirroring for native processes ----

/// Formats `/proc/<pid>/maps` for a native helper process by reading the host kernel's live
/// `/proc/<host_pid>/maps`, keeping strictly guest VMAs (`< GUEST_VA_LIMIT`), hiding helper
/// stubs, and overlaying Appine guest paths/inodes from `mm`.
pub(crate) fn read_proc_maps(host_pid: i32, mm: &crate::mm::Mm) -> String {
    let raw = std::fs::read_to_string(format!("/proc/{host_pid}/maps")).unwrap_or_default();
    filter_and_overlay_proc_maps(&raw, mm)
}

fn filter_and_overlay_proc_maps(raw: &str, mm: &crate::mm::Mm) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else {
            continue;
        };
        let Some(perms) = parts.next() else {
            continue;
        };
        let Some(host_off) = parts.next() else {
            continue;
        };
        let Some(host_dev) = parts.next() else {
            continue;
        };
        let Some(host_ino) = parts.next() else {
            continue;
        };
        let Some((s_str, e_str)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(s_str, 16),
            u64::from_str_radix(e_str, 16),
        ) else {
            continue;
        };
        if start >= GUEST_VA_LIMIT || end > GUEST_VA_LIMIT {
            continue;
        }
        if start == SIGRET_STUB_VA && end == SIGRET_STUB_VA + PAGE_SIZE {
            continue;
        }
        if let Some((entry_start, entry)) = mm.native_label_for(start, end) {
            let off = entry
                .offset
                .saturating_add(start.saturating_sub(entry_start));
            let dev = if entry.ino != 0 { "08:01" } else { "00:00" };
            let prefix = format!(
                "{start:08x}-{end:08x} {perms} {off:08x} {dev} {} ",
                entry.ino
            );
            match &entry.name {
                Some(name) => {
                    let name = String::from_utf8_lossy(name);
                    let _ = writeln!(out, "{prefix:<73}{name}");
                }
                None => {
                    let _ = writeln!(out, "{prefix}");
                }
            }
        } else {
            let prefix = format!("{start:08x}-{end:08x} {perms} {host_off} {host_dev} {host_ino} ");
            let _ = writeln!(out, "{prefix}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_exec_defaults_auto_and_honors_envp_overrides() {
        // Default when unset or empty is Auto with MAX_PROCS=16
        assert_eq!(mode_for_envp(&[]), NativeMode::Auto);
        assert_eq!(
            mode_for_envp(&[b"APPINE_NATIVE_EXEC=".to_vec()]),
            NativeMode::Auto
        );
        assert!(enabled_for_envp(&[]));

        // Explicit Always overrides: 1, true, on, all
        for val in [b"1".as_slice(), b"true", b"on", b"all", b"ALL"] {
            let entry = [b"APPINE_NATIVE_EXEC=".as_slice(), val].concat();
            assert_eq!(
                mode_for_envp(std::slice::from_ref(&entry)),
                NativeMode::Always
            );
            assert!(enabled_for_envp(std::slice::from_ref(&entry)));
        }

        // Explicit Disabled escape hatches: 0, false, off, disabled
        for val in [b"0".as_slice(), b"false", b"off", b"disabled", b"DISABLED"] {
            let entry = [b"APPINE_NATIVE_EXEC=".as_slice(), val].concat();
            assert_eq!(
                mode_for_envp(std::slice::from_ref(&entry)),
                NativeMode::Disabled
            );
            assert!(!enabled_for_envp(std::slice::from_ref(&entry)));
        }

        // Explicit Auto and last-entry-wins precedence
        assert_eq!(
            mode_for_envp(&[b"APPINE_NATIVE_EXEC=auto".to_vec()]),
            NativeMode::Auto
        );
        assert_eq!(
            mode_for_envp(&[
                b"APPINE_NATIVE_EXEC=1".to_vec(),
                b"APPINE_NATIVE_EXEC=0".to_vec(),
            ]),
            NativeMode::Disabled
        );
        assert_eq!(
            mode_for_envp(&[
                b"APPINE_NATIVE_EXEC=0".to_vec(),
                b"APPINE_NATIVE_EXEC=auto".to_vec(),
            ]),
            NativeMode::Auto
        );

        // Fast-SVC defaults on, honors explicit disable for A/B testing
        assert!(fast_svc_enabled(&[]));
        assert!(!fast_svc_enabled(&[b"APPINE_NATIVE_FAST_SVC=0".to_vec()]));
        assert!(fast_svc_enabled(&[b"APPINE_NATIVE_FAST_SVC=1".to_vec()]));

        // Auto mode keeps tiny shells, coreutils, and system/session plumbing in DBT
        for skipped in [
            b"/bin/sh".as_slice(),
            b"/usr/bin/bash",
            b"/bin/dash",
            b"/bin/busybox",
            b"/usr/bin/env",
            b"/bin/true",
            b"/bin/false",
            b"/usr/bin/dirname",
            b"/usr/bin/basename",
            b"/usr/bin/cat",
            b"/usr/bin/dbus-daemon",
            b"/lib/systemd/systemd-journald",
            b"/usr/bin/dockerd",
            b"/usr/bin/containerd",
            b"/usr/bin/containerd-shim-runc-v2",
            b"/usr/bin/kded6",
            b"/usr/libexec/xdg-desktop-portal-kde",
            b"/usr/bin/pipewire",
        ] {
            assert!(
                !is_auto_eligible(skipped),
                "expected DBT for {}",
                String::from_utf8_lossy(skipped)
            );
        }

        // Auto mode runs compilers, runtimes, benchmarks, and GUI/Wayland/Vulkan/KDE apps natively
        for native in [
            b"/usr/bin/gcc".as_slice(),
            b"/usr/bin/clang-19",
            b"/usr/bin/rustc",
            b"/usr/bin/cargo",
            b"/usr/bin/ld",
            b"/usr/bin/python3",
            b"/usr/bin/node",
            b"/usr/bin/java",
            b"/usr/bin/sqlite3",
            b"/usr/bin/openssl",
            b"/usr/local/bin/geekbench_aarch64",
            b"/usr/local/bin/diag-arm64",
            b"/usr/local/bin/vk_venus_probe_arm64",
            b"/usr/bin/kwin_wayland",
            b"/usr/bin/plasmashell",
            b"/usr/bin/foot",
            b"/usr/bin/kalk",
        ] {
            assert!(
                is_auto_eligible(native),
                "expected native for {}",
                String::from_utf8_lossy(native)
            );
        }

        // Max procs default is 16, 0 means unlimited
        assert_eq!(max_native_procs(&[]), 16);
        assert_eq!(
            max_native_procs(&[b"APPINE_NATIVE_MAX_PROCS=8".to_vec()]),
            8
        );
        assert_eq!(
            max_native_procs(&[b"APPINE_NATIVE_MAX_PROCS=0".to_vec()]),
            0
        );
    }

    #[test]
    fn proc_reservation_enforces_cap_and_releases_on_drop() {
        let base = ACTIVE_PROCS.load(Ordering::Acquire);
        let cap = base + 2;
        let r1 = ProcReservation::try_acquire(cap).expect("slot 1");
        let r2 = ProcReservation::try_acquire(cap).expect("slot 2");
        assert!(
            ProcReservation::try_acquire(cap).is_none(),
            "3rd acquisition must gracefully fall back to DBT when cap reached"
        );
        // Unlimited cap=0 still succeeds
        let r_unlim = ProcReservation::try_acquire(0).expect("unlimited");
        drop(r_unlim);
        drop(r1);
        let r3 = ProcReservation::try_acquire(cap).expect("slot freed after drop");
        drop(r2);
        drop(r3);
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base);
    }

    #[test]
    fn shm_id_cache_updates_and_invalidates_cleanly() {
        let shm = ShmMapping::create().expect("memfd shm");
        assert_eq!(shm.hdr().id_valid.load(Ordering::Acquire), 0);
        let pair = {
            let mut fds = [-1i32; 2];
            assert_eq!(
                unsafe {
                    libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr())
                },
                0
            );
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        };
        let res = ProcReservation::try_acquire(0).unwrap();
        let proc = NativeProc::new_with_reservation(0, false, shm, pair.0, res);
        proc.set_ids([42, 7, 1000, 1000, 1000, 1000]);
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 1);
        assert_eq!(proc.shm.hdr().ids[0].load(Ordering::Acquire), 42);
        assert_eq!(proc.shm.hdr().ids[1].load(Ordering::Acquire), 7);

        proc.update_ppid(1);
        assert_eq!(proc.shm.hdr().ids[1].load(Ordering::Acquire), 1);

        proc.update_creds(0, 0, 0, 0);
        assert_eq!(proc.shm.hdr().ids[2].load(Ordering::Acquire), 0);
        assert_eq!(proc.shm.hdr().ids[3].load(Ordering::Acquire), 0);

        proc.set_id_valid(false);
        assert_eq!(proc.shm.hdr().id_valid.load(Ordering::Acquire), 0);
        drop(proc);
        drop(pair.1);
    }

    #[test]
    fn proc_maps_filter_hides_helper_overlays_guest_labels_and_drops_pinned_mapping() {
        struct DropTracker {
            base: NonNull<u8>,
            dropped: Arc<AtomicBool>,
        }
        unsafe impl Send for DropTracker {}
        unsafe impl Sync for DropTracker {}
        unsafe impl crate::gpu::Mapping for DropTracker {
            fn base(&self) -> NonNull<u8> {
                self.base
            }
            fn size(&self) -> usize {
                4096
            }
        }
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let mapping: Arc<dyn crate::gpu::Mapping> = Arc::new(DropTracker {
            base: NonNull::dangling(),
            dropped: dropped.clone(),
        });

        let mut mm = crate::mm::Mm::new();
        mm.set_native(12345);
        mm.native_record_map(
            0x0400000000,
            0x20000,
            0,
            Some(b"/usr/bin/demo".to_vec()),
            99,
            None,
        );
        mm.native_record_map(
            0x36fff00000,
            0x10000,
            0,
            Some(b"/dev/dri/renderD128".to_vec()),
            777,
            Some(mapping),
        );

        let fake_host_maps = "\
0400000000-0400010000 r-xp 00000000 00:00 0 \n\
36fff00000-36fff10000 rw-s 00000000 00:01 1234 /memfd:venus\n\
3ff8000000-3ff8001000 r-xp 00000000 00:00 0 \n\
55a0000000-55a0010000 r-xp 00000000 fd:00 555 /data/app/libappine_native_guest.so\n";

        let rendered = filter_and_overlay_proc_maps(fake_host_maps, &mm);
        assert!(rendered.contains("/usr/bin/demo"));
        assert!(rendered.contains("/dev/dri/renderD128"));
        assert!(!rendered.contains("libappine_native_guest.so"));
        assert!(!rendered.contains("3ff8000000"));
        assert!(!dropped.load(Ordering::SeqCst));

        // Unmapping the pinned GPU VA releases Arc<dyn Mapping> immediately
        mm.native_unmap(0x36fff00000, 0x10000);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn fast_svc_arm64_branch_range_and_skip_pattern_invariants() {
        const SVC0: u32 = 0xd400_0001;
        const MOV_X8_SIGRET: u32 = 0xd280_1168;
        const MOV_X8_CLONE: u32 = 0xd280_1b88;
        const MOV_X8_CLONE3: u32 = 0xd280_3668;

        let should_patch = |words: &[u32], idx: usize| -> bool {
            if words[idx] != SVC0 {
                return false;
            }
            if idx > 0 && matches!(words[idx - 1], MOV_X8_SIGRET | MOV_X8_CLONE | MOV_X8_CLONE3) {
                return false;
            }
            true
        };

        let sample = [
            0xd280_1588,
            SVC0, // mov x8, #172 (getpid); svc #0 -> PATCH
            MOV_X8_SIGRET,
            SVC0, // rt_sigreturn -> SKIP
            MOV_X8_CLONE,
            SVC0, // clone -> SKIP
            MOV_X8_CLONE3,
            SVC0,        // clone3 -> SKIP
            0xd503_201f, // nop -> SKIP
        ];
        assert!(should_patch(&sample, 1));
        assert!(!should_patch(&sample, 3));
        assert!(!should_patch(&sample, 5));
        assert!(!should_patch(&sample, 7));
        assert!(!should_patch(&sample, 8));

        // Verify signed 26-bit AArch64 B/BL range bounds (+/-128 MiB)
        let in_range = |pc: u64, target: u64| -> bool {
            let diff = target.wrapping_sub(pc) as i64;
            (diff & 3) == 0 && (-(1i64 << 27)..(1i64 << 27)).contains(&diff)
        };
        assert!(in_range(0x1000_0000, 0x17ff_fffc));
        assert!(!in_range(0x1000_0000, 0x1800_0000));
        assert!(in_range(0x1800_0000, 0x1000_0000));
        assert!(!in_range(0x1800_0000, 0x0fff_fffc));
    }

    #[test]
    fn process_vm_read_write_and_cstr_work_on_self() {
        let pid = std::process::id() as i32;
        let mut buf = [0u8; 64];
        let src = b"hello-native-backend\0trailing";
        buf[..src.len()].copy_from_slice(src);
        let addr = buf.as_ptr() as u64;

        let mut dst = [0u8; 20];
        vm_read(pid, addr, &mut dst).unwrap();
        assert_eq!(&dst, b"hello-native-backend");

        let s = vm_read_cstr(pid, addr, 64).unwrap();
        assert_eq!(s, b"hello-native-backend");

        let mut small = [0u8; 32];
        let n = vm_read_cstr_into(pid, addr, &mut small, 64).unwrap();
        assert_eq!(n, Some(20));
        assert_eq!(&small[..20], b"hello-native-backend");

        vm_write(pid, addr, b"WORLD").unwrap();
        assert_eq!(&buf[..5], b"WORLD");
    }

    #[test]
    fn lightweight_denylist_excludes_udisksd_geoclue_agent_and_fusermount3() {
        for skipped in [
            b"/usr/libexec/udisks2/udisksd".as_slice(),
            b"/usr/libexec/geoclue-2.0/demos/agent",
            b"/usr/libexec/geoclue",
            b"/usr/bin/fusermount3",
        ] {
            assert!(
                !is_auto_eligible(skipped),
                "expected DBT for idle daemon {}",
                String::from_utf8_lossy(skipped)
            );
        }
        // Unrelated user binary named "agent" must remain eligible
        assert!(is_auto_eligible(b"/usr/local/bin/agent"));
    }

    #[test]
    fn fast_svc_lib_filter_scans_only_libc_and_ld_linux() {
        for scan in [
            b"/usr/lib/libc.so.6".as_slice(),
            b"/lib/aarch64-linux-gnu/libc.so.6",
            b"/lib/libc-2.38.so",
            b"/lib/ld-linux-aarch64.so.1",
            b"/lib/ld-musl-aarch64.so.1",
            b"/usr/lib/libpthread.so.0",
        ] {
            assert!(
                should_scan_fast_svc_lib(Some(scan)),
                "expected Fast-SVC scan for {}",
                String::from_utf8_lossy(scan)
            );
        }
        for skip in [
            b"/usr/lib/libQt6Core.so.6".as_slice(),
            b"/usr/lib/libQt6Quick.so.6",
            b"/usr/lib/libLLVM.so.19",
            b"/usr/lib/libKF6Kirigami.so.6",
            b"/usr/lib/dri/zink_dri.so",
            b"/usr/lib/liblibc_fake.so.1",
        ] {
            assert!(
                !should_scan_fast_svc_lib(Some(skip)),
                "expected Fast-SVC skip for {}",
                String::from_utf8_lossy(skip)
            );
        }
        assert!(!should_scan_fast_svc_lib(None));
    }

    #[test]
    fn exec_memfd_cache_hits_seals_invalidates_on_write_and_evicts_lru() {
        use std::io::{Seek, SeekFrom, Write};

        let mut cache = ExecMemfdCache::new(2, 64 * 1024);

        let dir = std::env::temp_dir().join(format!(
            "appine-exec-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let p1 = dir.join("lib1.so");
        let mut f1 = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&p1)
            .unwrap();
        let payload1 = vec![0x11u8; 4096];
        f1.write_all(&payload1).unwrap();
        f1.sync_data().unwrap();

        // 1. Miss populates sealed memfd
        let m1 = cache.get_or_create(f1.as_raw_fd(), 0, 4096).unwrap();
        assert_eq!(cache.stats(), (0, 1, 1, 4096));

        // Verify F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL
        let seals = unsafe { libc::fcntl(m1.as_raw_fd(), libc::F_GET_SEALS) };
        let expected_seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        assert_eq!(seals & expected_seals, expected_seals);

        // Verify bytes match
        let mut got = vec![0u8; 4096];
        assert_eq!(
            unsafe { libc::pread(m1.as_raw_fd(), got.as_mut_ptr().cast(), 4096, 0) },
            4096
        );
        assert_eq!(got, payload1);

        // 2. Hit returns exact same Arc<OwnedFd>
        let m1_hit = cache.get_or_create(f1.as_raw_fd(), 0, 4096).unwrap();
        assert!(Arc::ptr_eq(&m1, &m1_hit));
        assert_eq!(cache.stats(), (1, 1, 1, 4096));

        // 3. File modification (size/mtime change) invalidates via key mismatch
        f1.seek(SeekFrom::Start(0)).unwrap();
        let payload1_v2 = vec![0x22u8; 5000];
        f1.write_all(&payload1_v2).unwrap();
        f1.sync_data().unwrap();
        let m1_v2 = cache.get_or_create(f1.as_raw_fd(), 0, 4096).unwrap();
        assert!(!Arc::ptr_eq(&m1, &m1_v2));
        assert_eq!(
            unsafe { libc::pread(m1_v2.as_raw_fd(), got.as_mut_ptr().cast(), 4096, 0) },
            4096
        );
        assert_eq!(got, &payload1_v2[..4096]);

        // 4. Unaligned mapping of a 4096-byte file still populates the full page (Linux mmap
        //    semantics) so a subsequent 4096-byte hit never executes zeroed tail bytes.
        let p_short = dir.join("short.so");
        let payload_short = vec![0x77u8; 4096];
        std::fs::write(&p_short, &payload_short).unwrap();
        let f_short = std::fs::File::open(&p_short).unwrap();
        let m_unaligned = cache.get_or_create(f_short.as_raw_fd(), 0, 100).unwrap();
        let m_full = cache.get_or_create(f_short.as_raw_fd(), 0, 4096).unwrap();
        assert!(Arc::ptr_eq(&m_unaligned, &m_full));
        assert_eq!(
            unsafe { libc::pread(m_full.as_raw_fd(), got.as_mut_ptr().cast(), 4096, 0) },
            4096
        );
        assert_eq!(got, payload_short);

        // 5. LRU eviction enforces max_entries=2
        let p2 = dir.join("lib2.so");
        std::fs::write(&p2, vec![0x33u8; 4096]).unwrap();
        let f2 = std::fs::File::open(&p2).unwrap();
        let _m2 = cache.get_or_create(f2.as_raw_fd(), 0, 4096).unwrap();
        assert!(cache.stats().2 <= 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn map_fd_ack_policy_skips_second_rpc_for_non_pinned_mappings() {
        assert_eq!(
            map_fd_ack_mode(libc::MAP_PRIVATE as u32, 0, 4096, true, true),
            MapAckMode::SyncRpc
        );
        assert_eq!(
            map_fd_ack_mode(
                (libc::MAP_PRIVATE | libc::MAP_FIXED) as u32,
                0x1000_0000,
                4096,
                false,
                true
            ),
            MapAckMode::InlineFixed
        );
        assert_eq!(
            map_fd_ack_mode(
                (libc::MAP_PRIVATE as u32) | crate::mm::flags::MAP_FIXED_NOREPLACE,
                0x1000_0000,
                4096,
                false,
                true
            ),
            MapAckMode::DeferredPiggyback
        );
        assert_eq!(
            map_fd_ack_mode(libc::MAP_PRIVATE as u32, 0, 4096, false, true),
            MapAckMode::DeferredPiggyback
        );
        assert_eq!(
            map_fd_ack_mode(libc::MAP_PRIVATE as u32, 0, 4096, false, false),
            MapAckMode::None
        );
    }

    #[test]
    fn zygote_client_spawns_reaps_and_cleans_up_zero_leaks() {
        // Test the real ZygoteClient protocol (SOCK_SEQPACKET + SCM_RIGHTS + PR_SET_PDEATHSIG +
        // SA_NOCLDWAIT) end-to-end across a burst of child spawns, abrupt kills, and Zygote drop.
        let mut pair = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    pair.as_mut_ptr(),
                )
            },
            0
        );
        let host_sock = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let z_sock = unsafe { OwnedFd::from_raw_fd(pair[1]) };

        let zpid = unsafe { libc::fork() };
        assert!(zpid >= 0);
        if zpid == 0 {
            drop(host_sock);
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = libc::SIG_IGN;
                sa.sa_flags = libc::SA_NOCLDWAIT;
                libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
            }
            let fd = z_sock.as_raw_fd();
            loop {
                let mut req = ZygoteReq::default();
                let mut iov = libc::iovec {
                    iov_base: (&mut req as *mut ZygoteReq).cast(),
                    iov_len: std::mem::size_of::<ZygoteReq>(),
                };
                let mut cbuf = [0u8; 64];
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cbuf.as_mut_ptr().cast();
                msg.msg_controllen = cbuf.len() as _;
                let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
                if n <= 0 {
                    unsafe { libc::_exit(0) };
                }
                let mut rfds = [-1i32; 2];
                unsafe {
                    let cm = libc::CMSG_FIRSTHDR(&msg);
                    if !cm.is_null()
                        && (*cm).cmsg_level == libc::SOL_SOCKET
                        && (*cm).cmsg_type == libc::SCM_RIGHTS
                    {
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(cm),
                            rfds.as_mut_ptr().cast::<u8>(),
                            std::mem::size_of_val(&rfds),
                        );
                    }
                }
                let cpid = unsafe { libc::fork() };
                if cpid == 0 {
                    unsafe {
                        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                        libc::close(fd);
                    }
                    // Acknowledge received fds by writing a marker byte on ctrl fd, then block
                    let marker = [0x5Au8];
                    let _ = unsafe { libc::send(rfds[1], marker.as_ptr().cast(), 1, 0) };
                    loop {
                        unsafe { libc::pause() };
                    }
                }
                unsafe {
                    if rfds[0] >= 0 {
                        libc::close(rfds[0]);
                    }
                    if rfds[1] >= 0 {
                        libc::close(rfds[1]);
                    }
                }
                let resp = ZygoteResp {
                    child_pid: cpid,
                    err: 0,
                };
                let _ = unsafe {
                    libc::send(
                        fd,
                        (&resp as *const ZygoteResp).cast(),
                        std::mem::size_of::<ZygoteResp>(),
                        libc::MSG_NOSIGNAL,
                    )
                };
            }
        }
        drop(z_sock);

        let client = ZygoteClient::from_parts(zpid, host_sock, None, None);
        let mut child_pids = Vec::new();
        for _ in 0..8 {
            let shm = ShmMapping::create().unwrap();
            let mut cpair = [-1i32; 2];
            assert_eq!(
                unsafe {
                    libc::socketpair(
                        libc::AF_UNIX,
                        libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                        0,
                        cpair.as_mut_ptr(),
                    )
                },
                0
            );
            let hctrl = unsafe { OwnedFd::from_raw_fd(cpair[0]) };
            let gctrl = unsafe { OwnedFd::from_raw_fd(cpair[1]) };
            let cpid = client
                .spawn(shm.fd.as_raw_fd(), gctrl.as_raw_fd())
                .expect("zygote spawn");
            drop(gctrl);
            assert!(cpid > 0);
            let mut b = [0u8; 1];
            recv_ctrl_exact(hctrl.as_raw_fd(), &mut b).unwrap();
            assert_eq!(b[0], 0x5A);

            let res = ProcReservation::try_acquire(0).unwrap();
            let proc = NativeProc::new_with_reservation(cpid, false, shm, hctrl, res);
            child_pids.push(cpid);
            drop(proc); // Kills child immediately; Zygote's SA_NOCLDWAIT auto-reaps!
        }

        // Verify zero zombie/leaked children
        for &cpid in &child_pids {
            let mut dead = false;
            for _ in 0..100 {
                if unsafe { libc::kill(cpid, 0) } != 0 {
                    dead = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(dead, "child pid {cpid} leaked or stayed zombie");
        }

        // Dropping ZygoteClient kills and reaps the zygote process cleanly
        drop(client);
        assert_ne!(unsafe { libc::kill(zpid, 0) }, 0, "zygote pid leaked");
    }

    #[test]
    fn zygote_owner_thread_survives_initiator_thread_exit() {
        // Starting a Zygote from a transient worker thread that exits immediately must not
        // trigger PR_SET_PDEATHSIG on the child.
        let dir = std::env::temp_dir().join(format!("appine_zygote_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let script = dir.join("fake_zygote.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nexec python3 -c 'import ctypes,time; ctypes.CDLL(None).prctl(1,9,0,0,0); time.sleep(30)'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cpath = std::ffi::CString::new(script.to_str().unwrap()).unwrap();

        let client = std::thread::spawn(move || {
            ZygoteClient::start(&cpath).expect("start owner-backed zygote")
        })
        .join()
        .expect("initiator thread joined");

        let zpid = client.pid;
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert_eq!(
            unsafe { libc::kill(zpid, 0) },
            0,
            "zygote died when transient initiator thread exited!"
        );
        drop(client);
        assert_ne!(
            unsafe { libc::kill(zpid, 0) },
            0,
            "zygote pid leaked on drop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_inline_io_reads_stages_coalesces_and_invalidates_inputs() {
        let mut in_buf = [0u8; NATIVE_INLINE_IN_MAX];
        in_buf[..16].copy_from_slice(b"0123456789abcdef");
        in_buf[64..76].copy_from_slice(b"venus-cmd-12");
        let mut out_buf = [0u8; NATIVE_INLINE_OUT_MAX];

        let mut io = NativeInlineIo {
            in_cnt: 2,
            out_cap_cnt: 2,
            out_cnt: 0,
            out_used: 0,
            in_slices: [
                NativeInlineSlice {
                    va: 0x1000,
                    off: 0,
                    len: 16,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x2000,
                    off: 64,
                    len: 12,
                    _pad: 0,
                },
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
            ],
            out_caps: [
                NativeInlineSlice {
                    va: 0x1000,
                    off: 0,
                    len: 64,
                    _pad: 0,
                },
                NativeInlineSlice {
                    va: 0x3000,
                    off: 0,
                    len: 128,
                    _pad: 0,
                },
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
            ],
            out_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            in_ptr: in_buf.as_ptr(),
            out_ptr: out_buf.as_mut_ptr(),
        };

        let mut dst = [0u8; 8];
        assert!(io.try_read(0x1004, &mut dst));
        assert_eq!(&dst, b"456789ab");

        let mut cmd = [0u8; 12];
        assert!(io.try_read(0x2000, &mut cmd));
        assert_eq!(&cmd, b"venus-cmd-12");

        assert!(!io.try_read(0x1010, &mut dst));

        assert!(io.try_stage_write(0x1028, b"12345678"));
        assert!(io.try_stage_write(0x1030, b"ABCD"));
        assert_eq!(io.out_cnt, 1);
        assert_eq!(io.out_slices[0].va, 0x1028);
        assert_eq!(io.out_slices[0].len, 12);
        assert_eq!(&out_buf[..12], b"12345678ABCD");
        assert!(!io.try_read(0x1004, &mut dst));
        assert!(!io.try_read(0x2000, &mut cmd));

        assert!(io.try_stage_write(0x3000, b"PAYLOAD"));
        assert_eq!(io.out_cnt, 2);
        assert_eq!(io.out_slices[1].va, 0x3000);
        assert_eq!(io.out_slices[1].off, 12);
        assert_eq!(io.out_slices[1].len, 7);
        assert_eq!(&out_buf[12..19], b"PAYLOAD");

        assert!(!io.try_stage_write(0x9000, b"NO"));
    }
}
