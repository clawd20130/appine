//! Syscalls without the BKL (the kernel/process map).
//!
//! Parallel lstat/readlink/access calls (`git status` preloading the index, build tools, language
//! servers' thread pools) used to queue for the BKL, getting slower with more threads. Only the
//! common cases (`newfstatat`, `statx`, `readlinkat`, `faccessat`, `faccessat2`) that change no
//! state and whose inputs can all be had without locks are handled here: credentials need no
//! search-permission checks, the path starts at the root or the current directory, and the whole
//! path is in the store's metadata cache ([`Cached`]). When that is not possible nothing is
//! changed and the call goes to [`dispatch`](super::dispatch) with the BKL held, which also fills
//! the cache with what is needed.
//!
//! Clock reads (`clock_gettime`, `gettimeofday`) are here too. The host's vDSO reads most clocks
//! without entering the kernel layer (the kernel/vdso map), but they come here from its svc
//! stubs (the built vDSO, a time namespace with offsets), from what the vDSO leaves to the kernel
//! (CPU-time clocks), and from programs making the syscall themselves; with stubs only, one go
//! build made 2.18 million of them, and the few threads queuing for the BKL waited 2.5 s in total.
//! The host clocks and the thread's own CPU clock need no kernel state; process CPU clocks and
//! other threads' go to the BKL path.
//!
//! Futex wait and wake (the kernel/futex map) and nanosleep are here too: the futex wait queue has
//! its own lock ([`Shared::futexes`]), and a waiting thread sleeps on its own event, woken by futex
//! wakes, signals and thread-group exit just as when waiting with the BKL held. Operations with
//! `FUTEX_PRIVATE_FLAG` are always keyed by address space and address (even in shared mappings) and
//! skip checking [`Mm::shared_maps`](crate::mm::Mm::shared_maps); non-private operations handle
//! private memory only (writable in the thread's page table and not in a writable shared mapping,
//! [`Mm::futex_key`](crate::mm::Mm::futex_key)). When the thread wakes neither by a futex wake nor
//! by expiry (most likely a signal arrived), the call goes to the BKL path to be redone, which
//! handles the signal and the restart.
//!
//! `sched_yield` is here too: it only yields the host thread, which needs no kernel state.
//!
//! Read-only thread and credential ID queries (`getpid`, `getppid`, `gettid`, `getuid`, `geteuid`,
//! `getgid`, `getegid`) are also served from the namespace-translated values cached in [`Fast`]
//! while [`Shared::fast_epoch`] matches; reparenting live children on parent exit bumps the epoch.
//!
//! Anonymous pipe `read`/`write` and foreground PTY slave `write`/`writev` run under
//! [`Shared::try_enter_fast_pipe`] when unwatched and non-blocking, avoiding BKL contention on
//! streaming stdout and pipelines.
//!
//! Non-blocking/immediately-ready `ppoll` over plain internet sockets and anonymous pipes,
//! `recvfrom` (`EAGAIN`) on unwatched non-blocking TCP sockets, and `getpeername` (`ENOTCONN`) on
//! unconnected stream sockets also bypass the BKL via per-thread weak [`FastInetFd`] /
//! [`FastPipeFd`] snapshots and lock-free readiness/flag mirrors, eliminating BKL contention from
//! polling loops such as browser socket threads.
//!
//! For a thread with seccomp only two kinds of syscalls come here: numbers for which the filter
//! always returns ALLOW (cached by number, [`crate::seccomp::always_allowed`]), and the vDSO stubs'
//! reads of clocks Linux's vDSO reads in user space (which are not checked, as they do not enter
//! the kernel on Linux). Others go to the BKL path to be checked.
//!
//! While holding the BKL a thread records its root directory, current directory and credentials
//! ([`Fast`]). Other threads may change them (a chdir shared through `CLONE_FS`, credentials shared
//! by the thread group); the changing side increments the count of [`Shared::fast_changed`], which
//! invalidates what was recorded.
//!
//! While accessing guest memory the thread is still marked as running guest code
//! (`TaskSync::in_guest`): a thread that unmaps memory waits for it to leave before releasing the
//! host memory ([`Mm::sync`](crate::mm::Mm::sync)), just as for guest code's own memory accesses.
//! It is not marked while sleeping, and after waking it no longer accesses guest memory.

use std::collections::{HashMap, HashSet};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use appine_engine::{Cpu, PAGE_SIZE, prot};

use super::fs::{
    AT_EACCESS, AT_FDCWD, AT_STATX_FORCE_SYNC, AT_SYMLINK_NOFOLLOW, ROOT_DEV, STATX_MNT_ID_UNIQUE,
    encode_stat, encode_statx, faccessat_flags, newfstatat_flags, statx_flags,
};
use super::{PATH_MAX, SysResult};
use crate::errno::Errno;
use crate::fd::{FastInetFd, FastPipeFd, FastRoReg, FastTtyFd};
use crate::futex::{Enqueued, Key};
use crate::itimer::Expiry;
use crate::kernel::{Shared, Tid};
use crate::pipe::PipeUserPage;
use crate::process::RLIMIT_NOFILE;
use crate::task::{Task, TaskState};
use crate::vfs::store::{HostWriterState, Ino, Stat};
use crate::vfs::{Cached, CachedCred, Node, ROOT_MOUNT};

/// Outcome of attempting a syscall without the BKL ([`Fast::syscall`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FastOutcome {
    /// Completed without leaving guest mode (`TaskSync::in_guest` remained `true` throughout).
    InGuest,
    /// Completed after leaving guest mode (`sleep` or `sched_yield` cleared `TaskSync::in_guest`).
    LeftGuest,
    /// Not handled; caller falls back to the BKL path.
    Fallback,
}

enum Done {
    InGuest(SysResult),
    LeftGuest(SysResult),
}

const MAX_OVL_STAT_ENTRIES: usize = 8192;

/// Bit layout of [`OverlayStatCache::state`]:
/// - bits `0..20`: count of in-flight mutating syscalls (`active_mutators`).
/// - bits `20..64`: monotonic invalidation epoch.
///
/// Packing both fields into one `AtomicU64` prevents weak-memory reordering between
/// mutation-active checks and epoch reads on AArch64.
const OVL_ACTIVE_BITS: u32 = 20;
const OVL_ACTIVE_MASK: u64 = (1u64 << OVL_ACTIVE_BITS) - 1;
const OVL_EPOCH_STEP: u64 = 1u64 << OVL_ACTIVE_BITS;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct OvlStatKey {
    pub root_mnt: u64,
    pub root_ovl: u64,
    pub cwd_ovl: u64,
    pub uid: u32,
    pub euid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub fsgid: u32,
    pub groups: Arc<[u32]>,
    pub caps: u64,
    pub access_caps: u64,
    pub nr: u16,
    pub arg2_key: u32,
    pub arg3_key: u32,
    pub path: Box<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OvlStatVal {
    Err(Errno),
    OkNoOut,
    OkBytes(Box<[u8]>),
}

pub(crate) struct OverlayStatCache {
    state: AtomicU64,
    inner: RwLock<OvlStatCacheInner>,
    tmpfs_pinned_nonempty: AtomicBool,
    tmpfs_writable: Mutex<TmpfsWritableState>,
}

#[derive(Default)]
struct TmpfsWritableState {
    writable_maps: HashMap<u64, usize>,
    pinned_devs: HashSet<u64>,
    holding_mutation: bool,
}

impl TmpfsWritableState {
    fn has_pinned_writable(&self) -> bool {
        self.pinned_devs
            .iter()
            .any(|dev| self.writable_maps.get(dev).copied().unwrap_or(0) > 0)
    }

    fn reconcile(&mut self, cache: &OverlayStatCache) {
        let should_hold = self.has_pinned_writable();
        if should_hold && !self.holding_mutation {
            cache.enter_mutation();
            self.holding_mutation = true;
        } else if !should_hold && self.holding_mutation {
            cache.leave_mutation();
            self.holding_mutation = false;
        }
    }
}

struct OvlStatCacheInner {
    epoch: u64,
    host_epoch: u64,
    paths: HashMap<OvlStatKey, OvlStatVal>,
    fstats: HashMap<(u64, u64), [u8; 128]>,
}

impl OvlStatCacheInner {
    fn sync_epoch(&mut self, cur: u64, cur_host: u64) {
        if self.epoch != cur || self.host_epoch != cur_host {
            self.paths.clear();
            self.fstats.clear();
            self.epoch = cur;
            self.host_epoch = cur_host;
        }
    }
}

/// RAII hold attached to writable `MAP_SHARED` mappings of overlay-visible files and tmpfs files
/// (both native `NativeMapEntry` and DBT `Vma`).
///
/// For persistent-store / overlay files (`tmpfs_dev == None`), [`OverlayStatCache`] stays bypassed
/// for the entire lifetime of the mapping. For tmpfs files (`tmpfs_dev == Some(dev)`), bypass is
/// engaged whenever `dev` is pinned as an overlay layer — including when an overlay is mounted
/// over an already-mapped tmpfs — without disabling the cache for unpinned tmpfs mappings such as
/// `/dev/shm` Wayland buffers.
pub(crate) struct OvlWritableMapHold {
    cache: Arc<OverlayStatCache>,
    host_writers: Option<Arc<HostWriterState>>,
    tmpfs_dev: Option<u64>,
}

impl OvlWritableMapHold {
    #[cfg(test)]
    pub(crate) fn new(cache: Arc<OverlayStatCache>) -> Self {
        cache.enter_mutation();
        Self {
            cache,
            host_writers: None,
            tmpfs_dev: None,
        }
    }

    pub(crate) fn for_tmpfs(cache: Arc<OverlayStatCache>, dev: u64) -> Self {
        cache.enter_tmpfs_writable_map(dev);
        Self {
            cache,
            host_writers: None,
            tmpfs_dev: Some(dev),
        }
    }

    pub(crate) fn for_regular(
        cache: Arc<OverlayStatCache>,
        host_writers: Option<Arc<HostWriterState>>,
        tmpfs_dev: Option<u64>,
    ) -> Self {
        match tmpfs_dev {
            Some(dev) => Self::for_tmpfs(cache, dev),
            None => {
                cache.enter_mutation();
                if let Some(hw) = host_writers.as_ref() {
                    hw.enter();
                }
                Self {
                    cache,
                    host_writers,
                    tmpfs_dev: None,
                }
            }
        }
    }
}

impl Drop for OvlWritableMapHold {
    fn drop(&mut self) {
        match self.tmpfs_dev {
            Some(dev) => self.cache.leave_tmpfs_writable_map(dev),
            None => {
                if let Some(hw) = self.host_writers.as_ref() {
                    hw.leave();
                }
                self.cache.leave_mutation();
            }
        }
    }
}

impl OverlayStatCache {
    pub(crate) fn new() -> Self {
        Self {
            state: AtomicU64::new(OVL_EPOCH_STEP),
            inner: RwLock::new(OvlStatCacheInner {
                epoch: 1,
                host_epoch: 0,
                paths: HashMap::new(),
                fstats: HashMap::new(),
            }),
            tmpfs_pinned_nonempty: AtomicBool::new(false),
            tmpfs_writable: Mutex::new(TmpfsWritableState::default()),
        }
    }

    #[inline]
    pub(crate) fn invalidate(&self) {
        self.state.fetch_add(OVL_EPOCH_STEP, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn enter_mutation(&self) {
        let prev = self.state.fetch_add(OVL_EPOCH_STEP + 1, Ordering::AcqRel);
        debug_assert!((prev & OVL_ACTIVE_MASK) < OVL_ACTIVE_MASK);
    }

    #[inline]
    pub(crate) fn leave_mutation(&self) {
        let prev = self.state.fetch_add(OVL_EPOCH_STEP - 1, Ordering::AcqRel);
        debug_assert!((prev & OVL_ACTIVE_MASK) > 0);
    }

    fn enter_tmpfs_writable_map(&self, dev: u64) {
        let mut st = self
            .tmpfs_writable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *st.writable_maps.entry(dev).or_insert(0) += 1;
        st.reconcile(self);
    }

    fn leave_tmpfs_writable_map(&self, dev: u64) {
        let mut st = self
            .tmpfs_writable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(cnt) = st.writable_maps.get_mut(&dev) {
            *cnt -= 1;
            if *cnt == 0 {
                st.writable_maps.remove(&dev);
            }
        }
        st.reconcile(self);
    }

    /// Synchronizes the set of tmpfs device numbers currently pinned by live overlay instances.
    /// Mounting an overlay over a tmpfs that already has a writable `MAP_SHARED` mapping
    /// immediately engages a mutation hold until either the mapping or the overlay is torn down.
    pub(crate) fn sync_pinned_tmpfs(&self, pinned: impl IntoIterator<Item = u64>) {
        let mut iter = pinned.into_iter().peekable();
        if iter.peek().is_none() && !self.tmpfs_pinned_nonempty.load(Ordering::Acquire) {
            return;
        }
        let next: HashSet<u64> = iter.collect();
        let mut st = self
            .tmpfs_writable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if st.pinned_devs == next {
            return;
        }
        self.tmpfs_pinned_nonempty
            .store(!next.is_empty(), Ordering::Release);
        st.pinned_devs = next;
        st.reconcile(self);
    }

    /// Snapshots `(epoch, host_writers_epoch)` when no mutating syscall, writable shared overlay
    /// mapping, or host writer on this store is active. Passed to [`Self::insert`] /
    /// [`Self::insert_fstat`] so any mutation that starts or completes during BKL dispatch
    /// prevents stale data from being inserted.
    #[inline]
    pub(crate) fn snapshot_epoch(&self, host_writers: &HostWriterState) -> Option<(u64, u64)> {
        let host_ep = host_writers.idle_epoch()?;
        let s = self.state.load(Ordering::Acquire);
        if s & OVL_ACTIVE_MASK != 0 {
            return None;
        }
        Some((s >> OVL_ACTIVE_BITS, host_ep))
    }

    pub(crate) fn get(
        &self,
        host_writers: &HostWriterState,
        key: &OvlStatKey,
    ) -> Option<OvlStatVal> {
        let _ = host_writers.idle_epoch()?;
        if self.state.load(Ordering::Acquire) & OVL_ACTIVE_MASK != 0 {
            return None;
        }
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let host_ep = host_writers.idle_epoch()?;
        let cur = self.state.load(Ordering::Acquire);
        if cur & OVL_ACTIVE_MASK != 0
            || guard.epoch != (cur >> OVL_ACTIVE_BITS)
            || guard.host_epoch != host_ep
        {
            return None;
        }
        guard.paths.get(key).cloned()
    }

    pub(crate) fn insert(
        &self,
        host_writers: &HostWriterState,
        expected: (u64, u64),
        key: OvlStatKey,
        val: OvlStatVal,
    ) {
        let (expected_epoch, expected_host) = expected;
        if host_writers.idle_epoch() != Some(expected_host) {
            return;
        }
        let s = self.state.load(Ordering::Acquire);
        if s & OVL_ACTIVE_MASK != 0 || (s >> OVL_ACTIVE_BITS) != expected_epoch {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let cur = self.state.load(Ordering::Acquire);
        if host_writers.idle_epoch() != Some(expected_host)
            || cur & OVL_ACTIVE_MASK != 0
            || (cur >> OVL_ACTIVE_BITS) != expected_epoch
        {
            return;
        }
        guard.sync_epoch(expected_epoch, expected_host);
        if guard.paths.len() >= MAX_OVL_STAT_ENTRIES {
            guard.paths.clear();
        }
        guard.paths.insert(key, val);
    }

    pub(crate) fn get_fstat(
        &self,
        host_writers: &HostWriterState,
        mnt: u64,
        ovl: u64,
    ) -> Option<[u8; 128]> {
        let _ = host_writers.idle_epoch()?;
        if self.state.load(Ordering::Acquire) & OVL_ACTIVE_MASK != 0 {
            return None;
        }
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let host_ep = host_writers.idle_epoch()?;
        let cur = self.state.load(Ordering::Acquire);
        if cur & OVL_ACTIVE_MASK != 0
            || guard.epoch != (cur >> OVL_ACTIVE_BITS)
            || guard.host_epoch != host_ep
        {
            return None;
        }
        guard.fstats.get(&(mnt, ovl)).copied()
    }

    pub(crate) fn insert_fstat(
        &self,
        host_writers: &HostWriterState,
        expected: (u64, u64),
        mnt: u64,
        ovl: u64,
        st: [u8; 128],
    ) {
        let (expected_epoch, expected_host) = expected;
        if host_writers.idle_epoch() != Some(expected_host) {
            return;
        }
        let s = self.state.load(Ordering::Acquire);
        if s & OVL_ACTIVE_MASK != 0 || (s >> OVL_ACTIVE_BITS) != expected_epoch {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let cur = self.state.load(Ordering::Acquire);
        if host_writers.idle_epoch() != Some(expected_host)
            || cur & OVL_ACTIVE_MASK != 0
            || (cur >> OVL_ACTIVE_BITS) != expected_epoch
        {
            return;
        }
        guard.sync_epoch(expected_epoch, expected_host);
        if guard.fstats.len() >= MAX_OVL_STAT_ENTRIES {
            guard.fstats.clear();
        }
        guard.fstats.insert((mnt, ovl), st);
    }
}

const _: () = {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    let _ = assert_send::<Fast>;
    let _ = assert_send::<OverlayStatCache>;
    let _ = assert_sync::<OverlayStatCache>;
    let _ = assert_send::<OvlWritableMapHold>;
    let _ = assert_sync::<OvlWritableMapHold>;
    let _ = assert_send::<OvlStatKey>;
    let _ = assert_sync::<OvlStatKey>;
};

/// Dynamic/pseudo/mount prefixes whose metadata can change without regular FS mutations and
/// therefore must never be served from [`OverlayStatCache`]. Also rejects unnormalized paths
/// (`//`, `.`, `..`) as defense-in-depth alongside VFS pure-overlay walk tracking.
pub(crate) fn is_volatile_ovl_path(path: &[u8]) -> bool {
    if path.windows(2).any(|w| w == b"//")
        || path
            .split(|&b| b == b'/')
            .any(|seg| seg == b"." || seg == b"..")
    {
        return true;
    }
    const PREFIXES: &[&[u8]] = &[
        b"/proc",
        b"/sys",
        b"/dev",
        b"/run",
        b"/tmp",
        b"/mnt",
        b"/etc/mtab",
    ];
    for p in PREFIXES {
        if path == *p || (path.starts_with(p) && path.get(p.len()) == Some(&b'/')) {
            return true;
        }
    }
    if let Some(rest) = path.strip_prefix(b"/var/")
        && matches!(
            rest.split(|&b| b == b'/').next(),
            Some(b"run" | b"lock" | b"tmp")
        )
    {
        return true;
    }
    false
}

/// Relative-path equivalent of [`is_volatile_ovl_path`]: rejects unnormalized segments (`//`, `.`,
/// `..`) and top-level volatile mount prefixes (`proc`, `sys`, `dev`, `run`, `tmp`, `mnt`,
/// `var/run`, `var/lock`, `var/tmp`, `etc/mtab`, `lock`) that could land on a pseudo/volatile mount
/// from `/` or `/var`.
pub(crate) fn is_volatile_rel_ovl_path(path: &[u8]) -> bool {
    if path.windows(2).any(|w| w == b"//")
        || path
            .split(|&b| b == b'/')
            .any(|seg| seg == b"." || seg == b"..")
    {
        return true;
    }
    const PREFIXES: &[&[u8]] = &[
        b"proc",
        b"sys",
        b"dev",
        b"run",
        b"tmp",
        b"mnt",
        b"var/run",
        b"var/lock",
        b"var/tmp",
        b"etc/mtab",
        b"lock",
    ];
    for p in PREFIXES {
        if path == *p || (path.starts_with(p) && path.get(p.len()) == Some(&b'/')) {
            return true;
        }
    }
    false
}

#[inline]
pub(crate) fn is_non_fs_mutating_syscall(nr: u64, a: &[u64; 6]) -> bool {
    match nr {
        17
        | 19..=25
        | 43
        | 44
        | 48
        | 57
        | 59
        | 61
        | 62
        | 63
        | 65
        | 67
        | 69
        | 72
        | 73
        | 78
        | 79
        | 80
        | 85..=87
        | 90
        | 95
        | 96
        | 98..=103
        | 107..=111
        | 113..=115
        | 122..=124
        | 129..=139
        | 160
        | 163
        | 165
        | 166
        | 168
        | 169
        | 172..=179
        | 198
        | 199
        | 201..=212
        | 214
        | 242
        | 260
        | 261
        | 278
        | 279
        | 283
        | 291
        | 293
        | 436
        | 439
        | 441 => true,
        216 => {
            const MREMAP_FIXED: u32 = 2;
            (a[3] as u32 & MREMAP_FIXED) == 0
        }
        220 => (a[0] & ((libc::CLONE_NEWNS | libc::CLONE_NEWUSER) as u64)) == 0,
        222 => {
            let prot = a[2] as u32;
            let flags = a[3] as u32;
            (flags & (libc::MAP_FIXED as u32)) == 0
                && ((prot & (libc::PROT_WRITE as u32)) == 0
                    || (flags & (libc::MAP_SHARED as u32)) == 0)
        }
        226 => (a[2] as u32 & (libc::PROT_WRITE as u32)) == 0,
        233 => {
            const MADV_REMOVE: i32 = 9;
            (a[2] as i32) != MADV_REMOVE
        }
        56 => {
            let flags = a[2] as u32;
            (flags & (libc::O_ACCMODE as u32 | libc::O_CREAT as u32 | libc::O_TRUNC as u32)) == 0
        }
        _ => false,
    }
}

/// Recorded OverlayFS container root/cwd/cred identity for BKL-free [`OverlayStatCache`] lookup.
#[derive(Clone)]
struct OvlPaths {
    host_writers: Arc<HostWriterState>,
    root_mnt: u64,
    root_ovl: u64,
    cwd_ovl: Option<u64>,
    uid: u32,
    euid: u32,
    fsuid: u32,
    gid: u32,
    egid: u32,
    fsgid: u32,
    groups: Arc<[u32]>,
    caps: u64,
    access_caps: u64,
}

/// Outcome of a BKL-free native path-stat / `fstat` syscall ([`Fast::native_syscall`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeFastOut {
    /// No output buffer needs copying to guest memory.
    None,
    /// Host wrote `len` bytes to the caller's inline output buffer, to be copied to guest `va`.
    Inline { va: u64, len: usize },
}

/// Populates [`Shared::ovl_stat`] after a BKL-dispatched native `fstat`/`faccessat`/`readlinkat`/
/// `newfstatat`/`statx` syscall completes. Must be called under the BKL after `fast.refresh`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_native_stat_cache(
    shared: &Shared,
    cx: &crate::kernel::Cx<'_>,
    fast: &Fast,
    nr: u64,
    args: &[u64; 6],
    inline_path: Option<&[u8]>,
    expected_epoch: Option<(u64, u64)>,
    raw_ret: i64,
    stat_out: Option<Vec<u8>>,
    stat_ovl_mnt: Option<u64>,
) {
    let Some(expected_epoch) = expected_epoch else {
        return;
    };
    if fast.is_traced()
        || cx.task.syscall_traced.load(Ordering::Relaxed)
        || cx.task.stepping.load(Ordering::Relaxed)
        || cx.task.seccomp_on.load(Ordering::Relaxed)
    {
        return;
    }
    let Some(vfs) = cx.t.vfs.as_ref() else {
        return;
    };
    let host_writers = vfs.store().host_writer_state();
    shared.ovl_stat().sync_pinned_tmpfs(vfs.overlay().pinned());
    if host_writers.idle_epoch().is_none() {
        return;
    }
    if nr == 80 {
        if raw_ret == 0
            && cx.cred().in_init_user_ns()
            && let Some(bytes) = stat_out.as_deref()
            && let Ok(arr) = <[u8; 128]>::try_from(bytes)
            && let Ok(file) = cx.fds().get(args[0] as i32)
        {
            let fb = file.borrow();
            if !fb.pseudo
                && !fb.writable()
                && fb.mq_path.is_none()
                && matches!(fb.kind, crate::fd::FileKind::Regular { .. })
                && let Some(ovl) = fb.ovl
            {
                shared.ovl_stat().insert_fstat(
                    host_writers,
                    expected_epoch,
                    u64::from(fb.mnt),
                    ovl,
                    arr,
                );
            }
        }
        return;
    }
    if !matches!(nr, 48 | 78 | 79 | 291 | 439) {
        return;
    }
    let Some(key) = fast.ovl_cache_key(nr, args, inline_path) else {
        return;
    };
    if stat_ovl_mnt != Some(key.root_mnt) {
        return;
    }
    if (-4095..0).contains(&raw_ret) {
        let err = Errno((-raw_ret) as i32);
        if matches!(
            err,
            Errno::ENOENT | Errno::ENOTDIR | Errno::EACCES | Errno::EINVAL | Errno::ELOOP
        ) {
            shared
                .ovl_stat()
                .insert(host_writers, expected_epoch, key, OvlStatVal::Err(err));
        }
    } else if raw_ret >= 0 {
        match nr {
            48 | 439 if raw_ret == 0 => {
                shared
                    .ovl_stat()
                    .insert(host_writers, expected_epoch, key, OvlStatVal::OkNoOut);
            }
            78 => {
                if let Some(bytes) = stat_out {
                    shared.ovl_stat().insert(
                        host_writers,
                        expected_epoch,
                        key,
                        OvlStatVal::OkBytes(bytes.into_boxed_slice()),
                    );
                }
            }
            79 | 291 if raw_ret == 0 => {
                if let Some(bytes) = stat_out {
                    shared.ovl_stat().insert(
                        host_writers,
                        expected_epoch,
                        key,
                        OvlStatVal::OkBytes(bytes.into_boxed_slice()),
                    );
                }
            }
            _ => {}
        }
    }
}

/// The state a thread records for syscalls without the BKL.
pub(crate) struct Fast {
    /// [`Shared::fast_epoch`] when recorded.
    epoch: u64,
    fd_epoch: Arc<AtomicU64>,
    fd_epoch_seen: u64,
    ro_reg_epoch: Arc<AtomicU64>,
    ro_reg_epoch_seen: u64,
    pipes: Vec<Option<FastPipeFd>>,
    ttys: Vec<Option<FastTtyFd>>,
    inets: Vec<Option<FastInetFd>>,
    ro_regs: Vec<Option<FastRoReg>>,
    /// Soft `RLIMIT_NOFILE` of the thread group, checked by BKL-free `ppoll`; invalidated on
    /// `RLIMIT_NOFILE` updates via [`Shared::fast_epoch`].
    nofile_soft: u64,
    /// The thread group's global process group id (`ThreadGroup::pgid`), checked by BKL-free
    /// foreground PTY slave writes; invalidated by `setsid`/`setpgid` via [`Shared::fast_epoch`].
    pgid: Tid,
    /// Syscalls are being traced (`APPINE_STRACE`): all go to the BKL path so they can be printed.
    traced: bool,
    /// None when paths cannot be resolved without the BKL (the credentials need search-permission
    /// checks, or the root is not in the store).
    paths: Option<Paths>,
    /// Present when `fs.root` is an OverlayFS container root in the initial user namespace,
    /// enabling BKL-free [`OverlayStatCache`] lookups.
    ovl: Option<OvlPaths>,
    /// The thread's own tid (execve may take over the main thread's; [`Shared::fast_epoch`] changes
    /// then too).
    tid: Tid,
    /// The thread group's pid as the thread's own pid namespace numbers it (`getpid`).
    ns_tgid: Tid,
    /// The parent process's pid as the thread's own pid namespace numbers it (`getppid`);
    /// invalidated via [`Shared::fast_epoch`] whenever live children are reparented.
    ns_ppid: Tid,
    /// The same tid as the thread's own pid namespace numbers it (`gettid`, and what
    /// `pthread_getcpuclockid` puts into its clock id).
    ns_tid: Tid,
    /// The thread's real and effective user and group IDs translated through its user namespace
    /// (`getuid`, `geteuid`, `getgid`, `getegid`); invalidated by credential, user-namespace and
    /// `uid_map`/`gid_map` changes via [`Shared::fast_epoch`].
    uid: u32,
    euid: u32,
    gid: u32,
    egid: u32,
    /// The host thread's CPU clock and its reading when the thread started ([`Task::cpu_ns`]).
    cpu_clock: Option<(i32, u64)>,
    /// The address space's [`crate::mm::Mm::id`], for futex keys.
    mm: u64,
    /// The ranges of the writable shared mappings in the address space
    /// ([`crate::mm::Mm::shared_maps`]): non-private futex keys there are not the address space's.
    shared_maps: Arc<RwLock<Vec<(u64, u64)>>>,
    /// The address of the vDSO mapping and whether its clock functions are svc stubs
    /// ([`crate::mm::Mm::vdso_svc`]; an execve that replaces the address space changes
    /// [`Shared::fast_epoch`], and so does entering a time namespace).
    vdso: (u64, bool),
    /// Offsets (nanoseconds) of the time namespace the thread is in: the monotonic clock's and
    /// boottime's. setns switching namespaces calls [`Shared::fast_changed`], and the offsets no
    /// longer change once a process has entered.
    time: [i64; 2],
}

struct Paths {
    vfs: Cached,
    root: Ino,
    /// None when the current directory is not in the boot root filesystem (it is in `/proc` or in a
    /// bind mount).
    cwd: Option<Ino>,
    /// Effective credentials (`cx.cred()`, always in the initial user namespace) used by
    /// `newfstatat`/`statx`/`readlinkat` directory search checks and `faccessat2(..., AT_EACCESS)`.
    eaccess_cred: CachedCred,
    /// Real-ID credentials (`cx.cred().for_access()`) used by `faccessat` / `faccessat2` without
    /// `AT_EACCESS`. Non-owner ACL or group-dependent checks fall back to the BKL path.
    access_cred: CachedCred,
}

impl Fast {
    /// Records the thread's current state. Called with the BKL held.
    pub(crate) fn new(shared: &Shared, task: &Task, t: &TaskState) -> Fast {
        let epoch = shared.fast_epoch();
        let cred = task.cred.borrow();
        let fs = t.fs.borrow();
        // Resolve only in the boot root filesystem and initial user namespace: in other mounts
        // `..` must go through the mount point, and in child user namespaces stat uid/gid and
        // capability checks depend on ID mappings.
        let paths = match (&t.vfs, &fs.root) {
            (Some(vfs), &Node::Store(ROOT_MOUNT, root)) if cred.in_init_user_ns() => {
                let vfs = vfs.cached();
                vfs.usable.then(|| Paths {
                    vfs,
                    root,
                    cwd: match fs.cwd {
                        Node::Store(ROOT_MOUNT, ino) => Some(ino),
                        _ => None,
                    },
                    eaccess_cred: CachedCred::from_cred(&cred),
                    access_cred: CachedCred::from_cred(&cred.for_access()),
                })
            }
            _ => None,
        };
        let ovl = if task.native_exec.get() {
            match (&t.vfs, &fs.root) {
                (Some(vfs), &Node::Overlay(root_mnt, root_ovl)) if cred.in_init_user_ns() => {
                    shared.ovl_stat().sync_pinned_tmpfs(vfs.overlay().pinned());
                    Some(OvlPaths {
                        host_writers: vfs.store().host_writer_state().clone(),
                        root_mnt: u64::from(root_mnt),
                        root_ovl,
                        cwd_ovl: match fs.cwd {
                            Node::Overlay(m, id) if m == root_mnt => Some(id),
                            _ => None,
                        },
                        uid: cred.ruid,
                        euid: cred.euid,
                        fsuid: cred.fsuid,
                        gid: cred.rgid,
                        egid: cred.egid,
                        fsgid: cred.fsgid,
                        groups: Arc::from(cred.groups.as_ref()),
                        caps: cred.cap_effective,
                        access_caps: cred.for_access().cap_effective,
                    })
                }
                _ => None,
            }
        } else {
            None
        };
        let (pgid, nofile_soft, ns_tgid, ns_ppid, ns_tid) = {
            let group = t.group.borrow();
            (
                group.pgid,
                group.rlimits[RLIMIT_NOFILE as usize].0,
                group.pid_ns.vnr(task.tgid).unwrap_or(0),
                group.pid_ns.vnr(group.ppid).unwrap_or(0),
                group.pid_ns.vnr(task.tid.get()).unwrap_or(0),
            )
        };
        let fds = t.fds.borrow();
        Fast {
            epoch,
            fd_epoch: fds.pipe_epoch().clone(),
            fd_epoch_seen: fds.pipe_epoch().load(Ordering::Acquire),
            ro_reg_epoch: fds.ro_reg_epoch().clone(),
            ro_reg_epoch_seen: fds.ro_reg_epoch().load(Ordering::Acquire),
            pipes: fds.fast_pipes(),
            ttys: fds.fast_ttys(),
            inets: fds.fast_inets(),
            ro_regs: fds.fast_ro_regs(),
            nofile_soft,
            pgid,
            traced: crate::debug::tracing(),
            paths,
            ovl,
            tid: task.tid.get(),
            ns_tgid,
            ns_ppid,
            ns_tid,
            uid: cred.uid_out(cred.ruid),
            euid: cred.uid_out(cred.euid),
            gid: cred.gid_out(cred.rgid),
            egid: cred.gid_out(cred.egid),
            cpu_clock: task.clock.get().map(|c| (c, task.cpu_base.get().0)),
            mm: t.mm.borrow().id,
            shared_maps: t.mm.borrow().shared_maps(),
            vdso: (t.mm.borrow().vdso, t.mm.borrow().vdso_svc),
            time: task.ns.borrow().time.offsets_ns(),
        }
    }

    /// Records the state again if what was recorded is stale. Called with the BKL held.
    pub(crate) fn refresh(&mut self, shared: &Shared, task: &Task, t: &TaskState) {
        if shared.fast_epoch() != self.epoch {
            *self = Fast::new(shared, task, t);
            return;
        }
        let fds = t.fds.borrow();
        let epoch = fds.pipe_epoch();
        let seen = epoch.load(Ordering::Acquire);
        if seen != self.fd_epoch_seen || !Arc::ptr_eq(epoch, &self.fd_epoch) {
            self.fd_epoch = epoch.clone();
            self.fd_epoch_seen = seen;
            self.pipes = fds.fast_pipes();
            self.ttys = fds.fast_ttys();
            self.inets = fds.fast_inets();
        }
        let reg_epoch = fds.ro_reg_epoch();
        let reg_seen = reg_epoch.load(Ordering::Acquire);
        if reg_seen != self.ro_reg_epoch_seen || !Arc::ptr_eq(reg_epoch, &self.ro_reg_epoch) {
            self.ro_reg_epoch = reg_epoch.clone();
            self.ro_reg_epoch_seen = reg_seen;
            self.ro_regs = fds.fast_ro_regs();
        }
    }

    /// Builds an [`OvlStatKey`] for an OverlayFS container path-stat/readlink/access syscall
    /// when eligible for [`OverlayStatCache`].
    pub(crate) fn ovl_cache_key(
        &self,
        nr: u64,
        args: &[u64; 6],
        inline_path: Option<&[u8]>,
    ) -> Option<OvlStatKey> {
        let ovl = self.ovl.as_ref()?;
        let path = inline_path?;
        if path.is_empty() || path.len() >= 256 {
            return None;
        }
        let dirfd = args[0] as i32;
        let cwd_ovl = if path[0] == b'/' {
            if is_volatile_ovl_path(path) {
                return None;
            }
            0
        } else if dirfd == AT_FDCWD {
            if is_volatile_rel_ovl_path(path) {
                return None;
            }
            ovl.cwd_ovl?
        } else {
            return None;
        };

        let (arg2_key, arg3_key) = match nr {
            48 => {
                let amode = args[2] as u32;
                faccessat_flags(amode, 0).ok()?;
                (amode, 0)
            }
            439 => {
                let amode = args[2] as u32;
                let flags = args[3] as u32;
                faccessat_flags(amode, flags).ok()?;
                (amode, flags)
            }
            78 => {
                if (args[3] as isize) <= 0 {
                    return None;
                }
                (0, 0)
            }
            79 => {
                let flags = args[3] as u32;
                newfstatat_flags(flags).ok()?;
                if flags & AT_STATX_FORCE_SYNC != 0 {
                    return None;
                }
                (flags, 0)
            }
            291 => {
                let flags = args[2] as u32;
                let mask = args[3] as u32;
                if mask & STATX_MNT_ID_UNIQUE != 0 || flags & AT_STATX_FORCE_SYNC != 0 {
                    return None;
                }
                statx_flags(flags, mask).ok()?;
                (flags, mask)
            }
            _ => return None,
        };

        Some(OvlStatKey {
            root_mnt: ovl.root_mnt,
            root_ovl: ovl.root_ovl,
            cwd_ovl,
            uid: ovl.uid,
            euid: ovl.euid,
            fsuid: ovl.fsuid,
            gid: ovl.gid,
            egid: ovl.egid,
            fsgid: ovl.fsgid,
            groups: ovl.groups.clone(),
            caps: ovl.caps,
            access_caps: ovl.access_caps,
            nr: nr as u16,
            arg2_key,
            arg3_key,
            path: path.to_vec().into_boxed_slice(),
        })
    }

    pub(crate) fn is_traced(&self) -> bool {
        self.traced
    }

    pub(crate) fn native_syscall(
        &self,
        shared: &Shared,
        task: &Task,
        nr: u64,
        args: &[u64; 6],
        inline_path: Option<&[u8]>,
        out_buf: &mut [u8; 512],
    ) -> Option<(SysResult, NativeFastOut)> {
        if self.traced
            || task.syscall_traced.load(Ordering::Relaxed)
            || task.stepping.load(Ordering::Relaxed)
            || task.seccomp_on.load(Ordering::Relaxed)
            || shared.fast_epoch() != self.epoch
        {
            return None;
        }
        if nr == 80 {
            if self.ro_reg_epoch.load(Ordering::Acquire) != self.ro_reg_epoch_seen {
                return None;
            }
            let fd = usize::try_from(args[0] as i32).ok()?;
            return match (*self.ro_regs.get(fd)?)? {
                FastRoReg::Store(ino) => {
                    let p = self.paths.as_ref()?;
                    let st = p.vfs.stat_ino(ino)?;
                    let enc = encode_stat(&st, ROOT_DEV);
                    out_buf[..128].copy_from_slice(&enc);
                    Some((
                        Ok(0),
                        NativeFastOut::Inline {
                            va: args[1],
                            len: 128,
                        },
                    ))
                }
                FastRoReg::Overlay { mnt, ovl } => {
                    let ovl_paths = self.ovl.as_ref()?;
                    let enc = shared
                        .ovl_stat()
                        .get_fstat(&ovl_paths.host_writers, mnt, ovl)?;
                    out_buf[..128].copy_from_slice(&enc);
                    Some((
                        Ok(0),
                        NativeFastOut::Inline {
                            va: args[1],
                            len: 128,
                        },
                    ))
                }
            };
        }
        // OverlayFS container path-stat cache (BKL-free RwLock read).
        if self.paths.is_none() {
            let ovl_paths = self.ovl.as_ref()?;
            let key = self.ovl_cache_key(nr, args, inline_path)?;
            let val = shared.ovl_stat().get(&ovl_paths.host_writers, &key)?;
            return match val {
                OvlStatVal::Err(e) => Some((Err(e), NativeFastOut::None)),
                OvlStatVal::OkNoOut => Some((Ok(0), NativeFastOut::None)),
                OvlStatVal::OkBytes(bytes) => match nr {
                    78 => {
                        let size = args[3] as usize;
                        let n = bytes.len().min(size).min(out_buf.len());
                        out_buf[..n].copy_from_slice(&bytes[..n]);
                        Some((
                            Ok(n as u64),
                            NativeFastOut::Inline {
                                va: args[2],
                                len: n,
                            },
                        ))
                    }
                    79 if bytes.len() == 128 => {
                        out_buf[..128].copy_from_slice(&bytes);
                        Some((
                            Ok(0),
                            NativeFastOut::Inline {
                                va: args[2],
                                len: 128,
                            },
                        ))
                    }
                    291 if bytes.len() == 256 => {
                        out_buf[..256].copy_from_slice(&bytes);
                        Some((
                            Ok(0),
                            NativeFastOut::Inline {
                                va: args[4],
                                len: 256,
                            },
                        ))
                    }
                    _ => None,
                },
            };
        }
        let p = self.paths.as_ref()?;

        let path = inline_path?;
        if path.is_empty() {
            return None;
        }
        let dirfd = args[0] as i32;
        let cwd = match path[0] {
            b'/' => p.root,
            _ if dirfd == AT_FDCWD => p.cwd?,
            _ => return None,
        };

        match nr {
            48 | 439 => {
                let amode = args[2] as u32;
                let flags = if nr == 439 { args[3] as u32 } else { 0 };
                faccessat_flags(amode, flags).ok()?;
                let cred = if flags & AT_EACCESS != 0 {
                    p.eaccess_cred
                } else {
                    p.access_cred
                };
                let res = p.vfs.access(
                    p.root,
                    cwd,
                    path,
                    amode,
                    flags & AT_SYMLINK_NOFOLLOW == 0,
                    cred,
                )?;
                Some((res.map(|()| 0), NativeFastOut::None))
            }
            78 => {
                let buf_va = args[2];
                let size = args[3] as usize;
                if size as isize <= 0 {
                    return None;
                }
                let cap = size.min(out_buf.len());
                let n =
                    match p
                        .vfs
                        .readlink(p.root, cwd, path, &mut out_buf[..cap], p.eaccess_cred)?
                    {
                        Ok(n) => n,
                        Err(e) => return Some((Err(e), NativeFastOut::None)),
                    };
                if n == out_buf.len() && size > out_buf.len() {
                    return None;
                }
                Some((Ok(n as u64), NativeFastOut::Inline { va: buf_va, len: n }))
            }
            79 => {
                let buf_va = args[2];
                let flags = args[3] as u32;
                newfstatat_flags(flags).ok()?;
                if flags & AT_STATX_FORCE_SYNC != 0 {
                    return None;
                }
                let st = match p.vfs.stat(
                    p.root,
                    cwd,
                    path,
                    flags & AT_SYMLINK_NOFOLLOW == 0,
                    p.eaccess_cred,
                )? {
                    Ok(st) => st,
                    Err(e) => return Some((Err(e), NativeFastOut::None)),
                };
                let enc = encode_stat(&st, ROOT_DEV);
                out_buf[..128].copy_from_slice(&enc);
                Some((
                    Ok(0),
                    NativeFastOut::Inline {
                        va: buf_va,
                        len: 128,
                    },
                ))
            }
            291 => {
                let flags = args[2] as u32;
                let mask = args[3] as u32;
                let buf_va = args[4];
                if mask & STATX_MNT_ID_UNIQUE != 0 || flags & AT_STATX_FORCE_SYNC != 0 {
                    return None;
                }
                let flags = statx_flags(flags, mask).ok()?;
                let st = match p.vfs.stat(
                    p.root,
                    cwd,
                    path,
                    flags & AT_SYMLINK_NOFOLLOW == 0,
                    p.eaccess_cred,
                )? {
                    Ok(st) => st,
                    Err(e) => return Some((Err(e), NativeFastOut::None)),
                };
                let enc = encode_statx(&encode_stat(&st, ROOT_DEV), ROOT_MOUNT, st.btime_ns);
                out_buf[..256].copy_from_slice(&enc);
                Some((
                    Ok(0),
                    NativeFastOut::Inline {
                        va: buf_va,
                        len: 256,
                    },
                ))
            }
            _ => None,
        }
    }

    /// Runs the syscall `cpu` stopped at without the BKL. Returns [`FastOutcome::InGuest`] or
    /// [`FastOutcome::LeftGuest`] when done (the result written to x0); on
    /// [`FastOutcome::Fallback`] the caller handles it normally with the BKL held, and nothing but
    /// [`TaskState::fast_sleep`] (and `TaskSync::in_guest`/`entry` if it slept) has been changed.
    pub(crate) fn syscall(&self, shared: &Shared, task: &Task, cpu: &mut Cpu) -> FastOutcome {
        // With an ic ivau not yet invalidated, the thread must first enter the kernel to invalidate
        // it (task::handle); under PTRACE_SYSCALL it must stop at entry and exit, and when
        // single-stepping the finished syscall must be reported (crate::ptrace); with seccomp it
        // must be checked first (crate::seccomp)
        if self.traced
            || cpu.state().ivau_page != 0
            || task.syscall_traced.load(Ordering::Relaxed)
            || task.stepping.load(Ordering::Relaxed)
            || !self.seccomp_allows(task, cpu)
        {
            return FastOutcome::Fallback;
        }
        crate::bug::trap(crate::bug::Trap::Fast, self.tid);
        let Some(done) = self.dispatch(shared, task, cpu) else {
            return FastOutcome::Fallback;
        };
        let (r, outcome) = match done {
            Done::InGuest(r) => (r, FastOutcome::InGuest),
            Done::LeftGuest(r) => (r, FastOutcome::LeftGuest),
        };
        cpu.state_mut().x[0] = match r {
            Ok(v) => v,
            Err(e) => e.to_syscall_return(),
        };
        outcome
    }

    /// What may run without checking under seccomp: the vDSO stubs' clock reads
    /// ([`crate::vdso::clock_stub_at`]; on Linux they do not enter the kernel), and numbers for
    /// which the filter always returns ALLOW ([`crate::seccomp::always_allowed`]).
    fn seccomp_allows(&self, task: &Task, cpu: &Cpu) -> bool {
        if !task.seccomp_on.load(Ordering::Relaxed) {
            return true;
        }
        let s = cpu.state();
        crate::vdso::clock_stub_at(self.vdso, s.pc, s.x[8], s.x[0])
            || crate::seccomp::always_allowed(task, s.x[8])
    }

    #[inline(always)]
    fn dispatch(&self, shared: &Shared, task: &Task, cpu: &Cpu) -> Option<Done> {
        let s = cpu.state();
        match s.x[8] {
            63 => self
                .pipe_io(shared, cpu, s.x[0] as i32, s.x[1], s.x[2] as usize, false)
                .map(Done::InGuest),
            64 => self
                .pipe_io(shared, cpu, s.x[0] as i32, s.x[1], s.x[2] as usize, true)
                .or_else(|| self.tty_write(shared, cpu, s.x[0] as i32, s.x[1], s.x[2] as usize))
                .map(Done::InGuest),
            66 => self
                .tty_writev(shared, cpu, s.x[0] as i32, s.x[1], s.x[2] as i32)
                .map(Done::InGuest),
            73 => self
                .ppoll(shared, cpu, s.x[0], s.x[1] as usize, s.x[2], s.x[3])
                .map(Done::InGuest),
            205 => self.getpeername(s.x[0] as i32).map(Done::InGuest),
            207 => self
                .recvfrom(s.x[0] as i32, s.x[2] as usize, s.x[3] as u32, s.x[4])
                .map(Done::InGuest),
            98 if s.x[1] as u32 & FUTEX_PRIVATE_FLAG != 0 || !self.in_shared_map(s.x[0]) => {
                futex(shared, (task, cpu, self.mm), self.time[0])
            }
            101 => nanosleep(task, cpu, s.x[0]),
            115 => {
                let clock = s.x[0] as i32;
                clock_nanosleep(
                    task,
                    cpu,
                    (clock, self.offset(clock)),
                    s.x[1] as u32,
                    s.x[2],
                )
            }
            124 => Some(Done::LeftGuest(sched_yield(task))),
            113 => self
                .clock_gettime(cpu, s.x[0] as i32, s.x[1])
                .map(Done::InGuest),
            114 => clock_getres(cpu, s.x[0] as i32, s.x[1]).map(Done::InGuest),
            169 => gettimeofday(cpu, s.x[0], s.x[1]).map(Done::InGuest),
            // getpid, getppid, getuid, geteuid, getgid, getegid, gettid
            172..=178 => {
                if shared.fast_epoch() != self.epoch {
                    return None;
                }
                Some(Done::InGuest(Ok(match s.x[8] {
                    172 => self.ns_tgid as u64,
                    173 => self.ns_ppid as u64,
                    174 => u64::from(self.uid),
                    175 => u64::from(self.euid),
                    176 => u64::from(self.gid),
                    177 => u64::from(self.egid),
                    _ => self.ns_tid as u64,
                })))
            }
            // faccessat, readlinkat, newfstatat, statx, faccessat2
            48 | 78 | 79 | 291 | 439 => {
                let p = self.paths.as_ref()?;
                if shared.fast_epoch() != self.epoch {
                    return None;
                }
                match s.x[8] {
                    48 => p.faccessat(cpu, s.x[0] as i32, s.x[1], s.x[2] as u32, 0),
                    78 => p.readlinkat(cpu, s.x[0] as i32, s.x[1], s.x[2], s.x[3] as usize),
                    79 => p.newfstatat(cpu, s.x[0] as i32, s.x[1], s.x[2], s.x[3] as u32),
                    291 => p.statx(
                        cpu,
                        s.x[0] as i32,
                        s.x[1],
                        s.x[2] as u32,
                        s.x[3] as u32,
                        s.x[4],
                    ),
                    _ => p.faccessat(cpu, s.x[0] as i32, s.x[1], s.x[2] as u32, s.x[3] as u32),
                }
                .map(Done::InGuest)
            }
            _ => None,
        }
    }

    fn pipe_io(
        &self,
        shared: &Shared,
        cpu: &Cpu,
        fd: i32,
        addr: u64,
        len: usize,
        write: bool,
    ) -> Option<SysResult> {
        let entry = self.pipes.get(fd as usize)?.as_ref()?;
        let allowed = if write { entry.write } else { entry.read };
        if !allowed || !PipeUserPage::fits(addr, len) {
            return None;
        }
        let gate = shared.try_enter_fast_pipe()?;
        if gate.pipe_watched(entry.watch_bit)
            || self.fd_epoch.load(Ordering::Acquire) != self.fd_epoch_seen
        {
            return None;
        }
        let pipe = entry.pipe.upgrade()?;
        let host = cpu.translate(addr, if write { prot::READ } else { prot::WRITE })?;
        // SAFETY: the translation covers the whole range and in_guest stays set.
        let page = unsafe { PipeUserPage::translated(host, len) };
        let n = if write {
            pipe.try_fast_write(&gate, page)?
        } else {
            pipe.try_fast_read(&gate, page)?
        };
        Some(Ok(n as u64))
    }

    fn tty_epochs_match(&self, shared: &Shared) -> bool {
        shared.fast_epoch() == self.epoch
            && self.fd_epoch.load(Ordering::Acquire) == self.fd_epoch_seen
    }

    /// Out-of-line so its 4 KiB stack scratch buffer neither forces a stack probe on every
    /// [`Fast::syscall`] entry nor pushes [`Fast::dispatch`] past the inlining threshold.
    #[inline(never)]
    fn tty_write(
        &self,
        shared: &Shared,
        cpu: &Cpu,
        fd: i32,
        addr: u64,
        len: usize,
    ) -> Option<SysResult> {
        if len == 0 || len > FAST_TTY_MAX {
            return None;
        }
        let entry = self.ttys.get(fd as usize)?.as_ref()?;
        if !self.tty_epochs_match(shared) {
            return None;
        }
        let mut scratch = [const { MaybeUninit::<u8>::uninit() }; FAST_TTY_MAX];
        let data = read(cpu, addr, &mut scratch[..len])?;
        self.tty_write_bytes(shared, entry, data)
    }

    /// Out-of-line for the same reason as [`Self::tty_write`].
    #[inline(never)]
    fn tty_writev(
        &self,
        shared: &Shared,
        cpu: &Cpu,
        fd: i32,
        iov_addr: u64,
        iovcnt: i32,
    ) -> Option<SysResult> {
        if iovcnt <= 0 || iovcnt as usize > FAST_TTY_IOV_MAX {
            return None;
        }
        let entry = self.ttys.get(fd as usize)?.as_ref()?;
        if !self.tty_epochs_match(shared) {
            return None;
        }
        let count = iovcnt as usize;
        let mut iov_raw = [const { MaybeUninit::<u8>::uninit() }; FAST_TTY_IOV_MAX * 16];
        let iov_raw = read(cpu, iov_addr, &mut iov_raw[..count * 16])?;
        let mut iovs = [(0u64, 0usize); FAST_TTY_IOV_MAX];
        let mut total = 0usize;
        for (i, slot) in iovs.iter_mut().take(count).enumerate() {
            let off = i * 16;
            let base = u64::from_le_bytes(iov_raw[off..off + 8].try_into().unwrap());
            let len = usize::try_from(u64::from_le_bytes(
                iov_raw[off + 8..off + 16].try_into().unwrap(),
            ))
            .ok()?;
            total = total.checked_add(len)?;
            if total > FAST_TTY_MAX {
                return None;
            }
            *slot = (base, len);
        }
        if total == 0 {
            return None;
        }
        let mut scratch = [const { MaybeUninit::<u8>::uninit() }; FAST_TTY_MAX];
        let mut pos = 0;
        for &(base, len) in iovs.iter().take(count) {
            if len == 0 {
                continue;
            }
            read(cpu, base, &mut scratch[pos..pos + len])?;
            pos += len;
        }
        debug_assert_eq!(pos, total);
        // SAFETY: `read` initialized every byte in `scratch[..total]`.
        let data = unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<u8>(), total) };
        self.tty_write_bytes(shared, entry, data)
    }

    fn tty_write_bytes(
        &self,
        shared: &Shared,
        entry: &FastTtyFd,
        data: &[u8],
    ) -> Option<SysResult> {
        let (n, wake) = {
            let gate = shared.try_enter_fast_pipe()?;
            if gate.pipe_watched(entry.watch_bit) || !self.tty_epochs_match(shared) {
                return None;
            }
            let output = entry.output.upgrade()?;
            output.try_fast_write(&gate, self.pgid, entry.born, data)?
        };
        // Signal the console's host event AFTER dropping FastPipeGate.
        if let Some(ev) = wake {
            ev.signal();
        }
        Some(Ok(n as u64))
    }

    /// BKL-free non-blocking `ppoll` over plain internet sockets and anonymous pipes.
    /// Returns immediately when at least one fd is ready (or on a zero timeout); falls back to the
    /// BKL path whenever blocking, a signal mask, or any non-fast descriptor is involved.
    #[inline(never)]
    fn ppoll(
        &self,
        shared: &Shared,
        cpu: &Cpu,
        fds: u64,
        nfds: usize,
        timeout: u64,
        sigmask: u64,
    ) -> Option<SysResult> {
        const FAST_POLL_MAX: usize = 64;
        const POLLERR: i16 = 0x008;
        const POLLHUP: i16 = 0x010;
        const POLLNVAL: i16 = 0x020;
        const ALWAYS_REPORTED: i16 = POLLERR | POLLHUP | POLLNVAL;

        if sigmask != 0
            || nfds > FAST_POLL_MAX
            || shared.fast_epoch() != self.epoch
            || nfds as u64 > self.nofile_soft
            || self.fd_epoch.load(Ordering::Acquire) != self.fd_epoch_seen
        {
            return None;
        }
        enum FastTimeout {
            None,
            Zero,
            Finite(Instant, Duration),
        }
        let tmo = if timeout == 0 {
            FastTimeout::None
        } else {
            let mut tb = [const { MaybeUninit::<u8>::uninit() }; 16];
            let tb = read(cpu, timeout, &mut tb)?;
            let sec = i64::from_le_bytes(tb[..8].try_into().unwrap());
            let nsec = i64::from_le_bytes(tb[8..16].try_into().unwrap());
            if !(0..=1_000_000_000).contains(&sec) || !(0..1_000_000_000).contains(&nsec) {
                return None;
            }
            if sec == 0 && nsec == 0 {
                FastTimeout::Zero
            } else {
                FastTimeout::Finite(Instant::now(), Duration::new(sec as u64, nsec as u32))
            }
        };
        if nfds == 0 {
            return match tmo {
                FastTimeout::Zero => Some(Ok(0)),
                FastTimeout::None | FastTimeout::Finite(..) => None,
            };
        }
        let byte_len = nfds * 8;
        let mut raw_uninit = [const { MaybeUninit::<u8>::uninit() }; FAST_POLL_MAX * 8];
        read(cpu, fds, &mut raw_uninit[..byte_len])?;
        // SAFETY: `read` initialized every byte in `raw_uninit[..byte_len]`.
        let raw = unsafe {
            std::slice::from_raw_parts_mut(raw_uninit.as_mut_ptr().cast::<u8>(), byte_len)
        };
        let mut ready = [0i16; FAST_POLL_MAX];
        let mut host_fds = [(0i32, 0i16, 0i16); FAST_POLL_MAX];
        let mut host_slots = [(0usize, 0i16); FAST_POLL_MAX];
        let mut pins: [Option<Arc<crate::net::FastInet>>; FAST_POLL_MAX] =
            [const { None }; FAST_POLL_MAX];
        let mut host_count = 0usize;

        for (i, chunk) in raw.chunks_exact(8).enumerate() {
            let fd = i32::from_le_bytes(chunk[..4].try_into().unwrap());
            if fd < 0 {
                continue;
            }
            let wanted = i16::from_le_bytes([chunk[4], chunk[5]]);
            let idx = fd as usize;
            if let Some(Some(entry)) = self.inets.get(idx) {
                let inet = entry.inet.upgrade()?;
                if !inet.poll_allowed() {
                    return None;
                }
                host_fds[host_count] = (inet.fd(), wanted, 0);
                host_slots[host_count] = (i, wanted);
                pins[host_count] = Some(inet);
                host_count += 1;
            } else if let Some(Some(entry)) = self.pipes.get(idx) {
                let pipe = entry.pipe.upgrade()?;
                let ev = pipe.fast_readiness(entry.read, entry.write)?;
                ready[i] = ev & (wanted | ALWAYS_REPORTED);
            } else {
                return None;
            }
        }
        if self.fd_epoch.load(Ordering::Acquire) != self.fd_epoch_seen {
            return None;
        }
        if host_count > 0 {
            appine_hal::poll(&mut host_fds[..host_count], Some(Duration::ZERO)).ok()?;
            for (&(slot_idx, wanted), &(_, _, revents)) in
                host_slots[..host_count].iter().zip(&host_fds[..host_count])
            {
                ready[slot_idx] = revents & (wanted | ALWAYS_REPORTED);
            }
        }
        drop(pins);

        let mut n = 0u64;
        for (i, out) in raw.chunks_exact_mut(8).enumerate() {
            let ev = ready[i];
            n += (ev != 0) as u64;
            out[6..8].copy_from_slice(&ev.to_le_bytes());
        }
        if n == 0 && !matches!(tmo, FastTimeout::Zero) {
            return None;
        }
        if let FastTimeout::Finite(..) = tmo {
            // Verify timeout is writable before modifying `fds`, so a read-only or CoW timeout
            // falls back to the BKL path without leaving `fds` modified.
            cpu.translate(timeout, prot::WRITE)?;
            let end = timeout.checked_add(15)?;
            if end / PAGE_SIZE != timeout / PAGE_SIZE {
                cpu.translate(end, prot::WRITE)?;
            }
        }
        write(cpu, fds, raw)?;
        if let FastTimeout::Finite(start, dur) = tmo {
            let left = dur.saturating_sub(start.elapsed());
            write(
                cpu,
                timeout,
                &pair(left.as_secs() as i64, left.subsec_nanos() as i64),
            )?;
        }
        Some(Ok(n))
    }

    /// BKL-free `recvfrom` `EAGAIN` fast path for unwatched non-blocking TCP sockets.
    /// Probes the host fd with a zero-timeout `POLLIN` poll so pending data, EOF, errors, and
    /// unconnected sockets leave host state untouched and fall back to the BKL path.
    #[inline(never)]
    fn recvfrom(&self, fd: i32, len: usize, flags: u32, addr: u64) -> Option<SysResult> {
        const POLLIN: i16 = 0x001;
        const MSG_DONTWAIT: u32 = 0x40;

        if fd < 0 || len == 0 || addr != 0 || flags & !MSG_DONTWAIT != 0 {
            return None;
        }
        let entry = self.fast_inet(fd)?;
        if !entry.recv_eagain_allowed(flags & MSG_DONTWAIT != 0) {
            return None;
        }
        let mut pfd = [(entry.fd(), POLLIN, 0)];
        if appine_hal::poll(&mut pfd, Some(Duration::ZERO)).ok()? == 0 && pfd[0].2 == 0 {
            Some(Err(Errno::EAGAIN))
        } else {
            None
        }
    }

    /// BKL-free `getpeername` `ENOTCONN` fast path for unconnected or connecting stream sockets.
    #[inline(never)]
    fn getpeername(&self, fd: i32) -> Option<SysResult> {
        let inet = self.fast_inet(fd)?;
        if !inet.getpeername_enotconn_allowed() {
            return None;
        }
        match appine_hal::net::sockname(inet.fd(), true) {
            Err(e) if e == Errno::ENOTCONN.0 => Some(Err(Errno::ENOTCONN)),
            _ => None,
        }
    }

    fn fast_inet(&self, fd: i32) -> Option<Arc<crate::net::FastInet>> {
        let idx = usize::try_from(fd).ok()?;
        let inet = self.inets.get(idx)?.as_ref()?.inet.upgrade()?;
        if self.fd_epoch.load(Ordering::Acquire) != self.fd_epoch_seen {
            return None;
        }
        Some(inet)
    }

    /// The host clocks and the thread's own CPU clock of `misc::clock_gettime`.
    fn clock_gettime(&self, cpu: &Cpu, clock: i32, tp: u64) -> Option<SysResult> {
        let (sec, nsec) = if self.own_cpu_clock(clock) {
            let (host, base) = self.cpu_clock?;
            let (sec, nsec) = appine_hal::clock_gettime(host).ok()?;
            let ns = (sec as u64 * 1_000_000_000 + nsec as u64).saturating_sub(base);
            ((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64)
        } else if host_clock(clock) {
            super::misc::add_offset(appine_hal::clock_gettime(clock).ok()?, self.offset(clock))
        } else {
            return None;
        };
        write(cpu, tp, &pair(sec, nsec))?;
        Some(Ok(0))
    }

    /// The offset of clock `clock` in the time namespace ([`crate::nsproxy::TimeNs::offset`]).
    fn offset(&self, clock: i32) -> i64 {
        match clock {
            1 | 4 | 6 => self.time[0],
            7 | 9 => self.time[1],
            _ => 0,
        }
    }

    /// `addr` is in a writable shared file mapping.
    fn in_shared_map(&self, addr: u64) -> bool {
        let ranges = self
            .shared_maps
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        ranges.iter().any(|&(s, e)| (s..e).contains(&addr))
    }

    /// `clock` is the thread's own CPU clock: `CLOCK_THREAD_CPUTIME_ID`, or its own as encoded by
    /// `pthread_getcpuclockid` (`misc::cpu_clock`).
    fn own_cpu_clock(&self, clock: i32) -> bool {
        clock == CLOCK_THREAD_CPUTIME_ID
            || clock < 0 && clock & 3 != 3 && clock & 4 != 0 && {
                let tid = !(clock >> 3);
                tid == 0 || tid == self.ns_tid
            }
    }
}

/// Maximum payload size handled by BKL-free foreground PTY slave writes.
const FAST_TTY_MAX: usize = 4096;
/// Maximum `iovec` count handled by BKL-free foreground PTY slave `writev`.
const FAST_TTY_IOV_MAX: usize = 8;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

/// Use the host's clock directly (the clocks of `misc::clock_gettime` that are not CPU clocks).
/// Clocks the host does not know go to the BKL path, which reports the error.
fn host_clock(clock: i32) -> bool {
    clock >= 0 && clock != CLOCK_PROCESS_CPUTIME_ID && clock != CLOCK_THREAD_CPUTIME_ID
}

fn clock_getres(cpu: &Cpu, clock: i32, res: u64) -> Option<SysResult> {
    if !host_clock(clock) {
        return None;
    }
    let (sec, nsec) = appine_hal::clock_getres(clock).ok()?;
    if res != 0 {
        write(cpu, res, &pair(sec, nsec))?;
    }
    Some(Ok(0))
}

fn gettimeofday(cpu: &Cpu, tv: u64, tz: u64) -> Option<SysResult> {
    if tv != 0 {
        let (sec, nsec) = appine_hal::clock_gettime(CLOCK_REALTIME).ok()?;
        write(cpu, tv, &pair(sec, nsec / 1000))?;
    }
    if tz != 0 {
        write(cpu, tz, &super::misc::timezone())?;
    }
    Some(Ok(0))
}

const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_CLOCK_REALTIME: u32 = 256;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;
const TIMER_ABSTIME: u32 = 1;

/// Futex wait and wake of `misc::futex` for private keys (`FUTEX_PRIVATE_FLAG` on any writable
/// page, or non-private operations on private memory), reading syscall arguments from `cpu` with
/// `mm` as the address space's [`crate::mm::Mm::id`]. The timeout is relative in FUTEX_WAIT and
/// absolute in WAIT_BITSET.
/// `monotonic` is the monotonic clock's offset in the time namespace (WAIT_BITSET's absolute
/// timeout is converted with it).
/// Out-of-line so its wait/drop state does not inflate [`Fast::syscall`]'s stack frame or
/// register saves.
#[inline(never)]
fn futex(shared: &Shared, (task, cpu, mm): (&Task, &Cpu, u64), monotonic: i64) -> Option<Done> {
    let s = cpu.state();
    let (uaddr, op, val, timeout, val3) =
        (s.x[0], s.x[1] as u32, s.x[2] as u32, s.x[3], s.x[5] as u32);
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    // FUTEX_CLOCK_REALTIME with another command is ENOSYS, which the BKL path answers
    if op & FUTEX_CLOCK_REALTIME != 0 && cmd != FUTEX_WAIT_BITSET {
        return None;
    }
    let bitset = match cmd {
        FUTEX_WAIT | FUTEX_WAKE => u32::MAX,
        FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET if val3 != 0 => val3,
        _ => return None,
    };
    // The key of a `FUTEX_PRIVATE_FLAG` operation or private memory is the address space and the
    // address (Mm::futex_key; the caller left non-private operations on shared mappings to the BKL
    // path). Borrowed copy-on-write pages and read-only mappings are rare places for a futex: they
    // go to the BKL path too, which reads them
    if !uaddr.is_multiple_of(4) {
        return None;
    }
    let host = cpu.translate(uaddr, prot::WRITE)?.as_ptr().cast::<u32>();
    let key = Key::Private {
        mm,
        addr: uaddr,
        shared: op & FUTEX_PRIVATE_FLAG == 0,
    };
    if cmd == FUTEX_WAKE || cmd == FUTEX_WAKE_BITSET {
        let woken = shared
            .futexes()
            .wake(key, super::misc::wake_count(val), bitset);
        crate::kernel::flush_signals();
        return Some(Done::InGuest(Ok(woken as u64)));
    }
    let deadline = match timeout {
        0 => None,
        addr => {
            let t = read_timespec(cpu, addr)?;
            Some(if cmd == FUTEX_WAIT {
                Expiry::after(t)
            } else {
                let (clock, offset) = if op & FUTEX_CLOCK_REALTIME != 0 {
                    (CLOCK_REALTIME, 0)
                } else {
                    (CLOCK_MONOTONIC, monotonic)
                };
                let t = super::misc::to_host_clock(offset, t);
                Expiry::new(clock, t, true).ok()?
            })
        }
    };
    let Some(waiter) = shared
        .futexes()
        .enqueue_if::<()>(key, bitset, task.event.clone(), || {
            // SAFETY: host points at 4-byte-aligned guest memory in this page; the thread is marked
            // as running guest code, so the page is not released meanwhile
            Ok(unsafe { AtomicU32::from_ptr(host) }.load(Ordering::SeqCst) == val)
        })
        .unwrap()
    else {
        return Some(Done::InGuest(Err(Errno::EAGAIN)));
    };
    let waiting = Enqueued::new(shared, [waiter]);
    crate::bug::trap(crate::bug::Trap::FutexWait, task.tgid);
    let woke = sleep(task, cpu, deadline);
    match waiting.leave() {
        Some(_) => Some(Done::LeftGuest(Ok(0))),
        // Most likely a signal arrived: the BKL path re-checks the value, enqueues again and
        // handles the signal, waiting until the deadline computed here without reading the
        // timeout again ([`TaskState::fast_sleep`])
        None if woke => {
            if deadline.is_some() {
                task.state.borrow_mut().fast_sleep = deadline;
            }
            None
        }
        None => Some(Done::LeftGuest(Err(Errno::ETIMEDOUT))),
    }
}

fn nanosleep(task: &Task, cpu: &Cpu, req: u64) -> Option<Done> {
    let deadline = Expiry::after(read_timespec(cpu, req)?);
    sleep_until(task, cpu, deadline)
}

/// The wall clock, the monotonic clock and the since-boot clock of `misc::clock_nanosleep`.
/// `offset` is this clock's offset in the time namespace (absolute times are converted with it).
fn clock_nanosleep(
    task: &Task,
    cpu: &Cpu,
    (clock, offset): (i32, i64),
    flags: u32,
    req: u64,
) -> Option<Done> {
    if !matches!(clock, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME)
        || flags & !TIMER_ABSTIME != 0
    {
        return None;
    }
    let t = read_timespec(cpu, req)?;
    if flags & TIMER_ABSTIME == 0 {
        return sleep_until(task, cpu, Expiry::new(clock, t, false).ok()?);
    }
    let t = super::misc::to_host_clock(offset, t);
    let deadline = Expiry::new(clock, t, true).ok()?;
    sleep_until(task, cpu, deadline)
}

/// Sleeps until `deadline`. When woken (most likely by a signal) the BKL path goes on sleeping,
/// with the deadline recorded in [`TaskState::fast_sleep`]: it takes that instead of reading the
/// time again, so a relative sleep does not start over from now, the time remaining when a
/// signal interrupts comes from it, and memory unmapped meanwhile is never read (Linux's restart
/// keeps the deadline too).
fn sleep_until(task: &Task, cpu: &Cpu, deadline: Expiry) -> Option<Done> {
    if !sleep(task, cpu, Some(deadline)) {
        return Some(Done::LeftGuest(Ok(0)));
    }
    task.state.borrow_mut().fast_sleep = Some(deadline);
    None
}

/// Sleeps without the BKL until `deadline` (None sleeps forever), or until the thread's event is
/// signalled (futex wake, signal, being ended). While sleeping it does not count as running guest
/// code: a thread that unmaps memory need not wait for it (Mm::sync), and it is marked again on
/// returning to the run loop. Records [`crate::task::KernelEntry`] before marking `sleeping` so
/// `/proc/<pid>/syscall` always sees the syscall while the thread is in state `S`. Returns true
/// when the event was signalled (or a host signal interrupted the wait); a jump of the deadline's
/// clock signals it too ([`crate::itimer::clock_jumped`]), and the locked path then looks at the
/// deadline again.
fn sleep(task: &Task, cpu: &Cpu, deadline: Option<Expiry>) -> bool {
    task.sync.entry.enter(cpu.state(), true);
    task.sync.in_guest.store(false, Ordering::Release);
    task.sleeping.store(true, Ordering::SeqCst);
    let woke = loop {
        let timeout = match deadline {
            Some(d) if d.passed() => break false,
            Some(d) => Some(d.remaining()),
            None => None,
        };
        match task.event.wait(timeout) {
            Ok(false) => {}
            _ => break true,
        }
    };
    task.sleeping.store(false, Ordering::SeqCst);
    if woke {
        task.event.clear();
    }
    woke
}

/// sched_yield: the host thread yields its CPU, as Linux's `do_sched_yield` yields the guest
/// thread's. Spinning threads wait with it (parking_lot's and crossbeam's backoff, Go's osyield,
/// HotSpot's GC termination); when it took the BKL and only returned, eight threads passing a
/// turn around with it went 230 times slower than natively, and spinners slowed every other
/// thread's syscalls. It touches no guest memory, so it does not count as running guest code.
fn sched_yield(task: &Task) -> SysResult {
    task.sync.in_guest.store(false, Ordering::Release);
    std::thread::yield_now();
    Ok(0)
}

/// Reads a `struct timespec` from guest memory (`super::read_timespec`). Returns None when it
/// cannot be read or is invalid, so the BKL path reports the error.
fn read_timespec(cpu: &Cpu, addr: u64) -> Option<Duration> {
    let mut b = [const { MaybeUninit::<u8>::uninit() }; 16];
    let b = read(cpu, addr, &mut b)?;
    let sec = i64::from_le_bytes(b[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(b[8..].try_into().unwrap());
    super::timespec(sec, nsec)
}

/// `struct timespec`, `struct timeval`.
fn pair(a: i64, b: i64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&a.to_le_bytes());
    buf[8..].copy_from_slice(&b.to_le_bytes());
    buf
}

impl Paths {
    fn readlinkat(
        &self,
        cpu: &Cpu,
        dirfd: i32,
        path: u64,
        buf: u64,
        size: usize,
    ) -> Option<SysResult> {
        if size as isize <= 0 {
            return None;
        }
        let mut path_buf = [const { MaybeUninit::<u8>::uninit() }; PATH_MAX];
        let (cwd, path) = self.read_at(cpu, dirfd, path, &mut path_buf)?;
        let mut small = [0u8; 256];
        let small_cap = size.min(small.len());
        let n = match self.vfs.readlink(
            self.root,
            cwd,
            path,
            &mut small[..small_cap],
            self.eaccess_cred,
        )? {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        if n < small.len() || size <= small.len() {
            write(cpu, buf, &small[..n])?;
            return Some(Ok(n as u64));
        }
        let mut out = [0u8; PATH_MAX];
        let cap = size.min(out.len());
        let n = match self
            .vfs
            .readlink(self.root, cwd, path, &mut out[..cap], self.eaccess_cred)?
        {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        // If the target filled the stack buffer and the caller asked for more, fall back so a
        // target longer than PATH_MAX is never truncated.
        if n == out.len() && size > out.len() {
            return None;
        }
        write(cpu, buf, &out[..n])?;
        Some(Ok(n as u64))
    }

    fn faccessat(
        &self,
        cpu: &Cpu,
        dirfd: i32,
        path: u64,
        amode: u32,
        flags: u32,
    ) -> Option<SysResult> {
        faccessat_flags(amode, flags).ok()?;
        let cred = if flags & AT_EACCESS != 0 {
            self.eaccess_cred
        } else {
            self.access_cred
        };
        let mut path_buf = [const { MaybeUninit::<u8>::uninit() }; PATH_MAX];
        let (cwd, path) = self.read_at(cpu, dirfd, path, &mut path_buf)?;
        self.vfs
            .access(
                self.root,
                cwd,
                path,
                amode,
                flags & AT_SYMLINK_NOFOLLOW == 0,
                cred,
            )
            .map(|r| r.map(|()| 0))
    }

    fn newfstatat(
        &self,
        cpu: &Cpu,
        dirfd: i32,
        path: u64,
        buf: u64,
        flags: u32,
    ) -> Option<SysResult> {
        newfstatat_flags(flags).ok()?;
        let st = match self.stat(cpu, dirfd, path, flags)? {
            Ok(st) => st,
            Err(e) => return Some(Err(e)),
        };
        write(cpu, buf, &encode_stat(&st, ROOT_DEV))?;
        Some(Ok(0))
    }

    fn statx(
        &self,
        cpu: &Cpu,
        dirfd: i32,
        path: u64,
        flags: u32,
        mask: u32,
        buf: u64,
    ) -> Option<SysResult> {
        if mask & super::fs::STATX_MNT_ID_UNIQUE != 0 {
            return None;
        }
        let flags = statx_flags(flags, mask).ok()?;
        let st = match self.stat(cpu, dirfd, path, flags)? {
            Ok(st) => st,
            Err(e) => return Some(Err(e)),
        };
        write(
            cpu,
            buf,
            &encode_statx(&encode_stat(&st, ROOT_DEV), ROOT_MOUNT, st.btime_ns),
        )?;
        Some(Ok(0))
    }

    /// The case of `fs::stat_at` where the path is not empty and starts at the root or the current
    /// directory.
    fn stat(&self, cpu: &Cpu, dirfd: i32, path: u64, flags: u32) -> Option<Result<Stat, Errno>> {
        let mut buf = [const { MaybeUninit::<u8>::uninit() }; PATH_MAX];
        let (cwd, path) = self.read_at(cpu, dirfd, path, &mut buf)?;
        self.vfs.stat(
            self.root,
            cwd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            self.eaccess_cred,
        )
    }

    /// Reads a non-empty guest path into `buf` and resolves its starting directory when it stays
    /// inside [`ROOT_MOUNT`] (absolute path or relative to `AT_FDCWD`).
    fn read_at<'b>(
        &self,
        cpu: &Cpu,
        dirfd: i32,
        addr: u64,
        buf: &'b mut [MaybeUninit<u8>; PATH_MAX],
    ) -> Option<(Ino, &'b [u8])> {
        let path = read_path(cpu, addr, buf)?;
        let cwd = match path.first()? {
            b'/' => self.root,
            _ if dirfd == AT_FDCWD => self.cwd?,
            _ => return None,
        };
        Some((cwd, path))
    }
}

/// Reads a NUL-terminated path from guest memory into `buf` (`syscall::read_path`). Returns the
/// initialized prefix before the NUL byte, or None when it cannot be read or is too long.
fn read_path<'b>(
    cpu: &Cpu,
    addr: u64,
    buf: &'b mut [MaybeUninit<u8>; PATH_MAX],
) -> Option<&'b [u8]> {
    let mut done = 0;
    while done < buf.len() {
        let cur = addr.checked_add(done as u64)?;
        let chunk = ((PAGE_SIZE - cur % PAGE_SIZE) as usize).min(buf.len() - done);
        let host = cpu.translate(cur, prot::READ)?;
        // SAFETY: the thread is marked as running guest code, so this page's host memory is not
        // released meanwhile
        let bytes = unsafe { std::slice::from_raw_parts(host.as_ptr(), chunk) };
        if let Some(n) = bytes.iter().position(|&b| b == 0) {
            // SAFETY: MaybeUninit<u8> has the same layout as u8, and `buf[..done + n]` is
            // initialized after this copy.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    buf[done..].as_mut_ptr().cast::<u8>(),
                    n,
                );
                return Some(std::slice::from_raw_parts(
                    buf.as_ptr().cast::<u8>(),
                    done + n,
                ));
            }
        }
        // SAFETY: MaybeUninit<u8> has the same layout as u8 and `chunk <= buf.len() - done`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                buf[done..].as_mut_ptr().cast::<u8>(),
                chunk,
            );
        }
        done += chunk;
    }
    None
}

/// Reads guest memory into `buf`, requiring every page to be readable; returns the initialized
/// slice, or None when it cannot be read.
fn read<'b>(cpu: &Cpu, addr: u64, buf: &'b mut [MaybeUninit<u8>]) -> Option<&'b [u8]> {
    let mut done = 0;
    while done < buf.len() {
        let cur = addr.checked_add(done as u64)?;
        let chunk = ((PAGE_SIZE - cur % PAGE_SIZE) as usize).min(buf.len() - done);
        let host = cpu.translate(cur, prot::READ)?;
        // SAFETY: as in read_path; MaybeUninit<u8> has the same layout as u8.
        unsafe {
            std::ptr::copy_nonoverlapping(
                host.as_ptr(),
                buf[done..].as_mut_ptr().cast::<u8>(),
                chunk,
            );
        }
        done += chunk;
    }
    // SAFETY: every byte in `buf` was initialized by the loop above.
    Some(unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) })
}

/// Writes guest memory, requiring every page to be writable; returns None when it cannot be
/// written (part may already be written; the normal path writes it again).
fn write(cpu: &Cpu, addr: u64, data: &[u8]) -> Option<()> {
    let mut done = 0;
    while done < data.len() {
        let cur = addr.checked_add(done as u64)?;
        let chunk = ((PAGE_SIZE - cur % PAGE_SIZE) as usize).min(data.len() - done);
        let host = cpu.translate(cur, prot::WRITE)?;
        // SAFETY: as in read_path
        unsafe { std::ptr::copy_nonoverlapping(data[done..].as_ptr(), host.as_ptr(), chunk) };
        done += chunk;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use appine_engine::{Cpu, PAGE_SIZE, prot};

    use super::*;
    use crate::cell::RefCell;
    use crate::cred::OVERFLOW_ID;
    use crate::fd::oflags;
    use crate::kernel::{Cx, Kernel, Shared};
    use crate::mm::flags::{MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED};
    use crate::pidns::PidNs;
    use crate::process::Tier;
    use crate::pseudo::{Entry, PseudoNode};
    use crate::task::{FsContext, Task, TaskState};
    use crate::uaccess::UserSlice;
    use crate::vfs::{INIT_MNT_NS, MntNs, Node};

    fn run_fast_outcome(
        fast: &Fast,
        shared: &Shared,
        task: &Task,
        cpu: &mut Cpu,
        nr: u64,
        args: [u64; 6],
    ) -> FastOutcome {
        let s = cpu.state_mut();
        s.x[..6].copy_from_slice(&args);
        s.x[8] = nr;
        fast.syscall(shared, task, cpu)
    }

    fn run_fast(
        fast: &Fast,
        shared: &Shared,
        task: &Task,
        cpu: &mut Cpu,
        nr: u64,
        args: [u64; 6],
    ) -> Option<u64> {
        (run_fast_outcome(fast, shared, task, cpu, nr, args) != FastOutcome::Fallback)
            .then(|| cpu.state().x[0])
    }

    fn run_fast_noargs(
        fast: &Fast,
        shared: &Shared,
        task: &Task,
        cpu: &mut Cpu,
        nr: u64,
    ) -> Option<u64> {
        run_fast(fast, shared, task, cpu, nr, [0; 6])
    }

    fn run_slow(cx: &mut Cx<'_>, cpu: &mut Cpu, nr: u64, args: [u64; 6]) -> u64 {
        let s = cpu.state_mut();
        s.x[..6].copy_from_slice(&args);
        s.x[8] = nr;
        let _ = super::super::dispatch(cx, cpu);
        cpu.state().x[0]
    }

    struct PipeFixture {
        cpu: Cpu,
        task: Rc<Task>,
        shared: Arc<Shared>,
        fast: Fast,
        addr: u64,
    }

    impl PipeFixture {
        fn new() -> Self {
            use crate::fd::oflags;
            let mut k = Kernel::new(Tier::Interpreter);
            let (proc, addr, cpu) = crate::pseudo::tests::add_task(&mut k, 20, 0, true, b"");
            let task = k.tasks[&proc.pid].clone();
            let shared = Arc::new(Shared::new(k));
            let fast = {
                let mut state = task.state.borrow_mut();
                let mut cx = Cx::new(&shared, shared.lock(), &task, &mut state);
                super::super::fs::pipe2(&mut cx, addr, oflags::O_NONBLOCK).unwrap();
                assert_eq!(
                    super::super::get::<8>(&cx, addr).unwrap(),
                    [0, 0, 0, 0, 1, 0, 0, 0]
                );
                super::super::put(&cx, addr, *b"pipe").unwrap();
                super::super::put(&cx, addr + PAGE_SIZE, *b"????").unwrap();
                super::super::fs::fcntl(&mut cx, 1, 1031, PAGE_SIZE).unwrap(); // F_SETPIPE_SZ
                Fast::new(&shared, &task, cx.t)
            };
            Self {
                cpu,
                task,
                shared,
                fast,
                addr,
            }
        }

        fn locked<R>(&mut self, f: impl FnOnce(&mut Cx<'_>, &mut Fast) -> R) -> R {
            let k = self.shared.lock();
            let mut state = self.task.state.borrow_mut();
            f(
                &mut Cx::new(&self.shared, k, &self.task, &mut state),
                &mut self.fast,
            )
        }

        fn io(&mut self, nr: u64, fd: i32, addr: u64, len: u64) -> Option<u64> {
            self.task.sync.in_guest.store(true, Ordering::Release);
            let outcome = run_fast_outcome(
                &self.fast,
                &self.shared,
                &self.task,
                &mut self.cpu,
                nr,
                [fd as u64, addr, len, 0, 0, 0],
            );
            assert!(self.task.sync.in_guest.swap(false, Ordering::AcqRel));
            assert_eq!(self.task.sync.entry.get(), None);
            match outcome {
                FastOutcome::InGuest => Some(self.cpu.state().x[0]),
                FastOutcome::Fallback => {
                    assert_eq!(self.cpu.state().x[0], fd as u64);
                    None
                }
                FastOutcome::LeftGuest => panic!("pipe I/O left guest mode"),
            }
        }
    }

    fn pipe_at(cx: &Cx<'_>, fd: i32) -> Rc<RefCell<crate::pipe::Pipe>> {
        let file = cx.fds().get(fd).unwrap();
        let crate::fd::FileKind::Pipe(end) = &file.borrow().kind else {
            panic!("expected pipe")
        };
        end.pipe.clone()
    }

    #[test]
    fn fast_pipe_preserves_bytes_slots_and_edges_across_bkl_io() {
        use super::super::{fs, get};
        let mut f = PipeFixture::new();
        let initial_room = f.locked(|cx, _| pipe_at(cx, 0).borrow().room);
        let src = f.addr;
        let dst = src + PAGE_SIZE;
        assert_eq!(f.io(63, 0, dst, 4), None);
        assert_eq!(f.io(64, 1, src, 2), Some(2));
        assert_eq!(f.io(64, 1, src + 2, 2), Some(2)); // merge despite no free slot
        assert_eq!(f.io(64, 1, src, PAGE_SIZE), None);
        f.locked(|cx, _| {
            let pipe = pipe_at(cx, 0);
            let p = pipe.borrow();
            assert_eq!(p.snapshot(4), b"pipe");
            assert_eq!(
                (p.bytes().len(), p.used_slots(), p.writes, p.room),
                (4, 1, 2, initial_room)
            );
            assert_eq!(get::<4>(cx, dst).unwrap(), *b"????");
        });
        assert_eq!(f.io(63, 0, dst, 2), Some(2));
        assert_eq!(f.io(63, 0, dst + 2, 8), Some(2));
        f.locked(|cx, _| {
            let p = pipe_at(cx, 0);
            assert_eq!(
                (p.borrow().used_slots(), p.borrow().room),
                (0, initial_room + 1)
            );
            assert_eq!(get::<4>(cx, dst).unwrap(), *b"pipe");
            assert_eq!(fs::write(cx, 1, src, PAGE_SIZE as usize), Ok(PAGE_SIZE));
            assert_eq!(fs::read(cx, 0, dst, PAGE_SIZE as usize), Ok(PAGE_SIZE));
            assert_eq!(get::<4096>(cx, src).unwrap(), get::<4096>(cx, dst).unwrap());
            assert_eq!(cx.fds().get(0).unwrap().borrow().reads, 1);
            assert_eq!((p.borrow().writes, p.borrow().room), (3, initial_room + 2));
            assert!(!crate::kernel::has_pending_wakeups());
            p.borrow_mut().push_pages(b"x", 0, false);
        });
        assert_eq!(f.io(64, 1, src, 1), None); // nonmergeable slot
        assert_eq!(f.io(63, 0, dst, 1), Some(1));
        assert_eq!(f.io(64, 1, src, PAGE_SIZE), Some(PAGE_SIZE));
        assert_eq!(f.io(64, 1, src, 1), None);
    }

    #[test]
    fn fast_pipe_falls_back_before_copying_or_consuming() {
        use super::super::{fs, get};
        use crate::process::Signal;
        let mut f = PipeFixture::new();
        let src = f.addr;
        let dst = src + PAGE_SIZE;
        assert_eq!(f.io(64, 1, src, 4), Some(4));
        for (nr, fd) in [(63, 0), (64, 1)] {
            for (addr, len) in [
                (0, 1),
                (u64::MAX, 1),
                (src, 0),
                (src, PAGE_SIZE + 1),
                (dst - 1, 2),
            ] {
                assert_eq!(f.io(nr, fd, addr, len), None);
            }
            assert_eq!(f.io(nr, 1 - fd, src, 1), None);
        }
        f.locked(|cx, _| cx.mm_mut().mprotect(dst, PAGE_SIZE, prot::READ).unwrap());
        assert_eq!(f.io(63, 0, dst, 4), None);
        f.locked(|cx, _| {
            assert_eq!(fs::read(cx, 0, dst, 4), Err(Errno::EFAULT));
            assert_eq!(get::<4>(cx, dst).unwrap(), *b"????");
            let pipe = pipe_at(cx, 0);
            assert_eq!(pipe.borrow().snapshot(4), b"pipe");
            assert_eq!(pipe.borrow().writes, 1);
            pipe.borrow_mut().splicing = true;
        });
        assert_eq!(f.io(63, 0, src, 1), None);
        assert_eq!(f.io(64, 1, src, 1), None);
        f.locked(|cx, _| {
            let p = pipe_at(cx, 0);
            let mut p = p.borrow_mut();
            p.splicing = false;
            p.consume(4, false);
            p.push_vmsplice(b"pipe", 0, &cx.t.mm, src);
            assert!(p.has_vm_sources());
        });
        assert_eq!(f.io(63, 0, src, 1), None);
        assert_eq!(f.io(64, 1, src, 1), None);
        f.locked(|cx, fast| {
            assert_eq!(fs::read(cx, 0, src, 4), Ok(4));
            fs::close(cx, 0).unwrap();
            fast.refresh(cx.shared, cx.task, cx.t);
        });
        assert_eq!(f.io(64, 1, src, 1), None);
        f.locked(|cx, _| {
            assert_eq!(fs::write(cx, 1, src, 1), Err(Errno::EPIPE));
            assert_ne!(cx.task.pending.borrow().set() & Signal::PIPE.bit(), 0);
        });
    }

    #[test]
    fn fast_pipe_read_leaves_cow_break_to_bkl() {
        let mut f = PipeFixture::new();
        let src = f.addr;
        let dst = src + PAGE_SIZE;
        assert_eq!(f.io(64, 1, src, 4), Some(4));
        let child = f.locked(|cx, _| cx.mm_mut().fork().unwrap());
        assert_eq!(f.io(63, 0, dst, 4), None);
        f.locked(|cx, _| {
            assert_eq!(super::super::fs::read(cx, 0, dst, 4), Ok(4));
            assert_eq!(super::super::get::<4>(cx, dst).unwrap(), *b"pipe");
            let mut buf = [0; 4];
            child
                .borrow()
                .read(crate::uaccess::UserSlice::new(dst, 4), &mut buf)
                .unwrap();
            assert_eq!(buf, *b"????");
            drop(child);
        });
    }

    #[test]
    fn fast_pipe_tracks_fd_replacement_exec_and_unshare() {
        use super::super::fs;
        use crate::fd::{FileKind, OpenFile, oflags};
        let mut f = PipeFixture::new();
        let addr = f.addr;
        f.locked(|cx, fast| {
            fs::dup3(cx, 1, 2, oflags::O_CLOEXEC).unwrap();
            fast.refresh(cx.shared, cx.task, cx.t);
        });
        assert_eq!(f.io(64, 2, addr, 1), Some(1));
        f.locked(|cx, _| {
            fs::dup3(cx, 0, 1, 0).unwrap();
        });
        assert_eq!(f.io(64, 1, addr, 1), None); // old writer still open through fd 2
        f.locked(|cx, fast| {
            fast.refresh(cx.shared, cx.task, cx.t);
            assert!(!fast.pipes[1].as_ref().unwrap().write);
            let old = fast.fd_epoch_seen;
            let file = OpenFile::new(FileKind::Host(2), oflags::O_WRONLY);
            let host = cx.install_fd(file, false).unwrap();
            fs::close(cx, host).unwrap();
            assert_eq!(fast.fd_epoch.load(Ordering::Acquire), old);
            fs::close_range(cx, 1, 1, 0).unwrap();
        });
        assert_eq!(f.io(63, 1, addr, 1), None);
        f.locked(|cx, fast| {
            fast.refresh(cx.shared, cx.task, cx.t);
            let copy = cx.fds().clone();
            cx.set_fds(Rc::new(RefCell::new(copy)));
            fast.refresh(cx.shared, cx.task, cx.t);
            assert!(Arc::ptr_eq(cx.fds().pipe_epoch(), &fast.fd_epoch));
            let writer = cx.fds().get(2).unwrap();
            let fd = cx.fds_mut().reserve(3..4, 64).unwrap();
            cx.fds_mut().fill(fd, writer, true);
            assert_ne!(fast.fd_epoch.load(Ordering::Acquire), fast.fd_epoch_seen);
            fast.refresh(cx.shared, cx.task, cx.t);
            assert!(fast.pipes[3].as_ref().unwrap().write);
            cx.fds_mut().close_on_exec();
        });
        assert_eq!(f.io(64, 2, addr, 1), None);
        f.locked(|cx, fast| {
            fast.refresh(cx.shared, cx.task, cx.t);
            assert_eq!(fast.pipes.len(), 1);
            assert_eq!(fs::read(cx, 0, addr, 1), Ok(1));
            assert_eq!(fs::read(cx, 0, addr, 1), Ok(0)); // last writer closed
        });
        assert_eq!(f.io(63, 0, addr, 1), None);
    }

    #[test]
    fn fast_pipe_excludes_epoll_async_path_fds_and_active_bkl() {
        use super::super::{fs, poll};
        use crate::fd::{FileKind, OpenFile, oflags};
        let mut f = PipeFixture::new();
        let addr = f.addr;
        let shared = f.shared.clone();
        let guard = shared.lock();
        assert_eq!(f.io(64, 1, addr, 4), None);
        drop(guard);
        // An unrelated empty epoll fd leaves the fast pipe path enabled; adding this pipe falls
        // back to the BKL, and closing the epoll restores the fast path.
        let epfd = f.locked(|cx, _| poll::epoll_create1(cx, 0).unwrap() as i32);
        assert_eq!(f.io(64, 1, addr, 4), Some(4));
        assert_eq!(f.io(63, 0, addr + PAGE_SIZE, 4), Some(4));
        f.locked(|cx, _| {
            let mut ev = [0u8; 16];
            ev[..4].copy_from_slice(&1u32.to_le_bytes()); // EPOLLIN
            super::super::put(cx, addr + 256, ev).unwrap();
            poll::epoll_ctl(cx, epfd, 1, 0, addr + 256).unwrap();
        });
        assert_eq!(f.io(64, 1, addr, 4), None);
        f.locked(|cx, _| fs::close(cx, epfd).unwrap());
        assert_eq!(f.io(64, 1, addr, 4), Some(4)); // non-pipe fd leaves snapshot valid
        f.locked(|cx, _| fs::fcntl(cx, 0, 4, oflags::O_ASYNC.into()).unwrap());
        assert_eq!(f.io(64, 1, addr, 4), None);
        assert_eq!(f.io(63, 0, addr, 4), None);
        // Clearing O_ASYNC and sweeping fasync restores the fast path for fd 0/1.
        f.locked(|cx, _| {
            fs::fcntl(cx, 0, 4, 0).unwrap();
            poll::check_fasync(cx.k());
        });
        assert_eq!(f.io(63, 0, addr + PAGE_SIZE, 4), Some(4));
        assert_eq!(f.io(64, 1, addr, 4), Some(4));
        f.locked(|cx, fast| {
            let pipe = pipe_at(cx, 0);
            let path = crate::pipe::PipeEnd::open(&pipe, false, false);
            cx.install_fd(OpenFile::new(FileKind::Pipe(path), oflags::O_PATH), false)
                .unwrap();
            let high_fd = (crate::fd::FAST_PIPE_MAX_FD + 10) as i32;
            cx.t.group.borrow_mut().rlimits[7] = (high_fd as u64 + 16, high_fd as u64 + 16);
            fs::dup3(cx, 1, high_fd, 0).unwrap();
            fast.refresh(cx.shared, cx.task, cx.t);
            assert_eq!(fast.pipes.len(), 2);
            assert!(fast.pipes[0].is_some());
            assert!(fast.pipes[1].is_some());
            assert_eq!(pipe.borrow().snapshot(8), b"pipe");
        });
        assert_eq!(
            f.io(64, (crate::fd::FAST_PIPE_MAX_FD + 10) as i32, addr, 4),
            None
        );
    }

    #[test]
    fn fast_pipe_honors_file_waiters_and_bkl_write_wakes_the_reader() {
        use crate::kernel::{block_for, pipe_watch_bit, wake};
        use std::time::Instant;
        let mut f = PipeFixture::new();
        let addr = f.addr;
        let obj = f.locked(|cx, _| crate::pipe::object(&pipe_at(cx, 0)));
        let other = (1..)
            .find(|&n| pipe_watch_bit(n) != pipe_watch_bit(obj))
            .unwrap();
        for (interest, wanted, watched) in [
            (wake::CHILD, None, false),
            (wake::FILE, Some(other), false),
            (wake::FILE, Some(obj), true),
            (wake::FILE, None, true),
        ] {
            let shared = f.shared.clone();
            let event = Arc::new(appine_hal::Event::new().unwrap());
            let waiter = event.clone();
            let (ready, start) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let k = shared.lock();
                ready.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(10);
                let (_k, result) = block_for(
                    &shared,
                    k,
                    &waiter,
                    Some(deadline),
                    &mut [],
                    interest,
                    wanted.as_ref().map(std::slice::from_ref),
                );
                result.unwrap();
                assert!(Instant::now() < deadline, "pipe waiter timed out");
            });
            start.recv().unwrap();
            f.locked(|cx, _| assert_eq!(cx.kr().has_object_watchers(obj), watched));
            if watched {
                assert_eq!(f.io(64, 1, addr, 1), None);
                f.locked(|cx, _| {
                    assert_eq!(super::super::fs::write(cx, 1, addr, 1), Ok(1));
                    assert!(crate::kernel::has_pending_wakeups());
                });
            } else {
                assert_eq!(f.io(64, 1, addr, 1), Some(1));
                event.signal();
            }
            thread.join().unwrap();
            assert_eq!(f.io(63, 0, addr, 1), Some(1));
        }
    }

    #[test]
    fn fast_pipe_flushes_anonymous_timestamps_for_stat_and_utimensat() {
        use super::super::fs;
        use crate::vfs::Vfs;
        let dir = std::env::temp_dir().join(format!(
            "appine-fast-pipe-time-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::vfs::store::Store::create(&dir).unwrap();
        let mut f = PipeFixture::new();
        let addr = f.addr;
        let seconds =
            |st: &[u8; 128], off: usize| i64::from_le_bytes(st[off..off + 8].try_into().unwrap());
        let ts_ns = |st: &[u8; 128], off: usize| {
            let sec = i64::from_le_bytes(st[off..off + 8].try_into().unwrap());
            let nsec = i64::from_le_bytes(st[off + 8..off + 16].try_into().unwrap());
            sec * 1_000_000_000 + nsec
        };
        f.locked(|cx, fast| {
            let vfs = Rc::new(Vfs::open(&dir).unwrap());
            cx.k().vfs = Some(vfs);
            fs::pipe2(cx, addr, crate::fd::oflags::O_NONBLOCK).unwrap();
            fast.refresh(cx.shared, cx.task, cx.t);
        });
        let (r, w) = (2, 3);
        // Set old timestamps, then fast write/read and verify a delayed fstat reports the
        // actual I/O timestamps (not the delayed stat time).
        f.locked(|cx, _| {
            super::super::put(cx, addr, [0u8; 32]).unwrap();
            super::super::put(cx, addr, 42i64.to_le_bytes()).unwrap();
            super::super::put(cx, addr + 16, 43i64.to_le_bytes()).unwrap();
            super::super::put(cx, addr + 64, [0u8; 1]).unwrap();
            fs::utimensat(cx, r, addr + 64, addr, 0x1000).unwrap();
            let st = fs::file_stat(cx, &cx.fds().get(r).unwrap()).unwrap();
            assert_eq!((seconds(&st, 72), seconds(&st, 88)), (42, 43));
        });
        let before_write = crate::tty::wall_ns();
        assert_eq!(f.io(64, w, addr, 4), Some(4));
        let after_write = crate::tty::wall_ns();
        std::thread::sleep(Duration::from_millis(15));
        f.locked(|cx, _| {
            let st = fs::file_stat(cx, &cx.fds().get(r).unwrap()).unwrap();
            let mtime = ts_ns(&st, 88);
            let ctime = ts_ns(&st, 104);
            assert!((before_write..=after_write).contains(&mtime));
            assert_eq!(ctime, mtime);
            assert_eq!(seconds(&st, 72), 42);
        });
        let before_read = crate::tty::wall_ns();
        assert_eq!(f.io(63, r, addr + PAGE_SIZE, 4), Some(4));
        let after_read = crate::tty::wall_ns();
        std::thread::sleep(Duration::from_millis(15));
        f.locked(|cx, _| {
            let st = fs::file_stat(cx, &cx.fds().get(w).unwrap()).unwrap();
            let atime = ts_ns(&st, 72);
            assert!((before_read..=after_read).contains(&atime));
        });
        // A fast write followed by utimensat must keep the explicit utimensat timestamp.
        assert_eq!(f.io(64, w, addr, 4), Some(4));
        f.locked(|cx, _| {
            super::super::put(cx, addr, [0u8; 32]).unwrap();
            super::super::put(cx, addr, 50i64.to_le_bytes()).unwrap();
            super::super::put(cx, addr + 16, 51i64.to_le_bytes()).unwrap();
            super::super::put(cx, addr + 64, [0u8; 1]).unwrap();
            fs::utimensat(cx, r, addr + 64, addr, 0x1000).unwrap();
            let st = fs::file_stat(cx, &cx.fds().get(r).unwrap()).unwrap();
            assert_eq!((seconds(&st, 72), seconds(&st, 88)), (50, 51));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn futex_private_flag_handles_shared_mapping_without_shared_maps_lock() {
        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&shared, k, &task, &mut state);

            let shared_addr = cx
                .mm_mut()
                .mmap(
                    0,
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                    MAP_SHARED | MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            let private_addr = cx
                .mm_mut()
                .mmap(
                    0,
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            // Write value 7 at the shared futex word and verify shared_maps contains it.
            cx.mm()
                .write(
                    crate::uaccess::UserSlice::new(shared_addr, 4),
                    &7u32.to_le_bytes(),
                )
                .unwrap();
            let mm_id = cx.mm().id;
            let shared_maps = cx.mm().shared_maps();
            assert!(
                shared_maps
                    .read()
                    .unwrap()
                    .iter()
                    .any(|&(s, e)| (s..e).contains(&shared_addr))
            );
            let slow_private_key = cx.mm().futex_key(shared_addr, true).unwrap();
            assert_eq!(
                slow_private_key,
                Key::Private {
                    mm: mm_id,
                    addr: shared_addr,
                    shared: false,
                }
            );

            let fast = Fast::new(&shared, cx.task, cx.t);

            // Hold an exclusive write lock on shared_maps while running FUTEX_PRIVATE_FLAG:
            // succeeding proves the fast path skips in_shared_map() completely.
            {
                let _write_lock = shared_maps.write().unwrap();

                // FUTEX_WAIT | FUTEX_PRIVATE_FLAG with mismatched val (0 != 7) returns -EAGAIN.
                let wait_res = run_fast(
                    &fast,
                    &shared,
                    cx.task,
                    &mut cpu,
                    98,
                    [
                        shared_addr,
                        u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                        0,
                        0,
                        0,
                        0,
                    ],
                );
                assert_eq!(wait_res, Some(Errno::EAGAIN.to_syscall_return()));

                // FUTEX_WAKE | FUTEX_PRIVATE_FLAG wakes a waiter queued with slow-path private key.
                let ev = Arc::new(appine_hal::Event::new().unwrap());
                let w = shared.futexes().enqueue(slow_private_key, u32::MAX, ev);
                let wake_res = run_fast(
                    &fast,
                    &shared,
                    cx.task,
                    &mut cpu,
                    98,
                    [
                        shared_addr,
                        u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG),
                        1,
                        0,
                        0,
                        0,
                    ],
                );
                assert_eq!(wake_res, Some(1));
                assert!(w.is_woken());
                assert!(!shared.futexes().is_queued(&w));
            }

            // Non-private futex on a MAP_SHARED address must fall back to the BKL slow path.
            let non_private_shared = run_fast(
                &fast,
                &shared,
                cx.task,
                &mut cpu,
                98,
                [shared_addr, u64::from(FUTEX_WAKE), 1, 0, 0, 0],
            );
            assert_eq!(non_private_shared, None);

            // Non-private futex on a MAP_PRIVATE address stays on the fast path with shared: true,
            // matching Mm::futex_key(private_addr, false) and not waking shared: false waiters.
            let priv_shared_key = cx.mm().futex_key(private_addr, false).unwrap();
            let priv_private_key = cx.mm().futex_key(private_addr, true).unwrap();
            let ev1 = Arc::new(appine_hal::Event::new().unwrap());
            let ev2 = Arc::new(appine_hal::Event::new().unwrap());
            let w_shared = shared.futexes().enqueue(priv_shared_key, u32::MAX, ev1);
            let w_private = shared.futexes().enqueue(priv_private_key, u32::MAX, ev2);
            let non_private_priv = run_fast(
                &fast,
                &shared,
                cx.task,
                &mut cpu,
                98,
                [private_addr, u64::from(FUTEX_WAKE), 2, 0, 0, 0],
            );
            assert_eq!(non_private_priv, Some(1));
            assert!(w_shared.is_woken());
            assert!(!shared.futexes().is_queued(&w_shared));
            assert!(!w_private.is_woken());
            assert!(shared.futexes().is_queued(&w_private));
            assert!(!shared.futexes().remove(&w_private));
        }
        drop(cpu);
        drop(shared);
    }

    #[test]
    fn id_syscalls_match_slow_path_across_threads_pid_ns_and_cred_changes() {
        const ID_NRS: [u64; 7] = [172, 173, 174, 175, 176, 177, 178];

        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut leader_cpu) =
            crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let group = kernel.groups[&proc.pid].clone();
        // Put the process in a child pid namespace where local pid/tid differ from global 20/21.
        let child_pid_ns = PidNs::child(&PidNs::init(), group.borrow().cred.user_ns.clone());
        kernel.register_pid(&child_pid_ns, 20, &[1]).unwrap();
        kernel.register_pid(&child_pid_ns, 21, &[2]).unwrap();
        group.borrow_mut().pid_ns = child_pid_ns;

        // Add a second thread (tid 21) in the same thread group.
        let worker_mm = kernel.tasks[&20].res.borrow().mm.clone();
        // SAFETY: worker_mm is held by worker's TaskState for the lifetime of worker_cpu.
        let mut worker_cpu = unsafe { Cpu::new(worker_mm.borrow().mmu()) };
        let worker_state = TaskState {
            mm: worker_mm,
            fds: Rc::new(RefCell::new(crate::fd::FdTable::new())),
            fs: Rc::new(RefCell::new(FsContext {
                root: Node::ROOT,
                cwd: Node::ROOT,
                umask: 0o022,
                mnt_ns: MntNs::standalone(INIT_MNT_NS, kernel.init_ns.ipc.owner.clone()),
            })),
            group: group.clone(),
            vfs: None,
            altstack: Default::default(),
            clear_child_tid: 0,
            vfork_done: None,
            restart: None,
            fast_sleep: None,
            sem_undo: Rc::new(crate::ipc::SemUndo::new()),
        };
        let worker = Task::new(
            21,
            20,
            &worker_cpu,
            worker_state,
            kernel.init_ns.clone(),
            0,
            [0; 16],
        )
        .unwrap();
        group.borrow_mut().threads.push(21);
        kernel.tasks.insert(21, worker);

        let shared = Arc::new(Shared::new(kernel));
        {
            let k = shared.lock();
            let leader = k.tasks[&20].clone();
            let worker = k.tasks[&21].clone();
            let mut leader_state = leader.state.borrow_mut();
            let mut worker_fast = Fast::new(&shared, &worker, &worker.state.borrow());
            let mut leader_fast = Fast::new(&shared, &leader, &leader_state);
            let mut cx = Cx::new(&shared, k, &leader, &mut leader_state);

            // Leader in child pid_ns: getpid=1, gettid=1, ids=0.
            for nr in ID_NRS {
                let slow = run_slow(&mut cx, &mut leader_cpu, nr, [0; 6]);
                let fast = run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, nr);
                assert_eq!(fast, Some(slow), "leader syscall {nr}");
            }
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 172),
                Some(1)
            );
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 178),
                Some(1)
            );
            // Parent (INIT = 1 in root pid_ns) is outside child_pid_ns, so getppid (173) reports 0.
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 173),
                Some(0)
            );

            // Worker in child pid_ns: getpid=1, gettid=2.
            assert_eq!(
                run_fast_noargs(&worker_fast, &shared, &worker, &mut worker_cpu, 172),
                Some(1)
            );
            assert_eq!(
                run_fast_noargs(&worker_fast, &shared, &worker, &mut worker_cpu, 178),
                Some(2)
            );

            // Credential mutations invalidate both leader_fast and worker_fast via fast_epoch.
            super::super::cred::setresgid(&mut cx, 100, 200, 300).unwrap();
            super::super::cred::setresuid(&mut cx, 1000, 2000, 3000).unwrap();
            for nr in ID_NRS {
                assert_eq!(
                    run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, nr),
                    None,
                    "stale leader_fast must fall back for syscall {nr}"
                );
                assert_eq!(
                    run_fast_noargs(&worker_fast, &shared, &worker, &mut worker_cpu, nr),
                    None,
                    "stale worker_fast must fall back for syscall {nr}"
                );
            }

            leader_fast.refresh(&shared, cx.task, cx.t);
            for (nr, want) in [(174, 1000), (175, 2000), (176, 100), (177, 200)] {
                let slow = run_slow(&mut cx, &mut leader_cpu, nr, [0; 6]);
                assert_eq!(slow, want);
                assert_eq!(
                    run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, nr),
                    Some(want),
                    "refreshed leader syscall {nr}"
                );
            }

            // Refresh worker_fast: worker keeps its own per-thread creds (still 0).
            worker_fast.refresh(&shared, &worker, &worker.state.borrow());
            assert_eq!(
                run_fast_noargs(&worker_fast, &shared, &worker, &mut worker_cpu, 174),
                Some(0)
            );

            // setgid / setuid also bump fast_epoch.
            super::super::cred::setgid(&mut cx, 100).unwrap();
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 177),
                None
            );
            leader_fast.refresh(&shared, cx.task, cx.t);
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 177),
                Some(100)
            );

            super::super::cred::setuid(&mut cx, 1000).unwrap();
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 175),
                None
            );
            leader_fast.refresh(&shared, cx.task, cx.t);
            assert_eq!(
                run_fast_noargs(&leader_fast, &shared, cx.task, &mut leader_cpu, 175),
                Some(1000)
            );
        }
        drop(worker_cpu);
        drop(leader_cpu);
        drop(shared);
    }

    #[test]
    fn id_syscalls_invalidate_on_user_ns_and_id_map_writes() {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const ID_NRS: [u64; 4] = [174, 175, 176, 177];

        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 1000, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut fast = Fast::new(&shared, &task, &state);
            let mut cx = Cx::new(&shared, k, &task, &mut state);

            assert_eq!(
                run_fast_noargs(&fast, &shared, cx.task, &mut cpu, 174),
                Some(1000)
            );

            // unshare(CLONE_NEWUSER) enters a new user namespace with empty uid_map/gid_map.
            super::super::proc::unshare(&mut cx, CLONE_NEWUSER).unwrap();
            assert_eq!(
                run_fast_noargs(&fast, &shared, cx.task, &mut cpu, 174),
                None,
                "unshare(CLONE_NEWUSER) must invalidate Fast"
            );
            fast.refresh(&shared, cx.task, cx.t);
            for nr in ID_NRS {
                let slow = run_slow(&mut cx, &mut cpu, nr, [0; 6]);
                assert_eq!(slow, u64::from(OVERFLOW_ID));
                assert_eq!(
                    run_fast_noargs(&fast, &shared, cx.task, &mut cpu, nr),
                    Some(slow)
                );
            }

            let tid = cx.tid();
            let child_cred = cx.cred();
            let ns = cx.ns();
            let pid_ns = cx.pid_ns();
            let write_proc = |cx: &mut Cx<'_>, entry: Entry, data: &[u8]| {
                let node = PseudoNode::Entry(proc, None, entry);
                crate::pseudo::write(
                    cx.k(),
                    (tid, &child_cred, &child_cred),
                    (&ns, &pid_ns),
                    &node,
                    data,
                    (0, data.len()),
                )
                .unwrap();
            };

            // Write /proc/<pid>/uid_map mapping 42 -> 1000; must bump fast_epoch immediately.
            write_proc(&mut cx, Entry::UidMap, b"42 1000 1\n");
            for nr in [174, 175] {
                assert_eq!(
                    run_fast_noargs(&fast, &shared, cx.task, &mut cpu, nr),
                    None,
                    "uid_map write must invalidate syscall {nr}"
                );
            }
            fast.refresh(&shared, cx.task, cx.t);
            for nr in [174, 175] {
                assert_eq!(
                    run_fast_noargs(&fast, &shared, cx.task, &mut cpu, nr),
                    Some(42)
                );
                assert_eq!(run_slow(&mut cx, &mut cpu, nr, [0; 6]), 42);
            }

            // Deny setgroups, then write /proc/<pid>/gid_map mapping 99 -> 1000.
            write_proc(&mut cx, Entry::Setgroups, b"deny\n");
            write_proc(&mut cx, Entry::GidMap, b"99 1000 1\n");
            for nr in [176, 177] {
                assert_eq!(
                    run_fast_noargs(&fast, &shared, cx.task, &mut cpu, nr),
                    None,
                    "gid_map write must invalidate syscall {nr}"
                );
            }
            fast.refresh(&shared, cx.task, cx.t);
            for nr in [176, 177] {
                assert_eq!(
                    run_fast_noargs(&fast, &shared, cx.task, &mut cpu, nr),
                    Some(99)
                );
                assert_eq!(run_slow(&mut cx, &mut cpu, nr, [0; 6]), 99);
            }
        }
        drop(cpu);
        drop(shared);
    }

    #[test]
    fn id_syscalls_respect_ptrace_stepping_and_seccomp() {
        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            let state = task.state.borrow();
            let fast = Fast::new(&shared, &task, &state);

            assert_eq!(
                run_fast_noargs(&fast, &shared, &task, &mut cpu, 172),
                Some(20)
            );

            // PTRACE_SYSCALL forces fallback.
            task.syscall_traced.store(true, Ordering::Relaxed);
            assert_eq!(run_fast_noargs(&fast, &shared, &task, &mut cpu, 172), None);
            task.syscall_traced.store(false, Ordering::Relaxed);

            // PTRACE_SINGLESTEP forces fallback.
            task.stepping.store(true, Ordering::Relaxed);
            assert_eq!(run_fast_noargs(&fast, &shared, &task, &mut cpu, 172), None);
            task.stepping.store(false, Ordering::Relaxed);

            // Seccomp active without getpid in always-allow bitmap forces fallback.
            task.seccomp_on.store(true, Ordering::Relaxed);
            assert_eq!(run_fast_noargs(&fast, &shared, &task, &mut cpu, 172), None);

            // When getpid (172) is in the always-allow bitmap, the fast path handles it.
            task.seccomp_allow[172 / 64].store(1u64 << (172 % 64), Ordering::Relaxed);
            assert_eq!(
                run_fast_noargs(&fast, &shared, &task, &mut cpu, 172),
                Some(20)
            );
            // Other ID syscalls not in the bitmap still fall back.
            assert_eq!(run_fast_noargs(&fast, &shared, &task, &mut cpu, 174), None);
        }
        drop(cpu);
        drop(shared);
    }

    fn with_rw_fast_task(f: impl FnOnce(&Arc<Shared>, &Cx<'_>, &Fast, &mut Cpu, u64)) {
        let mut kernel = Kernel::new(Tier::Interpreter);
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&shared, k, &task, &mut state);
            let addr = cx
                .mm_mut()
                .mmap(
                    0,
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            let fast = Fast::new(&shared, cx.task, cx.t);
            f(&shared, &cx, &fast, &mut cpu, addr);
        }
        drop(cpu);
        drop(shared);
    }

    #[test]
    fn getppid_fast_path_invalidates_and_updates_on_reparent() {
        let mut kernel = Kernel::new(Tier::Interpreter);
        // Set up INIT (1) -> subreaper (10) -> parent (20) -> child (30).
        let init_group = Rc::new(RefCell::new(crate::process::ThreadGroup::new(
            crate::kernel::INIT,
            0,
            Rc::new(RefCell::new(crate::signal::SigHandlers::default())),
        )));
        kernel.groups.insert(crate::kernel::INIT, init_group);
        let (_, _, sub_cpu) = crate::pseudo::tests::add_task(&mut kernel, 10, 0, true, b"");
        let (_, _, par_cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let (_, _, mut child_cpu) = crate::pseudo::tests::add_task(&mut kernel, 30, 0, true, b"");
        kernel.groups[&10].borrow_mut().ppid = crate::kernel::INIT;
        kernel.groups[&10].borrow_mut().child_subreaper = true;
        kernel.groups[&10].borrow_mut().children.push(20);
        kernel.groups[&20].borrow_mut().ppid = 10;
        kernel.groups[&20].borrow_mut().children.push(30);
        kernel.groups[&30].borrow_mut().ppid = 20;

        let shared = Arc::new(Shared::new(kernel));
        {
            let mut k = shared.lock();
            let child = k.tasks[&30].clone();
            let mut child_fast = Fast::new(&shared, &child, &child.state.borrow());

            // Initially getppid returns 20 in guest mode.
            child.sync.in_guest.store(true, Ordering::SeqCst);
            assert_eq!(
                run_fast_outcome(&child_fast, &shared, &child, &mut child_cpu, 173, [0; 6]),
                FastOutcome::InGuest
            );
            assert_eq!(child_cpu.state().x[0], 20);

            // Parent (20) exits: child (30) is reparented to subreaper (10), bumping fast_epoch.
            let parent_group = k.groups[&20].clone();
            k.tasks.remove(&20);
            parent_group.borrow_mut().threads.clear();
            crate::process::finish_group(&mut k, &parent_group, None);

            // Stale child_fast must fall back rather than returning old ppid 20.
            assert_eq!(
                run_fast_noargs(&child_fast, &shared, &child, &mut child_cpu, 173),
                None
            );

            // After refresh, child_fast serves the new ppid 10 without the BKL.
            child_fast.refresh(&shared, &child, &child.state.borrow());
            assert_eq!(
                run_fast_noargs(&child_fast, &shared, &child, &mut child_cpu, 173),
                Some(10)
            );

            // Subreaper (10) exits: child (30) is reparented to INIT (1).
            let sub_group = k.groups[&10].clone();
            k.tasks.remove(&10);
            sub_group.borrow_mut().threads.clear();
            crate::process::finish_group(&mut k, &sub_group, None);
            assert_eq!(
                run_fast_noargs(&child_fast, &shared, &child, &mut child_cpu, 173),
                None
            );
            child_fast.refresh(&shared, &child, &child.state.borrow());
            assert_eq!(
                run_fast_noargs(&child_fast, &shared, &child, &mut child_cpu, 173),
                Some(crate::kernel::INIT as u64)
            );
        }
        drop((child_cpu, par_cpu, sub_cpu));
        drop(shared);
    }

    #[test]
    fn non_sleeping_fast_syscalls_stay_in_guest_without_kernel_entry() {
        with_rw_fast_task(|shared, cx, fast, cpu, addr| {
            cx.mm()
                .write(crate::uaccess::UserSlice::new(addr, 4), &1u32.to_le_bytes())
                .unwrap();

            for (nr, args) in [
                (172u64, [0; 6]),                  // getpid
                (178, [0; 6]),                     // gettid
                (113, [1, addr + 16, 0, 0, 0, 0]), // clock_gettime(CLOCK_MONOTONIC)
                (169, [addr + 32, 0, 0, 0, 0, 0]), // gettimeofday
                (
                    98,
                    [addr, u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG), 1, 0, 0, 0],
                ),
                (
                    98,
                    [addr, u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG), 0, 0, 0, 0],
                ), // EAGAIN
            ] {
                cx.task.sync.in_guest.store(true, Ordering::SeqCst);
                let outcome = run_fast_outcome(fast, shared, cx.task, cpu, nr, args);
                assert_eq!(
                    outcome,
                    FastOutcome::InGuest,
                    "syscall {nr} must stay in guest"
                );
                assert!(
                    cx.task.sync.in_guest.load(Ordering::Relaxed),
                    "syscall {nr} must keep in_guest true"
                );
                assert_eq!(
                    cx.task.sync.entry.get(),
                    None,
                    "non-sleeping fast syscall {nr} must skip KernelEntry"
                );
            }
        });
    }

    #[test]
    fn sleeping_and_yielding_fast_syscalls_leave_guest_and_record_entry() {
        with_rw_fast_task(|shared, cx, fast, cpu, addr| {
            // 1 ns timespec for nanosleep, plus futex word = 0 at addr + 32.
            let mut ts = [0u8; 16];
            ts[8..16].copy_from_slice(&1i64.to_le_bytes());
            cx.mm()
                .write(crate::uaccess::UserSlice::new(addr, 16), &ts)
                .unwrap();

            // 1. sched_yield leaves guest mode without populating KernelEntry.
            cx.task.sync.in_guest.store(true, Ordering::SeqCst);
            assert_eq!(
                run_fast_outcome(fast, shared, cx.task, cpu, 124, [0; 6]),
                FastOutcome::LeftGuest
            );
            assert!(!cx.task.sync.in_guest.load(Ordering::Relaxed));
            assert_eq!(cx.task.sync.entry.get(), None);

            // 2. nanosleep leaves guest mode and records KernelEntry for /proc/<pid>/syscall.
            cx.task.sync.in_guest.store(true, Ordering::SeqCst);
            cpu.state_mut().sp = 0x7000;
            cpu.state_mut().pc = 0x4004;
            assert_eq!(
                run_fast_outcome(fast, shared, cx.task, cpu, 101, [addr, 0, 0, 0, 0, 0]),
                FastOutcome::LeftGuest
            );
            assert!(!cx.task.sync.in_guest.load(Ordering::Relaxed));
            assert_eq!(
                cx.task.sync.entry.get(),
                Some([101, addr, 0, 0, 0, 0, 0, 0x7000, 0x4004])
            );

            // 3. Blocking futex(WAIT) records KernelEntry before entering state S and wakes via
            // FUTEX_WAKE returning LeftGuest with x0 == 0.
            let futex_addr = addr + 32;
            let key = Key::Private {
                mm: cx.mm().id,
                addr: futex_addr,
                shared: false,
            };
            let shared_waker = shared.clone();
            let sync_waker = cx.task.sync.clone();
            let waker = std::thread::spawn(move || {
                // Wait until waiter has enqueued and cleared in_guest.
                while sync_waker.in_guest.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                let entry = sync_waker.entry.get();
                let woken = loop {
                    let n = shared_waker.futexes().wake(key, 1, u32::MAX);
                    crate::kernel::flush_signals();
                    if n > 0 {
                        break n;
                    }
                    std::thread::yield_now();
                };
                (entry, woken)
            });

            cx.task.sync.in_guest.store(true, Ordering::SeqCst);
            cpu.state_mut().sp = 0x8000;
            cpu.state_mut().pc = 0x5004;
            let futex_args = [
                futex_addr,
                u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                0,
                0,
                0,
                0,
            ];
            let outcome = run_fast_outcome(fast, shared, cx.task, cpu, 98, futex_args);
            let (seen_entry, woken) = waker.join().unwrap();
            assert_eq!(outcome, FastOutcome::LeftGuest);
            assert_eq!(cpu.state().x[0], 0);
            assert_eq!(woken, 1);
            assert!(!cx.task.sync.in_guest.load(Ordering::Relaxed));
            assert_eq!(
                seen_entry,
                Some([98, futex_args[0], futex_args[1], 0, 0, 0, 0, 0x8000, 0x5004])
            );
        });
    }

    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct VfsFastFixture {
        // Drop order: `cpu` before `shared` (Mmu lifetime), then `_dir` removes the store dir.
        cpu: Cpu,
        shared: Arc<Shared>,
        _dir: TempDir,
        pid: Tid,
        page: u64,
        ro_page: u64,
    }

    impl VfsFastFixture {
        fn new(name: &str) -> Self {
            use crate::vfs::acl;
            use crate::vfs::store::{ROOT, Store, inode_flags, mode};
            use crate::vfs::{Vfs, dev};

            let dir = std::env::temp_dir()
                .join(format!("appine-fast-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            {
                let store = Store::create(&dir).unwrap();
                dev::ensure_dev_nodes(&store).unwrap();
                let bin = store.mkdir(ROOT, b"bin", 0o755, 0, 0).unwrap();
                let usr = store.mkdir(ROOT, b"usr", 0o755, 0, 0).unwrap();
                let usr_bin = store.mkdir(usr, b"bin", 0o755, 0, 0).unwrap();
                store.create_file(bin, b"busybox", 0o755, 0, 0).unwrap();
                store.create_file(bin, b"plain", 0o644, 0, 0).unwrap();
                store.create_file(bin, b"secret", 0o600, 0, 0).unwrap();
                let (imm_ino, _) = store.create_file(bin, b"imm", 0o644, 0, 0).unwrap();
                store.set_flags(imm_ino, inode_flags::IMMUTABLE).unwrap();
                store
                    .create_file(bin, b"owned_ro", 0o400, 1000, 1000)
                    .unwrap();
                store
                    .mknod(bin, b"pipe", mode::S_IFIFO | 0o644, 0, 0, 0)
                    .unwrap();
                let (acl_ino, _) = store.create_file(bin, b"acl", 0o640, 0, 0).unwrap();
                let acl_entries: [acl::AclEntry; 5] = [
                    (0x01, 6, u32::MAX),
                    (acl::ACL_USER, 4, 1000),
                    (0x04, 4, u32::MAX),
                    (0x10, 4, u32::MAX),
                    (0x20, 0, u32::MAX),
                ];
                store
                    .set_xattr(
                        acl_ino,
                        acl::ACL_ACCESS,
                        &acl::acl_encode(&acl_entries),
                        false,
                        false,
                    )
                    .unwrap();
                store
                    .symlink(usr_bin, b"env", b"/bin/busybox", 0, 0)
                    .unwrap();
                store.symlink(ROOT, b"bindir", b"/bin", 0, 0).unwrap();
                store
                    .symlink(ROOT, b"dangling", b"/no/such/file", 0, 0)
                    .unwrap();
            }

            let mut kernel = Kernel::new(Tier::Interpreter);
            kernel.vfs = Some(Rc::new(Vfs::open(&dir).unwrap()));
            let (proc, _, cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
            let shared = Arc::new(Shared::new(kernel));
            let (page, ro_page) = {
                let k = shared.lock();
                let task = k.tasks[&proc.pid].clone();
                let mut state = task.state.borrow_mut();
                let cx = Cx::new(&shared, k, &task, &mut state);
                let page = cx
                    .mm_mut()
                    .mmap(
                        0,
                        PAGE_SIZE,
                        prot::READ | prot::WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        None,
                    )
                    .unwrap();
                let ro_page = cx
                    .mm_mut()
                    .mmap(0, PAGE_SIZE, prot::READ, MAP_PRIVATE | MAP_ANONYMOUS, None)
                    .unwrap();
                // Warm store metadata + negative caches through the normal VFS path.
                let vfs = cx.vfs().unwrap();
                let store = vfs.store();
                let view = cx.view(&vfs);
                let cred = cx.cred();
                for (p, follow) in [
                    (&b"/bin/busybox"[..], true),
                    (b"/bin/plain", true),
                    (b"/bin/secret", true),
                    (b"/bin/imm", true),
                    (b"/bin/owned_ro", true),
                    (b"/bin/pipe", true),
                    (b"/bin/acl", true),
                    (b"/usr/bin/env", false),
                    (b"/bindir", false),
                    (b"/bindir/", false),
                    (b"/dangling", false),
                    (b"/dangling", true),
                    (b"/missing", true),
                ] {
                    if let Ok(Node::Store(_, ino)) =
                        vfs.resolve(&view, &cred, &Node::ROOT, &Node::ROOT, p, follow)
                    {
                        let _ = store.attrs(ino);
                        let _ = store.readlink(ino);
                    }
                }
                let _ = store.lookup(ROOT, b"no");
                (page, ro_page)
            };

            Self {
                cpu,
                shared,
                _dir: TempDir(dir),
                pid: proc.pid,
                page,
                ro_page,
            }
        }
    }

    fn write_cstr(cx: &Cx<'_>, addr: u64, s: &[u8]) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s);
        bytes.push(0);
        cx.mm()
            .write(crate::uaccess::UserSlice::new(addr, bytes.len()), &bytes)
            .unwrap();
    }

    fn assert_fast_in_guest_matches_slow(
        fast: &Fast,
        shared: &Shared,
        cx: &mut Cx<'_>,
        cpu: &mut Cpu,
        nr: u64,
        args: [u64; 6],
        expected: u64,
    ) {
        assert_eq!(
            run_fast_outcome(fast, shared, cx.task, cpu, nr, args),
            FastOutcome::InGuest
        );
        assert_eq!(cpu.state().x[0], expected);
        assert_eq!(run_slow(cx, cpu, nr, args), expected);
    }

    #[test]
    fn readlinkat_fast_path_matches_slow_path_and_fallbacks() {
        let mut fx = VfsFastFixture::new("readlinkat");
        let shared = fx.shared.clone();
        let path_addr = fx.page;
        let out_addr = fx.page + 256;
        let ro_addr = fx.ro_page;
        {
            let k = shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            let mut fast = Fast::new(&shared, cx.task, cx.t);
            let reset_canary = |cx: &Cx<'_>| {
                cx.mm()
                    .write(crate::uaccess::UserSlice::new(out_addr, 64), &[0xAAu8; 64])
                    .unwrap();
            };
            let read_out = |cx: &Cx<'_>| {
                let mut buf = [0u8; 64];
                cx.mm()
                    .read(
                        crate::uaccess::UserSlice::new(out_addr, buf.len()),
                        &mut buf,
                    )
                    .unwrap();
                buf
            };
            let rl_args = |dirfd: i32, buf: u64, size: usize| {
                [dirfd as i64 as u64, path_addr, buf, size as u64, 0, 0]
            };

            // Absolute path (even with invalid dirfd), relative AT_FDCWD path, dangling symlink,
            // non-symlinks (EINVAL), trailing slash on symlink-to-dir (EINVAL), missing (ENOENT).
            for (dirfd, path, size) in [
                (AT_FDCWD, &b"/usr/bin/env"[..], 64usize),
                (999, b"/usr/bin/env", 64),
                (AT_FDCWD, b"usr/bin/env", 64),
                (AT_FDCWD, b"/usr/bin/env", 4),    // truncated buffer
                (AT_FDCWD, b"/usr/bin/env", 8192), // size > PATH_MAX
                (AT_FDCWD, b"/dangling", 64),
                (AT_FDCWD, b"/bin/busybox", 64),
                (AT_FDCWD, b"/bin", 64),
                (AT_FDCWD, b"/bindir/", 64),
                (AT_FDCWD, b"/missing", 64),
            ] {
                write_cstr(&cx, path_addr, path);
                let args = rl_args(dirfd, out_addr, size);

                reset_canary(&cx);
                let entry_before = cx.task.sync.entry.get();
                cx.task.sync.in_guest.store(true, Ordering::SeqCst);
                let outcome = run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, args);
                assert_eq!(
                    outcome,
                    FastOutcome::InGuest,
                    "readlinkat({dirfd}, {:?}, {size}) must stay in guest",
                    String::from_utf8_lossy(path)
                );
                assert!(cx.task.sync.in_guest.load(Ordering::Relaxed));
                assert_eq!(cx.task.sync.entry.get(), entry_before);
                let fast_ret = fx.cpu.state().x[0];
                let fast_buf = read_out(&cx);

                reset_canary(&cx);
                let slow_ret = run_slow(&mut cx, &mut fx.cpu, 78, args);
                let slow_buf = read_out(&cx);
                assert_eq!(
                    fast_ret,
                    slow_ret,
                    "readlinkat({dirfd}, {:?}, {size}) return mismatch",
                    String::from_utf8_lossy(path)
                );
                assert_eq!(
                    fast_buf,
                    slow_buf,
                    "readlinkat({dirfd}, {:?}, {size}) buffer mismatch",
                    String::from_utf8_lossy(path)
                );
            }

            let read_long_out = |cx: &Cx<'_>, len: usize| {
                let mut out = vec![0u8; len];
                cx.mm()
                    .read(crate::uaccess::UserSlice::new(out_addr, len), &mut out)
                    .unwrap();
                out
            };
            // Create and cache a 300-byte symlink target to cover the 256-byte -> PATH_MAX buffer
            // fallback in Paths::readlinkat.
            let long_target = vec![b'a'; 300];
            {
                let vfs = cx.vfs().unwrap();
                let root = crate::vfs::store::ROOT;
                vfs.store()
                    .symlink(root, b"longlink", &long_target, 0, 0)
                    .unwrap();
            }
            let long_args = |size: usize| {
                [
                    AT_FDCWD as i64 as u64,
                    path_addr,
                    out_addr,
                    size as u64,
                    0,
                    0,
                ]
            };
            write_cstr(&cx, path_addr, b"/longlink");
            // Warm the store metadata + symlink target cache via one slow-path call.
            assert_eq!(
                run_slow(&mut cx, &mut fx.cpu, 78, long_args(512)),
                long_target.len() as u64
            );
            for size in [64usize, 256, 300, 512] {
                cx.mm()
                    .write(
                        crate::uaccess::UserSlice::new(out_addr, 512),
                        &[0xAAu8; 512],
                    )
                    .unwrap();
                cx.task.sync.in_guest.store(true, Ordering::SeqCst);
                let outcome =
                    run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, long_args(size));
                assert_eq!(outcome, FastOutcome::InGuest);
                let fast_ret = fx.cpu.state().x[0];
                let fast_out = read_long_out(&cx, 512);

                cx.mm()
                    .write(
                        crate::uaccess::UserSlice::new(out_addr, 512),
                        &[0xAAu8; 512],
                    )
                    .unwrap();
                let slow_ret = run_slow(&mut cx, &mut fx.cpu, 78, long_args(size));
                let slow_out = read_long_out(&cx, 512);
                assert_eq!(fast_ret, slow_ret);
                assert_eq!(fast_ret as usize, size.min(long_target.len()));
                assert_eq!(fast_out, slow_out);
            }

            // Fallback cases: size <= 0, empty path, non-AT_FDCWD relative path, uncached path,
            // mount point (/proc), read-only output buffer.
            for (label, dirfd, path, buf, size) in [
                ("size=0", AT_FDCWD, &b"/usr/bin/env"[..], out_addr, 0usize),
                ("size<0", AT_FDCWD, b"/usr/bin/env", out_addr, usize::MAX),
                ("empty path", AT_FDCWD, b"", out_addr, 64),
                ("dirfd relative", 5, b"usr/bin/env", out_addr, 64),
                ("uncached", AT_FDCWD, b"/never-looked-up", out_addr, 64),
                ("mount point", AT_FDCWD, b"/proc", out_addr, 64),
                ("ro output", AT_FDCWD, b"/usr/bin/env", ro_addr, 64),
            ] {
                write_cstr(&cx, path_addr, path);
                let args = rl_args(dirfd, buf, size);
                assert_eq!(
                    run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, args),
                    FastOutcome::Fallback,
                    "readlinkat fallback expected for {label}"
                );
            }
            // Confirm slow path returns EINVAL for size <= 0.
            write_cstr(&cx, path_addr, b"/usr/bin/env");
            for bad_size in [0usize, usize::MAX] {
                assert_eq!(
                    run_slow(
                        &mut cx,
                        &mut fx.cpu,
                        78,
                        rl_args(AT_FDCWD, out_addr, bad_size)
                    ),
                    Errno::EINVAL.to_syscall_return()
                );
            }

            // Stale fast_epoch forces fallback; refresh re-enables fast path.
            let std_args = rl_args(AT_FDCWD, out_addr, 64);
            shared.fast_changed();
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, std_args),
                FastOutcome::Fallback
            );
            fast.refresh(&shared, cx.task, cx.t);
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, std_args),
                FastOutcome::InGuest
            );

            // When cwd is outside ROOT_MOUNT (e.g. /proc), relative paths fall back while absolute
            // paths remain on the fast path.
            let proc_node = {
                let vfs = cx.vfs().unwrap();
                let view = cx.view(&vfs);
                vfs.resolve(&view, &cx.cred(), &Node::ROOT, &Node::ROOT, b"/proc", true)
                    .unwrap()
            };
            cx.t.fs.borrow_mut().set_cwd(proc_node);
            shared.fast_changed();
            fast.refresh(&shared, cx.task, cx.t);
            write_cstr(&cx, path_addr, b"usr/bin/env");
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, std_args),
                FastOutcome::Fallback
            );
            write_cstr(&cx, path_addr, b"/usr/bin/env");
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 78, std_args),
                FastOutcome::InGuest
            );
        }
    }

    #[test]
    fn faccessat_and_faccessat2_fast_path_match_slow_path_and_semantics() {
        use crate::cred::{cap, secbit};
        use crate::vfs::ms;

        const AT_EMPTY_PATH: u32 = 0x1000;
        const F_OK: u32 = 0;
        const X_OK: u32 = 1;
        const W_OK: u32 = 2;
        const R_OK: u32 = 4;

        let mut fx = VfsFastFixture::new("faccessat");
        let shared = fx.shared.clone();
        let path_addr = fx.page;
        let acc_args = |dirfd: i32, amode: u32, flags: u32| {
            [
                dirfd as i64 as u64,
                path_addr,
                u64::from(amode),
                u64::from(flags),
                0,
                0,
            ]
        };
        {
            let k = shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            let mut fast = Fast::new(&shared, cx.task, cx.t);

            // Root fast path across faccessat (48) and faccessat2 (439).
            for (nr, dirfd, path, amode, flags) in [
                (48u64, AT_FDCWD, &b"/bin/busybox"[..], F_OK, 0u32),
                (48, AT_FDCWD, b"/bin/busybox", R_OK | W_OK | X_OK, 0),
                (48, 999, b"/bin/busybox", R_OK | X_OK, 0),
                (48, AT_FDCWD, b"bin/busybox", R_OK | X_OK, 0),
                (48, AT_FDCWD, b"/bin/plain", R_OK | W_OK, 0),
                (48, AT_FDCWD, b"/bin/plain", X_OK, 0),
                (48, AT_FDCWD, b"/bin", R_OK | W_OK | X_OK, 0),
                (48, AT_FDCWD, b"/bin/imm", F_OK, 0),
                (48, AT_FDCWD, b"/bin/imm", R_OK, 0),
                (48, AT_FDCWD, b"/bin/imm", W_OK, 0),
                (48, AT_FDCWD, b"/dangling", F_OK, 0),
                (48, AT_FDCWD, b"/missing", F_OK, 0),
                (439, AT_FDCWD, b"/dangling", F_OK, AT_SYMLINK_NOFOLLOW),
                (
                    439,
                    AT_FDCWD,
                    b"/dangling",
                    R_OK | W_OK | X_OK,
                    AT_SYMLINK_NOFOLLOW,
                ),
                (439, AT_FDCWD, b"/bin/busybox", X_OK, AT_EACCESS),
                (439, AT_FDCWD, b"/bin/busybox", R_OK, AT_EMPTY_PATH),
            ] {
                write_cstr(&cx, path_addr, path);
                let args = acc_args(dirfd, amode, flags);
                let entry_before = cx.task.sync.entry.get();
                cx.task.sync.in_guest.store(true, Ordering::SeqCst);
                let outcome = run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, nr, args);
                assert_eq!(
                    outcome,
                    FastOutcome::InGuest,
                    "syscall {nr}({dirfd}, {:?}, {amode}, {flags:#x}) must stay in guest",
                    String::from_utf8_lossy(path)
                );
                assert!(cx.task.sync.in_guest.load(Ordering::Relaxed));
                assert_eq!(cx.task.sync.entry.get(), entry_before);
                let fast_ret = fx.cpu.state().x[0];
                let slow_ret = run_slow(&mut cx, &mut fx.cpu, nr, args);
                assert_eq!(
                    fast_ret,
                    slow_ret,
                    "syscall {nr}({dirfd}, {:?}, {amode}, {flags:#x}) mismatch",
                    String::from_utf8_lossy(path)
                );
            }

            // Fallback cases: invalid amode, invalid flags, empty path (even with AT_EMPTY_PATH),
            // relative path with non-AT_FDCWD dirfd, extended ACL on non-exec X_OK, mount point,
            // uncached path.
            for (label, nr, dirfd, path, amode, flags) in [
                (
                    "bad amode 48",
                    48u64,
                    AT_FDCWD,
                    &b"/bin/busybox"[..],
                    8u32,
                    0u32,
                ),
                ("bad amode 439", 439, AT_FDCWD, b"/bin/busybox", 8, 0),
                (
                    "bad flags 439",
                    439,
                    AT_FDCWD,
                    b"/bin/busybox",
                    F_OK,
                    0x4000,
                ),
                ("empty path", 439, AT_FDCWD, b"", F_OK, AT_EMPTY_PATH),
                ("dirfd relative", 48, 3, b"bin/busybox", F_OK, 0),
                ("acl X_OK", 48, AT_FDCWD, b"/bin/acl", X_OK, 0),
                ("mount point", 48, AT_FDCWD, b"/proc", F_OK, 0),
                ("uncached", 48, AT_FDCWD, b"/never-looked-up", F_OK, 0),
            ] {
                write_cstr(&cx, path_addr, path);
                let args = acc_args(dirfd, amode, flags);
                assert_eq!(
                    run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, nr, args),
                    FastOutcome::Fallback,
                    "faccessat fallback expected for {label}"
                );
            }
            // Confirm slow path returns EINVAL for bad amode and bad flags.
            write_cstr(&cx, path_addr, b"/bin/busybox");
            assert_eq!(
                run_slow(&mut cx, &mut fx.cpu, 48, acc_args(AT_FDCWD, 8, 0)),
                Errno::EINVAL.to_syscall_return()
            );
            assert_eq!(
                run_slow(&mut cx, &mut fx.cpu, 439, acc_args(AT_FDCWD, 0, 0x4000)),
                Errno::EINVAL.to_syscall_return()
            );

            // Setuid-root credentials (ruid=1000, euid=0, full caps, securebits=0):
            // - AT_EACCESS uses effective caps (fast path returns Ok(0) on /bin/secret).
            // - Without AT_EACCESS, for_access() drops caps for non-root ruid=1000, so on 0600
            //   root-owned /bin/secret (group-independent) the fast path returns EACCES directly.
            let mut setuid_cred = cx.cred();
            setuid_cred.ruid = 1000;
            setuid_cred.rgid = 1000;
            cx.set_cred(setuid_cred);
            // Stale fast epoch falls back before refresh.
            write_cstr(&cx, path_addr, b"/bin/secret");
            let eaccess_args = acc_args(AT_FDCWD, R_OK | W_OK, AT_EACCESS);
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 439, eaccess_args),
                FastOutcome::Fallback
            );
            fast.refresh(&shared, cx.task, cx.t);
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                439,
                eaccess_args,
                0,
            );

            for (nr, flags) in [(48u64, 0u32), (439, 0)] {
                let args = acc_args(AT_FDCWD, R_OK, flags);
                assert_fast_in_guest_matches_slow(
                    &fast,
                    &shared,
                    &mut cx,
                    &mut fx.cpu,
                    nr,
                    args,
                    Errno::EACCES.to_syscall_return(),
                );
            }

            // SECBIT_NO_SETUID_FIXUP with ruid=1000, euid=0, CAP_DAC_READ_SEARCH only:
            // access_cred keeps fsuid=1000 and CAP_DAC_READ_SEARCH, so on uid-1000 0400
            // /bin/owned_ro, R_OK -> fast Ok(0) and W_OK -> fast EACCES; on uid-0 0644 /bin/plain,
            // W_OK is group-independent and also returns fast EACCES directly.
            let mut fixup_cred = cx.cred();
            fixup_cred.securebits = secbit::NO_SETUID_FIXUP;
            fixup_cred.cap_effective = 1 << cap::DAC_READ_SEARCH;
            fixup_cred.cap_permitted = 1 << cap::DAC_READ_SEARCH;
            cx.set_cred(fixup_cred);
            fast.refresh(&shared, cx.task, cx.t);

            write_cstr(&cx, path_addr, b"/bin/owned_ro");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_args(AT_FDCWD, R_OK, 0),
                0,
            );
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_args(AT_FDCWD, W_OK, 0),
                Errno::EACCES.to_syscall_return(),
            );

            write_cstr(&cx, path_addr, b"/bin/plain");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_args(AT_FDCWD, W_OK, 0),
                Errno::EACCES.to_syscall_return(),
            );

            // Restore root credentials and test ROOT_MOUNT MS_NOEXEC and ROOT_DEV MS_RDONLY.
            cx.set_cred(crate::cred::Cred::root());
            {
                let vfs = cx.vfs().unwrap();
                vfs.update_mount(ROOT_MOUNT, |m| m.flags |= ms::NOEXEC);
            }
            shared.fast_changed();
            fast.refresh(&shared, cx.task, cx.t);
            write_cstr(&cx, path_addr, b"/bin/busybox");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_args(AT_FDCWD, X_OK, 0),
                Errno::EACCES.to_syscall_return(),
            );
            {
                let vfs = cx.vfs().unwrap();
                vfs.update_mount(ROOT_MOUNT, |m| m.flags &= !ms::NOEXEC);
                vfs.set_sb_flags(ROOT_DEV, ms::RDONLY);
            }
            shared.fast_changed();
            // Stale epoch before refresh must fall back.
            write_cstr(&cx, path_addr, b"/bin/plain");
            let w_args = acc_args(AT_FDCWD, W_OK, 0);
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 48, w_args),
                FastOutcome::Fallback
            );
            fast.refresh(&shared, cx.task, cx.t);
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                w_args,
                Errno::EROFS.to_syscall_return(),
            );
            // Special file (FIFO) is exempt from EROFS.
            write_cstr(&cx, path_addr, b"/bin/pipe");
            assert_fast_in_guest_matches_slow(&fast, &shared, &mut cx, &mut fx.cpu, 48, w_args, 0);
        }
    }

    #[test]
    fn non_root_initial_user_ns_uses_fast_stat_and_readlink_and_falls_back_appropriately() {
        use crate::vfs::store::ROOT;

        let mut fx = VfsFastFixture::new("non-root-paths");
        let shared = fx.shared.clone();
        let path_addr = fx.page;
        let buf_addr = fx.page + 0x400;

        {
            let k = shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);

            {
                let vfs = cx.vfs().unwrap();
                let store = vfs.store();
                let pub_dir = store.mkdir(ROOT, b"pub", 0o755, 0, 0).unwrap();
                let _ = store.create_file(pub_dir, b"f", 0o644, 0, 0).unwrap();
                let _ = store.create_file(pub_dir, b"gdep", 0o640, 0, 1000).unwrap();
                let _ = store.symlink(pub_dir, b"l", b"f", 0, 0).unwrap();
                let owned = store.mkdir(ROOT, b"owned", 0o700, 1000, 1000).unwrap();
                let _ = store.create_file(owned, b"f", 0o600, 1000, 1000).unwrap();
                let priv_dir = store.mkdir(ROOT, b"priv", 0o700, 0, 0).unwrap();
                let _ = store.create_file(priv_dir, b"f", 0o644, 0, 0).unwrap();
                let grp_dir = store.mkdir(ROOT, b"grp", 0o750, 0, 1000).unwrap();
                let _ = store.create_file(grp_dir, b"f", 0o644, 0, 0).unwrap();
                for d in [ROOT, pub_dir, owned, priv_dir, grp_dir] {
                    let _ = store.stat(d).unwrap();
                    let _ = store.readdir(d).unwrap();
                }
                for (d, name) in [
                    (pub_dir, b"f".as_slice()),
                    (pub_dir, b"gdep".as_slice()),
                    (pub_dir, b"l".as_slice()),
                    (owned, b"f".as_slice()),
                    (priv_dir, b"f".as_slice()),
                    (grp_dir, b"f".as_slice()),
                ] {
                    let ino = store.lookup(d, name).unwrap().unwrap();
                    let _ = store.stat(ino).unwrap();
                    let _ = store.readlink(ino);
                }
            }

            // Switch to unprivileged initial-user-namespace credentials (uid/gid 1000, no caps).
            let mut unpriv = cx.cred();
            unpriv.ruid = 1000;
            unpriv.euid = 1000;
            unpriv.suid = 1000;
            unpriv.fsuid = 1000;
            unpriv.rgid = 1000;
            unpriv.egid = 1000;
            unpriv.sgid = 1000;
            unpriv.fsgid = 1000;
            unpriv.cap_effective = 0;
            unpriv.cap_permitted = 0;
            cx.set_cred(unpriv);

            let mut fast = Fast::new(&shared, cx.task, cx.t);
            assert!(
                fast.paths.is_some(),
                "non-root in initial user namespace must enable Fast::paths"
            );

            let stat_args = [AT_FDCWD as i64 as u64, path_addr, buf_addr, 0, 0, 0];
            let statx_args = [AT_FDCWD as i64 as u64, path_addr, 0, 0x7ff, buf_addr, 0];
            let rl_args = [AT_FDCWD as i64 as u64, path_addr, buf_addr, 64, 0, 0];
            let acc_args = [AT_FDCWD as i64 as u64, path_addr, 0, 0, 0, 0];

            // 0755 and owned 0700 hit fast path for newfstatat (79), statx (291), readlinkat (78).
            write_cstr(&cx, path_addr, b"/pub/f");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                79,
                stat_args,
                0,
            );
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                291,
                statx_args,
                0,
            );

            write_cstr(&cx, path_addr, b"/pub/l");
            assert_fast_in_guest_matches_slow(&fast, &shared, &mut cx, &mut fx.cpu, 78, rl_args, 1);

            write_cstr(&cx, path_addr, b"/owned/f");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                79,
                stat_args,
                0,
            );

            // Unowned 0700 returns fast EACCES matching slow path.
            write_cstr(&cx, path_addr, b"/priv/f");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                79,
                stat_args,
                Errno::EACCES.to_syscall_return(),
            );

            // Group-dependent 0750 falls back to BKL (which allows gid 1000).
            write_cstr(&cx, path_addr, b"/grp/f");
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 79, stat_args),
                FastOutcome::Fallback
            );
            assert_eq!(run_slow(&mut cx, &mut fx.cpu, 79, stat_args), 0);

            // faccessat (48) and faccessat2 (439) run on the fast path for non-root
            // group-independent modes and owner checks, and fall back to BKL for group-dependent
            // directory or file modes.
            let acc_r = [AT_FDCWD as i64 as u64, path_addr, 4, 0, 0, 0];
            let acc_w = [AT_FDCWD as i64 as u64, path_addr, 2, 0, 0, 0];
            let acc_rw = [AT_FDCWD as i64 as u64, path_addr, 6, 0, 0, 0];
            let acc_e_w = [
                AT_FDCWD as i64 as u64,
                path_addr,
                2,
                AT_EACCESS as u64,
                0,
                0,
            ];
            let acc_e_r = [
                AT_FDCWD as i64 as u64,
                path_addr,
                4,
                AT_EACCESS as u64,
                0,
                0,
            ];
            write_cstr(&cx, path_addr, b"/pub/f");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_args,
                0,
            );
            assert_fast_in_guest_matches_slow(&fast, &shared, &mut cx, &mut fx.cpu, 48, acc_r, 0);
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_w,
                Errno::EACCES.to_syscall_return(),
            );
            write_cstr(&cx, path_addr, b"/owned/f");
            assert_fast_in_guest_matches_slow(&fast, &shared, &mut cx, &mut fx.cpu, 48, acc_rw, 0);
            write_cstr(&cx, path_addr, b"/pub/gdep");
            // On 0640, W_OK is group-independent (neither group nor other has W) -> fast EACCES.
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                48,
                acc_w,
                Errno::EACCES.to_syscall_return(),
            );
            // On 0640, R_OK depends on group membership -> fallback to BKL (which allows gid 1000).
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 48, acc_r),
                FastOutcome::Fallback
            );
            assert_eq!(run_slow(&mut cx, &mut fx.cpu, 48, acc_r), 0);
            write_cstr(&cx, path_addr, b"/grp/f");
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 48, acc_args),
                FastOutcome::Fallback
            );
            assert_eq!(run_slow(&mut cx, &mut fx.cpu, 48, acc_args), 0);

            // Real vs effective UID (setuid root: ruid=1000, euid=fsuid=0, caps=ALL):
            // without AT_EACCESS uses real UID 1000 (no caps); with AT_EACCESS uses effective root.
            let mut setuid_root = cx.cred();
            setuid_root.ruid = 1000;
            setuid_root.euid = 0;
            setuid_root.suid = 0;
            setuid_root.fsuid = 0;
            let root_caps = crate::cred::Cred::root().cap_effective;
            setuid_root.cap_permitted = root_caps;
            setuid_root.cap_effective = root_caps;
            cx.set_cred(setuid_root);
            fast.refresh(&shared, cx.task, cx.t);
            write_cstr(&cx, path_addr, b"/pub/f");
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                439,
                acc_w,
                Errno::EACCES.to_syscall_return(),
            );
            assert_fast_in_guest_matches_slow(
                &fast,
                &shared,
                &mut cx,
                &mut fx.cpu,
                439,
                acc_e_w,
                0,
            );

            // Real vs effective GID (rgid=1000, egid=fsgid=2000) on group-dependent 0640 file:
            // both without and with AT_EACCESS fall back to BKL, matching Linux real-vs-effective GID.
            let mut split_gid = cx.cred();
            split_gid.ruid = 1000;
            split_gid.euid = 1000;
            split_gid.fsuid = 1000;
            split_gid.rgid = 1000;
            split_gid.egid = 2000;
            split_gid.fsgid = 2000;
            split_gid.cap_permitted = 0;
            split_gid.cap_effective = 0;
            cx.set_cred(split_gid);
            fast.refresh(&shared, cx.task, cx.t);
            write_cstr(&cx, path_addr, b"/pub/gdep");
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 439, acc_r),
                FastOutcome::Fallback
            );
            assert_eq!(run_slow(&mut cx, &mut fx.cpu, 439, acc_r), 0);
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 439, acc_e_r),
                FastOutcome::Fallback
            );
            assert_eq!(
                run_slow(&mut cx, &mut fx.cpu, 439, acc_e_r),
                Errno::EACCES.to_syscall_return()
            );

            // Entering a child user namespace disables Fast::paths so uid/gid mapping stays on BKL.
            let mut in_child_ns = cx.cred();
            let child_ns = crate::cred::UserNs::child(&in_child_ns.user_ns, 1000, false);
            in_child_ns.enter_user_ns(child_ns);
            cx.set_cred(in_child_ns);
            fast.refresh(&shared, cx.task, cx.t);
            assert!(fast.paths.is_none());
            assert_eq!(
                run_fast_outcome(&fast, &shared, cx.task, &mut fx.cpu, 79, stat_args),
                FastOutcome::Fallback
            );
        }
    }

    #[test]
    fn fast_tty_write_and_writev_handle_onlcr_raw_and_fallbacks() {
        use crate::tty::{OUTPUT_MAX, Winsize, flags};

        let mut k = Kernel::new(Tier::Interpreter);
        let (proc, addr, mut cpu) = crate::pseudo::tests::add_task(&mut k, 20, 0, true, b"");
        let task = k.tasks[&proc.pid].clone();
        let shared = Arc::new(Shared::new(k));

        // Open a console and attach it while holding the BKL so TtyOutput captures shared.id().
        let (console_id, tty, slave_fd, mut fast) = {
            let mut bkl = shared.lock();
            let id = crate::terminal::open(&mut bkl, Winsize::default());
            let (slave, tty) = crate::terminal::attach(&mut bkl, id, proc.pid).unwrap();
            let fd = task
                .state
                .borrow()
                .fds
                .borrow_mut()
                .install(slave, false, 0..1024)
                .unwrap();
            let state = task.state.borrow();
            let fast = Fast::new(&shared, &task, &state);
            (id, tty, fd, fast)
        };
        let out = tty.borrow().output().clone();

        // 1. Scalar write (64) with default OPOST|ONLCR runs in-guest without BKL.
        {
            let host = cpu.translate(addr, prot::WRITE).unwrap().as_ptr();
            let msg = b"hello\nworld\n";
            unsafe { std::ptr::copy_nonoverlapping(msg.as_ptr(), host, msg.len()) };
            assert_eq!(
                run_fast_outcome(
                    &fast,
                    &shared,
                    &task,
                    &mut cpu,
                    64,
                    [slave_fd as u64, addr, msg.len() as u64, 0, 0, 0],
                ),
                FastOutcome::InGuest
            );
            assert_eq!(cpu.state().x[0], msg.len() as u64);
        }
        assert_eq!(
            crate::terminal::take_output(&shared.lock(), console_id, 64).unwrap(),
            Some(b"hello\r\nworld\r\n".to_vec())
        );

        // 2. Vectored writev (66) with empty iovec + multiple chunks runs in-guest without BKL.
        {
            let iov_addr = addr;
            let p1 = addr + 128;
            let p2 = addr + 256;
            let s1 = b"foo ";
            let s2 = b"bar\n";
            let host = cpu.translate(addr, prot::WRITE).unwrap().as_ptr();
            unsafe {
                std::ptr::copy_nonoverlapping(s1.as_ptr(), host.add(128), s1.len());
                std::ptr::copy_nonoverlapping(s2.as_ptr(), host.add(256), s2.len());
                let mut iovs = [0u8; 48];
                iovs[0..8].copy_from_slice(&p1.to_le_bytes());
                iovs[8..16].copy_from_slice(&(s1.len() as u64).to_le_bytes());
                // Empty middle iovec must be skipped cleanly.
                iovs[16..24].copy_from_slice(&0u64.to_le_bytes());
                iovs[24..32].copy_from_slice(&0u64.to_le_bytes());
                iovs[32..40].copy_from_slice(&p2.to_le_bytes());
                iovs[40..48].copy_from_slice(&(s2.len() as u64).to_le_bytes());
                std::ptr::copy_nonoverlapping(iovs.as_ptr(), host, iovs.len());
            }
            assert_eq!(
                run_fast_outcome(
                    &fast,
                    &shared,
                    &task,
                    &mut cpu,
                    66,
                    [slave_fd as u64, iov_addr, 3, 0, 0, 0],
                ),
                FastOutcome::InGuest
            );
            assert_eq!(cpu.state().x[0], (s1.len() + s2.len()) as u64);
        }
        assert_eq!(
            crate::terminal::take_output(&shared.lock(), console_id, 64).unwrap(),
            Some(b"foo bar\r\n".to_vec())
        );

        // 3. Raw mode (!OPOST) writes '\n' verbatim.
        {
            let _bkl = shared.lock();
            let mut tio = tty.borrow().termios;
            tio.oflag &= !flags::OPOST;
            tty.borrow_mut().set_termios(tio);
        }
        {
            let host = cpu.translate(addr, prot::WRITE).unwrap().as_ptr();
            unsafe { std::ptr::copy_nonoverlapping(b"a\nb".as_ptr(), host, 3) };
            assert_eq!(
                run_fast_outcome(
                    &fast,
                    &shared,
                    &task,
                    &mut cpu,
                    64,
                    [slave_fd as u64, addr, 3, 0, 0, 0],
                ),
                FastOutcome::InGuest
            );
            assert_eq!(cpu.state().x[0], 3);
        }
        assert_eq!(
            crate::terminal::take_output(&shared.lock(), console_id, 64).unwrap(),
            Some(b"a\nb".to_vec())
        );

        // 4. Fallback cases: OLCUC, stopped output, background writer, full buffer, watched TTY,
        // faulting iovec, and vhangup all fall back cleanly without mutating output.
        {
            let _bkl = shared.lock();
            let mut tio = tty.borrow().termios;
            tio.oflag = flags::OPOST | flags::ONLCR | flags::OLCUC;
            tty.borrow_mut().set_termios(tio);
        }
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 3, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );
        {
            let _bkl = shared.lock();
            let mut tio = tty.borrow().termios;
            tio.oflag = flags::OPOST | flags::ONLCR;
            tty.borrow_mut().set_termios(tio);
            tty.borrow_mut().stop_output();
        }
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 3, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );
        {
            let _bkl = shared.lock();
            tty.borrow_mut().start_output();
            // Background writer (fg != task pgid) falls back for TOSTOP & background tracking.
            tty.borrow_mut().set_fg(Some(proc.pid + 1));
        }
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 3, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );
        {
            let _bkl = shared.lock();
            tty.borrow_mut().set_fg(Some(proc.pid));
            // Fill buffer so a 3-byte write won't fit -> falls back cleanly without partial write.
            let fill = vec![b'x'; OUTPUT_MAX - 1];
            assert_eq!(tty.borrow_mut().write_output(&fill), OUTPUT_MAX - 1);
        }
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 3, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );
        // Drain full buffer; verify fast write works again, then test faulting iovec & vhangup.
        assert_eq!(
            crate::terminal::take_output(&shared.lock(), console_id, OUTPUT_MAX)
                .unwrap()
                .unwrap()
                .len(),
            OUTPUT_MAX - 1
        );
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                66,
                [slave_fd as u64, 0, 1, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 0, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );

        // Watched TTY (e.g. appine-run bridge or poll waiter on wake::of(&tty)) falls back.
        let tty_obj = crate::kernel::wake::of(&tty);
        let waiter_event = Arc::new(appine_hal::Event::new().unwrap());
        let waiter_sig = waiter_event.clone();
        let shared_w = shared.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let waiter_thread = std::thread::spawn(move || {
            let k = shared_w.lock();
            ready_tx.send(()).unwrap();
            let (_k, _) = crate::kernel::block_for(
                &shared_w,
                k,
                &waiter_event,
                Some(std::time::Instant::now() + Duration::from_secs(5)),
                &mut [],
                crate::kernel::wake::FILE,
                Some(std::slice::from_ref(&tty_obj)),
            );
        });
        ready_rx.recv().unwrap();
        // Taking and releasing BKL guarantees the waiter has parked in k.waiters.
        drop(shared.lock());
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 3, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );
        waiter_sig.signal();
        waiter_thread.join().unwrap();

        // vhangup invalidates born generation -> falls back.
        {
            let mut bkl = shared.lock();
            crate::syscall::tty::vhangup(&mut bkl, &tty, false);
        }
        assert_eq!(
            run_fast_outcome(
                &fast,
                &shared,
                &task,
                &mut cpu,
                64,
                [slave_fd as u64, addr, 3, 0, 0, 0],
            ),
            FastOutcome::Fallback
        );

        // Closing the fd invalidates pipe_epoch -> Fast::refresh removes it from ttys.
        {
            let _bkl = shared.lock();
            task.state
                .borrow()
                .fds
                .borrow_mut()
                .close(slave_fd)
                .unwrap();
            fast.refresh(&shared, &task, &task.state.borrow());
        }
        assert!(
            fast.ttys
                .get(slave_fd as usize)
                .and_then(Option::as_ref)
                .is_none()
        );
        drop(out);
    }

    #[test]
    fn fast_pipe_and_tty_with_unrelated_and_watched_epolls() {
        use super::super::{fs, poll, put};
        use crate::fd::{FileKind, OpenFile, oflags};
        use crate::kernel::{pipe_watch_bit, wake};
        use crate::tty::Winsize;

        const EPOLL_CTL_ADD: u32 = 1;
        const EPOLL_CTL_DEL: u32 = 2;
        const EPOLLIN: u32 = 1;
        const EPOLLEXCLUSIVE: u32 = 1 << 28;
        const EPOLLET: u32 = 1 << 31;

        let mut f = PipeFixture::new();
        let addr = f.addr;
        let ev_addr = addr + 512;
        let out_addr = addr + 1024;
        let pipe_obj = f.locked(|cx, _| crate::pipe::object(&pipe_at(cx, 0)));

        // Attach a foreground console PTY slave and a second PTY master/slave pair for epoll tests.
        let (console_id, tty, slave_fd, tty_obj) = f.locked(|cx, fast| {
            let tgid = cx.tgid();
            let id = crate::terminal::open(cx.k(), Winsize::default());
            let (slave, tty) = crate::terminal::attach(cx.k(), id, tgid).unwrap();
            let slave_fd = cx.install_fd(slave, false).unwrap();
            let tty_obj = wake::of(&tty);
            fast.refresh(cx.shared, cx.task, cx.t);
            (id, tty, slave_fd, tty_obj)
        });
        let tty_master_fd = f.locked(|cx, fast| {
            let master = OpenFile::new(
                FileKind::Pty(crate::tty::PtyEnd::new(tty.clone(), true)),
                oflags::O_RDWR | oflags::O_NONBLOCK,
            );
            let fd = cx.install_fd(master, false).unwrap();
            fast.refresh(cx.shared, cx.task, cx.t);
            fd
        });
        // Pick an unrelated eventfd whose bloom bit collides with neither pipe_obj nor tty_obj.
        let avoid_bits = pipe_watch_bit(pipe_obj) | pipe_watch_bit(tty_obj);
        let (epfd, unrelated_efd) = f.locked(|cx, _| {
            let epfd = poll::epoll_create1(cx, 0).unwrap() as i32;
            let mut held = Vec::new();
            let chosen = loop {
                let fd = poll::eventfd2(cx, 0, oflags::O_NONBLOCK).unwrap() as i32;
                let file = cx.fds().get(fd).unwrap();
                let FileKind::EventFd(e) = &file.borrow().kind else {
                    unreachable!();
                };
                if pipe_watch_bit(wake::of(e)) & avoid_bits == 0 {
                    break fd;
                }
                held.push(fd);
            };
            for fd in held {
                fs::close(cx, fd).unwrap();
            }
            let mut ev = [0u8; 16];
            ev[..4].copy_from_slice(&EPOLLIN.to_le_bytes());
            ev[8..].copy_from_slice(&0x1111u64.to_le_bytes());
            put(cx, ev_addr, ev).unwrap();
            poll::epoll_ctl(cx, epfd, EPOLL_CTL_ADD, chosen, ev_addr).unwrap();
            (epfd, chosen)
        });

        // 1. With an unrelated epoll watching an unrelated eventfd, both fast pipe I/O and fast
        //    TTY write/writev stay BKL-free (FastOutcome::InGuest).
        assert_eq!(f.io(64, 1, addr, 4), Some(4));
        assert_eq!(f.io(63, 0, addr + PAGE_SIZE, 4), Some(4));
        assert_eq!(f.io(64, slave_fd, addr, 4), Some(4));
        assert_eq!(
            crate::terminal::take_output(&f.shared.lock(), console_id, 64).unwrap(),
            Some(b"pipe".to_vec())
        );
        // Fast TTY writev also stays BKL-free with unrelated epoll active.
        f.locked(|cx, _| {
            let mut iov = [0u8; 16];
            iov[..8].copy_from_slice(&addr.to_le_bytes());
            iov[8..].copy_from_slice(&4u64.to_le_bytes());
            put(cx, addr + 256, iov).unwrap();
        });
        assert_eq!(
            run_fast_outcome(
                &f.fast,
                &f.shared,
                &f.task,
                &mut f.cpu,
                66,
                [slave_fd as u64, addr + 256, 1, 0, 0, 0],
            ),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], 4);
        assert_eq!(
            crate::terminal::take_output(&f.shared.lock(), console_id, 64).unwrap(),
            Some(b"pipe".to_vec())
        );
        f.locked(|cx, _| {
            assert!(!cx.kr().has_object_watchers(pipe_obj));
            assert!(!cx.kr().has_object_watchers(tty_obj));
            assert!(!cx.kr().has_edge_pipe_watchers());
        });

        let ctl = |f: &mut PipeFixture, op: u32, fd: i32, events: u32, data: u64| {
            f.locked(|cx, _| {
                if op != EPOLL_CTL_DEL {
                    let mut ev = [0u8; 16];
                    ev[..4].copy_from_slice(&events.to_le_bytes());
                    ev[8..].copy_from_slice(&data.to_le_bytes());
                    put(cx, ev_addr, ev).unwrap();
                }
                poll::epoll_ctl(cx, epfd, op, fd, ev_addr).unwrap();
            });
        };
        let wait_now = |f: &mut PipeFixture| -> Vec<(u32, u64)> {
            f.locked(|cx, _| {
                let n =
                    poll::epoll_pwait(cx, epfd, out_addr, 4, Some(std::time::Instant::now()), 0, 0)
                        .unwrap() as usize;
                (0..n)
                    .map(|i| {
                        let b = super::super::get::<16>(cx, out_addr + i as u64 * 16).unwrap();
                        (
                            u32::from_le_bytes(b[..4].try_into().unwrap()),
                            u64::from_le_bytes(b[8..].try_into().unwrap()),
                        )
                    })
                    .collect()
            })
        };

        // 2. Level-triggered EPOLLIN on pipe: falls back, BKL write wakes epoll and reports data.
        ctl(&mut f, EPOLL_CTL_ADD, 0, EPOLLIN, 0x2222);
        assert_eq!(wait_now(&mut f), vec![]);
        assert_eq!(f.io(64, 1, addr, 4), None);
        f.locked(|cx, _| {
            assert!(cx.kr().has_object_watchers(pipe_obj));
            assert_eq!(fs::write(cx, 1, addr, 4), Ok(4));
        });
        assert_eq!(wait_now(&mut f), vec![(EPOLLIN, 0x2222)]);
        f.locked(|cx, _| assert_eq!(fs::read(cx, 0, addr + PAGE_SIZE, 4), Ok(4)));
        ctl(&mut f, EPOLL_CTL_DEL, 0, 0, 0);
        assert_eq!(f.io(64, 1, addr, 4), Some(4));
        assert_eq!(f.io(63, 0, addr + PAGE_SIZE, 4), Some(4));

        // 3. EPOLLET | EPOLLIN on pipe: falls back, BKL write on empty pipe reports, and a second
        //    BKL write on the non-empty pipe fires poll::arrived and re-reports.
        ctl(&mut f, EPOLL_CTL_ADD, 0, EPOLLIN | EPOLLET, 0x3333);
        assert_eq!(wait_now(&mut f), vec![]);
        assert_eq!(f.io(64, 1, addr, 2), None);
        f.locked(|cx, _| {
            assert!(cx.kr().has_edge_pipe_watchers());
            assert_eq!(fs::write(cx, 1, addr, 2), Ok(2));
        });
        assert_eq!(wait_now(&mut f), vec![(EPOLLIN, 0x3333)]);
        assert_eq!(wait_now(&mut f), vec![]);
        // Second write while pipe is still non-empty must still fall back and trigger ET arrival.
        assert_eq!(f.io(64, 1, addr + 2, 2), None);
        f.locked(|cx, _| assert_eq!(fs::write(cx, 1, addr + 2, 2), Ok(2)));
        assert_eq!(wait_now(&mut f), vec![(EPOLLIN, 0x3333)]);
        f.locked(|cx, _| assert_eq!(fs::read(cx, 0, addr + PAGE_SIZE, 4), Ok(4)));
        ctl(&mut f, EPOLL_CTL_DEL, 0, 0, 0);
        f.locked(|cx, _| assert!(!cx.kr().has_edge_pipe_watchers()));

        // 4. EPOLLEXCLUSIVE | EPOLLIN on pipe: even before sleeping on ExGate, fast pipe I/O falls
        //    back and BKL write delivers the event.
        ctl(&mut f, EPOLL_CTL_ADD, 0, EPOLLIN | EPOLLEXCLUSIVE, 0x4444);
        assert_eq!(wait_now(&mut f), vec![]);
        f.locked(|cx, _| assert!(cx.kr().has_object_watchers(pipe_obj)));
        assert_eq!(f.io(64, 1, addr, 4), None);
        f.locked(|cx, _| assert_eq!(fs::write(cx, 1, addr, 4), Ok(4)));
        assert_eq!(wait_now(&mut f), vec![(EPOLLIN, 0x4444)]);
        f.locked(|cx, _| assert_eq!(fs::read(cx, 0, addr + PAGE_SIZE, 4), Ok(4)));
        ctl(&mut f, EPOLL_CTL_DEL, 0, 0, 0);
        assert_eq!(f.io(64, 1, addr, 4), Some(4));
        assert_eq!(f.io(63, 0, addr + PAGE_SIZE, 4), Some(4));

        // 5. Watching the PTY master (LT, EPOLLET, EPOLLEXCLUSIVE) causes fast TTY writes to fall
        //    back and BKL writes to notify epoll; deleting restores fast TTY writes.
        for (flags, tag) in [
            (EPOLLIN, 0x5555u64),
            (EPOLLIN | EPOLLET, 0x6666),
            (EPOLLIN | EPOLLEXCLUSIVE, 0x7777),
        ] {
            ctl(&mut f, EPOLL_CTL_ADD, tty_master_fd, flags, tag);
            assert_eq!(wait_now(&mut f), vec![]);
            assert_eq!(f.io(64, slave_fd, addr, 4), None);
            f.locked(|cx, _| {
                assert!(cx.kr().has_object_watchers(tty_obj));
                assert_eq!(fs::write(cx, slave_fd, addr, 4), Ok(4));
            });
            assert_eq!(wait_now(&mut f), vec![(EPOLLIN, tag)]);
            assert_eq!(
                crate::terminal::take_output(&f.shared.lock(), console_id, 64).unwrap(),
                Some(b"pipe".to_vec())
            );
            ctl(&mut f, EPOLL_CTL_DEL, tty_master_fd, 0, 0);
            assert_eq!(f.io(64, slave_fd, addr, 4), Some(4));
            assert_eq!(
                crate::terminal::take_output(&f.shared.lock(), console_id, 64).unwrap(),
                Some(b"pipe".to_vec())
            );
        }

        f.locked(|cx, _| {
            fs::close(cx, unrelated_efd).unwrap();
            fs::close(cx, epfd).unwrap();
        });
    }

    #[test]
    fn fast_ppoll_recvfrom_getpeername_inet_and_pipe() {
        use super::super::{fs, misc, net, poll};
        use crate::fd::oflags;
        use crate::net::{AF_INET, SOCK_DGRAM, SOCK_STREAM};
        use crate::uaccess::UserSlice;

        const POLLIN: i16 = 0x001;
        const POLLOUT: i16 = 0x004;
        const POLLHUP: i16 = 0x010;
        const MSG_PEEK: u64 = 0x02;
        const MSG_DONTWAIT: u64 = 0x40;
        const F_SETFL: u32 = 4;
        const SOL_SOCKET: i32 = 1;
        const SO_RCVLOWAT: i32 = 18;
        const EPOLL_CTL_ADD: u32 = 1;
        const EPOLLIN: u32 = 1;
        const EPOLLET: u32 = 1 << 31;

        let mut f = PipeFixture::new();
        let base = f.addr;
        let sa_addr = base + 0x100;
        let slen_addr = base + 0x180;
        let pfd_addr = base + 0x200;
        let tmo_addr = base + 0x300;
        let buf_addr = base + 0x400;
        let opt_addr = base + 0x480;
        let ev_addr = base + 0x500;
        let rlim_addr = base + 0x540;

        let write_mem = |f: &mut PipeFixture, addr: u64, bytes: &[u8]| {
            f.locked(|cx, _| {
                cx.mm()
                    .write(UserSlice::new(addr, bytes.len()), bytes)
                    .unwrap()
            });
        };
        let fast_call = |f: &mut PipeFixture, nr: u64, args: [u64; 6]| {
            run_fast_outcome(&f.fast, &f.shared, &f.task, &mut f.cpu, nr, args)
        };
        let write_pollfds = |f: &mut PipeFixture, entries: &[(i32, i16)]| {
            let mut raw = vec![0u8; entries.len() * 8];
            for (i, &(fd, ev)) in entries.iter().enumerate() {
                raw[i * 8..i * 8 + 4].copy_from_slice(&fd.to_le_bytes());
                raw[i * 8 + 4..i * 8 + 6].copy_from_slice(&ev.to_le_bytes());
            }
            write_mem(f, pfd_addr, &raw);
        };
        let read_revents = |f: &mut PipeFixture, n: usize| -> Vec<i16> {
            let mut raw = vec![0u8; n * 8];
            f.locked(|cx, _| {
                cx.mm()
                    .read(UserSlice::new(pfd_addr, raw.len()), &mut raw)
                    .unwrap()
            });
            raw.chunks_exact(8)
                .map(|c| i16::from_le_bytes([c[6], c[7]]))
                .collect()
        };

        // Create loopback TCP listener, connected non-blocking client, accepted peer, unconnected
        // TCP socket, and UDP socket.
        let mut sa = [0u8; 16];
        sa[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        write_mem(&mut f, sa_addr, &sa);
        write_mem(&mut f, slen_addr, &16u32.to_le_bytes());
        let (srv_fd, conn_fd, acc_fd, unconn_fd, udp_fd) = f.locked(|cx, fast| {
            let nb = oflags::O_NONBLOCK;
            let srv = net::socket(cx, AF_INET, SOCK_STREAM as u32 | nb, 0).unwrap() as i32;
            net::bind(cx, srv, sa_addr, 16).unwrap();
            net::getsockname(cx, srv, sa_addr, slen_addr).unwrap();
            net::listen(cx, srv, 4).unwrap();

            let conn = net::socket(cx, AF_INET, SOCK_STREAM as u32 | nb, 0).unwrap() as i32;
            let _ = net::connect(cx, conn, sa_addr, 16);
            // Wait until host loopback handshake finishes so accept4 succeeds immediately.
            let host_conn = match &cx.fds().get(conn).unwrap().borrow().kind {
                crate::fd::FileKind::Socket(s) => match &*s.borrow() {
                    crate::net::Socket::Inet(i) => i.fd,
                    _ => unreachable!(),
                },
                _ => unreachable!(),
            };
            let mut p = [(host_conn, POLLOUT, 0)];
            assert_eq!(
                appine_hal::poll(&mut p, Some(Duration::from_secs(2))).unwrap(),
                1
            );
            let acc = net::accept4(cx, srv, 0, 0, oflags::O_NONBLOCK).unwrap() as i32;

            let unconn = net::socket(cx, AF_INET, SOCK_STREAM as u32 | nb, 0).unwrap() as i32;
            let udp = net::socket(cx, AF_INET, SOCK_DGRAM as u32 | nb, 0).unwrap() as i32;
            fast.refresh(cx.shared, cx.task, cx.t);
            (srv, conn, acc, unconn, udp)
        });

        // 1. Fast::ppoll: ready TCP POLLOUT alongside quiet pipe and ignored negative fd.
        write_pollfds(
            &mut f,
            &[(0, POLLIN), (conn_fd, POLLIN | POLLOUT), (-1, POLLIN)],
        );
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 3, 0, 0, 8, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], 1);
        assert_eq!(read_revents(&mut f, 3), vec![0, POLLOUT, 0]);

        // 2. Fast::ppoll: nothing ready with timeout=NULL falls back; timeout={0,0} returns 0 in fast path.
        write_pollfds(&mut f, &[(0, POLLIN), (conn_fd, POLLIN)]);
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 2, 0, 0, 8, 0]),
            FastOutcome::Fallback
        );
        write_mem(&mut f, tmo_addr, &[0u8; 16]);
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 2, tmo_addr, 0, 8, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], 0);
        assert_eq!(read_revents(&mut f, 2), vec![0, 0]);

        // 3. Fast::ppoll: finite timeout with ready fd returns InGuest and writes back remaining time;
        // read-only finite timeout falls back without mutating `fds`; non-null sigmask falls back.
        write_pollfds(&mut f, &[(conn_fd, POLLOUT)]);
        write_mem(&mut f, tmo_addr, &pair(1, 0));
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, tmo_addr, 0, 8, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], 1);
        let ro_tmo = f.locked(|cx, _| {
            let mut mm = cx.mm_mut();
            let addr = mm
                .mmap(
                    0,
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            mm.write(UserSlice::new(addr, 16), &pair(1, 0)).unwrap();
            mm.mprotect(addr, PAGE_SIZE, prot::READ).unwrap();
            addr
        });
        write_pollfds(&mut f, &[(conn_fd, POLLOUT)]);
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, ro_tmo, 0, 8, 0]),
            FastOutcome::Fallback
        );
        assert_eq!(read_revents(&mut f, 1), vec![0]);
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, 0, tmo_addr, 8, 0]),
            FastOutcome::Fallback
        );

        // 4. Fast::ppoll tracks anonymous pipe writes/reads via FastPipe::poll_state without BKL.
        assert_eq!(f.io(64, 1, base, 4), Some(4));
        write_pollfds(&mut f, &[(0, POLLIN)]);
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, 0, 0, 8, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], 1);
        assert_eq!(read_revents(&mut f, 1), vec![POLLIN]);
        assert_eq!(f.io(63, 0, base + PAGE_SIZE, 4), Some(4));
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, 0, 0, 8, 0]),
            FastOutcome::Fallback
        );

        // 5. Fast::getpeername: unconnected TCP -> ENOTCONN in fast path; connected TCP & UDP fall back.
        assert_eq!(
            fast_call(&mut f, 205, [unconn_fd as u64, sa_addr, slen_addr, 0, 0, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], Errno::ENOTCONN.to_syscall_return());
        assert_eq!(
            fast_call(&mut f, 205, [conn_fd as u64, sa_addr, slen_addr, 0, 0, 0]),
            FastOutcome::Fallback
        );
        assert_eq!(
            fast_call(&mut f, 205, [udp_fd as u64, sa_addr, slen_addr, 0, 0, 0]),
            FastOutcome::Fallback
        );

        // 6. Fast::recvfrom: connected non-blocking TCP with empty buffer -> EAGAIN in fast path.
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], Errno::EAGAIN.to_syscall_return());

        // Listening, unconnected (TCP_CLOSE), UDP, MSG_PEEK, non-null addr, and len==0 fall back.
        for (fd, len, flags, addr) in [
            (srv_fd, 5u64, 0u64, 0u64),
            (unconn_fd, 5, 0, 0),
            (udp_fd, 5, 0, 0),
            (conn_fd, 5, MSG_PEEK, 0),
            (conn_fd, 5, 0, sa_addr),
            (conn_fd, 0, 0, 0),
        ] {
            assert_eq!(
                fast_call(&mut f, 207, [fd as u64, buf_addr, len, flags, addr, 0]),
                FastOutcome::Fallback
            );
        }

        // Clearing O_NONBLOCK falls back for flags=0, still takes fast path for MSG_DONTWAIT.
        f.locked(|cx, _| assert_eq!(fs::fcntl(cx, conn_fd, F_SETFL, 0), Ok(0)));
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::Fallback
        );
        assert_eq!(
            fast_call(
                &mut f,
                207,
                [conn_fd as u64, buf_addr, 5, MSG_DONTWAIT, 0, 0]
            ),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], Errno::EAGAIN.to_syscall_return());
        f.locked(|cx, _| {
            assert_eq!(
                fs::fcntl(cx, conn_fd, F_SETFL, oflags::O_NONBLOCK as u64),
                Ok(0)
            );
        });

        // Queued data causes Fast::recvfrom to fall back without consuming bytes.
        write_mem(&mut f, buf_addr, b"hello");
        f.locked(|cx, _| assert_eq!(net::sendto(cx, acc_fd, buf_addr, 5, 0, 0, 0), Ok(5)));
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::Fallback
        );
        f.locked(|cx, _| {
            assert_eq!(net::recvfrom(cx, conn_fd, buf_addr, 5, 0, 0, 0), Ok(5));
            let mut got = [0u8; 5];
            cx.mm().read(UserSlice::new(buf_addr, 5), &mut got).unwrap();
            assert_eq!(&got, b"hello");
        });
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::InGuest
        );

        // O_ASYNC disables fast recvfrom; clearing O_ASYNC restores it.
        f.locked(|cx, _| {
            assert_eq!(
                fs::fcntl(
                    cx,
                    conn_fd,
                    F_SETFL,
                    (oflags::O_NONBLOCK | oflags::O_ASYNC) as u64,
                ),
                Ok(0)
            );
        });
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::Fallback
        );
        f.locked(|cx, _| {
            assert_eq!(
                fs::fcntl(cx, conn_fd, F_SETFL, oflags::O_NONBLOCK as u64),
                Ok(0)
            );
        });
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::InGuest
        );

        // Raising SO_RCVLOWAT disables fast recvfrom on that socket.
        write_mem(&mut f, opt_addr, &4i32.to_le_bytes());
        f.locked(|cx, _| {
            net::setsockopt(cx, conn_fd, SOL_SOCKET, SO_RCVLOWAT, opt_addr, 4).unwrap();
        });
        assert_eq!(
            fast_call(&mut f, 207, [conn_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::Fallback
        );

        // Registering a fresh connected socket in epoll disables fast recvfrom (so poll::drained runs).
        assert_eq!(
            fast_call(&mut f, 207, [acc_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::InGuest
        );
        let mut ev = [0u8; 16];
        ev[..4].copy_from_slice(&(EPOLLIN | EPOLLET).to_le_bytes());
        write_mem(&mut f, ev_addr, &ev);
        let epfd = f.locked(|cx, _| {
            let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
            poll::epoll_ctl(cx, ep, EPOLL_CTL_ADD, acc_fd, ev_addr).unwrap();
            ep
        });
        assert_eq!(
            fast_call(&mut f, 207, [acc_fd as u64, buf_addr, 5, 0, 0, 0]),
            FastOutcome::Fallback
        );

        // Closing pipe write end makes pipe read end report POLLHUP even with events=0, and
        // invalidates fd_epoch until refresh.
        f.locked(|cx, _| fs::close(cx, 1).unwrap());
        write_pollfds(&mut f, &[(0, 0)]);
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, 0, 0, 8, 0]),
            FastOutcome::Fallback
        );
        f.locked(|cx, fast| fast.refresh(cx.shared, cx.task, cx.t));
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, 0, 0, 8, 0]),
            FastOutcome::InGuest
        );
        assert_eq!(f.cpu.state().x[0], 1);
        assert_eq!(read_revents(&mut f, 1), vec![POLLHUP]);

        // Lowering RLIMIT_NOFILE below nfds bumps fast_epoch and forces fallback (BKL -> EINVAL).
        let mut lim = [0u8; 16];
        lim[8..16].copy_from_slice(&4096u64.to_le_bytes());
        write_mem(&mut f, rlim_addr, &lim);
        f.locked(|cx, fast| {
            misc::prlimit(cx, 0, RLIMIT_NOFILE, rlim_addr, 0).unwrap();
            fast.refresh(cx.shared, cx.task, cx.t);
        });
        assert_eq!(
            fast_call(&mut f, 73, [pfd_addr, 1, 0, 0, 8, 0]),
            FastOutcome::Fallback
        );

        f.locked(|cx, _| {
            for fd in [epfd, udp_fd, unconn_fd, acc_fd, conn_fd, srv_fd] {
                fs::close(cx, fd).unwrap();
            }
        });
    }

    struct OverlayNativeFixture {
        cpu: Cpu,
        shared: Arc<Shared>,
        _dir: TempDir,
        pid: Tid,
        page: u64,
        fast: Fast,
        pinned_tmpfs_fd: i32,
        unpinned_tmpfs_fd: i32,
    }

    impl OverlayNativeFixture {
        fn new(name: &str) -> Self {
            use crate::vfs::Vfs;
            use crate::vfs::store::{ROOT, Store};

            let dir =
                std::env::temp_dir().join(format!("appine-ovl-fast-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            {
                let store = Store::create(&dir).unwrap();
                let lower = store.mkdir(ROOT, b"lower", 0o755, 0, 0).unwrap();
                let _upper = store.mkdir(ROOT, b"upper", 0o755, 0, 0).unwrap();
                let _work = store.mkdir(ROOT, b"work", 0o755, 0, 0).unwrap();
                let _merged = store.mkdir(ROOT, b"merged", 0o755, 0, 0).unwrap();
                let _pinned_mnt = store.mkdir(ROOT, b"pinned_tmp", 0o755, 0, 0).unwrap();

                let etc = store.mkdir(lower, b"etc", 0o755, 0, 0).unwrap();
                let _sub = store.mkdir(lower, b"sub", 0o755, 0, 0).unwrap();
                let _proc = store.mkdir(lower, b"proc", 0o755, 0, 0).unwrap();
                let _tmp = store.mkdir(lower, b"tmp", 0o777, 0, 0).unwrap();
                let _cproc = store.mkdir(lower, b"custom_proc", 0o755, 0, 0).unwrap();
                let _ctmp = store.mkdir(lower, b"custom_tmpfs", 0o777, 0, 0).unwrap();
                let _cbind = store.mkdir(lower, b"custom_bind", 0o755, 0, 0).unwrap();
                let _mnt_t = store.mkdir(lower, b"mnt_target", 0o755, 0, 0).unwrap();

                let (_, mut f) = store.create_file(etc, b"demo.conf", 0o644, 0, 0).unwrap();
                std::io::Write::write_all(&mut f, b"hello").unwrap();
                store.create_file(etc, b"secret.conf", 0o600, 0, 0).unwrap();
                store
                    .create_file(etc, b"group_ro.conf", 0o040, 0, 42)
                    .unwrap();
                store.create_file(etc, b"nodac.conf", 0o000, 0, 0).unwrap();
                let locked_dir = store.mkdir(etc, b"locked", 0o000, 0, 0).unwrap();
                store
                    .create_file(locked_dir, b"inside", 0o644, 0, 0)
                    .unwrap();
                store
                    .symlink(etc, b"filelink", b"/etc/demo.conf", 0, 0)
                    .unwrap();
                store.symlink(etc, b"dirlink", b"/etc", 0, 0).unwrap();
                store
                    .symlink(
                        etc,
                        b"escape_proc",
                        b"/custom_proc/self/cwd/etc/demo.conf",
                        0,
                        0,
                    )
                    .unwrap();
                store.create_file(_sub, b"child.txt", 0o644, 0, 0).unwrap();
            }

            let mut kernel = Kernel::new(Tier::Interpreter);
            kernel.vfs = Some(Rc::new(Vfs::open(&dir).unwrap()));
            let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
            let shared = Arc::new(Shared::new(kernel));
            let (page, fast, pinned_tmpfs_fd, unpinned_tmpfs_fd) = {
                let k = shared.lock();
                let task = k.tasks[&proc.pid].clone();
                task.native_exec.set(true);
                let mut state = task.state.borrow_mut();
                let mut cx = Cx::new(&shared, k, &task, &mut state);
                let page = cx
                    .mm_mut()
                    .mmap(
                        0,
                        PAGE_SIZE * 4,
                        prot::READ | prot::WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        None,
                    )
                    .unwrap();

                let call_sys = |cx: &mut Cx<'_>, cpu: &mut Cpu, nr: u64, args: [u64; 6]| {
                    let s = cpu.state_mut();
                    s.x[..6].copy_from_slice(&args);
                    s.x[8] = nr;
                    let _ = super::super::dispatch(cx, cpu);
                    let raw = cpu.state().x[0] as i64;
                    if (-4095..0).contains(&raw) {
                        Err(Errno((-raw) as i32))
                    } else {
                        Ok(raw as u64)
                    }
                };
                let put_str = |cx: &Cx<'_>, off: u64, bytes: &[u8]| -> u64 {
                    let addr = page + off;
                    write_cstr(cx, addr, bytes);
                    addr
                };

                // Mount a tmpfs that will be pinned as an extra lower layer of the overlay.
                let s_src = put_str(&cx, 0x000, b"tmpfs");
                let s_tgt = put_str(&cx, 0x100, b"/pinned_tmp");
                let s_fs = put_str(&cx, 0x200, b"tmpfs");
                call_sys(&mut cx, &mut cpu, 40, [s_src, s_tgt, s_fs, 0, 0, 0]).unwrap();
                let s_pf = put_str(&cx, 0x300, b"/pinned_tmp/pin.dat");
                let pinned_tmpfs_fd = call_sys(
                    &mut cx,
                    &mut cpu,
                    56,
                    [
                        AT_FDCWD as i64 as u64,
                        s_pf,
                        (oflags::O_RDWR | oflags::O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                    ],
                )
                .unwrap() as i32;

                // Mount OverlayFS using lowerdir=/lower:/pinned_tmp,upperdir=/upper,workdir=/work.
                let o_src = put_str(&cx, 0x000, b"overlay");
                let o_tgt = put_str(&cx, 0x100, b"/merged");
                let o_fs = put_str(&cx, 0x200, b"overlay");
                let o_data = put_str(
                    &cx,
                    0x300,
                    b"lowerdir=/lower:/pinned_tmp,upperdir=/upper,workdir=/work",
                );
                call_sys(&mut cx, &mut cpu, 40, [o_src, o_tgt, o_fs, 0, o_data, 0]).unwrap();

                // Mount proc at /merged/proc and /merged/custom_proc, tmpfs at /merged/tmp and
                // /merged/custom_tmpfs, and a bind mount at /merged/custom_bind.
                let p_src = put_str(&cx, 0x000, b"proc");
                let p_fs = put_str(&cx, 0x200, b"proc");
                for tgt in [&b"/merged/proc"[..], b"/merged/custom_proc"] {
                    let p_tgt = put_str(&cx, 0x100, tgt);
                    call_sys(&mut cx, &mut cpu, 40, [p_src, p_tgt, p_fs, 0, 0, 0]).unwrap();
                }
                let t_src = put_str(&cx, 0x000, b"tmpfs");
                let t_fs = put_str(&cx, 0x200, b"tmpfs");
                for tgt in [&b"/merged/tmp"[..], b"/merged/custom_tmpfs"] {
                    let t_tgt = put_str(&cx, 0x100, tgt);
                    call_sys(&mut cx, &mut cpu, 40, [t_src, t_tgt, t_fs, 0, 0, 0]).unwrap();
                }
                let b_src = put_str(&cx, 0x000, b"/merged/sub");
                let b_tgt = put_str(&cx, 0x100, b"/merged/custom_bind");
                call_sys(
                    &mut cx,
                    &mut cpu,
                    40,
                    [b_src, b_tgt, 0, 4096 /* MS_BIND */, 0, 0],
                )
                .unwrap();

                // chroot into /merged and chdir("/").
                let root_p = put_str(&cx, 0x000, b"/merged");
                call_sys(&mut cx, &mut cpu, 51, [root_p, 0, 0, 0, 0, 0]).unwrap();
                let slash = put_str(&cx, 0x000, b"/");
                call_sys(&mut cx, &mut cpu, 49, [slash, 0, 0, 0, 0, 0]).unwrap();

                // Open a writable file on the unpinned tmpfs (/tmp/0).
                let u_f = put_str(&cx, 0x300, b"/tmp/0");
                let unpinned_tmpfs_fd = call_sys(
                    &mut cx,
                    &mut cpu,
                    56,
                    [
                        AT_FDCWD as i64 as u64,
                        u_f,
                        (oflags::O_RDWR | oflags::O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                    ],
                )
                .unwrap() as i32;

                let fast = Fast::new(&shared, cx.task, cx.t);
                (page, fast, pinned_tmpfs_fd, unpinned_tmpfs_fd)
            };

            Self {
                cpu,
                shared,
                _dir: TempDir(dir),
                pid: proc.pid,
                page,
                fast,
                pinned_tmpfs_fd,
                unpinned_tmpfs_fd,
            }
        }

        fn put_cstr(&self, off: u64, s: &[u8]) -> u64 {
            let addr = self.page + off;
            let k = self.shared.lock();
            let task = k.tasks[&self.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&self.shared, k, &task, &mut state);
            write_cstr(&cx, addr, s);
            addr
        }

        fn put_bytes(&self, off: u64, data: &[u8]) -> u64 {
            let addr = self.page + off;
            let k = self.shared.lock();
            let task = k.tasks[&self.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&self.shared, k, &task, &mut state);
            cx.mm()
                .write(UserSlice::new(addr, data.len()), data)
                .unwrap();
            addr
        }

        fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
            let k = self.shared.lock();
            let task = k.tasks[&self.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&self.shared, k, &task, &mut state);
            let mut buf = vec![0u8; len];
            cx.mm().read(UserSlice::new(addr, len), &mut buf).unwrap();
            buf
        }

        fn sys(&mut self, nr: u64, args: [u64; 6]) -> Result<u64, Errno> {
            let k = self.shared.lock();
            let task = k.tasks[&self.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&self.shared, k, &task, &mut state);
            let s = self.cpu.state_mut();
            s.x[..6].copy_from_slice(&args);
            s.x[8] = nr;
            let _ = super::super::dispatch(&mut cx, &mut self.cpu);
            self.fast.refresh(&self.shared, cx.task, cx.t);
            let raw = self.cpu.state().x[0] as i64;
            if (-4095..0).contains(&raw) {
                Err(Errno((-raw) as i32))
            } else {
                Ok(raw as u64)
            }
        }

        /// Mirrors `native::run_loop`: attempts BKL-free `Fast::native_syscall` first, then falls
        /// back to BKL `syscall::dispatch` + `record_native_stat_cache`. Returns `(result,
        /// inline_or_written_bytes, fast_hit)`.
        fn native_stat_call(
            &mut self,
            nr: u64,
            args: [u64; 6],
            inline_path: Option<&[u8]>,
        ) -> (Result<u64, Errno>, Vec<u8>, bool) {
            let task = {
                let k = self.shared.lock();
                k.tasks[&self.pid].clone()
            };
            let mut out = [0u8; 512];
            if let Some((res, kind)) =
                self.fast
                    .native_syscall(&self.shared, &task, nr, &args, inline_path, &mut out)
            {
                let bytes = match kind {
                    NativeFastOut::Inline { len, .. } => out[..len].to_vec(),
                    NativeFastOut::None => Vec::new(),
                };
                return (res, bytes, true);
            }

            let k = self.shared.lock();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&self.shared, k, &task, &mut state);
            let expected_epoch = cx.t.vfs.as_ref().and_then(|v| {
                self.shared
                    .ovl_stat()
                    .snapshot_epoch(v.store().host_writer_state())
            });
            let hint = inline_path.and_then(|p| {
                if p.len() >= 256 {
                    return None;
                }
                let mut buf = [0u8; 256];
                buf[..p.len()].copy_from_slice(p);
                Some((args[1], buf, p.len() as u16))
            });
            *cx.task.native_inline_path.borrow_mut() = hint;
            *cx.task.native_last_stat_out.borrow_mut() = None;
            cx.task.native_last_stat_ovl_mnt.set(None);
            let s = self.cpu.state_mut();
            s.x[..6].copy_from_slice(&args);
            s.x[8] = nr;
            let f = super::super::dispatch(&mut cx, &mut self.cpu);
            *cx.task.native_inline_path.borrow_mut() = None;
            let stat_out = cx.task.native_last_stat_out.borrow_mut().take();
            let stat_ovl_mnt = cx.task.native_last_stat_ovl_mnt.take();
            let raw = self.cpu.state().x[0] as i64;
            let bytes = stat_out.clone().unwrap_or_default();
            if matches!(f, super::super::Flow::Continue) {
                self.fast.refresh(&self.shared, cx.task, cx.t);
                record_native_stat_cache(
                    &self.shared,
                    &cx,
                    &self.fast,
                    nr,
                    &args,
                    inline_path,
                    expected_epoch,
                    raw,
                    stat_out,
                    stat_ovl_mnt,
                );
            }
            let res = if (-4095..0).contains(&raw) {
                Err(Errno((-raw) as i32))
            } else {
                Ok(raw as u64)
            };
            (res, bytes, false)
        }

        fn stat_path(&mut self, path: &[u8], flags: u32) -> (Result<u64, Errno>, Vec<u8>, bool) {
            let p = self.put_cstr(0x000, path);
            let buf = self.page + 0x1000;
            self.native_stat_call(
                79,
                [AT_FDCWD as i64 as u64, p, buf, flags as u64, 0, 0],
                Some(path),
            )
        }

        fn access_path(
            &mut self,
            nr: u64,
            path: &[u8],
            amode: u32,
            flags: u32,
        ) -> (Result<u64, Errno>, bool) {
            let p = self.put_cstr(0x000, path);
            let (res, _, hit) = self.native_stat_call(
                nr,
                [AT_FDCWD as i64 as u64, p, amode as u64, flags as u64, 0, 0],
                Some(path),
            );
            (res, hit)
        }

        fn readlink_path(
            &mut self,
            path: &[u8],
            size: usize,
        ) -> (Result<u64, Errno>, Vec<u8>, bool) {
            let p = self.put_cstr(0x000, path);
            let buf = self.page + 0x1000;
            let (res, bytes, hit) = self.native_stat_call(
                78,
                [AT_FDCWD as i64 as u64, p, buf, size as u64, 0, 0],
                Some(path),
            );
            let out = if hit {
                bytes
            } else if let Ok(n) = res {
                self.read_bytes(buf, n as usize)
            } else {
                Vec::new()
            };
            (res, out, hit)
        }

        fn fstat_fd(&mut self, fd: i32) -> (Result<u64, Errno>, Vec<u8>, bool) {
            let buf = self.page + 0x1000;
            self.native_stat_call(80, [fd as u64, buf, 0, 0, 0, 0], None)
        }
    }

    fn stat_mode(st: &[u8]) -> u32 {
        u32::from_le_bytes(st[16..20].try_into().unwrap())
    }
    fn stat_nlink(st: &[u8]) -> u32 {
        u32::from_le_bytes(st[20..24].try_into().unwrap())
    }
    fn stat_uid(st: &[u8]) -> u32 {
        u32::from_le_bytes(st[24..28].try_into().unwrap())
    }
    fn stat_gid(st: &[u8]) -> u32 {
        u32::from_le_bytes(st[28..32].try_into().unwrap())
    }
    fn stat_size(st: &[u8]) -> u64 {
        u64::from_le_bytes(st[48..56].try_into().unwrap())
    }
    fn stat_mtime_sec(st: &[u8]) -> i64 {
        i64::from_le_bytes(st[88..96].try_into().unwrap())
    }

    #[test]
    fn native_fast_path_syscalls_and_fstat_use_inline_buffers_and_invalidate_cleanly() {
        use crate::vfs::store::ROOT;

        let fx = VfsFastFixture::new("native-fast-inline");
        let shared = fx.shared.clone();
        let path_addr = fx.page;
        let buf_addr = fx.page + 0x400;

        let (task, mut fast, fd, rw_fd, pipe_rd) = {
            let k = shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);

            let vfs = cx.vfs().unwrap();
            let store = vfs.store();
            let dir = store.mkdir(ROOT, b"etc", 0o755, 0, 0).unwrap();
            let (f_ino, _) = store.create_file(dir, b"demo.conf", 0o644, 0, 0).unwrap();
            let l_ino = store
                .symlink(dir, b"demo.link", b"/etc/demo.conf", 0, 0)
                .unwrap();
            let _ = store.stat(ROOT).unwrap();
            let _ = store.readdir(ROOT).unwrap();
            let _ = store.stat(dir).unwrap();
            let _ = store.readdir(dir).unwrap();
            let _ = store.stat(f_ino).unwrap();
            let _ = store.stat(l_ino).unwrap();
            let _ = store.readlink(l_ino).unwrap();

            write_cstr(&cx, path_addr, b"/etc/demo.conf");
            let fd = super::super::fs::openat(&mut cx, AT_FDCWD, path_addr, 0, 0).unwrap() as i32;
            let rw_fd = super::super::fs::openat(&mut cx, AT_FDCWD, path_addr, oflags::O_RDWR, 0)
                .unwrap() as i32;
            super::super::fs::pipe2(&mut cx, buf_addr, 0).unwrap();
            let mut pbuf = [0u8; 8];
            cx.mm()
                .read(UserSlice::new(buf_addr, 8), &mut pbuf)
                .unwrap();
            let pipe_rd = i32::from_le_bytes(pbuf[..4].try_into().unwrap());
            let fast = Fast::new(&shared, cx.task, cx.t);
            (task.clone(), fast, fd, rw_fd, pipe_rd)
        };

        let mut out = [0u8; 512];

        // 1. faccessat (48) & faccessat2 (439): hit for existing file and ENOENT for missing file
        let res = fast
            .native_syscall(
                &shared,
                &task,
                48,
                &[AT_FDCWD as i64 as u64, path_addr, 0, 0, 0, 0],
                Some(b"/etc/demo.conf"),
                &mut out,
            )
            .expect("faccessat fast hit");
        assert_eq!(res, (Ok(0), NativeFastOut::None));

        let res_missing = fast
            .native_syscall(
                &shared,
                &task,
                439,
                &[AT_FDCWD as i64 as u64, path_addr, 0, 0, 0, 0],
                Some(b"/etc/does-not-exist"),
                &mut out,
            )
            .expect("faccessat2 negative cache hit");
        assert_eq!(res_missing, (Err(Errno::ENOENT), NativeFastOut::None));

        // 2. newfstatat (79): writes 128-byte stat inline without BKL
        let res_stat = fast
            .native_syscall(
                &shared,
                &task,
                79,
                &[AT_FDCWD as i64 as u64, path_addr, buf_addr, 0, 0, 0],
                Some(b"/etc/demo.conf"),
                &mut out,
            )
            .expect("newfstatat fast hit");
        assert_eq!(
            res_stat,
            (
                Ok(0),
                NativeFastOut::Inline {
                    va: buf_addr,
                    len: 128
                }
            )
        );
        let stat_bytes = out[..128].to_vec();

        // AT_STATX_FORCE_SYNC falls back cleanly for both newfstatat and statx.
        assert!(
            fast.native_syscall(
                &shared,
                &task,
                79,
                &[
                    AT_FDCWD as i64 as u64,
                    path_addr,
                    buf_addr,
                    AT_STATX_FORCE_SYNC as u64,
                    0,
                    0
                ],
                Some(b"/etc/demo.conf"),
                &mut out,
            )
            .is_none()
        );

        // 3. statx (291): writes 256-byte statx inline without BKL; STATX_MNT_ID_UNIQUE falls back.
        let res_statx = fast
            .native_syscall(
                &shared,
                &task,
                291,
                &[AT_FDCWD as i64 as u64, path_addr, 0, 0x7ff, buf_addr, 0],
                Some(b"/etc/demo.conf"),
                &mut out,
            )
            .expect("statx fast hit");
        assert_eq!(
            res_statx,
            (
                Ok(0),
                NativeFastOut::Inline {
                    va: buf_addr,
                    len: 256
                }
            )
        );
        assert!(
            fast.native_syscall(
                &shared,
                &task,
                291,
                &[
                    AT_FDCWD as i64 as u64,
                    path_addr,
                    0,
                    STATX_MNT_ID_UNIQUE as u64,
                    buf_addr,
                    0
                ],
                Some(b"/etc/demo.conf"),
                &mut out,
            )
            .is_none()
        );

        // 4. readlinkat (78): writes target bytes inline without BKL, including truncation
        let res_rl = fast
            .native_syscall(
                &shared,
                &task,
                78,
                &[AT_FDCWD as i64 as u64, path_addr, buf_addr, 256, 0, 0],
                Some(b"/etc/demo.link"),
                &mut out,
            )
            .expect("readlinkat fast hit");
        assert_eq!(
            res_rl,
            (
                Ok(14),
                NativeFastOut::Inline {
                    va: buf_addr,
                    len: 14
                }
            )
        );
        assert_eq!(&out[..14], b"/etc/demo.conf");

        let res_rl_trunc = fast
            .native_syscall(
                &shared,
                &task,
                78,
                &[AT_FDCWD as i64 as u64, path_addr, buf_addr, 4, 0, 0],
                Some(b"/etc/demo.link"),
                &mut out,
            )
            .expect("readlinkat truncated hit");
        assert_eq!(
            res_rl_trunc,
            (
                Ok(4),
                NativeFastOut::Inline {
                    va: buf_addr,
                    len: 4
                }
            )
        );
        assert_eq!(&out[..4], b"/etc");

        // 5. fstat (80) on read-only regular fd hits; writable fd, pipe fd, bad fd fall back
        let res_fstat = fast
            .native_syscall(
                &shared,
                &task,
                80,
                &[fd as u64, buf_addr, 0, 0, 0, 0],
                None,
                &mut out,
            )
            .expect("fstat fast hit");
        assert_eq!(
            res_fstat,
            (
                Ok(0),
                NativeFastOut::Inline {
                    va: buf_addr,
                    len: 128
                }
            )
        );
        assert_eq!(&out[..128], stat_bytes.as_slice());

        for non_fast_fd in [rw_fd, pipe_rd, 999, -1] {
            assert!(
                fast.native_syscall(
                    &shared,
                    &task,
                    80,
                    &[non_fast_fd as u64, buf_addr, 0, 0, 0, 0],
                    None,
                    &mut out,
                )
                .is_none(),
                "fd {non_fast_fd} must fall back"
            );
        }

        // 6. dup3, close_range, and close on FastRoReg::Store bump ro_reg_epoch so fast fstat
        //    never returns stale metadata for a replaced or closed descriptor.
        let dup_fd = {
            let k = shared.lock();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            let target = 20;
            super::super::fs::dup3(&mut cx, fd, target, 0).unwrap();
            target
        };
        assert!(
            fast.native_syscall(
                &shared,
                &task,
                80,
                &[fd as u64, buf_addr, 0, 0, 0, 0],
                None,
                &mut out,
            )
            .is_none(),
            "dup3 must bump ro_reg_epoch and invalidate cached FastRoReg::Store snapshot"
        );
        {
            let k = shared.lock();
            fast.refresh(&shared, &task, &task.state.borrow());
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            assert!(
                fast.native_syscall(
                    &shared,
                    &task,
                    80,
                    &[dup_fd as u64, buf_addr, 0, 0, 0, 0],
                    None,
                    &mut out,
                )
                .is_some()
            );
            super::super::fs::close_range(&mut cx, dup_fd as u32, dup_fd as u32, 0).unwrap();
        }
        assert!(
            fast.native_syscall(
                &shared,
                &task,
                80,
                &[dup_fd as u64, buf_addr, 0, 0, 0, 0],
                None,
                &mut out,
            )
            .is_none(),
            "close_range must bump ro_reg_epoch for FastRoReg::Store"
        );
        {
            let _k = shared.lock();
            fast.refresh(&shared, &task, &task.state.borrow());
        }

        // 7. Unlinking /etc/demo.conf while `fd` stays open causes fast fstat to fall back
        // (never returning stale nlink == 1!) and path faccessat to never return stale Ok(0).
        {
            let k = shared.lock();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&shared, k, &task, &mut state);
            let dir = cx
                .vfs()
                .unwrap()
                .store()
                .lookup(ROOT, b"etc")
                .unwrap()
                .unwrap();
            cx.vfs().unwrap().store().unlink(dir, b"demo.conf").unwrap();
        }
        assert!(
            fast.native_syscall(
                &shared,
                &task,
                80,
                &[fd as u64, buf_addr, 0, 0, 0, 0],
                None,
                &mut out,
            )
            .is_none(),
            "unlinked open ROOT_MOUNT fd must fall back to BKL fstat"
        );
        let after_unlink = fast.native_syscall(
            &shared,
            &task,
            48,
            &[AT_FDCWD as i64 as u64, path_addr, 0, 0, 0, 0],
            Some(b"/etc/demo.conf"),
            &mut out,
        );
        assert_ne!(after_unlink, Some((Ok(0), NativeFastOut::None)));

        // 8. Epoch invalidation (e.g. chdir / chroot) forces clean fallback until refresh
        shared.fast_changed();
        assert!(
            fast.native_syscall(
                &shared,
                &task,
                48,
                &[AT_FDCWD as i64 as u64, path_addr, 0, 0, 0, 0],
                Some(b"/etc/demo.conf"),
                &mut out,
            )
            .is_none()
        );
    }

    #[test]
    fn overlay_stat_cache_invalidates_across_every_mutating_syscall() {
        let mut fx = OverlayNativeFixture::new("invalidation-all");

        let assert_warm = |fx: &mut OverlayNativeFixture| {
            let (r1, _, hit1) = fx.stat_path(b"/etc/demo.conf", 0);
            assert_eq!(r1, Ok(0));
            assert!(!hit1, "expected initial BKL miss before warming");
            let (r2, _, hit2) = fx.stat_path(b"/etc/demo.conf", 0);
            assert_eq!(r2, Ok(0));
            assert!(hit2, "expected OverlayStatCache hit after warming");
        };

        // 1. Positive + negative warming and cache hit verification
        assert_warm(&mut fx);
        let (r, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);
        let (r, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(hit, "pure-overlay ENOENT must hit cache");

        // 2. Non-mutating syscalls & non-overlay fds preserve cached entries
        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        let ro_fd = fx
            .sys(56, [AT_FDCWD as i64 as u64, p_demo, 0, 0, 0, 0])
            .unwrap() as i32;
        let _ = fx.sys(57, [ro_fd as u64, 0, 0, 0, 0, 0]).unwrap();
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit, "O_RDONLY openat + close must preserve cache");

        // Pipe write, memfd write, unpinned tmpfs write preserve cache
        let pipe_buf = fx.page + 0x500;
        fx.sys(59, [pipe_buf, 0, 0, 0, 0, 0]).unwrap();
        let pbytes = fx.read_bytes(pipe_buf, 8);
        let p_rd = i32::from_le_bytes(pbytes[..4].try_into().unwrap());
        let p_wr = i32::from_le_bytes(pbytes[4..8].try_into().unwrap());
        let payload = fx.put_bytes(0x600, b"xy");
        fx.sys(64, [p_wr as u64, payload, 2, 0, 0, 0]).unwrap();
        fx.sys(64, [fx.unpinned_tmpfs_fd as u64, payload, 2, 0, 0, 0])
            .unwrap();
        let m_name = fx.put_cstr(0x700, b"m");
        let memfd = fx.sys(279, [m_name, 0, 0, 0, 0, 0]).unwrap() as i32;
        fx.sys(64, [memfd as u64, payload, 2, 0, 0, 0]).unwrap();
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit,
            "pipe, unpinned tmpfs, and memfd writes must preserve OverlayStatCache"
        );
        fx.sys(57, [p_rd as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [p_wr as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [memfd as u64, 0, 0, 0, 0, 0]).unwrap();

        // Writing to a tmpfs pinned as an overlay lower layer MUST invalidate cache!
        fx.sys(64, [fx.pinned_tmpfs_fd as u64, payload, 2, 0, 0, 0])
            .unwrap();
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit, "write to pinned overlay-layer tmpfs must invalidate");

        // Writing to a /proc fd MUST invalidate cache!
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit);
        let proc_f = fx.put_cstr(0x000, b"/proc/self/comm");
        let pfd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    proc_f,
                    oflags::O_WRONLY as u64,
                    0,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;
        let comm = fx.put_bytes(0x600, b"testproc");
        let _ = fx.sys(64, [pfd as u64, comm, 8, 0, 0, 0]);
        fx.sys(57, [pfd as u64, 0, 0, 0, 0, 0]).unwrap();
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit, "write to /proc fd must invalidate OverlayStatCache");

        // 3. openat(O_CREAT) invalidates cached ENOENT
        let (r, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);
        let (r, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        let cfd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    p_cr,
                    (oflags::O_RDWR | oflags::O_CREAT) as u64,
                    0o644,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;
        let (r, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit, "openat(O_CREAT) must invalidate cached ENOENT");
        assert_eq!(stat_size(&st), 0);

        // 4. write & pwrite invalidate cached size
        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let data = fx.put_bytes(0x600, b"12345678");
        fx.sys(64, [cfd as u64, data, 8, 0, 0, 0]).unwrap();
        let (r, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_size(&st), 8);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        fx.sys(68, [cfd as u64, data, 4, 8, 0, 0]).unwrap();
        let (r, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_size(&st), 12);

        // 5. fallocate, ftruncate, truncate, openat(O_TRUNC)
        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        fx.sys(47, [cfd as u64, 0, 0, 64, 0, 0]).unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_size(&st), 64);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        fx.sys(46, [cfd as u64, 20, 0, 0, 0, 0]).unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_size(&st), 20);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        fx.sys(45, [p_cr, 10, 0, 0, 0, 0]).unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_size(&st), 10);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        let tfd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    p_cr,
                    (oflags::O_WRONLY | oflags::O_TRUNC) as u64,
                    0,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;
        fx.sys(57, [tfd as u64, 0, 0, 0, 0, 0]).unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_size(&st), 0);

        // 6. fchmod, fchmodat, fchmodat2, fchown, fchownat
        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        fx.sys(52, [cfd as u64, 0o600, 0, 0, 0, 0]).unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_mode(&st) & 0o777, 0o600);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        fx.sys(53, [AT_FDCWD as i64 as u64, p_cr, 0o640, 0, 0, 0])
            .unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_mode(&st) & 0o777, 0o640);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        fx.sys(452, [AT_FDCWD as i64 as u64, p_cr, 0o644, 0, 0, 0])
            .unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_mode(&st) & 0o777, 0o644);

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        fx.sys(55, [cfd as u64, 1000, 1001, 0, 0, 0]).unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!((stat_uid(&st), stat_gid(&st)), (1000, 1001));

        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        fx.sys(54, [AT_FDCWD as i64 as u64, p_cr, 0, 0, 0, 0])
            .unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!((stat_uid(&st), stat_gid(&st)), (0, 0));

        // 7. utimensat invalidates cached mtime
        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let mut ts = [0u8; 32];
        ts[0..8].copy_from_slice(&1_700_000_000i64.to_le_bytes());
        ts[16..24].copy_from_slice(&1_700_000_123i64.to_le_bytes());
        let ts_addr = fx.put_bytes(0x600, &ts);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        fx.sys(88, [AT_FDCWD as i64 as u64, p_cr, ts_addr, 0, 0, 0])
            .unwrap();
        let (_, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit);
        assert_eq!(stat_mtime_sec(&st), 1_700_000_123);

        // 8. setxattr invalidates cache
        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(hit);
        let p_cr = fx.put_cstr(0x000, b"/etc/created.txt");
        let xname = fx.put_cstr(0x200, b"user.test");
        let xval = fx.put_bytes(0x300, b"val");
        fx.sys(5, [p_cr, xname, xval, 3, 0, 0]).unwrap();
        let (_, _, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert!(!hit, "setxattr must invalidate OverlayStatCache");

        // 9. linkat invalidates both new path ENOENT and source st_nlink
        let (r, _, _) = fx.stat_path(b"/etc/created.link", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        let (_, _, hit) = fx.stat_path(b"/etc/created.link", 0);
        assert!(hit);
        let p_old = fx.put_cstr(0x000, b"/etc/created.txt");
        let p_new = fx.put_cstr(0x200, b"/etc/created.link");
        fx.sys(
            37,
            [
                AT_FDCWD as i64 as u64,
                p_old,
                AT_FDCWD as i64 as u64,
                p_new,
                0,
                0,
            ],
        )
        .unwrap();
        let (r, st, hit) = fx.stat_path(b"/etc/created.link", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_nlink(&st), 2);
        let (r, st, hit) = fx.stat_path(b"/etc/created.txt", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_nlink(&st), 2);

        // 10. renameat2 invalidates old (Ok -> ENOENT) and new (ENOENT -> Ok)
        let (r, _, _) = fx.stat_path(b"/etc/renamed.link", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        let (_, _, hit) = fx.stat_path(b"/etc/renamed.link", 0);
        assert!(hit);
        let p_old = fx.put_cstr(0x000, b"/etc/created.link");
        let p_new = fx.put_cstr(0x200, b"/etc/renamed.link");
        fx.sys(
            276,
            [
                AT_FDCWD as i64 as u64,
                p_old,
                AT_FDCWD as i64 as u64,
                p_new,
                0,
                0,
            ],
        )
        .unwrap();
        let (r, _, hit) = fx.stat_path(b"/etc/created.link", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);
        let (r, _, hit) = fx.stat_path(b"/etc/renamed.link", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit);

        // 11. unlinkat invalidates Ok -> ENOENT
        let (_, _, hit) = fx.stat_path(b"/etc/renamed.link", 0);
        assert!(hit);
        let p_rm = fx.put_cstr(0x000, b"/etc/renamed.link");
        fx.sys(35, [AT_FDCWD as i64 as u64, p_rm, 0, 0, 0, 0])
            .unwrap();
        let (r, _, hit) = fx.stat_path(b"/etc/renamed.link", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);

        // 12. symlinkat invalidates readlinkat ENOENT -> target
        let (r, _, _) = fx.readlink_path(b"/etc/new.sym", 64);
        assert_eq!(r, Err(Errno::ENOENT));
        let (_, _, hit) = fx.readlink_path(b"/etc/new.sym", 64);
        assert!(hit);
        let tgt = fx.put_cstr(0x000, b"/etc/demo.conf");
        let linkp = fx.put_cstr(0x200, b"/etc/new.sym");
        fx.sys(36, [tgt, AT_FDCWD as i64 as u64, linkp, 0, 0, 0])
            .unwrap();
        let (r, out, hit) = fx.readlink_path(b"/etc/new.sym", 64);
        assert_eq!(r, Ok(14));
        assert!(!hit);
        assert_eq!(out, b"/etc/demo.conf");
        let (r, out, hit) = fx.readlink_path(b"/etc/new.sym", 64);
        assert_eq!(r, Ok(14));
        assert!(hit);
        assert_eq!(out, b"/etc/demo.conf");

        // 13. mkdirat & rmdir (unlinkat AT_REMOVEDIR)
        let (r, _, _) = fx.stat_path(b"/etc/newdir", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        let (_, _, hit) = fx.stat_path(b"/etc/newdir", 0);
        assert!(hit);
        let dpath = fx.put_cstr(0x000, b"/etc/newdir");
        fx.sys(34, [AT_FDCWD as i64 as u64, dpath, 0o755, 0, 0, 0])
            .unwrap();
        let (r, _, hit) = fx.stat_path(b"/etc/newdir", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        let (_, _, hit) = fx.stat_path(b"/etc/newdir", 0);
        assert!(hit);
        let dpath = fx.put_cstr(0x000, b"/etc/newdir");
        fx.sys(
            35,
            [
                AT_FDCWD as i64 as u64,
                dpath,
                0x200, /* AT_REMOVEDIR */
                0,
                0,
                0,
            ],
        )
        .unwrap();
        let (r, _, hit) = fx.stat_path(b"/etc/newdir", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);

        // 14. mount & umount2 invalidate cache immediately
        let (r, _, _) = fx.stat_path(b"/mnt_target/probe", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        let (_, _, hit) = fx.stat_path(b"/mnt_target/probe", 0);
        assert!(hit);
        let ms = fx.put_cstr(0x000, b"tmpfs");
        let mt = fx.put_cstr(0x100, b"/mnt_target");
        let mf = fx.put_cstr(0x200, b"tmpfs");
        fx.sys(40, [ms, mt, mf, 0, 0, 0]).unwrap();
        let (_, _, hit) = fx.stat_path(b"/mnt_target/probe", 0);
        assert!(!hit, "mount must invalidate OverlayStatCache");
        let mt = fx.put_cstr(0x100, b"/mnt_target");
        fx.sys(39, [mt, 0, 0, 0, 0, 0]).unwrap();
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit, "umount2 must invalidate OverlayStatCache");

        // 15. chdir & fchdir update cwd_ovl cleanly
        let (r, _, _) = fx.stat_path(b"etc/demo.conf", 0);
        assert_eq!(r, Ok(0));
        let (_, _, hit) = fx.stat_path(b"etc/demo.conf", 0);
        assert!(hit);
        let p_sub = fx.put_cstr(0x000, b"/sub");
        fx.sys(49, [p_sub, 0, 0, 0, 0, 0]).unwrap();
        let (r, _, hit) = fx.stat_path(b"etc/demo.conf", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);
        let (r, _, _) = fx.stat_path(b"child.txt", 0);
        assert_eq!(r, Ok(0));
        let (r, _, hit) = fx.stat_path(b"child.txt", 0);
        assert_eq!(r, Ok(0));
        assert!(hit);
        let p_root = fx.put_cstr(0x000, b"/");
        let root_fd = fx
            .sys(56, [AT_FDCWD as i64 as u64, p_root, 0, 0, 0, 0])
            .unwrap() as i32;
        fx.sys(50, [root_fd as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [root_fd as u64, 0, 0, 0, 0, 0]).unwrap();

        // 16. madvise(MADV_REMOVE), mmap(MAP_SHARED|PROT_WRITE), mprotect(PROT_WRITE), bind(AF_UNIX)
        let zero = [0u64; 6];
        assert!(!is_non_fs_mutating_syscall(200, &zero)); // bind
        assert!(!is_non_fs_mutating_syscall(93, &zero)); // exit
        assert!(!is_non_fs_mutating_syscall(94, &zero)); // exit_group
        assert!(!is_non_fs_mutating_syscall(167, &zero)); // prctl
        assert!(!is_non_fs_mutating_syscall(
            233,
            &[0, 4096, 9 /* MADV_REMOVE */, 0, 0, 0]
        ));
        assert!(is_non_fs_mutating_syscall(
            233,
            &[0, 4096, 4 /* MADV_DONTNEED */, 0, 0, 0]
        ));
        assert!(!is_non_fs_mutating_syscall(
            222,
            &[
                0,
                4096,
                libc::PROT_WRITE as u64,
                libc::MAP_SHARED as u64,
                3,
                0
            ]
        ));
        assert!(!is_non_fs_mutating_syscall(
            222,
            &[
                0,
                4096,
                libc::PROT_READ as u64,
                (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                3,
                0
            ]
        ));
        assert!(!is_non_fs_mutating_syscall(
            216,
            &[0, 4096, 4096, 2 /* MREMAP_FIXED */, 0x20000, 0]
        ));
        assert!(!is_non_fs_mutating_syscall(
            226,
            &[
                0,
                4096,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                0,
                0,
                0
            ]
        ));
        assert!(is_non_fs_mutating_syscall(
            226,
            &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0, 0, 0]
        ));

        // 17. Read that advances atime on an overlay mount invalidates cached stat/fstat
        // Set atime strictly older than mtime so relatime triggers an atime update on read.
        let mut old_ts = [0u8; 32];
        old_ts[0..8].copy_from_slice(&1_600_000_000i64.to_le_bytes());
        old_ts[16..24].copy_from_slice(&1_700_000_000i64.to_le_bytes());
        let old_ts_addr = fx.put_bytes(0x600, &old_ts);
        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        fx.sys(88, [AT_FDCWD as i64 as u64, p_demo, old_ts_addr, 0, 0, 0])
            .unwrap();
        let (_, st_before, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit);
        assert_eq!(
            i64::from_le_bytes(st_before[72..80].try_into().unwrap()),
            1_600_000_000
        );
        let rfd = fx
            .sys(56, [AT_FDCWD as i64 as u64, p_demo, 0, 0, 0, 0])
            .unwrap() as i32;
        let rbuf = fx.page + 0x800;
        let n = fx.sys(63, [rfd as u64, rbuf, 5, 0, 0, 0]).unwrap();
        assert_eq!(n, 5);
        fx.sys(57, [rfd as u64, 0, 0, 0, 0, 0]).unwrap();
        let (_, st_after, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit,
            "read() that updates atime must invalidate OverlayStatCache"
        );
        assert_ne!(st_before[72..80], st_after[72..80]);

        // 18. chroot invalidates fast_epoch and ovl_stat, serving new root
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit);
        let p_sub = fx.put_cstr(0x000, b"/sub");
        fx.sys(51, [p_sub, 0, 0, 0, 0, 0]).unwrap();
        let (r, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r, Err(Errno::ENOENT));
        assert!(!hit);
        let (r, _, _) = fx.stat_path(b"/child.txt", 0);
        assert_eq!(r, Ok(0));
        let (r, _, hit) = fx.stat_path(b"/child.txt", 0);
        assert_eq!(r, Ok(0));
        assert!(hit);

        fx.sys(57, [cfd as u64, 0, 0, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_stat_cache_isolates_credentials_capabilities_and_access_modes() {
        use crate::cred::{cap, secbit};

        let mut fx = OverlayNativeFixture::new("cred-boundaries");

        // 1. Root with CAP_DAC_OVERRIDE can R_OK /etc/secret.conf (0o600) and /etc/nodac.conf (0o000)
        //    and stat /etc/locked/inside (parent 0o000).
        let (r, _) = fx.access_path(48, b"/etc/secret.conf", 4, 0);
        assert_eq!(r, Ok(0));
        let (r, hit) = fx.access_path(48, b"/etc/secret.conf", 4, 0);
        assert_eq!(r, Ok(0));
        assert!(hit);
        let (r, _) = fx.access_path(48, b"/etc/nodac.conf", 4, 0);
        assert_eq!(r, Ok(0));
        let (r, _, _) = fx.stat_path(b"/etc/locked/inside", 0);
        assert_eq!(r, Ok(0));
        let (r, _, hit) = fx.stat_path(b"/etc/locked/inside", 0);
        assert_eq!(r, Ok(0));
        assert!(hit);

        // 2. Dropping CAP_DAC_OVERRIDE & CAP_DAC_READ_SEARCH via capset must NOT hit cached Ok(0)
        let hdr = fx.put_bytes(0x400, &[0x22, 0x05, 0x08, 0x20, 0, 0, 0, 0]); // CAPABILITY_VERSION_3
        let zero_caps = [0u8; 24];
        let data = fx.put_bytes(0x420, &zero_caps);
        fx.sys(91, [hdr, data, 0, 0, 0, 0]).unwrap();
        let (r, hit) = fx.access_path(48, b"/etc/nodac.conf", 4, 0);
        assert_eq!(r, Err(Errno::EACCES));
        assert!(!hit, "dropping CAP_DAC_OVERRIDE must not hit cached Ok(0)");
        let (r, _, hit) = fx.stat_path(b"/etc/locked/inside", 0);
        assert_eq!(r, Err(Errno::EACCES));
        assert!(
            !hit,
            "dropping CAP_DAC_READ_SEARCH must not hit cached Ok(0)"
        );

        // 3. Direct credential boundary: ruid=0, euid=1000, fsuid=1000, cap_effective=0 with
        //    cap_permitted = CAP_DAC_OVERRIDE vs cap_permitted = 0 (for_access() boundary!).
        let set_cred = |fx: &mut OverlayNativeFixture,
                        mut edit: Box<dyn FnMut(&mut crate::cred::Cred)>| {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&fx.shared, k, &task, &mut state);
            let mut c = cx.cred();
            edit(&mut c);
            cx.set_cred(c);
            fx.fast.refresh(&fx.shared, cx.task, cx.t);
        };
        set_cred(
            &mut fx,
            Box::new(|c| {
                c.ruid = 0;
                c.euid = 1000;
                c.suid = 0;
                c.fsuid = 1000;
                c.rgid = 1000;
                c.egid = 1000;
                c.sgid = 1000;
                c.fsgid = 1000;
                c.cap_effective = 0;
                c.cap_permitted = 1u64 << cap::DAC_OVERRIDE;
                c.securebits = 0;
            }),
        );
        // Real-ID faccessat uses for_access(), which grants cap_permitted when ruid==0!
        let (r, _) = fx.access_path(48, b"/etc/nodac.conf", 4, 0);
        assert_eq!(r, Ok(0));
        let (r, hit) = fx.access_path(48, b"/etc/nodac.conf", 4, 0);
        assert_eq!(r, Ok(0));
        assert!(hit);
        // AT_EACCESS uses effective creds (fsuid=1000, cap_effective=0) -> EACCES!
        let (r, hit) = fx.access_path(439, b"/etc/nodac.conf", 4, AT_EACCESS);
        assert_eq!(r, Err(Errno::EACCES));
        assert!(!hit);
        // Now construct an OvlStatKey differing ONLY in access_caps (simulating cap_permitted=0
        // or SECBIT_NO_SETUID_FIXUP) and prove the cache does NOT collide even without epoch bump!
        let key_with_perm = fx
            .fast
            .ovl_cache_key(
                48,
                &[AT_FDCWD as i64 as u64, 0, 4, 0, 0, 0],
                Some(b"/etc/nodac.conf"),
            )
            .unwrap();
        let host_writers = fx
            .shared
            .lock()
            .vfs
            .as_ref()
            .unwrap()
            .store()
            .host_writer_state()
            .clone();
        assert!(
            fx.shared
                .ovl_stat()
                .get(&host_writers, &key_with_perm)
                .is_some()
        );
        let key_without_perm = OvlStatKey {
            access_caps: 0,
            ..key_with_perm.clone()
        };
        assert!(
            fx.shared
                .ovl_stat()
                .get(&host_writers, &key_without_perm)
                .is_none(),
            "access_caps must isolate for_access() cap_permitted / NO_SETUID_FIXUP"
        );
        set_cred(
            &mut fx,
            Box::new(|c| {
                c.securebits = secbit::NO_SETUID_FIXUP;
            }),
        );
        let (r, hit) = fx.access_path(48, b"/etc/nodac.conf", 4, 0);
        assert_eq!(r, Err(Errno::EACCES));
        assert!(
            !hit,
            "SECBIT_NO_SETUID_FIXUP must drop for_access() root caps"
        );

        // 4. Real-ID faccessat vs AT_EACCESS faccessat2 with ruid=1000, euid=0, fsuid=0 on 0o600
        //    file: BOTH cached simultaneously under distinct keys without cross-contamination!
        set_cred(
            &mut fx,
            Box::new(|c| {
                c.ruid = 1000;
                c.euid = 0;
                c.suid = 0;
                c.fsuid = 0;
                c.rgid = 1000;
                c.egid = 0;
                c.sgid = 0;
                c.fsgid = 0;
                c.cap_effective = 0;
                c.cap_permitted = 0;
                c.securebits = 0;
            }),
        );
        let (r_real, _) = fx.access_path(48, b"/etc/secret.conf", 4, 0);
        assert_eq!(r_real, Err(Errno::EACCES));
        let (r_eff, _) = fx.access_path(439, b"/etc/secret.conf", 4, AT_EACCESS);
        assert_eq!(r_eff, Ok(0));
        let (r_real2, hit_real) = fx.access_path(48, b"/etc/secret.conf", 4, 0);
        let (r_eff2, hit_eff) = fx.access_path(439, b"/etc/secret.conf", 4, AT_EACCESS);
        assert_eq!(r_real2, Err(Errno::EACCES));
        assert_eq!(r_eff2, Ok(0));
        assert!(hit_real && hit_eff);

        // 5. fsuid / fsgid switch isolates stat/access
        fx.sys(151, [1000, 0, 0, 0, 0, 0]).unwrap(); // setfsuid(1000)
        let (r_eff3, hit3) = fx.access_path(439, b"/etc/secret.conf", 4, AT_EACCESS);
        assert_eq!(r_eff3, Err(Errno::EACCES));
        assert!(!hit3, "setfsuid change must not hit old fsuid=0 entry");

        // 6. Supplementary groups (`setgroups`): group 42 grants R_OK on /etc/group_ro.conf (0o040)
        set_cred(
            &mut fx,
            Box::new(|c| {
                c.ruid = 1000;
                c.euid = 1000;
                c.suid = 1000;
                c.fsuid = 1000;
                c.rgid = 1000;
                c.egid = 1000;
                c.sgid = 1000;
                c.fsgid = 1000;
                c.cap_effective = 1u64 << cap::SETGID;
                c.cap_permitted = 1u64 << cap::SETGID;
                c.groups = Rc::from(vec![42u32]);
            }),
        );
        let (r, _) = fx.access_path(439, b"/etc/group_ro.conf", 4, AT_EACCESS);
        assert_eq!(r, Ok(0));
        let (r, hit) = fx.access_path(439, b"/etc/group_ro.conf", 4, AT_EACCESS);
        assert_eq!(r, Ok(0));
        assert!(hit);
        // Verify key-level isolation on supplementary groups even without epoch bump
        let key_g42 = fx
            .fast
            .ovl_cache_key(
                439,
                &[AT_FDCWD as i64 as u64, 0, 4, AT_EACCESS as u64, 0, 0],
                Some(b"/etc/group_ro.conf"),
            )
            .unwrap();
        let key_g99 = OvlStatKey {
            groups: Arc::from([99u32]),
            ..key_g42
        };
        assert!(fx.shared.ovl_stat().get(&host_writers, &key_g99).is_none());
        // Drop supplementary groups via real setgroups(0, NULL)
        fx.sys(159, [0, 0, 0, 0, 0, 0]).unwrap();
        let (r, hit) = fx.access_path(439, b"/etc/group_ro.conf", 4, AT_EACCESS);
        assert_eq!(r, Err(Errno::EACCES));
        assert!(!hit, "setgroups([]) must revoke group-42 read access");

        // 7. AT_SYMLINK_NOFOLLOW vs follow, AT_EMPTY_PATH, and non-AT_FDCWD dirfd
        let (r_f, st_f, _) = fx.stat_path(b"/etc/filelink", 0);
        let (r_nf, st_nf, _) = fx.stat_path(b"/etc/filelink", AT_SYMLINK_NOFOLLOW);
        assert_eq!((r_f, r_nf), (Ok(0), Ok(0)));
        assert_eq!(stat_mode(&st_f) & 0o170000, 0o100000); // S_IFREG
        assert_eq!(stat_mode(&st_nf) & 0o170000, 0o120000); // S_IFLNK
        let (_, st_f2, hit_f) = fx.stat_path(b"/etc/filelink", 0);
        let (_, st_nf2, hit_nf) = fx.stat_path(b"/etc/filelink", AT_SYMLINK_NOFOLLOW);
        assert!(hit_f && hit_nf);
        assert_eq!(st_f, st_f2);
        assert_eq!(st_nf, st_nf2);

        // AT_EMPTY_PATH with open dirfd must never hit path cache
        let p_etc = fx.put_cstr(0x000, b"/etc");
        let etc_fd = fx
            .sys(56, [AT_FDCWD as i64 as u64, p_etc, 0, 0, 0, 0])
            .unwrap() as i32;
        let empty = fx.put_cstr(0x100, b"");
        let buf = fx.page + 0x1000;
        let (r, _, hit) = fx.native_stat_call(
            79,
            [
                etc_fd as u64,
                empty,
                buf,
                0x1000, /* AT_EMPTY_PATH */
                0,
                0,
            ],
            Some(b""),
        );
        assert_eq!(r, Ok(0));
        assert!(!hit);
        let (r, _, hit) = fx.native_stat_call(
            79,
            [
                etc_fd as u64,
                empty,
                buf,
                0x1000, /* AT_EMPTY_PATH */
                0,
                0,
            ],
            Some(b""),
        );
        assert_eq!(r, Ok(0));
        assert!(!hit, "AT_EMPTY_PATH must never be cached in path cache");

        // Relative path against non-AT_FDCWD dirfd must not hit AT_FDCWD cache
        let rel = fx.put_cstr(0x100, b"demo.conf");
        let (r, _, hit1) =
            fx.native_stat_call(79, [etc_fd as u64, rel, buf, 0, 0, 0], Some(b"demo.conf"));
        let (r2, _, hit2) =
            fx.native_stat_call(79, [etc_fd as u64, rel, buf, 0, 0, 0], Some(b"demo.conf"));
        assert_eq!((r, r2), (Ok(0), Ok(0)));
        assert!(!hit1 && !hit2, "non-AT_FDCWD relative paths must fall back");
        fx.sys(57, [etc_fd as u64, 0, 0, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_stat_cache_enforces_path_mount_symlink_and_host_writer_boundaries() {
        let mut fx = OverlayNativeFixture::new("path-mount-boundaries");

        // 1. Volatile & unnormalized paths are never cached
        for p in [
            &b"/proc/self/stat"[..],
            b"/tmp/0",
            b"/etc/../etc/demo.conf",
            b"/etc/./demo.conf",
            b"//etc/demo.conf",
        ] {
            let _ = fx.stat_path(p, 0);
            let (_, _, hit) = fx.stat_path(p, 0);
            assert!(
                !hit,
                "volatile/unnormalized path {} must never hit OverlayStatCache",
                String::from_utf8_lossy(p)
            );
        }

        // 2. Trailing slash semantics: /etc/demo.conf (Ok) vs /etc/demo.conf/ (ENOTDIR), and
        //    symlink-to-dir /etc/dirlink (S_IFLNK) vs /etc/dirlink/ (S_IFDIR) with NOFOLLOW.
        let (r1, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (r2, _, _) = fx.stat_path(b"/etc/demo.conf/", 0);
        assert_eq!(r1, Ok(0));
        assert_eq!(r2, Err(Errno::ENOTDIR));
        let (r1b, _, h1) = fx.stat_path(b"/etc/demo.conf", 0);
        let (r2b, _, h2) = fx.stat_path(b"/etc/demo.conf/", 0);
        assert_eq!((r1b, r2b), (Ok(0), Err(Errno::ENOTDIR)));
        assert!(h1 && h2);

        let (rl1, st1, _) = fx.stat_path(b"/etc/dirlink", AT_SYMLINK_NOFOLLOW);
        let (rl2, st2, _) = fx.stat_path(b"/etc/dirlink/", AT_SYMLINK_NOFOLLOW);
        assert_eq!((rl1, rl2), (Ok(0), Ok(0)));
        assert_eq!(stat_mode(&st1) & 0o170000, 0o120000); // S_IFLNK
        assert_eq!(stat_mode(&st2) & 0o170000, 0o040000); // S_IFDIR
        let (_, st1b, h1) = fx.stat_path(b"/etc/dirlink", AT_SYMLINK_NOFOLLOW);
        let (_, st2b, h2) = fx.stat_path(b"/etc/dirlink/", AT_SYMLINK_NOFOLLOW);
        assert!(h1 && h2);
        assert_eq!(st1, st1b);
        assert_eq!(st2, st2b);

        // 3. Non-standard mount points (/custom_proc, /custom_tmpfs, /custom_bind):
        //    neither positive NOR negative (ENOENT) entries may enter OverlayStatCache!
        for p in [
            &b"/custom_proc/self"[..],
            b"/custom_proc/999999/status",
            b"/custom_tmpfs/does-not-exist",
            b"/custom_bind/child.txt",
            b"/custom_bind/missing.txt",
        ] {
            let _ = fx.stat_path(p, 0);
            let (_, _, hit) = fx.stat_path(p, 0);
            assert!(
                !hit,
                "non-root-overlay mount path {} must never enter OverlayStatCache",
                String::from_utf8_lossy(p)
            );
        }

        // 4. Cross-mount symlink starting AND ending on Node::Overlay(root_mnt, _) via
        //    /custom_proc/self/cwd MUST NOT enter OverlayStatCache!
        let (r1, _, hit1) = fx.stat_path(b"/etc/escape_proc", 0);
        let (r2, _, hit2) = fx.stat_path(b"/etc/escape_proc", 0);
        assert_eq!((r1, r2), (Ok(0), Ok(0)));
        assert!(
            !hit1 && !hit2,
            "symlink traversing procfs back to overlay must never be cached"
        );

        // 5. Invalid user pointers (EFAULT):
        //    (a) Cache miss with invalid output buffer -> BKL returns EFAULT and never caches it.
        let p_sec = fx.put_cstr(0x000, b"/etc/secret.conf");
        let (r, _, hit) = fx.native_stat_call(
            79,
            [
                AT_FDCWD as i64 as u64,
                p_sec,
                0x10, /* unmapped */
                0,
                0,
                0,
            ],
            Some(b"/etc/secret.conf"),
        );
        assert_eq!(r, Err(Errno::EFAULT));
        assert!(!hit);
        // Valid buffer still works and was not poisoned by EFAULT.
        let (r, _, hit) = fx.stat_path(b"/etc/secret.conf", 0);
        assert_eq!(r, Ok(0));
        assert!(!hit, "EFAULT must never be cached in OverlayStatCache");

        //    (b) Faulting path pointer (`guest.c` sets inline_path = None) -> falls back to BKL
        //        and returns EFAULT cleanly.
        let buf = fx.page + 0x1000;
        let (r, _, hit) = fx.native_stat_call(
            79,
            [
                AT_FDCWD as i64 as u64,
                0x10, /* unmapped */
                buf,
                0,
                0,
                0,
            ],
            None,
        );
        assert_eq!(r, Err(Errno::EFAULT));
        assert!(!hit);

        //    (c) Cache hit with invalid output buffer returns Inline { va: 0x10, len: 128 } so
        //        `guest.c` rejects `!in_guest_va(0x10, 128)` / `safe_copy_to_guest` with -EFAULT.
        {
            let task = fx.shared.lock().tasks[&fx.pid].clone();
            let mut out = [0u8; 512];
            let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
            let res = fx.fast.native_syscall(
                &fx.shared,
                &task,
                79,
                &[AT_FDCWD as i64 as u64, p_demo, 0x10, 0, 0, 0],
                Some(b"/etc/demo.conf"),
                &mut out,
            );
            assert_eq!(
                res,
                Some((Ok(0), NativeFastOut::Inline { va: 0x10, len: 128 }))
            );
        }

        // 6. Host writer guard via a separate short-lived Store handle (`Store::open_short`, as
        //    used by `vfs::browse` / Android Files app):
        //    - While open, OverlayStatCache is bypassed via the shared per-store `HostWriterState`.
        //    - On `host_closed`, the packed epoch/active word updates atomically so even without
        //      `machine::store_changed` (or when `changes` is empty), cached entries are
        //      invalidated immediately and the new file size is observed on the very next stat!
        struct HostWriterGuard(std::path::PathBuf);
        impl Drop for HostWriterGuard {
            fn drop(&mut self) {
                if let Ok(s) = crate::vfs::store::Store::open_short(&self.0) {
                    s.host_closed(b"/lower/etc/demo.conf");
                }
            }
        }
        let (_, st_pre_host, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit);
        assert_eq!(stat_size(&st_pre_host), 5);
        {
            let k = fx.shared.lock();
            k.vfs.as_ref().unwrap().store().commit().unwrap();
        }
        let host_guard = {
            let browse_store = crate::vfs::store::Store::open_short(&fx._dir.0).unwrap();
            let lower = browse_store
                .lookup(crate::vfs::store::ROOT, b"lower")
                .unwrap()
                .unwrap();
            let etc = browse_store.lookup(lower, b"etc").unwrap().unwrap();
            let ino = browse_store.lookup(etc, b"demo.conf").unwrap().unwrap();
            browse_store
                .host_opened(ino, b"/lower/etc/demo.conf")
                .unwrap();
            // Simulate the Android Files app appending directly to the backing host object.
            let mut host_f = browse_store.open_object(ino, true).unwrap();
            std::io::Seek::seek(&mut host_f, std::io::SeekFrom::End(0)).unwrap();
            std::io::Write::write_all(&mut host_f, b"-host-modified").unwrap();
            HostWriterGuard(fx._dir.0.clone())
        };
        let (r, st_during, hit_during_host_write) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r, Ok(0));
        assert!(
            !hit_during_host_write,
            "OverlayStatCache must bypass while a host writer is open"
        );
        assert_eq!(stat_size(&st_during), 19);
        drop(host_guard);
        // Immediately after `host_closed` (WITHOUT calling `machine::store_changed`), pre-open
        // cache entries MUST miss and never serve stale size == 5!
        let (r, st_after_close, hit_after_close) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r, Ok(0));
        assert!(
            !hit_after_close,
            "host_closed must invalidate pre-write OverlayStatCache entries via HOST_WRITERS_EPOCH"
        );
        assert_eq!(stat_size(&st_after_close), 19);
        let (r, st_reheated, hit_reheated) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r, Ok(0));
        assert!(hit_reheated, "cache re-warms cleanly after post-close miss");
        assert_eq!(stat_size(&st_reheated), 19);
    }

    #[test]
    fn overlay_stat_cache_bypasses_during_writable_shared_maps_and_resumes_on_unmap() {
        let mut fx = OverlayNativeFixture::new("writable-shared-map");

        // Warm cache on /etc/demo.conf
        let (r, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r, Ok(0));
        let (_, _, hit) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit);

        // 1. Non-native (DBT) Fast::new must not allocate OvlPaths
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            task.native_exec.set(false);
            let dbt_fast = Fast::new(&fx.shared, &task, &task.state.borrow());
            assert!(dbt_fast.ovl.is_none());
            task.native_exec.set(true);
        }

        // 2. Unpinned tmpfs MAP_SHARED | PROT_WRITE does NOT disable OverlayStatCache, whereas
        //    MAP_SHARED on an O_RDWR overlay file (even mapped PROT_READ, since mprotect can add
        //    PROT_WRITE!) DOES keep OverlayStatCache bypassed until munmap.
        //    Run mmap/munmap with native_exec=false (simulating a DBT sibling process sharing the
        //    same kernel/overlay) while querying OverlayStatCache from native_exec=true!
        let set_native_exec = |fx: &OverlayNativeFixture, on: bool| {
            let k = fx.shared.lock();
            k.tasks[&fx.pid].native_exec.set(on);
        };
        set_native_exec(&fx, false);
        let unpinned_map = fx
            .sys(
                222,
                [
                    0,
                    PAGE_SIZE,
                    (prot::READ | prot::WRITE) as u64,
                    MAP_SHARED as u64,
                    fx.unpinned_tmpfs_fd as u64,
                    0,
                ],
            )
            .unwrap();
        set_native_exec(&fx, true);
        fx.shared.fast_changed();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            fx.fast.refresh(&fx.shared, &task, &task.state.borrow());
        }
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_with_unpinned) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit_with_unpinned,
            "unpinned tmpfs MAP_SHARED must not disable OverlayStatCache"
        );
        set_native_exec(&fx, false);
        fx.sys(215, [unpinned_map, PAGE_SIZE, 0, 0, 0, 0]).unwrap();

        // Map overlay file O_RDWR with MAP_SHARED | PROT_READ (may_write == true!).
        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        let rw_fd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    p_demo,
                    oflags::O_RDWR as u64,
                    0,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;
        let ovl_map = fx
            .sys(
                222,
                [
                    0,
                    PAGE_SIZE,
                    prot::READ as u64,
                    MAP_SHARED as u64,
                    rw_fd as u64,
                    0,
                ],
            )
            .unwrap();
        set_native_exec(&fx, true);
        fx.shared.fast_changed();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            fx.fast.refresh(&fx.shared, &task, &task.state.borrow());
        }
        // While mapped, OverlayStatCache must bypass (neither read nor populate).
        let (r1, _, hit1) = fx.stat_path(b"/etc/demo.conf", 0);
        let (r2, _, hit2) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!((r1, r2), (Ok(0), Ok(0)));
        assert!(
            !hit1 && !hit2,
            "writable MAP_SHARED overlay mapping must keep OverlayStatCache bypassed"
        );
        // Upgrade via mprotect(PROT_WRITE) and unmap via munmap.
        set_native_exec(&fx, false);
        fx.sys(
            226,
            [
                ovl_map,
                PAGE_SIZE,
                (prot::READ | prot::WRITE) as u64,
                0,
                0,
                0,
            ],
        )
        .unwrap();
        // remap_file_pages (234) on a writable MAP_SHARED overlay VMA must preserve
        // Vma::ovl_writable so OverlayStatCache stays bypassed until final munmap!
        fx.sys(234, [ovl_map, PAGE_SIZE, 0, 0, 0, 0]).unwrap();
        set_native_exec(&fx, true);
        let (_, _, hit_after_rfp_1) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_after_rfp_2) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit_after_rfp_1 && !hit_after_rfp_2,
            "remap_file_pages must preserve Vma::ovl_writable on writable MAP_SHARED overlay VMA"
        );
        set_native_exec(&fx, false);
        fx.sys(215, [ovl_map, PAGE_SIZE, 0, 0, 0, 0]).unwrap();
        set_native_exec(&fx, true);
        fx.shared.fast_changed();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            fx.fast.refresh(&fx.shared, &task, &task.state.borrow());
        }
        // After munmap releases the OvlWritableMapHold, caching resumes cleanly.
        let (_, _, hit_first) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit_first);
        let (_, _, hit_second) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit_second,
            "cache must resume after writable MAP_SHARED unmap"
        );

        // 3. Native hold_id lifecycle (`native_alloc_ovl_hold` / `munmap_native` release) and
        //    `native_maps` + `native_maps_overlap` tracking (decoupled from VA reuse!).
        let hold_id = {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let state = task.state.borrow();
            let hold = Arc::new(OvlWritableMapHold::new(fx.shared.ovl_stat_arc()));
            let mut mm = state.mm.borrow_mut();
            mm.native_record_map_seq(
                0x2000_0000,
                PAGE_SIZE * 2,
                0,
                Some(b"/etc/demo.conf".to_vec()),
                1,
                None,
                1,
            );
            let hid = mm.native_alloc_ovl_hold(hold);
            assert!(mm.native_maps_overlap(0x2000_0000, 0x2000_0000 + PAGE_SIZE));
            hid
        };
        let (_, _, hit_n1) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_n2) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit_n1 && !hit_n2);
        // Partial munmap(215) without releasing hold_id leaves second page mapped -> hold active!
        fx.sys(215, [0x2000_0000, PAGE_SIZE, 2, 0, 0, 0]).unwrap();
        let (_, _, hit_partial) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit_partial,
            "partial native munmap must keep OvlWritableMapHold active for remaining page"
        );
        // Final munmap(215) + RPC_RELEASE_HOLD releases the hold -> caching resumes cleanly!
        fx.sys(215, [0x2000_0000 + PAGE_SIZE, PAGE_SIZE, 3, 0, 0, 0])
            .unwrap();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let state = task.state.borrow();
            state.mm.borrow_mut().native_release_ovl_hold(hold_id);
        }
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let state = task.state.borrow();
            assert!(
                !state
                    .mm
                    .borrow()
                    .native_maps_overlap(0x2000_0000, 0x2000_0000 + PAGE_SIZE * 2)
            );
        }
        let (_, _, hit_after_unmap) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit_after_unmap);
        let (_, _, hit_rewarm) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit_rewarm);

        // 4. End-to-end bind(AF_UNIX) on overlay invalidates OverlayStatCache
        let sfd = fx
            .sys(198, [1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, 0, 0, 0])
            .unwrap() as i32;
        let mut sa = [0u8; 110];
        sa[0..2].copy_from_slice(&1u16.to_le_bytes()); // AF_UNIX
        let sock_path = b"/etc/test.sock";
        sa[2..2 + sock_path.len()].copy_from_slice(sock_path);
        let sa_addr = fx.put_bytes(0x500, &sa);
        fx.sys(
            200,
            [
                sfd as u64,
                sa_addr,
                (2 + sock_path.len() + 1) as u64,
                0,
                0,
                0,
            ],
        )
        .unwrap();
        let (_, _, hit_after_bind) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit_after_bind,
            "AF_UNIX bind must invalidate OverlayStatCache"
        );
        let (r_sock, _, _) = fx.stat_path(b"/etc/test.sock", 0);
        assert_eq!(r_sock, Ok(0));

        // 5. End-to-end madvise(MADV_REMOVE) on a DBT shared mapping succeeds (Ok(0)) and
        //    invalidates OverlayStatCache via syscall::dispatch (never skipped by
        //    is_non_fs_mutating_syscall).
        set_native_exec(&fx, false);
        let madv_map = fx
            .sys(
                222,
                [
                    0,
                    PAGE_SIZE,
                    (prot::READ | prot::WRITE) as u64,
                    MAP_SHARED as u64,
                    fx.unpinned_tmpfs_fd as u64,
                    0,
                ],
            )
            .unwrap();
        set_native_exec(&fx, true);
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_warm_madv) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit_warm_madv);
        set_native_exec(&fx, false);
        assert_eq!(
            fx.sys(233, [madv_map, PAGE_SIZE, 9 /* MADV_REMOVE */, 0, 0, 0]),
            Ok(0)
        );
        fx.sys(215, [madv_map, PAGE_SIZE, 0, 0, 0, 0]).unwrap();
        set_native_exec(&fx, true);
        let (_, _, hit_after_madv) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit_after_madv,
            "madvise(MADV_REMOVE) must invalidate OverlayStatCache"
        );

        fx.sys(57, [sfd as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [rw_fd as u64, 0, 0, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_statx_readlink_userns_and_ro_reg_dup_boundaries() {
        let mut fx = OverlayNativeFixture::new("statx-readlink-userns");

        // 1. Overlay statx (nr=291): warm hit, distinct masks, STATX_MNT_ID_UNIQUE &
        //    AT_STATX_FORCE_SYNC fallbacks, and AT_EMPTY_PATH fallback.
        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        let buf = fx.page + 0x1000;
        let (r1, sx1, h1) = fx.native_stat_call(
            291,
            [AT_FDCWD as i64 as u64, p_demo, 0, 0x7ff, buf, 0],
            Some(b"/etc/demo.conf"),
        );
        assert_eq!(r1, Ok(0));
        assert!(!h1);
        assert_eq!(sx1.len(), 256);
        let (r2, sx2, h2) = fx.native_stat_call(
            291,
            [AT_FDCWD as i64 as u64, p_demo, 0, 0x7ff, buf, 0],
            Some(b"/etc/demo.conf"),
        );
        assert_eq!(r2, Ok(0));
        assert!(h2, "overlay statx must hit OverlayStatCache");
        assert_eq!(sx1, sx2);
        // STATX_MNT_ID_UNIQUE and AT_STATX_FORCE_SYNC always fall back
        for (flags, mask) in [(0u32, STATX_MNT_ID_UNIQUE), (AT_STATX_FORCE_SYNC, 0x7ff)] {
            let (r, _, h) = fx.native_stat_call(
                291,
                [
                    AT_FDCWD as i64 as u64,
                    p_demo,
                    flags as u64,
                    mask as u64,
                    buf,
                    0,
                ],
                Some(b"/etc/demo.conf"),
            );
            assert_eq!(r, Ok(0));
            assert!(!h, "flags={flags:#x} mask={mask:#x} must fall back");
        }

        // 2. Overlay readlinkat edge cases: long target (>= 512 bytes) never cached,
        //    size == 0 / negative size returns EINVAL without caching, truncation on hit works.
        let long_target = vec![b'a'; 520];
        let tgt_addr = fx.put_cstr(0x200, &long_target);
        let sym_addr = fx.put_cstr(0x000, b"/etc/long.sym");
        fx.sys(36, [tgt_addr, AT_FDCWD as i64 as u64, sym_addr, 0, 0, 0])
            .unwrap();
        let (rl1, out1, hl1) = fx.readlink_path(b"/etc/long.sym", 600);
        let (rl2, out2, hl2) = fx.readlink_path(b"/etc/long.sym", 600);
        assert_eq!((rl1, rl2), (Ok(520), Ok(520)));
        assert!(!hl1 && !hl2, "symlink target >= 512B must not be cached");
        assert_eq!(out1, long_target);
        assert_eq!(out2, long_target);

        let (rz, _, hz) = fx.readlink_path(b"/etc/filelink", 0);
        assert_eq!(rz, Err(Errno::EINVAL));
        assert!(!hz);
        let (rs1, so1, hs1) = fx.readlink_path(b"/etc/filelink", 4);
        assert_eq!(rs1, Ok(4));
        assert!(!hs1);
        assert_eq!(so1, b"/etc");
        let (rs2, so2, hs2) = fx.readlink_path(b"/etc/filelink", 64);
        assert_eq!(rs2, Ok(14));
        assert!(
            hs2,
            "short symlink readlinkat caches full target for larger reads"
        );
        assert_eq!(so2, b"/etc/demo.conf");

        // 3. dup3, F_DUPFD, close_range update ro_reg_epoch; copy-up via another fd invalidates
        //    cached fstat for the original lower read-only fd!
        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        let ro_fd = fx
            .sys(56, [AT_FDCWD as i64 as u64, p_demo, 0, 0, 0, 0])
            .unwrap() as i32;
        let dup_fd = fx.sys(24, [ro_fd as u64, 40, 0, 0, 0, 0]).unwrap() as i32;
        assert_eq!(dup_fd, 40);
        let (r, st1, h1) = fx.fstat_fd(dup_fd);
        assert_eq!((r, h1), (Ok(0), false));
        let (r, st2, h2) = fx.fstat_fd(dup_fd);
        assert_eq!((r, h2), (Ok(0), true));
        assert_eq!(st1, st2);
        // Copy-up via another O_RDWR open + write invalidates cached fstat of ro_fd / dup_fd!
        let rw_fd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    p_demo,
                    oflags::O_RDWR as u64,
                    0,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;
        let payload = fx.put_bytes(0x600, b"copied-up-content");
        fx.sys(68, [rw_fd as u64, payload, 17, 0, 0, 0]).unwrap();
        let (r, st_cu, h_cu) = fx.fstat_fd(dup_fd);
        assert_eq!(r, Ok(0));
        assert!(!h_cu, "copy-up write must invalidate cached lower fstat");
        assert_eq!(stat_size(&st_cu), 17);
        // close_range bumps ro_reg_epoch so closed dup_fd cannot hit fast path even without refresh
        let (_, _, h_warm) = fx.fstat_fd(dup_fd);
        assert!(h_warm);
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&fx.shared, k, &task, &mut state);
            super::super::fs::close_range(&mut cx, 40, 40, 0).unwrap();
        }
        let (r_closed, _, h_closed) = fx.fstat_fd(dup_fd);
        assert_eq!(r_closed, Err(Errno::EBADF));
        assert!(!h_closed, "close_range must bump ro_reg_epoch");

        // 4. Child user namespace (`user_ns.level > 0`) disables OverlayStatCache for both
        //    path-stat and fstat (owner_out depends on uid/gid maps).
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_init_ns) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit_init_ns);
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&fx.shared, k, &task, &mut state);
            let mut c = cx.cred();
            c.user_ns = crate::cred::UserNs::child(&c.user_ns, c.euid, false);
            cx.set_cred(c);
            fx.fast.refresh(&fx.shared, cx.task, cx.t);
        }
        let (ru1, _, hu1) = fx.stat_path(b"/etc/demo.conf", 0);
        let (ru2, _, hu2) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!((ru1, ru2), (Ok(0), Ok(0)));
        assert!(
            !hu1 && !hu2,
            "child user namespace must never read or populate OverlayStatCache"
        );
        let (rf1, _, hf1) = fx.fstat_fd(ro_fd);
        let (rf2, _, hf2) = fx.fstat_fd(ro_fd);
        assert_eq!((rf1, rf2), (Ok(0), Ok(0)));
        assert!(
            !hf1 && !hf2,
            "child user namespace must never use fast Overlay fstat"
        );

        fx.sys(57, [ro_fd as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [rw_fd as u64, 0, 0, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_fstat_fast_path_tracks_ro_reg_epoch_mutations_and_unlinked_fds() {
        let mut fx = OverlayNativeFixture::new("ovl-fstat");

        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        let ro_fd = fx
            .sys(56, [AT_FDCWD as i64 as u64, p_demo, 0, 0, 0, 0])
            .unwrap() as i32;
        let rw_fd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    p_demo,
                    oflags::O_RDWR as u64,
                    0,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;

        // 1. First fstat populates fstat cache; second hits BKL-free fast path with identical bytes
        let (r1, st1, hit1) = fx.fstat_fd(ro_fd);
        assert_eq!(r1, Ok(0));
        assert!(!hit1);
        assert_eq!(stat_size(&st1), 5);
        let (r2, st2, hit2) = fx.fstat_fd(ro_fd);
        assert_eq!(r2, Ok(0));
        assert!(hit2, "second read-only overlay fstat must hit fast path");
        assert_eq!(st1, st2);

        // 2. Writable overlay fd, unpinned tmpfs fd, pipe fd, and bad fd never hit fast path
        let pipe_buf = fx.page + 0x500;
        fx.sys(59, [pipe_buf, 0, 0, 0, 0, 0]).unwrap();
        let pbytes = fx.read_bytes(pipe_buf, 8);
        let p_rd = i32::from_le_bytes(pbytes[..4].try_into().unwrap());
        let p_wr = i32::from_le_bytes(pbytes[4..8].try_into().unwrap());
        for non_fast in [rw_fd, fx.unpinned_tmpfs_fd, p_rd] {
            let (ra, _, ha) = fx.fstat_fd(non_fast);
            let (rb, _, hb) = fx.fstat_fd(non_fast);
            assert_eq!((ra, rb), (Ok(0), Ok(0)));
            assert!(!ha && !hb, "fd {non_fast} must not hit fstat fast path");
        }
        let (r_bad, _, hit_bad) = fx.fstat_fd(999);
        assert_eq!(r_bad, Err(Errno::EBADF));
        assert!(!hit_bad);

        // 3. write, ftruncate, fchmod via rw_fd invalidate cached fstat for ro_fd!
        let payload = fx.put_bytes(0x600, b"0123456789");
        fx.sys(68, [rw_fd as u64, payload, 10, 0, 0, 0]).unwrap();
        let (r, st, hit) = fx.fstat_fd(ro_fd);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_size(&st), 10);

        let (_, _, hit) = fx.fstat_fd(ro_fd);
        assert!(hit);
        fx.sys(46, [rw_fd as u64, 3, 0, 0, 0, 0]).unwrap();
        let (r, st, hit) = fx.fstat_fd(ro_fd);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_size(&st), 3);

        let (_, _, hit) = fx.fstat_fd(ro_fd);
        assert!(hit);
        fx.sys(52, [rw_fd as u64, 0o600, 0, 0, 0, 0]).unwrap();
        let (r, st, hit) = fx.fstat_fd(ro_fd);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_mode(&st) & 0o777, 0o600);

        // 4. Unlinking while open invalidates cached fstat and exposes st_nlink == 0
        let (_, _, hit) = fx.fstat_fd(ro_fd);
        assert!(hit);
        let p_demo = fx.put_cstr(0x000, b"/etc/demo.conf");
        fx.sys(35, [AT_FDCWD as i64 as u64, p_demo, 0, 0, 0, 0])
            .unwrap();
        let (r, st, hit) = fx.fstat_fd(ro_fd);
        assert_eq!(r, Ok(0));
        assert!(!hit);
        assert_eq!(stat_nlink(&st), 0);

        // 5. Closing ro_fd bumps ro_reg_epoch so fast path falls back even without fast.refresh!
        let (_, _, hit) = fx.fstat_fd(ro_fd);
        assert!(hit);
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&fx.shared, k, &task, &mut state);
            super::super::fs::close(&mut cx, ro_fd).unwrap();
        }
        let (r, _, hit) = fx.fstat_fd(ro_fd);
        assert_eq!(r, Err(Errno::EBADF));
        assert!(
            !hit,
            "ro_reg_epoch change must prevent stale fstat hit after close"
        );

        fx.sys(57, [rw_fd as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [p_rd as u64, 0, 0, 0, 0, 0]).unwrap();
        fx.sys(57, [p_wr as u64, 0, 0, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_stat_cache_concurrent_unlocked_mutation_stress_zero_stale_reads() {
        use std::sync::atomic::AtomicBool;

        let cache = Arc::new(OverlayStatCache::new());
        let host_writers = Arc::new(HostWriterState::new());
        let key = OvlStatKey {
            root_mnt: 7,
            root_ovl: 42,
            cwd_ovl: 0,
            uid: 1000,
            euid: 1000,
            fsuid: 1000,
            gid: 1000,
            egid: 1000,
            fsgid: 1000,
            groups: Arc::from([44u32, 107u32]),
            caps: 0,
            access_caps: 0,
            nr: 79,
            arg2_key: 0,
            arg3_key: 0,
            path: b"/usr/lib/libdemo.so".to_vec().into_boxed_slice(),
        };

        // `truth` is updated mid-mutation (simulating `Cx::unlocked` mutation on host object).
        // `committed` is bumped AFTER `leave_mutation()` completes: any `get()` that starts after
        // observing `committed == c` MUST NEVER return a cached value `< c`!
        let truth = Arc::new(AtomicU64::new(0));
        let committed = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let total_hits = Arc::new(AtomicU64::new(0));

        let mut readers = Vec::new();
        for _ in 0..4 {
            let cache = cache.clone();
            let host_writers = host_writers.clone();
            let key = key.clone();
            let truth = truth.clone();
            let committed = committed.clone();
            let done = done.clone();
            let total_hits = total_hits.clone();
            readers.push(std::thread::spawn(move || {
                while !done.load(Ordering::Acquire) {
                    // Snapshot committed floor BEFORE reading cache: any completed mutation
                    // before this point must be visible (no stale pre-mutation hit).
                    let min_valid = committed.load(Ordering::Acquire);
                    if let Some(OvlStatVal::OkBytes(b)) = cache.get(&host_writers, &key) {
                        let got = u64::from_le_bytes(b[..8].try_into().unwrap());
                        assert!(
                            got >= min_valid,
                            "stale OverlayStatCache path read: got {got} < committed {min_valid}"
                        );
                        total_hits.fetch_add(1, Ordering::Relaxed);
                    } else if let Some(epoch) = cache.snapshot_epoch(&host_writers) {
                        // Simulate BKL miss reading ground truth, yielding across a potential
                        // concurrent mutation, and attempting to populate the cache.
                        let v = truth.load(Ordering::Acquire);
                        std::thread::yield_now();
                        let mut st = [0u8; 128];
                        st[..8].copy_from_slice(&v.to_le_bytes());
                        cache.insert(
                            &host_writers,
                            epoch,
                            key.clone(),
                            OvlStatVal::OkBytes(st.into()),
                        );
                        cache.insert_fstat(&host_writers, epoch, 7, 99, st);
                    }

                    let min_fstat = committed.load(Ordering::Acquire);
                    if let Some(st) = cache.get_fstat(&host_writers, 7, 99) {
                        let got = u64::from_le_bytes(st[..8].try_into().unwrap());
                        assert!(
                            got >= min_fstat,
                            "stale OverlayStatCache fstat read: got {got} < committed {min_fstat}"
                        );
                        total_hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }

        for v in 1u64..=1500 {
            cache.enter_mutation();
            // Simulate Cx::unlocked window where readers run while mutator is in flight:
            // neither `get`, `get_fstat`, nor `snapshot_epoch` may succeed during a mutation.
            assert!(cache.snapshot_epoch(&host_writers).is_none());
            assert!(cache.get(&host_writers, &key).is_none());
            assert!(cache.get_fstat(&host_writers, 7, 99).is_none());
            if v % 7 == 0 {
                std::thread::yield_now();
            }
            truth.store(v, Ordering::Release);
            if v % 5 == 0 {
                std::thread::yield_now();
            }
            cache.leave_mutation();
            committed.store(v, Ordering::Release);
            // Allow readers brief quiet windows to populate and hit the cache.
            if v % 16 == 0 {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        done.store(true, Ordering::Release);
        for r in readers {
            r.join().unwrap();
        }
        assert!(
            total_hits.load(Ordering::Relaxed) > 0,
            "stress test must exercise real concurrent cache hits"
        );
    }

    #[test]
    fn overlay_stat_cache_mremap_preserves_writable_shared_holds_until_final_unmap() {
        let mut fx = OverlayNativeFixture::new("ovl-mremap-hold");

        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit0) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit0);

        const MREMAP_MAYMOVE: u64 = 1;
        const MREMAP_FIXED: u64 = 2;
        const MREMAP_DONTUNMAP: u64 = 4;

        let base_a = 0x4000_0000u64;
        let base_b = 0x4100_0000u64;
        let base_c = 0x4200_0000u64;

        // 1. Thread 1 maps RO file at base_a (seq=1), remaps base_a -> base_b (seq=2, delayed!),
        //    Thread 2 maps writable MAP_SHARED overlay file at base_b (seq=4, hold_id=h2).
        //    Delayed mremap(seq=2) and delayed munmap(seq=3) MUST NOT overwrite base_b(seq=4)
        //    or drop Thread 2's live hold_id h2!
        let hold2 = {
            let k = fx.shared.lock();
            let hold = Arc::new(OvlWritableMapHold::new(fx.shared.ovl_stat_arc()));
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            let mut mm = res.mm.borrow_mut();
            mm.native_record_map_seq(
                base_a,
                PAGE_SIZE,
                0,
                Some(b"/usr/lib/ro.so".to_vec()),
                10,
                None,
                1,
            );
            // Thread 2's newer mapping at base_b (seq=4) arrives in core/kernel first.
            mm.native_record_map_seq(
                base_b,
                PAGE_SIZE,
                0,
                Some(b"/etc/demo.conf".to_vec()),
                20,
                None,
                4,
            );
            mm.native_alloc_ovl_hold(hold)
        };
        // Delayed Thread 1 mremap(base_a -> base_b, seq=2) arrives AFTER Thread 2's seq=4!
        fx.sys(
            216,
            [
                base_a,
                PAGE_SIZE,
                PAGE_SIZE,
                MREMAP_MAYMOVE | MREMAP_FIXED,
                base_b,
                2,
            ],
        )
        .unwrap();
        // Delayed Thread 2 munmap(base_b, seq=3) arrives AFTER seq=4!
        fx.sys(215, [base_b, PAGE_SIZE, 3, 0, 0, 0]).unwrap();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            let mm = res.mm.borrow();
            let (_, entry) = mm
                .native_label_for(base_b, base_b + PAGE_SIZE)
                .expect("newer seq=4 mapping at base_b must survive delayed seq=2/3 RPCs");
            assert_eq!(entry.ino, 20);
            assert_eq!(entry.map_seq, 4);
        }
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_while_hold2_live) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit_while_hold2_live,
            "delayed mremap/munmap must never drop another thread's live OvlWritableMapHold"
        );

        // 2. Normal mremap sequence on base_b (in-place grow, old_len==0 dup, MREMAP_DONTUNMAP)
        //    updates native_maps metadata cleanly while hold2 remains pinned until explicitly
        //    released by hold_id on final munmap.
        fx.sys(216, [base_b, PAGE_SIZE, 2 * PAGE_SIZE, 0, base_b, 5])
            .unwrap();
        fx.sys(215, [base_b, PAGE_SIZE, 6, 0, 0, 0]).unwrap();
        fx.sys(
            216,
            [
                base_b + PAGE_SIZE,
                0,
                PAGE_SIZE,
                MREMAP_MAYMOVE | MREMAP_FIXED,
                base_c,
                7,
            ],
        )
        .unwrap();
        fx.sys(215, [base_b + PAGE_SIZE, PAGE_SIZE, 8, 0, 0, 0])
            .unwrap();
        fx.sys(
            216,
            [
                base_c,
                PAGE_SIZE,
                PAGE_SIZE,
                MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
                base_a,
                9,
            ],
        )
        .unwrap();
        fx.sys(215, [base_c, PAGE_SIZE, 10, 0, 0, 0]).unwrap();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            let mm = res.mm.borrow();
            let (_, entry) = mm
                .native_label_for(base_a, base_a + PAGE_SIZE)
                .expect("MREMAP_DONTUNMAP clone must preserve native_maps label at base_a");
            assert_eq!(entry.ino, 20);
        }
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_still_held) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit_still_held);

        // 3. Final munmap of base_a + RPC_RELEASE_HOLD(hold2) releases the last hold: caching resumes.
        fx.sys(215, [base_a, PAGE_SIZE, 11, 0, 0, 0]).unwrap();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            res.mm.borrow_mut().native_release_ovl_hold(hold2);
        }
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_resumed) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit_resumed,
            "OverlayStatCache must resume cleanly after the last mremapped hold is unmapped"
        );

        // 4. Out-of-order mremap(seq=15) while native_maps is EMPTY still records a tombstone on
        //    old_addr so a delayed RPC_MAP_DONE(seq=14) cannot resurrect a ghost entry!
        let empty_old = 0x4400_0000u64;
        let empty_new = 0x4500_0000u64;
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            assert!(!res.mm.borrow().native_maps_overlap(0, u64::MAX));
        }
        fx.sys(
            216,
            [
                empty_old,
                PAGE_SIZE,
                PAGE_SIZE,
                MREMAP_MAYMOVE | MREMAP_FIXED,
                empty_new,
                15,
            ],
        )
        .unwrap();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            let mut mm = res.mm.borrow_mut();
            mm.native_record_map_seq(
                empty_old,
                PAGE_SIZE,
                0,
                Some(b"/usr/lib/ghost_mremap.so".to_vec()),
                29,
                None,
                14,
            );
            assert!(
                mm.native_label_for(empty_old, empty_old + PAGE_SIZE)
                    .is_none(),
                "empty-native_maps mremap(seq=15) must record tombstone blocking delayed seq=14"
            );
        }

        // 5. Out-of-order munmap(seq=20) arriving BEFORE delayed RPC_MAP_DONE(seq=19) leaves a
        //    tombstone so the delayed map does not resurrect a ghost NativeMapEntry (and partial
        //    overlap only inserts the un-unmapped tail), while a newer seq=21 maps cleanly!
        let ghost_va = 0x4300_0000u64;
        fx.sys(215, [ghost_va, PAGE_SIZE, 20, 0, 0, 0]).unwrap();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let res = task.res.borrow();
            let mut mm = res.mm.borrow_mut();
            // Delayed 2-page map at seq=19: first page is tombstoned by seq=20, second survives!
            mm.native_record_map_seq(
                ghost_va,
                2 * PAGE_SIZE,
                0,
                Some(b"/usr/lib/stale.so".to_vec()),
                30,
                None,
                19,
            );
            assert!(
                mm.native_label_for(ghost_va, ghost_va + PAGE_SIZE)
                    .is_none(),
                "tombstone seq=20 must prevent ghost resurrection on first page"
            );
            let (_, tail) = mm
                .native_label_for(ghost_va + PAGE_SIZE, ghost_va + 2 * PAGE_SIZE)
                .expect("un-tombstoned second page must remain mapped");
            assert_eq!(tail.offset, PAGE_SIZE);
            // Newer seq=21 supersedes tombstone seq=20 cleanly.
            mm.native_record_map_seq(
                ghost_va,
                PAGE_SIZE,
                0,
                Some(b"/usr/lib/fresh.so".to_vec()),
                31,
                None,
                21,
            );
            let (_, fresh) = mm
                .native_label_for(ghost_va, ghost_va + PAGE_SIZE)
                .expect("newer seq=21 must install cleanly past tombstone seq=20");
            assert_eq!(fresh.ino, 31);
        }
        fx.sys(215, [ghost_va, 2 * PAGE_SIZE, 22, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_stat_cache_overlay_mounted_over_existing_writable_tmpfs_map() {
        const MAP_SHARED: u32 = 1;
        let mut fx = OverlayNativeFixture::new("ovl-pre-mapped-tmpfs");

        // Mount a fresh tmpfs at /tmp_pre and open+map a file writable MAP_SHARED BEFORE any
        // overlay pins it.
        let p_dir = fx.put_cstr(0x000, b"/tmp_pre");
        let p_merged = fx.put_cstr(0x040, b"/tmp_merged");
        fx.sys(34, [AT_FDCWD as i64 as u64, p_dir, 0o755, 0, 0, 0])
            .unwrap();
        fx.sys(34, [AT_FDCWD as i64 as u64, p_merged, 0o755, 0, 0, 0])
            .unwrap();
        let p_src = fx.put_cstr(0x080, b"tmpfs");
        let p_fstype = fx.put_cstr(0x0c0, b"tmpfs");
        fx.sys(40, [p_src, p_dir, p_fstype, 0, 0, 0]).unwrap();

        let p_layer = fx.put_cstr(0x100, b"/tmp_pre/lower");
        let p_upper = fx.put_cstr(0x140, b"/tmp_pre/upper");
        let p_work = fx.put_cstr(0x180, b"/tmp_pre/work");
        fx.sys(34, [AT_FDCWD as i64 as u64, p_layer, 0o755, 0, 0, 0])
            .unwrap();
        fx.sys(34, [AT_FDCWD as i64 as u64, p_upper, 0o755, 0, 0, 0])
            .unwrap();
        fx.sys(34, [AT_FDCWD as i64 as u64, p_work, 0o755, 0, 0, 0])
            .unwrap();

        let p_file = fx.put_cstr(0x1c0, b"/tmp_pre/lower/live");
        let fd = fx
            .sys(
                56,
                [
                    AT_FDCWD as i64 as u64,
                    p_file,
                    (oflags::O_RDWR | oflags::O_CREAT) as u64,
                    0o644,
                    0,
                    0,
                ],
            )
            .unwrap() as i32;
        let data = fx.put_bytes(0x200, b"hello");
        fx.sys(64, [fd as u64, data, 5, 0, 0, 0]).unwrap();

        // Map /tmp_pre/lower/live writable MAP_SHARED while /tmp_pre is still UNPINNED.
        {
            let k = fx.shared.lock();
            k.tasks[&fx.pid].native_exec.set(false);
        }
        let mapped = fx
            .sys(
                222,
                [
                    0,
                    PAGE_SIZE,
                    (prot::READ | prot::WRITE) as u64,
                    MAP_SHARED as u64,
                    fd as u64,
                    0,
                ],
            )
            .unwrap();
        {
            let k = fx.shared.lock();
            k.tasks[&fx.pid].native_exec.set(true);
        }
        fx.shared.fast_changed();
        {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            fx.fast.refresh(&fx.shared, &task, &task.state.borrow());
        }

        // Unpinned tmpfs writable MAP_SHARED must NOT disable OverlayStatCache.
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_before_mount) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit_before_mount,
            "unpinned tmpfs writable MAP_SHARED must leave OverlayStatCache active"
        );

        // Now mount an overlay whose layers pin /tmp_pre: the pre-existing writable MAP_SHARED
        // mapping must IMMEDIATELY engage a mutation hold and bypass OverlayStatCache!
        let p_ovl_src = fx.put_cstr(0x240, b"overlay");
        let p_ovl_type = fx.put_cstr(0x280, b"overlay");
        let p_ovl_opts = fx.put_cstr(
            0x300,
            b"lowerdir=/tmp_pre/lower,upperdir=/tmp_pre/upper,workdir=/tmp_pre/work",
        );
        fx.sys(40, [p_ovl_src, p_merged, p_ovl_type, 0, p_ovl_opts, 0])
            .unwrap();
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_while_pinned) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            !hit_while_pinned,
            "mounting overlay over already-mapped writable tmpfs must bypass OverlayStatCache"
        );

        // Unmounting the overlay (and collecting detached mounts) releases the pin: caching
        // resumes even while the unpinned tmpfs mapping stays live!
        fx.sys(39, [p_merged, 0, 0, 0, 0, 0]).unwrap();
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_after_umount) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit_after_umount,
            "OverlayStatCache must resume once overlay pinning tmpfs is unmounted"
        );

        // Re-mount the overlay (re-engaging the hold), then munmap the pre-existing mapping:
        // caching must resume once the mapping drops too.
        fx.sys(40, [p_ovl_src, p_merged, p_ovl_type, 0, p_ovl_opts, 0])
            .unwrap();
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_repinned) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit_repinned);

        {
            let k = fx.shared.lock();
            k.tasks[&fx.pid].native_exec.set(false);
        }
        fx.sys(215, [mapped, PAGE_SIZE, 0, 0, 0, 0]).unwrap();
        {
            let k = fx.shared.lock();
            k.tasks[&fx.pid].native_exec.set(true);
        }
        let (_, _, _) = fx.stat_path(b"/etc/demo.conf", 0);
        let (_, _, hit_after_unmap) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(
            hit_after_unmap,
            "OverlayStatCache must resume after pre-existing pinned tmpfs mapping is unmapped"
        );

        fx.sys(57, [fd as u64, 0, 0, 0, 0, 0]).unwrap();
    }

    #[test]
    fn overlay_stat_cache_concurrent_host_writer_stress_zero_stale_reads() {
        use std::sync::atomic::AtomicBool;

        let cache = Arc::new(OverlayStatCache::new());
        let host_writers = Arc::new(HostWriterState::new());
        let key = OvlStatKey {
            root_mnt: 7,
            root_ovl: 42,
            cwd_ovl: 0,
            uid: 1000,
            euid: 1000,
            fsuid: 1000,
            gid: 1000,
            egid: 1000,
            fsgid: 1000,
            groups: Arc::from([44u32]),
            caps: 0,
            access_caps: 0,
            nr: 79,
            arg2_key: 0,
            arg3_key: 0,
            path: b"/etc/host_written".to_vec().into_boxed_slice(),
        };

        let truth = Arc::new(AtomicU64::new(0));
        let committed = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let total_hits = Arc::new(AtomicU64::new(0));

        let mut readers = Vec::new();
        for _ in 0..4 {
            let cache = cache.clone();
            let host_writers = host_writers.clone();
            let key = key.clone();
            let truth = truth.clone();
            let committed = committed.clone();
            let done = done.clone();
            let total_hits = total_hits.clone();
            readers.push(std::thread::spawn(move || {
                while !done.load(Ordering::Acquire) {
                    let min_valid = committed.load(Ordering::Acquire);
                    if let Some(OvlStatVal::OkBytes(b)) = cache.get(&host_writers, &key) {
                        let got = u64::from_le_bytes(b[..8].try_into().unwrap());
                        assert!(
                            got >= min_valid,
                            "stale OverlayStatCache read after host_closed: got {got} < {min_valid}"
                        );
                        total_hits.fetch_add(1, Ordering::Relaxed);
                    } else if let Some(epoch) = cache.snapshot_epoch(&host_writers) {
                        let v = truth.load(Ordering::Acquire);
                        std::thread::yield_now();
                        let mut st = [0u8; 128];
                        st[..8].copy_from_slice(&v.to_le_bytes());
                        cache.insert(
                            &host_writers,
                            epoch,
                            key.clone(),
                            OvlStatVal::OkBytes(st.into()),
                        );
                        cache.insert_fstat(&host_writers, epoch, 7, 99, st);
                    }

                    let min_fstat = committed.load(Ordering::Acquire);
                    if let Some(st) = cache.get_fstat(&host_writers, 7, 99) {
                        let got = u64::from_le_bytes(st[..8].try_into().unwrap());
                        assert!(
                            got >= min_fstat,
                            "stale OverlayStatCache fstat after host_closed: got {got} < {min_fstat}"
                        );
                        total_hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }

        for v in 1u64..=1500 {
            host_writers.enter();
            assert!(cache.snapshot_epoch(&host_writers).is_none());
            assert!(cache.get(&host_writers, &key).is_none());
            assert!(cache.get_fstat(&host_writers, 7, 99).is_none());
            if v % 7 == 0 {
                std::thread::yield_now();
            }
            truth.store(v, Ordering::Release);
            if v % 5 == 0 {
                std::thread::yield_now();
            }
            host_writers.leave();
            committed.store(v, Ordering::Release);
            if v % 16 == 0 {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        done.store(true, Ordering::Release);
        for r in readers {
            r.join().unwrap();
        }
        assert!(
            total_hits.load(Ordering::Relaxed) > 0,
            "host-writer stress test must exercise real concurrent cache hits"
        );
    }

    #[test]
    fn ovl_stat_cache_invalidates_on_store_fifo_fchmod_and_fchown() {
        use crate::vfs::store::{ROOT, mode};

        let mut fx = OverlayNativeFixture::new("fifo-fchmod-fchown");

        // Create a Store-backed named FIFO in the overlay's lower layer and install a non-overlay
        // `FileKind::Pipe` fd whose `OpenFile::node()` resolves to `Node::Store(ROOT_MOUNT, ino)`.
        let fifo_fd = {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let state = task.state.borrow();
            let vfs = state.vfs.as_ref().unwrap();
            let store = vfs.store();
            let lower = store.lookup(ROOT, b"lower").unwrap().unwrap();
            let etc = store.lookup(lower, b"etc").unwrap().unwrap();
            let fifo_ino = store
                .mknod(etc, b"myfifo", mode::S_IFIFO | 0o644, 0, 0, 0)
                .unwrap();
            let pipe = crate::pipe::Pipe::fifo(fifo_ino, 1024);
            let file = crate::fd::OpenFile::new(
                crate::fd::FileKind::Pipe(crate::pipe::PipeEnd::open(&pipe, true, false)),
                oflags::O_RDONLY | oflags::O_NONBLOCK,
            );
            file.borrow_mut().mnt = ROOT_MOUNT;
            state
                .fds
                .borrow_mut()
                .install_capped(file, false, 0..1024, 1024)
                .unwrap()
        };

        // 1. Warm OverlayStatCache for /etc/myfifo.
        let (r1, st1, hit1) = fx.stat_path(b"/etc/myfifo", 0);
        assert_eq!(r1, Ok(0));
        assert!(!hit1);
        assert_eq!(stat_mode(&st1) & 0o777, 0o644);

        let (r2, st2, hit2) = fx.stat_path(b"/etc/myfifo", 0);
        assert_eq!(r2, Ok(0));
        assert!(hit2);
        assert_eq!(stat_mode(&st2) & 0o777, 0o644);

        // 2. fchmod(52) on the non-overlay Store-backed FIFO fd must invalidate OverlayStatCache.
        fx.sys(52, [fifo_fd as u64, 0o600, 0, 0, 0, 0]).unwrap();
        let (r3, st3, hit3) = fx.stat_path(b"/etc/myfifo", 0);
        assert_eq!(r3, Ok(0));
        assert!(!hit3, "fchmod on Store-backed FIFO must invalidate cache");
        assert_eq!(stat_mode(&st3) & 0o777, 0o600);

        // Re-warm and verify fchown(55) also invalidates OverlayStatCache.
        let (_, _, hit4) = fx.stat_path(b"/etc/myfifo", 0);
        assert!(hit4);
        fx.sys(55, [fifo_fd as u64, 1234, 5678, 0, 0, 0]).unwrap();
        let (r5, st5, hit5) = fx.stat_path(b"/etc/myfifo", 0);
        assert_eq!(r5, Ok(0));
        assert!(!hit5, "fchown on Store-backed FIFO must invalidate cache");
        assert_eq!(stat_uid(&st5), 1234);
        assert_eq!(stat_gid(&st5), 5678);
    }

    #[test]
    fn ovl_stat_cache_invalidates_on_coredump_write() {
        let mut fx = OverlayNativeFixture::new("coredump-invalidate");

        // Chdir into /etc so default `core_pattern` ("core") writes `/etc/core` in the overlay.
        let p_etc = fx.put_cstr(0x000, b"/etc");
        fx.sys(49, [p_etc, 0, 0, 0, 0, 0]).unwrap();

        // Warm OverlayStatCache with negative ENOENT for /etc/core.
        let (r1, _, hit1) = fx.stat_path(b"/etc/core", 0);
        assert_eq!(r1, Err(Errno::ENOENT));
        assert!(!hit1);
        let (r2, _, hit2) = fx.stat_path(b"/etc/core", 0);
        assert_eq!(r2, Err(Errno::ENOENT));
        assert!(hit2);

        // Run `coredump::dump` (writes ELF header + resident pages via `CoreWriter::put` ->
        // `unlocked_io` outside `syscall::dispatch`).
        let dumped = {
            let k = fx.shared.lock();
            let task = k.tasks[&fx.pid].clone();
            let mut state = task.state.borrow_mut();
            {
                let mut g = state.group.borrow_mut();
                g.rlimits[crate::process::RLIMIT_CORE as usize] =
                    (16 * 1024 * 1024, 16 * 1024 * 1024);
            }
            let mut cx = Cx::new(&fx.shared, k, &task, &mut state);
            let cpu_state = fx.cpu.state();
            let dumped = crate::coredump::dump(
                &mut cx,
                cpu_state,
                crate::Signal::SEGV,
                &crate::signal::SigInfo::fault(1 /* SEGV_MAPERR */, 0, 0),
            );
            fx.fast.refresh(&fx.shared, cx.task, cx.t);
            dumped
        };
        assert!(dumped, "expected coredump::dump to write /etc/core");

        // Next stat must miss cache and observe the full non-empty core file.
        let (r3, st3, hit3) = fx.stat_path(b"/etc/core", 0);
        assert_eq!(r3, Ok(0));
        assert!(!hit3, "coredump::dump must invalidate OverlayStatCache");
        assert!(
            stat_size(&st3) >= PAGE_SIZE,
            "expected full ELF core size, got {}",
            stat_size(&st3)
        );
    }

    #[test]
    fn ovl_stat_cache_invalidates_on_shared_store_peer_and_truncate_host_object() {
        use crate::vfs::store::{ROOT, Store};

        let mut fx = OverlayNativeFixture::new("shared-store-peer");

        // Warm OverlayStatCache for /etc/demo.conf (initial size 5: "hello").
        let (r1, st1, hit1) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r1, Ok(0));
        assert!(!hit1);
        assert_eq!(stat_size(&st1), 5);
        let (_, _, hit2) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit2);

        // Flush the fixture's initial deferred setup commit (no timer thread runs in unit tests)
        // before opening a peer Store connection against the same directory.
        fx.shared
            .lock()
            .vfs
            .as_ref()
            .unwrap()
            .store()
            .commit()
            .unwrap();
        let peer = Store::open_short(&fx._dir.0).unwrap();

        // 1. `write_file_in` commits via SQLite on the peer connection -> must invalidate.
        crate::write_file_in(
            &peer,
            "/lower/etc/demo.conf",
            b"updated-by-peer",
            0o644,
            true,
            0,
            0,
        )
        .unwrap();
        let (r3, st3, hit3) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r3, Ok(0));
        assert!(!hit3, "peer write_file_in commit must invalidate cache");
        assert_eq!(stat_size(&st3), 15);

        // 2. Peer host-object truncate (`object_modified` with active_users > 1) -> must invalidate.
        let (_, _, hit4) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit4);
        let demo_ino = {
            let lower = peer.lookup(ROOT, b"lower").unwrap().unwrap();
            let etc = peer.lookup(lower, b"etc").unwrap().unwrap();
            peer.lookup(etc, b"demo.conf").unwrap().unwrap()
        };
        peer.truncate(demo_ino, 2).unwrap();
        let (r5, st5, hit5) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r5, Ok(0));
        assert!(!hit5, "peer Store::truncate must invalidate cache");
        assert_eq!(stat_size(&st5), 2);

        // 3. `truncate_host_object` without `host_opened` (simulating partial failure in
        //    `browse::open_write`) -> must invalidate.
        let (_, _, hit6) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit6);
        let f = peer.open_object(demo_ino, true).unwrap();
        peer.truncate_host_object(&f).unwrap();
        drop(f);
        let (r7, st7, hit7) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r7, Ok(0));
        assert!(!hit7, "truncate_host_object must invalidate cache");
        assert_eq!(stat_size(&st7), 0);

        // 4. Writable `MAP_SHARED` hold on a peer Machine sharing the same Store must keep this
        //    Machine's OverlayStatCache bypassed via `HostWriterState` until released.
        let (_, _, hit8) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit8);
        let peer_cache = Arc::new(OverlayStatCache::new());
        let peer_hold = OvlWritableMapHold::for_regular(
            peer_cache,
            Some(peer.host_writer_state().clone()),
            None,
        );
        let (r9, _, hit9) = fx.stat_path(b"/etc/demo.conf", 0);
        assert_eq!(r9, Ok(0));
        assert!(
            !hit9,
            "active peer writable MAP_SHARED hold must bypass OverlayStatCache"
        );
        drop(peer_hold);
        let (_, _, hit10) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(!hit10, "first lookup after peer hold drops repopulates");
        let (_, _, hit11) = fx.stat_path(b"/etc/demo.conf", 0);
        assert!(hit11, "caching must resume after peer hold drops");
    }

    #[test]
    fn ovl_stat_cache_invalidates_on_loopdev_open_autoload() {
        use crate::vfs::Vfs;
        use crate::vfs::store::{ROOT, Store, mode};

        let dir = std::env::temp_dir().join(format!(
            "appine-ovl-fast-{}-loopdev-autoload",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _dir = TempDir(dir.clone());
        {
            let store = Store::create(&dir).unwrap();
            store.mkdir(ROOT, b"dev", 0o755, 0, 0).unwrap();
            let lower = store.mkdir(ROOT, b"lower", 0o755, 0, 0).unwrap();
            store.mkdir(ROOT, b"upper", 0o755, 0, 0).unwrap();
            store.mkdir(ROOT, b"work", 0o755, 0, 0).unwrap();
            store.mkdir(ROOT, b"merged", 0o755, 0, 0).unwrap();
            let etc = store.mkdir(lower, b"etc", 0o755, 0, 0).unwrap();
            // Block device node for unused loop minor 42 (major 7).
            store
                .mknod(
                    etc,
                    b"trigger_loop42",
                    mode::S_IFBLK | 0o660,
                    (7 << 8) | 42,
                    0,
                    0,
                )
                .unwrap();
            store.create_file(etc, b"marker", 0o644, 0, 0).unwrap();
        }

        let mut kernel = Kernel::new(Tier::Interpreter);
        kernel.vfs = Some(Rc::new(Vfs::open(&dir).unwrap()));
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        let (page, mut fast) = {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            task.native_exec.set(true);
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            let page = cx
                .mm_mut()
                .mmap(
                    0,
                    PAGE_SIZE * 4,
                    prot::READ | prot::WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    None,
                )
                .unwrap();
            let put = |cx: &Cx<'_>, off: u64, b: &[u8]| {
                write_cstr(cx, page + off, b);
                page + off
            };
            let call = |cx: &mut Cx<'_>, cpu: &mut Cpu, nr: u64, args: [u64; 6]| {
                let s = cpu.state_mut();
                s.x[..6].copy_from_slice(&args);
                s.x[8] = nr;
                let _ = super::super::dispatch(cx, cpu);
                assert_eq!(cpu.state().x[0] as i64, 0, "setup syscall {nr} failed");
            };
            let s_ovl = put(&cx, 0x000, b"overlay");
            let s_tgt = put(&cx, 0x100, b"/merged");
            let s_opts = put(&cx, 0x200, b"lowerdir=/lower,upperdir=/upper,workdir=/work");
            call(&mut cx, &mut cpu, 40, [s_ovl, s_tgt, s_ovl, 0, s_opts, 0]);
            call(&mut cx, &mut cpu, 51, [s_tgt, 0, 0, 0, 0, 0]);
            let s_slash = put(&cx, 0x300, b"/");
            call(&mut cx, &mut cpu, 49, [s_slash, 0, 0, 0, 0, 0]);
            let fast = Fast::new(&shared, cx.task, cx.t);
            (page, fast)
        };

        let stat_marker = |fast: &mut Fast, cpu: &mut Cpu| -> bool {
            let task = shared.lock().tasks[&proc.pid].clone();
            let mut out = [0u8; 512];
            let p_va = page + 0x400;
            let buf_va = page + 0x1000;
            {
                let k = shared.lock();
                let mut state = task.state.borrow_mut();
                let cx = Cx::new(&shared, k, &task, &mut state);
                write_cstr(&cx, p_va, b"/etc/marker");
            }
            let args = [AT_FDCWD as i64 as u64, p_va, buf_va, 0, 0, 0];
            if fast
                .native_syscall(&shared, &task, 79, &args, Some(b"/etc/marker"), &mut out)
                .is_some()
            {
                return true;
            }
            let k = shared.lock();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            let ep = shared
                .ovl_stat()
                .snapshot_epoch(cx.t.vfs.as_ref().unwrap().store().host_writer_state());
            let mut buf = [0u8; 256];
            buf[..11].copy_from_slice(b"/etc/marker");
            *cx.task.native_inline_path.borrow_mut() = Some((p_va, buf, 11));
            let s = cpu.state_mut();
            s.x[..6].copy_from_slice(&args);
            s.x[8] = 79;
            let _ = super::super::dispatch(&mut cx, cpu);
            *cx.task.native_inline_path.borrow_mut() = None;
            let stat_out = cx.task.native_last_stat_out.borrow_mut().take();
            let stat_ovl_mnt = cx.task.native_last_stat_ovl_mnt.take();
            fast.refresh(&shared, cx.task, cx.t);
            record_native_stat_cache(
                &shared,
                &cx,
                fast,
                79,
                &args,
                Some(b"/etc/marker"),
                ep,
                cpu.state().x[0] as i64,
                stat_out,
                stat_ovl_mnt,
            );
            false
        };

        assert!(!stat_marker(&mut fast, &mut cpu));
        assert!(stat_marker(&mut fast, &mut cpu));

        // Plain `openat(O_RDONLY)` (whitelisted by `is_non_fs_mutating_syscall`) opening loop
        // minor 42 triggers `loopdev::add_node` -> `mknod("/dev/loop42")` and must invalidate
        // `OverlayStatCache`.
        {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            write_cstr(&cx, page + 0x500, b"/etc/trigger_loop42");
            let s = cpu.state_mut();
            s.x[..6].copy_from_slice(&[
                AT_FDCWD as i64 as u64,
                page + 0x500,
                oflags::O_RDONLY as u64,
                0,
                0,
                0,
            ]);
            s.x[8] = 56;
            let _ = super::super::dispatch(&mut cx, &mut cpu);
            assert!(
                (cpu.state().x[0] as i64) >= 0,
                "openat(O_RDONLY) on loop42 block node failed: {}",
                cpu.state().x[0] as i64
            );
            fast.refresh(&shared, cx.task, cx.t);
        }

        assert!(
            !stat_marker(&mut fast, &mut cpu),
            "openat(O_RDONLY) autoloading /dev/loop42 must invalidate OverlayStatCache"
        );
    }
}
