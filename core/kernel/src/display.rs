//! Host display backend traits for kernel-native Wayland bridging (`/run/appine/wayland-0`).
//!
//! Parallels [`crate::gpu`] and [`crate::audio`]: no guest pointer or BKL-bound `Rc` ever crosses
//! this trait boundary. All [`DisplayBackend`] and [`DisplayConnection`] methods may be called
//! while holding the BKL, so implementations must hold only short leaf mutexes and must never
//! block on UI, EGL, or compositor work.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

use crate::errno::Errno;

#[derive(Debug)]
struct ShmGuardInner {
    key: (u64, u64),
    size: RwLock<u64>,
}

/// Host-file shrink guard held by a Wayland `wl_shm_pool` for a kernel-managed regular/memfd file.
///
/// Kernel and host truncation paths (`truncate_regular`, `Store::truncate`,
/// `Machine::truncate_host_object`) acquire the guard's write lock across `set_len`, updating the
/// tracked valid byte length before returning. Readers acquire the read lock across `MAP_SHARED`
/// reads / GLES texture uploads and abort with `Truncated` if the tracked size fell below the
/// buffer's end, enabling safe zero-copy `wl_shm` without host `F_SEAL_SHRINK`.
#[derive(Debug, Clone)]
pub struct ShmGuard {
    inner: Arc<ShmGuardInner>,
}

type ShmPinMap = HashMap<(u64, u64), Weak<ShmGuardInner>>;

static SHM_PIN_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static SHM_PINS: OnceLock<Mutex<ShmPinMap>> = OnceLock::new();

fn shm_pins() -> &'static Mutex<ShmPinMap> {
    SHM_PINS.get_or_init(|| Mutex::new(HashMap::new()))
}

impl Drop for ShmGuardInner {
    fn drop(&mut self) {
        let mut map = shm_pins().lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
            map.remove(&self.key);
        }
        drop(map);
        SHM_PIN_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ShmGuard {
    /// Refreshes the tracked host byte size under the write lock using `fstat(raw_fd)`.
    pub fn refresh_size(&self, raw_fd: i32) -> Result<u64, i32> {
        let mut size = self.inner.size.write().unwrap_or_else(|e| e.into_inner());
        let st = appine_hal::fstat(raw_fd)?;
        let cur = st.st_size.max(0) as u64;
        *size = cur;
        Ok(cur)
    }

    /// Returns the last tracked host byte size without issuing a syscall.
    pub fn tracked_size(&self) -> u64 {
        *self.inner.size.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` under the read lock if the tracked host size is at least `min_bytes`.
    /// Returns `None` without calling `f` if the file was shrunk below `min_bytes`.
    pub fn read_if_at_least<R>(&self, min_bytes: usize, f: impl FnOnce() -> R) -> Option<R> {
        let size = self.inner.size.read().unwrap_or_else(|e| e.into_inner());
        if (*size as u128) < (min_bytes as u128) {
            return None;
        }
        Some(f())
    }
}

/// Pins a kernel-managed host regular/memfd file by `(st_dev, st_ino)` for safe zero-copy
/// `wl_shm` mapping in the display backend.
pub(crate) fn pin_shm_file(raw_fd: i32) -> Result<ShmGuard, i32> {
    let st = appine_hal::fstat(raw_fd)?;
    let key = (st.st_dev, st.st_ino);
    let initial_size = st.st_size.max(0) as u64;

    let mut map = shm_pins().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        drop(map);
        let guard = ShmGuard { inner: existing };
        guard.refresh_size(raw_fd)?;
        return Ok(guard);
    }
    let inner = Arc::new(ShmGuardInner {
        key,
        size: RwLock::new(initial_size),
    });
    map.insert(key, Arc::downgrade(&inner));
    SHM_PIN_ACTIVE.fetch_add(1, Ordering::AcqRel);
    drop(map);
    Ok(ShmGuard { inner })
}

/// Serializes host `set_len(new_len)` against any active [`ShmGuard`] for `file`.
///
/// Fast-paths to a single atomic load when no display `wl_shm` pools are active.
pub(crate) fn with_shm_shrink_lock<T, E>(
    file: &std::fs::File,
    new_len: u64,
    op: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    if SHM_PIN_ACTIVE.load(Ordering::Acquire) == 0 {
        return op();
    }
    use std::os::unix::fs::MetadataExt;
    let guard = file.metadata().ok().and_then(|meta| {
        let key = (meta.dev(), meta.ino());
        let map = shm_pins().lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key).and_then(Weak::upgrade)
    });
    let Some(inner) = guard else {
        return op();
    };
    let mut size = inner.size.write().unwrap_or_else(|e| e.into_inner());
    let res = op();
    if res.is_ok() {
        *size = new_len;
    }
    res
}

/// Host file descriptor transferred across the kernel ↔ display backend `SCM_RIGHTS` boundary.
#[derive(Debug)]
pub enum HostFd {
    /// Duplicated host backing fd of a memfd or regular file (used by read-only XKB keymap
    /// memfds and standalone compositor tests).
    Memfd(OwnedFd),
    /// Kernel-backed regular/memfd file pinned by a [`ShmGuard`] against unsynchronized host
    /// truncation so `wl_shm` can safely use zero-copy `MAP_SHARED` reads without `F_SEAL_SHRINK`.
    PinnedMemfd(OwnedFd, ShmGuard),
    /// Non-blocking host pipe end (host write end for guest paste, or host pipe write end handed
    /// to guest for copy).
    Pipe(OwnedFd),
    /// A guest dma-buf (only with the GPU's dma-buf switch on): the same buffer every guest file
    /// of it shares, not a host fd. Its [`crate::gpu::SharedBuffer`] is the renderer's own.
    DmaBuf(std::sync::Arc<crate::dmabuf::DmaBuf>),
}

/// Payload bytes and translated host file descriptors dequeued from a [`DisplayConnection`].
#[derive(Debug, Default)]
pub struct HostMessage {
    pub data: Vec<u8>,
    pub fds: Vec<HostFd>,
}

/// Host-agnostic display compositor backend bound at `/run/appine/wayland-0`.
pub trait DisplayBackend: Send + Sync {
    /// Called when a guest process connects to `/run/appine/wayland-0`.
    ///
    /// Must not block on UI or EGL work; returns a per-client stream handle immediately.
    fn accept(
        &self,
        peer_uid: u32,
        peer_gid: u32,
        peer_pid: i32,
    ) -> Result<Arc<dyn DisplayConnection>, Errno>;

    /// Called outside the BKL during `Machine::kill_all` / `shutdown` / `Drop` after all guest
    /// threads have exited, disconnecting clients and stopping compositor threads.
    fn shutdown(&self);
}

/// One connected guest client stream bridged to a host [`DisplayBackend`].
pub trait DisplayConnection: Send + Sync {
    /// Enqueues bytes and translated fds from guest `sendmsg()` / `write()`.
    ///
    /// Implementations take `fds` (e.g. `std::mem::take(fds)`) only when returning `Ok(_)`. On
    /// `Err(Errno::EAGAIN)` or other errors, `fds` must remain intact so blocking callers can
    /// retry without duplicating descriptors or re-bridging pipes.
    ///
    /// Returns bytes accepted, `Err(Errno::EAGAIN)` when the host queue is full, or
    /// `Err(Errno::EPIPE)` when the peer has closed.
    fn send(&self, data: &[u8], fds: &mut Vec<HostFd>) -> Result<usize, Errno>;

    /// Dequeues up to `max_bytes` and at most `max_fds` associated fds for guest `recvmsg()` /
    /// `read()`.
    ///
    /// Returns `Err(Errno::EAGAIN)` when empty and the peer is still open, `Ok(HostMessage::default())`
    /// on peer EOF, or `Err(Errno::ECONNRESET)` if the peer reset the connection.
    fn recv(&self, max_bytes: usize, max_fds: usize) -> Result<HostMessage, Errno>;

    /// Current poll readiness bitmask (`POLLIN`/`POLLRDNORM`/`POLLOUT`/`POLLWRNORM`/`POLLHUP`/
    /// `POLLRDHUP`/`POLLERR`).
    fn readiness(&self) -> i16;

    /// Queued unread payload bytes for `FIONREAD` (defaults to 0).
    fn unread(&self) -> usize {
        0
    }

    /// Non-blocking host eventfd signaled whenever readiness changes (data arrived, buffer space
    /// freed, EOF).
    fn wake_raw_fd(&self) -> Option<i32>;

    /// Drains the wake eventfd before sleeping in `poll`/`epoll` or blocking `send`/`recv`.
    ///
    /// Returns `true` if a pending wakeup counter was drained so callers re-check readiness and
    /// edge generations without losing wakeups between scan and sleep.
    fn drain_wake(&self) -> bool;

    /// Monotonic readiness generation counters `[in_gen, out_gen]` for edge-triggered `epoll`
    /// (`arrivals()`).
    fn wake_gen(&self) -> [u64; 2];

    /// Called on guest `shutdown(SHUT_RD / SHUT_WR / SHUT_RDWR)`.
    fn shutdown_dir(&self, read: bool, write: bool);

    /// Called when the last guest reference to the client socket drops (including `close` and
    /// `SIGKILL` teardown).
    fn close(&self);
}
