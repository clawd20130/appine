//! The inode store (the kernel/store map).
//!
//! SQLite (WAL) holds the persistent namespace: dentries, inodes and symlink targets. Regular-file data
//! is stored as host files `objects/<ino>`. A regular file's size and mtime are taken from the
//! host object file, and the other metadata (mode, uid/gid, nlink, rdev, ctime) is stored in
//! SQLite. A regular file's ctime is also taken from the object: write, truncate and utimensat
//! change the object, and when the database changes its metadata (permissions, owner, link count,
//! rename, xattrs) the object is chmodded as well, so that the host updates its ctime. The clock
//! the database column uses does not necessarily agree with the one the host filesystem stamps
//! times with (tens of milliseconds apart on virtiofs), and taking the later of the two would
//! miss changes.
//! Guest atime is independent of reads of the backing object and is stored per inode.
//! A hard link is several dentries pointing at the same ino. Tmpfs trees keep their namespace
//! in memory and allocate a private directory under `objects/` on their first regular file.
//! Object names come from inode numbers and are independent of guest path components.
//!
//! When the last link is removed, a regular file's object is deleted after this change is
//! committed (host files already open remain usable), and the inode row stays with nlink = 0 so
//! that fds that have it open can still fstat it; it is cleaned up the next time the store is
//! opened.
//!
//! Several regular files can share one object ([`Store::share`]: FICLONE, a whole-file
//! copy_file_range, an overlay copy-up), the reflink of filesystems such as btrfs and XFS at the
//! granularity of whole files. The `shared` table records each file whose data is not simply its
//! own `objects/<ino>`. It stores the object number and a saved access time marking a held file.
//! While held, the inode row supplies all guest timestamps because several files can share the
//! object's host times. Writing, truncating or mapping it shared for write first gives it an
//! object of its own ([`Store::unshare`]). Its mtime and ctime then come from that object.
//! A number some row uses as its object keeps its inode row at boot, so it is never given to a new
//! file while the object lives.
//!
//! Write transactions are committed late ([`COMMIT_DELAY`]): every commit writes the changed
//! pages into the WAL, ten times as expensive as the change itself, so metadata operations within
//! a few milliseconds are committed together; each operation is a savepoint in the transaction
//! and on error rolls back only itself. When the app is killed, at most the last few milliseconds
//! of changes are lost, and the store is still the complete state of some moment (Linux loses
//! more on power loss). While other Appine processes are also using the store, every operation
//! commits immediately. Checkpoints (writing the WAL back into the database file, which needs
//! fsync) are done by a background thread ([`wal_hook`]), not in commits, which mostly hold the
//! BKL.
//!
//! When the host loses power (or crashes), everything in the page cache is lost, and the database
//! and the objects on disk each keep only the parts that were written back. Commits write without
//! flushing (`synchronous = NORMAL`), and the host writes the WAL and the objects back
//! independently, with no guarantee of order. Three things are guaranteed
//! ([`Meta::sync_metadata`]): data and metadata the guest asked to be made durable (fsync, sync,
//! ...) really are on disk; when a rename replaces another file, the new file's data reaches the
//! disk before the rename does ([`Store::flush_replaced`], native ext4's auto_da_alloc); an object
//! is deleted only after the commit that removed its last link is on disk ([`reap`]), so when the
//! database returns to an earlier state after power loss, the object is still there.
//!
//! Path resolution and stat go through an in-memory metadata cache (dentries, including names that
//! do not exist; inode rows; symlink targets) instead of querying the database level by level.
//! Our own writes only remove the affected entries. Several Appine processes can share one store,
//! so the first 8 bytes of the `lock` file are a counter that all processes map shared: it is
//! bumped after every commit, and when the cache finds that it changed other than by its own
//! commit, the whole cache is invalidated.
//!
//! The cache can also be read without the BKL ([`Meta`]): parallel lstats (`git status`, build
//! tools) need not queue up.

use std::cell::{Cell, UnsafeCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, ffi, params};

use super::acl::{self, ACL_ACCESS, ACL_DEFAULT, AclEntry};
use crate::cell::RefCell;
use crate::cred::XATTR_NAME_CAPS;
use crate::errno::Errno;

/// Inode number.
pub type Ino = u64;

/// The root directory's inode.
pub const ROOT: Ino = 1;

/// The longest a write transaction's commit is deferred (module docs).
pub const COMMIT_DELAY: Duration = Duration::from_millis(5);

/// When this many pages not yet written back have accumulated in the WAL, the background thread
/// is asked for a checkpoint (the same as SQLite's default auto-checkpoint).
const CHECKPOINT_PAGES: c_int = 1000;

/// When the WAL grows to this many pages, the committing thread checkpoints in place so the WAL
/// is reused from the start ([`wal_hook`]).
const INLINE_CHECKPOINT_PAGES: c_int = 10 * CHECKPOINT_PAGES;

/// After writes have stopped for this long, the background thread writes back the frames left in
/// the WAL ([`reap`]).
const CHECKPOINT_QUIET: Duration = Duration::from_millis(100);

/// Backoff after a failed WAL sync in the reaper.
const REAP_RETRY_MIN: Duration = Duration::from_millis(50);
const REAP_RETRY_MAX: Duration = Duration::from_secs(1);

/// The length the WAL is truncated to when reused from the start (`journal_size_limit`), so it
/// does not keep for long the space it grew to during sustained writes.
const WAL_SIZE_LIMIT: i64 = 8 << 20;

/// Minimum `meta.db` size worth issuing background page-cache prefetch for on long-lived opens.
const META_PREFETCH_MIN: u64 = 64 << 10;

/// Upper bound on `meta.db` prefetch per open so very large stores do not thrash host RAM.
const META_PREFETCH_MAX: u64 = 32 << 20;

/// Maximum queued clean regular-file stats awaiting lazy SQLite/cache backfill from unlocked
/// [`Reader::stat`] misses.
const PENDING_OBJ_STATS_MAX: usize = 4096;

/// Batch threshold at which BKL directory/stat paths drain queued regular-file stats into SQLite.
const PENDING_OBJ_STATS_FLUSH: usize = 128;

/// Permission bits of object files on the host: only the app itself reads and writes them; the
/// permissions the guest sees are recorded in the database.
const OBJECT_MODE: u32 = 0o600;

/// The most directories recorded between two [`Store::take_changed_dirs`] calls; beyond that no
/// more are recorded (the Files app refreshes a few fewer).
const MAX_CHANGED_DIRS: usize = 256;

/// When at most this many regular files in one commit were renamed over other files, each is
/// fdatasynced; beyond that the whole filesystem is syncfsed once ([`Store::flush_replaced`]).
const FLUSH_EACH: usize = 16;

const HOST_WRITER_ACTIVE_BITS: u32 = 20;
const HOST_WRITER_ACTIVE_MASK: u64 = (1u64 << HOST_WRITER_ACTIVE_BITS) - 1;
const HOST_WRITER_EPOCH_STEP: u64 = 1u64 << HOST_WRITER_ACTIVE_BITS;

/// Per-store packed atomic host-writer counter and monotonic invalidation epoch, shared by all
/// [`Store`] handles opened against the same `store_id` (including short-lived Files app
/// handles in [`crate::vfs::browse`]).
///
/// Packing both fields into one `AtomicU64` (`(epoch << 20) | active_writers`) prevents split-load
/// races where a reader observes an old epoch before a full `host_opened`/`host_closed` cycle and
/// then observes `active == 0` afterward.
pub(crate) struct HostWriterState {
    state: AtomicU64,
}

impl HostWriterState {
    pub(crate) fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn enter(&self) {
        let prev = self
            .state
            .fetch_add(HOST_WRITER_EPOCH_STEP + 1, Ordering::AcqRel);
        debug_assert!((prev & HOST_WRITER_ACTIVE_MASK) < HOST_WRITER_ACTIVE_MASK);
    }

    #[inline]
    pub(crate) fn leave(&self) {
        let prev = self
            .state
            .fetch_add(HOST_WRITER_EPOCH_STEP - 1, Ordering::AcqRel);
        debug_assert!((prev & HOST_WRITER_ACTIVE_MASK) > 0);
    }

    /// Advances the cross-connection invalidation epoch without changing `active_writers`,
    /// ensuring peer `Machine`s and live `OverlayStatCache` readers observe shared-store commits,
    /// `write_file*`, and host-object writes/truncations.
    #[inline]
    pub(crate) fn bump(&self) {
        self.state
            .fetch_add(HOST_WRITER_EPOCH_STEP, Ordering::AcqRel);
    }

    /// Returns `Some(epoch)` when no host writer is currently open on this store, or `None` while
    /// any host writer is active.
    #[inline]
    pub(crate) fn idle_epoch(&self) -> Option<u64> {
        let s = self.state.load(Ordering::Acquire);
        (s & HOST_WRITER_ACTIVE_MASK == 0).then_some(s >> HOST_WRITER_ACTIVE_BITS)
    }
}

/// Objects the host side (the Files app) has handed out for writing ([`Store::host_opened`]): the
/// store they are in (its `objects` directory's device and inode), the object, and the path the
/// file was opened by. The other side writes such an object directly, so no other file may come
/// to share it ([`Store::host_writing`]). An open goes when the close is reported by the same path
/// ([`Store::host_closed`]), whatever happened to the file meanwhile; one whose close is never
/// reported (the close could not be watched) keeps its object out of sharing, which costs only
/// copies.
static HOST_WRITERS: Mutex<Vec<HostWriter>> = Mutex::new(Vec::new());

/// Number of entries currently in [`HOST_WRITERS`], checked on the read path without locking.
static HOST_WRITERS_COUNT: AtomicUsize = AtomicUsize::new(0);

type HostWriterStateMap = HashMap<(u64, u64), std::sync::Weak<HostWriterState>>;

/// Weak registry of per-`store_id` [`HostWriterState`]s so independent stores never interfere
/// with one another while live `Store` and short-lived `browse` handles share one state.
static HOST_WRITER_STATES: Mutex<Option<HostWriterStateMap>> = Mutex::new(None);

fn host_writer_state_for(store_id: (u64, u64)) -> Arc<HostWriterState> {
    let mut guard = HOST_WRITER_STATES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some(existing) = map.get(&store_id).and_then(std::sync::Weak::upgrade) {
        return existing;
    }
    map.retain(|_, w| w.strong_count() > 0);
    let state = Arc::new(HostWriterState::new());
    map.insert(store_id, Arc::downgrade(&state));
    state
}

/// One entry of [`HOST_WRITERS`]: the store's identity, the object, the path, and the pinned
/// per-store [`HostWriterState`].
type HostWriter = ((u64, u64), Ino, Vec<u8>, Arc<HostWriterState>);

/// The times [`Store::set_times`] sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTime {
    /// Now. For regular files the host takes it, with the same clock as the host filesystem's own
    /// timestamps (see the module docs).
    Now,
    /// A given time (nanoseconds).
    At(i64),
}

impl FileTime {
    fn resolve(self, now: i64) -> i64 {
        match self {
            FileTime::Now => now,
            FileTime::At(ns) => ns,
        }
    }

    /// (seconds, nanoseconds) to hand to the host.
    fn host(self) -> (i64, i64) {
        match self {
            FileTime::Now => appine_hal::TIME_NOW,
            FileTime::At(ns) => split_ns(ns),
        }
    }
}

/// File type bits (the high bits of `st_mode`).
pub mod mode {
    /// Type bit mask.
    pub const S_IFMT: u32 = 0o170000;
    /// Directory.
    pub const S_IFDIR: u32 = 0o040000;
    /// Regular file.
    pub const S_IFREG: u32 = 0o100000;
    /// Symbolic link.
    pub const S_IFLNK: u32 = 0o120000;
    /// Character device.
    pub const S_IFCHR: u32 = 0o020000;
    /// Block device.
    pub const S_IFBLK: u32 = 0o060000;
    /// FIFO.
    pub const S_IFIFO: u32 = 0o010000;
    /// Socket.
    pub const S_IFSOCK: u32 = 0o140000;
    /// The setuid bit.
    pub const S_ISUID: u32 = 0o4000;
    /// The setgid bit.
    pub const S_ISGID: u32 = 0o2000;
    /// The sticky bit.
    pub const S_ISVTX: u32 = 0o1000;
}

/// Linux inode flags supported by the store and shmem.
pub(crate) mod inode_flags {
    pub const IMMUTABLE: u32 = 0x10;
    pub const APPEND: u32 = 0x20;
    pub const NODUMP: u32 = 0x40;
    pub const NOATIME: u32 = 0x80;
    pub const PROTECTED: u32 = IMMUTABLE | APPEND;
    pub const STATX: u32 = PROTECTED | NODUMP;
    pub const INHERITED: u32 = NODUMP | NOATIME;
    pub const SUPPORTED: u32 = STATX | NOATIME;
}

/// The metadata of an inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stat {
    /// Inode number.
    pub ino: Ino,
    /// Type and permission bits.
    pub mode: u32,
    /// Linux inode flags, independent of mount and open flags.
    pub flags: u32,
    /// Number of hard links.
    pub nlink: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Device number (device nodes).
    pub rdev: u64,
    /// Size in bytes.
    pub size: u64,
    /// Guest access time (nanoseconds).
    pub atime_ns: i64,
    /// Creation time, absent on rows from stores predating this column.
    pub btime_ns: Option<i64>,
    /// Modification time (nanoseconds).
    pub mtime_ns: i64,
    /// Status change time (nanoseconds).
    pub ctime_ns: i64,
    /// Storage a regular file takes in 512-byte blocks, as the host reports it for the object
    /// (holes take none); `None` where there is no object, and the size stands in for it.
    pub blocks: Option<u64>,
    /// Store ACLs in kernel IDs. Synthetic files use their mode alone.
    pub(crate) access_acl: Option<Arc<[AclEntry]>>,
    pub(crate) default_acl: Option<Arc<[AclEntry]>>,
}

impl Stat {
    /// File type bits.
    pub fn kind(&self) -> u32 {
        self.mode & mode::S_IFMT
    }

    /// Whether it is a directory.
    pub fn is_dir(&self) -> bool {
        self.kind() == mode::S_IFDIR
    }

    /// Whether it is a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.kind() == mode::S_IFLNK
    }

    fn check_dentry_parent(&self) -> Result<(), Errno> {
        if !self.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        // Linux may_create rejects a deleted directory even while a cwd or open fd pins it.
        if self.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        Ok(())
    }
}

/// An entry in a directory (not including `.` and `..`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Name.
    pub name: Vec<u8>,
    /// Inode number.
    pub ino: Ino,
    /// Type and permission bits.
    pub mode: u32,
}

/// Shared, sorted directory listing returned by [`Store::readdir`].
///
/// Backed by `Arc<[DirEntry]>` so cache hits, misses, `.len()` checks, and `getdents64`
/// directory snapshots share the cached slice without cloning every entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing(Arc<[DirEntry]>);

impl DirListing {
    /// Unwraps the underlying shared entry slice.
    pub fn into_arc(self) -> Arc<[DirEntry]> {
        self.0
    }
}

impl std::ops::Deref for DirListing {
    type Target = [DirEntry];

    fn deref(&self) -> &[DirEntry] {
        &self.0
    }
}

impl AsRef<[DirEntry]> for DirListing {
    fn as_ref(&self) -> &[DirEntry] {
        &self.0
    }
}

/// Owning iterator over a [`DirListing`], cloning entries lazily without allocating a `Vec`.
pub struct DirListingIter {
    list: Arc<[DirEntry]>,
    idx: usize,
}

impl Iterator for DirListingIter {
    type Item = DirEntry;

    fn next(&mut self) -> Option<DirEntry> {
        let entry = self.list.get(self.idx)?.clone();
        self.idx += 1;
        Some(entry)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.list.len().saturating_sub(self.idx);
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for DirListingIter {}

impl IntoIterator for DirListing {
    type Item = DirEntry;
    type IntoIter = DirListingIter;

    fn into_iter(self) -> DirListingIter {
        DirListingIter {
            list: self.0,
            idx: 0,
        }
    }
}

impl<'a> IntoIterator for &'a DirListing {
    type Item = &'a DirEntry;
    type IntoIter = std::slice::Iter<'a, DirEntry>;

    fn into_iter(self) -> std::slice::Iter<'a, DirEntry> {
        self.0.iter()
    }
}

/// A held file getting an object of its own while others still share its old one
/// ([`Store::unshare`]): the caller copies `len` bytes of `from` into `to` (holes kept,
/// [`copy_object`]), with the BKL released if it likes, and then calls [`Store::finish_unshare`],
/// or [`Store::abandon_unshare`] when the copy fails.
pub struct Unshare {
    /// The file.
    pub ino: Ino,
    /// The shared object, open for reading.
    pub from: File,
    /// Its new object, empty, open for writing.
    pub to: File,
    /// How much of the data to copy (all of it, or what a truncation keeps).
    pub len: u64,
    /// The numbers of the two objects.
    objects: (Ino, Ino),
}

const SCHEMA_VERSION: i64 = 2;
// SQLite rowids stay below this range. Tmpfs and memfds allocate in [EPHEMERAL_INO_BASE,
// EPHEMERAL_INO_END) without taking a writer lock; keys >= EPHEMERAL_INO_END belong to non-store
// inotify namespaces (cgroup2, overlay, FUSE).
const EPHEMERAL_INO_BASE: Ino = 1 << 61;
const EPHEMERAL_INO_END: Ino = 1 << 62;

/// Whether `ino` lies in the in-memory ephemeral store inode range (`[1 << 61, 1 << 62)`).
#[inline]
pub(crate) const fn is_ephemeral_ino(ino: Ino) -> bool {
    ino >= EPHEMERAL_INO_BASE && ino < EPHEMERAL_INO_END
}

// The 32-byte shared mapping is followed by the boot token and two little-endian words.
// A clean shutdown records the durable generation plus one. The last word flags tmpfs
// backing directories that may need cleanup even when the boot token still matches.
const BOOT_TOKEN_OFFSET: u64 = 32;
const DURABLE_MARK_OFFSET: u64 = BOOT_TOKEN_OFFSET + 36;
const TMP_DIRTY_OFFSET: u64 = DURABLE_MARK_OFFSET + 8;
const BOOT_HEADER_LEN: usize = 52;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS inodes (
        ino      INTEGER PRIMARY KEY,
        mode     INTEGER NOT NULL,
        uid      INTEGER NOT NULL,
        gid      INTEGER NOT NULL,
        nlink    INTEGER NOT NULL,
        rdev     INTEGER NOT NULL DEFAULT 0,
        parent   INTEGER NOT NULL DEFAULT 0, -- a directory's parent directory (..)
        mtime_ns INTEGER NOT NULL DEFAULT 0, -- used only by inodes without an object
        ctime_ns INTEGER NOT NULL DEFAULT 0,
        flags INTEGER NOT NULL DEFAULT 0,
        btime_ns INTEGER,
        atime_ns INTEGER,                    -- NULL uses the original object's or row's time
        target   BLOB,                       -- the symlink's target
        obj_size INTEGER,                    -- cached host object size (NULL = stat host object)
        obj_blocks INTEGER                   -- cached host object 512 B blocks
    );
    CREATE INDEX IF NOT EXISTS inodes_zero_nlink ON inodes (ino) WHERE nlink = 0;
    CREATE TABLE IF NOT EXISTS dentries (
        parent INTEGER NOT NULL,
        name   BLOB NOT NULL,
        ino    INTEGER NOT NULL,
        PRIMARY KEY (parent, name)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS dentries_ino ON dentries (ino);
    CREATE TABLE IF NOT EXISTS xattrs (
        ino   INTEGER NOT NULL,
        name  BLOB NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (ino, name)
    ) WITHOUT ROWID;
    -- Persistent detached directories (import staging and legacy tmpfs roots): deleted at boot along with
    -- everything in them
    CREATE TABLE IF NOT EXISTS detached_roots (
        ino INTEGER PRIMARY KEY
    );
    -- Regular files whose data is in objects/<object> rather than their own objects/<ino>, or
    -- whose object other files share. A saved atime marks a held file; legacy stores used
    -- that value as the guest atime. The inode row now supplies all timestamps while held.
    CREATE TABLE IF NOT EXISTS shared (
        ino      INTEGER PRIMARY KEY,
        object   INTEGER NOT NULL,
        atime_ns INTEGER
    );
    CREATE INDEX IF NOT EXISTS shared_object ON shared (object);
    CREATE TABLE IF NOT EXISTS document_generations (
        generation INTEGER PRIMARY KEY,
        parent INTEGER NOT NULL,
        name BLOB NOT NULL,
        UNIQUE(parent, name)
    );
";

/// Per-[`Store`] dirty bits for `Store::sweep_bits`.
const SWEEP_PENDING_RELEASE: u8 = 1 << 0;
const SWEEP_LINKABLE_TMPFILES: u8 = 1 << 1;
const SWEEP_PRESENCE_BITS: u8 = SWEEP_PENDING_RELEASE | SWEEP_LINKABLE_TMPFILES;
/// Edge-triggered dirty bit set when an entry is inserted into `pending_release` or
/// `linkable_tmpfiles` (cleared at the start of `evict_unlinked_tmpfs` so unrelated syscalls skip
/// sweeping while deleted held files or linkable tmpfiles remain open or mapped).
const SWEEP_INODE_DIRTY: u8 = 1 << 2;

/// An inode store.
///
/// Not Sync: only one thread uses it at a time. The kernel's store relies on the BKL for this
/// (`Kernel` implements Send by hand), and checked builds check it with
/// [`Store::guard_with_bkl`].
pub struct Store {
    /// The database connection, used through [`Store::db`]. Must be dropped first (the WAL hook of
    /// [`Store::connect`]).
    conn: Connection,
    /// The running kernel it belongs to ([`crate::kernel::Shared::id`]); it may be used only while
    /// holding that kernel's BKL ([`Store::guard_with_bkl`]); 0 means it belongs to none.
    #[cfg(any(debug_assertions, feature = "borrow-check"))]
    owner: std::sync::atomic::AtomicUsize,
    objects: PathBuf,
    ephemeral: RefCell<EphemeralStore>,
    ephemeral_id: Cell<Option<[u8; 16]>>,
    ephemeral_dir: RefCell<Option<(PathBuf, OwnedFd)>>,
    has_adopted: Cell<bool>,
    /// The store's identity across connections (`(st_dev, st_ino)` of `objects/`).
    store_id: (u64, u64),
    /// The `lock` file in the store directory. Every process using the store holds a shared lock
    /// on it, and deleted inodes are cleaned up only under exclusive use: other processes may still
    /// have them open.
    lock: File,
    /// Whether this connection has registered in the shared active-user count.
    joined: bool,
    /// The metadata cache, the commit counter and the `objects` directory.
    meta: Arc<Meta>,
    /// Inside an operation ([`Store::transaction`]): what is queried may be content its rollback
    /// would undo, so it is not filled into the cache. The cache is still read: entries this
    /// operation changed were removed when they were changed ([`Store::touch_name`]), and what
    /// remains agrees with the database.
    writing: Cell<bool>,
    /// Inside [`Store::snapshot`]: Some(None) before the read transaction has started, and
    /// Some(Some(n)) with the commit count at its start.
    snapshot_at: Cell<Option<Option<u64>>>,
    /// When the deferred write transaction started; None when no write transaction is open.
    pending: Cell<Option<Instant>>,
    /// The longest a write transaction is deferred ([`COMMIT_DELAY`]). Longer in tests: on a slow
    /// machine one operation of a debug build can take over 5 ms and be committed on the spot,
    /// hiding the deferred state.
    delay: Duration,
    /// Objects whose last link has been removed, to be deleted after the write transaction
    /// commits.
    doomed: RefCell<Vec<Ino>>,
    /// Regular files in the write transaction that were renamed over other files: their data is
    /// made durable before the commit ([`Store::flush_replaced`]).
    replaced: RefCell<Vec<Ino>>,
    /// Objects created inside the active savepoint ([`Op`]): unlinked on savepoint rollback so
    /// failed operations do not leak orphan object files on disk.
    created: RefCell<Vec<Ino>>,
    /// Objects from completed operations in this connection's uncommitted transaction.
    tx_created: RefCell<Vec<Ino>>,
    /// Directories whose dentries changed ([`Store::take_changed_dirs`]); not recorded when None.
    changed_dirs: RefCell<Option<std::collections::BTreeSet<Ino>>>,
    /// Called when a commit starts being deferred: wakes the thread that commits when it is due
    /// ([`Store::commit_due`]).
    waker: RefCell<Option<Box<dyn Fn()>>>,
    /// The background thread that deletes objects ([`reap`]).
    reaper: RefCell<Option<JoinHandle<()>>>,
    reaper_enabled: bool,
    reaper_failed: Cell<bool>,
    db_path: PathBuf,
    /// Cleared the on-disk durability marker before this session's first persistent write.
    lock_marked_dirty: Cell<bool>,
    changes_at_begin: Cell<u64>,
    /// The outer Op still needs a SQLite savepoint if it accesses persistent metadata.
    lazy_savepoint: Cell<bool>,
    /// Changes in the pending SQL transaction. Structural changes subsume implicit atime.
    dirty_meta_pending: RefCell<Map<Ino, bool>>,
    meta_undo: RefCell<Vec<(Ino, Option<bool>)>>,
    /// Latest local commit touching each inode (all metadata, structural metadata).
    meta_commits: RefCell<Map<Ino, (u64, u64)>>,
    /// Foreign commits and discarded per-inode history must be covered by any fsync.
    meta_commits_floor: Cell<u64>,
    last_seen_commit: Cell<u64>,
    /// Committed deletions waiting for a successful WAL sync when the thread was not started.
    inline_pending: RefCell<Vec<Ino>>,
    /// What goes into the cache after this operation succeeds ([`Fill`]).
    fills: RefCell<Vec<Fill>>,
    /// Inodes that may have a writable shared mapping (or are anonymous memfds), so their host
    /// object's mtime/ctime can advance via dirty-page writeback without a syscall into the store.
    /// Kept outside [`Cache`] because a mapping outlives cache clears.
    writable_maps: RefCell<HashSet<Ino>>,
    /// Per-`store_id` host-writer count and epoch shared across connections to this store.
    host_writers: Arc<HostWriterState>,
    /// Inodes whose backing or held state changed on this connection. Rollback or the
    /// size cap can discard this history (`None`), forcing reconciliation on every pin.
    changed_backings: RefCell<Option<HashSet<Ino>>>,
    /// Deleted regular files whose `shared` row was kept at unlink/rename because they might still
    /// be open or mapped: released once nothing in the kernel references them (`Store::release`).
    pending_release: RefCell<HashSet<Ino>>,
    /// Unlinked ephemeral inodes (such as `memfd`s) whose last descriptor closed while still
    /// mapped; checked on ephemeral unmap/exit rather than every syscall.
    mapped_ephemeral: RefCell<HashSet<Ino>>,
    /// Unlinked `O_TMPFILE` regular files opened without `O_EXCL` (Linux's `I_LINKABLE`): their
    /// host objects stay on disk until linked once by [`Store::link`] or reaped by
    /// [`Store::release_tmpfile`] after the last guest reference closes.
    linkable_tmpfiles: RefCell<HashSet<Ino>>,
    /// Bitmask mirroring `!pending_release.is_empty()` ([`SWEEP_PENDING_RELEASE`]) and
    /// `!linkable_tmpfiles.is_empty()` ([`SWEEP_LINKABLE_TMPFILES`]) so `post_syscall_sweeps` and
    /// `evict_unlinked_tmpfs` skip borrowing either `RefCell` when nothing is pending.
    sweep_bits: Cell<u8>,
    /// Previous linkability at each change in the pending transaction, in operation order.
    tmpfile_undo: RefCell<Vec<(Ino, bool)>>,
    /// Persistent regular inodes created, opened for write, mapped writable, or whose host object
    /// metadata was mutated in this store session: never lazily backfilled into SQLite `obj_size`
    /// while live so an active writable fd or mapping cannot race a backfill across a crash.
    dirty_objects: RefCell<HashSet<Ino>>,
    /// Set once `dirty_objects` reaches [`Cache::MAX_ENTRIES`] so the set stays bounded.
    dirty_all: Cell<bool>,
}

pub(crate) struct MappingObject {
    pub file: File,
    /// An earlier open description may still refer to a different backing object.
    pub reconcile: bool,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum CleanupStep {
    WaitingForShared,
    BeforeCommit,
    BeforeSync,
    Unlinked(Ino),
}

fn unlock_file(fd: std::os::fd::RawFd) -> Result<(), Errno> {
    loop {
        // SAFETY: flock takes a file descriptor and no pointers.
        if unsafe { libc::flock(fd, libc::LOCK_UN) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(io_err(err));
        }
    }
}

impl Store {
    pub fn dbt_cache_dir(&self) -> PathBuf {
        self.objects.with_file_name("dbt-cache")
    }

    // ---- Opening and boot cleanup ----

    /// Creates a new store, containing only the root directory, in empty (or nonexistent)
    /// directory `dir`.
    pub fn create(dir: &Path) -> Result<Store, Errno> {
        fs::create_dir_all(dir.join("objects")).map_err(io_err)?;
        let lock = Self::open_lock(dir)?;
        appine_hal::flock(lock.as_raw_fd(), true, true).map_err(Errno)?;
        if dir.join("meta.db").exists() {
            return Err(Errno::EEXIST);
        }
        Self::clear_durable_mark(&lock)?;
        let mut store = Self::connect_with_lock(dir, COMMIT_DELAY, lock, true, true)?;
        let now = now_ns();
        store
            .db()
            .execute(
                "INSERT INTO inodes (ino, mode, uid, gid, nlink, parent, btime_ns, atime_ns, mtime_ns, ctime_ns)
                 VALUES (?1, ?2, 0, 0, 2, ?1, ?3, ?3, ?3, ?3)",
                params![ROOT, mode::S_IFDIR | 0o755, now],
            )
            .map_err(db_err)?;
        if let Some(token) = Self::boot_token() {
            let mut header = [0u8; BOOT_HEADER_LEN];
            header[..36].copy_from_slice(token);
            store
                .lock
                .write_all_at(&header, BOOT_TOKEN_OFFSET)
                .map_err(io_err)?;
        }
        store.join_and_downgrade()?;
        Ok(store)
    }

    /// Opens an existing store. When no other process is using it (the equivalent of boot),
    /// empties the directories in `volatile` (paths relative to the root directory, such as
    /// `dev/shm`: on Linux they are tmpfs) and cleans up deleted inodes left by the last run.
    pub fn open(dir: &Path, volatile: &[&[u8]]) -> Result<Store, Errno> {
        Self::open_with_options(dir, volatile, COMMIT_DELAY, true)
    }

    /// Opens an existing store for short-lived host work (configuration reads/writes and the Files
    /// app browse API) without spawning a background `objects-reaper` thread; any doomed objects
    /// are reaped inline after WAL sync, and SQLite keeps its own auto-checkpoint.
    pub fn open_short(dir: &Path) -> Result<Store, Errno> {
        Self::open_with_options(dir, &[], COMMIT_DELAY, false)
    }

    #[cfg(test)]
    fn open_with_delay(dir: &Path, volatile: &[&[u8]], delay: Duration) -> Result<Store, Errno> {
        Self::open_with_options(dir, volatile, delay, true)
    }

    fn open_with_options(
        dir: &Path,
        volatile: &[&[u8]],
        delay: Duration,
        with_reaper: bool,
    ) -> Result<Store, Errno> {
        if !dir.join("meta.db").exists() {
            return Err(Errno::ENOENT);
        }
        let store = Self::connect_with_options(dir, delay, with_reaper)?.finish_open(
            volatile,
            #[cfg(test)]
            |_, _| Ok(()),
        )?;
        if with_reaper {
            Self::prefetch_meta_db(&store.db_path);
        }
        Ok(store)
    }

    /// Best-effort asynchronous readahead of `meta.db` on long-lived opens so cold directory
    /// traversals avoid dozens of synchronous 4 KiB B-tree page reads.
    fn prefetch_meta_db(path: &Path) {
        let Ok(file) = File::open(path) else {
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        let len = meta.len();
        if len < META_PREFETCH_MIN {
            return;
        }
        let prefetch_len = len.min(META_PREFETCH_MAX) as i64;
        let _ = std::thread::Builder::new()
            .name("store-warmup".into())
            .spawn(move || {
                let _ = appine_hal::fadvise(
                    file.as_raw_fd(),
                    0,
                    prefetch_len,
                    libc::POSIX_FADV_WILLNEED,
                );
            });
    }

    fn finish_open(
        mut self,
        volatile: &[&[u8]],
        #[cfg(test)] mut on_cleanup: impl FnMut(&Store, CleanupStep) -> Result<(), Errno>,
    ) -> Result<Store, Errno> {
        let fd = self.lock.as_raw_fd();
        let mut backoff = Duration::ZERO;
        loop {
            match appine_hal::flock(fd, true, false) {
                Ok(()) => break,
                Err(libc::EWOULDBLOCK) => {}
                Err(e) => return Err(Errno(e)),
            }
            #[cfg(test)]
            on_cleanup(&self, CleanupStep::WaitingForShared)?;
            appine_hal::flock(fd, false, true).map_err(Errno)?;
            if self.meta.commits.active_users() > 0 {
                // Joining ends write deferral. Wait for any earlier deferred transaction.
                if self.join() > 0 {
                    self.exec("BEGIN IMMEDIATE")?;
                    self.exec("COMMIT")?;
                }
                self.ensure_schema()?;
                return Ok(self);
            }

            // The exclusive opener failed or the last user left. Let a waiter take LOCK_EX.
            unlock_file(fd)?;
            if backoff.is_zero() {
                std::thread::yield_now();
                backoff = Duration::from_micros(100);
            } else {
                std::thread::sleep(backoff);
                backoff = (2 * backoff).min(Duration::from_millis(2));
            }
        }

        self.finish_exclusive_open(
            volatile,
            #[cfg(test)]
            on_cleanup,
        )
    }

    fn finish_exclusive_open(
        mut self,
        volatile: &[&[u8]],
        #[cfg(test)] mut on_cleanup: impl FnMut(&Store, CleanupStep) -> Result<(), Errno>,
    ) -> Result<Store, Errno> {
        self.meta.commits.reset_users();
        let migrated = self.ensure_schema()?;
        let token = Self::boot_token();
        let mut header = [0; BOOT_HEADER_LEN];
        let n = self
            .lock
            .read_at(&mut header, BOOT_TOKEN_OFFSET)
            .map_err(io_err)?;
        let matched = n >= 36 && token.is_some_and(|t| t == &header[..36]);
        let durable_mark = u64::from_le_bytes(header[36..44].try_into().unwrap());
        let ephemeral_dirty = header[44..].iter().any(|&b| b != 0);
        if !matched {
            Self::clear_durable_mark(&self.lock)?;
            self.recover_objects()?;
        } else if ephemeral_dirty {
            self.remove_ephemeral_dirs()?;
        }
        let lost = self.remove_lost_objects()?;
        // After an unclean shutdown followed by a host reboot/power cut, a host object write may
        // have reached storage while the WAL frame clearing its cached `obj_size` did not.
        let clear_cached_stats =
            !(matched || (n >= 44 && durable_mark == self.meta.commits.get() + 1));
        let (dirs, cleanup) = self.snapshot(|s| {
            let dirs = volatile
                .iter()
                .filter_map(|path| s.nonempty_dir(path).transpose())
                .collect::<Result<Vec<_>, _>>()?;
            s.begin_read()?;
            // Match remove_detached_dirs and remove_orphans, including shared backing objects.
            let cleanup = !dirs.is_empty()
                || !self.doomed.borrow().is_empty()
                || self
                    .db()
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM detached_roots)
                OR EXISTS(SELECT 1 FROM inodes WHERE nlink = 0 AND ino NOT IN (SELECT object FROM shared))
                OR EXISTS(SELECT 1 FROM shared s LEFT JOIN inodes i ON i.ino = s.ino
                          WHERE i.nlink IS NULL OR i.nlink = 0)
                OR (?1 AND EXISTS(SELECT 1 FROM inodes WHERE obj_size IS NOT NULL))",
                        params![clear_cached_stats],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(db_err)?;
            Ok((dirs, cleanup))
        })?;
        if !migrated
            && !cleanup
            && matched
            && !lost
            && n >= 44
            && durable_mark == self.meta.commits.get() + 1
        {
            self.meta.mark_durable(self.meta.commits.get());
            if ephemeral_dirty {
                self.lock
                    .write_all_at(&[0; 8], TMP_DIRTY_OFFSET)
                    .map_err(io_err)?;
            }
            self.join_and_downgrade()?;
            return Ok(self);
        }
        let to_unlink = if cleanup {
            let objects = self.persistent_transaction(|s| {
                for dir in dirs {
                    s.remove_contents(dir)?;
                }
                s.remove_detached_dirs()?;
                if clear_cached_stats {
                    s.db()
                        .execute(
                            "UPDATE inodes SET obj_size = NULL, obj_blocks = NULL
                             WHERE obj_size IS NOT NULL",
                            [],
                        )
                        .map_err(db_err)?;
                }
                let to_unlink = s.remove_orphans()?;
                if !to_unlink.is_empty() {
                    // An overdue operation can commit as soon as this closure returns. Leave
                    // the token absent until every post-commit unlink has finished.
                    s.lock.set_len(BOOT_TOKEN_OFFSET).map_err(io_err)?;
                }
                #[cfg(test)]
                on_cleanup(s, CleanupStep::BeforeCommit)?;
                Ok(to_unlink)
            })?;
            self.commit()?;
            objects
        } else {
            HashSet::new()
        };
        self.pending_release.borrow_mut().clear();
        self.set_sweep_bit(SWEEP_PENDING_RELEASE, false);
        // Even an empty cleanup may follow a prior run's unsynced change of shared object.
        #[cfg(test)]
        on_cleanup(&self, CleanupStep::BeforeSync)?;
        self.meta.sync_metadata()?;
        // Keep exclusive use until a new file can safely reuse any freed number.
        for ino in to_unlink {
            self.remove_object(ino)?;
            #[cfg(test)]
            on_cleanup(&self, CleanupStep::Unlinked(ino))?;
        }
        if let Some(token) = token {
            header[..36].copy_from_slice(token);
            header[36..44].copy_from_slice(&(self.meta.commits.get() + 1).to_le_bytes());
            header[44..].fill(0);
            self.lock
                .write_all_at(&header, BOOT_TOKEN_OFFSET)
                .map_err(io_err)?;
            self.lock_marked_dirty.set(false);
        }
        self.join_and_downgrade()?;
        Ok(self)
    }

    fn join_and_downgrade(&mut self) -> Result<(), Errno> {
        self.join();
        appine_hal::flock(self.lock.as_raw_fd(), false, true).map_err(Errno)
    }

    fn join(&mut self) -> u32 {
        let users = self.meta.commits.join();
        self.joined = true;
        users
    }

    fn open_lock(dir: &Path) -> Result<File, Errno> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))
            .map_err(io_err)
    }

    #[cfg(test)]
    fn connect(dir: &Path, delay: Duration) -> Result<Store, Errno> {
        Self::connect_with_options(dir, delay, true)
    }

    fn connect_with_options(
        dir: &Path,
        delay: Duration,
        with_reaper: bool,
    ) -> Result<Store, Errno> {
        let lock = Self::open_lock(dir)?;
        Self::connect_with_lock(dir, delay, lock, with_reaper, false)
    }

    fn connect_with_lock(
        dir: &Path,
        delay: Duration,
        lock: File,
        with_reaper: bool,
        creating: bool,
    ) -> Result<Store, Errno> {
        let db = Connection::open(dir.join("meta.db")).map_err(db_err)?;
        db.pragma_update(None, "synchronous", "NORMAL")
            .map_err(db_err)?;
        db.pragma_update(None, "journal_size_limit", WAL_SIZE_LIMIT)
            .map_err(db_err)?;
        // Several Appine processes can use the same store at once: wait for others' write
        // transactions to end instead of failing at once
        db.busy_timeout(Duration::from_secs(10)).map_err(db_err)?;
        // Metadata operations are very frequent: every statement is compiled only once
        db.set_prepared_statement_cache_capacity(64);
        // Map the shared header through its own open file description so a surviving Meta
        // VMA cannot retain Store::lock's flock on Linux filesystems after Store drops.
        let commits = Commits::open(&Self::open_lock(dir)?)?;
        let objects_dir = appine_hal::open_dir(&dir.join("objects")).map_err(Errno)?;
        let objects_st = appine_hal::fstat(objects_dir.as_raw_fd()).map_err(Errno)?;
        let store_id = (objects_st.st_dev, objects_st.st_ino);
        let current = commits.get();
        let meta = Arc::new(Meta {
            lock: RwLock::new(()),
            cache: UnsafeCell::new(Cache {
                generation: commits.get(),
                ..Cache::default()
            }),
            commits,
            mutations: AtomicU64::new(0),
            obj_mutations: AtomicU64::new(0),
            store_id,
            objects_dir,
            reaper: Reaper::default(),
            // Meta can outlive Store. Its syncfs descriptor must not retain the store's flock.
            fs: File::open(dir.join("lock")).map_err(io_err)?,
            wal: dir.join("meta.db-wal"),
            wal_sync: Mutex::new(None),
            durable: AtomicU64::new(0),
            pending_obj_stats: Mutex::new(Vec::new()),
            pending_obj_stats_count: AtomicUsize::new(0),
            #[cfg(test)]
            syncs: AtomicU64::new(0),
            #[cfg(test)]
            fail_sync_metadata: AtomicBool::new(false),
            #[cfg(test)]
            sync_failures: AtomicU64::new(0),
            #[cfg(test)]
            flushes: AtomicU64::new(0),
            #[cfg(test)]
            accessed_stats: AtomicU64::new(0),
            #[cfg(test)]
            host_stats: AtomicU64::new(0),
            #[cfg(test)]
            open_stats: AtomicU64::new(0),
        });
        if with_reaper {
            // SAFETY: conn is dropped before the Arc which owns the hook context.
            unsafe {
                ffi::sqlite3_wal_hook(
                    db.handle(),
                    Some(wal_hook),
                    Arc::as_ptr(&meta).cast_mut().cast(),
                );
            }
        }
        let mut store = Store {
            conn: db,
            #[cfg(any(debug_assertions, feature = "borrow-check"))]
            owner: std::sync::atomic::AtomicUsize::new(0),
            objects: dir.join("objects"),
            ephemeral: RefCell::new(EphemeralStore {
                next_ino: EPHEMERAL_INO_BASE,
                ..Default::default()
            }),
            ephemeral_id: Cell::new(None),
            ephemeral_dir: RefCell::new(None),
            has_adopted: Cell::new(false),
            store_id,
            lock,
            joined: false,
            meta,
            reaper: RefCell::new(None),
            reaper_enabled: with_reaper,
            reaper_failed: Cell::new(false),
            db_path: dir.join("meta.db"),
            lock_marked_dirty: Cell::new(false),
            changes_at_begin: Cell::new(0),
            lazy_savepoint: Cell::new(false),
            dirty_meta_pending: RefCell::default(),
            meta_undo: RefCell::default(),
            meta_commits: RefCell::default(),
            meta_commits_floor: Cell::new(current),
            last_seen_commit: Cell::new(current),
            inline_pending: RefCell::default(),
            writing: Cell::new(false),
            snapshot_at: Cell::new(None),
            pending: Cell::new(None),
            delay,
            doomed: RefCell::default(),
            replaced: RefCell::default(),
            created: RefCell::default(),
            tx_created: RefCell::default(),
            changed_dirs: RefCell::new(None),
            waker: RefCell::new(None),
            fills: RefCell::default(),
            writable_maps: RefCell::default(),
            host_writers: host_writer_state_for(store_id),
            changed_backings: RefCell::new(Some(HashSet::new())),
            pending_release: RefCell::default(),
            mapped_ephemeral: RefCell::default(),
            linkable_tmpfiles: RefCell::default(),
            sweep_bits: Cell::new(0),
            tmpfile_undo: RefCell::default(),
            dirty_objects: RefCell::default(),
            dirty_all: Cell::new(false),
        };
        if creating {
            store.ensure_schema()?;
        }
        Ok(store)
    }

    /// A waiting opener must read user_version after flock admission so it sees the exclusive
    /// opener's migration. Version 1 installs the zero-link index used by the boot orphan probe.
    fn ensure_schema(&mut self) -> Result<bool, Errno> {
        let db = &mut self.conn;
        let journal: String = db
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .map_err(db_err)?;
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(db_err)?;
        if version > SCHEMA_VERSION {
            return Err(Errno::EINVAL);
        }
        let wal = journal.eq_ignore_ascii_case("wal");
        if wal && version == SCHEMA_VERSION {
            return Ok(false);
        }
        Self::clear_durable_mark(&self.lock)?;
        if !wal {
            db.pragma_update(None, "journal_mode", "WAL")
                .map_err(db_err)?;
        }
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute_batch(SCHEMA).map_err(db_err)?;
        let has_column = |db: &Connection, name: &str| {
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('inodes') WHERE name = ?1)",
                [name],
                |r| r.get::<_, bool>(0),
            )
            .map_err(db_err)
        };
        if !has_column(&tx, "atime_ns")? {
            tx.execute_batch(
                "ALTER TABLE inodes ADD COLUMN atime_ns INTEGER;
                 UPDATE inodes SET atime_ns = shared.atime_ns FROM shared
                 WHERE inodes.ino = shared.ino AND shared.atime_ns IS NOT NULL;",
            )
            .map_err(db_err)?;
        }
        if !has_column(&tx, "btime_ns")? {
            tx.execute_batch("ALTER TABLE inodes ADD COLUMN btime_ns INTEGER")
                .map_err(db_err)?;
        }
        if !has_column(&tx, "flags")? {
            tx.execute_batch("ALTER TABLE inodes ADD COLUMN flags INTEGER NOT NULL DEFAULT 0")
                .map_err(db_err)?;
        }
        if !has_column(&tx, "obj_size")? {
            tx.execute_batch("ALTER TABLE inodes ADD COLUMN obj_size INTEGER")
                .map_err(db_err)?;
        }
        if !has_column(&tx, "obj_blocks")? {
            tx.execute_batch("ALTER TABLE inodes ADD COLUMN obj_blocks INTEGER")
                .map_err(db_err)?;
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        self.lock_marked_dirty.set(true);
        Ok(true)
    }

    fn clear_durable_mark(lock: &File) -> Result<(), Errno> {
        if lock.metadata().map_err(io_err)?.len() > DURABLE_MARK_OFFSET {
            lock.write_all_at(&0u64.to_le_bytes(), DURABLE_MARK_OFFSET)
                .map_err(io_err)?;
        }
        Ok(())
    }

    fn mark_write_started(&self) -> Result<(), Errno> {
        if !self.lock_marked_dirty.get() {
            Self::clear_durable_mark(&self.lock)?;
            self.lock_marked_dirty.set(true);
        }
        Ok(())
    }

    fn boot_token() -> Option<&'static [u8; 36]> {
        // Repeated DocumentsProvider opens on an idle store must not enumerate the rootfs.
        // If Android hides boot_id, a process-local token also changes across a power cut.
        static BOOT: std::sync::OnceLock<Option<[u8; 36]>> = std::sync::OnceLock::new();
        BOOT.get_or_init(|| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .ok()
                .and_then(|id| id.trim().as_bytes().try_into().ok())
                .or_else(|| {
                    let mut token = [0; 36];
                    appine_hal::fill_random(&mut token).ok()?;
                    Some(token)
                })
        })
        .as_ref()
    }

    /// Reconcile after a host reboot or interrupted boot cleanup. A power cut can persist
    /// objects or the cleared allocation range ahead of the WAL commit.
    fn recover_objects(&self) -> Result<(), Errno> {
        let mut stmt = self
            .db()
            .prepare(
                "SELECT COALESCE(s.object, i.ino) FROM inodes i LEFT JOIN shared s ON i.ino = s.ino
             WHERE (i.mode & ?1) = ?2",
            )
            .map_err(db_err)?;
        let live = stmt
            .query_map(params![mode::S_IFMT, mode::S_IFREG], |r| r.get::<_, Ino>(0))
            .map_err(db_err)?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(db_err)?;
        for entry in fs::read_dir(&self.objects).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b"tmp-") {
                Self::remove_tmp_dir(&entry)?;
                continue;
            }
            let Some(ino) = name.to_str().and_then(|n| n.parse::<Ino>().ok()) else {
                continue;
            };
            if !live.contains(&ino) && name.to_str() == Some(&ino.to_string()) {
                self.meta.sync_metadata()?;
                self.remove_object(ino)?;
            }
        }

        Ok(())
    }

    fn remove_ephemeral_dirs(&self) -> Result<(), Errno> {
        for entry in fs::read_dir(&self.objects).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            if entry.file_name().as_encoded_bytes().starts_with(b"tmp-") {
                Self::remove_tmp_dir(&entry)?;
            }
        }
        Ok(())
    }

    fn remove_tmp_dir(entry: &fs::DirEntry) -> Result<(), Errno> {
        if entry.file_type().map_err(io_err)?.is_dir() {
            fs::remove_dir_all(entry.path()).map_err(io_err)?;
        }
        Ok(())
    }

    /// Retire the SAF IDs that traverse this dentry, in the same transaction as its removal.
    pub(super) fn retire_document(&self, parent: Ino, name: &[u8]) -> Result<(), Errno> {
        self.materialize_savepoint()?;
        self.db()
            .prepare_cached(
                "INSERT OR REPLACE INTO document_generations(parent,name) VALUES (?1,?2)",
            )
            .and_then(|mut st| st.execute(params![parent, name]))
            .map_err(db_err)?;
        Ok(())
    }

    pub(super) fn has_retired_documents(&self) -> Result<bool, Errno> {
        self.begin_read()?;
        self.db()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM document_generations)",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    pub(super) fn document_generation(&self, parent: Ino, name: &[u8]) -> Result<u64, Errno> {
        self.materialize_savepoint()?;
        self.db()
            .prepare_cached(
                "SELECT generation FROM document_generations WHERE parent = ?1 AND name = ?2",
            )
            .and_then(|mut st| st.query_row(params![parent, name], |r| r.get(0)))
            .optional()
            .map(|g| g.unwrap_or(0))
            .map_err(db_err)
    }

    /// Deletes the objects left by inodes lost last time before they could be committed
    /// ([`Commits::fresh`]).
    fn remove_lost_objects(&self) -> Result<bool, Errno> {
        let mut lost = false;
        let (lo, hi) = self.meta.commits.fresh();
        let range = lo.load(Ordering::SeqCst)..=hi.load(Ordering::SeqCst);
        if *range.start() != 0 {
            for ino in range {
                if self.query_row(ino) == Err(Errno::ENOENT) && !self.object_used(ino)? {
                    lost = true;
                    self.remove_object(ino)?;
                }
            }
            lo.store(0, Ordering::SeqCst);
            hi.store(0, Ordering::SeqCst);
        }
        Ok(lost)
    }

    /// Finds a volatile directory with entries to remove during exclusive boot cleanup.
    fn nonempty_dir(&self, path: &[u8]) -> Result<Option<Ino>, Errno> {
        let mut dir = ROOT;
        for name in path.split(|&b| b == b'/') {
            match self.lookup(dir, name)? {
                Some(ino) => dir = ino,
                None => return Ok(None),
            }
        }
        if !self.stat_row(dir)?.is_dir() {
            return Ok(None);
        }
        Ok((!self.is_empty_dir(dir)?).then_some(dir))
    }

    fn remove_contents(&self, dir: Ino) -> Result<(), Errno> {
        for e in self.readdir(dir)?.iter() {
            if e.mode & mode::S_IFMT == mode::S_IFDIR {
                self.remove_contents(e.ino)?;
                self.rmdir(dir, &e.name)?;
            } else {
                self.unlink(dir, &e.name)?;
            }
        }
        Ok(())
    }

    /// Deletes the directories left by the last run that do not hang under the root directory
    /// ([`Store::create_detached_dir`]).
    fn remove_detached_dirs(&self) -> Result<(), Errno> {
        let roots: Vec<Ino> = {
            let mut stmt = self
                .db()
                .prepare("SELECT ino FROM detached_roots")
                .map_err(db_err)?;
            let rows = stmt.query_map([], |r| r.get(0)).map_err(db_err)?;
            rows.collect::<Result<_, _>>().map_err(db_err)?
        };
        for ino in roots {
            self.remove_detached_dir(ino)?;
        }
        Ok(())
    }

    /// Deletes zero-link rows and collects objects to unlink after the cleanup commit is durable.
    /// A surviving share keeps its object's inode row so the number cannot be reused.
    fn remove_orphans(&self) -> Result<HashSet<Ino>, Errno> {
        let query = |sql: &str| -> Result<Vec<(Ino, u32)>, Errno> {
            let mut stmt = self.db().prepare(sql).map_err(db_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            rows.collect::<Result<_, _>>().map_err(db_err)
        };
        let released = query(
            "SELECT s.object, 0 FROM shared s LEFT JOIN inodes i ON i.ino = s.ino
             WHERE i.nlink IS NULL OR i.nlink = 0",
        )?;
        if !released.is_empty() {
            self.exec(
                "DELETE FROM shared WHERE ino NOT IN (SELECT ino FROM inodes WHERE nlink > 0)",
            )?;
            self.clear_cache(None);
        }
        let orphans = query(
            "SELECT ino, mode FROM inodes
             WHERE nlink = 0 AND ino NOT IN (SELECT object FROM shared)",
        )?;
        let mut to_unlink: HashSet<Ino> = orphans
            .iter()
            .filter(|&&(_, m)| m & mode::S_IFMT == mode::S_IFREG)
            .map(|&(ino, _)| ino)
            .collect();
        for &(object, _) in &released {
            if to_unlink.contains(&object) || self.object_used(object)? {
                continue;
            }
            // A live inode's old object is garbage only if the file now uses a different
            // object. A plain file still uses its number even without a shared row.
            let garbage = match self.query_row(object) {
                Ok((st, d)) => st.nlink > 0 && d.listed(object),
                Err(Errno::ENOENT) => true,
                Err(e) => return Err(e),
            };
            if garbage {
                to_unlink.insert(object);
            }
        }
        for (ino, _) in orphans {
            self.db()
                .prepare_cached("DELETE FROM inodes WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino]))
                .map_err(db_err)?;
            self.touch_ino(ino);
            self.db()
                .prepare_cached("DELETE FROM xattrs WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino]))
                .map_err(db_err)?;
            self.touch_file_caps();
            self.touch_acl_inos();
        }
        // An unlinked, settled file may have already dropped the last shared row for a
        // foreign object. Only doomed still records that number. Keep it away from the reaper.
        to_unlink.extend(self.doomed.borrow_mut().drain(..));
        Ok(to_unlink)
    }

    /// From now on this store belongs to running kernel `kernel` ([`crate::kernel::Shared::id`])
    /// and may be used only while holding its BKL. In checked builds (debug builds and the
    /// `borrow-check` feature, the same as for [`crate::cell`]), using the database connection or
    /// the metadata cache without holding this BKL is treated as a kernel bug: two threads using
    /// one connection at once at best make rusqlite's statement cache panic, and at worst corrupt
    /// the SQLite connection state (rusqlite has SQLite run without locking). This catches it
    /// without having to hit the race. In release builds it does nothing.
    pub(crate) fn guard_with_bkl(&self, kernel: usize) {
        #[cfg(any(debug_assertions, feature = "borrow-check"))]
        self.owner.store(kernel, Ordering::Relaxed);
        #[cfg(not(any(debug_assertions, feature = "borrow-check")))]
        let _ = kernel;
    }

    #[inline]
    pub(crate) fn is_ephemeral(&self, ino: Ino) -> bool {
        self.check_owner();
        is_ephemeral_ino(ino)
            || (self.has_adopted.get() && self.ephemeral.borrow().adopted.contains(&ino))
    }

    /// Identifies this tmpfs inode namespace in overlay origin handles. Allocate the ID
    /// on first use so opening a Store needs no extra host calls.
    pub(super) fn ephemeral_id(&self) -> Result<[u8; 16], Errno> {
        if let Some(id) = self.ephemeral_id.get() {
            return Ok(id);
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut id = [0; 16];
        if appine_hal::fill_random(&mut id[..8]).is_err() {
            use std::io::Read;
            File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut id[..8]))
                .map_err(io_err)?;
        }
        id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        self.ephemeral_id.set(Some(id));
        Ok(id)
    }

    #[cfg(test)]
    pub(super) fn boot_activity(&self) -> (u64, u64, u64, bool) {
        (
            self.meta.commits.get(),
            self.db().total_changes(),
            self.meta.syncs.load(Ordering::Relaxed),
            self.reaper.borrow().is_some(),
        )
    }

    // ---- Reads ----

    /// Runs `f` in one read transaction, whose queries see the same snapshot and share one round
    /// of locking: in WAL mode, every statement opening and closing its own read transaction takes
    /// and releases fcntl locks and checks the file length, which costs more than the query itself
    /// when a path is resolved level by level. The read transaction starts only at the first cache
    /// miss, and when everything hits the database is not touched. Runs `f` directly when already
    /// in a transaction.
    pub fn snapshot<T>(&self, f: impl FnOnce(&Store) -> Result<T, Errno>) -> Result<T, Errno> {
        if self.writing.get() || !self.db().is_autocommit() || self.snapshot_at.get().is_some() {
            return f(self);
        }
        self.snapshot_at.set(Some(None));
        let r = f(self);
        if self.pending.get().is_some() {
            self.snapshot_at.set(None);
            if r.is_ok() {
                self.commit()?;
            } else {
                self.pending.set(None);
                self.rollback_pending()?;
            }
            return r;
        }
        if self.snapshot_at.get().flatten().is_some() {
            // Committing a read-only transaction only releases the read lock
            let _ = self.exec(if r.is_ok() { "COMMIT" } else { "ROLLBACK" });
        }
        self.snapshot_at.set(None);
        r
    }

    /// Looks up `name` in directory `parent`.
    pub fn lookup(&self, parent: Ino, name: &[u8]) -> Result<Option<Ino>, Errno> {
        if self.is_ephemeral(parent) {
            return Ok(self
                .ephemeral
                .borrow()
                .inode(parent)?
                .dentries
                .get(name)
                .copied());
        }

        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.lookup(parent, name)) {
            return Ok(hit);
        }
        self.begin_read()?;
        let found = self
            .db()
            .prepare_cached("SELECT ino FROM dentries WHERE parent = ?1 AND name = ?2")
            .and_then(|mut st| st.query_row(params![parent, name], |row| row.get(0)))
            .optional()
            .map_err(db_err)?;
        if generation.is_some_and(|g| self.may_fill(g)) {
            self.update(|c| c.insert_dentry(parent, name.to_vec(), found));
        }
        Ok(found)
    }

    /// One name in directory `parent` pointing at `ino` (for getcwd; opening a relative path also
    /// needs the absolute path, see `display_path` in `syscall::fs`, hence the caching).
    pub fn name_of(&self, parent: Ino, ino: Ino) -> Result<Option<Vec<u8>>, Errno> {
        if self.is_ephemeral(parent) {
            return Ok(self.ephemeral.borrow().inode(parent)?.name_of(ino).cloned());
        }

        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.name_of(parent, ino).cloned()) {
            return Ok(hit);
        }
        self.begin_read()?;
        let found: Option<Vec<u8>> = self
            .db()
            .prepare_cached(
                "SELECT name FROM dentries WHERE parent = ?1 AND ino = ?2 ORDER BY name LIMIT 1",
            )
            .and_then(|mut st| st.query_row(params![parent, ino], |row| row.get(0)))
            .optional()
            .map_err(db_err)?;
        if generation.is_some_and(|g| self.may_fill(g)) {
            self.update(|c| c.insert_name(parent, ino, found.clone()));
        }
        Ok(found)
    }

    /// Reads metadata. A regular file's size and mtime are taken from the host object file (its
    /// times from the database while it is held), cached in [`Cache`] when safe.
    pub fn stat(&self, ino: Ino) -> Result<Stat, Errno> {
        if self.is_ephemeral(ino) {
            let (mut st, data) = self.row(ino)?;
            if st.kind() == mode::S_IFREG {
                match self.with_object_dir(ino, |dir| stat_object(dir, ino)) {
                    Ok(obj) => apply_object_stat(&mut st, obj, data),
                    Err(Errno::ENOENT) if st.nlink == 0 => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(st);
        }

        let generation = self.cache_generation()?;
        let (mut st, data) = self.row(ino)?;
        if st.kind() == mode::S_IFREG {
            if let Some(obj) =
                persisted_object_stat(&st, data, self.meta.sole_users_state().is_some())
            {
                apply_object_stat(&mut st, obj, data);
                return Ok(st);
            }
            if let Some(obj) = self.cached_object_stat(ino, data) {
                apply_object_stat(&mut st, obj, data);
                return Ok(st);
            }
            let before_users = self.meta.commits.users_state();
            let obj = stat_host_object(&self.meta, data.object)?;
            apply_object_stat(&mut st, obj, data);
            if let Some(g) = generation {
                self.record_object_stat(ino, data, obj, g, before_users);
            }
            if self.reaper_enabled
                && !self.writing.get()
                && self.snapshot_at.get().is_none()
                && data.held.is_none()
                && data.atime.is_some()
                && !self.is_dirty_object(ino)
                && self.may_cache_object(ino, before_users)
            {
                self.meta.queue_pending_obj_stat(PendingObjStat {
                    ino,
                    obj,
                    users: before_users,
                    obj_mut_before: self.meta.obj_mutations.load(Ordering::Acquire),
                });
                self.maybe_flush_pending_obj_stats();
            }
        }
        Ok(st)
    }

    fn cached_object_stat(&self, ino: Ino, data: Data) -> Option<ObjectStat> {
        if data.held.is_some() {
            return self.cached(|c| c.cached_held_stat(ino));
        }
        let users = self.meta.sole_users_state()?;
        self.cached(|c| c.cached_object_stat(ino, users))
    }

    /// Whether regular file `ino`'s host object metadata/times may be cached for `before_users`:
    /// sole open connection (unchanged since sampling), no Files app host writer, and no writable
    /// shared mapping on `ino`.
    fn may_cache_object(&self, ino: Ino, before_users: u64) -> bool {
        before_users as u32 <= 1
            && self.meta.commits.users_state() == before_users
            && !self.has_host_writers()
            && !self.writable_maps.borrow().contains(&ino)
    }

    fn record_object_stat(
        &self,
        ino: Ino,
        data: Data,
        obj: ObjectStat,
        generation: u64,
        before_users: u64,
    ) {
        if self.writing.get() || !self.may_fill(generation) {
            return;
        }
        if data.held.is_some() {
            self.update(|c| {
                (c.generation == generation)
                    .then(|| c.insert_held_size(ino, (obj.size, obj.blocks)))
            });
            return;
        }
        if !self.may_cache_object(ino, before_users) {
            return;
        }
        self.update(|c| {
            (c.generation == generation).then(|| c.insert_object_stat(ino, obj, before_users))
        });
    }

    /// Metadata of an open regular file: serves clean persisted `obj_stat` when this connection
    /// is the sole user and `ino` is a live, unheld, private persistent file whose backing object
    /// is still `ino`; otherwise falls back to `fstat` on `file` (which also works after unlink).
    pub fn stat_open(&self, ino: Ino, file: &File) -> Result<Stat, Errno> {
        let (mut st, data) = self.row(ino)?;
        if !self.is_ephemeral(ino)
            && st.nlink > 0
            && data.held.is_none()
            && data.object == ino
            && let Some(obj) =
                persisted_object_stat(&st, data, self.meta.sole_users_state().is_some())
        {
            apply_object_stat(&mut st, obj, data);
            return Ok(st);
        }
        #[cfg(test)]
        self.meta.open_stats.fetch_add(1, Ordering::Relaxed);
        let host = appine_hal::fstat(file.as_raw_fd()).map_err(Errno)?;
        apply_object_stat(&mut st, ObjectStat::from_host(&host), data);
        Ok(st)
    }

    /// Whether regular file `ino` is held: it shares its object, or did since it was last
    /// written, so it must get an object of its own before it is changed ([`Store::unshare`]).
    pub fn held(&self, ino: Ino) -> Result<bool, Errno> {
        if self.is_ephemeral(ino) {
            return Ok(false);
        }
        Ok(self.data(ino)?.held.is_some())
    }

    /// Per-store lock-free host-writer counter and invalidation epoch.
    #[inline]
    pub(crate) fn host_writer_state(&self) -> &Arc<HostWriterState> {
        &self.host_writers
    }

    /// The host handed regular file `ino`'s object out for writing, opened by `path`
    /// ([`HOST_WRITERS`]).
    pub fn host_opened(&self, ino: Ino, path: &[u8]) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return Ok(());
        }
        self.clear_persisted_object_stat(ino, true)?;
        let entry = (
            self.store_id,
            self.data(ino)?.object,
            path.to_vec(),
            self.host_writers.clone(),
        );
        let mut writers = HOST_WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
        writers.push(entry);
        self.host_writers.enter();
        HOST_WRITERS_COUNT.store(writers.len(), Ordering::SeqCst);
        drop(writers);
        self.object_modified(ino);
        Ok(())
    }

    /// The host closed a file it had opened for writing by `path`.
    pub fn host_closed(&self, path: &[u8]) {
        let mut writers = HOST_WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = writers
            .iter()
            .position(|(s, _, p, _)| *s == self.store_id && p == path)
        {
            let (_, _, _, state) = writers.remove(i);
            state.leave();
            HOST_WRITERS_COUNT.store(writers.len(), Ordering::SeqCst);
        }
    }

    /// Whether the host may be writing regular file `ino`'s object, which then must not be shared
    /// with another file in either direction (the writes would reach both).
    pub fn host_writing(&self, ino: Ino) -> Result<bool, Errno> {
        if self.is_ephemeral(ino) {
            return Ok(false);
        }

        if HOST_WRITERS_COUNT.load(Ordering::Acquire) == 0 {
            return Ok(false);
        }
        let object = self.data(ino)?.object;
        Ok(HOST_WRITERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(s, o, _, _)| *s == self.store_id && *o == object))
    }

    /// Whether the Files app currently holds any host object in this store open for writing.
    fn has_host_writers(&self) -> bool {
        has_host_writers(self.store_id)
    }

    /// Metadata in the database (without touching the host; a regular file's size and times are
    /// not filled in): for permission checks when opening a file.
    pub fn attrs(&self, ino: Ino) -> Result<Stat, Errno> {
        self.stat_row(ino)
    }

    /// File type bits (no need to read the object; also works for files still open after
    /// deletion).
    pub fn kind(&self, ino: Ino) -> Result<u32, Errno> {
        self.with_row(ino, |st, _| st.kind())
    }

    /// Inode flags without cloning cached ACLs on every I/O permission check.
    pub(crate) fn flags(&self, ino: Ino) -> Result<u32, Errno> {
        self.with_row(ino, |st, _| st.flags)
    }

    /// Runs `f` on the cached or queried database row of `ino` without cloning [`Stat`] or its
    /// ACLs (used to fuse directory type and search checks in `Vfs::walk_in`).
    pub(crate) fn with_stat<R>(&self, ino: Ino, f: impl Fn(&Stat) -> R) -> Result<R, Errno> {
        self.with_row(ino, |st, _| f(st))
    }

    /// Metadata in the database (a regular file's size and mtime are not filled in yet).
    fn stat_row(&self, ino: Ino) -> Result<Stat, Errno> {
        self.with_row(ino, |st, _| st.clone())
    }

    /// Where regular file `ino`'s data and times are.
    fn data(&self, ino: Ino) -> Result<Data, Errno> {
        self.with_row(ino, |_, data| *data)
    }

    /// The database row of inode `ino` ([`Store::stat_row`], [`Store::data`]).
    fn row(&self, ino: Ino) -> Result<(Stat, Data), Errno> {
        self.with_row(ino, |st, data| (st.clone(), *data))
    }

    /// Borrow the ephemeral or persistent row so callers that need a single field skip
    /// cloning its ACLs.
    fn with_row<R>(&self, ino: Ino, f: impl Fn(&Stat, &Data) -> R) -> Result<R, Errno> {
        if self.is_ephemeral(ino) {
            let tree = self.ephemeral.borrow();
            let st = &tree.inode(ino)?.stat;
            let data = Data {
                atime: Some(st.atime_ns),
                ..Data::own(ino)
            };
            return Ok(f(st, &data));
        }
        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.row(ino).map(|(st, data)| f(st, data))) {
            return Ok(hit);
        }
        self.begin_read()?;
        let (st, data, target, parent) = if let Some(g) = generation
            && self.ensure_row_join_sets(g)?
            && self.cached(|c| !c.has_row_join(ino))
        {
            self.query_plain_row(ino)?
        } else {
            self.query_row_with_target(ino)?
        };
        let out = f(&st, &data);
        if generation.is_some_and(|g| self.may_fill(g)) {
            self.update(|c| c.insert_row_with_target(ino, (st, data), target, parent));
        }
        Ok(out)
    }

    /// Populates `Cache::acl_inos` and `Cache::shared_inos` for `generation` if absent, returning
    /// whether both sets are live in the cache for `generation`.
    fn ensure_row_join_sets(&self, generation: u64) -> Result<bool, Errno> {
        let (have_acls, have_shared) = self.cached(|c| {
            let same = c.generation == generation;
            (
                same && c.acl_inos.is_some(),
                same && c.shared_inos.is_some(),
            )
        });
        if have_acls && have_shared {
            return Ok(true);
        }
        self.begin_read()?;
        let acls = if have_acls {
            None
        } else {
            Some(self.query_ino_set(
                "SELECT DISTINCT ino FROM xattrs WHERE name = ?1 OR name = ?2",
                params![ACL_ACCESS, ACL_DEFAULT],
            )?)
        };
        let shared = if have_shared {
            None
        } else {
            Some(self.query_ino_set("SELECT ino FROM shared", [])?)
        };
        if self.may_fill(generation) {
            self.update(|c| {
                let old_acls = acls.and_then(|map| c.acl_inos.replace(map));
                let old_shared = shared.and_then(|map| c.shared_inos.replace(map));
                (old_acls, old_shared)
            });
            return Ok(self.cached(|c| {
                c.generation == generation && c.acl_inos.is_some() && c.shared_inos.is_some()
            }));
        }
        Ok(false)
    }

    fn query_ino_set(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Map<Ino, ()>, Errno> {
        let mut stmt = self.db().prepare_cached(sql).map_err(db_err)?;
        let rows = stmt
            .query_map(params, |r| r.get::<_, Ino>(0))
            .map_err(db_err)?;
        rows.map(|r| r.map(|ino| (ino, ())))
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    fn query_plain_row(&self, ino: Ino) -> Result<QueriedRow, Errno> {
        self.materialize_savepoint()?;
        let row = self
            .db()
            .prepare_cached(
                "SELECT mode, nlink, uid, gid, rdev, mtime_ns, ctime_ns,
                        target, atime_ns, flags, btime_ns, obj_size, obj_blocks, parent
                 FROM inodes WHERE ino = ?1",
            )
            .and_then(|mut st| {
                st.query_row(params![ino], |r| {
                    let mode: u32 = r.get(0)?;
                    let (st, data, target) = plain_inode_from_row(ino, mode, r, 1)?;
                    let parent = st.is_dir().then(|| r.get::<_, Ino>(13)).transpose()?;
                    Ok((st, data, target, parent))
                })
            })
            .optional()
            .map_err(db_err)?
            .ok_or(Errno::ENOENT)?;
        Ok(row)
    }

    fn query_row(&self, ino: Ino) -> Result<(Stat, Data), Errno> {
        self.query_row_with_target(ino)
            .map(|(st, data, _, _)| (st, data))
    }

    fn query_row_with_target(&self, ino: Ino) -> Result<QueriedRow, Errno> {
        self.materialize_savepoint()?;
        let row = self
            .db()
            .prepare_cached(
                "SELECT i.mode, i.nlink, i.uid, i.gid, i.rdev, i.mtime_ns, i.ctime_ns,
                        i.target, s.object, s.atime_ns, i.atime_ns, a.value, d.value,
                        i.flags, i.btime_ns, i.obj_size, i.obj_blocks, i.parent
                 FROM inodes i LEFT JOIN shared s ON s.ino = i.ino
                 LEFT JOIN xattrs a ON a.ino = i.ino AND a.name = ?2
                 LEFT JOIN xattrs d ON d.ino = i.ino AND d.name = ?3
                 WHERE i.ino = ?1",
            )
            .and_then(|mut st| {
                st.query_row(params![ino, ACL_ACCESS, ACL_DEFAULT], |r| {
                    let obj_size = r
                        .get::<_, Option<i64>>(15)?
                        .and_then(|v| u64::try_from(v).ok());
                    let obj_blocks = r
                        .get::<_, Option<i64>>(16)?
                        .and_then(|v| u64::try_from(v).ok());
                    Ok((
                        (
                            r.get::<_, u32>(0)?,
                            r.get::<_, u32>(1)?,
                            r.get::<_, u32>(2)?,
                            r.get::<_, u32>(3)?,
                            r.get::<_, u64>(4)?,
                            r.get::<_, u32>(13)?,
                        ),
                        (
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, Option<Vec<u8>>>(7)?,
                            r.get::<_, Option<i64>>(14)?,
                            r.get::<_, Ino>(17)?,
                        ),
                        Data {
                            object: r.get::<_, Option<Ino>>(8)?.unwrap_or(ino),
                            held: r.get(9)?,
                            atime: r.get(10)?,
                            obj_stat: obj_size.zip(obj_blocks),
                        },
                        (
                            r.get::<_, Option<Vec<u8>>>(11)?,
                            r.get::<_, Option<Vec<u8>>>(12)?,
                        ),
                    ))
                })
            })
            .optional()
            .map_err(db_err)?
            .ok_or(Errno::ENOENT)?;
        let (
            (mode, nlink, uid, gid, rdev, flags),
            (mtime_ns, ctime_ns, target, btime_ns, parent),
            data,
            (access, default),
        ) = row;
        let size = target.as_ref().map_or(0, |t| t.len() as u64);
        // Older stores kept ACLs without updating their mode on set or their ACL on chmod.
        // Retain the mode's three permission classes and the named ACL entries. A malformed
        // legacy value grants no ACL permissions, but its owner can still repair it.
        let st = Stat {
            flags,
            ino,
            mode,
            nlink,
            uid,
            gid,
            rdev,
            size,
            btime_ns,
            atime_ns: data.atime.or(data.held).unwrap_or(mtime_ns),
            mtime_ns,
            ctime_ns,
            blocks: None,
            access_acl: access.map(|raw| {
                let mut entries = decode_acl(&raw);
                acl::apply_mode(&mut entries, mode, false);
                entries.into()
            }),
            default_acl: default.map(|raw| decode_acl(&raw).into()),
        };
        let parent = st.is_dir().then_some(parent);
        Ok((st, data, target, parent))
    }

    /// Reads a symlink's target.
    pub fn readlink(&self, ino: Ino) -> Result<Vec<u8>, Errno> {
        if self.is_ephemeral(ino) {
            return self
                .ephemeral
                .borrow()
                .inode(ino)?
                .target
                .clone()
                .ok_or(Errno::EINVAL);
        }

        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.target(ino).cloned()) {
            return Ok(hit);
        }
        self.begin_read()?;
        let target = self
            .db()
            .prepare_cached("SELECT target FROM inodes WHERE ino = ?1")
            .and_then(|mut st| st.query_row(params![ino], |r| r.get::<_, Option<Vec<u8>>>(0)))
            .optional()
            .map_err(db_err)?
            .ok_or(Errno::ENOENT)?
            .ok_or(Errno::EINVAL)?;
        if generation.is_some_and(|g| self.may_fill(g)) {
            self.update(|c| c.insert_target(ino, target.clone()));
        }
        Ok(target)
    }

    /// A directory's parent directory; the root directory's parent is itself.
    pub fn parent(&self, dir: Ino) -> Result<Ino, Errno> {
        if self.is_ephemeral(dir) {
            return Ok(self.ephemeral.borrow().inode(dir)?.parent);
        }

        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.parent(dir)) {
            return Ok(hit);
        }
        self.begin_read()?;
        let parent = self
            .db()
            .prepare_cached("SELECT parent FROM inodes WHERE ino = ?1")
            .and_then(|mut st| st.query_row(params![dir], |r| r.get(0)))
            .optional()
            .map_err(db_err)?
            .ok_or(Errno::ENOENT)?;
        if generation.is_some_and(|g| self.may_fill(g)) {
            self.update(|c| c.insert_parent(dir, parent));
        }
        Ok(parent)
    }

    /// The root directory of the filesystem tree containing live inode `ino` (`ROOT` for the
    /// root filesystem, or the detached root inode for a tmpfs/staging tree); `None` if `ino` is
    /// unlinked.
    pub fn tree_root(&self, ino: Ino) -> Result<Option<Ino>, Errno> {
        let Some(mut dir) = self.linked_dir(&self.attrs(ino)?)? else {
            return Ok(None);
        };
        loop {
            let up = self.parent(dir)?;
            if up == dir {
                return Ok(Some(dir));
            }
            dir = up;
        }
    }

    /// A live directory itself or one directory containing a live non-directory's name.
    pub(super) fn linked_dir(&self, st: &Stat) -> Result<Option<Ino>, Errno> {
        if st.nlink == 0 {
            return Ok(None);
        }
        if st.is_dir() {
            return Ok(Some(st.ino));
        }
        if self.is_ephemeral(st.ino) {
            return Ok(self.linked_name(st.ino)?.map(|(dir, _)| dir));
        }
        self.begin_read()?;
        self.db()
            .prepare_cached("SELECT parent FROM dentries WHERE ino = ?1 LIMIT 1")
            .and_then(|mut stmt| stmt.query_row(params![st.ino], |r| r.get(0)))
            .optional()
            .map_err(db_err)
    }

    /// Returns any one (parent, name) for a handle open. All hard links share the inode handle.
    pub(crate) fn linked_name(&self, ino: Ino) -> Result<Option<(Ino, Vec<u8>)>, Errno> {
        if self.is_ephemeral(ino) {
            return Ok(self
                .ephemeral
                .borrow()
                .inodes
                .iter()
                .find_map(|(&dir, node)| node.name_of(ino).map(|name| (dir, name.clone()))));
        }

        self.begin_read()?;
        self.db()
            .prepare_cached("SELECT parent, name FROM dentries WHERE ino = ?1 LIMIT 1")
            .and_then(|mut stmt| stmt.query_row([ino], |r| Ok((r.get(0)?, r.get(1)?))))
            .optional()
            .map_err(db_err)
    }

    /// Lists a directory's contents, sorted by name, without `.` and `..`.
    pub fn readdir(&self, dir: Ino) -> Result<DirListing, Errno> {
        if self.is_ephemeral(dir) {
            let tree = self.ephemeral.borrow();
            let list: Vec<DirEntry> = tree
                .inode(dir)?
                .dentries
                .iter()
                .map(|(name, &ino)| {
                    Ok(DirEntry {
                        name: name.clone(),
                        ino,
                        mode: tree.inode(ino)?.stat.mode,
                    })
                })
                .collect::<Result<_, Errno>>()?;
            return Ok(DirListing(Arc::from(list)));
        }

        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.listing(dir).cloned()) {
            return Ok(DirListing(hit));
        }
        self.begin_read()?;
        if let Some(g) = generation
            && self.ensure_row_join_sets(g)?
        {
            let has_any_join = self.cached(|c| c.has_any_row_join());
            let mut stmt = self
                .db()
                .prepare_cached(
                    "SELECT d.name, d.ino, i.mode, i.nlink, i.uid, i.gid, i.rdev,
                            i.mtime_ns, i.ctime_ns, i.target, i.atime_ns, i.flags, i.btime_ns,
                            i.obj_size, i.obj_blocks
                     FROM dentries d JOIN inodes i ON i.ino = d.ino
                     WHERE d.parent = ?1 ORDER BY d.name",
                )
                .map_err(db_err)?;
            let mut list = Vec::new();
            let mut prefill = Vec::new();
            let mut rows = stmt.query(params![dir]).map_err(db_err)?;
            while let Some(r) = rows.next().map_err(db_err)? {
                let name: Vec<u8> = r.get(0).map_err(db_err)?;
                let ino: Ino = r.get(1).map_err(db_err)?;
                let mode: u32 = r.get(2).map_err(db_err)?;
                list.push(DirEntry { name, ino, mode });
                if prefill.len() < Cache::READDIR_PREFILL_MAX
                    && (!has_any_join || !self.cached(|c| c.has_row_join(ino)))
                {
                    let (st, data, target) =
                        plain_inode_from_row(ino, mode, r, 3).map_err(db_err)?;
                    prefill.push((ino, (st, data), target));
                }
            }
            drop(rows);
            let list: Arc<[DirEntry]> = Arc::from(list);
            if self.may_fill(g) {
                let cached = Arc::clone(&list);
                self.update(|c| c.insert_listing_with_rows(dir, cached, prefill));
            }
            return Ok(DirListing(list));
        }
        let mut stmt = self
            .db()
            .prepare_cached(
                "SELECT d.name, d.ino, i.mode FROM dentries d JOIN inodes i ON i.ino = d.ino
                 WHERE d.parent = ?1 ORDER BY d.name",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![dir], |r| {
                Ok(DirEntry {
                    name: r.get(0)?,
                    ino: r.get(1)?,
                    mode: r.get(2)?,
                })
            })
            .map_err(db_err)?;
        let list: Arc<[DirEntry]> = Arc::from(rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?);
        if generation.is_some_and(|g| self.may_fill(g)) {
            let cached = Arc::clone(&list);
            self.update(|c| c.insert_listing(dir, cached));
        }
        Ok(DirListing(list))
    }

    /// Total number of persistent directory entries in the store (used as a progress denominator
    /// when streaming a backup archive).
    pub fn dentry_count(&self) -> Result<u64, Errno> {
        self.begin_read()?;
        self.db()
            .prepare_cached("SELECT COUNT(*) FROM dentries")
            .and_then(|mut st| st.query_row([], |r| r.get::<_, i64>(0)))
            .map(|n| n.max(0) as u64)
            .map_err(db_err)
    }

    /// Persistent inodes that have at least one extended attribute row (used to avoid per-inode
    /// `xattrs` queries when streaming a backup archive).
    pub fn xattr_inos(&self) -> Result<HashSet<Ino>, Errno> {
        self.begin_read()?;
        let mut stmt = self
            .db()
            .prepare_cached("SELECT DISTINCT ino FROM xattrs")
            .map_err(db_err)?;
        let rows = stmt.query_map([], |r| r.get::<_, Ino>(0)).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The capacity of the host filesystem the store is on (reported to the guest by statfs).
    pub fn fs_stats(&self) -> Result<appine_hal::FsStats, Errno> {
        appine_hal::statvfs(&self.objects).map_err(Errno)
    }

    // ---- Changes ----

    /// Creates a private tmpfs root. Only regular-file data needs a host object.
    pub fn create_ephemeral_dir(&self, perm: u32, uid: u32, gid: u32) -> Result<Ino, Errno> {
        self.transaction(|s| {
            let ino = s.new_ephemeral_inode(
                0,
                Stat {
                    mode: mode::S_IFDIR | (perm & 0o7777),
                    uid,
                    gid,
                    ..Stat::default()
                },
                None,
            )?;
            s.ephemeral.borrow_mut().roots.insert(ino);
            Ok(ino)
        })
    }

    fn new_ephemeral_inode(
        &self,
        parent: Ino,
        mut stat: Stat,
        target: Option<&[u8]>,
    ) -> Result<Ino, Errno> {
        let mut tree = self.ephemeral.borrow_mut();
        let ino = tree.alloc_ino()?;
        let now = now_ns();
        stat.ino = ino;
        stat.nlink = if stat.is_dir() { 2 } else { 1 };
        stat.btime_ns = Some(now);
        stat.atime_ns = now;
        stat.mtime_ns = now;
        stat.ctime_ns = now;
        stat.size = target.map_or(0, |t| t.len() as u64);
        let root = if parent == 0 {
            ino
        } else {
            let dir = tree.inode(parent)?;
            stat.flags = dir.stat.flags & inode_flags::INHERITED;
            dir.root
        };
        tree.insert(EphemeralInode {
            root,
            stat,
            parent: if parent == 0 { ino } else { parent },
            target: target.map(ToOwned::to_owned),
            ..Default::default()
        });
        Ok(ino)
    }

    /// Check the name inside the operation that will insert it. A persistent parent needs
    /// the SQLite writer lock before lookup, while a tmpfs parent can use its undo log alone.
    fn create_entry<T>(
        &self,
        parent: Ino,
        name: &[u8],
        insert: impl FnOnce(&Store, bool) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let ephemeral = self.is_ephemeral(parent);
        self.transaction_for_layer(ephemeral, |s| {
            if s.lookup(parent, name)?.is_some() {
                return Err(Errno::EEXIST);
            }
            insert(s, ephemeral)
        })
    }

    fn create_ephemeral_entry(
        &self,
        parent: Ino,
        name: &[u8],
        stat: Stat,
        target: Option<&[u8]>,
    ) -> Result<Ino, Errno> {
        let dir = stat.is_dir();
        let ino = self.new_ephemeral_inode(parent, stat, target)?;
        self.ephemeral
            .borrow_mut()
            .set_name(parent, name, Some(ino))?;
        if dir {
            self.ephemeral.borrow_mut().edit_stat(parent)?.nlink += 1;
        }
        self.dir_changed(parent)?;
        Ok(ino)
    }

    /// Creates a directory.
    pub fn mkdir(
        &self,
        parent: Ino,
        name: &[u8],
        perm: u32,
        uid: u32,
        gid: u32,
    ) -> Result<Ino, Errno> {
        self.create_entry(parent, name, |s, ephemeral| {
            if ephemeral {
                return s.create_ephemeral_entry(
                    parent,
                    name,
                    Stat {
                        mode: mode::S_IFDIR | (perm & 0o7777),
                        uid,
                        gid,
                        ..Default::default()
                    },
                    None,
                );
            }
            let ino = s.new_inode(mode::S_IFDIR | (perm & 0o7777), uid, gid, 2, parent)?;
            s.add_dentry(parent, name, ino)?;
            s.db()
                .prepare_cached("UPDATE inodes SET nlink = nlink + 1 WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![parent]))
                .map_err(db_err)?;
            s.touch_ino(parent);
            Ok(ino)
        })
    }

    /// Creates an empty regular file, returning its object open for reading and writing.
    pub fn create_file(
        &self,
        parent: Ino,
        name: &[u8],
        perm: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(Ino, File), Errno> {
        self.create_entry(parent, name, |s, ephemeral| {
            if ephemeral {
                let ino = s.create_ephemeral_entry(
                    parent,
                    name,
                    Stat {
                        mode: mode::S_IFREG | (perm & 0o7777),
                        uid,
                        gid,
                        ..Default::default()
                    },
                    None,
                )?;
                let file = s.new_ephemeral_object(ino)?;
                return Ok((ino, file));
            }
            let ino = s.new_inode(mode::S_IFREG | (perm & 0o7777), uid, gid, 1, parent)?;
            s.add_dentry(parent, name, ino)?;
            // Create the object last: on failure the whole operation rolls back, leaving no inode
            // without an object
            let file = s.new_object(ino)?;
            Ok((ino, file))
        })
    }

    /// Creates a persistent staging directory outside the root tree: its parent
    /// is itself, it is recorded in `detached_roots`, and [`Store::remove_detached_dir`] or the
    /// next boot deletes it along with everything in it.
    pub fn create_detached_dir(&self, perm: u32, uid: u32, gid: u32) -> Result<Ino, Errno> {
        self.persistent_transaction(|s| {
            let ino = s.new_inode(mode::S_IFDIR | (perm & 0o7777), uid, gid, 2, 0)?;
            s.db()
                .prepare_cached("UPDATE inodes SET parent = ?1 WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino]))
                .map_err(db_err)?;
            s.db()
                .prepare_cached("INSERT INTO detached_roots (ino) VALUES (?1)")
                .and_then(|mut st| st.execute(params![ino]))
                .map_err(db_err)?;
            s.touch_ino(ino);
            Ok(ino)
        })
    }

    /// Deletes a detached tree. VFS releases a tmpfs root here after its last mount pin goes.
    /// Persistent staging trees leave their zero-link rows for exclusive boot cleanup.
    pub fn remove_detached_dir(&self, dir: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(dir) {
            return self.transaction(|s| {
                let mut tree = s.ephemeral.borrow_mut();
                if tree.roots.contains(&dir) {
                    // Include already unlinked entries, even those whose parent was pruned.
                    let members: Vec<_> = tree
                        .inodes
                        .values()
                        .filter(|n| n.root == dir)
                        .map(|n| n.stat.ino)
                        .collect();
                    for ino in members {
                        let st = &tree.inodes[&ino].stat;
                        if st.nlink != 0 && st.kind() == mode::S_IFREG {
                            tree.undo.push(EphemeralUndo::RemovedObject(ino));
                        }
                        s.reclaim_ephemeral(&mut tree, ino);
                    }
                }
                Ok(())
            });
        }

        self.persistent_transaction(|s| {
            if s.stat_row(dir).is_ok_and(|st| st.nlink > 0) {
                s.remove_contents(dir)?;
                s.db()
                    .prepare_cached("UPDATE inodes SET nlink = 0 WHERE ino = ?1")
                    .and_then(|mut st| st.execute(params![dir]))
                    .map_err(db_err)?;
                s.touch_ino(dir);
            }
            s.db()
                .prepare_cached("DELETE FROM detached_roots WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![dir]))
                .map_err(db_err)?;
            Ok(())
        })
    }

    /// Creates an in-memory regular file without a name (`memfd_create`): its link count is 0,
    /// its data lives in a host `memfd` (RAM/shmem, never hitting `<store>/objects/` or SQLite),
    /// and its ephemeral inode metadata is reclaimed via [`Store::release`] once its last open
    /// description and mapping go away. Falls back to [`Store::create_anonymous`] only if host
    /// `memfd_create` is unavailable.
    pub fn create_memfd(&self, perm: u32, uid: u32, gid: u32) -> Result<(Ino, File), Errno> {
        let Ok(file) = appine_hal::memfd(c"appine-memfd") else {
            return self.create_anonymous(perm, uid, gid);
        };
        let atime = open_atime(&file).unwrap_or_else(|_| now_ns());
        let ino = self.transaction(|s| {
            let mut tree = s.ephemeral.borrow_mut();
            let ino = tree.alloc_ino()?;
            let stat = Stat {
                ino,
                mode: mode::S_IFREG | (perm & 0o7777),
                uid,
                gid,
                nlink: 0,
                btime_ns: Some(atime),
                atime_ns: atime,
                mtime_ns: atime,
                ctime_ns: atime,
                ..Stat::default()
            };
            tree.insert(EphemeralInode {
                root: ino,
                stat,
                parent: ino,
                ..Default::default()
            });
            Ok(ino)
        })?;
        Ok((ino, file))
    }

    /// Creates a regular file without a name (memfd_create): its link count is 0 and its object is
    /// deleted from the start, so the data goes away once it is closed; the inode is cleaned up
    /// the next time the store is opened. The owner is the creator's (filesystem) ids.
    pub fn create_anonymous(&self, perm: u32, uid: u32, gid: u32) -> Result<(Ino, File), Errno> {
        self.create_tmpfile(perm, uid, gid, false, None)
    }

    /// Creates an unnamed regular file (`O_TMPFILE`): its link count is 0 and it has no directory
    /// entry. With `linkable` false (`O_EXCL`), its host object is unlinked immediately; with
    /// `linkable` true, its object stays on disk and the inode is marked linkable until linked
    /// once by [`Store::link`] or reaped by [`Store::release_tmpfile`].
    pub fn create_tmpfile(
        &self,
        perm: u32,
        uid: u32,
        gid: u32,
        linkable: bool,
        default_acl: Option<&[crate::vfs::acl::AclEntry]>,
    ) -> Result<(Ino, File), Errno> {
        let (ino, file) = self.persistent_transaction(|s| {
            let ino = s.new_inode(mode::S_IFREG | (perm & 0o7777), uid, gid, 0, 0)?;
            let file = s.new_object(ino)?;
            if let Some(acl) = default_acl {
                crate::vfs::acl::inherit(s, ino, acl)?;
            }
            if linkable {
                s.set_tmpfile_linkable(ino, true);
            } else {
                s.unlink_new_object(ino)?;
            }
            Ok((ino, file))
        })?;
        if !linkable {
            // Unlinked from the start: mappings bypass `mapping_object`'s path open.
            self.writable_maps.borrow_mut().insert(ino);
        }
        Ok((ino, file))
    }

    /// Creates a symbolic link.
    pub fn symlink(
        &self,
        parent: Ino,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<Ino, Errno> {
        self.create_entry(parent, name, |s, ephemeral| {
            if ephemeral {
                return s.create_ephemeral_entry(
                    parent,
                    name,
                    Stat {
                        mode: mode::S_IFLNK | 0o777,
                        uid,
                        gid,
                        ..Default::default()
                    },
                    Some(target),
                );
            }
            let ino = s.new_inode(mode::S_IFLNK | 0o777, uid, gid, 1, parent)?;
            s.db()
                .prepare_cached("UPDATE inodes SET target = ?1 WHERE ino = ?2")
                .and_then(|mut st| st.execute(params![target, ino]))
                .map_err(db_err)?;
            s.touch_ino(ino);
            s.add_dentry(parent, name, ino)?;
            Ok(ino)
        })
    }

    /// Creates a device node, FIFO or socket file without a host data object.
    pub fn mknod(
        &self,
        parent: Ino,
        name: &[u8],
        mode: u32,
        rdev: u64,
        uid: u32,
        gid: u32,
    ) -> Result<Ino, Errno> {
        self.create_entry(parent, name, |s, ephemeral| {
            if ephemeral {
                return s.create_ephemeral_entry(
                    parent,
                    name,
                    Stat {
                        mode,
                        uid,
                        gid,
                        rdev,
                        ..Default::default()
                    },
                    None,
                );
            }
            let ino = s.new_inode(mode, uid, gid, 1, parent)?;
            s.db()
                .prepare_cached("UPDATE inodes SET rdev = ?1 WHERE ino = ?2")
                .and_then(|mut st| st.execute(params![rdev, ino]))
                .map_err(db_err)?;
            s.touch_ino(ino);
            s.add_dentry(parent, name, ino)?;
            Ok(ino)
        })
    }

    /// Adds a hard link to an existing non-directory inode (or links an unlinked `O_TMPFILE`
    /// created without `O_EXCL` for the first time, clearing its linkable state as Linux clears
    /// `I_LINKABLE`).
    pub fn link(&self, parent: Ino, name: &[u8], ino: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(parent) {
            if !self.is_ephemeral(ino) {
                return self.persistent_transaction(|s| s.adopt_tmpfile(parent, name, ino));
            }
            return self.transaction(|s| {
                let row = s.attrs(ino)?;
                if row.is_dir() {
                    return Err(Errno::EPERM);
                }
                if row.nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                if s.tree_root(ino)? != s.tree_root(parent)? {
                    return Err(Errno::EXDEV);
                }
                if s.lookup(parent, name)?.is_some() {
                    return Err(Errno::EEXIST);
                }
                s.ephemeral.borrow_mut().set_name(parent, name, Some(ino))?;
                s.ephemeral.borrow_mut().edit_stat(ino)?.nlink += 1;
                s.dir_changed(parent)?;
                s.touch_ctime(ino)
            });
        }
        if self.is_ephemeral(ino) {
            return Err(Errno::EXDEV);
        }

        self.persistent_transaction(|s| {
            let row = s.stat_row(ino)?;
            if row.is_dir() {
                return Err(Errno::EPERM);
            }
            // Linux's vfs_link: an inode whose last name is gone (a deleted file still open, a
            // memfd, or an O_TMPFILE|O_EXCL file) gets no new one; only a linkable O_TMPFILE may
            // be materialized from nlink 0.
            let tmpfile = row.nlink == 0;
            if tmpfile && !s.is_linkable_tmpfile(ino) {
                return Err(Errno::ENOENT);
            }
            if s.lookup(parent, name)?.is_some() {
                return Err(Errno::EEXIST);
            }
            s.add_dentry(parent, name, ino)?;
            let now = s.inode_now(ino)?;
            s.db()
                .prepare_cached(
                    "UPDATE inodes
                     SET nlink = nlink + 1, ctime_ns = ?2, obj_size = NULL, obj_blocks = NULL
                     WHERE ino = ?1",
                )
                .and_then(|mut st| st.execute(params![ino, now]))
                .map_err(db_err)?;
            s.touch_ino(ino);
            s.object_changed(ino);
            if tmpfile {
                s.set_tmpfile_linkable(ino, false);
            }
            Ok(())
        })
    }

    fn adopt_tmpfile(&self, parent: Ino, name: &[u8], ino: Ino) -> Result<(), Errno> {
        let (mut stat, data) = self.query_row(ino)?;
        if stat.is_dir() {
            return Err(Errno::EPERM);
        }
        if !self.is_linkable_tmpfile(ino) {
            return Err(if stat.nlink == 0 {
                Errno::ENOENT
            } else {
                Errno::EXDEV
            });
        }
        if self.lookup(parent, name)?.is_some() {
            return Err(Errno::EEXIST);
        }
        if data.listed(ino) {
            return Err(Errno::EXDEV);
        }
        let mut xattrs = BTreeMap::new();
        for key in self.list_xattr(ino)? {
            xattrs.insert(key.clone(), self.get_xattr(ino, &key)?);
        }
        // Reserve the object number across all connections until exclusive orphan cleanup.
        // SQLite may otherwise reuse its largest ROWID immediately after the DELETE.
        self.db()
            .execute("INSERT INTO shared (ino,object) VALUES (?1,?1)", [ino])
            .map_err(db_err)?;
        self.db()
            .execute("DELETE FROM xattrs WHERE ino=?1", [ino])
            .map_err(db_err)?;
        self.db()
            .execute("DELETE FROM inodes WHERE ino=?1", [ino])
            .map_err(db_err)?;
        self.touch_ino(ino);
        self.touch_file_caps();
        self.touch_acl_inos();
        self.touch_shared_inos();
        self.set_tmpfile_linkable(ino, false);
        stat.nlink = 1;
        let mut tree = self.ephemeral.borrow_mut();
        let root = tree.inode(parent)?.root;
        tree.insert(EphemeralInode {
            root,
            stat,
            parent,
            xattrs,
            in_main_objects: true,
            ..Default::default()
        });
        tree.adopted.insert(ino);
        self.has_adopted.set(true);
        tree.set_name(parent, name, Some(ino))?;
        drop(tree);
        self.dir_changed(parent)?;
        self.touch_ctime(ino)
    }

    fn new_inode(
        &self,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: u32,
        parent: Ino,
    ) -> Result<Ino, Errno> {
        let flags = if parent == 0 {
            0
        } else {
            self.flags(parent)? & inode_flags::INHERITED
        };
        // Only directories have a persistent .. entry.
        let parent = if mode & mode::S_IFMT == mode::S_IFDIR {
            parent
        } else {
            0
        };
        let now = now_ns();
        self.db()
            .prepare_cached(
                "INSERT INTO inodes (ino, mode, uid, gid, nlink, parent, btime_ns, atime_ns, mtime_ns, ctime_ns, flags)
                 VALUES (max((SELECT max(ino) FROM inodes), coalesce((SELECT max(ino) FROM shared),0))+1, ?1, ?2, ?3, ?4, ?5, ?6, ?6, ?6, ?6, ?7)",
            )
            .and_then(|mut st| st.execute(params![mode, uid, gid, nlink, parent, now, flags]))
            .map_err(db_err)?;
        let ino = self.db().last_insert_rowid() as Ino;
        if ino >= EPHEMERAL_INO_BASE {
            return Err(Errno::ENOSPC);
        }
        self.touch_ino(ino);
        self.fill(Fill::Row(Stat {
            ino,
            flags,
            mode,
            nlink,
            uid,
            gid,
            rdev: 0,
            size: 0,
            btime_ns: Some(now),
            atime_ns: now,
            mtime_ns: now,
            ctime_ns: now,
            blocks: None,
            ..Stat::default()
        }));
        let (lo, hi) = self.meta.commits.fresh();
        if lo.load(Ordering::Relaxed) == 0 {
            lo.store(ino, Ordering::Relaxed);
        }
        hi.fetch_max(ino, Ordering::Relaxed);
        Ok(ino)
    }

    /// Inserts a name checked absent in the current write transaction.
    fn add_dentry(&self, parent: Ino, name: &[u8], ino: Ino) -> Result<(), Errno> {
        self.stat_row(parent)?.check_dentry_parent()?;
        self.db()
            .prepare_cached("INSERT INTO dentries (parent, name, ino) VALUES (?1, ?2, ?3)")
            .and_then(|mut st| st.execute(params![parent, name, ino]))
            .map_err(db_err)?;
        self.touch_name(parent, name);
        self.fill(Fill::Name(parent, name.to_vec(), ino));
        self.dir_changed(parent)
    }

    /// Creates an empty object for a new inode. An existing one was left by an inode lost before
    /// it could be committed (the inode number was allocated again), and is emptied and reused.
    fn new_object(&self, ino: Ino) -> Result<File, Errno> {
        let file = self.open_number(ino, libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC)?;
        self.mark_dirty_object(ino);
        if self.writing.get() {
            self.created.borrow_mut().push(ino);
        }
        // Start all regular-file timestamps on the same filesystem clock for relatime.
        self.store_atime(ino, open_atime(&file)?, true, true)?;
        Ok(file)
    }

    /// Changes the inode flags and ctime in the same transaction.
    pub fn set_flags(&self, ino: Ino, flags: u32) -> Result<(), Errno> {
        self.set_flags_open(ino, flags, None)
    }

    /// An unlinked private object can only update host ctime through its open handle.
    pub(crate) fn set_flags_open(
        &self,
        ino: Ino,
        flags: u32,
        file: Option<&File>,
    ) -> Result<(), Errno> {
        self.inode_transaction(ino, |s| {
            if s.is_ephemeral(ino) {
                s.ephemeral.borrow_mut().edit_stat(ino)?.flags = flags;
            } else {
                let changed = s
                    .db()
                    .prepare_cached("UPDATE inodes SET flags = ?2 WHERE ino = ?1")
                    .and_then(|mut stmt| stmt.execute(params![ino, flags]))
                    .map_err(db_err)?;
                if changed == 0 {
                    return Err(Errno::ENOENT);
                }
            }
            s.touch_ctime(ino)?;
            if let Some(file) = file {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(OBJECT_MODE))
                    .map_err(io_err)?;
            }
            Ok(())
        })
    }

    /// Changes the permission bits (keeping the type bits).
    pub fn set_mode(&self, ino: Ino, perm: u32) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            let st = self.attrs(ino)?;
            return self.set_owner_mode(ino, perm, st.uid, st.gid);
        }

        self.statement(|s| {
            let now = s.inode_now(ino)?;
            let n = s
                .db()
                .prepare_cached(
                    "UPDATE inodes
                     SET mode = (mode & ?2) | ?3, ctime_ns = ?4, obj_size = NULL, obj_blocks = NULL
                     WHERE ino = ?1",
                )
                .and_then(|mut st| st.execute(params![ino, mode::S_IFMT, perm & 0o7777, now]))
                .map_err(db_err)?;
            s.touch_ino(ino);
            if n == 0 {
                return Err(Errno::ENOENT);
            }
            s.object_changed(ino);
            Ok(())
        })
    }

    /// Changes the owner and group; `None` means unchanged. For non-directories the setuid bit is
    /// cleared as well (Linux does this for root too), and the setgid bit when the file is
    /// group-executable or `keep_sgid` is false: the caller is neither in the file's group nor has
    /// `CAP_FSETID` (Linux's `setattr_should_drop_sgid`, since 6.2).
    pub fn set_owner(
        &self,
        ino: Ino,
        uid: Option<u32>,
        gid: Option<u32>,
        keep_sgid: bool,
    ) -> Result<(), Errno> {
        let st = self.stat_row(ino)?;
        let mut perm = st.mode & 0o7777;
        if !st.is_dir() {
            perm &= !mode::S_ISUID;
            if perm & 0o010 != 0 || !keep_sgid {
                perm &= !mode::S_ISGID;
            }
        }
        self.inode_transaction(ino, |s| {
            // As in Linux's chown_common, non-directories also lose their file capabilities
            // (ATTR_KILL_PRIV)
            if !st.is_dir() && s.has_file_caps(ino)? {
                s.remove_xattr(ino, XATTR_NAME_CAPS)?;
            }
            s.set_owner_mode(ino, perm, uid.unwrap_or(st.uid), gid.unwrap_or(st.gid))
        })
    }

    /// Removes a regular file's privileges before it is written or truncated (Linux 6.2+'s
    /// `file_remove_privs` / `setattr_should_drop_sgid`): without `CAP_FSETID` (`keep_setid`
    /// false), removes the setuid bit, and removes the setgid bit when the group execute bit is
    /// set or `keep_sgid` is false (the caller is neither in the file's group nor has
    /// `CAP_FSETID`); file capabilities are removed whoever writes. Does not touch the database
    /// when there is nothing to remove.
    pub fn remove_privs(&self, ino: Ino, keep_setid: bool, keep_sgid: bool) -> Result<(), Errno> {
        let st = self.stat_row(ino)?;
        if st.kind() != mode::S_IFREG {
            return Ok(());
        }
        let mut perm = st.mode & 0o7777;
        if !keep_setid {
            perm &= !mode::S_ISUID;
            if perm & 0o010 != 0 || !keep_sgid {
                perm &= !mode::S_ISGID;
            }
        }
        let caps = self.has_file_caps(ino)?;
        if !caps && perm == st.mode & 0o7777 {
            return Ok(());
        }
        self.inode_transaction(ino, |s| {
            if caps {
                s.remove_xattr(ino, XATTR_NAME_CAPS)?;
            }
            s.set_owner_mode(ino, perm, st.uid, st.gid)
        })
    }

    /// Whether inode `ino` has file capabilities (`security.capability`): looked up in the whole
    /// cached set.
    pub fn has_file_caps(&self, ino: Ino) -> Result<bool, Errno> {
        if self.is_ephemeral(ino) {
            return Ok(self
                .ephemeral
                .borrow()
                .inode(ino)?
                .xattrs
                .contains_key(XATTR_NAME_CAPS));
        }

        let generation = self.cache_generation()?;
        if let Some(hit) = self.cached(|c| c.file_caps.as_ref().map(|m| m.contains_key(&ino))) {
            return Ok(hit);
        }
        self.begin_read()?;
        let all = self.query_ino_set(
            "SELECT ino FROM xattrs WHERE name = ?1",
            params![XATTR_NAME_CAPS],
        )?;
        let hit = all.contains_key(&ino);
        if generation.is_some_and(|g| self.may_fill(g)) {
            self.update(|c| c.file_caps.replace(all));
        }
        Ok(hit)
    }

    /// Changes the permission bits, owner and group (keeping the type bits).
    pub fn set_owner_mode(&self, ino: Ino, perm: u32, uid: u32, gid: u32) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return self.transaction(|s| {
                let mut tree = s.ephemeral.borrow_mut();
                let st = tree.edit_stat(ino)?;
                st.mode = st.kind() | (perm & 0o7777);
                st.uid = uid;
                st.gid = gid;
                if let Some(entries) = &mut st.access_acl {
                    acl::apply_mode(Arc::make_mut(entries), st.mode, false);
                }
                drop(tree);
                s.touch_ctime(ino)
            });
        }

        self.statement(|s| {
            let now = s.inode_now(ino)?;
            s.db()
                .prepare_cached(
                    "UPDATE inodes
                     SET mode = (mode & ?2) | ?3, uid = ?4, gid = ?5, ctime_ns = ?6,
                         obj_size = NULL, obj_blocks = NULL
                     WHERE ino = ?1",
                )
                .and_then(|mut st| {
                    st.execute(params![ino, mode::S_IFMT, perm & 0o7777, uid, gid, now])
                })
                .map_err(db_err)?;
            s.touch_ino(ino);
            s.object_changed(ino);
            Ok(())
        })
    }

    /// unlink(2): removes a dentry of a non-directory.
    pub fn unlink(&self, parent: Ino, name: &[u8]) -> Result<(), Errno> {
        self.remove_checked(parent, name, false, |_| Ok(()))
    }

    /// rmdir(2): removes an empty directory.
    pub fn rmdir(&self, parent: Ino, name: &[u8]) -> Result<(), Errno> {
        self.remove_checked(parent, name, true, |_| Ok(()))
    }

    /// Runs the caller's permission and mount checks on the same dentry that is removed.
    /// A missing name still goes through the caller's directory search permission check.
    pub(crate) fn remove_checked<T>(
        &self,
        parent: Ino,
        name: &[u8],
        rmdir: bool,
        check: impl FnOnce(Result<Option<Ino>, Errno>) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        self.inode_transaction(parent, |s| {
            // With the writer lock held the database is stable, but a peer may still be
            // publishing its cache generation after COMMIT. Discard just the affected entries.
            let shared = !s.is_ephemeral(parent) && !s.defers();
            if shared {
                s.invalidate_ino(parent);
                s.touch_name(parent, name);
            }
            let victim = s.lookup(parent, name);
            if shared && let Ok(Some(ino)) = victim {
                s.invalidate_ino(ino);
            }
            let result = check(victim)?;
            let ino = victim?.ok_or(Errno::ENOENT)?;
            match (rmdir, s.kind(ino)? == mode::S_IFDIR) {
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                (true, true) if ino == ROOT => return Err(Errno::EBUSY),
                (true, true) => s.remove_dir(parent, name, ino)?,
                (false, false) => s.remove_link(parent, name, ino)?,
            }
            Ok(result)
        })
    }

    /// rename(2)/renameat2(2): `noreplace` is `RENAME_NOREPLACE`, `exchange` is
    /// `RENAME_EXCHANGE`. The whole operation is done in one transaction.
    pub fn rename(
        &self,
        old_dir: Ino,
        old_name: &[u8],
        new_dir: Ino,
        new_name: &[u8],
        noreplace: bool,
        exchange: bool,
    ) -> Result<(), Errno> {
        if self.is_ephemeral(old_dir) != self.is_ephemeral(new_dir)
            || (self.is_ephemeral(old_dir)
                && self.tree_root(old_dir)? != self.tree_root(new_dir)?)
        {
            return Err(Errno::EXDEV);
        }

        self.inode_transaction(old_dir, |s| {
            let src = s.lookup(old_dir, old_name)?.ok_or(Errno::ENOENT)?;
            let dst = s.lookup(new_dir, new_name)?;
            let src_dir = s.stat_row(src)?.is_dir();
            if exchange {
                let dst = dst.ok_or(Errno::ENOENT)?;
                if src == dst {
                    return Ok(());
                }
                let dst_dir = s.stat_row(dst)?.is_dir();
                if (src_dir && s.is_ancestor(src, new_dir)?)
                    || (dst_dir && s.is_ancestor(dst, old_dir)?)
                {
                    return Err(Errno::EINVAL);
                }
                s.set_dentry(old_dir, old_name, dst)?;
                s.set_dentry(new_dir, new_name, src)?;
                if src_dir {
                    s.reparent_dir(src, old_dir, new_dir)?;
                }
                if dst_dir {
                    s.reparent_dir(dst, new_dir, old_dir)?;
                }
                s.dirs_changed(old_dir, new_dir)?;
                s.touch_ctime(src)?;
                return s.touch_ctime(dst);
            }
            if let Some(d) = dst {
                if noreplace {
                    return Err(Errno::EEXIST);
                }
                // The two names point at the same inode (hard links): do nothing
                if d == src {
                    return Ok(());
                }
                let dst_dir = s.stat_row(d)?.is_dir();
                match (src_dir, dst_dir) {
                    (true, false) => return Err(Errno::ENOTDIR),
                    (false, true) => return Err(Errno::EISDIR),
                    _ => {}
                }
            }
            if src_dir && s.is_ancestor(src, new_dir)? {
                return Err(Errno::EINVAL);
            }
            if dst.is_none() && s.stat_row(new_dir)?.nlink == 0 {
                return Err(Errno::ENOENT);
            }
            if let Some(d) = dst {
                if src_dir {
                    s.remove_dir(new_dir, new_name, d)?;
                } else {
                    s.remove_link(new_dir, new_name, d)?;
                }
                // A regular file renamed over another file: make its data durable before the
                // commit
                if !s.is_ephemeral(src) && s.stat_row(src)?.kind() == mode::S_IFREG {
                    s.replaced.borrow_mut().push(src);
                }
            }
            if s.is_ephemeral(old_dir) {
                s.ephemeral.borrow_mut().set_name(old_dir, old_name, None)?;
            } else {
                s.db()
                    .prepare_cached("DELETE FROM dentries WHERE parent = ?1 AND name = ?2")
                    .and_then(|mut st| st.execute(params![old_dir, old_name]))
                    .map_err(db_err)?;
                s.touch_name(old_dir, old_name);
            }
            s.set_dentry(new_dir, new_name, src)?;
            if src_dir {
                s.reparent_dir(src, old_dir, new_dir)?;
            }
            s.dirs_changed(old_dir, new_dir)?;
            s.touch_ctime(src)
        })
    }

    /// Whether `ancestor` is `dir` itself or one of its ancestor directories. The parent of the
    /// root directory and of directories not under the root directory is itself.
    pub(crate) fn is_ancestor(&self, ancestor: Ino, mut dir: Ino) -> Result<bool, Errno> {
        loop {
            if dir == ancestor {
                return Ok(true);
            }
            let up = self.parent(dir)?;
            if up == dir {
                return Ok(false);
            }
            dir = up;
        }
    }

    /// Removes a dentry pointing at a non-directory; when the last link goes, a regular file's
    /// object is deleted along with it.
    fn remove_link(&self, parent: Ino, name: &[u8], ino: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(parent) {
            self.touch_ctime(ino)?;
            let last = self.attrs(ino)?;
            let removed = if last.kind() == mode::S_IFREG && last.nlink == 1 {
                Some(self.stat(ino)?)
            } else {
                None
            };
            let mut tree = self.ephemeral.borrow_mut();
            tree.set_name(parent, name, None)?;
            let st = tree.edit_stat(ino)?;
            if let Some(removed) = removed {
                *st = removed;
            }
            st.nlink -= 1;
            if st.nlink == 0 {
                let kind = st.kind();
                if kind == mode::S_IFREG {
                    tree.undo.push(EphemeralUndo::RemovedObject(ino));
                }
                if matches!(kind, mode::S_IFREG | mode::S_IFLNK | mode::S_IFSOCK)
                    && self.pending_release.borrow_mut().insert(ino)
                {
                    tree.undo.push(EphemeralUndo::PendingRelease(ino));
                    self.set_sweep_bit(SWEEP_PENDING_RELEASE, true);
                    self.set_sweep_bit(SWEEP_INODE_DIRTY, true);
                }
            }
            drop(tree);
            return self.dir_changed(parent);
        }

        let (kind, data) = if self.defers() {
            self.with_row(ino, |st, data| (st.kind(), *data))?
        } else {
            // A peer may have committed a new backing before publishing its cache generation.
            let (st, data) = self.query_row(ino)?;
            (st.kind(), data)
        };
        let now = if data.held.is_some() {
            self.filesystem_now()?
        } else {
            now_ns()
        };
        self.db()
            .prepare_cached("DELETE FROM dentries WHERE parent = ?1 AND name = ?2")
            .and_then(|mut st| st.execute(params![parent, name]))
            .map_err(db_err)?;
        let nlink: u32 = self
            .db()
            .prepare_cached(
                "UPDATE inodes
                 SET nlink = nlink - 1, ctime_ns = ?2, obj_size = NULL, obj_blocks = NULL
                 WHERE ino = ?1
                 RETURNING nlink",
            )
            .and_then(|mut st| st.query_row(params![ino, now], |r| r.get(0)))
            .map_err(db_err)?;
        self.mark_dirty_object(ino);
        self.touch_name(parent, name);
        self.touch_ino(ino);
        self.dir_changed(parent)?;
        if nlink == 0 && kind == mode::S_IFREG {
            // Deleted after the commit: if the app is killed before the commit, the dentry is
            // still there, so the object must be too. A held file keeps sharing its object while
            // it may still be open: its descriptors still hold the shared object, and a write
            // through them must find what to copy ([`Store::release`])
            if data.held.is_none() {
                self.drop_object(ino, data)?;
            } else {
                self.pending_release.borrow_mut().insert(ino);
                self.set_sweep_bit(SWEEP_PENDING_RELEASE, true);
                self.set_sweep_bit(SWEEP_INODE_DIRTY, true);
            }
        } else if kind == mode::S_IFREG && data.held.is_none() {
            self.touch_object_ctime(data.object);
        }
        Ok(())
    }

    /// Removes the dentry of an empty directory.
    fn remove_dir(&self, parent: Ino, name: &[u8], ino: Ino) -> Result<(), Errno> {
        if !self.is_empty_dir(ino)? {
            return Err(Errno::ENOTEMPTY);
        }
        if self.is_ephemeral(parent) {
            let mut tree = self.ephemeral.borrow_mut();
            tree.set_name(parent, name, None)?;
            tree.edit_stat(ino)?.nlink = 0;
            tree.edit_stat(parent)?.nlink -= 1;
            drop(tree);
            return self.dir_changed(parent);
        }
        self.db()
            .prepare_cached("DELETE FROM dentries WHERE parent = ?1 AND name = ?2")
            .and_then(|mut st| st.execute(params![parent, name]))
            .map_err(db_err)?;
        self.db()
            .prepare_cached("UPDATE inodes SET nlink = 0 WHERE ino = ?1")
            .and_then(|mut st| st.execute(params![ino]))
            .map_err(db_err)?;
        self.db()
            .prepare_cached("UPDATE inodes SET nlink = nlink - 1 WHERE ino = ?1")
            .and_then(|mut st| st.execute(params![parent]))
            .map_err(db_err)?;
        self.touch_name(parent, name);
        self.touch_ino(ino);
        self.touch_ino(parent);
        self.dir_changed(parent)
    }

    /// Whether a directory is empty.
    fn is_empty_dir(&self, dir: Ino) -> Result<bool, Errno> {
        if self.is_ephemeral(dir) {
            return Ok(self.ephemeral.borrow().inode(dir)?.dentries.is_empty());
        }

        self.db()
            .prepare_cached("SELECT NOT EXISTS(SELECT 1 FROM dentries WHERE parent = ?1)")
            .and_then(|mut st| st.query_row(params![dir], |r| r.get(0)))
            .map_err(db_err)
    }

    fn set_dentry(&self, parent: Ino, name: &[u8], ino: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(parent) {
            return self
                .ephemeral
                .borrow_mut()
                .set_name(parent, name, Some(ino));
        }

        self.db()
            .prepare_cached(
                "INSERT OR REPLACE INTO dentries (parent, name, ino) VALUES (?1, ?2, ?3)",
            )
            .and_then(|mut st| st.execute(params![parent, name, ino]))
            .map_err(db_err)?;
        self.touch_name(parent, name);
        self.fill(Fill::Name(parent, name.to_vec(), ino));
        Ok(())
    }

    /// Updates `..` and the link counts on both sides when directory `dir` moves from under `from`
    /// to under `to`.
    fn reparent_dir(&self, dir: Ino, from: Ino, to: Ino) -> Result<(), Errno> {
        if from == to {
            return Ok(());
        }
        if self.is_ephemeral(dir) {
            let mut tree = self.ephemeral.borrow_mut();
            tree.undo.push(EphemeralUndo::Parent(dir, from));
            tree.inodes.get_mut(&dir).ok_or(Errno::ENOENT)?.parent = to;
            tree.edit_stat(from)?.nlink -= 1;
            tree.edit_stat(to)?.nlink += 1;
            return Ok(());
        }
        for (ino, delta) in [(from, -1i64), (to, 1)] {
            self.db()
                .prepare_cached("UPDATE inodes SET nlink = nlink + ?2 WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino, delta]))
                .map_err(db_err)?;
        }
        self.db()
            .prepare_cached("UPDATE inodes SET parent = ?2 WHERE ino = ?1")
            .and_then(|mut st| st.execute(params![dir, to]))
            .map_err(db_err)?;
        for ino in [dir, from, to] {
            self.touch_ino(ino);
        }
        Ok(())
    }

    /// A rename changed two directories ([`Store::dir_changed`]); the same directory is changed
    /// only once.
    fn dirs_changed(&self, a: Ino, b: Ino) -> Result<(), Errno> {
        self.dir_changed(a)?;
        if b != a { self.dir_changed(b) } else { Ok(()) }
    }

    /// The names in directory `dir` changed: its mtime and ctime become now, as with Linux's
    /// create, delete and rename (Python's import, Maildir and git detect changes by directory
    /// mtime). The new row goes into the cache: path resolution reads the directory's row at every
    /// level.
    fn dir_changed(&self, dir: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(dir) {
            let mut tree = self.ephemeral.borrow_mut();
            let st = tree.edit_stat(dir)?;
            st.mtime_ns = now_ns();
            st.ctime_ns = st.mtime_ns;
            return Ok(());
        }

        if let Some(dirs) = self.changed_dirs.borrow_mut().as_mut()
            && dirs.len() < MAX_CHANGED_DIRS
        {
            dirs.insert(dir);
        }
        let mut st = self.stat_row(dir)?;
        let now = now_ns();
        self.db()
            .prepare_cached(
                "UPDATE inodes SET atime_ns = coalesce(atime_ns, mtime_ns),
                        mtime_ns = ?2, ctime_ns = ?2 WHERE ino = ?1",
            )
            .and_then(|mut st| st.execute(params![dir, now]))
            .map_err(db_err)?;
        self.touch_ino(dir);
        (st.mtime_ns, st.ctime_ns) = (now, now);
        self.fill(Fill::Row(st));
        Ok(())
    }

    /// Sets an extended attribute. With `create` (`XATTR_CREATE`) it fails if the attribute
    /// exists, with `replace` (`XATTR_REPLACE`) if it does not.
    pub fn set_xattr(
        &self,
        ino: Ino,
        name: &[u8],
        value: &[u8],
        create: bool,
        replace: bool,
    ) -> Result<(), Errno> {
        self.inode_transaction(ino, |s| {
            let exists = s.get_xattr(ino, name).is_ok();
            if create && exists {
                return Err(Errno::EEXIST);
            }
            if replace && !exists {
                return Err(Errno::ENODATA);
            }
            if s.is_ephemeral(ino) {
                s.ephemeral.borrow_mut().set_xattr(ino, name, Some(value))?;
                return s.touch_ctime(ino);
            }
            s.db()
                .prepare_cached(
                    "INSERT OR REPLACE INTO xattrs (ino, name, value) VALUES (?1, ?2, ?3)",
                )
                .and_then(|mut st| st.execute(params![ino, name, value]))
                .map_err(db_err)?;
            if name == XATTR_NAME_CAPS {
                s.touch_file_caps();
            } else if name == ACL_ACCESS || name == ACL_DEFAULT {
                s.touch_acl_inos();
            }
            s.touch_ctime(ino)
        })
    }

    /// Reads an extended attribute; ENODATA if there is none.
    pub fn get_xattr(&self, ino: Ino, name: &[u8]) -> Result<Vec<u8>, Errno> {
        if name == ACL_ACCESS
            && let Some(entries) = self.attrs(ino)?.access_acl
            && !entries.is_empty()
        {
            return Ok(acl::acl_encode(&entries));
        }
        if self.is_ephemeral(ino) {
            return self
                .ephemeral
                .borrow()
                .inode(ino)?
                .xattrs
                .get(name)
                .cloned()
                .ok_or(Errno::ENODATA);
        }
        self.materialize_savepoint()?;
        self.db()
            .prepare_cached("SELECT value FROM xattrs WHERE ino = ?1 AND name = ?2")
            .and_then(|mut st| st.query_row(params![ino, name], |r| r.get(0)))
            .optional()
            .map_err(db_err)?
            .ok_or(Errno::ENODATA)
    }

    /// The names of all extended attributes.
    pub fn list_xattr(&self, ino: Ino) -> Result<Vec<Vec<u8>>, Errno> {
        if self.is_ephemeral(ino) {
            return Ok(self
                .ephemeral
                .borrow()
                .inode(ino)?
                .xattrs
                .keys()
                .cloned()
                .collect());
        }

        self.materialize_savepoint()?;
        let mut stmt = self
            .db()
            .prepare_cached("SELECT name FROM xattrs WHERE ino = ?1 ORDER BY name")
            .map_err(db_err)?;
        let rows = stmt.query_map(params![ino], |r| r.get(0)).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Removes an extended attribute; ENODATA if there is none.
    pub fn remove_xattr(&self, ino: Ino, name: &[u8]) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return self.transaction(|s| {
                s.ephemeral.borrow_mut().set_xattr(ino, name, None)?;
                s.touch_ctime(ino)
            });
        }

        self.persistent_transaction(|s| {
            let n = s
                .db()
                .prepare_cached("DELETE FROM xattrs WHERE ino = ?1 AND name = ?2")
                .and_then(|mut st| st.execute(params![ino, name]))
                .map_err(db_err)?;
            if n == 0 {
                return Err(Errno::ENODATA);
            }
            if name == XATTR_NAME_CAPS {
                s.touch_file_caps();
            } else if name == ACL_ACCESS || name == ACL_DEFAULT {
                s.touch_acl_inos();
            }
            s.touch_ctime(ino)
        })
    }

    /// Updates the inode's ctime within the caller's write transaction.
    pub(crate) fn touch_ctime(&self, ino: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return self.transaction(|s| {
                s.ephemeral.borrow_mut().edit_stat(ino)?.ctime_ns = now_ns();
                s.object_changed(ino);
                Ok(())
            });
        }

        let now = self.inode_now(ino)?;
        self.db()
            .prepare_cached(
                "UPDATE inodes SET ctime_ns = ?2, obj_size = NULL, obj_blocks = NULL WHERE ino = ?1",
            )
            .and_then(|mut st| st.execute(params![ino, now]))
            .map_err(db_err)?;
        self.touch_ino(ino);
        self.object_changed(ino);
        Ok(())
    }

    /// Sets the modification time: the host object's mtime for regular files, the database for
    /// the rest.
    pub fn set_mtime(&self, ino: Ino, mtime_ns: i64) -> Result<(), Errno> {
        self.set_times(ino, None, Some(FileTime::At(mtime_ns)))
    }

    /// Sets the requested times and updates ctime. Regular files use the filesystem clock.
    pub fn set_times(
        &self,
        ino: Ino,
        atime: Option<FileTime>,
        mtime: Option<FileTime>,
    ) -> Result<(), Errno> {
        let (st, data) = self.row(ino)?;
        if self.is_ephemeral(ino) {
            if st.kind() == mode::S_IFREG {
                let file = self.object(ino, libc::O_RDONLY)?;
                return self.set_times_open(ino, &file, atime, mtime);
            }
            return self.transaction(|s| {
                let mut tree = s.ephemeral.borrow_mut();
                let st = tree.edit_stat(ino)?;
                let now = now_ns();
                if let Some(t) = atime {
                    st.atime_ns = t.resolve(now);
                }
                if let Some(t) = mtime {
                    st.mtime_ns = t.resolve(now);
                }
                st.ctime_ns = now;
                Ok(())
            });
        }
        if st.kind() == mode::S_IFREG {
            if data.held.is_some() {
                return self.set_held_times(ino, atime, mtime);
            }
            let mut name = [0u8; 21];
            return self.set_object_times(
                ino,
                atime,
                || Ok(self.object_stat(data.object)?.atime_ns),
                || {
                    appine_hal::set_times_at(
                        self.meta.objects_dir.as_raw_fd(),
                        object_name(data.object, &mut name),
                        atime.map(FileTime::host),
                        mtime.map(FileTime::host),
                    )
                    .map_err(|e| object_err(ino, e))
                },
            );
        }
        let now = now_ns();
        self.statement(|s| s.set_row_times(ino, atime.map(|t| t.resolve(now)), mtime, now))
    }

    /// Sets the access and modification times of regular file `ino` through its open object: also
    /// works after the file is deleted (when the object has already been deleted).
    pub fn set_times_open(
        &self,
        ino: Ino,
        file: &File,
        atime: Option<FileTime>,
        mtime: Option<FileTime>,
    ) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return self.transaction(|s| {
                let host = appine_hal::fstat(file.as_raw_fd()).map_err(Errno)?;
                s.ephemeral
                    .borrow_mut()
                    .undo
                    .push(EphemeralUndo::ObjectTimes(
                        file.try_clone().map_err(io_err)?,
                        timestamp_ns(host.st_atime, host.st_atime_nsec),
                        timestamp_ns(host.st_mtime, host.st_mtime_nsec),
                    ));
                appine_hal::set_times_fd(
                    file.as_raw_fd(),
                    atime.map(FileTime::host),
                    mtime.map(FileTime::host),
                )
                .map_err(Errno)?;
                if atime.is_some() {
                    s.ephemeral.borrow_mut().edit_stat(ino)?.atime_ns = open_atime(file)?;
                }
                Ok(())
            });
        }

        if self.held(ino)? {
            return self.set_held_times(ino, atime, mtime);
        }
        self.set_object_times(
            ino,
            atime,
            || open_atime(file),
            || {
                appine_hal::set_times_fd(
                    file.as_raw_fd(),
                    atime.map(FileTime::host),
                    mtime.map(FileTime::host),
                )
                .map_err(|e| object_err(ino, e))
            },
        )
    }

    /// An explicit regular-file atime comes from the host filesystem clock again.
    fn set_object_times(
        &self,
        ino: Ino,
        atime: Option<FileTime>,
        read_atime: impl FnOnce() -> Result<i64, Errno>,
        set: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        self.clear_persisted_object_stat(ino, true)?;
        if atime.is_none() {
            self.meta.note_mutation();
            set()?;
            self.object_modified(ino);
            return Ok(());
        }
        self.statement(|s| {
            s.meta.note_mutation();
            set()?;
            s.object_modified(ino);
            s.write_atime(ino, read_atime()?)
        })
    }

    fn write_atime(&self, ino: Ino, time: i64) -> Result<(), Errno> {
        self.store_atime(ino, time, false, true)
    }

    fn store_atime(
        &self,
        ino: Ino,
        time: i64,
        creating: bool,
        structural: bool,
    ) -> Result<(), Errno> {
        let mut fills = self.fills.borrow_mut();
        let row = fills.iter_mut().find_map(|fill| match fill {
            Fill::Row(st) if st.ino == ino => Some(st),
            _ => None,
        });
        if row.as_ref().is_some_and(|st| st.atime_ns == time) {
            return Ok(());
        }
        self.db()
            .prepare_cached(if creating {
                "UPDATE inodes SET atime_ns = ?2, btime_ns = ?2 WHERE ino = ?1"
            } else {
                "UPDATE inodes SET atime_ns = ?2 WHERE ino = ?1"
            })
            .and_then(|mut st| st.execute(params![ino, time]))
            .map_err(db_err)?;
        self.mark_metadata(ino, structural);
        if let Some(st) = row {
            st.atime_ns = time;
            if creating {
                st.btime_ns = Some(time);
            }
            return Ok(());
        }
        if !creating {
            if let Some(existing) = fills.iter_mut().find_map(|fill| match fill {
                Fill::Atime(i, atime) if *i == ino => Some(atime),
                _ => None,
            }) {
                *existing = time;
                return Ok(());
            }
            if fills.len() < Fill::MAX {
                fills.push(Fill::Atime(ino, time));
                return Ok(());
            }
        }
        drop(fills);
        self.invalidate_ino(ino);
        Ok(())
    }

    /// An ordinary access changes only guest atime. Explicit utimens calls also change ctime.
    /// Returns `Ok(true)` when guest atime was actually updated.
    pub(crate) fn accessed(
        &self,
        ino: Ino,
        file: Option<&File>,
        relatime: bool,
    ) -> Result<bool, Errno> {
        const DAY_NS: i64 = 86_400 * 1_000_000_000;
        let relatime_due = |atime: i64, mtime: i64, ctime: i64, now: i64| {
            atime <= mtime || atime <= ctime || now.saturating_sub(atime) >= DAY_NS
        };
        let now = now_ns();
        if self.is_ephemeral(ino) {
            if self.flags(ino)? & inode_flags::NOATIME != 0 {
                return Ok(false);
            }
            if relatime {
                let st = match file {
                    Some(f) => self.stat_open(ino, f)?,
                    None => self.stat(ino)?,
                };
                if !relatime_due(st.atime_ns, st.mtime_ns, st.ctime_ns, now) {
                    return Ok(false);
                }
            }
            self.transaction(|s| {
                s.ephemeral.borrow_mut().edit_stat(ino)?.atime_ns = now;
                Ok(())
            })?;
            return Ok(true);
        }
        if relatime && self.relatime_is_fresh(ino, now, DAY_NS) {
            return Ok(false);
        }
        if self.flags(ino)? & inode_flags::NOATIME != 0 {
            return Ok(false);
        }
        let before_users = self.meta.commits.users_state();
        // Avoid a write transaction for most reads. When due, check again under the write lock.
        if relatime {
            let (atime, mtime, ctime) = self.inode_times(ino, file)?;
            if !relatime_due(atime, mtime, ctime, now) {
                self.record_relatime_fresh(ino, atime, before_users);
                return Ok(false);
            }
        }
        let (changed, fresh) = self.statement(|s| {
            if s.flags(ino)? & inode_flags::NOATIME != 0 {
                return Ok((false, None));
            }
            let now = if file.is_some() {
                s.filesystem_now()?
            } else {
                now_ns()
            };
            if !relatime {
                s.store_atime(ino, now, false, false)?;
                return Ok((true, None));
            }
            let (atime, mtime, ctime) = s.inode_times(ino, file)?;
            let (updated, atime) = if relatime_due(atime, mtime, ctime, now) {
                s.store_atime(ino, now, false, false)?;
                (true, now)
            } else {
                (false, atime)
            };
            Ok((updated, (atime > mtime && atime > ctime).then_some(atime)))
        })?;
        if let Some(atime) = fresh {
            self.record_relatime_fresh(ino, atime, before_users);
        }
        Ok(changed)
    }

    /// Returns `(atime_ns, mtime_ns, ctime_ns)` for `ino` without cloning [`Stat`] or stat-ing
    /// the host object for directories, held regular files, and clean persisted regular files
    /// whose timestamps live in SQLite.
    fn inode_times(&self, ino: Ino, file: Option<&File>) -> Result<(i64, i64, i64), Errno> {
        let (kind, nlink, row_times, data) = self.with_row(ino, |st, data| {
            (
                st.kind(),
                st.nlink,
                (st.atime_ns, st.mtime_ns, st.ctime_ns),
                *data,
            )
        })?;
        if kind != mode::S_IFREG || data.held.is_some() {
            return Ok(row_times);
        }
        if !self.is_ephemeral(ino)
            && nlink > 0
            && data.object == ino
            && let Some(atime) = data.atime
            && data.obj_stat.is_some()
            && self.meta.sole_users_state().is_some()
        {
            return Ok((atime, row_times.1, row_times.2));
        }
        #[cfg(test)]
        self.meta.accessed_stats.fetch_add(1, Ordering::Relaxed);
        let host = match file {
            Some(file) => appine_hal::fstat(file.as_raw_fd()).map_err(Errno)?,
            None => {
                let mut name = [0u8; 21];
                appine_hal::stat_at(
                    self.meta.objects_dir.as_raw_fd(),
                    object_name(data.object, &mut name),
                )
                .map_err(Errno)?
            }
        };
        let atime = data
            .atime
            .unwrap_or_else(|| timestamp_ns(host.st_atime, host.st_atime_nsec));
        let mtime = timestamp_ns(host.st_mtime, host.st_mtime_nsec);
        let ctime = timestamp_ns(host.st_ctime, host.st_ctime_nsec);
        Ok((atime, mtime, ctime))
    }

    fn relatime_is_fresh(&self, ino: Ino, now: i64, day_ns: i64) -> bool {
        let Some(users) = self.meta.sole_users_state() else {
            return false;
        };
        let commits = self.meta.commits.get();
        self.cached(|c| {
            if c.generation != commits || c.relatime_state != users {
                return false;
            }
            let Some(atime) = c.relatime(ino) else {
                return false;
            };
            now.saturating_sub(atime) < day_ns
        })
    }

    fn record_relatime_fresh(&self, ino: Ino, atime: i64, before_users: u64) {
        if self.writing.get() || !self.may_cache_object(ino, before_users) {
            return;
        }
        let commits = self.meta.commits.get();
        self.update(|c| {
            let cleared = (c.generation != commits).then(|| {
                self.meta.note_mutation();
                c.take_clear(commits)
            });
            (cleared, c.insert_relatime(ino, atime, before_users))
        });
    }

    /// A held regular file keeps its timestamps in SQLite across sharing and copy-up. Sample
    /// the objects directory's ctime so they use the same filesystem clock as the original
    /// object, without changing any file visible to the guest.
    fn filesystem_now(&self) -> Result<i64, Errno> {
        let dir = self.meta.objects_dir.as_raw_fd();
        let now = Some(appine_hal::TIME_NOW);
        appine_hal::set_times_at(dir, c".", now, now).map_err(Errno)?;
        let st = appine_hal::stat_at(dir, c".").map_err(Errno)?;
        Ok(timestamp_ns(st.st_ctime, st.st_ctime_nsec))
    }

    fn inode_now(&self, ino: Ino) -> Result<i64, Errno> {
        if self.held(ino)? {
            self.filesystem_now()
        } else {
            Ok(now_ns())
        }
    }

    /// The times of held regular file `ino` are the database's; ctime becomes now.
    fn set_held_times(
        &self,
        ino: Ino,
        atime: Option<FileTime>,
        mtime: Option<FileTime>,
    ) -> Result<(), Errno> {
        self.persistent_transaction(|s| {
            let now = s.filesystem_now()?;
            let atime = atime.map(|t| t.resolve(now));
            s.db()
                .prepare_cached(
                    "UPDATE shared SET atime_ns = coalesce(?2, atime_ns) WHERE ino = ?1",
                )
                .and_then(|mut st| st.execute(params![ino, atime]))
                .map_err(db_err)?;
            s.set_row_times(ino, atime, mtime, now)
        })
    }

    /// Store the inode's ctime and any requested mtime using the caller's clock.
    fn set_row_times(
        &self,
        ino: Ino,
        atime: Option<i64>,
        mtime: Option<FileTime>,
        now: i64,
    ) -> Result<(), Errno> {
        let mtime = mtime.map(|t| t.resolve(now));
        self.db()
            .prepare_cached(
                "UPDATE inodes SET mtime_ns = coalesce(?2, mtime_ns), ctime_ns = ?3,
                        atime_ns = coalesce(?4, atime_ns, mtime_ns) WHERE ino = ?1",
            )
            .and_then(|mut st| st.execute(params![ino, mtime, now, atime]))
            .map_err(db_err)?;
        self.touch_ino(ino);
        Ok(())
    }

    // ---- Transactions and deferred commits ----

    pub(super) fn inode_transaction<T>(
        &self,
        ino: Ino,
        f: impl FnOnce(&Store) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        self.transaction_for_layer(self.is_ephemeral(ino), f)
    }

    fn transaction_for_layer<T>(
        &self,
        ephemeral: bool,
        f: impl FnOnce(&Store) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        if ephemeral {
            self.transaction(f)
        } else {
            self.persistent_transaction(f)
        }
    }

    fn start_op(&self, savepoint: bool) -> Op<'_> {
        self.check_owner();
        self.writing.set(true);
        Op {
            store: self,
            savepoint,
            doomed: self.doomed.borrow().len(),
            replaced: self.replaced.borrow().len(),
            tmpfile_undo: self.tmpfile_undo.borrow().len(),
            done: false,
        }
    }

    fn finish_ephemeral(&self, ok: bool) {
        let mut tree = self.ephemeral.borrow_mut();
        let mut undo = std::mem::take(&mut tree.undo);
        for entry in undo.drain(..).rev() {
            if ok {
                if let EphemeralUndo::RemovedObject(ino) = entry {
                    self.remove_ephemeral_object(ino);
                }
            } else {
                self.undo_ephemeral_change(&mut tree, entry);
            }
        }
        tree.undo = undo;
    }

    fn remove_ephemeral_object(&self, ino: Ino) {
        if let Err(e) = self.with_object_dir(ino, |dir| remove_object(dir, ino)) {
            crate::debug::log(format_args!("tmpfs: removing object {ino}: {e}"));
        }
    }

    fn undo_ephemeral_change(&self, tree: &mut EphemeralStore, entry: EphemeralUndo) {
        use EphemeralUndo::*;
        match entry {
            Insert(ino) => {
                tree.inodes.remove(&ino);
                tree.roots.remove(&ino);
                tree.adopted.remove(&ino);
                self.has_adopted.set(!tree.adopted.is_empty());
            }
            Stat(ino, st) => tree.inodes.get_mut(&ino).unwrap().stat = *st,
            Parent(ino, parent) => tree.inodes.get_mut(&ino).unwrap().parent = parent,
            Dentry(dir, name, old) => {
                restore_entry(&mut tree.inodes.get_mut(&dir).unwrap().dentries, name, old);
            }
            Xattr(ino, name, old) => {
                restore_entry(&mut tree.inodes.get_mut(&ino).unwrap().xattrs, name, old);
            }
            RemovedInode(node, pending) => {
                let ino = node.stat.ino;
                if node.root == ino {
                    tree.roots.insert(ino);
                }
                if node.in_main_objects {
                    tree.adopted.insert(ino);
                    self.has_adopted.set(true);
                }
                if pending {
                    self.pending_release.borrow_mut().insert(ino);
                    self.set_sweep_bit(SWEEP_PENDING_RELEASE, true);
                    self.set_sweep_bit(SWEEP_INODE_DIRTY, true);
                }
                tree.inodes.insert(ino, *node);
            }
            PendingRelease(ino) => {
                let mut pending = self.pending_release.borrow_mut();
                pending.remove(&ino);
                self.set_sweep_bit(SWEEP_PENDING_RELEASE, !pending.is_empty());
            }
            ObjectTimes(file, atime, mtime) => {
                if let Err(e) = appine_hal::set_times_fd(
                    file.as_raw_fd(),
                    Some(FileTime::At(atime).host()),
                    Some(FileTime::At(mtime).host()),
                ) {
                    crate::debug::log(format_args!("tmpfs: restoring object times: {e}"));
                }
            }
            CreatedObject(ino) => self.remove_ephemeral_object(ino),
            RemovedObject(_) => {}
        }
    }

    /// Runs `f` as one metadata operation: either all of it takes effect or (when `f` fails or
    /// panics) all of it is rolled back. The operation is a savepoint in the deferred write
    /// transaction (module docs); the write transaction takes the write lock right at its start
    /// (`IMMEDIATE`): a transaction that reads first and writes later cannot be upgraded to a
    /// write transaction after another process has committed, and busy_timeout does not help
    /// then. When already inside an operation (importing a rootfs is one whole operation), it
    /// joins the enclosing one.
    pub fn transaction<T>(&self, f: impl FnOnce(&Store) -> Result<T, Errno>) -> Result<T, Errno> {
        if self.writing.get() {
            return f(self);
        }
        let mut op = self.start_op(true);
        self.lazy_savepoint.set(true);
        let r = f(self);
        if self.lazy_savepoint.replace(false) {
            op.savepoint = false;
            op.finish(r.is_ok());
            return r;
        }
        self.end_operation(op, r)
    }

    fn persistent_transaction<T>(
        &self,
        f: impl FnOnce(&Store) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        self.operation(true, f)
    }

    /// An operation with only one write statement (changing permissions, owner, times): the
    /// statement itself is atomic, and on failure SQLite undoes only it, so no savepoint is
    /// needed.
    fn statement<T>(&self, f: impl FnOnce(&Store) -> Result<T, Errno>) -> Result<T, Errno> {
        self.operation(false, f)
    }

    fn operation<T>(
        &self,
        savepoint: bool,
        f: impl FnOnce(&Store) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        if self.snapshot_at.get().is_none()
            && self.pending.get().is_none()
            && !self.db().is_autocommit()
        {
            return f(self);
        }
        if self.writing.get() {
            self.materialize_savepoint()?;
            return f(self);
        }
        self.begin_write()?;
        if savepoint {
            self.exec("SAVEPOINT op")?;
        }
        let op = self.start_op(savepoint);
        let r = f(self);
        self.end_operation(op, r)
    }

    /// An outer namespace transaction can operate entirely on tmpfs. Acquire the
    /// SQLite writer lock before its first persistent read (including cache hits).
    fn materialize_savepoint(&self) -> Result<(), Errno> {
        if self.lazy_savepoint.get() {
            self.begin_write()?;
            self.exec("SAVEPOINT op")?;
            self.lazy_savepoint.set(false);
        }
        Ok(())
    }

    fn begin_write(&self) -> Result<(), Errno> {
        if self.pending.get().is_none() {
            self.mark_write_started()?;
            self.changes_at_begin.set(self.db().total_changes());
            if self.db().is_autocommit() {
                self.exec("BEGIN IMMEDIATE")?;
            }
            self.pending.set(Some(Instant::now()));
            if self.defers()
                && let Some(wake) = &*self.waker.borrow()
            {
                wake();
            }
        }
        Ok(())
    }

    fn end_operation<T>(&self, mut op: Op<'_>, result: Result<T, Errno>) -> Result<T, Errno> {
        let r = match result {
            Ok(v) if op.savepoint => self.exec("RELEASE op").map(|()| v),
            r => r,
        };
        if r.is_ok() {
            self.tx_created
                .borrow_mut()
                .append(&mut self.created.borrow_mut());
        }
        // A mixed adoption must be committed before the in-memory undo log is discarded.
        let r = if r.is_ok() && op.savepoint && !self.ephemeral.borrow().undo.is_empty() {
            op.savepoint = false;
            // A peer can change these rows after COMMIT and before Op drops.
            self.fills.borrow_mut().clear();
            self.commit().and(r)
        } else {
            r
        };
        op.finish(r.is_ok());
        // Commit immediately when another process is also using the store, so that it does not
        // miss the changes; also commit once deferred long enough
        let overdue = self
            .pending
            .get()
            .is_some_and(|t| t.elapsed() >= self.delay);
        if self.snapshot_at.get().is_none() && (overdue || !self.defers()) {
            self.commit()?;
        }
        r
    }

    /// Write transactions may be deferred: no other connection is open on the store.
    fn defers(&self) -> bool {
        self.meta.commits.active_users() <= 1
    }

    /// Takes the directories whose dentries changed (created, removed, renamed) since the last
    /// call; recording starts at the first call (the app has the Files app refresh them, the
    /// android/documents map). Directories are recorded as of the operation, so ones whose changes
    /// were later rolled back are included too.
    pub fn take_changed_dirs(&self) -> Vec<Ino> {
        let mut dirs = self.changed_dirs.borrow_mut();
        match dirs.as_mut() {
            Some(set) => std::mem::take(set).into_iter().collect(),
            None => {
                *dirs = Some(Default::default());
                Vec::new()
            }
        }
    }

    /// Enables or disables changed-directory tracking. Disabling clears any buffered directories
    /// so VFS mutations avoid recording directory changes while host file access is turned off.
    pub fn set_track_changed_dirs(&self, track: bool) {
        let mut dirs = self.changed_dirs.borrow_mut();
        if track {
            if dirs.is_none() {
                *dirs = Some(Default::default());
            }
        } else {
            *dirs = None;
        }
    }

    /// Wakes `wake` when a commit is deferred ([`Store::commit_due`]).
    pub fn set_waker(&self, wake: Box<dyn Fn()>) {
        *self.waker.borrow_mut() = Some(wake);
    }

    /// Commits the deferred write transaction if it is due; if not yet, returns when it will be
    /// due.
    pub fn commit_due(&self) -> Option<Instant> {
        let due = self.pending.get()? + self.delay;
        if Instant::now() < due {
            return Some(due);
        }
        if self.reaper_enabled {
            self.flush_pending_obj_stats();
        }
        let _ = self.commit();
        None
    }

    /// Commits the deferred write transaction (on fsync, sync, close) and then deletes the objects
    /// waiting for it. If the commit fails, all deferred changes are lost: the database returns to
    /// the state of the last commit, and the whole cache is cleared. Only writes into the WAL,
    /// without waiting for it to be durable ([`Meta::sync_metadata`]).
    pub fn commit(&self) -> Result<(), Errno> {
        if self.pending.take().is_none() {
            return Ok(());
        }
        let changed = self.db().total_changes() != self.changes_at_begin.get()
            || !self.doomed.borrow().is_empty()
            || !self.replaced.borrow().is_empty();
        self.flush_replaced();
        let r = self.exec("COMMIT");
        let doomed = std::mem::take(&mut *self.doomed.borrow_mut());
        if r.is_err() {
            self.rollback_pending()?;
            return r;
        }
        self.tx_created.borrow_mut().clear();
        if self.reaper_enabled
            && self.reaper.borrow().is_none()
            && self.meta.reaper.needs_checkpoint()
        {
            self.ensure_reaper();
        }
        if !changed {
            self.dirty_meta_pending.borrow_mut().clear();
            self.reap_inline();
            return Ok(());
        }
        self.tmpfile_undo.borrow_mut().clear();
        let (lo, hi) = self.meta.commits.fresh();
        lo.store(0, Ordering::SeqCst);
        hi.store(0, Ordering::SeqCst);
        // The counter must be bumped after the commit: if bumped before, another process could
        // reread the old content before the commit completes and record it under the new count.
        // If someone else changed the counter before this, our own cache is invalidated as a
        // whole too. It must also be bumped before objects are handed to the background thread
        // for deletion: the thread judges by the counter whether this commit is durable
        // ([`Meta::sync_metadata`])
        let before = self.meta.commits.bump();
        if self.meta.commits.active_users() > 1 {
            self.host_writers.bump();
        }
        let id = before + 1;
        if self.last_seen_commit.replace(id) != before {
            self.meta_commits_floor.set(before);
        }
        let mut history = self.meta_commits.borrow_mut();
        for (ino, structural) in self.dirty_meta_pending.borrow_mut().drain() {
            let entry = history.entry(ino).or_default();
            entry.0 = id;
            if structural {
                entry.1 = id;
            }
        }
        if history.len() > 65536 {
            let durable = self.meta.durable.load(Ordering::Acquire);
            history.retain(|_, (all, _)| *all >= durable);
            if history.len() > 65536 {
                history.clear();
                self.meta_commits_floor.set(id);
            }
        }
        drop(history);
        self.update(|c| {
            if before == c.generation {
                c.generation = before + 1;
                None
            } else {
                self.meta.note_mutation();
                Some(c.take_clear(before + 1))
            }
        });
        self.reap_later(doomed);
        Ok(())
    }

    fn rollback_pending(&self) -> Result<(), Errno> {
        // While the writer is held, another connection cannot reuse our object numbers.
        // SQLite can also roll back implicitly (e.g. on I/O error). In that case reacquire
        // the writer and check whether any rolled-back numbers have since been reused.
        let cleanup = self.discard_rolled_back_objects().inspect_err(|_| {
            // Force object reconciliation on the next exclusive open even if a peer
            // clears the shared fresh range first.
            let _ = self.lock.set_len(BOOT_TOKEN_OFFSET);
        });
        let rollback = if self.db().is_autocommit() {
            Ok(())
        } else {
            self.exec("ROLLBACK")
        };
        self.doomed.borrow_mut().clear();
        self.replaced.borrow_mut().clear();
        self.clear_cache(None);
        *self.changed_backings.borrow_mut() = None;
        self.dirty_meta_pending.borrow_mut().clear();
        let current = self.meta.commits.get();
        self.last_seen_commit.set(current);
        self.meta_commits_floor.set(current);
        self.rollback_tmpfiles(0);
        rollback.and(cleanup)
    }

    fn discard_rolled_back_objects(&self) -> Result<(), Errno> {
        let rolled_back = self.db().is_autocommit();
        let created = std::mem::take(&mut *self.tx_created.borrow_mut());
        if rolled_back {
            if created.is_empty() {
                return Ok(());
            }
            self.exec("BEGIN IMMEDIATE")?;
        }
        for ino in created {
            if rolled_back && self.object_number_in_use(ino)? {
                continue;
            }
            self.unlink_new_object(ino)?;
        }
        if self.defers() {
            let (lo, hi) = self.meta.commits.fresh();
            lo.store(0, Ordering::SeqCst);
            hi.store(0, Ordering::SeqCst);
        }
        Ok(())
    }

    /// A peer can reuse a rolled-back number for a regular inode or a shared backing.
    fn object_number_in_use(&self, ino: Ino) -> Result<bool, Errno> {
        self.db()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM inodes WHERE ino = ?1 AND (mode & ?2) = ?3)
                     OR EXISTS(SELECT 1 FROM shared WHERE object = ?1)",
                params![ino, mode::S_IFMT, mode::S_IFREG],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    /// Makes the data of regular files in the write transaction that were renamed over other
    /// files ([`Store::rename`]) durable before the commit: after the commit the host may write
    /// the WAL back to disk at any time, and by then the new file's content must already be on
    /// disk, so that after power loss the name does not hold an empty or truncated file. Native
    /// ext4 does the same on a replacing rename (auto_da_alloc), and apk installing files and
    /// editors saving rely on it without calling fsync; Appine's renames are only in the
    /// database, invisible to the host. A few files are fdatasynced one by one (writeback is
    /// started for all of them first, which ext4 merges into one journal commit); for more, the
    /// whole filesystem is syncfsed once. This holds the BKL, so other processes wait during the
    /// flush. Failures to flush are only logged.
    fn flush_replaced(&self) {
        let mut inos = std::mem::take(&mut *self.replaced.borrow_mut());
        if inos.is_empty() {
            return;
        }
        inos.sort_unstable();
        inos.dedup();
        let r = if inos.len() > FLUSH_EACH {
            appine_hal::syncfs(self.meta.fs.as_raw_fd())
        } else {
            // Files deleted after the rename cannot be opened and need no attention
            let files: Vec<File> = inos
                .iter()
                .filter_map(|&ino| self.open_object(ino, false).ok())
                .collect();
            for f in &files {
                let _ = appine_hal::sync_file_range(
                    f.as_raw_fd(),
                    0,
                    0,
                    appine_hal::SYNC_FILE_RANGE_WRITE,
                );
            }
            files
                .iter()
                .try_for_each(|f| appine_hal::fsync(f.as_raw_fd(), true))
        };
        if let Err(e) = r {
            crate::debug::log(format_args!("inode store: flushing replaced files: {e}"));
        }
        #[cfg(test)]
        self.meta
            .flushes
            .fetch_add(inos.len() as u64, Ordering::Relaxed);
    }

    fn ensure_reaper(&self) -> bool {
        if !self.reaper_enabled || self.reaper_failed.get() {
            return false;
        }
        let mut thread = self.reaper.borrow_mut();
        if thread.is_some() {
            return true;
        }
        let (meta, path) = (self.meta.clone(), self.db_path.clone());
        match std::thread::Builder::new()
            .name("objects-reaper".into())
            .spawn(move || reap(meta, path))
        {
            Ok(t) => {
                *thread = Some(t);
                true
            }
            Err(_) => {
                self.reaper_failed.set(true);
                // Reinstall SQLite's default hook and checkpoint threshold.
                let _ = self
                    .db()
                    .pragma_update(None, "wal_autocheckpoint", CHECKPOINT_PAGES);
                false
            }
        }
    }

    /// Hands objects to the background thread for deletion; deletes them itself when the thread
    /// was not started.
    fn reap_later(&self, inos: Vec<Ino>) {
        if inos.is_empty() {
            self.reap_inline();
            return;
        }
        if !self.ensure_reaper() {
            self.inline_pending.borrow_mut().extend(inos);
            self.reap_inline();
            return;
        }
        let r = &self.meta.reaper;
        let mut st = r.state.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        {
            st.handed += inos.len();
        }
        st.queue.extend(inos);
        drop(st);
        r.work.notify_one();
    }

    fn reap_inline(&self) {
        let mut pending = self.inline_pending.borrow_mut();
        if pending.is_empty() {
            return;
        }
        if let Err(e) = self.meta.sync_metadata() {
            crate::debug::log(format_args!("inode store: syncing the WAL: {e:?}"));
            return;
        }
        for ino in pending.drain(..) {
            let _ = self.remove_object(ino);
        }
    }

    // ---- Metadata cache ----

    /// Called before reading the cache: clears it first if it is stale. Returns the current commit
    /// count when query results may be filled into the cache (not inside an operation).
    fn cache_generation(&self) -> Result<Option<u64>, Errno> {
        self.materialize_savepoint()?;
        let now = self.meta.commits.get();
        if self.cached(|c| c.generation != now) {
            self.clear_cache(Some(now));
        }
        Ok((!self.writing.get()).then_some(now))
    }

    /// Clears the metadata cache and bumps [`Meta::mutations`], dropping the cleared tables after
    /// releasing `Meta::lock.write()`. Keeps the current generation when `generation` is `None`.
    fn clear_cache(&self, generation: Option<u64>) {
        self.update(|c| {
            self.meta.note_mutation();
            c.take_clear(generation.unwrap_or(c.generation))
        });
    }

    /// Called on a cache miss, before querying the database: inside [`Store::snapshot`], the
    /// first query starts the read transaction.
    fn begin_read(&self) -> Result<(), Errno> {
        self.materialize_savepoint()?;
        if self.pending.get().is_none() && self.snapshot_at.get() == Some(None) {
            self.snapshot_at.set(Some(Some(self.meta.commits.get())));
            self.exec("BEGIN")?;
        }
        Ok(())
    }

    /// Whether a result just queried may go into the cache: nobody has committed since the read
    /// transaction began, nor during this query (otherwise the result may be older than
    /// `generation`).
    fn may_fill(&self, generation: u64) -> bool {
        self.snapshot_at
            .get()
            .flatten()
            .is_none_or(|s| s == generation)
            && self.meta.commits.get() == generation
    }

    /// Name `name` in directory `dir` changed: removes the affected entries from our own cache.
    /// Other processes' caches are invalidated at commit ([`Store::commit`]).
    fn touch_name(&self, dir: Ino, name: &[u8]) {
        self.fills
            .borrow_mut()
            .retain(|f| !matches!(f, Fill::Name(d, n, _) if *d == dir && n == name));
        self.update(|c| c.touch_name(dir, name));
    }

    fn mark_metadata(&self, ino: Ino, structural: bool) {
        let mut pending = self.dirty_meta_pending.borrow_mut();
        let old = pending.get(&ino).copied();
        if old == Some(true) || old == Some(structural) {
            return;
        }
        if self.writing.get() {
            self.meta_undo.borrow_mut().push((ino, old));
        }
        pending.insert(ino, structural);
    }

    pub(crate) fn is_metadata_durable(&self, ino: Ino, data_only: bool) -> bool {
        if self.is_ephemeral(ino) {
            return true;
        }
        // A peer may have committed metadata that its generation does not yet include.
        // Only a sole connection can use per-inode history to skip the WAL flush.
        if !self.defers() {
            return false;
        }
        let current = self.meta.commits.get();
        if self.last_seen_commit.replace(current) != current {
            self.meta_commits_floor.set(current);
        }
        if self.pending.get().is_some()
            && self
                .dirty_meta_pending
                .borrow()
                .get(&ino)
                .is_some_and(|structural| *structural || !data_only)
        {
            return false;
        }
        let (all, structural) = self
            .meta_commits
            .borrow()
            .get(&ino)
            .copied()
            .unwrap_or_default();
        let needed = if data_only { structural } else { all };
        self.meta.durable.load(Ordering::Acquire) > needed.max(self.meta_commits_floor.get())
    }

    /// The row of inode `ino` changed (as above).
    fn touch_ino(&self, ino: Ino) {
        self.mark_metadata(ino, true);
        self.invalidate_ino(ino);
    }

    fn invalidate_ino(&self, ino: Ino) {
        self.fills.borrow_mut().retain(|f| {
            !matches!(
                f,
                Fill::Row(Stat { ino: i, .. }) | Fill::Atime(i, _) if *i == ino
            )
        });
        self.update(|c| {
            self.meta.note_mutation();
            c.touch_ino(ino);
        });
    }

    /// Marks regular file `ino`'s host object as modified outside SQLite (data write, truncate,
    /// fallocate, copy, writable shared mapping, or host-only mtime update) so cached regular-file
    /// host stats and `relatime` state are re-checked on the next read.
    pub(crate) fn object_modified(&self, ino: Ino) {
        if self.is_ephemeral(ino) {
            return;
        }
        self.mark_dirty_object(ino);
        if self.meta.commits.active_users() > 1 {
            self.host_writers.bump();
        }
        self.meta.note_mutation();
        if self.cached(|c| c.row(ino).is_some_and(|(_, d)| d.obj_stat.is_some())) {
            let _ = self.clear_persisted_object_stat(ino, false);
        }
        if self.cached(|c| c.has_object_or_relatime(ino)) {
            self.update(|c| c.invalidate_object(ino));
        }
    }

    fn mark_dirty_object(&self, ino: Ino) {
        if self.is_ephemeral(ino) || self.dirty_all.get() {
            return;
        }
        let mut dirty = self.dirty_objects.borrow_mut();
        if dirty.insert(ino) {
            crate::native::bump_exec_cache_epoch();
        }
        if dirty.len() >= Cache::MAX_ENTRIES {
            dirty.clear();
            self.dirty_all.set(true);
        }
    }

    fn is_dirty_object(&self, ino: Ino) -> bool {
        self.dirty_all.get() || self.dirty_objects.borrow().contains(&ino)
    }

    fn clear_persisted_object_stat_in_tx(&self, ino: Ino) -> Result<bool, Errno> {
        self.mark_dirty_object(ino);
        let n = self
            .db()
            .prepare_cached(
                "UPDATE inodes SET obj_size = NULL, obj_blocks = NULL
                 WHERE ino = ?1 AND obj_size IS NOT NULL",
            )
            .and_then(|mut st| st.execute(params![ino]))
            .map_err(db_err)?;
        if n > 0 {
            self.touch_ino(ino);
        }
        Ok(n > 0)
    }

    /// Clears persisted `obj_size`/`obj_blocks` for regular file `ino` before exposing its object
    /// for host mutation. When `commit_now` is set and a cached value was actually cleared outside
    /// an active write operation or snapshot, commits immediately so a crash after the subsequent
    /// host write cannot leave stale metadata in the WAL.
    fn clear_persisted_object_stat(&self, ino: Ino, commit_now: bool) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return Ok(());
        }
        self.mark_dirty_object(ino);
        let has_persisted = if self.defers() {
            match self.row(ino) {
                Ok((_, data)) => data.obj_stat.is_some(),
                Err(Errno::ENOENT) => return Ok(()),
                Err(e) => return Err(e),
            }
        } else {
            true
        };
        if !has_persisted {
            return Ok(());
        }
        let changed = self.statement(|s| s.clear_persisted_object_stat_in_tx(ino))?;
        if changed && commit_now && !self.writing.get() && self.snapshot_at.get().is_none() {
            self.commit()?;
        }
        Ok(())
    }

    /// Persists the final host metadata of regular file `ino` (just populated via `file`, e.g. by
    /// rootfs import or `write_file_owned`) into SQLite so subsequent cold stats avoid `fstatat`.
    pub(crate) fn cache_object_stat(&self, ino: Ino, file: &File) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return Ok(());
        }
        let host = appine_hal::fstat(file.as_raw_fd()).map_err(Errno)?;
        let obj = ObjectStat::from_host(&host);
        let (Ok(size), Ok(blocks)) = (i64::try_from(obj.size), i64::try_from(obj.blocks)) else {
            return Ok(());
        };
        self.statement(|s| {
            let n = s
                .db()
                .prepare_cached(
                    "UPDATE inodes
                     SET mtime_ns = ?2, ctime_ns = ?3, obj_size = ?4, obj_blocks = ?5
                     WHERE ino = ?1 AND (mode & ?6) = ?7
                       AND atime_ns IS NOT NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM shared
                           WHERE shared.ino = inodes.ino AND shared.atime_ns IS NOT NULL
                       )",
                )
                .and_then(|mut st| {
                    st.execute(params![
                        ino,
                        obj.mtime_ns,
                        obj.ctime_ns,
                        size,
                        blocks,
                        mode::S_IFMT,
                        mode::S_IFREG
                    ])
                })
                .map_err(db_err)?;
            if n > 0 {
                s.touch_ino(ino);
            }
            Ok(())
        })
    }

    pub(crate) fn has_pending_obj_stats(&self, min: usize) -> bool {
        self.meta.pending_obj_stats_count.load(Ordering::Acquire) >= min
    }

    pub(crate) fn maybe_flush_pending_obj_stats(&self) {
        if self.has_pending_obj_stats(PENDING_OBJ_STATS_FLUSH) {
            self.flush_pending_obj_stats();
        }
    }

    /// Drains host stats observed on unlocked `Reader::stat` or cold `Store::stat` misses,
    /// populating RAM `Cache::object_stats` for warm hits and lazily backfilling SQLite
    /// `obj_size`/`obj_blocks` for clean, unmodified regular files. Best-effort: never fails the
    /// caller on SQLite errors.
    pub(crate) fn flush_pending_obj_stats(&self) {
        if !self.has_pending_obj_stats(1) || self.writing.get() || self.snapshot_at.get().is_some()
        {
            return;
        }
        let batch = {
            let mut queue = self
                .meta
                .pending_obj_stats
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.meta
                .pending_obj_stats_count
                .store(0, Ordering::Release);
            std::mem::take(&mut *queue)
        };
        if batch.is_empty() {
            return;
        }
        let Some(sole_users) = self.meta.sole_users_state() else {
            return;
        };
        let Ok(Some(generation)) = self.cache_generation() else {
            return;
        };
        let obj_mut_now = self.meta.obj_mutations.load(Ordering::SeqCst);
        let can_persist = self.reaper_enabled;

        let writable = self.writable_maps.borrow();
        let mut seen = HashSet::with_capacity(batch.len());
        let mut ram_updates = Vec::new();
        let mut sql_updates = Vec::new();
        for item in batch.into_iter().rev() {
            if !seen.insert(item.ino)
                || item.users != sole_users
                || item.obj_mut_before != obj_mut_now
                || writable.contains(&item.ino)
            {
                continue;
            }
            if can_persist
                && !self.is_dirty_object(item.ino)
                && let (Ok(size), Ok(blocks)) =
                    (i64::try_from(item.obj.size), i64::try_from(item.obj.blocks))
            {
                sql_updates.push((item.ino, item.obj, size, blocks));
                continue;
            }
            ram_updates.push((item.ino, item.obj));
        }
        drop(writable);

        if !ram_updates.is_empty() && self.may_fill(generation) {
            self.update(|c| {
                if c.generation != generation {
                    return;
                }
                for &(ino, obj) in &ram_updates {
                    c.insert_object_stat(ino, obj, sole_users);
                }
            });
        }

        if sql_updates.is_empty() {
            return;
        }

        let mut applied = Vec::with_capacity(sql_updates.len());
        let r = self.persistent_transaction(|s| {
            let mut stmt = s
                .db()
                .prepare_cached(
                    "UPDATE inodes
                     SET mtime_ns = ?2, ctime_ns = ?3, obj_size = ?4, obj_blocks = ?5
                     WHERE ino = ?1 AND (mode & ?6) = ?7
                       AND obj_size IS NULL AND atime_ns IS NOT NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM shared
                           WHERE shared.ino = inodes.ino AND shared.atime_ns IS NOT NULL
                       )",
                )
                .map_err(db_err)?;
            for &(ino, obj, size, blocks) in &sql_updates {
                let n = stmt
                    .execute(params![
                        ino,
                        obj.mtime_ns,
                        obj.ctime_ns,
                        size,
                        blocks,
                        mode::S_IFMT,
                        mode::S_IFREG
                    ])
                    .map_err(db_err)?;
                if n > 0 {
                    applied.push((ino, obj));
                }
            }
            Ok(())
        });
        if r.is_ok() && !applied.is_empty() && self.cache_generation_any() {
            self.update(|c| {
                if c.generation == self.meta.commits.get() {
                    c.apply_persisted_obj_stats(&applied);
                }
            });
        }
    }

    /// File capabilities changed: invalidates the cached set.
    fn touch_file_caps(&self) {
        self.update(|c| c.file_caps.take());
    }

    /// POSIX ACL xattrs changed: invalidates the cached set of inodes with ACLs.
    fn touch_acl_inos(&self) {
        self.update(|c| c.acl_inos.take());
    }

    /// The `shared` table changed: invalidates the cached set of shared inodes.
    fn touch_shared_inos(&self) {
        self.update(|c| c.shared_inos.take());
    }

    /// Puts `fill` into the cache after the operation succeeds.
    fn fill(&self, fill: Fill) {
        let mut fills = self.fills.borrow_mut();
        if fills.len() < Fill::MAX {
            fills.push(fill);
        }
    }

    /// The cache is current (stale content was cleared before the cache was read): used to fill in
    /// what an operation created after it succeeds.
    fn cache_generation_any(&self) -> bool {
        self.cached(|c| c.generation) == self.meta.commits.get()
    }

    /// Reads the cache. Only Store's methods change the cache, so they need no lock to read it
    /// themselves ([`Meta`]).
    fn cached<R>(&self, f: impl FnOnce(&Cache) -> R) -> R {
        self.check_owner();
        // SAFETY: Store is not Sync, so no other thread modifies it at the same time; f does not
        // call back into Store's methods, so the borrow does not overlap with update's
        f(unsafe { &*self.meta.cache.get() })
    }

    /// Changes the cache: holds the write lock, waiting for threads reading the cache without the
    /// BKL to finish. Any value returned from `f` (such as evicted or cleared tables) is dropped
    /// only after the write lock is released.
    fn update<R>(&self, f: impl FnOnce(&mut Cache) -> R) {
        self.check_owner();
        let guard = self
            .meta
            .lock
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        // SAFETY: the write lock is held, so no other thread is reading; f does not call back into
        // Store's methods
        let out = f(unsafe { &mut *self.meta.cache.get() });
        drop(guard);
        drop(out);
    }

    /// The part needed to read the cache without the BKL ([`Meta`]).
    pub(crate) fn meta(&self) -> &Arc<Meta> {
        &self.meta
    }

    // ---- Objects ----

    /// Opens a regular file's object. Opening a held file for writing gives it an object of its own
    /// first ([`Store::make_private`]); the kernel does that itself beforehand, moving the file's
    /// other open descriptions along, so this is for the host's own writes.
    pub fn open_object(&self, ino: Ino, write: bool) -> Result<File, Errno> {
        if write {
            self.make_private(ino, None)?;
            self.clear_persisted_object_stat(ino, true)?;
        }
        self.object(ino, if write { libc::O_RDWR } else { libc::O_RDONLY })
    }

    /// Opens a regular file's backing object strictly read-only without backfilling legacy
    /// `atime_ns` in SQLite, so read-only snapshot traversals such as backup export never mutate
    /// the database or clear the clean-shutdown mark.
    pub(crate) fn open_object_readonly(&self, ino: Ino) -> Result<File, Errno> {
        if self.is_ephemeral(ino) {
            return self.open_number(ino, libc::O_RDONLY);
        }
        let data = self.data(ino)?;
        self.open_number(data.object, libc::O_RDONLY)
    }

    /// True when an open read-only regular file descriptor in this store is guaranteed to point at
    /// an unmodified, non-held backing object with no peer connection, no writable open/write in
    /// this session, and no writable shared mapping. Safe for both read-only fd reuse (without
    /// extra `openat` + `flock` + `close`) and `ExecMemfdCache` without coarse-timestamp staleness.
    pub(crate) fn can_reuse_readonly_mapping_fd(&self, ino: Ino) -> bool {
        if self.is_ephemeral(ino) {
            return false;
        }
        let commits = &self.meta.commits;
        let users = commits.users_state();
        if !(self.joined && users == Commits::FIRST_USER && self.snapshot_at.get().is_none()) {
            return false;
        }
        if self.is_dirty_object(ino) || self.writable_maps.borrow().contains(&ino) {
            return false;
        }
        let unchanged = self
            .changed_backings
            .borrow()
            .as_ref()
            .is_some_and(|changed| !changed.contains(&ino));
        if !unchanged {
            return false;
        }
        let ok = self
            .with_row(ino, |st, data| st.nlink > 0 && data.held.is_none())
            .unwrap_or(false);
        ok && commits.users_state() == users
    }

    /// Select and pin the backing for a private or shared VMA. EAGAIN asks the caller to
    /// split a held file. An unlinked object without a name uses its existing descriptor.
    pub(crate) fn mapping_object(
        &self,
        ino: Ino,
        writable: bool,
    ) -> Result<Option<MappingObject>, Errno> {
        if self.is_ephemeral(ino) {
            if self.attrs(ino)?.nlink == 0 {
                return Ok(None);
            }
            return Ok(Some(MappingObject {
                file: self.open_object(ino, writable)?,
                reconcile: false,
            }));
        }

        let pin = self.pin_mapping(ino, writable)?;
        if writable {
            if pin.is_some() {
                self.clear_persisted_object_stat(ino, true)?;
            }
            self.writable_maps.borrow_mut().insert(ino);
            self.object_modified(ino);
        }
        Ok(pin)
    }

    fn pin_mapping(&self, ino: Ino, writable: bool) -> Result<Option<MappingObject>, Errno> {
        let pin = |nlink, data: Data, reconcile| {
            if data.held.is_some() {
                return Err(Errno::EAGAIN);
            }
            let access = if writable {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            };
            let file = match self.open_number(data.object, access) {
                Err(Errno::ENOENT) if nlink == 0 => return Ok(None),
                result => result?,
            };
            appine_hal::flock(file.as_raw_fd(), false, true).map_err(Errno)?;
            Ok(Some(MappingObject { file, reconcile }))
        };

        // A peer must join before probing either clone endpoint. Check the join epoch
        // again after locking the object, including when the cached lookup or open failed.
        let commits = &self.meta.commits;
        let users = commits.users_state();
        if self.joined && users as u32 == 1 && self.snapshot_at.get().is_none() {
            // Earlier open descriptions can still be stale after a local change or after
            // a provider closes its connection without having replayed its notification.
            let unchanged = users == Commits::FIRST_USER
                && self
                    .changed_backings
                    .borrow()
                    .as_ref()
                    .is_some_and(|changed| !changed.contains(&ino));
            let result = self
                .with_row(ino, |st, data| (st.nlink, *data))
                .and_then(|(nlink, data)| pin(nlink, data, !unchanged));
            if commits.users_state() == users {
                return result;
            }
        }
        // The shared counter advances after SQLite commits. Read SQLite directly under
        // its write lock when another connection may have probed sharing before our pin.
        self.transaction(|s| {
            let (st, data) = s.query_row(ino)?;
            pin(st.nlink, data, true)
        })
    }

    fn backing_changed(&self, ino: Ino) {
        let mut history = self.changed_backings.borrow_mut();
        if let Some(changed) = history.as_mut() {
            if changed.insert(ino) {
                crate::native::bump_exec_cache_epoch();
            }
            if changed.len() >= Cache::MAX_ENTRIES {
                *history = None;
            }
        }
    }

    /// Opens a regular file's object for reading and writing, with `O_APPEND` under `append` (for
    /// writes when the host browses the store).
    pub fn open_object_append(&self, ino: Ino, append: bool) -> Result<File, Errno> {
        self.make_private(ino, None)?;
        self.clear_persisted_object_stat(ino, true)?;
        let append = if append { libc::O_APPEND } else { 0 };
        self.object(ino, libc::O_RDWR | append)
    }

    /// The provider hands this open description to another process. Pin it against clones
    /// before releasing the transaction that checked and, if needed, separated its object.
    pub(crate) fn open_provider_object(
        &self,
        ino: Ino,
        truncate: bool,
        append: bool,
    ) -> Result<(File, bool), Errno> {
        let mut cleared = false;
        let out = self.inode_transaction(ino, |s| {
            let data = if s.is_ephemeral(ino) {
                Data::own(ino)
            } else {
                s.query_row(ino)?.1
            };
            let unshared = data.held.is_some();
            let number = if unshared {
                s.make_private(ino, truncate.then_some(0))?;
                s.query_row(ino)?.1.object
            } else {
                data.object
            };
            if !s.is_ephemeral(ino) {
                cleared = s.clear_persisted_object_stat_in_tx(ino)?;
            }
            let file = s.open_number(
                number,
                libc::O_RDWR | if append { libc::O_APPEND } else { 0 },
            )?;
            appine_hal::flock(file.as_raw_fd(), false, true).map_err(Errno)?;
            // The device owner keeps set-id bits. Clear old capabilities before handing out
            // the description, since subsequent host writes bypass guest file_remove_privs.
            s.remove_privs(ino, true, true)?;
            Ok((file, unshared))
        })?;
        if cleared && !self.writing.get() && self.snapshot_at.get().is_none() {
            self.commit()?;
        }
        Ok(out)
    }

    /// A host writer can shrink an object with live guest mappings. Release any store write
    /// transaction before taking guest kernel locks, then clip their page tables before ftruncate.
    pub(crate) fn truncate_host_object(&self, file: &File) -> Result<(), Errno> {
        self.commit()?;
        let res = crate::machine::truncate_host_object(self.objects.parent().unwrap(), file);
        self.host_writers.bump();
        res
    }

    /// Truncates a regular file.
    pub fn truncate(&self, ino: Ino, len: u64) -> Result<(), Errno> {
        self.make_private(ino, Some(len))?;
        self.meta.note_mutation();
        let file = self.open_object(ino, true)?;
        crate::display::with_shm_shrink_lock(&file, len, || file.set_len(len)).map_err(io_err)?;
        self.object_modified(ino);
        Ok(())
    }

    /// Device-only tmpfs trees need no host directory. Mark it dirty before creation so
    /// the next exclusive opener can reclaim it after an interrupted run.
    fn ensure_ephemeral_object_dir(&self) -> Result<(), Errno> {
        let mut dir = self.ephemeral_dir.borrow_mut();
        if dir.is_some() {
            return Ok(());
        }
        static SEQ: AtomicU64 = AtomicU64::new(0);
        self.lock
            .write_all_at(&1u64.to_le_bytes(), TMP_DIRTY_OFFSET)
            .map_err(io_err)?;
        let path = loop {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = self
                .objects
                .join(format!("tmp-{}-{seq}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io_err(e)),
            }
        };
        let fd = appine_hal::open_dir(&path).map_err(|e| {
            let _ = fs::remove_dir(&path);
            Errno(e)
        })?;
        *dir = Some((path, fd));
        Ok(())
    }

    fn new_ephemeral_object(&self, ino: Ino) -> Result<File, Errno> {
        self.ensure_ephemeral_object_dir()?;
        let file = self.open_number(ino, libc::O_CREAT | libc::O_EXCL | libc::O_RDWR)?;
        self.ephemeral
            .borrow_mut()
            .undo
            .push(EphemeralUndo::CreatedObject(ino));
        let atime = open_atime(&file)?;
        let mut tree = self.ephemeral.borrow_mut();
        let st = tree.edit_stat(ino)?;
        st.atime_ns = atime;
        st.btime_ns = Some(atime);
        Ok(file)
    }

    fn with_object_dir<T>(
        &self,
        ino: Ino,
        f: impl FnOnce(&OwnedFd) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        if ino >= EPHEMERAL_INO_BASE {
            let dir = self.ephemeral_dir.borrow();
            return f(&dir.as_ref().ok_or(Errno::ENOENT)?.1);
        }
        f(&self.meta.objects_dir)
    }

    /// Opens regular file `ino`'s object (its own, or the one it shares); `flags` are host open
    /// flags.
    fn object(&self, ino: Ino, flags: i32) -> Result<File, Errno> {
        if self.is_ephemeral(ino) {
            return self.open_number(ino, flags);
        }

        let data = self.data(ino)?;
        let file = self.open_number(data.object, flags)?;
        if data.atime.is_none() && data.held.is_none() {
            // Preserve a legacy object's access time before its first read on this host.
            self.statement(|s| {
                let atime = open_atime(&file)?;
                s.db()
                    .prepare_cached(
                        "UPDATE inodes SET atime_ns = ?2 WHERE ino = ?1 AND atime_ns IS NULL",
                    )
                    .and_then(|mut st| st.execute(params![ino, atime]))
                    .map_err(db_err)?;
                s.touch_ino(ino);
                Ok(())
            })?;
        }
        Ok(file)
    }

    /// Opens object `object` (relative to the `objects` directory, without resolving the whole
    /// path); `flags` are host open flags.
    fn open_number(&self, object: Ino, flags: i32) -> Result<File, Errno> {
        let mut name = [0u8; 21];
        self.with_object_dir(object, |dir| {
            appine_hal::open_at(
                dir.as_raw_fd(),
                object_name(object, &mut name),
                flags,
                OBJECT_MODE,
            )
            .map_err(|e| object_err(object, e))
        })
    }

    /// The database changed the metadata of inode `ino`: for a regular file, chmod the object so
    /// that the host updates its ctime (see the module docs); a held file's ctime is the
    /// database's, which the change set already. Ignored if the object is gone (still open after
    /// deletion) or cannot be changed; the ctime is then just not updated.
    fn object_changed(&self, ino: Ino) {
        if !self.is_ephemeral(ino) {
            self.mark_dirty_object(ino);
        }
        if let Ok((st, data)) = self.row(ino)
            && st.kind() == mode::S_IFREG
            && st.nlink > 0
            && data.held.is_none()
        {
            self.touch_object_ctime(data.object);
        }
    }

    fn touch_object_ctime(&self, object: Ino) {
        let mut name = [0u8; 21];
        let _ = self.with_object_dir(object, |dir| {
            appine_hal::chmod_at(dir.as_raw_fd(), object_name(object, &mut name), OBJECT_MODE)
                .map_err(Errno)
        });
    }

    /// Makes regular file `dst`'s data the same object as `src`'s (FICLONE, a whole-file
    /// copy_file_range, an overlay copy-up): both are held from then on, `dst`'s modification and
    /// change times become now, and its old object goes once no other file uses it. The caller
    /// makes sure nothing writes `src`'s object in place meanwhile (no descriptor open for
    /// writing it, no writable shared mapping of it) and that nothing maps `dst`. ENOENT for a
    /// deleted `src`, whose object may already be on its way to the reaper.
    pub fn share(&self, src: Ino, dst: Ino) -> Result<(), Errno> {
        if self.try_share(src, dst)? {
            Ok(())
        } else {
            Err(Errno::EBUSY)
        }
    }

    /// False asks a caller that supports copying to use that fallback.
    pub(crate) fn try_share(&self, src: Ino, dst: Ino) -> Result<bool, Errno> {
        // A linkable O_TMPFILE may move to tmpfs while its original descriptor is open.
        if self.is_ephemeral(src) || self.is_ephemeral(dst) || self.is_linkable_tmpfile(dst) {
            return Ok(false);
        }

        if src == dst {
            return Err(Errno::EINVAL);
        }
        self.persistent_transaction(|s| {
            let (sst, sdata) = s.query_row(src)?;
            let (dst_st, ddata) = s.query_row(dst)?;
            if sst.kind() != mode::S_IFREG || dst_st.kind() != mode::S_IFREG {
                return Err(Errno::EINVAL);
            }
            // A deleted source's object may already be on its way to the reaper
            if sst.nlink == 0 {
                return Err(Errno::ENOENT);
            }
            // A mapping in any kernel pins its backing. Concurrent connections serialize
            // pin selection and both probes with the write transaction.
            for object in [sdata.object, ddata.object] {
                let file = match s.open_number(object, libc::O_RDONLY) {
                    Err(Errno::ENOENT) if object == ddata.object && dst_st.nlink == 0 => {
                        return Ok(false);
                    }
                    r => r?,
                };
                match appine_hal::flock(file.as_raw_fd(), true, false) {
                    Ok(()) => {}
                    Err(libc::EWOULDBLOCK) => return Ok(false),
                    Err(e) => return Err(Errno(e)),
                }
            }
            // The source's times move into the database as they are
            if sdata.held.is_none() {
                let o = s.object_stat(sdata.object)?;
                s.hold(
                    src,
                    sdata.object,
                    (sdata.atime.unwrap_or(o.atime_ns), o.mtime_ns, o.ctime_ns),
                )?;
            }
            // The destination keeps its access time (Linux's file_modified changes the other two)
            let now = s.filesystem_now()?;
            let atime = match ddata.atime.or(ddata.held) {
                Some(atime) => atime,
                None => s.object_stat(ddata.object).map_or(now, |o| o.atime_ns),
            };
            s.drop_object(dst, ddata)?;
            s.hold(dst, sdata.object, (atime, now, now))?;
            Ok(true)
        })
    }

    /// Gives held file `ino` an object of its own before it is changed. When no other file shares
    /// its object any more, it simply takes the object's times back ([`Store::settle`]) and None is
    /// returned. Otherwise a new object is made, numbered by an inode row with no links that only
    /// holds it, and returned for the caller to copy into ([`Unshare`]); `keep` is the length a
    /// truncation is about to leave (None: all of it). Does nothing to a file that is not held.
    pub fn unshare(&self, ino: Ino, keep: Option<u64>) -> Result<Option<Unshare>, Errno> {
        if self.is_ephemeral(ino) {
            return Ok(None);
        }

        self.persistent_transaction(|s| {
            let (st, data) = s.query_row(ino)?;
            if data.held.is_none() {
                return Ok(None);
            }
            if s.users_of(data.object)? <= 1 {
                s.settle(ino, data.object, (st.atime_ns, st.mtime_ns))?;
                return Ok(None);
            }
            let from = s.open_number(data.object, libc::O_RDONLY)?;
            let len = from.metadata().map_err(io_err)?.len();
            let number = s.new_inode(mode::S_IFREG, 0, 0, 0, 0)?;
            let to = s.new_object(number)?;
            Ok(Some(Unshare {
                ino,
                from,
                to,
                len: keep.map_or(len, |k| k.min(len)),
                objects: (data.object, number),
            }))
        })
    }

    /// Prepares an open description on the copy before it is published.
    pub(crate) fn open_unshare(&self, job: &Unshare, write: bool) -> Result<File, Errno> {
        self.open_number(
            job.objects.1,
            if write { libc::O_RDWR } else { libc::O_RDONLY },
        )
    }

    /// The copy of [`Store::unshare`] is done: the file uses its new object (with the times it had
    /// in the database) and leaves the shared one to the others. The new object's data reaches
    /// disk before the commit that records it, as a replacing rename's does
    /// ([`Store::flush_replaced`]). EAGAIN when the file no longer uses the object it was copied
    /// from (it changed while the copy was made without the BKL): the new object goes, and the
    /// caller starts over.
    pub fn finish_unshare(&self, job: Unshare) -> Result<(), Errno> {
        let (from, to) = job.objects;
        let committed_before = self.pending.get().is_none();
        let r = self.persistent_transaction(|s| {
            let (st, data) = s.query_row(job.ino)?;
            if data.held.is_none() || data.object != from {
                return Err(Errno::EAGAIN);
            }
            s.settle(job.ino, to, (st.atime_ns, st.mtime_ns))?;
            if !s.object_used(from)? {
                s.doomed.borrow_mut().push(from);
            }
            s.replaced.borrow_mut().push(job.ino);
            Ok(())
        });
        if r.is_err() && (committed_before || !self.db().is_autocommit()) {
            // When `to` was already committed (its nlink=0 row prevents reuse until boot) or we
            // still hold the writer lock, `to` cannot have been reused by a peer. When an
            // uncommitted outer transaction aborted, rollback_pending already guarded `to`.
            self.abandon_unshare(job);
        }
        r
    }

    /// The copy of [`Store::unshare`] failed: the new object goes (its row, which nothing uses,
    /// goes at the next boot).
    pub fn abandon_unshare(&self, job: Unshare) {
        let _ = self.unlink_new_object(job.objects.1);
    }

    /// Gives held file `ino` an object of its own ([`Store::unshare`]), copying the data with the
    /// BKL held. `keep` as for unshare.
    pub fn make_private(&self, ino: Ino, keep: Option<u64>) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return Ok(());
        }

        loop {
            let Some(job) = self.unshare(ino, keep)? else {
                return Ok(());
            };
            if let Err(e) = copy_object(&job.from, &job.to, job.len) {
                self.abandon_unshare(job);
                return Err(e);
            }
            match self.finish_unshare(job) {
                Err(Errno::EAGAIN) => continue,
                r => return r,
            }
        }
    }

    #[inline]
    fn set_sweep_bit(&self, bit: u8, active: bool) {
        let bits = self.sweep_bits.get();
        let mut next = if active { bits | bit } else { bits & !bit };
        if (next & SWEEP_PRESENCE_BITS) == 0 {
            next &= !SWEEP_INODE_DIRTY;
        }
        if next != bits {
            let added = (next & !bits) & SWEEP_PRESENCE_BITS;
            if added != 0 {
                crate::syscall::tl_sweep::inc_evictable(added.count_ones() as usize);
            }
            let cleared = (bits & !next) & SWEEP_PRESENCE_BITS;
            if cleared != 0 {
                crate::syscall::tl_sweep::dec_evictable(cleared.count_ones() as usize);
            }
            self.sweep_bits.set(next);
        }
    }

    /// Whether edge-triggered inode sweep work is due for `pending_release` or `linkable_tmpfiles`.
    #[inline]
    pub(crate) fn has_sweep_work(&self) -> bool {
        self.sweep_bits.get() & SWEEP_INODE_DIRTY != 0
    }

    /// Clears `SWEEP_INODE_DIRTY` once an eviction sweep begins.
    #[inline]
    pub(crate) fn take_inode_sweep(&self) -> bool {
        let cur = self.sweep_bits.get();
        if cur & SWEEP_INODE_DIRTY != 0 {
            self.sweep_bits.set(cur & !SWEEP_INODE_DIRTY);
            true
        } else {
            false
        }
    }

    /// Marks edge-triggered store inode eviction work as due on the next `post_syscall_sweeps`.
    #[inline]
    pub(crate) fn mark_inode_sweep(&self) {
        if self.sweep_bits.get() & SWEEP_PRESENCE_BITS != 0 {
            self.set_sweep_bit(SWEEP_INODE_DIRTY, true);
        }
    }

    /// Whether any deleted held regular files are waiting for their last reference to close so
    /// their shared-object hold can be released.
    #[inline]
    pub(crate) fn has_pending_release(&self) -> bool {
        self.sweep_bits.get() & SWEEP_PENDING_RELEASE != 0
    }

    /// Whether `ino` is tracked in `pending_release`.
    #[inline]
    pub(crate) fn has_pending_release_ino(&self, ino: Ino) -> bool {
        self.has_pending_release() && self.pending_release.borrow().contains(&ino)
    }

    /// Snapshot of deleted held regular files awaiting release.
    pub(crate) fn pending_releases(&self) -> Vec<Ino> {
        self.pending_release.borrow().iter().copied().collect()
    }

    /// Records an unlinked ephemeral inode whose last open description closed while still mapped,
    /// without setting `sweep_bits` (reclaimed on subsequent ephemeral unmap/exit sweeps).
    pub(crate) fn defer_ephemeral_release(&self, ino: Ino) {
        self.mapped_ephemeral.borrow_mut().insert(ino);
    }

    /// Snapshot of deferred unlinked ephemeral inodes awaiting unmap/exit reclamation.
    pub(crate) fn mapped_ephemeral_releases(&self) -> Vec<Ino> {
        let mapped = self.mapped_ephemeral.borrow();
        if mapped.is_empty() {
            Vec::new()
        } else {
            mapped.iter().copied().collect()
        }
    }

    fn set_tmpfile_linkable(&self, ino: Ino, linkable: bool) {
        let mut links = self.linkable_tmpfiles.borrow_mut();
        let was_linkable = if linkable {
            !links.insert(ino)
        } else {
            links.remove(&ino)
        };
        self.set_sweep_bit(SWEEP_LINKABLE_TMPFILES, !links.is_empty());
        if linkable {
            self.set_sweep_bit(SWEEP_INODE_DIRTY, true);
        }
        self.tmpfile_undo.borrow_mut().push((ino, was_linkable));
    }

    fn rollback_tmpfiles(&self, from: usize) {
        let mut links = self.linkable_tmpfiles.borrow_mut();
        let mut restored = false;
        for (ino, was_linkable) in self.tmpfile_undo.borrow_mut().drain(from..).rev() {
            if was_linkable {
                links.insert(ino);
                restored = true;
            } else {
                links.remove(&ino);
            }
        }
        self.set_sweep_bit(SWEEP_LINKABLE_TMPFILES, !links.is_empty());
        if restored {
            self.set_sweep_bit(SWEEP_INODE_DIRTY, true);
        }
    }

    /// Whether `ino` is an unlinked `O_TMPFILE` that can still be linked into a directory.
    pub(crate) fn is_linkable_tmpfile(&self, ino: Ino) -> bool {
        self.has_linkable_tmpfiles() && self.linkable_tmpfiles.borrow().contains(&ino)
    }

    /// Whether any unlinked linkable `O_TMPFILE` inodes are still tracked.
    #[inline]
    pub(crate) fn has_linkable_tmpfiles(&self) -> bool {
        self.sweep_bits.get() & SWEEP_LINKABLE_TMPFILES != 0
    }

    /// Snapshot of unlinked linkable `O_TMPFILE` inodes awaiting either linking or close cleanup.
    pub(crate) fn linkable_tmpfiles(&self) -> Vec<Ino> {
        self.linkable_tmpfiles.borrow().iter().copied().collect()
    }

    /// Unlinked `O_TMPFILE` `ino` is no longer referenced anywhere: clear its linkable state and
    /// schedule its host object for reaping if it was never linked.
    pub fn release_tmpfile(&self, ino: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            return Ok(());
        }

        if self.is_linkable_tmpfile(ino) {
            self.persistent_transaction(|s| {
                let (st, data) = s.row(ino)?;
                if st.nlink == 0 && st.kind() == mode::S_IFREG {
                    s.drop_object(ino, data)?;
                }
                s.set_tmpfile_linkable(ino, false);
                Ok(())
            })?;
        }
        self.writable_maps.borrow_mut().remove(&ino);
        Ok(())
    }

    fn reclaim_ephemeral(&self, tree: &mut EphemeralStore, ino: Ino) {
        let node = tree.inodes.remove(&ino).unwrap();
        tree.roots.remove(&ino);
        tree.adopted.remove(&ino);
        self.has_adopted.set(!tree.adopted.is_empty());
        self.mapped_ephemeral.borrow_mut().remove(&ino);
        let mut pending = self.pending_release.borrow_mut();
        let was_pending = pending.remove(&ino);
        self.set_sweep_bit(SWEEP_PENDING_RELEASE, !pending.is_empty());
        if self.writing.get() {
            tree.undo
                .push(EphemeralUndo::RemovedInode(Box::new(node), was_pending));
        }
    }

    /// Deleted regular file `ino` is not open any more: if it was held, it stops sharing its
    /// object, which goes when no other file uses it (otherwise the next boot does this).
    pub fn release(&self, ino: Ino) -> Result<(), Errno> {
        if self.is_ephemeral(ino) {
            let mut tree = self.ephemeral.borrow_mut();
            if tree.inodes.get(&ino).is_some_and(|n| n.stat.nlink == 0) {
                self.reclaim_ephemeral(&mut tree, ino);
            }
            return Ok(());
        }

        self.writable_maps.borrow_mut().remove(&ino);
        let (was_pending, empty) = {
            let mut pending = self.pending_release.borrow_mut();
            let removed = pending.remove(&ino);
            (removed, pending.is_empty())
        };
        if empty {
            self.set_sweep_bit(SWEEP_PENDING_RELEASE, false);
        }
        let (st, data) = self.row(ino)?;
        if st.nlink != 0 || st.kind() != mode::S_IFREG || (!data.listed(ino) && !was_pending) {
            return Ok(());
        }
        self.persistent_transaction(|s| s.drop_object(ino, data))
    }

    /// Regular file `ino` becomes held, using `object`, with times (atime, mtime, ctime).
    fn hold(
        &self,
        ino: Ino,
        object: Ino,
        (atime, mtime, ctime): (i64, i64, i64),
    ) -> Result<(), Errno> {
        self.db()
            .prepare_cached(
                "UPDATE inodes
                 SET atime_ns = ?4, mtime_ns = ?2, ctime_ns = ?3,
                     obj_size = NULL, obj_blocks = NULL
                 WHERE ino = ?1",
            )
            .and_then(|mut st| st.execute(params![ino, mtime, ctime, atime]))
            .map_err(db_err)?;
        self.db()
            .prepare_cached(
                "INSERT OR REPLACE INTO shared (ino, object, atime_ns) VALUES (?1, ?2, ?3)",
            )
            .and_then(|mut st| st.execute(params![ino, object, atime]))
            .map_err(db_err)?;
        self.backing_changed(ino);
        self.touch_shared_inos();
        self.touch_ino(ino);
        Ok(())
    }

    /// Held file `ino`, from now on the only user of `object`, takes its times back: they are set
    /// on the object, whose ctime becomes now (the file is about to change anyway), and its row in
    /// `shared` goes when the object is the file's own.
    fn settle(&self, ino: Ino, object: Ino, (atime, mtime): (i64, i64)) -> Result<(), Errno> {
        self.meta.note_mutation();
        let mut name = [0u8; 21];
        appine_hal::set_times_at(
            self.meta.objects_dir.as_raw_fd(),
            object_name(object, &mut name),
            Some(FileTime::At(atime).host()),
            Some(FileTime::At(mtime).host()),
        )
        .map_err(|e| object_err(object, e))?;
        let r = if object == ino {
            self.db()
                .prepare_cached("DELETE FROM shared WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino]))
        } else {
            self.db()
                .prepare_cached("UPDATE shared SET object = ?2, atime_ns = NULL WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino, object]))
        };
        r.map_err(db_err)?;
        self.clear_persisted_object_stat_in_tx(ino)?;
        self.backing_changed(ino);
        self.touch_shared_inos();
        self.touch_ino(ino);
        Ok(())
    }

    /// Regular file `ino` (described by `data`) stops using its object, which is deleted after the
    /// commit when no other file uses it.
    fn drop_object(&self, ino: Ino, data: Data) -> Result<(), Errno> {
        // A plain file's object is its own: no row uses its number (module invariant), and
        // deleting files need not query for it
        self.mark_metadata(ino, true);
        if data.listed(ino) {
            self.db()
                .prepare_cached("DELETE FROM shared WHERE ino = ?1")
                .and_then(|mut st| st.execute(params![ino]))
                .map_err(db_err)?;
            self.backing_changed(ino);
            self.touch_shared_inos();
            self.touch_ino(ino);
            if self.object_used(data.object)? {
                return Ok(());
            }
        }
        self.doomed.borrow_mut().push(data.object);
        Ok(())
    }

    /// Whether some file in the `shared` table uses object `object`.
    fn object_used(&self, object: Ino) -> Result<bool, Errno> {
        Ok(self.users_of(object)? > 0)
    }

    /// How many files in the `shared` table use object `object`.
    fn users_of(&self, object: Ino) -> Result<u64, Errno> {
        self.db()
            .prepare_cached("SELECT count(*) FROM shared WHERE object = ?1")
            .and_then(|mut st| st.query_row(params![object], |r| r.get(0)))
            .map_err(db_err)
    }

    /// The host's times of object `object`.
    fn object_stat(&self, object: Ino) -> Result<Stat, Errno> {
        let mut st = Stat::default();
        let obj = stat_object(&self.meta.objects_dir, object)?;
        apply_object_stat(&mut st, obj, Data::own(object));
        Ok(st)
    }

    /// Deletes an object and clears any `WRITABLY_SHARED` tracking; not an error if already gone.
    fn remove_object(&self, ino: Ino) -> Result<(), Errno> {
        remove_object(&self.meta.objects_dir, ino)
    }

    /// Deletes a freshly created, never-exposed object; not an error if it is already gone.
    fn unlink_new_object(&self, ino: Ino) -> Result<(), Errno> {
        unlink_object(&self.meta.objects_dir, ino)
    }

    // ---- Database connection ----

    /// The database connection.
    #[inline]
    #[track_caller]
    fn db(&self) -> &Connection {
        self.check_owner();
        &self.conn
    }

    /// Executes a statement without parameters (BEGIN, COMMIT, savepoints), compiled only once.
    fn exec(&self, sql: &str) -> Result<(), Errno> {
        self.db()
            .prepare_cached(sql)
            .and_then(|mut st| st.execute([]))
            .map(drop)
            .map_err(db_err)
    }

    /// In checked builds: when it belongs to a running kernel, the current thread must hold that
    /// kernel's BKL ([`Store::guard_with_bkl`]).
    #[inline]
    #[track_caller]
    fn check_owner(&self) {
        #[cfg(any(debug_assertions, feature = "borrow-check"))]
        {
            let owner = self.owner.load(Ordering::Relaxed);
            assert!(
                owner == 0 || owner == crate::kernel::bkl_holder(),
                "the inode store of a running kernel is used without holding its BKL"
            );
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        crate::native::clear_exec_cache();
        let active = (self.sweep_bits.get() & SWEEP_PRESENCE_BITS).count_ones() as usize;
        crate::syscall::tl_sweep::dec_evictable(active);
        // The kernel is already gone (the last Arc<Shared> was dropped), so no other thread can
        // use it
        #[cfg(any(debug_assertions, feature = "borrow-check"))]
        self.owner.store(0, Ordering::Relaxed);
        if self.reaper_enabled {
            self.flush_pending_obj_stats();
        }
        let pending = self.pending.get().is_some();
        let commit = self.commit();
        if let Err(e) = commit {
            crate::debug::log(format_args!("inode store: final commit failed: {e:?}"));
        }
        if let Some(t) = self.reaper.get_mut().take() {
            let r = &self.meta.reaper;
            r.state.lock().unwrap_or_else(PoisonError::into_inner).quit = true;
            r.work.notify_one();
            let _ = t.join();
        } else if !pending || commit.is_err() {
            // A successful transaction already tried the inline queue.
            self.reap_inline();
        }
        let tmp = self.ephemeral_dir.get_mut().take();
        let created = tmp.is_some();
        let mut removed_tmp = false;
        if let Some((path, fd)) = tmp {
            for node in self.ephemeral.get_mut().inodes.values() {
                if node.stat.kind() == mode::S_IFREG
                    && !node.in_main_objects
                    && node.stat.nlink != 0
                {
                    let _ = remove_object(&fd, node.stat.ino);
                }
            }
            removed_tmp = fs::remove_dir_all(path).is_ok();
        }
        for &ino in &self.ephemeral.borrow().adopted {
            let _ = remove_object(&self.meta.objects_dir, ino);
        }
        if self.joined {
            let users = self.meta.commits.users_state();
            self.meta.commits.leave();
            // flock upgrades can release the shared lock even on failure. Unregister
            // before the attempt and check the epoch again under exclusive ownership.
            if users as u32 == 1
                && (self.lock_marked_dirty.get() || created)
                && appine_hal::flock(self.lock.as_raw_fd(), true, false).is_ok()
                && self.meta.commits.users_state() == users - 1
            {
                let mut prev = [0; 36];
                if self.lock.read_at(&mut prev, BOOT_TOKEN_OFFSET).ok() == Some(36)
                    && Self::boot_token() == Some(&prev)
                {
                    if commit.is_ok()
                        && self.meta.durable.load(Ordering::Acquire) > self.meta.commits.get()
                        && self.inline_pending.borrow().is_empty()
                    {
                        let _ = self.lock.write_all_at(
                            &(self.meta.commits.get() + 1).to_le_bytes(),
                            DURABLE_MARK_OFFSET,
                        );
                    }
                    if removed_tmp
                        && (users == Commits::FIRST_USER || self.remove_ephemeral_dirs().is_ok())
                    {
                        let _ = self.lock.write_all_at(&[0; 8], TMP_DIRTY_OFFSET);
                    }
                }
            }
        }
        let _ = unlock_file(self.lock.as_raw_fd());
    }
}

// ---- Operations ----

/// An operation in [`Store::transaction`]: when it does not finish normally (an error or a panic),
/// it rolls back to its savepoint and cancels the object deletions it queued. One without a
/// savepoint ([`Store::statement`]) only clears "inside an operation".
struct Op<'a> {
    store: &'a Store,
    savepoint: bool,
    doomed: usize,
    replaced: usize,
    tmpfile_undo: usize,
    done: bool,
}

impl Op<'_> {
    fn finish(mut self, ok: bool) {
        self.done = ok;
    }

    fn rollback_savepoint(&self, created: Vec<Ino>) {
        let s = self.store;
        if s.db().is_autocommit() {
            // SQLite can abort the outer transaction and release the writer lock. Check
            // all its object numbers for peer reuse before unlinking any of them.
            for &ino in &created {
                s.backing_changed(ino);
            }
            s.tx_created.borrow_mut().extend(created);
            s.pending.set(None);
            let _ = s.rollback_pending();
            return;
        }
        let _ = s.exec("ROLLBACK TO op");
        let _ = s.exec("RELEASE op");
        s.doomed.borrow_mut().truncate(self.doomed);
        s.replaced.borrow_mut().truncate(self.replaced);
        s.rollback_tmpfiles(self.tmpfile_undo);
        for ino in created {
            s.backing_changed(ino);
            let _ = s.unlink_new_object(ino);
        }
    }
}

impl Drop for Op<'_> {
    fn drop(&mut self) {
        let s = self.store;
        s.writing.set(false);
        let materialized = !s.lazy_savepoint.replace(false);
        if !self.done && s.pending.get().is_some() {
            let mut pending = s.dirty_meta_pending.borrow_mut();
            for (ino, old) in s.meta_undo.borrow_mut().drain(..).rev() {
                if let Some(value) = old {
                    pending.insert(ino, value);
                } else {
                    pending.remove(&ino);
                }
            }
        } else {
            s.meta_undo.borrow_mut().clear();
        }
        if !s.ephemeral.borrow().undo.is_empty() {
            s.finish_ephemeral(self.done);
        }
        let fills = std::mem::take(&mut *s.fills.borrow_mut());
        let created = std::mem::take(&mut *s.created.borrow_mut());
        if !self.done {
            if self.savepoint && materialized {
                self.rollback_savepoint(created);
            }
            return;
        }
        let mutates_existing = fills.iter().any(|f| matches!(f, Fill::Atime(..)));
        if !fills.is_empty() && s.cache_generation_any() {
            s.update(|c| {
                if mutates_existing {
                    s.meta.note_atime_mutation();
                }
                c.insert_fills(fills)
            });
        } else if mutates_existing {
            s.meta.note_atime_mutation();
        }
    }
}

#[derive(Default)]
struct EphemeralStore {
    next_ino: Ino,
    inodes: Map<Ino, EphemeralInode>,
    roots: HashSet<Ino>,
    adopted: HashSet<Ino>,
    undo: Vec<EphemeralUndo>,
}

#[derive(Default)]
struct EphemeralInode {
    /// Owning tmpfs, including after the last name or its former parent is gone.
    root: Ino,
    stat: Stat,
    parent: Ino,
    target: Option<Vec<u8>>,
    dentries: BTreeMap<Vec<u8>, Ino>,
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    in_main_objects: bool,
}

impl EphemeralInode {
    fn name_of(&self, ino: Ino) -> Option<&Vec<u8>> {
        self.dentries
            .iter()
            .find_map(|(name, &child)| (child == ino).then_some(name))
    }
}

// Record only the changed fields. Adding a child to a large directory must stay logarithmic.
enum EphemeralUndo {
    Insert(Ino),
    Stat(Ino, Box<Stat>),
    Parent(Ino, Ino),
    Dentry(Ino, Vec<u8>, Option<Ino>),
    Xattr(Ino, Vec<u8>, Option<Vec<u8>>),
    RemovedInode(Box<EphemeralInode>, bool),
    PendingRelease(Ino),
    ObjectTimes(File, i64, i64),
    CreatedObject(Ino),
    RemovedObject(Ino),
}

fn restore_entry<V>(map: &mut BTreeMap<Vec<u8>, V>, name: Vec<u8>, old: Option<V>) {
    if let Some(value) = old {
        map.insert(name, value);
    } else {
        map.remove(&name);
    }
}

fn decode_acl(raw: &[u8]) -> Vec<AclEntry> {
    acl::acl_entries(raw)
        .and_then(|entries| {
            acl::acl_valid(&entries)?;
            Ok(entries)
        })
        .unwrap_or_default()
}

impl EphemeralStore {
    fn alloc_ino(&mut self) -> Result<Ino, Errno> {
        let ino = self.next_ino;
        if ino >= EPHEMERAL_INO_END {
            return Err(Errno::ENOSPC);
        }
        self.next_ino += 1;
        Ok(ino)
    }

    fn inode(&self, ino: Ino) -> Result<&EphemeralInode, Errno> {
        self.inodes.get(&ino).ok_or(Errno::ENOENT)
    }

    fn insert(&mut self, node: EphemeralInode) {
        let ino = node.stat.ino;
        self.undo.push(EphemeralUndo::Insert(ino));
        self.inodes.insert(ino, node);
    }

    fn edit_stat(&mut self, ino: Ino) -> Result<&mut Stat, Errno> {
        let st = &mut self.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?.stat;
        self.undo
            .push(EphemeralUndo::Stat(ino, Box::new(st.clone())));
        Ok(st)
    }

    fn set_name(&mut self, parent: Ino, name: &[u8], ino: Option<Ino>) -> Result<(), Errno> {
        let dir = self.inodes.get_mut(&parent).ok_or(Errno::ENOENT)?;
        dir.stat.check_dentry_parent()?;
        let old = match ino {
            Some(child) => dir.dentries.insert(name.to_vec(), child),
            None => dir.dentries.remove(name),
        };
        self.undo
            .push(EphemeralUndo::Dentry(parent, name.to_vec(), old));
        Ok(())
    }

    fn set_xattr(&mut self, ino: Ino, name: &[u8], value: Option<&[u8]>) -> Result<(), Errno> {
        let node = self.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        let old = match value {
            Some(value) => node.xattrs.insert(name.to_vec(), value.to_vec()),
            None => Some(node.xattrs.remove(name).ok_or(Errno::ENODATA)?),
        };
        self.undo
            .push(EphemeralUndo::Xattr(ino, name.to_vec(), old));
        if name == ACL_ACCESS || name == ACL_DEFAULT {
            let st = self.edit_stat(ino)?;
            let entries = value.map(|raw| {
                let mut entries = decode_acl(raw);
                if name == ACL_ACCESS {
                    acl::apply_mode(&mut entries, st.mode, false);
                }
                entries.into()
            });
            if name == ACL_ACCESS {
                st.access_acl = entries;
            } else {
                st.default_acl = entries;
            }
        }
        Ok(())
    }
}

/// Dentries and inode rows created in an operation: their contents are known within the
/// operation, and they go straight into the cache after it succeeds, so chmod, chown or stat by
/// path right after creation need not query the database again. If the same operation changes
/// them later, they are invalidated when changed ([`Store::touch_name`]).
enum Fill {
    Name(Ino, Vec<u8>, Ino),
    Row(Stat),
    /// In-place `atime_ns` update on an existing cached row (avoids evicting the inode row,
    /// parent pointer, and symlink target when `Store::accessed` or `set_object_times` updates
    /// only `atime_ns`).
    Atime(Ino, i64),
}

impl Fill {
    /// At most this many per operation: importing a rootfs is one whole operation, and comparing
    /// them one by one on invalidation would become quadratic.
    const MAX: usize = 64;
}

// ---- State shared with readers and the reaper ----

/// The metadata cache, and what reading it without the BKL (`syscall::fast`) needs.
///
/// Only [`Store`]'s methods modify the cache, holding the write lock while they do; they read it
/// without locking, because other threads only read: Store is not Sync, so only one thread (the
/// one holding the BKL) calls its methods at a time. Threads without the BKL read only through
/// [`Meta::reader`], holding the read lock.
pub(crate) struct Meta {
    lock: RwLock<()>,
    cache: UnsafeCell<Cache>,
    /// The commit counter at the start of the `lock` file (module docs).
    commits: Commits,
    /// Monotonic counter bumped on local cache/object invalidations and mutations (including
    /// deferred uncommitted transactions) so an unlocked [`Reader::stat`] miss cannot return a
    /// torn `Stat` combining a pre-mutation row with post-mutation host object metadata.
    mutations: AtomicU64,
    /// Like `mutations`, but excludes atime-only `Fill::Atime` updates so directory/file
    /// `relatime` writes do not discard queued [`PendingObjStat`] backfills.
    obj_mutations: AtomicU64,
    /// The store's identity (`(st_dev, st_ino)` of `objects/`), matching [`HOST_WRITERS`].
    store_id: (u64, u64),
    /// The `objects` directory (a host `O_PATH`), so stat-ing an object by inode number need not
    /// resolve the whole path.
    objects_dir: OwnedFd,
    /// Objects waiting for the background thread to delete them, and checkpoints to do
    /// ([`reap`]).
    reaper: Reaper,
    /// Another fd of the `lock` file in the store directory: syncfs needs an ordinary fd, and
    /// `objects_dir` is `O_PATH`.
    fs: File,
    /// The path of the WAL (`meta.db-wal`).
    wal: PathBuf,
    wal_sync: Mutex<Option<CachedWal>>,
    /// The commit counter's value before the WAL was last made durable, plus one: with no new
    /// commits since, there is no need to flush again ([`Meta::sync_metadata`]). 0 means it has
    /// never been flushed.
    durable: AtomicU64,
    /// Regular-file host stats observed on unlocked [`Reader::stat`] misses (and clean BKL cold
    /// stats), drained on the BKL to lazily backfill SQLite `obj_size`/`obj_blocks` and RAM
    /// `object_stats`.
    pending_obj_stats: Mutex<Vec<PendingObjStat>>,
    /// Lock-free count mirroring `pending_obj_stats.len()` so callers skip locking when empty.
    pending_obj_stats_count: AtomicUsize,
    /// The counts of making the WAL durable and of flushing renamed-over files before commits
    /// (for tests).
    #[cfg(test)]
    syncs: AtomicU64,
    #[cfg(test)]
    flushes: AtomicU64,
    #[cfg(test)]
    fail_sync_metadata: AtomicBool,
    #[cfg(test)]
    sync_failures: AtomicU64,
    /// Host object stat calls made from [`Store::accessed`] (for tests).
    #[cfg(test)]
    accessed_stats: AtomicU64,
    /// Host object `fstatat` calls made from [`Store::stat`] and [`Reader::stat`] (for tests).
    #[cfg(test)]
    host_stats: AtomicU64,
    /// Host object `fstat` calls made from [`Store::stat_open`] (for tests).
    #[cfg(test)]
    open_stats: AtomicU64,
}

struct CachedWal {
    file: File,
    dev: u64,
    ino: u64,
}

#[derive(Clone, Copy)]
struct PendingObjStat {
    ino: Ino,
    obj: ObjectStat,
    users: u64,
    obj_mut_before: u64,
}

/// SQLite can replace the WAL between flushes. Compare the path to the cached fd and
/// record the identity of the file actually opened if it changed.
fn sync_wal(path: &Path, cached: &mut Option<CachedWal>) -> Result<(), Errno> {
    match fs::metadata(path) {
        Ok(st)
            if cached
                .as_ref()
                .is_none_or(|c| (c.dev, c.ino) != (st.dev(), st.ino())) =>
        {
            *cached = match File::open(path) {
                Ok(file) => {
                    let st = file.metadata().map_err(io_err)?;
                    Some(CachedWal {
                        dev: st.dev(),
                        ino: st.ino(),
                        file,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(io_err(e)),
            };
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => *cached = None,
        Err(e) => return Err(io_err(e)),
    }
    if let Some(wal) = cached.as_ref()
        && let Err(e) = wal.file.sync_data()
    {
        *cached = None;
        return Err(io_err(e));
    }
    Ok(())
}

impl Meta {
    /// Makes committed metadata durable: commits only write frames into the WAL without flushing
    /// (`synchronous = NORMAL`), and this waits until the WAL is on disk. Frames a checkpoint
    /// wrote back are in the database file, which the checkpoint has already flushed; when the WAL
    /// is gone (written back and deleted when the last connection closed) there is nothing to
    /// flush either. May be called with the BKL released.
    pub(crate) fn sync_metadata(&self) -> Result<(), Errno> {
        // A peer may have committed before publishing its generation. With a sole user,
        // recheck under the WAL mutex to coalesce concurrent flushes of the same commit.
        let already_durable = || {
            self.commits.active_users() <= 1
                && self.durable.load(Ordering::Acquire) > self.commits.get()
        };
        if already_durable() {
            self.reaper.wake_retry();
            return Ok(());
        }
        let mut cached = self.wal_sync.lock().unwrap_or_else(PoisonError::into_inner);
        if already_durable() {
            self.reaper.wake_retry();
            return Ok(());
        }
        let target = self.commits.get();
        #[cfg(test)]
        if self.fail_sync_metadata.load(Ordering::Relaxed) {
            self.sync_failures.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::EIO);
        }
        sync_wal(&self.wal, &mut cached)?;
        #[cfg(test)]
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.mark_durable(target);
        Ok(())
    }

    /// Writes the whole host filesystem the store is on to disk (the guest's sync, syncfs): object
    /// data, the WAL and the database file together. May be called with the BKL released.
    pub(crate) fn sync_all(&self) -> Result<(), Errno> {
        let seen = self.commits.get();
        appine_hal::syncfs(self.fs.as_raw_fd()).map_err(Errno)?;
        self.mark_durable(seen);
        Ok(())
    }

    fn mark_durable(&self, seen: u64) {
        self.durable.fetch_max(seen + 1, Ordering::AcqRel);
        self.reaper.wake_retry();
    }

    /// Bumps the local mutation counter (`SeqCst`, paired with [`Reader::stat_in`]'s post-`fstatat`
    /// `SeqCst` check). Host-only object mutations (`truncate`, `set_object_times`, `settle`) call
    /// this both before touching the host object and via `object_modified`/`touch_ino` afterward so
    /// no unlocked `Reader::stat` miss can bracket an in-flight mutation.
    #[inline]
    fn note_mutation(&self) {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        self.obj_mutations.fetch_add(1, Ordering::SeqCst);
    }

    /// Bumps only [`Meta::mutations`] for atime-only updates (`Fill::Atime`): `Reader::stat` must
    /// still bail on a racing atime change, while queued `PendingObjStat` backfills remain valid.
    #[inline]
    fn note_atime_mutation(&self) {
        self.mutations.fetch_add(1, Ordering::SeqCst);
    }

    /// Returns the current `Commits::users_state` when this is the sole open connection and no
    /// Files app host writer is active on this store (the precondition for trusting cached
    /// `object_stats` and `relatime_fresh` entries).
    fn sole_users_state(&self) -> Option<u64> {
        let users = self.commits.users_state();
        (users as u32 <= 1 && !has_host_writers(self.store_id)).then_some(users)
    }

    fn queue_pending_obj_stat(&self, item: PendingObjStat) {
        if self.pending_obj_stats_count.load(Ordering::Relaxed) >= PENDING_OBJ_STATS_MAX {
            return;
        }
        let Ok(mut queue) = self.pending_obj_stats.try_lock() else {
            return;
        };
        if queue.len() < PENDING_OBJ_STATS_MAX {
            queue.push(item);
            self.pending_obj_stats_count
                .store(queue.len(), Ordering::Release);
        }
    }
}

// SAFETY: the cache is synchronized by the convention above; the commit counter is an atomic in a
// shared mapping, and the mapping stays valid for as long as Meta lives
unsafe impl Send for Meta {}
unsafe impl Sync for Meta {}

impl Meta {
    /// Reads the cache without the BKL. When the cache is current (the commit counter has not
    /// changed), returns a reader, which holds the read lock until it is dropped.
    pub(crate) fn reader(&self) -> Option<Reader<'_>> {
        let guard = self.lock.read().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: the read lock is held, and a thread modifying the cache waits for its release
        let cache = unsafe { &*self.cache.get() };
        (cache.generation == self.commits.get()).then_some(Reader {
            _guard: guard,
            cache,
            meta: self,
        })
    }
}

/// A reader of the cache without the BKL ([`Meta::reader`]). A query that misses returns None, and
/// the caller then queries normally with the BKL held (which fills the cache).
pub(crate) struct Reader<'a> {
    _guard: RwLockReadGuard<'a, ()>,
    cache: &'a Cache,
    meta: &'a Meta,
}

impl Reader<'_> {
    /// [`Store::lookup`].
    pub fn lookup(&self, parent: Ino, name: &[u8]) -> Option<Option<Ino>> {
        self.cache.lookup(parent, name)
    }

    /// [`Store::kind`].
    pub fn kind(&self, ino: Ino) -> Option<u32> {
        Some(self.cache.row(ino)?.0.kind())
    }

    /// [`Store::attrs`]: cached database row without host object metadata or cloning.
    pub fn attrs(&self, ino: Ino) -> Option<&Stat> {
        Some(&self.cache.row(ino)?.0)
    }

    /// [`Store::readlink`]: None if it is not a symlink or not cached.
    pub fn readlink(&self, ino: Ino) -> Option<&[u8]> {
        self.cache.target(ino).map(Vec::as_slice)
    }

    /// [`Store::parent`].
    pub fn parent(&self, dir: Ino) -> Option<Ino> {
        self.cache.parent(dir)
    }

    /// [`Store::stat`]. Returns cached regular-file host metadata when valid; on a miss, snapshots
    /// the row and releases the cache read lock before calling host `fstatat` so BKL writers
    /// waiting on the write lock are never stalled behind host I/O. Bails (`None`) if any commit
    /// or local deferred mutation raced with the unlocked host stat.
    pub fn stat(self, ino: Ino) -> Option<Stat> {
        self.stat_in(ino, || {})
    }

    fn stat_in(self, ino: Ino, on_miss: impl FnOnce()) -> Option<Stat> {
        let (mut st, data) = self.cache.row(ino)?.clone();
        if st.kind() != mode::S_IFREG {
            return Some(st);
        }
        let sole_users = self.meta.sole_users_state();
        if let Some(obj) = persisted_object_stat(&st, data, sole_users.is_some()) {
            apply_object_stat(&mut st, obj, data);
            return Some(st);
        }
        if let Some(obj) = self.cached_object_stat(ino, data) {
            apply_object_stat(&mut st, obj, data);
            return Some(st);
        }
        // Snapshot what host fstatat needs and release Meta::lock.read() before touching the host.
        let meta = self.meta;
        let gen_before = self.cache.generation;
        let mut_before = meta.mutations.load(Ordering::Acquire);
        let obj_mut_before = meta.obj_mutations.load(Ordering::Acquire);
        drop(self);
        on_miss();
        let obj = stat_host_object(meta, data.object).ok()?;
        if meta.commits.get() != gen_before || meta.mutations.load(Ordering::SeqCst) != mut_before {
            return None;
        }
        if data.held.is_none()
            && data.atime.is_some()
            && let Some(users) = sole_users
            && meta.sole_users_state() == Some(users)
        {
            meta.queue_pending_obj_stat(PendingObjStat {
                ino,
                obj,
                users,
                obj_mut_before,
            });
        }
        apply_object_stat(&mut st, obj, data);
        Some(st)
    }

    fn cached_object_stat(&self, ino: Ino, data: Data) -> Option<ObjectStat> {
        if data.held.is_some() {
            return self.cache.cached_held_stat(ino);
        }
        let users = self.meta.sole_users_state()?;
        self.cache.cached_object_stat(ino, users)
    }
}

/// Whether the Files app currently holds any host object in store `store_id` open for writing.
fn has_host_writers(store_id: (u64, u64)) -> bool {
    HOST_WRITERS_COUNT.load(Ordering::Acquire) != 0
        && HOST_WRITERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(s, _, _, _)| *s == store_id)
}

fn stat_object(objects_dir: &OwnedFd, object: Ino) -> Result<ObjectStat, Errno> {
    let mut name = [0u8; 21];
    let host = appine_hal::stat_at(objects_dir.as_raw_fd(), object_name(object, &mut name))
        .map_err(Errno)?;
    Ok(ObjectStat::from_host(&host))
}

fn stat_host_object(meta: &Meta, object: Ino) -> Result<ObjectStat, Errno> {
    #[cfg(test)]
    meta.host_stats.fetch_add(1, Ordering::Relaxed);
    stat_object(&meta.objects_dir, object)
}

/// Returns the cached host metadata stored in SQLite for `st`/`data` when valid under `sole_user`.
fn persisted_object_stat(st: &Stat, data: Data, sole_user: bool) -> Option<ObjectStat> {
    let (size, blocks) = data.obj_stat?;
    if data.held.is_some() {
        return Some(ObjectStat::held(size, blocks));
    }
    if !sole_user {
        return None;
    }
    let atime_ns = data.atime?;
    Some(ObjectStat {
        size,
        blocks,
        atime_ns,
        mtime_ns: st.mtime_ns,
        ctime_ns: st.ctime_ns,
    })
}

/// Applies host object metadata to `st`: size and blocks always, and timestamps where the store
/// defers to the backing object (unheld files).
fn apply_object_stat(st: &mut Stat, obj: ObjectStat, data: Data) {
    st.size = obj.size;
    st.blocks = Some(obj.blocks);
    if data.held.is_none() {
        st.atime_ns = data.atime.unwrap_or(obj.atime_ns);
        st.mtime_ns = obj.mtime_ns;
        st.ctime_ns = obj.ctime_ns;
    }
}

fn timestamp_ns(seconds: i64, nanos: i64) -> i64 {
    // The seconds term can exceed i64 even when adding the fractional part brings it into range.
    (i128::from(seconds) * 1_000_000_000 + i128::from(nanos)) as i64
}

fn open_atime(file: &File) -> Result<i64, Errno> {
    let host = appine_hal::fstat(file.as_raw_fd()).map_err(Errno)?;
    Ok(timestamp_ns(host.st_atime, host.st_atime_nsec))
}

/// Decodes a plain `inodes` row (no `shared` row and no POSIX ACL xattrs) starting at column
/// `col` (`nlink, uid, gid, rdev, mtime_ns, ctime_ns, target, atime_ns, flags, btime_ns,
/// obj_size, obj_blocks`).
fn plain_inode_from_row(
    ino: Ino,
    mode: u32,
    r: &rusqlite::Row<'_>,
    col: usize,
) -> rusqlite::Result<(Stat, Data, Option<Vec<u8>>)> {
    let nlink: u32 = r.get(col)?;
    let uid: u32 = r.get(col + 1)?;
    let gid: u32 = r.get(col + 2)?;
    let rdev: u64 = r.get(col + 3)?;
    let mtime_ns: i64 = r.get(col + 4)?;
    let ctime_ns: i64 = r.get(col + 5)?;
    let target: Option<Vec<u8>> = r.get(col + 6)?;
    let atime: Option<i64> = r.get(col + 7)?;
    let flags: u32 = r.get(col + 8)?;
    let btime_ns: Option<i64> = r.get(col + 9)?;
    let obj_size = r
        .get::<_, Option<i64>>(col + 10)?
        .and_then(|v| u64::try_from(v).ok());
    let obj_blocks = r
        .get::<_, Option<i64>>(col + 11)?
        .and_then(|v| u64::try_from(v).ok());
    let size = target.as_ref().map_or(0, |t| t.len() as u64);
    let data = Data {
        object: ino,
        held: None,
        atime,
        obj_stat: obj_size.zip(obj_blocks),
    };
    let st = Stat {
        flags,
        ino,
        mode,
        nlink,
        uid,
        gid,
        rdev,
        size,
        btime_ns,
        atime_ns: atime.unwrap_or(mtime_ns),
        mtime_ns,
        ctime_ns,
        blocks: None,
        access_acl: None,
        default_acl: None,
    };
    Ok((st, data, target))
}

// ---- Cache entries and hashing ----

/// The cache's hasher: keys are inode numbers and file names, with no need to resist hash
/// collision attacks, so FxHash (as rustc does). The default SipHash took 4–5% of the stat path
/// of `ls` and `git status`.
#[derive(Default, Clone, Copy)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    fn add(&mut self, word: u64) {
        const SEED: u64 = 0x517c_c1b7_2722_0a95;
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(SEED);
    }
}

impl std::hash::Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            self.add(u64::from_le_bytes(c.try_into().unwrap()));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            word[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(word));
        }
    }

    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    fn finish(&self) -> u64 {
        self.hash
    }
}

type Map<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<FxHasher>>;

/// Where a regular file's data and times are (module docs): `object` is the number of the object
/// holding its data, its own unless it uses another's, and `held` its access time while it is held
/// (a legacy fallback). `atime` is the guest access time stored in the inode row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Data {
    object: Ino,
    held: Option<i64>,
    atime: Option<i64>,
    obj_stat: Option<(u64, u64)>,
}

impl Data {
    /// Of a file in no row of `shared`, and of every other kind of inode.
    fn own(ino: Ino) -> Data {
        Data {
            object: ino,
            held: None,
            atime: None,
            obj_stat: None,
        }
    }

    /// Whether inode `ino`, so described, has a row in `shared` (one that would only repeat
    /// [`Data::own`] is never kept).
    fn listed(&self, ino: Ino) -> bool {
        self.object != ino || self.held.is_some()
    }
}

/// Cached host metadata of a regular file's backing object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectStat {
    size: u64,
    blocks: u64,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
}

impl ObjectStat {
    fn from_host(host: &libc::stat) -> ObjectStat {
        ObjectStat {
            size: host.st_size as u64,
            blocks: host.st_blocks as u64,
            atime_ns: timestamp_ns(host.st_atime, host.st_atime_nsec),
            mtime_ns: timestamp_ns(host.st_mtime, host.st_mtime_nsec),
            ctime_ns: timestamp_ns(host.st_ctime, host.st_ctime_nsec),
        }
    }

    /// Size/blocks-only view for a held file (whose timestamps come from SQLite, not `ObjectStat`).
    fn held(size: u64, blocks: u64) -> ObjectStat {
        ObjectStat {
            size,
            blocks,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        }
    }
}

/// Inserts into `map`, bumping `entries` when `key` was not already present.
fn map_insert<K: Eq + std::hash::Hash, V>(
    entries: &mut usize,
    map: &mut Map<K, V>,
    key: K,
    value: V,
) -> Option<V> {
    let old = map.insert(key, value);
    if old.is_none() {
        *entries += 1;
    }
    old
}

type EvictedDir = (
    [Option<Arc<[DirEntry]>>; 2],
    [Option<Map<Ino, Option<Vec<u8>>>>; 2],
);

type QueriedRow = (Stat, Data, Option<Vec<u8>>, Option<Ino>);
type PrefillRow = (Ino, (Stat, Data), Option<Vec<u8>>);

/// One generation of positive metadata cache tables. When `hot` reaches [`Cache::GEN_MAX_ENTRIES`],
/// it rotates into `cold` and the previous `cold` generation is returned to be dropped outside
/// `Meta::lock.write()`.
#[derive(Default)]
struct CacheGen {
    entries: usize,
    /// Directory → name → inode (positive entries; negative dentries live in [`NegDentries`]).
    dentries: Map<Ino, Map<Vec<u8>, Ino>>,
    rows: Map<Ino, (Stat, Data)>,
    targets: Map<Ino, Vec<u8>>,
    parents: Map<Ino, Ino>,
    /// Directory → inode → one name in the directory pointing at it ([`Store::name_of`]; None
    /// means there is none).
    names: Map<Ino, Map<Ino, Option<Vec<u8>>>>,
    /// Complete listings of directories (readdir), shared via `Arc`.
    listings: Map<Ino, Arc<[DirEntry]>>,
    /// Cached host metadata for unheld regular files valid at `Cache::object_stat_state`.
    object_stats: Map<Ino, ObjectStat>,
    /// Cached host `(size, blocks)` for held regular files (immutable while held).
    held_sizes: Map<Ino, (u64, u64)>,
    /// Inodes whose guest atime is already known to be strictly newer than their mtime and ctime,
    /// storing that `atime_ns`, valid at `Cache::relatime_state`.
    relatime_fresh: Map<Ino, i64>,
}

/// One generation of negative dentries (directory → missing names), capped independently so
/// negative lookup storms cannot evict hot positive metadata.
#[derive(Default)]
struct NegDentries {
    entries: usize,
    dentries: Map<Ino, Map<Vec<u8>, ()>>,
}

/// The metadata cache. Its entries correspond to the database contents at commit count
/// `generation`. Positive entries use two generations (`hot` and `cold`) so exceeding the fill
/// budget drops only the older half outside `Meta::lock.write()` instead of wiping the whole cache.
#[derive(Default)]
struct Cache {
    generation: u64,
    hot: CacheGen,
    cold: CacheGen,
    neg_hot: NegDentries,
    neg_cold: NegDentries,
    /// Inodes with file capabilities (`security.capability`) ([`Store::has_file_caps`]); None
    /// means not looked up yet. Kept across generation rotations so the set stays complete.
    file_caps: Option<Map<Ino, ()>>,
    /// Inodes with `system.posix_acl_access` or `system.posix_acl_default` xattrs; None means not
    /// loaded yet. Kept across generation rotations so plain row queries can skip ACL joins.
    acl_inos: Option<Map<Ino, ()>>,
    /// Inodes with a row in `shared`; None means not loaded yet. Kept across generation rotations
    /// so plain row queries and `readdir` row prefill can skip the `shared` join.
    shared_inos: Option<Map<Ino, ()>>,
    /// Connection state (`Commits::users_state`) when `relatime_fresh` entries were verified.
    relatime_state: u64,
    /// Single-entry fast slot for the most recently verified `relatime_fresh` inode.
    last_relatime: Option<(Ino, i64)>,
    /// Connection state (`Commits::users_state`) when `object_stats` entries were verified.
    object_stat_state: u64,
}

impl Cache {
    /// Total positive entry budget across `hot` and `cold`.
    const MAX_ENTRIES: usize = 1 << 17;
    /// Per-generation fill budget before rotating `hot` into `cold`.
    const GEN_MAX_ENTRIES: usize = Self::MAX_ENTRIES / 2;
    /// Per-generation fill budget for negative dentries (up to 16,384 across `neg_hot` + `neg_cold`).
    const NEG_GEN_MAX_ENTRIES: usize = 1 << 13;
    /// Maximum number of plain child rows pre-populated into `hot.rows` by a single `readdir`.
    const READDIR_PREFILL_MAX: usize = 1 << 13;

    fn take_clear(&mut self, generation: u64) -> Cache {
        std::mem::replace(
            self,
            Cache {
                generation,
                ..Cache::default()
            },
        )
    }

    fn rotate_if_needed(&mut self) -> Option<CacheGen> {
        if self.hot.entries >= Self::GEN_MAX_ENTRIES {
            Some(std::mem::replace(
                &mut self.cold,
                std::mem::take(&mut self.hot),
            ))
        } else {
            None
        }
    }

    fn rotate_neg_if_needed(&mut self) -> Option<NegDentries> {
        if self.neg_hot.entries >= Self::NEG_GEN_MAX_ENTRIES {
            Some(std::mem::replace(
                &mut self.neg_cold,
                std::mem::take(&mut self.neg_hot),
            ))
        } else {
            None
        }
    }

    fn lookup(&self, parent: Ino, name: &[u8]) -> Option<Option<Ino>> {
        if let Some(&ino) = self.hot.dentries.get(&parent).and_then(|d| d.get(name)) {
            return Some(Some(ino));
        }
        if let Some(&ino) = self.cold.dentries.get(&parent).and_then(|d| d.get(name)) {
            return Some(Some(ino));
        }
        if self
            .neg_hot
            .dentries
            .get(&parent)
            .is_some_and(|d| d.contains_key(name))
            || self
                .neg_cold
                .dentries
                .get(&parent)
                .is_some_and(|d| d.contains_key(name))
        {
            return Some(None);
        }
        // Complete directory listings are sorted by raw name bytes (`ORDER BY d.name` on BLOB)
        // and invalidated by `touch_name` on every directory mutation, so a cached listing
        // answers both positive and negative lookups without duplicating dentries.
        if let Some(list) = self.listing(parent) {
            return Some(
                list.binary_search_by(|e| e.name.as_slice().cmp(name))
                    .ok()
                    .map(|i| list[i].ino),
            );
        }
        None
    }

    fn insert_dentry(
        &mut self,
        parent: Ino,
        name: Vec<u8>,
        found: Option<Ino>,
    ) -> (Option<CacheGen>, Option<NegDentries>) {
        match found {
            Some(ino) => {
                map_insert(
                    &mut self.hot.entries,
                    self.hot.dentries.entry(parent).or_default(),
                    name,
                    ino,
                );
                (self.rotate_if_needed(), None)
            }
            None => {
                map_insert(
                    &mut self.neg_hot.entries,
                    self.neg_hot.dentries.entry(parent).or_default(),
                    name,
                    (),
                );
                (None, self.rotate_neg_if_needed())
            }
        }
    }

    fn insert_name(&mut self, parent: Ino, ino: Ino, found: Option<Vec<u8>>) -> Option<CacheGen> {
        map_insert(
            &mut self.hot.entries,
            self.hot.names.entry(parent).or_default(),
            ino,
            found,
        );
        self.rotate_if_needed()
    }

    fn has_any_row_join(&self) -> bool {
        self.acl_inos.as_ref().is_none_or(|m| !m.is_empty())
            || self.shared_inos.as_ref().is_none_or(|m| !m.is_empty())
    }

    fn has_row_join(&self, ino: Ino) -> bool {
        self.acl_inos.as_ref().is_none_or(|m| m.contains_key(&ino))
            || self
                .shared_inos
                .as_ref()
                .is_none_or(|m| m.contains_key(&ino))
    }

    fn insert_row_with_target(
        &mut self,
        ino: Ino,
        row: (Stat, Data),
        target: Option<Vec<u8>>,
        parent: Option<Ino>,
    ) -> Option<CacheGen> {
        map_insert(&mut self.hot.entries, &mut self.hot.rows, ino, row);
        if let Some(target) = target {
            map_insert(&mut self.hot.entries, &mut self.hot.targets, ino, target);
        }
        if let Some(parent) = parent {
            map_insert(&mut self.hot.entries, &mut self.hot.parents, ino, parent);
        }
        self.rotate_if_needed()
    }

    fn insert_target(&mut self, ino: Ino, target: Vec<u8>) -> Option<CacheGen> {
        map_insert(&mut self.hot.entries, &mut self.hot.targets, ino, target);
        self.rotate_if_needed()
    }

    fn insert_parent(&mut self, dir: Ino, parent: Ino) -> Option<CacheGen> {
        map_insert(&mut self.hot.entries, &mut self.hot.parents, dir, parent);
        self.rotate_if_needed()
    }

    fn insert_listing(
        &mut self,
        dir: Ino,
        list: Arc<[DirEntry]>,
    ) -> (Option<Arc<[DirEntry]>>, Option<CacheGen>) {
        self.insert_listing_with_rows(dir, list, Vec::new())
    }

    fn prefill_dir_links(&mut self, dir: Ino, list: &[DirEntry]) {
        for e in list
            .iter()
            .filter(|e| e.mode & mode::S_IFMT == mode::S_IFDIR)
            .take(Self::READDIR_PREFILL_MAX)
        {
            if self.parent(e.ino).is_none() {
                map_insert(&mut self.hot.entries, &mut self.hot.parents, e.ino, dir);
            }
            if self.name_of(dir, e.ino).is_none() {
                map_insert(
                    &mut self.hot.entries,
                    self.hot.names.entry(dir).or_default(),
                    e.ino,
                    Some(e.name.clone()),
                );
            }
        }
    }

    fn insert_listing_with_rows(
        &mut self,
        dir: Ino,
        list: Arc<[DirEntry]>,
        rows: Vec<PrefillRow>,
    ) -> (Option<Arc<[DirEntry]>>, Option<CacheGen>) {
        debug_assert!(list.is_sorted_by(|a, b| a.name <= b.name));
        self.prefill_dir_links(dir, &list);
        let weight = list.len() + 1;
        let old = self.hot.listings.insert(dir, list);
        if old.is_none() {
            self.hot.entries += weight;
        }
        for (ino, row, target) in rows {
            if self.row(ino).is_none() {
                map_insert(&mut self.hot.entries, &mut self.hot.rows, ino, row);
            }
            if let Some(target) = target
                && self.target(ino).is_none()
            {
                map_insert(&mut self.hot.entries, &mut self.hot.targets, ino, target);
            }
        }
        (old, self.rotate_if_needed())
    }

    fn insert_held_size(&mut self, ino: Ino, size: (u64, u64)) -> Option<CacheGen> {
        map_insert(&mut self.hot.entries, &mut self.hot.held_sizes, ino, size);
        self.rotate_if_needed()
    }

    fn insert_object_stat(
        &mut self,
        ino: Ino,
        obj: ObjectStat,
        users: u64,
    ) -> (Option<[Map<Ino, ObjectStat>; 2]>, Option<CacheGen>) {
        let stale = if self.object_stat_state != users {
            self.object_stat_state = users;
            Some([
                std::mem::take(&mut self.hot.object_stats),
                std::mem::take(&mut self.cold.object_stats),
            ])
        } else {
            None
        };
        map_insert(&mut self.hot.entries, &mut self.hot.object_stats, ino, obj);
        (stale, self.rotate_if_needed())
    }

    fn insert_relatime(
        &mut self,
        ino: Ino,
        atime: i64,
        users: u64,
    ) -> (Option<[Map<Ino, i64>; 2]>, Option<CacheGen>) {
        let stale = if self.relatime_state != users {
            self.last_relatime = None;
            self.relatime_state = users;
            Some([
                std::mem::take(&mut self.hot.relatime_fresh),
                std::mem::take(&mut self.cold.relatime_fresh),
            ])
        } else {
            None
        };
        map_insert(
            &mut self.hot.entries,
            &mut self.hot.relatime_fresh,
            ino,
            atime,
        );
        self.last_relatime = Some((ino, atime));
        (stale, self.rotate_if_needed())
    }

    fn insert_fills(&mut self, fills: Vec<Fill>) -> Option<CacheGen> {
        for f in fills {
            match f {
                Fill::Name(dir, name, ino) => {
                    map_insert(
                        &mut self.hot.entries,
                        self.hot.dentries.entry(dir).or_default(),
                        name,
                        ino,
                    );
                }
                Fill::Row(st) => {
                    let ino = st.ino;
                    let data = Data {
                        atime: Some(st.atime_ns),
                        ..Data::own(ino)
                    };
                    map_insert(&mut self.hot.entries, &mut self.hot.rows, ino, (st, data));
                }
                Fill::Atime(ino, time) => {
                    self.update_atime(ino, time);
                }
            }
        }
        self.rotate_if_needed()
    }

    fn update_atime(&mut self, ino: Ino, time: i64) {
        for g in [&mut self.hot, &mut self.cold] {
            if let Some((st, data)) = g.rows.get_mut(&ino) {
                st.atime_ns = time;
                data.atime = Some(time);
            }
            g.relatime_fresh.remove(&ino);
        }
        if self.last_relatime.is_some_and(|(i, _)| i == ino) {
            self.last_relatime = None;
        }
    }

    fn apply_persisted_obj_stats(&mut self, updates: &[(Ino, ObjectStat)]) {
        for &(ino, obj) in updates {
            for g in [&mut self.hot, &mut self.cold] {
                if let Some((st, data)) = g.rows.get_mut(&ino)
                    && st.kind() == mode::S_IFREG
                    && data.held.is_none()
                    && data.atime.is_some()
                {
                    st.mtime_ns = obj.mtime_ns;
                    st.ctime_ns = obj.ctime_ns;
                    data.obj_stat = Some((obj.size, obj.blocks));
                }
            }
        }
    }

    fn row(&self, ino: Ino) -> Option<&(Stat, Data)> {
        self.hot.rows.get(&ino).or_else(|| self.cold.rows.get(&ino))
    }

    fn target(&self, ino: Ino) -> Option<&Vec<u8>> {
        self.hot
            .targets
            .get(&ino)
            .or_else(|| self.cold.targets.get(&ino))
    }

    fn parent(&self, dir: Ino) -> Option<Ino> {
        self.hot
            .parents
            .get(&dir)
            .or_else(|| self.cold.parents.get(&dir))
            .copied()
    }

    fn name_of(&self, parent: Ino, ino: Ino) -> Option<&Option<Vec<u8>>> {
        self.hot
            .names
            .get(&parent)
            .and_then(|m| m.get(&ino))
            .or_else(|| self.cold.names.get(&parent).and_then(|m| m.get(&ino)))
    }

    fn listing(&self, dir: Ino) -> Option<&Arc<[DirEntry]>> {
        self.hot
            .listings
            .get(&dir)
            .or_else(|| self.cold.listings.get(&dir))
    }

    fn cached_object_stat(&self, ino: Ino, users: u64) -> Option<ObjectStat> {
        if self.object_stat_state != users {
            return None;
        }
        self.hot
            .object_stats
            .get(&ino)
            .or_else(|| self.cold.object_stats.get(&ino))
            .copied()
    }

    fn cached_held_stat(&self, ino: Ino) -> Option<ObjectStat> {
        self.hot
            .held_sizes
            .get(&ino)
            .or_else(|| self.cold.held_sizes.get(&ino))
            .map(|&(size, blocks)| ObjectStat::held(size, blocks))
    }

    fn relatime(&self, ino: Ino) -> Option<i64> {
        if let Some((last, atime)) = self.last_relatime
            && last == ino
        {
            return Some(atime);
        }
        self.hot
            .relatime_fresh
            .get(&ino)
            .or_else(|| self.cold.relatime_fresh.get(&ino))
            .copied()
    }

    fn has_object_or_relatime(&self, ino: Ino) -> bool {
        self.last_relatime.is_some_and(|(i, _)| i == ino)
            || [&self.hot, &self.cold].into_iter().any(|g| {
                (!g.relatime_fresh.is_empty() && g.relatime_fresh.contains_key(&ino))
                    || (!g.object_stats.is_empty() && g.object_stats.contains_key(&ino))
                    || g.rows.get(&ino).is_some_and(|(_, d)| d.obj_stat.is_some())
            })
    }

    fn touch_name(&mut self, dir: Ino, name: &[u8]) -> EvictedDir {
        for g in [&mut self.hot, &mut self.cold] {
            if let Some(d) = g.dentries.get_mut(&dir) {
                d.remove(name);
            }
        }
        for g in [&mut self.neg_hot, &mut self.neg_cold] {
            if let Some(d) = g.dentries.get_mut(&dir) {
                d.remove(name);
            }
        }
        (
            [
                self.hot.listings.remove(&dir),
                self.cold.listings.remove(&dir),
            ],
            [self.hot.names.remove(&dir), self.cold.names.remove(&dir)],
        )
    }

    fn touch_ino(&mut self, ino: Ino) {
        for g in [&mut self.hot, &mut self.cold] {
            g.rows.remove(&ino);
            g.targets.remove(&ino);
            g.parents.remove(&ino);
            g.held_sizes.remove(&ino);
        }
        self.invalidate_object(ino);
    }

    fn invalidate_object(&mut self, ino: Ino) {
        for g in [&mut self.hot, &mut self.cold] {
            g.object_stats.remove(&ino);
            g.relatime_fresh.remove(&ino);
            if let Some((_, d)) = g.rows.get_mut(&ino) {
                d.obj_stat = None;
            }
        }
        if self.last_relatime.is_some_and(|(i, _)| i == ino) {
            self.last_relatime = None;
        }
    }
}

// ---- Counters in the `lock` file ----

/// A few words at the start of the `lock` file that all processes map shared: the number of
/// commits, the number of connections open on the store, and the range of inode numbers newly
/// allocated by write transactions not yet committed.
struct Commits {
    map: appine_hal::FileMapping,
}

impl Commits {
    const FIRST_USER: u64 = (1u64 << 32) | 1;

    fn open(lock: &File) -> Result<Commits, Errno> {
        if lock.metadata().map_err(io_err)?.len() < 32 {
            lock.set_len(32).map_err(io_err)?;
        }
        let map = appine_hal::map_file(lock.as_raw_fd(), 0, 32, true, true).map_err(Errno)?;
        Ok(Commits { map })
    }

    fn word(&self, i: usize) -> &AtomicU64 {
        // SAFETY: the mapping is page-aligned, at least 32 bytes, and valid for its whole
        // lifetime
        unsafe { AtomicU64::from_ptr(self.map.ptr.as_ptr().cast::<u64>().add(i)) }
    }

    fn get(&self) -> u64 {
        self.word(0).load(Ordering::SeqCst)
    }

    /// Adds one, returning the old value.
    fn bump(&self) -> u64 {
        self.word(0).fetch_add(1, Ordering::SeqCst)
    }

    /// Packed connection state in word 1 of the shared header: low 32 bits hold the number of
    /// [`Store`] connections currently open on the store (one process may hold several: each host
    /// call opens its own besides the kernel's), and high 32 bits hold a monotonically increasing
    /// open epoch bumped by every join so cached `relatime` state detects another connection that
    /// opened, modified an object without committing to SQLite, and closed. A process that exited
    /// abnormally has not subtracted its connection, so the active count may stay high (disabling
    /// deferred commits and `relatime` caching) until the next exclusive open resets word 1.
    fn users_state(&self) -> u64 {
        self.word(1).load(Ordering::Acquire)
    }

    fn active_users(&self) -> u32 {
        self.word(1).load(Ordering::Relaxed) as u32
    }

    /// Registers a new open connection, bumping both the open epoch and active count; returns the
    /// active count before joining.
    fn join(&self) -> u32 {
        self.word(1).fetch_add(Self::FIRST_USER, Ordering::SeqCst) as u32
    }

    /// Unregisters a closing connection, decrementing only the active count.
    fn leave(&self) {
        self.word(1).fetch_sub(1, Ordering::SeqCst);
    }

    /// Resets the shared connection state under an exclusive lock (boot).
    fn reset_users(&self) {
        self.word(1).store(0, Ordering::SeqCst);
    }

    /// The minimum and maximum inode numbers newly allocated by write transactions not yet
    /// committed (0 means none). When a process is killed before committing, these inodes are lost
    /// with the transaction, but their objects have already been created; the next boot deletes
    /// them by this range. Otherwise, once the numbers were allocated again to inodes without
    /// objects, such as directories, the objects would stay forever.
    fn fresh(&self) -> (&AtomicU64, &AtomicU64) {
        (self.word(2), self.word(3))
    }
}

impl Drop for Commits {
    fn drop(&mut self) {
        // SAFETY: the mapping came from map_file and is not accessed afterwards
        unsafe { appine_hal::unmap(self.map.base, self.map.len) }
    }
}

// ---- Reaper and checkpoints ----

/// Objects to delete after a commit are handed to the background thread ([`reap`]): a host
/// unlink takes a few microseconds each and also takes the `objects` directory's lock; during
/// `rm -rf` it took over a tenth of the guest thread's time, and it was done holding the BKL. The
/// app being killed before the deletion does no harm: the inode row stays with nlink = 0 and is
/// cleaned up at boot. It also does the checkpoints ([`wal_hook`]).
#[derive(Default)]
struct Reaper {
    state: Mutex<Reaping>,
    /// Mirrors `retry_at.is_some()` so a successful sync normally needs no reaper lock.
    sync_failed: AtomicBool,
    /// There is work to do, or it is time to quit.
    work: Condvar,
    /// Work has finished or is waiting for a WAL sync retry (for tests).
    idle: Condvar,
}

#[derive(Default)]
struct Reaping {
    queue: Vec<Ino>,
    retry_at: Option<Instant>,
    /// The committing thread asks it for a checkpoint.
    checkpoint: bool,
    /// The number of pages in the WAL at the last checkpoint request: once done, the checkpoint
    /// has written back at least up to here.
    requested: c_int,
    /// The number of pages in the WAL after the latest commit, and how many commits there have
    /// been in total.
    pages: c_int,
    commits: u64,
    /// The WAL frame the last checkpoint wrote back up to.
    backfilled: c_int,
    busy: bool,
    quit: bool,
    /// How many have been handed to it in total (for tests).
    #[cfg(test)]
    handed: usize,
    /// How many checkpoints have been done (for tests).
    #[cfg(test)]
    checkpoints: usize,
    /// No checkpoints, simulating a background thread that cannot keep up (for tests).
    #[cfg(test)]
    paused: bool,
}

impl Reaper {
    fn needs_checkpoint(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.checkpoint || (st.pages >= CHECKPOINT_PAGES && st.pages > st.backfilled)
    }

    fn set_retry(&self, st: &mut Reaping, at: Option<Instant>) {
        st.retry_at = at;
        self.sync_failed.store(at.is_some(), Ordering::Release);
    }

    fn wake_retry(&self) {
        if self.sync_failed.load(Ordering::Acquire) {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            self.set_retry(&mut st, None);
            self.work.notify_one();
        }
    }

    /// After a commit the WAL has `pages` pages ([`wal_hook`]): once that is [`CHECKPOINT_PAGES`]
    /// pages more than at the last request, asks the background thread for a checkpoint.
    fn committed(&self, pages: c_int) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.pages = pages;
        st.commits += 1;
        // Fewer than before: the WAL has been reused from the start
        if pages < st.requested {
            st.requested = 0;
        }
        if pages < st.backfilled {
            st.backfilled = 0;
        }
        if pages - st.requested >= CHECKPOINT_PAGES {
            st.requested = pages;
            st.checkpoint = true;
            self.work.notify_one();
        }
    }
}

/// The store's background thread, until the Store closes: deletes objects (finishing the queue
/// before closing if the WAL can be synced) and does checkpoints.
fn reap(meta: Arc<Meta>, db: PathBuf) {
    let r = &meta.reaper;
    // Checkpoints use their own connection, opened the first time one is needed
    let mut conn = None;
    let mut st = r.state.lock().unwrap_or_else(PoisonError::into_inner);
    let mut backoff = REAP_RETRY_MIN;
    let mut quiet = None;
    loop {
        let now = Instant::now();
        if !st.queue.is_empty() && (st.quit || st.retry_at.is_none_or(|at| at <= now)) {
            if st.retry_at.is_some() {
                r.set_retry(&mut st, None);
            }
            let mut inos = std::mem::take(&mut st.queue);
            st.busy = true;
            drop(st);
            // The commit that removed their last links goes to disk first: otherwise after power
            // loss the database returns to its earlier state, and the names are still there but
            // the objects are gone. Objects handed over during the flush accumulate for the next
            // round
            if let Err(e) = meta.sync_metadata() {
                crate::debug::log(format_args!("inode store: syncing the WAL: {e:?}"));
                st = r.state.lock().unwrap_or_else(PoisonError::into_inner);
                inos.append(&mut st.queue);
                st.queue = inos;
                st.busy = false;
                r.set_retry(&mut st, Some(Instant::now() + backoff));
                r.idle.notify_all();
                if st.quit {
                    // Boot cleanup will remove the objects after syncing the WAL.
                    return;
                }
                backoff = (2 * backoff).min(REAP_RETRY_MAX);
                continue;
            }
            for ino in inos {
                let _ = remove_object(&meta.objects_dir, ino);
            }
            st = r.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.busy = false;
            backoff = REAP_RETRY_MIN;
            continue;
        }
        #[cfg(test)]
        let paused = st.paused;
        #[cfg(not(test))]
        let paused = false;
        if st.checkpoint && !paused {
            st.checkpoint = false;
            st.busy = true;
            drop(st);
            let backfilled = checkpoint(&mut conn, &db);
            st = r.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.busy = false;
            if let Some(n) = backfilled {
                st.backfilled = n;
            }
            #[cfg(test)]
            {
                st.checkpoints += 1;
            }
            quiet = None;
            continue;
        }
        r.idle.notify_all();
        if st.quit {
            return;
        }
        // The WAL has grown past one checkpoint and has frames not written back: once writes
        // stop, write back the rest, so the next write transaction reuses the WAL from the start
        // ([`wal_hook`]). Sporadic small writes never get this long, and no fsync is spent on them
        let mut deadline = st.retry_at;
        if !paused && st.pages >= CHECKPOINT_PAGES && st.pages > st.backfilled {
            let quiet_at = match quiet {
                Some((seen, at)) if seen == st.commits => at,
                _ => now + CHECKPOINT_QUIET,
            };
            quiet = Some((st.commits, quiet_at));
            if now >= quiet_at {
                st.checkpoint = true;
                continue;
            }
            deadline = Some(deadline.map_or(quiet_at, |at| at.min(quiet_at)));
        }
        st = match deadline {
            Some(at) => {
                r.work
                    .wait_timeout(st, at.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => r.work.wait(st).unwrap_or_else(PoisonError::into_inner),
        };
    }
}

/// Unlinks an object in the `objects` directory; not an error if it is already gone.
fn unlink_object(objects_dir: &OwnedFd, ino: Ino) -> Result<(), Errno> {
    let mut name = [0u8; 21];
    match appine_hal::unlink_at(objects_dir.as_raw_fd(), object_name(ino, &mut name)) {
        Err(e) if e != libc::ENOENT => Err(object_err(ino, e)),
        _ => Ok(()),
    }
}

/// Deletes an object in the `objects` directory and forgets any `WRITABLY_SHARED` tracking for
/// its host inode; not an error if it is already gone.
fn remove_object(objects_dir: &OwnedFd, ino: Ino) -> Result<(), Errno> {
    if let Some(_guard) = crate::mm::try_enter_fast_unlink() {
        return unlink_object(objects_dir, ino);
    }
    let mut name = [0u8; 21];
    // Keep an O_PATH handle open across unlink_at + forget_writably_shared so the host filesystem
    // cannot recycle (st_dev, st_ino) for a new object before the old tracking entry is removed.
    let pinned = match appine_hal::open_at(
        objects_dir.as_raw_fd(),
        object_name(ino, &mut name),
        libc::O_PATH | libc::O_NOFOLLOW,
        0,
    ) {
        Ok(file) => file,
        Err(libc::ENOENT) => return Ok(()),
        Err(e) => return Err(object_err(ino, e)),
    };
    let st = appine_hal::fstat(pinned.as_raw_fd()).map_err(|e| object_err(ino, e))?;
    unlink_object(objects_dir, ino)?;
    #[allow(clippy::unnecessary_cast)]
    crate::mm::forget_writably_shared(st.st_dev as u64, st.st_ino as u64);
    Ok(())
}

/// A PASSIVE checkpoint: waits for no readers and blocks no writers; frames that cannot be written
/// back now are left for next time. Returns the frame it wrote back up to. Failures are only
/// logged; the WAL keeps growing, and at [`INLINE_CHECKPOINT_PAGES`] the committing thread
/// checkpoints in place.
fn checkpoint(conn: &mut Option<Connection>, db: &Path) -> Option<c_int> {
    if conn.is_none() {
        match Connection::open(db) {
            Ok(c) => *conn = Some(c),
            Err(e) => crate::debug::log(format_args!("inode store: checkpoint: {e}")),
        }
    }
    // The result is (whether it was blocked, the number of WAL frames, the frame written back up
    // to)
    conn.as_ref()?
        .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| r.get(2))
        .inspect_err(|e| crate::debug::log(format_args!("inode store: checkpoint: {e}")))
        .ok()
}

/// Replaces SQLite's default auto-checkpoint (`sqlite3_wal_hook`): called by the committing
/// thread after every commit, with `pages` the current number of pages in the WAL. A checkpoint
/// writes the WAL back into the database file and fsyncs twice, while commits mostly hold the BKL
/// (deferred commits that come due run in the timer thread); on a phone one fsync takes from a
/// few to tens of milliseconds, during which every guest thread has to wait, so the checkpoint is
/// handed to the background thread ([`reap`]).
///
/// The background checkpoint blocks no writers, but the WAL is reused from the start only by a
/// write transaction that begins after everything has been written back: with commits coming
/// all the time, the background thread is always the last few frames behind and the WAL keeps
/// growing. When writes stop (as they mostly do in interactive use) the background thread catches
/// up; when writes go on all the way to [`INLINE_CHECKPOINT_PAGES`] pages, the committing thread
/// finishes the job in place, by which time the background thread has written back most frames
/// and only those within the last thousand pages are left.
unsafe extern "C" fn wal_hook(
    meta: *mut c_void,
    db: *mut ffi::sqlite3,
    name: *const c_char,
    pages: c_int,
) -> c_int {
    // SAFETY: registration passed the Meta of the Store this connection belongs to, which
    // outlives the connection (Store::connect)
    unsafe { &*meta.cast::<Meta>() }.reaper.committed(pages);
    if pages >= INLINE_CHECKPOINT_PAGES {
        // SAFETY: SQLite passes the connection that just committed and the database's name
        unsafe { ffi::sqlite3_wal_checkpoint(db, name) };
    }
    ffi::SQLITE_OK
}

// ---- Errors, times and object names ----

fn db_err(e: rusqlite::Error) -> Errno {
    crate::debug::log(format_args!("inode store: {e}"));
    Errno::EIO
}

fn io_err(e: std::io::Error) -> Errno {
    crate::debug::log(format_args!("inode store: {e}"));
    e.raw_os_error().map(Errno).unwrap_or(Errno::EIO)
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Copies `len` bytes of object `from` into the empty object `to`, leaving holes where the host
/// reports them, and makes `to` that long ([`Unshare`], overlay copy-up).
pub(crate) fn copy_object(from: &File, to: &File, len: u64) -> Result<(), Errno> {
    const SEEK_DATA: i32 = 3;
    const SEEK_HOLE: i32 = 4;
    let (i, o) = (from.as_raw_fd(), to.as_raw_fd());
    let mut pos = 0;
    while pos < len {
        let data = match appine_hal::lseek(i, pos as i64, SEEK_DATA) {
            Ok(data) => data.min(len),
            Err(e) if e == Errno::ENXIO.0 => break,
            // A host that cannot tell has data everywhere
            Err(_) => pos,
        };
        let hole = appine_hal::lseek(i, data as i64, SEEK_HOLE)
            .unwrap_or(len)
            .min(len);
        let mut at = data;
        while at < hole {
            let chunk = (hole - at).min(1 << 30) as usize;
            match appine_hal::copy_file(i, at, o, at, chunk).map_err(Errno)? {
                0 => break,
                n => at += n as u64,
            }
        }
        pos = hole.max(data + 1);
    }
    to.set_len(len).map_err(io_err)
}

/// An error operating on an object on the host (a host error code).
fn object_err(ino: Ino, e: i32) -> Errno {
    crate::debug::log(format_args!("inode store: object {ino}: errno {e}"));
    Errno(e)
}

/// An object's file name (the inode number in decimal), without allocating.
fn object_name(mut ino: Ino, buf: &mut [u8; 21]) -> &std::ffi::CStr {
    let mut i = buf.len() - 1;
    buf[i] = 0;
    loop {
        i -= 1;
        buf[i] = b'0' + (ino % 10) as u8;
        ino /= 10;
        if ino == 0 {
            return std::ffi::CStr::from_bytes_with_nul(&buf[i..]).unwrap();
        }
    }
}

/// Splits nanoseconds into (seconds, nanoseconds).
fn split_ns(ns: i64) -> (i64, i64) {
    (ns.div_euclid(1_000_000_000), ns.rem_euclid(1_000_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    impl Reaping {
        fn postpone_retry(&mut self) {
            *self.retry_at.as_mut().unwrap() = Instant::now() + Duration::from_secs(60);
        }
    }

    impl Reaper {
        #[track_caller]
        fn wait_while(
            &self,
            busy: impl FnMut(&mut Reaping) -> bool,
        ) -> std::sync::MutexGuard<'_, Reaping> {
            let (st, wait) = self
                .idle
                .wait_timeout_while(self.state.lock().unwrap(), Duration::from_secs(5), busy)
                .unwrap();
            assert!(!wait.timed_out(), "timed out waiting for the reaper");
            st
        }
    }

    impl Store {
        /// Waits until the background thread finishes or backs off after a sync failure.
        fn reaped(&self) {
            let r = &self.meta.reaper;
            drop(r.wait_while(|st| st.busy || (!st.queue.is_empty() && st.retry_at.is_none())));
        }

        /// Simulates the process being killed before committing: the deferred changes are lost,
        /// the objects waiting for deletion stay, and so does the range of newly allocated inode
        /// numbers in `lock`.
        fn crash(self) {
            let _ = self.exec("ROLLBACK");
            self.pending.set(None);
            self.doomed.borrow_mut().clear();
            self.replaced.borrow_mut().clear();
        }
    }

    fn temp_store(name: &str) -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!("appine-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut s = Store::create(&dir).unwrap();
        // Deferred write transactions are committed only when the test commits them itself,
        // regardless of how fast the machine is
        s.delay = Duration::from_secs(3600);
        (s, dir)
    }

    #[test]
    fn clean_reopen_and_dirty_marker() {
        let (s, dir) = temp_store("clean-marker");
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        let c = s.meta.commits.get();
        assert_eq!(s.boot_activity(), (c, 0, 1, false));
        drop(s);
        let s = Store::open_with_delay(&dir, &[], Duration::MAX).unwrap();
        assert_eq!(s.boot_activity(), (c, 0, 0, false));
        let mark = || {
            let bytes = fs::read(dir.join("lock")).unwrap();
            u64::from_le_bytes(bytes[68..76].try_into().unwrap())
        };
        assert_eq!(mark(), c + 1);
        let tmp = s.create_ephemeral_dir(0o777, 0, 0).unwrap();
        s.transaction(|s| s.mkdir(tmp, b"only", 0o755, 0, 0))
            .unwrap();
        assert!(s.db().is_autocommit());
        assert_eq!(s.boot_activity(), (c, 0, 0, false));
        assert_eq!(mark(), c + 1);
        s.create_file(ROOT, b"persistent", 0o644, 0, 0).unwrap();
        assert_eq!(mark(), 0);
        s.commit().unwrap();
        assert_eq!(mark(), 0);
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.boot_activity(), (c + 1, 0, 1, false));
        s.set_mode(ROOT, 0o750).unwrap();
        s.commit().unwrap();
        s.meta.sync_metadata().unwrap();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.boot_activity(), (c + 2, 0, 0, false));
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn killed_after_sqlite_commit_forces_sync_and_tmpfs_cleanup() {
        use std::os::unix::process::ExitStatusExt;
        const CHILD_DIR: &str = "APPINE_TEST_KILLED_STORE";
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let s =
                Store::open_with_delay(Path::new(&dir), &[], Duration::from_secs(3600)).unwrap();
            let root = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
            s.create_file(root, b"temporary", 0o600, 0, 0).unwrap();
            s.mkdir(ROOT, b"committed", 0o755, 0, 0).unwrap();
            s.exec("COMMIT").unwrap();
            // SAFETY: send SIGKILL to this isolated test subprocess.
            unsafe { libc::raise(libc::SIGKILL) };
            unreachable!();
        }
        let (s, dir) = temp_store("killed-after-commit");
        drop(s);
        let clean = Store::open(&dir, &[]).unwrap();
        let count = clean.meta.commits.get();
        drop(clean);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "vfs::store::tests::killed_after_sqlite_commit_forces_sync_and_tmpfs_cleanup",
            ])
            .env(CHILD_DIR, &dir)
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        let bytes = fs::read(dir.join("lock")).unwrap();
        assert_eq!(&bytes[68..76], &[0; 8]);
        assert_eq!(&bytes[76..84], &1u64.to_le_bytes());
        assert_eq!(fs::read_dir(dir.join("objects")).unwrap().count(), 1);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.boot_activity(), (count, 0, 1, false));
        assert!(s.lookup(ROOT, b"committed").unwrap().is_some());
        assert_eq!(fs::read_dir(dir.join("objects")).unwrap().count(), 0);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ephemeral_namespace_data_and_rollback() {
        let (s, dir) = temp_store("ephemeral-namespace");
        let before = s.boot_activity();
        s.take_changed_dirs();
        let root = s.create_ephemeral_dir(0o1777, 1, 2).unwrap();
        let a = s.mkdir(root, b"a", 0o755, 1, 2).unwrap();
        let b = s.mkdir(root, b"b", 0o755, 1, 2).unwrap();
        let sym = s.symlink(b, b"s", b"../a/z", 1, 2).unwrap();
        assert_eq!(s.parent(root), Ok(root));
        assert!(s.ephemeral_dir.borrow().is_none());
        let (ino, mut file) = s.create_file(a, b"z", 0o640, 3, 4).unwrap();
        file.write_all(b"hello").unwrap();
        s.link(a, b"x", ino).unwrap();
        assert_eq!(s.name_of(a, ino), Ok(Some(b"x".to_vec())));
        assert_eq!(s.tree_root(ino), Ok(Some(root)));
        assert_eq!(s.stat(ino).unwrap().size, 5);
        assert_eq!(s.rename(a, b"x", b, b"s", true, false), Err(Errno::EEXIST));
        s.rename(a, b"x", b, b"s", false, true).unwrap();
        assert_eq!(s.lookup(a, b"x"), Ok(Some(sym)));
        assert_eq!(s.readlink(sym).unwrap(), b"../a/z");
        s.rename(a, b"z", b, b"f", false, false).unwrap();
        assert_eq!(
            s.readdir(b)
                .unwrap()
                .iter()
                .map(|e| e.name.clone())
                .collect::<Vec<_>>(),
            [b"f", b"s"]
        );
        let pin = s.mapping_object(ino, true).unwrap().unwrap();
        assert!(!pin.reconcile);
        s.truncate(ino, 16384).unwrap();
        assert_eq!(pin.file.metadata().unwrap().len(), 16384);
        assert!(!s.try_share(ino, ino).unwrap());
        s.set_xattr(ino, b"user.tag", b"one", true, false).unwrap();
        assert_eq!(
            s.set_xattr(ino, b"user.tag", b"two", true, false),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            s.set_xattr(ino, b"user.absent", b"two", false, true),
            Err(Errno::ENODATA)
        );
        let acl = acl::acl_encode(&[(1, 6, u32::MAX), (4, 4, u32::MAX), (32, 0, u32::MAX)]);
        s.set_xattr(ino, ACL_ACCESS, &acl, false, false).unwrap();
        s.set_xattr(b, ACL_DEFAULT, &acl, false, false).unwrap();
        assert!(s.attrs(b).unwrap().default_acl.is_some());
        s.set_mode(ino, 0o600).unwrap();
        assert_eq!(
            acl::mode_bits(&s.attrs(ino).unwrap().access_acl.unwrap()),
            0o600
        );
        s.set_xattr(ino, XATTR_NAME_CAPS, b"caps", true, false)
            .unwrap();
        assert!(s.has_file_caps(ino).unwrap());
        s.set_owner(ino, Some(8), Some(9), false).unwrap();
        assert!(!s.has_file_caps(ino).unwrap());
        s.set_flags(ino, inode_flags::NOATIME).unwrap();
        s.set_times_open(ino, &file, Some(FileTime::At(10)), Some(FileTime::At(20)))
            .unwrap();
        s.accessed(ino, Some(&file), false).unwrap();
        assert_eq!(s.stat(ino).unwrap().atime_ns, 10);
        s.set_flags(ino, 0).unwrap();
        s.accessed(ino, Some(&file), true).unwrap();
        assert!(s.stat(ino).unwrap().atime_ns > 10);
        let path = s.ephemeral_dir.borrow().as_ref().unwrap().0.clone();
        let rollback = s.transaction(|s| {
            s.rename(root, b"a", b, b"sub", false, false)?;
            s.remove_xattr(ino, b"user.tag")?;
            s.remove_detached_dir(root)?;
            let other = s.create_ephemeral_dir(0o700, 0, 0)?;
            s.create_file(other, b"gone", 0o600, 0, 0)?;
            Err::<(), _>(Errno::EIO)
        });
        assert_eq!(rollback, Err(Errno::EIO));
        assert_eq!(s.get_xattr(ino, b"user.tag").unwrap(), b"one");
        assert_eq!(s.parent(a), Ok(root));
        assert_eq!(s.attrs(root).unwrap().nlink, 4);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        assert_eq!(s.rmdir(root, b"a"), Err(Errno::ENOTEMPTY));
        s.unlink(a, b"x").unwrap();
        s.rmdir(root, b"a").unwrap();
        s.unlink(b, b"f").unwrap();
        s.unlink(b, b"s").unwrap();
        assert_eq!(s.tree_root(ino), Ok(None));
        assert_eq!(s.stat_open(ino, &file).unwrap().nlink, 0);
        assert!(s.mapping_object(ino, false).unwrap().is_none());
        s.set_mode(ino, 0o711).unwrap();
        assert_eq!(s.attrs(ino).unwrap().mode & 0o777, 0o711);
        drop((pin, file));
        s.remove_detached_dir(root).unwrap();
        assert_eq!(s.stat(ino), Err(Errno::ENOENT));
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        assert!(s.take_changed_dirs().is_empty());
        assert_eq!(s.boot_activity(), before);
        drop(s);
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn adopted_tmpfile_keeps_its_number_and_object() {
        let (s, dir) = temp_store("adopt");
        let tmp = s.create_ephemeral_dir(0o777, 0, 0).unwrap();
        let (ino, mut file) = s.create_tmpfile(0o600, 1, 2, true, None).unwrap();
        file.write_all(b"adopted").unwrap();
        s.set_xattr(ino, b"user.tag", b"keep", false, false)
            .unwrap();
        let fail = s.transaction(|s| {
            s.link(tmp, b"adopt", ino)?;
            Err::<(), _>(Errno::EIO)
        });
        assert_eq!(fail, Err(Errno::EIO));
        assert!(s.is_linkable_tmpfile(ino));
        assert!(!s.is_ephemeral(ino));
        assert_eq!(s.lookup(tmp, b"adopt"), Ok(None));
        s.link(tmp, b"adopt", ino).unwrap();
        assert!(!s.is_linkable_tmpfile(ino));
        assert!(s.is_ephemeral(ino));
        assert_eq!(s.query_row(ino), Err(Errno::ENOENT));
        assert_eq!(s.lookup(tmp, b"adopt"), Ok(Some(ino)));
        assert_eq!(s.stat_open(ino, &file).unwrap().ino, ino);
        assert_eq!(s.get_xattr(ino, b"user.tag").unwrap(), b"keep");
        let peer = Store::open(&dir, &[]).unwrap();
        let (new, _) = peer.create_file(ROOT, b"new", 0o644, 0, 0).unwrap();
        assert_ne!(new, ino);
        let path = dir.join("objects").join(ino.to_string());
        assert_eq!(fs::read(&path).unwrap(), b"adopted");
        s.unlink(tmp, b"adopt").unwrap();
        assert!(!path.exists());
        assert_eq!(s.stat_open(ino, &file).unwrap().size, 7);
        let (second, _) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
        s.link(tmp, b"second", second).unwrap();
        drop(s);
        assert!(!dir.join("objects").join(second.to_string()).exists());
        drop(peer);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.lookup(ROOT, b"new"), Ok(Some(new)));
        assert!(s.open_object(new, false).is_ok());
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ephemeral_objects_are_private_and_recovered() {
        let (s, dir) = temp_store("tmp-crash");
        drop(s);
        let first = Store::open(&dir, &[]).unwrap();
        let second = Store::open(&dir, &[]).unwrap();
        let make = |s: &Store| {
            let root = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
            let (ino, file) = s.create_file(root, b"file", 0o600, 0, 0).unwrap();
            (
                ino,
                file,
                s.ephemeral_dir.borrow().as_ref().unwrap().0.clone(),
            )
        };
        let (a, mut fa, pa) = make(&first);
        let (b, mut fb, pb) = make(&second);
        assert_eq!(a, b);
        assert_ne!(pa, pb);
        fa.write_all(b"a").unwrap();
        fb.write_all(b"b").unwrap();
        drop(first);
        assert!(!pa.exists());
        assert_eq!(fs::read(pb.join(b.to_string())).unwrap(), b"b");
        // Leave this directory behind as after SIGKILL. The next exclusive open
        // must see the shared dirty flag even though the first process exited cleanly.
        second.ephemeral_dir.borrow_mut().take();
        drop(second);
        let s = Store::open(&dir, &[]).unwrap();
        assert!(!pb.exists());
        assert_eq!(&fs::read(dir.join("lock")).unwrap()[76..84], &[0; 8]);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_schema_installs_orphan_index() {
        let (s, dir) = temp_store("orphan-index");
        drop(s);
        Connection::open(dir.join("meta.db"))
            .unwrap()
            .execute_batch("DROP INDEX inodes_zero_nlink; PRAGMA user_version = 0")
            .unwrap();
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(
            s.db()
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
        let plan: String = s
            .db()
            .query_row(
                "EXPLAIN QUERY PLAN SELECT ino, mode FROM inodes WHERE nlink = 0",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("inodes_zero_nlink"), "{plan}");
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sync_covers_unpublished_peer_commit() {
        let (s, dir) = temp_store("sync-unpublished");
        let (ino, _) = s.create_file(ROOT, b"file", 0o600, 0, 0).unwrap();
        s.commit().unwrap();
        s.meta.sync_metadata().unwrap();
        let peer = Store::open(&dir, &[]).unwrap();
        let before = s.boot_activity();
        commit_before_generation_bump(&peer, || peer.set_mode(ino, 0o700).unwrap());
        assert_eq!(s.meta.commits.get(), before.0);
        for data_only in [false, true] {
            assert!(!s.is_metadata_durable(ino, data_only));
        }
        s.meta.sync_metadata().unwrap();
        assert_eq!(s.boot_activity().2, before.2 + 1);
        peer.meta.commits.bump();
        drop((peer, s));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_connections_wait_for_admission_before_migrating() {
        let (s, dir) = temp_store("legacy-admission");
        let detached = s.create_detached_dir(0o700, 0, 0).unwrap();
        let (file, _) = s.create_file(detached, b"old", 0o600, 0, 0).unwrap();
        s.commit().unwrap();
        s.db()
            .execute_batch("DROP INDEX inodes_zero_nlink; PRAGMA user_version = 0")
            .unwrap();
        // A crashed session left its registration and no valid boot token.
        s.meta.commits.join();
        s.lock.set_len(32).unwrap();
        drop(s);
        let stray = dir.join("objects/99999");
        fs::write(&stray, b"lost").unwrap();
        let start = std::sync::Barrier::new(3);
        let recovered = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    let s = Store::connect(&dir, Duration::MAX).unwrap();
                    let version = |s: &Store| {
                        s.db()
                            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                            .unwrap()
                    };
                    let initial = version(&s);
                    start.wait();
                    let s = s
                        .finish_open(&[], |s, step| {
                            if step == CleanupStep::Unlinked(file) {
                                // One flush before removing the stray, then one for orphan cleanup.
                                assert_eq!(s.boot_activity().2, 2);
                                recovered.store(true, Ordering::Release);
                            }
                            Ok(())
                        })
                        .unwrap();
                    assert_eq!(initial, 0);
                    assert_eq!(version(&s), SCHEMA_VERSION);
                    assert!(recovered.load(Ordering::Acquire));
                    assert_eq!(s.query_row(detached), Err(Errno::ENOENT));
                    assert!(!dir.join("objects").join(file.to_string()).exists());
                    assert!(!stray.exists());
                });
            }
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clean_restart_preserves_settled_zero_link_backing() {
        let (s, dir) = temp_store("settled-restart");
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        let (src, _) = s.create_file(ROOT, b"src", 0o600, 0, 0).unwrap();
        let (dst, _) = s.create_file(ROOT, b"dst", 0o600, 0, 0).unwrap();
        s.share(src, dst).unwrap();
        s.make_private(dst, None).unwrap();
        let backing = s.data(dst).unwrap().object;
        assert_ne!(backing, dst);
        assert_eq!(s.attrs(backing).unwrap().nlink, 0);
        assert!(!s.held(dst).unwrap());
        s.commit().unwrap();
        s.reaped();
        s.meta.sync_metadata().unwrap();
        let generation = s.meta.commits.get();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.boot_activity(), (generation, 0, 0, false));
        assert_eq!(s.data(dst).unwrap().object, backing);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rollback_preserves_a_peers_reused_object() {
        use std::sync::mpsc;
        let (s, dir) = temp_store("rollback-peer");
        let (reused, _) = s.create_file(ROOT, b"aborted", 0o600, 0, 0).unwrap();
        let (lost, _) = s.create_file(ROOT, b"lost", 0o600, 0, 0).unwrap();
        // SQLite has already rolled back and released its writer before reporting the error.
        s.exec("ROLLBACK").unwrap();
        s.pending.set(None);
        let (ready, writing) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        thread_local! {
            static RELEASE: Cell<Option<mpsc::Sender<()>>> = const { Cell::new(None) };
        }
        RELEASE.set(Some(release.clone()));
        s.db()
            .busy_handler(Some(|attempt| {
                if let Some(release) = RELEASE.take() {
                    release.send(()).unwrap();
                }
                std::thread::sleep(Duration::from_millis(1));
                attempt < 5000
            }))
            .unwrap();
        std::thread::scope(|scope| {
            let dir = &dir;
            scope.spawn(move || {
                let peer = Store::open(dir, &[]).unwrap();
                peer.snapshot(|p| {
                    let (ino, mut file) = p.create_file(ROOT, b"live", 0o600, 0, 0)?;
                    assert_eq!(ino, reused);
                    file.write_all(b"peer").unwrap();
                    ready.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    assert_eq!(
                        fs::read(dir.join("objects").join(ino.to_string())).unwrap(),
                        b"peer"
                    );
                    assert_ne!(p.meta.commits.fresh().0.load(Ordering::SeqCst), 0);
                    Ok(())
                })
                .unwrap();
            });
            writing.recv_timeout(Duration::from_secs(5)).unwrap();
            s.rollback_pending().unwrap();
            let _ = release.send(());
        });
        assert!(!dir.join("objects").join(lost.to_string()).exists());
        assert_eq!(s.lookup(ROOT, b"live"), Ok(Some(reused)));
        assert_eq!(
            fs::read(dir.join("objects").join(reused.to_string())).unwrap(),
            b"peer"
        );
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ephemeral_times_restore_host_and_inode_on_rollback() {
        let (s, dir) = temp_store("tmpfs-times");
        let root = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
        let (ino, file) = s.create_file(root, b"file", 0o600, 0, 0).unwrap();
        s.set_times_open(ino, &file, Some(FileTime::At(10)), Some(FileTime::At(20)))
            .unwrap();
        let failed = s.transaction(|s| {
            s.set_times(ino, Some(FileTime::At(30)), Some(FileTime::At(40)))?;
            s.set_times_open(ino, &file, None, Some(FileTime::At(50)))?;
            assert_eq!(s.stat(ino)?.mtime_ns, 50);
            Err::<(), _>(Errno::EIO)
        });
        assert_eq!(failed, Err(Errno::EIO));
        let st = s.stat(ino).unwrap();
        assert_eq!((st.atime_ns, st.mtime_ns), (10, 20));
        assert_eq!(open_atime(&file), Ok(10));
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn overwritten_tmpfs_inodes_follow_release_and_unmount() {
        let (s, dir) = temp_store("tmpfs-overwrite");
        let root = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
        let baseline = s.ephemeral.borrow().inodes.len();
        for _ in 0..3 {
            let src = s.symlink(root, b"src", b"target", 0, 0).unwrap();
            let dst = s.symlink(root, b"dst", b"target", 0, 0).unwrap();
            let rename = || s.rename(root, b"src", root, b"dst", false, false);
            assert_eq!(
                s.transaction(|s| {
                    rename()?;
                    s.release(dst)?;
                    Err::<(), _>(Errno::EIO)
                }),
                Err(Errno::EIO)
            );
            assert_eq!(s.lookup(root, b"dst"), Ok(Some(dst)));
            assert!(!s.has_pending_release());
            rename().unwrap();
            s.unlink(root, b"dst").unwrap();
            assert!(s.has_pending_release());
            s.release(dst).unwrap();
            s.release(src).unwrap();
            assert_eq!(s.ephemeral.borrow().inodes.len(), baseline);
        }
        // Removed directories keep their metadata while mounted (for O_PATH / bind-root /
        // overlay refs) and are purged when the tmpfs instance is removed.
        let d1 = s.mkdir(root, b"d1", 0o755, 0, 0).unwrap();
        let d2 = s.mkdir(root, b"d2", 0o755, 0, 0).unwrap();
        s.rename(root, b"d1", root, b"d2", false, false).unwrap();
        assert_eq!(s.attrs(d2).unwrap().nlink, 0);
        s.rmdir(root, b"d2").unwrap();
        assert_eq!(s.attrs(d1).unwrap().nlink, 0);
        s.remove_detached_dir(root).unwrap();
        assert_eq!(s.ephemeral.borrow().inodes.len(), 0);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn autocommit_abort_in_op_preserves_peers_reused_object() {
        let (s, dir) = temp_store("op-autocommit-peer");
        let peer = Store::open_short(&dir).unwrap();
        // Force a savepoint operation to create an object and then simulate SQLite aborting
        // the outer transaction (autocommit == true) before Op::drop runs, while a peer reuses
        // the same inode number for a live file.
        let mut reused = 0;
        let r: Result<(), Errno> = s.persistent_transaction(|s| {
            let (ino, _) = s.create_file(ROOT, b"aborted", 0o600, 0, 0)?;
            reused = ino;
            // Roll back the outer SQLite transaction behind Op's back (modeling SQLITE_FULL).
            s.exec("ROLLBACK")?;
            assert!(s.db().is_autocommit());
            let (peer_ino, mut f) = peer.create_file(ROOT, b"peer-live", 0o600, 0, 0)?;
            assert_eq!(peer_ino, reused);
            f.write_all(b"keep-me").map_err(io_err)?;
            peer.commit()?;
            Err(Errno::ENOSPC)
        });
        assert_eq!(r, Err(Errno::ENOSPC));
        assert_eq!(
            fs::read(dir.join("objects").join(reused.to_string())).unwrap(),
            b"keep-me"
        );
        drop((peer, s));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn connect_defers_user_version_check_until_locked() {
        let (s, dir) = temp_store("deferred-version");
        drop(s);
        let db = Connection::open(dir.join("meta.db")).unwrap();
        db.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        drop(db);
        // Connecting does not read meta.db before finish_open takes the store flock.
        let conn = Store::connect(&dir, COMMIT_DELAY).unwrap();
        assert_eq!(
            conn.finish_open(&[], |_, _| Ok(())).err(),
            Some(Errno::EINVAL)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tmpfs_reclaims_unlinked_and_detached_inodes() {
        let (s, dir) = temp_store("tmpfs-reclaim");
        let baseline = s.ephemeral.borrow().inodes.len();
        for _ in 0..3 {
            let root = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
            let sub = s.mkdir(root, b"sub", 0o700, 0, 0).unwrap();
            let (file, host) = s.create_file(sub, b"regular", 0o600, 0, 0).unwrap();
            let sym = s.symlink(sub, b"sym", b"regular", 0, 0).unwrap();
            let sock = s.mknod(sub, b"sock", mode::S_IFSOCK, 0, 0, 0).unwrap();
            let (tmp, _) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
            s.link(sub, b"tmp", tmp).unwrap();
            for (name, ino) in [
                (b"regular".as_slice(), file),
                (b"sym", sym),
                (b"sock", sock),
                (b"tmp", tmp),
            ] {
                assert_eq!(
                    s.transaction(|s| {
                        s.unlink(sub, name)?;
                        Err::<(), _>(Errno::EIO)
                    }),
                    Err(Errno::EIO)
                );
                assert!(!s.has_pending_release());
                s.unlink(sub, name).unwrap();
                assert_eq!(s.pending_releases(), [ino]);
                assert_eq!(s.attrs(ino).unwrap().nlink, 0);
                if ino == file {
                    assert_eq!(s.stat_open(ino, &host).unwrap().nlink, 0);
                }
                s.release(ino).unwrap();
                assert!(!s.has_pending_release());
                assert!(!s.ephemeral.borrow().inodes.contains_key(&ino));
            }
            assert_eq!(s.ephemeral.borrow().inodes.len(), baseline + 2);
            let fifo = s.mknod(sub, b"fifo", mode::S_IFIFO, 0, 0, 0).unwrap();
            s.unlink(sub, b"fifo").unwrap();
            assert_eq!(s.attrs(fifo).unwrap().nlink, 0);
            assert!(!s.has_pending_release());
            let (a, _) = s.create_file(sub, b"a", 0o644, 0, 0).unwrap();
            s.link(root, b"hard", a).unwrap();
            let (tmp, _) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
            s.link(root, b"adopted", tmp).unwrap();
            s.remove_detached_dir(root).unwrap();
            let tree = s.ephemeral.borrow();
            assert_eq!(tree.inodes.len(), baseline);
            assert!(tree.adopted.is_empty() && tree.roots.is_empty());
            assert!(!s.has_pending_release());
            assert!(!dir.join("objects").join(tmp.to_string()).exists());
            assert_eq!(
                fs::read_dir(&s.ephemeral_dir.borrow().as_ref().unwrap().0)
                    .unwrap()
                    .count(),
                0
            );
        }
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn metadata_durability_tracks_structural_changes_and_atime() {
        let (s, dir) = temp_store("metadata-durable");
        let (ino, mut f) = s.create_file(ROOT, b"file", 0o644, 0, 0).unwrap();
        let (other, _) = s.create_file(ROOT, b"other", 0o644, 0, 0).unwrap();
        let flush = || {
            assert!(!s.is_metadata_durable(ino, true));
            s.commit().unwrap();
            assert!(!s.is_metadata_durable(ino, false));
            s.meta.sync_metadata().unwrap();
            assert!(s.is_metadata_durable(ino, true));
        };
        flush();
        f.write_all(b"host write").unwrap();
        s.object_modified(ino);
        s.set_mode(other, 0o600).unwrap();
        s.commit().unwrap();
        assert!(s.is_metadata_durable(ino, false));
        s.accessed(ino, Some(&f), false).unwrap();
        let failed = s.transaction(|s| {
            s.set_mode(ino, 0o711)?;
            Err::<(), _>(Errno::EIO)
        });
        assert_eq!(failed, Err(Errno::EIO));
        assert!(s.is_metadata_durable(ino, true));
        assert!(!s.is_metadata_durable(ino, false));
        s.commit().unwrap();
        assert!(s.is_metadata_durable(ino, true));
        assert!(!s.is_metadata_durable(ino, false));
        s.rename(ROOT, b"file", ROOT, b"renamed", false, false)
            .unwrap();
        flush();
        s.link(ROOT, b"hard", ino).unwrap();
        flush();
        s.set_mode(ino, 0o640).unwrap();
        flush();
        s.set_owner(ino, Some(10), Some(11), false).unwrap();
        flush();
        s.set_xattr(ino, b"user.tag", b"x", false, false).unwrap();
        flush();
        s.set_flags(ino, inode_flags::NODUMP).unwrap();
        flush();
        s.share(ino, other).unwrap();
        flush();
        s.make_private(ino, None).unwrap();
        flush();
        let peer = Store::open(&dir, &[]).unwrap();
        peer.set_mode(ino, 0o777).unwrap();
        assert!(!s.is_metadata_durable(ino, true));
        drop((peer, s));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_wal_sync_and_descriptor_replacement() {
        let (s, dir) = temp_store("wal-fd");
        s.mkdir(ROOT, b"persist", 0o755, 0, 0).unwrap();
        s.commit().unwrap();
        let meta = s.meta.clone();
        // Close SQLite before replacing its WAL. Meta can outlive the connection.
        drop(s);
        fs::write(&meta.wal, b"one").unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    meta.sync_metadata().unwrap();
                });
            }
        });
        assert_eq!(meta.syncs.load(Ordering::Relaxed), 1);
        let cached_ino = || meta.wal_sync.lock().unwrap().as_ref().map(|w| w.ino);
        let first = cached_ino().unwrap();
        fs::remove_file(&meta.wal).unwrap();
        fs::write(&meta.wal, b"two").unwrap();
        meta.commits.bump();
        meta.sync_metadata().unwrap();
        assert_ne!(cached_ino().unwrap(), first);
        assert_eq!(
            cached_ino().unwrap(),
            fs::metadata(&meta.wal).unwrap().ino()
        );
        fs::remove_file(&meta.wal).unwrap();
        meta.commits.bump();
        meta.sync_metadata().unwrap();
        assert_eq!(cached_ino(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn new_file_caches_the_host_atime_and_pins_without_a_transaction() {
        let (s, dir) = temp_store("new-file-pin");
        let (ino, host) = s.create_file(ROOT, b"file", 0o600, 0, 0).unwrap();
        let atime = open_atime(&host).unwrap();
        s.cached(|c| {
            let (st, data) = c.row(ino).unwrap();
            assert_eq!((st.atime_ns, data.atime), (atime, Some(atime)));
        });
        s.commit().unwrap();
        assert_eq!(s.query_row(ino).unwrap().1.atime, Some(atime));
        let pin = s.mapping_object(ino, false).unwrap().unwrap();
        assert!(!pin.reconcile);
        assert!(s.db().is_autocommit());
        let peer = Store::open(&dir, &[]).unwrap();
        let (other, _) = peer.create_file(ROOT, b"other", 0o600, 0, 0).unwrap();
        assert!(!peer.try_share(ino, other).unwrap());
        assert!(!peer.try_share(other, ino).unwrap());
        drop(pin);
        peer.share(ino, other).unwrap();
        drop(peer);
        assert!(matches!(s.mapping_object(ino, true), Err(Errno::EAGAIN)));
        s.make_private(ino, None).unwrap();
        assert!(s.mapping_object(ino, true).unwrap().unwrap().reconcile);
        assert!(s.writable_maps.borrow().contains(&ino));
        let (anon, _host) = s.create_anonymous(0o600, 0, 0).unwrap();
        assert!(s.mapping_object(anon, false).unwrap().is_none());
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    // Leave the peer between SQLite COMMIT and publication of the new cache generation.
    fn commit_before_generation_bump(peer: &Store, change: impl FnOnce()) {
        peer.exec("BEGIN IMMEDIATE").unwrap();
        change();
        peer.exec("COMMIT").unwrap();
    }

    #[test]
    fn mapping_sees_a_peer_commit_before_the_counter_advances() {
        let (s, dir) = temp_store("pin-after-commit");
        let (src, _) = s.create_file(ROOT, b"src", 0o600, 0, 0).unwrap();
        let (dst, _) = s.create_file(ROOT, b"dst", 0o600, 0, 0).unwrap();
        s.commit().unwrap();
        let peer = Store::open(&dir, &[]).unwrap();
        assert!(!s.held(dst).unwrap());
        commit_before_generation_bump(&peer, || peer.share(src, dst).unwrap());
        assert!(!s.held(dst).unwrap());
        assert!(matches!(s.mapping_object(dst, false), Err(Errno::EAGAIN)));
        peer.meta.commits.bump();
        drop((peer, s));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn birth_time_belongs_to_the_inode() {
        use std::os::unix::fs::FileExt;
        let (s, dir) = temp_store("birth-time");
        let (file, host) = s.create_file(ROOT, b"file", 0o644, 0, 0).unwrap();
        let (other, _) = s.create_file(ROOT, b"other", 0o644, 0, 0).unwrap();
        let directory = s.mkdir(ROOT, b"dir", 0o755, 0, 0).unwrap();
        let symlink = s.symlink(ROOT, b"sym", b"file", 0, 0).unwrap();
        let (tmp, _) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
        let (anon, _) = s.create_anonymous(0o600, 0, 0).unwrap();
        let fifo = s.mknod(ROOT, b"pipe", mode::S_IFIFO, 0, 0, 0).unwrap();
        let detached = s.create_detached_dir(0o700, 0, 0).unwrap();
        for ino in [
            ROOT, file, other, directory, symlink, tmp, anon, fifo, detached,
        ] {
            assert!(s.attrs(ino).unwrap().btime_ns.is_some());
        }
        let birth = s.stat(file).unwrap().btime_ns;
        assert_eq!(birth, Some(s.stat(file).unwrap().atime_ns));
        host.write_at(b"data", 0).unwrap();
        s.set_mode(file, 0o600).unwrap();
        s.set_owner(file, Some(12), Some(34), false).unwrap();
        s.set_times(file, Some(FileTime::At(1)), Some(FileTime::At(2)))
            .unwrap();
        s.truncate(file, 1).unwrap();
        s.share(other, file).unwrap();
        assert_eq!(s.stat(file).unwrap().btime_ns, birth);
        s.make_private(file, None).unwrap();
        s.link(directory, b"alias", file).unwrap();
        s.rename(directory, b"alias", ROOT, b"alias", false, false)
            .unwrap();
        assert_eq!(s.stat(file).unwrap().btime_ns, birth);
        s.commit().unwrap();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(
            s.stat(s.lookup(ROOT, b"alias").unwrap().unwrap())
                .unwrap()
                .btime_ns,
            birth
        );
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn birth_time_migration_leaves_existing_rows_unknown() {
        let (s, dir) = temp_store("birth-migration");
        let (old, _) = s.create_file(ROOT, b"old", 0o600, 0, 0).unwrap();
        s.commit().unwrap();
        drop(s);
        Connection::open(dir.join("meta.db"))
            .unwrap()
            .execute_batch("PRAGMA user_version=0; ALTER TABLE inodes DROP COLUMN btime_ns")
            .unwrap();
        let s = Store::open(&dir, &[]).unwrap();
        for ino in [ROOT, old] {
            assert_eq!(s.stat(ino).unwrap().btime_ns, None);
        }
        let new = s.mkdir(ROOT, b"new", 0o700, 0, 0).unwrap();
        assert!(s.stat(new).unwrap().btime_ns.is_some());
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn inode_flags_migrate_persist_and_suppress_access_time() {
        let (s, dir) = temp_store("flags-migration");
        let (ino, _) = s.create_file(ROOT, b"file", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        drop(s);
        Connection::open(dir.join("meta.db"))
            .unwrap()
            .execute_batch("PRAGMA user_version=0; ALTER TABLE inodes DROP COLUMN flags")
            .unwrap();
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.attrs(ino).unwrap().flags, 0);
        let bits = inode_flags::SUPPORTED;
        s.set_flags(ino, bits).unwrap();
        assert_eq!(s.attrs(ino).unwrap().flags, bits);
        s.commit().unwrap();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        let host = s.open_object(ino, false).unwrap();
        assert_eq!(s.stat_open(ino, &host).unwrap().flags, bits);
        s.set_times(ino, Some(FileTime::At(1)), None).unwrap();
        for relatime in [false, true] {
            s.accessed(ino, Some(&host), relatime).unwrap();
            assert_eq!(s.stat(ino).unwrap().atime_ns, 1);
        }
        s.set_flags(ino, 0).unwrap();
        s.accessed(ino, Some(&host), true).unwrap();
        assert!(s.stat(ino).unwrap().atime_ns > 1);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_atime_survives_host_reads_and_copy_up() {
        let (s, dir) = temp_store("legacy-atime");
        let (a, _) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        let (b, _) = s.create_file(ROOT, b"b", 0o644, 0, 0).unwrap();
        let (c, _) = s.create_file(ROOT, b"c", 0o644, 0, 0).unwrap();
        s.share(b, c).unwrap();
        let old = 1_000_000_000;
        s.set_times(a, Some(FileTime::At(old)), None).unwrap();
        s.commit().unwrap();
        drop(s);
        Connection::open(dir.join("meta.db"))
            .unwrap()
            .execute_batch("PRAGMA user_version=0; ALTER TABLE inodes DROP COLUMN atime_ns")
            .unwrap();

        let s = Store::open(&dir, &[]).unwrap();
        let held_time = s.stat(c).unwrap().atime_ns;
        s.make_private(c, None).unwrap();
        assert_eq!(s.data(c).unwrap().atime, Some(held_time));
        let parent_atime = s.stat(ROOT).unwrap().mtime_ns;
        s.mkdir(ROOT, b"child", 0o755, 0, 0).unwrap();
        assert_eq!(s.stat(ROOT).unwrap().atime_ns, parent_atime);
        let file = s.open_object(a, false).unwrap();
        appine_hal::set_times_fd(file.as_raw_fd(), Some(appine_hal::TIME_NOW), None).unwrap();
        assert_eq!(s.stat_open(a, &file).unwrap().atime_ns, old);
        s.share(a, b).unwrap();
        let alias_time = s.stat(b).unwrap().atime_ns;
        s.accessed(a, Some(&file), false).unwrap();
        let updated = s.stat(a).unwrap().atime_ns;
        assert!(updated > old);
        s.make_private(a, None).unwrap();
        assert_eq!(s.stat(b).unwrap().atime_ns, alias_time);
        s.commit().unwrap();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.stat(a).unwrap().atime_ns, updated);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A store belonging to a running kernel ([`Store::guard_with_bkl`]) may be used only while
    /// holding that kernel's BKL: using it without holding it, or while holding another kernel's,
    /// is treated as a bug, caught without having to hit the race (the statement-cache panic of
    /// round 193).
    #[test]
    fn a_running_kernels_store_needs_its_bkl() {
        use crate::kernel::{Kernel, Shared};
        let (s, dir) = temp_store("bkl");
        let a = Shared::new(Kernel::new(crate::process::Tier::Interpreter));
        let b = Shared::new(Kernel::new(crate::process::Tier::Interpreter));
        let used = |s: &Store| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                s.lookup(ROOT, b"f").unwrap();
                s.readdir(ROOT).unwrap();
            }))
            .is_ok()
        };
        // Before it belongs to a kernel (before boot, or opened separately by the Files app),
        // anyone may use it
        assert!(used(&s));
        s.guard_with_bkl(a.id());
        assert!(!used(&s));
        {
            let _k = b.lock();
            assert!(!used(&s));
        }
        {
            let _k = a.lock();
            assert!(used(&s));
        }
        // No check on drop: the kernel is already gone, so no other thread can use it
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_follows_own_and_other_processes_writes() {
        let (a, dir) = temp_store("cache");
        // A second connection stands in for another Appine process
        let b = Store::open(&dir, &[]).unwrap();
        let names = |s: &Store| -> Vec<Vec<u8>> {
            s.readdir(ROOT)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        // Our own writes: "does not exist", attributes and directory listings in the cache are
        // updated accordingly
        assert_eq!(a.lookup(ROOT, b"f").unwrap(), None);
        assert!(names(&a).is_empty());
        let (f, _) = a.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        assert_eq!(a.lookup(ROOT, b"f").unwrap(), Some(f));
        assert_eq!(names(&a), [b"f".to_vec()]);
        assert_eq!(a.stat(f).unwrap().mode & 0o777, 0o644);
        a.set_mode(f, 0o600).unwrap();
        assert_eq!(a.stat(f).unwrap().mode & 0o777, 0o600);
        a.rename(ROOT, b"f", ROOT, b"g", false, false).unwrap();
        assert_eq!(a.lookup(ROOT, b"f").unwrap(), None);
        assert_eq!(a.lookup(ROOT, b"g").unwrap(), Some(f));
        // Another process's writes: the counter changed, so the whole cache is invalidated
        assert_eq!(b.lookup(ROOT, b"g").unwrap(), Some(f));
        assert_eq!(b.stat(f).unwrap().nlink, 1);
        a.link(ROOT, b"h", f).unwrap();
        a.unlink(ROOT, b"g").unwrap();
        assert_eq!(b.lookup(ROOT, b"g").unwrap(), None);
        assert_eq!(b.lookup(ROOT, b"h").unwrap(), Some(f));
        assert_eq!(names(&b), [b"h".to_vec()]);
        let d = b.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
        assert_eq!(a.lookup(ROOT, b"d").unwrap(), Some(d));
        assert_eq!(a.stat(ROOT).unwrap().nlink, 3);
        // Queries in a read transaction go through the cache too, and writes outside the read
        // transaction become visible afterwards
        a.snapshot(|s| {
            assert_eq!(s.lookup(ROOT, b"h")?, Some(f));
            assert_eq!(s.parent(d)?, ROOT);
            Ok(())
        })
        .unwrap();
        b.rmdir(ROOT, b"d").unwrap();
        a.snapshot(|s| {
            assert_eq!(s.lookup(ROOT, b"d")?, None);
            Ok(())
        })
        .unwrap();
        drop((a, b));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn namespace_round_trip() {
        let (s, dir) = temp_store("ns");
        let bin = s.mkdir(ROOT, b"bin", 0o755, 0, 0).unwrap();
        let (busybox, mut f) = s.create_file(bin, b"busybox", 0o4755, 0, 0).unwrap();
        f.write_all(b"\x7fELF").unwrap();
        let ls = s.symlink(bin, b"ls", b"/bin/busybox", 0, 0).unwrap();
        s.link(bin, b"bb", busybox).unwrap();

        assert_eq!(s.lookup(ROOT, b"bin").unwrap(), Some(bin));
        assert_eq!(s.lookup(bin, b"missing").unwrap(), None);
        assert_eq!(s.parent(bin).unwrap(), ROOT);
        let st = s.stat(busybox).unwrap();
        assert_eq!((st.mode, st.size, st.nlink), (mode::S_IFREG | 0o4755, 4, 2));
        assert!(s.stat(ls).unwrap().is_symlink());
        assert_eq!(s.readlink(ls).unwrap(), b"/bin/busybox");
        assert_eq!(s.stat(ROOT).unwrap().nlink, 3);
        let names: Vec<Vec<u8>> = s
            .readdir(bin)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(
            names,
            vec![b"bb".to_vec(), b"busybox".to_vec(), b"ls".to_vec()]
        );
        assert_eq!(s.mkdir(ROOT, b"bin", 0o755, 0, 0), Err(Errno::EEXIST));

        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.lookup(bin, b"busybox").unwrap(), Some(busybox));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlink_keeps_an_object_shared_by_a_just_committed_peer() {
        let (s, dir) = temp_store("unlink-peer-share");
        let (src, host) = s.create_file(ROOT, b"src", 0o600, 0, 0).unwrap();
        let (dst, _) = s.create_file(ROOT, b"dst", 0o600, 0, 0).unwrap();
        s.commit().unwrap();
        let peer = Store::open(&dir, &[]).unwrap();
        assert!(!s.held(src).unwrap());
        commit_before_generation_bump(&peer, || peer.share(src, dst).unwrap());
        s.unlink(ROOT, b"src").unwrap();
        s.reaped();
        assert!(s.pending_release.borrow().contains(&src));
        assert_eq!(appine_hal::fstat(host.as_raw_fd()).unwrap().st_nlink, 1);
        assert!(s.open_object(dst, false).is_ok());
        peer.meta.commits.bump();
        drop((peer, s));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn checked_removal_sees_replacement_before_peer_publishes_generation() {
        let (s, dir) = temp_store("unlink-peer-rename");
        let (old, _) = s.create_file(ROOT, b"name", 0o600, 0, 0).unwrap();
        let (new, _) = s.create_file(ROOT, b"new", 0o600, 0, 0).unwrap();
        s.commit().unwrap();
        let peer = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.lookup(ROOT, b"name").unwrap(), Some(old));
        commit_before_generation_bump(&peer, || {
            peer.rename(ROOT, b"new", ROOT, b"name", false, false)
                .unwrap();
        });
        s.remove_checked(ROOT, b"name", false, |victim| {
            assert_eq!(victim?, Some(new));
            Ok(())
        })
        .unwrap();
        assert_eq!(s.query_row(new).unwrap().0.nlink, 0);
        assert_eq!(s.query_row(old).unwrap().0.nlink, 0);
        peer.meta.commits.bump();
        drop((peer, s));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unlink_rmdir_and_rename() {
        let (s, dir) = temp_store("rename");
        let a = s.mkdir(ROOT, b"a", 0o755, 0, 0).unwrap();
        let b = s.mkdir(a, b"b", 0o755, 0, 0).unwrap();
        let (f, mut file) = s.create_file(a, b"f", 0o644, 0, 0).unwrap();
        file.write_all(b"data").unwrap();
        s.link(ROOT, b"g", f).unwrap();

        // A directory cannot be moved into its own subdirectory; a non-directory cannot replace a
        // directory
        assert_eq!(
            s.rename(ROOT, b"a", b, b"x", false, false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            s.rename(ROOT, b"g", a, b"b", false, false),
            Err(Errno::EISDIR)
        );
        assert_eq!(
            s.rename(ROOT, b"g", a, b"f", true, false),
            Err(Errno::EEXIST)
        );
        // rename between two names of the same inode does nothing
        s.rename(ROOT, b"g", a, b"f", false, false).unwrap();
        assert_eq!(s.stat(f).unwrap().nlink, 2);

        // A directory gets a new parent: .. and the link counts on both sides must be updated
        s.rename(a, b"b", ROOT, b"b", false, false).unwrap();
        assert_eq!(s.parent(b).unwrap(), ROOT);
        assert_eq!(
            (s.stat(a).unwrap().nlink, s.stat(ROOT).unwrap().nlink),
            (2, 4)
        );
        s.rename(ROOT, b"b", a, b"f", false, true).unwrap();
        assert_eq!(s.lookup(a, b"f").unwrap(), Some(b));
        assert_eq!(s.lookup(ROOT, b"b").unwrap(), Some(f));

        // Removing the last link: the open file can still be read and fstat-ed; it is really
        // cleaned up only after the store is reopened
        assert_eq!(s.rmdir(ROOT, b"a"), Err(Errno::ENOTEMPTY));
        s.unlink(ROOT, b"g").unwrap();
        s.unlink(ROOT, b"b").unwrap();
        assert_eq!(s.lookup(ROOT, b"b").unwrap(), None);
        assert_eq!(s.stat_open(f, &file).unwrap().size, 4);
        s.rmdir(a, b"f").unwrap();
        s.rmdir(ROOT, b"a").unwrap();
        assert_eq!(s.stat(ROOT).unwrap().nlink, 2);
        assert_eq!(s.unlink(ROOT, b"a"), Err(Errno::ENOENT));
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.stat(f), Err(Errno::ENOENT));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_and_change_times_follow_modifications() {
        let (s, dir) = temp_store("times");
        let times = |ino: Ino| {
            let st = s.stat(ino).unwrap();
            (st.mtime_ns, st.ctime_ns)
        };
        // Change things with a short pause in between: the host's file times use a coarse clock
        let tick = || std::thread::sleep(Duration::from_millis(20));
        let newer = |ino: Ino, (m, c): (i64, i64), op: &mut dyn FnMut()| {
            tick();
            op();
            let (m2, c2) = times(ino);
            (m2 > m, c2 > c)
        };
        let a = s.mkdir(ROOT, b"a", 0o755, 0, 0).unwrap();
        let b = s.mkdir(ROOT, b"b", 0o755, 0, 0).unwrap();
        // Creating, renaming and deleting in a directory all change its mtime and ctime; a rename
        // changes the directories on both sides
        let mut created = None;
        let op = &mut || created = Some(s.create_file(a, b"f", 0o644, 0, 0).unwrap());
        assert_eq!(newer(a, times(a), op), (true, true));
        let (f, mut file) = created.unwrap();
        let tb = times(b);
        let op = &mut || s.rename(a, b"f", b, b"g", false, false).unwrap();
        assert_eq!(newer(a, times(a), op), (true, true));
        assert!(times(b).0 > tb.0 && times(b).1 > tb.1);
        let op = &mut || s.link(b, b"h", f).unwrap();
        assert_eq!(newer(b, times(b), op), (true, true));
        let op = &mut || s.unlink(b, b"h").unwrap();
        assert_eq!(newer(b, times(b), op), (true, true));
        let op = &mut || s.rmdir(ROOT, b"a").unwrap();
        assert_eq!(newer(ROOT, times(ROOT), op), (true, true));
        // Regular file: write and truncate change the object, and the ctime follows; chmod changes
        // only the ctime
        let op = &mut || {
            file.write_all(b"data").unwrap();
            s.object_modified(f);
        };
        assert_eq!(newer(f, times(f), op), (true, true));
        let op = &mut || s.truncate(f, 1).unwrap();
        assert_eq!(newer(f, times(f), op), (true, true));
        let op = &mut || s.set_mode(f, 0o600).unwrap();
        assert_eq!(newer(f, times(f), op), (false, true));
        let op = &mut || s.rename(b, b"g", b, b"g2", false, false).unwrap();
        assert_eq!(newer(f, times(f), op), (false, true));
        let op = &mut || s.link(b, b"h", f).unwrap();
        assert_eq!(newer(f, times(f), op), (false, true));
        // utimensat sets an earlier time, and the ctime is now; for a directory, giving only the
        // access time also changes the ctime
        let before = times(f);
        tick();
        s.set_times(f, Some(FileTime::At(1)), Some(FileTime::At(2_000_000_000)))
            .unwrap();
        assert_eq!(times(f).0, 2_000_000_000);
        assert!(times(f).1 > before.1);
        let before = times(b);
        tick();
        s.set_times(b, None, Some(FileTime::At(3_000_000_000)))
            .unwrap();
        assert_eq!(times(b).0, 3_000_000_000);
        assert!(times(b).1 > before.1);
        let op = &mut || s.set_times(b, Some(FileTime::Now), None).unwrap();
        assert_eq!(newer(b, times(b), op), (false, true));
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_directories_take_no_new_entries() {
        let (s, dir) = temp_store("deaddir");
        let d = s.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
        let (f, _) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        s.rmdir(ROOT, b"d").unwrap();
        // After deletion it may still be a cwd: creating, linking and renaming into it are all
        // ENOENT
        assert_eq!(
            s.create_file(d, b"x", 0o644, 0, 0).err(),
            Some(Errno::ENOENT)
        );
        assert_eq!(s.mkdir(d, b"x", 0o755, 0, 0), Err(Errno::ENOENT));
        assert_eq!(s.symlink(d, b"x", b"f", 0, 0), Err(Errno::ENOENT));
        assert_eq!(s.link(d, b"x", f), Err(Errno::ENOENT));
        assert_eq!(
            s.rename(ROOT, b"f", d, b"x", false, false),
            Err(Errno::ENOENT)
        );
        assert_eq!(s.lookup(ROOT, b"f").unwrap(), Some(f));
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_and_chown_remove_privileges() {
        let (s, dir) = temp_store("privs");
        let caps = [0x0200_0001u32, 1 << 13, 0, 0, 0];
        let caps: Vec<u8> = caps.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (f, _) = s.create_file(ROOT, b"ping", 0o6755, 0, 0).unwrap();
        assert!(!s.has_file_caps(f).unwrap());
        s.set_xattr(f, XATTR_NAME_CAPS, &caps, false, false)
            .unwrap();
        // What another process sets is visible too: the cache is invalidated with the commit count
        s.commit().unwrap();
        let other = Store::open(&dir, &[]).unwrap();
        assert!(other.has_file_caps(f).unwrap());
        let (writer, _) = other.open_provider_object(f, false, false).unwrap();
        assert!(!s.has_file_caps(f).unwrap());
        assert_eq!(s.attrs(f).unwrap().mode & 0o6000, 0o6000);
        drop(writer);
        s.set_xattr(f, XATTR_NAME_CAPS, &caps, false, false)
            .unwrap();
        // A write with CAP_FSETID: only the file capabilities are removed
        other.remove_privs(f, true, true).unwrap();
        other.commit().unwrap();
        assert!(!s.has_file_caps(f).unwrap());
        assert_eq!(s.attrs(f).unwrap().mode & 0o7777, 0o6755);
        // Without CAP_FSETID: setuid and (when group-executable) setgid are removed
        s.remove_privs(f, false, true).unwrap();
        assert_eq!(s.attrs(f).unwrap().mode & 0o7777, 0o755);
        // Without group exec: setgid stays for a writer in the file's group, and is cleared
        // otherwise (Linux 6.2+'s setattr_should_drop_sgid)
        let (g, _) = s.create_file(ROOT, b"lock", 0o2644, 0, 0).unwrap();
        s.remove_privs(g, false, true).unwrap();
        assert_eq!(s.attrs(g).unwrap().mode & 0o7777, 0o2644);
        s.remove_privs(g, false, false).unwrap();
        assert_eq!(s.attrs(g).unwrap().mode & 0o7777, 0o644);
        // chown also removes file capabilities
        s.set_xattr(f, XATTR_NAME_CAPS, &caps, false, false)
            .unwrap();
        assert!(s.has_file_caps(f).unwrap());
        s.set_owner(f, None, Some(0), true).unwrap();
        assert!(!s.has_file_caps(f).unwrap());
        assert_eq!(s.get_xattr(f, XATTR_NAME_CAPS), Err(Errno::ENODATA));
        drop((other, s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xattrs_and_anonymous_files() {
        let (s, dir) = temp_store("xattr");
        let (f, _) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        assert_eq!(s.get_xattr(f, b"user.a"), Err(Errno::ENODATA));
        s.set_xattr(f, b"user.b", b"2", false, false).unwrap();
        s.set_xattr(f, b"user.a", b"1", true, false).unwrap();
        assert_eq!(
            s.set_xattr(f, b"user.a", b"x", true, false),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            s.set_xattr(f, b"user.c", b"x", false, true),
            Err(Errno::ENODATA)
        );
        s.set_xattr(f, b"user.a", b"one", false, true).unwrap();
        assert_eq!(s.get_xattr(f, b"user.a").unwrap(), b"one");
        assert_eq!(
            s.list_xattr(f).unwrap(),
            vec![b"user.a".to_vec(), b"user.b".to_vec()]
        );
        s.remove_xattr(f, b"user.b").unwrap();
        assert_eq!(s.remove_xattr(f, b"user.b"), Err(Errno::ENODATA));

        let (anon, mut file) = s.create_anonymous(0o777, 1000, 1001).unwrap();
        file.write_all(b"data").unwrap();
        let st = s.stat_open(anon, &file).unwrap();
        assert_eq!((st.nlink, st.size, st.uid, st.gid), (0, 4, 1000, 1001));
        // An inode without names gets none again (its object is gone)
        assert_eq!(s.link(ROOT, b"anon", anon), Err(Errno::ENOENT));
        s.set_xattr(anon, b"user.x", b"1", false, false).unwrap();
        // The timer thread commits when it is due; without the commit, opening the store below
        // would wait until the timeout
        s.commit().unwrap();
        // No cleanup while another process is still using the store: it may still have this inode
        // open
        let other = Store::open(&dir, &[]).unwrap();
        assert!(other.stat_row(anon).is_ok());
        drop(other);
        // Opening the store exclusively cleans up the nameless inode and its extended attributes
        drop((file, s));
        let s = Store::open(&dir, &[]).unwrap();
        assert!(s.stat_row(anon).is_err());
        assert_eq!(s.list_xattr(anon).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(s.get_xattr(f, b"user.a").unwrap(), b"one");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_memfd_uses_ephemeral_inode_and_reclaims_without_disk_or_sweep_churn() {
        let (s, dir) = temp_store("create_memfd");
        let objects_before = fs::read_dir(dir.join("objects")).unwrap().count();
        let (ino, mut file) = s.create_memfd(0o777, 1000, 1001).unwrap();
        assert!(s.is_ephemeral(ino));
        assert!(is_ephemeral_ino(ino));
        assert_eq!(
            fs::read_dir(dir.join("objects")).unwrap().count(),
            objects_before,
            "create_memfd must not create host files or tmp-* dirs under objects/"
        );

        file.write_all(b"ipc-frame").unwrap();
        let st = s.stat_open(ino, &file).unwrap();
        assert_eq!((st.nlink, st.size, st.uid, st.gid), (0, 9, 1000, 1001));
        assert!(s.mapping_object(ino, true).unwrap().is_none());
        assert_eq!(s.link(ROOT, b"memfd", ino), Err(Errno::EXDEV));
        s.set_xattr(ino, b"user.k", b"v", false, false).unwrap();
        assert_eq!(s.get_xattr(ino, b"user.k").unwrap(), b"v");

        // Deferring a closed-while-mapped memfd must not arm sweep_bits on every syscall.
        s.defer_ephemeral_release(ino);
        assert!(!s.has_sweep_work());
        assert!(!s.has_pending_release());
        assert_eq!(s.mapped_ephemeral_releases(), vec![ino]);

        // Releasing reclaims both the ephemeral inode and its deferred entry.
        s.release(ino).unwrap();
        assert_eq!(s.attrs(ino), Err(Errno::ENOENT));
        assert!(s.mapped_ephemeral_releases().is_empty());
        drop((file, s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn volatile_directories_are_emptied_on_first_open() {
        let (s, dir) = temp_store("volatile");
        let dev = s.mkdir(ROOT, b"dev", 0o755, 0, 0).unwrap();
        let shm = s.mkdir(dev, b"shm", 0o1777, 0, 0).unwrap();
        s.create_file(shm, b"seg", 0o600, 0, 0).unwrap();
        let run = s.mkdir(ROOT, b"run", 0o755, 0, 0).unwrap();
        let sub = s.mkdir(run, b"sub", 0o755, 0, 0).unwrap();
        s.create_file(sub, b"pid", 0o644, 0, 0).unwrap();
        s.symlink(ROOT, b"tmp", b"run", 0, 0).unwrap();
        let volatile: &[&[u8]] = &[b"dev/shm", b"run", b"tmp", b"missing/dir"];
        s.commit().unwrap();
        // Another process is still using the store: not a boot, so nothing is deleted
        let other = Store::open(&dir, volatile).unwrap();
        assert!(other.lookup(shm, b"seg").unwrap().is_some());
        drop((other, s));
        let s = Store::open(&dir, volatile).unwrap();
        assert!(s.readdir(shm).unwrap().is_empty());
        assert!(s.readdir(run).unwrap().is_empty());
        assert_eq!(s.stat(shm).unwrap().mode & 0o7777, 0o1777);
        assert!(s.lookup(ROOT, b"tmp").unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detached_directories_are_removed() {
        let (s, dir) = temp_store("detached");
        // Not under the root directory: its parent is itself and it is invisible from the root
        // directory; files and directories are created in it as usual
        let a = s.create_detached_dir(0o1777, 0, 0).unwrap();
        assert_eq!(s.parent(a).unwrap(), a);
        assert_eq!(s.stat(a).unwrap().mode, mode::S_IFDIR | 0o1777);
        assert!(s.readdir(ROOT).unwrap().is_empty());
        let sub = s.mkdir(a, b"sub", 0o755, 0, 0).unwrap();
        let (f, _) = s.create_file(sub, b"f", 0o644, 0, 0).unwrap();
        // Moved under another subdirectory: the ancestor check stops at it
        let other = s.mkdir(a, b"other", 0o755, 0, 0).unwrap();
        s.rename(a, b"sub", other, b"sub", false, false).unwrap();
        assert_eq!(
            s.rename(other, b"sub", sub, b"x", false, false),
            Err(Errno::EINVAL)
        );
        // Unmounted: deleted along with everything in it
        s.remove_detached_dir(a).unwrap();
        assert_eq!(s.stat(f).unwrap().nlink, 0);
        assert_eq!(s.stat(a).unwrap().nlink, 0);
        // The next boot deletes what was left last time
        let b = s.create_detached_dir(0o755, 0, 0).unwrap();
        let (g, _) = s.create_file(b, b"g", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.stat(b), Err(Errno::ENOENT));
        assert_eq!(s.stat(g), Err(Errno::ENOENT));
        assert_eq!(s.stat(f), Err(Errno::ENOENT));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_connections_wait_for_each_other() {
        // Several Appine processes using one store at once: writes wait for others' transactions
        // to end and do not fail
        let (s, dir) = temp_store("concurrent");
        let dirs: Vec<Ino> = (0..4)
            .map(|i| {
                s.mkdir(ROOT, format!("d{i}").as_bytes(), 0o755, 0, 0)
                    .unwrap()
            })
            .collect();
        drop(s);
        let workers: Vec<_> = dirs
            .into_iter()
            .map(|d| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    let s = Store::open(&dir, &[]).unwrap();
                    for i in 0..100 {
                        let name = format!("f{i}");
                        s.create_file(d, name.as_bytes(), 0o644, 0, 0).unwrap();
                        s.rename(d, name.as_bytes(), d, b"g", false, false).unwrap();
                        s.unlink(d, b"g").unwrap();
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deferred_commits() {
        let (s, dir) = temp_store("defer");
        let (f, _) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        // Other connections (reading the database directly) do not see it before the commit
        let raw = Connection::open(dir.join("meta.db")).unwrap();
        let count = |name: &[u8]| -> i64 {
            raw.query_row(
                "SELECT count(*) FROM dentries WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(count(b"f"), 0);
        // A failed operation rolls back only itself: creating a symlink under a regular file
        // finds out that the parent is not a directory only after inserting the inode
        assert_eq!(s.symlink(f, b"x", b"t", 0, 0), Err(Errno::ENOTDIR));
        let max: Ino = s
            .db()
            .query_row("SELECT max(ino) FROM inodes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(max, f);
        assert_eq!(s.lookup(ROOT, b"f").unwrap(), Some(f));
        s.commit().unwrap();
        assert_eq!(count(b"f"), 1);
        // After the last link is removed, the object is deleted only at commit
        let object = dir.join("objects").join(f.to_string());
        s.unlink(ROOT, b"f").unwrap();
        assert!(object.exists());
        s.commit().unwrap();
        s.reaped();
        assert!(!object.exists());
        assert_eq!(count(b"f"), 0);
        drop((raw, s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inode_numbers_reused_after_boot_keep_their_objects() {
        let (s, dir) = temp_store("reuse");
        // Deleted last time, still in a volatile directory, and left in a tmpfs tree that was
        // never unmounted: all three kinds are deleted by the next boot
        let tmpfs = s.create_detached_dir(0o1777, 0, 0).unwrap();
        let run = s.mkdir(ROOT, b"run", 0o755, 0, 0).unwrap();
        let mut inos = Vec::new();
        for i in 0..30 {
            let name = format!("f{i}");
            let (ino, _) = s.create_file(ROOT, name.as_bytes(), 0o644, 0, 0).unwrap();
            s.unlink(ROOT, name.as_bytes()).unwrap();
            inos.push(ino);
            let (ino, _) = s.create_file(run, name.as_bytes(), 0o644, 0, 0).unwrap();
            inos.push(ino);
            let (ino, _) = s.create_file(tmpfs, name.as_bytes(), 0o644, 0, 0).unwrap();
            inos.push(ino);
        }
        s.commit().unwrap();
        drop(s);
        // Boot cleanup deletes these inode rows, and the numbers are allocated to newly created
        // files again. Cleanup deletes the objects itself instead of handing them to the
        // background thread: if that deleted them a bit later, it would delete the new files'
        let s = Store::open(&dir, &[b"run"]).unwrap();
        assert_eq!(s.meta.reaper.state.lock().unwrap().handed, 0);
        for i in 0..inos.len() {
            let (g, _) = s
                .create_file(ROOT, format!("g{i}").as_bytes(), 0o644, 0, 0)
                .unwrap();
            s.open_object(g, true).unwrap().write_all(b"data").unwrap();
        }
        s.commit().unwrap();
        s.reaped();
        for i in 0..inos.len() {
            let ino = s.lookup(ROOT, format!("g{i}").as_bytes()).unwrap().unwrap();
            assert!(inos.contains(&ino));
            let object = dir.join("objects").join(ino.to_string());
            assert_eq!(fs::read(object).unwrap(), b"data");
        }
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overdue_boot_cleanup_keeps_reused_and_shared_objects() {
        let (s, dir) = temp_store("overdue-boot");
        let detached = s.create_detached_dir(0o755, 0, 0).unwrap();
        let run = s.mkdir(ROOT, b"run", 0o755, 0, 0).unwrap();
        let (keep, _) = s.create_file(ROOT, b"keep", 0o644, 0, 0).unwrap();
        let (source, mut file) = s.create_file(detached, b"source", 0o644, 0, 0).unwrap();
        file.write_all(b"shared").unwrap();
        drop(file);
        s.share(source, keep).unwrap();
        let (a, _) = s.create_file(run, b"a", 0o644, 0, 0).unwrap();
        let (b, _) = s.create_file(detached, b"b", 0o644, 0, 0).unwrap();
        drop(s);

        // Every top-level operation is overdue as soon as it finishes.
        let s = Store::open_with_delay(&dir, &[b"run"], Duration::ZERO).unwrap();
        assert!(s.reaper.borrow().is_none());
        assert_eq!(s.meta.reaper.state.lock().unwrap().handed, 0);
        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
        for (expected, name) in [(a, b"a"), (b, b"b")] {
            let (ino, mut file) = s.create_file(ROOT, name, 0o644, 0, 0).unwrap();
            assert_eq!(ino, expected);
            file.write_all(name).unwrap();
        }
        s.reaped();
        for (ino, data) in [(a, &b"a"[..]), (b, b"b"), (source, b"shared")] {
            assert_eq!(fs::read(s.objects.join(ino.to_string())).unwrap(), data);
        }
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    struct BootCleanup {
        dir: PathBuf,
        run: Ino,
        objects: Vec<Ino>,
    }

    impl BootCleanup {
        fn new(name: &str) -> Self {
            let (s, dir) = temp_store(name);
            drop(s);
            // Establish the boot token before leaving work for the next exclusive open.
            let s = Store::open(&dir, &[]).unwrap();
            let run = s.mkdir(ROOT, b"run", 0o755, 0, 0).unwrap();
            let file = |parent, name: &[u8]| {
                let (ino, mut f) = s.create_file(parent, name, 0o600, 0, 0).unwrap();
                f.write_all(name).unwrap();
                ino
            };
            file(ROOT, b"live");
            let keep = file(ROOT, b"keep");
            // Keep even the displaced objects of the two destinations on disk, as can happen
            // when the previous run's reaper could not sync the WAL.
            s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
            let mut objects = Vec::new();
            for name in [&b"held"[..], b"settled"] {
                let original = file(ROOT, name);
                let (dst, _) = s.create_file(run, name, 0o600, 0, 0).unwrap();
                s.share(original, dst).unwrap();
                s.share(keep, original).unwrap();
                if name == b"settled" {
                    s.make_private(dst, None).unwrap();
                }
                let data = s.data(dst).unwrap();
                assert_eq!(data.object, original);
                assert_eq!(data.held.is_none(), name == b"settled");
                objects.extend([original, dst]);
            }
            objects.push(file(run, b"plain"));
            let detached = s.create_detached_dir(0o700, 0, 0).unwrap();
            objects.push(file(detached, b"detached"));
            let (orphan, _) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
            objects.push(orphan);
            drop(s);
            Self { dir, run, objects }
        }

        fn pin_wal(&self) -> Connection {
            let db = Connection::open(self.dir.join("meta.db")).unwrap();
            db.execute_batch("BEGIN; SELECT ino FROM inodes").unwrap();
            db
        }

        fn object(&self, ino: Ino) -> PathBuf {
            self.dir.join("objects").join(ino.to_string())
        }

        fn assert_objects(&self, present: bool) {
            for &ino in &self.objects {
                assert_eq!(self.object(ino).exists(), present, "object {ino}");
            }
        }

        fn assert_recovered(&self) {
            self.assert_objects(false);
            assert_eq!(
                &fs::read(self.dir.join("lock")).unwrap()[32..68],
                Store::boot_token().unwrap()
            );
        }

        fn assert_contents(&self, s: &Store, parent: Ino, name: &[u8], expected: &[u8]) {
            use std::io::Read;
            let ino = s.lookup(parent, name).unwrap().unwrap();
            let mut bytes = Vec::new();
            s.open_object(ino, false)
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            assert_eq!(bytes, expected);
        }

        fn assert_interrupted(&self) {
            let lock = File::options()
                .read(true)
                .write(true)
                .open(self.dir.join("lock"))
                .unwrap();
            assert_eq!(lock.metadata().unwrap().len(), 32);
            assert_eq!(Commits::open(&lock).unwrap().users_state(), 0);
        }

        fn assert_committed(&self) {
            // A separate SQLite connection must see the cleanup before any host unlink.
            let db = Connection::open(self.dir.join("meta.db")).unwrap();
            let leftovers: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM dentries WHERE parent = ?1
                               UNION ALL SELECT 1 FROM detached_roots
                               UNION ALL SELECT 1 FROM inodes WHERE nlink = 0)",
                    [self.run],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!leftovers);
        }

        fn reopen(&self) -> Store {
            let s = Store::open(&self.dir, &[]).unwrap();
            self.assert_contents(&s, ROOT, b"live", b"live");
            for name in [&b"keep"[..], b"held", b"settled"] {
                self.assert_contents(&s, ROOT, name, b"keep");
            }
            s
        }

        fn check_rollback(&self) {
            let s = self.reopen();
            for name in [&b"held"[..], b"settled", b"plain"] {
                self.assert_contents(&s, self.run, name, name);
            }
        }

        fn check_reconciliation(&self) {
            self.assert_committed();
            let s = self.reopen();
            // Reconciliation already synced the committed cleanup before unlink.
            assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
            self.assert_recovered();
        }
    }

    impl Drop for BootCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn boot_cleanup_rollback_preserves_objects() {
        let f = BootCleanup::new("boot-rollback");
        let s = Store::connect(&f.dir, Duration::ZERO).unwrap();
        let result = s.finish_open(&[b"run"], |_, step| {
            assert_eq!(step, CleanupStep::BeforeCommit);
            Err(Errno::EIO)
        });
        assert_eq!(result.err(), Some(Errno::EIO));
        f.assert_objects(true);
        f.assert_interrupted();
        f.check_rollback();
    }

    #[test]
    fn boot_cleanup_commit_failure_preserves_objects() {
        // Exercise both the commit at savepoint release and the explicit cleanup commit.
        for delay in [Duration::ZERO, Duration::from_secs(3600)] {
            let f = BootCleanup::new("boot-commit-error");
            let s = Store::connect(&f.dir, delay).unwrap();
            s.db()
                .execute_batch(
                    "PRAGMA foreign_keys = ON;
                    CREATE TEMP TABLE parent (id INTEGER PRIMARY KEY);
                    CREATE TEMP TABLE child (id REFERENCES parent DEFERRABLE INITIALLY DEFERRED)",
                )
                .unwrap();
            let result = s.finish_open(&[b"run"], |s, step| {
                assert_eq!(step, CleanupStep::BeforeCommit);
                s.exec("INSERT INTO child VALUES (1)").unwrap();
                Ok(())
            });
            assert_eq!(result.err(), Some(Errno::EIO));
            f.assert_interrupted();
            f.assert_objects(true);
            f.check_rollback();
        }
    }

    #[test]
    fn boot_cleanup_failed_sync_recovers_with_or_without_the_wal_commit() {
        for lose_commit in [false, true] {
            let f = BootCleanup::new("boot-sync-error");
            let s = Store::connect(&f.dir, Duration::ZERO).unwrap();
            // Keep SQLite's WAL open across the failed open. Save all three metadata files
            // before the cleanup so we can also model losing just the new WAL frames.
            let db = f.pin_wal();
            let snapshot = ["meta.db", "meta.db-wal", "meta.db-shm"].map(|name| {
                let path = f.dir.join(name);
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            });
            let meta = s.meta.clone();
            let result = s.finish_open(&[b"run"], |s, step| {
                if step == CleanupStep::BeforeSync {
                    f.assert_committed();
                    s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
                }
                Ok(())
            });
            assert_eq!(result.err(), Some(Errno::EIO));
            assert_eq!(meta.sync_failures.load(Ordering::Relaxed), 1);
            let lock = File::open(f.dir.join("lock")).unwrap();
            appine_hal::flock(lock.as_raw_fd(), true, false).unwrap();
            drop(lock);
            drop(meta);
            f.assert_interrupted();
            f.assert_objects(true);
            if lose_commit {
                drop(db);
                for (path, bytes) in snapshot {
                    fs::write(path, bytes).unwrap();
                }
                f.check_rollback();
            } else {
                f.check_reconciliation();
                drop(db);
            }
        }
    }

    #[test]
    fn boot_cleanup_interrupted_unlinks_resume_on_the_same_boot() {
        let f = BootCleanup::new("boot-interrupted");
        let s = Store::connect(&f.dir, Duration::ZERO).unwrap();
        let mut removed = None;
        let result = s.finish_open(&[b"run"], |s, step| {
            if let CleanupStep::Unlinked(ino) = step {
                assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
                removed = Some(ino);
                return Err(Errno::EIO);
            }
            Ok(())
        });
        assert_eq!(result.err(), Some(Errno::EIO));
        let removed = removed.unwrap();
        assert!(f.objects.contains(&removed));
        for &ino in &f.objects {
            assert_eq!(f.object(ino).exists(), ino != removed);
        }
        f.assert_interrupted();
        f.check_reconciliation();
    }

    #[test]
    fn boot_cleanup_syncs_before_unlink_and_restores_the_boot_token() {
        let f = BootCleanup::new("boot-durable");
        let s = Store::connect(&f.dir, Duration::ZERO).unwrap();
        let other_lock = File::open(f.dir.join("lock")).unwrap();
        let mut unlinked = HashSet::new();
        let s = s
            .finish_open(&[b"run"], |s, step| {
                match step {
                    CleanupStep::WaitingForShared => panic!("expected an exclusive opener"),
                    CleanupStep::BeforeCommit => {
                        assert!(s.doomed.borrow().is_empty());
                        assert!(s.has_pending_release());
                        assert_eq!(s.lock.metadata().unwrap().len(), 32);
                    }
                    CleanupStep::BeforeSync => {
                        f.assert_committed();
                        f.assert_objects(true);
                        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 0);
                    }
                    CleanupStep::Unlinked(ino) => {
                        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
                        assert_eq!(
                            appine_hal::flock(other_lock.as_raw_fd(), false, false),
                            Err(libc::EWOULDBLOCK)
                        );
                        assert!(unlinked.insert(ino));
                    }
                }
                Ok(())
            })
            .unwrap();
        appine_hal::flock(other_lock.as_raw_fd(), false, false).unwrap();
        drop(other_lock);
        assert_eq!(unlinked, f.objects.iter().copied().collect());
        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
        assert_eq!(s.meta.reaper.state.lock().unwrap().handed, 0);
        assert!(!s.has_pending_release());
        f.assert_recovered();

        let (ino, mut new) = s.create_file(ROOT, b"reused", 0o600, 0, 0).unwrap();
        assert!(f.objects.contains(&ino));
        new.write_all(b"new").unwrap();
        drop((s, new));
        // A matching token skips the directory scan even though the opener syncs metadata.
        let stray = f.object(99999);
        fs::write(&stray, []).unwrap();
        let s = f.reopen();
        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
        assert!(stray.exists());
        f.assert_contents(&s, ROOT, b"reused", b"new");
        drop(s);
    }

    fn assert_open_sync_fails(dir: &Path, volatile: &[&[u8]]) {
        let s = Store::connect(dir, Duration::ZERO).unwrap();
        let result = s.finish_open(volatile, |s, step| {
            if step == CleanupStep::BeforeSync {
                s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
            }
            Ok(())
        });
        assert_eq!(result.err(), Some(Errno::EIO));
    }

    #[test]
    fn idle_open_syncs_prior_share_before_an_in_place_write() {
        let (s, dir) = temp_store("idle-share");
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        let (a, mut fa) = s.create_file(ROOT, b"a", 0o600, 0, 0).unwrap();
        let (b, _) = s.create_file(ROOT, b"b", 0o600, 0, 0).unwrap();
        let (c, mut fc) = s.create_file(ROOT, b"c", 0o600, 0, 0).unwrap();
        fa.write_all(b"a").unwrap();
        fc.write_all(b"c").unwrap();
        s.share(a, b).unwrap();
        s.commit().unwrap();
        s.meta.sync_metadata().unwrap();
        s.reaped();

        // Pin the earlier SQLite snapshot so closing the store cannot checkpoint the new share.
        let reader = Connection::open(dir.join("meta.db")).unwrap();
        reader
            .execute_batch("BEGIN; SELECT ino FROM shared")
            .unwrap();
        s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
        s.share(c, b).unwrap();
        s.commit().unwrap();
        drop(s);
        assert!(dir.join("meta.db-wal").metadata().unwrap().len() > 0);

        assert_open_sync_fails(&dir, &[]);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
        assert!(s.unshare(a, None).unwrap().is_none());
        s.open_object(a, true)
            .unwrap()
            .write_all_at(b"A", 0)
            .unwrap();
        let mut byte = [0];
        s.open_object(b, false)
            .unwrap()
            .read_exact_at(&mut byte, 0)
            .unwrap();
        assert_eq!(&byte, b"c");
        drop((s, reader));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_openers_recover_before_reusing_an_inode() {
        let f = BootCleanup::new("boot-race");
        let reader = f.pin_wal();
        assert_open_sync_fails(&f.dir, &[b"run"]);
        f.assert_interrupted();
        f.assert_objects(true);
        f.assert_committed();

        let start = std::sync::Barrier::new(4);
        let open = || {
            let s = Store::connect(&f.dir, Duration::ZERO);
            start.wait();
            let s = s.unwrap().finish_open(&[], |_, _| Ok(())).unwrap();
            f.assert_recovered();
            s
        };
        let s = std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| drop(open()));
            }
            open()
        });
        let (ino, mut file) = s.create_anonymous(0o600, 0, 0).unwrap();
        assert!(f.objects.contains(&ino));
        file.write_all(b"reused").unwrap();
        assert!(!f.object(ino).exists());
        drop((s, reader));
    }

    #[test]
    fn waiting_openers_retry_after_exclusive_sync_failure() {
        let f = BootCleanup::new("boot-waiters");
        let (exclusive, before_sync) = std::sync::mpsc::channel();
        let (waiting, waiters) = std::sync::mpsc::channel();
        let timeout = Duration::from_secs(5);
        let retried = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let fixture = &f;
            scope.spawn(move || {
                let s = Store::connect(&fixture.dir, Duration::ZERO).unwrap();
                let result = s.finish_open(&[b"run"], |s, step| {
                    if step == CleanupStep::BeforeSync {
                        fixture.assert_committed();
                        fixture.assert_objects(true);
                        fixture.assert_interrupted();
                        exclusive.send(()).unwrap();
                        // Fail only after every peer has lost its exclusive try.
                        for _ in 0..3 {
                            waiters.recv_timeout(timeout).unwrap();
                        }
                        s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
                    }
                    Ok(())
                });
                assert_eq!(result.err(), Some(Errno::EIO));
            });

            before_sync.recv_timeout(timeout).unwrap();
            for _ in 0..3 {
                let retried = &retried;
                let mut waiting = Some(waiting.clone());
                scope.spawn(move || {
                    let s = Store::connect(&fixture.dir, Duration::ZERO).unwrap();
                    let _store = s
                        .finish_open(&[], |_, step| {
                            match step {
                                CleanupStep::WaitingForShared => {
                                    if let Some(tx) = waiting.take() {
                                        tx.send(()).unwrap();
                                    }
                                }
                                CleanupStep::BeforeSync => {
                                    assert!(waiting.is_none());
                                    retried.store(true, Ordering::SeqCst);
                                }
                                _ => {}
                            }
                            Ok(())
                        })
                        .unwrap();
                    fixture.assert_recovered();
                    assert!(retried.load(Ordering::SeqCst));
                });
            }
        });
    }

    #[test]
    fn checkpoints_run_in_the_background() {
        let (s, dir) = temp_store("checkpoint");
        let state = |s: &Store| {
            let st = s.meta.reaper.state.lock().unwrap();
            (st.checkpoints, st.pages, st.backfilled)
        };
        // Each operation commits on its own, until the WAL has accumulated enough pages for a
        // checkpoint. If the committing thread did it itself (SQLite's default auto-checkpoint),
        // the background thread would never have done one
        let mut i = 0;
        while state(&s).0 == 0 {
            assert!(i < 5000, "no checkpoint after {i} commits");
            s.create_file(ROOT, format!("f{i}").as_bytes(), 0o644, 0, 0)
                .unwrap();
            s.commit().unwrap();
            i += 1;
        }
        // Once writes stop, the background thread writes back the remaining frames: the next
        // write transaction reuses the WAL from the start. Waiting only for the second checkpoint
        // is not enough: on a slow machine the second may be the one requested during the last
        // few commits, which cannot write those back; the one after writes stop is needed
        let start = Instant::now();
        while {
            let (_, pages, backfilled) = state(&s);
            backfilled < pages
        } {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no checkpoint after the writes stopped"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        s.reaped();
        let f = s.lookup(ROOT, b"f0").unwrap().unwrap();
        s.set_mode(f, 0o600).unwrap();
        s.commit().unwrap();
        assert!(
            state(&s).1 < CHECKPOINT_PAGES,
            "WAL has {} pages",
            state(&s).1
        );
        // Writing all the time, with the background thread unable to keep up: at
        // INLINE_CHECKPOINT_PAGES pages the committing thread catches up, and the WAL is reused
        // from the start afterwards as well
        s.meta.reaper.state.lock().unwrap().paused = true;
        let (mut most, mut restarted) = (0, false);
        for k in 0..1500 {
            let value = vec![k as u8; 60 << 10];
            s.set_xattr(f, b"user.big", &value, false, false).unwrap();
            s.commit().unwrap();
            let pages = state(&s).1;
            restarted |= most >= INLINE_CHECKPOINT_PAGES && pages < CHECKPOINT_PAGES;
            most = most.max(pages);
        }
        assert!(restarted, "WAL grew to {most} pages and never restarted");
        assert!(
            most < INLINE_CHECKPOINT_PAGES + 100,
            "WAL grew to {most} pages"
        );
        s.meta.reaper.state.lock().unwrap().paused = false;
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn killed_before_commit() {
        let (s, dir) = temp_store("killed");
        let (g, _) = s.create_file(ROOT, b"g", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        // Killed without committing: the deletion did not take effect, the newly created file is
        // lost with it, and its object is deleted at boot
        s.unlink(ROOT, b"g").unwrap();
        let (f, _) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        let object = |ino: Ino| dir.join("objects").join(ino.to_string());
        assert!(object(f).exists());
        s.crash();
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.lookup(ROOT, b"g").unwrap(), Some(g));
        assert!(object(g).exists());
        assert_eq!(s.lookup(ROOT, b"f").unwrap(), None);
        assert!(!object(f).exists());
        // The number is allocated again
        assert_eq!(s.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap(), f);
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Ordering for power loss (module docs): a regular file renamed over another file is flushed
    /// before the commit, while renames to a new name and symlinks are not; the WAL goes to disk
    /// before objects are deleted, at boot cleanup too; with no new commits the WAL is not flushed
    /// again.
    #[test]
    fn power_loss_ordering() {
        let (s, dir) = temp_store("ordering");
        let flushes = || s.meta.flushes.load(Ordering::Relaxed);
        let syncs = || s.meta.syncs.load(Ordering::Relaxed);
        let (a, mut fa) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        fa.write_all(b"old").unwrap();
        let (b, mut fb) = s.create_file(ROOT, b"b.tmp", 0o644, 0, 0).unwrap();
        fb.write_all(b"new").unwrap();
        s.rename(ROOT, b"b.tmp", ROOT, b"c", false, false).unwrap();
        s.symlink(ROOT, b"l", b"c", 0, 0).unwrap();
        s.rename(ROOT, b"l", ROOT, b"c2", false, false).unwrap();
        s.commit().unwrap();
        assert_eq!(flushes(), 0);
        // Replacing a: flushed only at commit
        s.rename(ROOT, b"c", ROOT, b"a", false, false).unwrap();
        assert_eq!(flushes(), 0);
        assert_eq!(*s.replaced.borrow(), [b]);
        // A symlink replacing a regular file is not flushed
        s.create_file(ROOT, b"d", 0o644, 0, 0).unwrap();
        s.rename(ROOT, b"c2", ROOT, b"d", false, false).unwrap();
        s.commit().unwrap();
        assert_eq!(flushes(), 1);
        assert!(s.replaced.borrow().is_empty());
        // The object of the replaced a is deleted only after the WAL is on disk
        s.reaped();
        assert!(!dir.join("objects").join(a.to_string()).exists());
        let after_reap = syncs();
        assert!(after_reap >= 1);
        // No new commits: no further flush
        s.meta.sync_metadata().unwrap();
        assert_eq!(syncs(), after_reap);
        s.set_mode(b, 0o600).unwrap();
        s.commit().unwrap();
        s.meta.sync_metadata().unwrap();
        assert_eq!(syncs(), after_reap + 1);
        drop((fa, fb, s));
        // At boot it also flushes before deleting objects according to the database (a's row
        // still stays with nlink = 0)
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    fn reap_test_file(s: &Store, name: &[u8]) -> (Ino, PathBuf) {
        let (ino, mut file) = s.create_file(ROOT, name, 0o644, 0, 0).unwrap();
        file.write_all(name).unwrap();
        (ino, s.objects.join(ino.to_string()))
    }

    #[test]
    fn reaper_retries_failed_wal_sync() {
        let (s, dir) = temp_store("reap-retry");
        let (a, object) = reap_test_file(&s, b"a");
        let (_, other) = reap_test_file(&s, b"b");
        s.commit().unwrap();
        s.reaped();
        let syncs = s.meta.syncs.load(Ordering::Relaxed);
        s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
        let start = Instant::now();
        s.unlink(ROOT, b"a").unwrap();
        s.commit().unwrap();
        s.reaped();
        assert_eq!(fs::read(&object).unwrap(), b"a");
        let r = &s.meta.reaper;
        let failures = || s.meta.sync_failures.load(Ordering::Relaxed);
        assert_eq!(r.wait_while(|st| st.busy || failures() < 2).queue, [a]);
        let retries = u32::try_from(failures() - 1).unwrap();
        assert!(start.elapsed() >= REAP_RETRY_MIN * retries);
        let wait_for_reap = || drop(r.wait_while(|st| st.busy || !st.queue.is_empty()));
        s.meta.fail_sync_metadata.store(false, Ordering::Relaxed);
        wait_for_reap();
        assert!(!object.exists());
        assert!(s.meta.syncs.load(Ordering::Relaxed) > syncs);

        s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
        s.unlink(ROOT, b"b").unwrap();
        s.commit().unwrap();
        s.reaped();
        assert_eq!(fs::read(&other).unwrap(), b"b");

        // Wait for a requested checkpoint with the retry timer beyond the test timeout.
        // Only an external sync can then wake the reaper in time.
        let mut st = r.wait_while(|st| st.busy);
        st.postpone_retry();
        st.checkpoint = true;
        drop(st);
        r.work.notify_one();
        drop(r.wait_while(|st| st.checkpoint || st.busy));

        s.meta.fail_sync_metadata.store(false, Ordering::Relaxed);
        s.meta.sync_metadata().unwrap();
        wait_for_reap();
        assert!(!other.exists());
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reaper_shutdown_after_failed_wal_sync() {
        for (wait, recover) in [(true, false), (false, false), (true, true)] {
            let (done, result) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let (s, dir) = temp_store("reap-shutdown");
                let (_, object) = reap_test_file(&s, b"a");
                s.commit().unwrap();
                s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
                s.unlink(ROOT, b"a").unwrap();
                s.commit().unwrap();
                if wait {
                    s.reaped();
                    assert_eq!(fs::read(&object).unwrap(), b"a");
                }
                if recover {
                    let r = &s.meta.reaper;
                    r.wait_while(|st| st.busy).postpone_retry();
                    s.meta.fail_sync_metadata.store(false, Ordering::Release);
                }
                drop(s);
                done.send((dir, object)).unwrap();
            });
            let (dir, object) = result.recv_timeout(Duration::from_secs(5)).unwrap();
            worker.join().unwrap();
            if !recover {
                assert_eq!(fs::read(&object).unwrap(), b"a");
                drop(Store::open(&dir, &[]).unwrap());
            }
            assert!(!object.exists());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn inline_reap_retries_failed_wal_sync() {
        check_inline_reap(true);
        check_inline_reap(false);
    }

    fn check_inline_reap(commit_before_drop: bool) {
        let (mut s, dir) = temp_store("reap-inline");
        s.reaper_enabled = false;

        let (_, a) = reap_test_file(&s, b"a");
        let (_, b) = reap_test_file(&s, b"b");
        let (_, c) = reap_test_file(&s, b"c");
        let (_, d) = reap_test_file(&s, b"d");
        s.commit().unwrap();
        s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
        s.unlink(ROOT, b"a").unwrap();
        s.commit().unwrap();
        assert_eq!(fs::read(&a).unwrap(), b"a");
        s.unlink(ROOT, b"b").unwrap();
        s.commit().unwrap();
        assert_eq!(fs::read(&a).unwrap(), b"a");
        assert_eq!(fs::read(&b).unwrap(), b"b");

        s.meta.fail_sync_metadata.store(false, Ordering::Relaxed);
        s.unlink(ROOT, b"c").unwrap();
        s.commit().unwrap();
        assert!(!a.exists() && !b.exists() && !c.exists());

        s.meta.fail_sync_metadata.store(true, Ordering::Relaxed);
        s.unlink(ROOT, b"d").unwrap();
        if commit_before_drop {
            s.commit().unwrap();
        }
        let meta = s.meta.clone();
        let failures = meta.sync_failures.load(Ordering::Relaxed);
        drop(s);
        assert_eq!(meta.sync_failures.load(Ordering::Relaxed), failures + 1);
        drop(meta);
        assert_eq!(fs::read(&d).unwrap(), b"d");
        drop(Store::open(&dir, &[]).unwrap());
        assert!(!d.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Files sharing an object ([`Store::share`]) read the same data from it and keep their own
    /// times in the database; the first change of one gives it an object of its own with those
    /// times (a copy while others still share it, flushed before the commit; only what a
    /// truncation keeps), and the last one takes the object back as its own.
    #[test]
    fn shared_objects_until_written() {
        use std::io::Read;
        use std::os::unix::fs::FileExt;
        let (s, dir) = temp_store("share");
        let objects = || fs::read_dir(dir.join("objects")).unwrap().count();
        let read = |s: &Store, ino| {
            let mut v = Vec::new();
            s.open_object(ino, false)
                .unwrap()
                .read_to_end(&mut v)
                .unwrap();
            v
        };
        let at = FileTime::At;
        let (a, mut fa) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        fa.write_all(b"shared data").unwrap();
        s.set_times(a, Some(at(1_000_000_000)), Some(at(2_000_000_000)))
            .unwrap();
        let (b, _) = s.create_file(ROOT, b"b", 0o600, 0, 0).unwrap();
        let (c, _) = s.create_file(ROOT, b"c", 0o600, 0, 0).unwrap();
        let source_ctime = s.stat(a).unwrap().ctime_ns;
        s.share(a, b).unwrap();
        s.share(b, c).unwrap();
        s.commit().unwrap();
        s.reaped();
        // b's and c's own objects are gone, and all three read a's
        assert_eq!(objects(), 1);
        for ino in [a, b, c] {
            assert!(s.held(ino).unwrap());
            assert_eq!(read(&s, ino), b"shared data");
            assert_eq!(s.stat(ino).unwrap().size, 11);
        }
        // a keeps its times; a clone's modification time is now
        let st = s.stat(a).unwrap();
        assert_eq!((st.atime_ns, st.mtime_ns), (1_000_000_000, 2_000_000_000));
        assert!(s.stat(b).unwrap().mtime_ns > 2_000_000_000);
        s.set_times(b, Some(at(5_000_000_000)), Some(at(6_000_000_000)))
            .unwrap();
        let st = s.stat(b).unwrap();
        assert_eq!((st.atime_ns, st.mtime_ns), (5_000_000_000, 6_000_000_000));
        assert_eq!(s.stat(a).unwrap().mtime_ns, 2_000_000_000);
        s.set_xattr(b, b"user.test", b"value", false, false)
            .unwrap();
        assert_eq!(s.stat(a).unwrap().ctime_ns, source_ctime);
        assert!(matches!(s.mapping_object(b, false), Err(Errno::EAGAIN)));
        // Writing b: a copy of its own, with its times, on disk before the commit recording it
        let flushes = s.meta.flushes.load(Ordering::Relaxed);
        s.make_private(b, None).unwrap();
        assert!(!s.held(b).unwrap());
        let st = s.stat(b).unwrap();
        assert_eq!(
            (st.atime_ns, st.mtime_ns, st.size),
            (5_000_000_000, 6_000_000_000, 11)
        );
        s.open_object(b, true)
            .unwrap()
            .write_all_at(b"B", 0)
            .unwrap();
        // A second connection cannot make either side of a live mapping change backing.
        // A VMA retains a duplicate of the flocked description even after mmap returns.
        let pin = s.mapping_object(b, false).unwrap().unwrap();
        assert!(pin.reconcile);
        let retained = pin.file.try_clone().unwrap();
        drop(pin);
        s.commit().unwrap();
        let peer = Store::open(&dir, &[]).unwrap();
        assert!(!peer.try_share(a, b).unwrap());
        assert!(!peer.try_share(b, a).unwrap());
        drop(retained);
        drop(peer);
        assert_eq!(read(&s, b), b"Bhared data");
        assert_eq!(read(&s, a), b"shared data");
        s.commit().unwrap();
        assert_eq!(s.meta.flushes.load(Ordering::Relaxed), flushes + 1);
        // Truncating c copies only what it keeps
        s.truncate(c, 6).unwrap();
        assert_eq!(read(&s, c), b"shared");
        assert_eq!(read(&s, a), b"shared data");
        // a, the last one, takes the object back with its times, without a copy
        s.make_private(a, None).unwrap();
        assert!(!s.data(a).unwrap().listed(a));
        let st = s.stat(a).unwrap();
        assert_eq!((st.atime_ns, st.mtime_ns), (1_000_000_000, 2_000_000_000));
        s.commit().unwrap();
        s.reaped();
        assert_eq!(objects(), 3);
        drop((fa, s));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A deleted file that shared an object keeps using it while it may still be open, until it
    /// is released or the next boot; numbers other files use as objects keep their rows at boot,
    /// so no new file gets them, and objects nothing uses go.
    #[test]
    fn shared_objects_outlive_their_first_file() {
        let (s, dir) = temp_store("share-boot");
        let (b, _) = s.create_file(ROOT, b"b", 0o644, 0, 0).unwrap();
        let (c, _) = s.create_file(ROOT, b"c", 0o644, 0, 0).unwrap();
        let (a, mut fa) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        fa.write_all(b"data").unwrap();
        s.share(a, b).unwrap();
        s.share(a, c).unwrap();
        s.unlink(ROOT, b"a").unwrap();
        s.release(a).unwrap();
        // c is deleted but not released: still open somewhere
        s.unlink(ROOT, b"c").unwrap();
        s.commit().unwrap();
        s.reaped();
        let object = dir.join("objects").join(a.to_string());
        assert_eq!(fs::read(&object).unwrap(), b"data");
        drop((fa, s));
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(fs::read(&object).unwrap(), b"data");
        assert!(s.query_row(a).is_ok());
        assert_eq!(s.query_row(c).err(), Some(Errno::ENOENT));
        let (d, _) = s.create_file(ROOT, b"d", 0o644, 0, 0).unwrap();
        assert_ne!(d, a);
        // b, the last user, goes: so does the object, and a's row at the next boot
        s.unlink(ROOT, b"b").unwrap();
        s.release(b).unwrap();
        s.commit().unwrap();
        s.reaped();
        assert!(!object.exists());
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.query_row(a).err(), Some(Errno::ENOENT));
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An object copied for a file that stops sharing is lost with an uncommitted transaction
    /// like any new object: the next boot deletes it, and the file still reads the shared one.
    #[test]
    fn unshared_copies_lost_before_commit_are_deleted() {
        let (s, dir) = temp_store("share-crash");
        let (a, mut fa) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        fa.write_all(b"data").unwrap();
        let (b, _) = s.create_file(ROOT, b"b", 0o644, 0, 0).unwrap();
        s.share(a, b).unwrap();
        s.commit().unwrap();
        s.make_private(b, None).unwrap();
        let copy = s.data(b).unwrap().object;
        assert_ne!(copy, a);
        assert!(dir.join("objects").join(copy.to_string()).exists());
        s.crash();
        drop(fa);
        let s = Store::open(&dir, &[]).unwrap();
        assert!(!dir.join("objects").join(copy.to_string()).exists());
        assert!(s.held(b).unwrap());
        assert_eq!(s.data(b).unwrap().object, a);
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolled_back_savepoint_deletes_created_objects() {
        let (s, dir) = temp_store("savepoint-rollback");
        let mut rolled_back_ino = 0u64;
        let r: Result<(), Errno> = s.transaction(|s| {
            let (ino, mut f) = s.create_file(ROOT, b"doomed", 0o644, 0, 0)?;
            f.write_all(b"temp payload").unwrap();
            rolled_back_ino = ino;
            Err(Errno::EIO)
        });
        assert_eq!(r, Err(Errno::EIO));
        assert_ne!(rolled_back_ino, 0);
        // The rolled-back object must be unlinked right away, even before the next commit
        assert!(
            !dir.join("objects")
                .join(rolled_back_ino.to_string())
                .exists()
        );
        assert_eq!(s.lookup(ROOT, b"doomed").unwrap(), None);
        // A later successful commit must not leave any orphan objects behind
        let (ok_ino, _) = s.create_file(ROOT, b"kept", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        let objs: Vec<_> = fs::read_dir(dir.join("objects"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(objs, vec![ok_ino.to_string()]);
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_with_a_cleared_range_keeps_shared_data_and_reclaims_stray_objects() {
        let (s, dir) = temp_store("lost-range");
        let (src, _) = s.create_file(ROOT, b"src", 0o600, 0, 0).unwrap();
        let (dst, _) = s.create_file(ROOT, b"dst", 0o600, 0, 0).unwrap();
        s.share(src, dst).unwrap();
        let other = s.mkdir(ROOT, b"d", 0o700, 0, 0).unwrap();
        drop(s);
        // On disk after a power cut: SQLite has its older namespace, the header is clear,
        // and the objects for rolled-back creates survived, including a number now used by a dir.
        drop(Store::open(&dir, &[]).unwrap());
        OpenOptions::new()
            .write(true)
            .open(dir.join("lock"))
            .unwrap()
            .write_all_at(b"00000000-0000-0000-0000-000000000000", 32)
            .unwrap();
        let objects = dir.join("objects");
        fs::write(objects.join(other.to_string()), b"lost").unwrap();
        fs::write(objects.join("99999"), b"lost").unwrap();
        fs::create_dir(objects.join("tmp-old-boot")).unwrap();
        let s = Store::open(&dir, &[]).unwrap();
        assert!(!objects.join("tmp-old-boot").exists());
        assert_eq!(s.meta.syncs.load(Ordering::Relaxed), 1);
        assert!(!objects.join(other.to_string()).exists());
        assert!(!objects.join("99999").exists());
        assert!(s.open_object(src, false).is_ok());
        assert!(s.open_object(dst, false).is_ok());
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nested_import_rollback_leaves_store_empty() {
        let (s, dir) = temp_store("import-rollback");
        let mut tar_gz = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_gz, flate2::Compression::default());
            let mut ar = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            let body = b"hello rootfs";
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            ar.append_data(&mut h, "etc/hello", &body[..]).unwrap();
            ar.finish().unwrap();
        }
        let r: Result<(), Errno> = s.transaction(|s| {
            crate::vfs::import::import_tar_gz(s, &tar_gz[..])?;
            Err(Errno::EIO)
        });
        assert_eq!(r, Err(Errno::EIO));
        s.commit().unwrap();
        assert_eq!(s.lookup(ROOT, b"etc").unwrap(), None);
        let objs: Vec<_> = fs::read_dir(dir.join("objects")).unwrap().collect();
        assert!(objs.is_empty(), "rolled-back import leaked objects");
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relatime_cache_skips_warm_stats_and_invalidates_on_mutations() {
        let (s, dir) = temp_store("relatime-cache");
        let tick = || std::thread::sleep(Duration::from_millis(25));
        let stats = |s: &Store| s.meta.accessed_stats.load(Ordering::Relaxed);

        let (f, mut file) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        file.write_all(b"hello").unwrap();
        s.object_modified(f);

        // First relatime read after the creation tick advances atime past mtime/ctime and caches.
        tick();
        s.accessed(f, Some(&file), true).unwrap();
        let st1 = s.stat_open(f, &file).unwrap();
        assert!(st1.atime_ns > st1.mtime_ns && st1.atime_ns > st1.ctime_ns);

        // Warm repeated relatime reads must skip host fstat completely and leave atime intact.
        let before_stats = stats(&s);
        tick();
        for _ in 0..100 {
            s.accessed(f, Some(&file), true).unwrap();
        }
        assert_eq!(stats(&s), before_stats, "warm relatime reads hit host stat");
        assert_eq!(s.stat_open(f, &file).unwrap().atime_ns, st1.atime_ns);

        // 1. Host data write + object_modified invalidates the cache.
        tick();
        file.write_all(b"!").unwrap();
        s.object_modified(f);
        tick();
        s.accessed(f, Some(&file), true).unwrap();
        let a2 = s.stat_open(f, &file).unwrap().atime_ns;
        assert!(a2 > st1.atime_ns, "write must trigger relatime update");
        let before_stats = stats(&s);
        for _ in 0..50 {
            s.accessed(f, Some(&file), true).unwrap();
        }
        assert_eq!(stats(&s), before_stats, "re-cached after write");

        // 2. set_mode (chmod) bumps ctime and invalidates the cache.
        tick();
        s.set_mode(f, 0o600).unwrap();
        tick();
        s.accessed(f, Some(&file), true).unwrap();
        let a3 = s.stat_open(f, &file).unwrap().atime_ns;
        assert!(a3 > a2, "chmod must trigger relatime update");

        // 3. Host-only set_times (atime: None, mtime: Some(Now)) invalidates the cache.
        tick();
        s.set_times(f, None, Some(FileTime::Now)).unwrap();
        tick();
        s.accessed(f, Some(&file), true).unwrap();
        let a4 = s.stat_open(f, &file).unwrap().atime_ns;
        assert!(a4 > a3, "mtime-only set_times must trigger relatime update");

        // 4. Store::truncate invalidates the cache.
        tick();
        s.truncate(f, 2).unwrap();
        tick();
        s.accessed(f, Some(&file), true).unwrap();
        let a5 = s.stat_open(f, &file).unwrap().atime_ns;
        assert!(a5 > a4, "truncate must trigger relatime update");

        // 5. strictatime (relatime = false) bypasses the cache and updates atime every time.
        tick();
        s.accessed(f, Some(&file), false).unwrap();
        let a6 = s.stat_open(f, &file).unwrap().atime_ns;
        assert!(a6 > a5, "strictatime must update even when cache is warm");

        // 6. Held regular files keep timestamps in SQLite and never stat the host in accessed().
        let (g, _) = s.create_file(ROOT, b"g", 0o644, 0, 0).unwrap();
        s.share(f, g).unwrap();
        let gfile = s.open_object(g, false).unwrap();
        s.set_times(g, Some(FileTime::At(1_000_000_000)), None)
            .unwrap();
        tick();
        let before_stats = stats(&s);
        s.accessed(g, Some(&gfile), true).unwrap();
        assert_eq!(stats(&s), before_stats, "held file must not host-stat");
        let ga1 = s.stat_open(g, &gfile).unwrap().atime_ns;
        assert!(ga1 > 1_000_000_000);
        tick();
        s.accessed(g, Some(&gfile), true).unwrap();
        assert_eq!(s.stat_open(g, &gfile).unwrap().atime_ns, ga1);
        s.make_private(g, None).unwrap();
        // Reopen g's host handle after make_private (the kernel's `rehome` does this for open fds).
        let gfile = s.open_object(g, false).unwrap();

        // 7. Pure 24-hour relatime window on a directory (atime > mtime && atime > ctime).
        let d = s.mkdir(ROOT, b"dir", 0o755, 0, 0).unwrap();
        const HOUR_NS: i64 = 3600 * 1_000_000_000;
        let now = now_ns();
        s.db()
            .execute(
                "UPDATE inodes SET atime_ns = ?2, mtime_ns = ?3, ctime_ns = ?3 WHERE ino = ?1",
                params![d, now - 23 * HOUR_NS, now - 26 * HOUR_NS],
            )
            .unwrap();
        s.touch_ino(d);
        s.accessed(d, None, true).unwrap();
        assert_eq!(s.stat(d).unwrap().atime_ns, now - 23 * HOUR_NS);
        // Pushing atime past 24h ago must trigger a relatime update even with atime > mtime/ctime.
        s.db()
            .execute(
                "UPDATE inodes SET atime_ns = ?2, mtime_ns = ?3, ctime_ns = ?3 WHERE ino = ?1",
                params![d, now - 25 * HOUR_NS, now - 26 * HOUR_NS],
            )
            .unwrap();
        s.touch_ino(d);
        s.accessed(d, None, true).unwrap();
        assert!(s.stat(d).unwrap().atime_ns >= now - HOUR_NS);

        // 8. Writable shared mapping (mapping_object(true)) disables caching for that inode so
        // dirty-page writeback advancing host mtime without a store syscall is still observed.
        tick();
        s.accessed(g, Some(&gfile), true).unwrap();
        let gm1 = s.stat_open(g, &gfile).unwrap().atime_ns;
        let _pin = s.mapping_object(g, true).unwrap().unwrap();
        let mut gwriter = s.open_object(g, true).unwrap();
        tick();
        gwriter.write_all(b"mapped-write").unwrap();
        // Deliberately do NOT call s.object_modified(g).
        tick();
        s.accessed(g, Some(&gfile), true).unwrap();
        assert!(
            s.stat_open(g, &gfile).unwrap().atime_ns > gm1,
            "writably mapped inode must observe host mtime advance without object_modified"
        );

        drop((_pin, gwriter, gfile, file, s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relatime_cache_invalidates_on_other_connections_and_host_writers() {
        let (a, dir) = temp_store("relatime-external");
        let tick = || std::thread::sleep(Duration::from_millis(25));
        let stats = |s: &Store| s.meta.accessed_stats.load(Ordering::Relaxed);

        let home = a.mkdir(ROOT, b"home", 0o755, 0, 0).unwrap();
        let alice = a.mkdir(home, b"alice", 0o755, 1000, 1000).unwrap();
        let (f, mut file) = a.create_file(alice, b"doc.txt", 0o644, 1000, 1000).unwrap();
        file.write_all(b"v1").unwrap();
        a.object_modified(f);
        a.commit().unwrap();

        // Warm up relatime cache on connection `a`, then commit its deferred atime update before
        // opening a second connection on the same thread (temp_store sets delay = 3600s).
        tick();
        a.accessed(f, Some(&file), true).unwrap();
        a.commit().unwrap();
        let a1 = a.stat_open(f, &file).unwrap().atime_ns;
        let before_stats = stats(&a);
        for _ in 0..20 {
            a.accessed(f, Some(&file), true).unwrap();
        }
        assert_eq!(stats(&a), before_stats);

        // Case 1: Another Store connection modifies the host object WITHOUT any SQLite commit and
        // closes before `a`'s next read. The bumped open epoch in word 1 must invalidate `a`.
        {
            let b = Store::open(&dir, &[]).unwrap();
            let mut bfile = b.open_object(f, true).unwrap();
            tick();
            bfile.write_all(b"v2-no-sql-commit").unwrap();
            drop((bfile, b));
        }
        tick();
        a.accessed(f, Some(&file), true).unwrap();
        a.commit().unwrap();
        let a2 = a.stat_open(f, &file).unwrap().atime_ns;
        assert!(
            a2 > a1,
            "external connection object write without SQLite commit must invalidate relatime cache"
        );
        // Once alone again, warm reads re-cache.
        let before_stats = stats(&a);
        for _ in 0..20 {
            a.accessed(f, Some(&file), true).unwrap();
        }
        assert_eq!(stats(&a), before_stats);

        // Case 2: DocumentsProvider (`browse::open_write`) holds the host fd open after closing
        // its Store connection. While HOST_WRITERS is non-empty, `a` must not cache relatime.
        let mut changes = Vec::new();
        let mut host_fd = {
            let b = Store::open(&dir, &[]).unwrap();
            crate::vfs::browse::open_write(
                &b,
                b"/home/alice",
                b"/home/alice/doc.txt",
                false,
                false,
                &mut changes,
            )
            .unwrap()
        };
        // Read on `a` BEFORE the provider writes: must NOT cache while provider fd is open.
        a.accessed(f, Some(&file), true).unwrap();
        tick();
        host_fd.write_all(b"v3-provider").unwrap();
        tick();
        a.accessed(f, Some(&file), true).unwrap();
        a.commit().unwrap();
        let a3 = a.stat_open(f, &file).unwrap().atime_ns;
        assert!(
            a3 > a2,
            "provider write while fd held open must trigger relatime update"
        );
        drop(host_fd);
        {
            let b = Store::open(&dir, &[]).unwrap();
            crate::vfs::browse::written(&b, b"/home/alice", b"/home/alice/doc.txt", &mut changes)
                .unwrap();
        }
        // After provider closes, `a` settles and caches warm reads again.
        tick();
        a.accessed(f, Some(&file), true).unwrap();
        let before_stats = stats(&a);
        for _ in 0..20 {
            a.accessed(f, Some(&file), true).unwrap();
        }
        assert_eq!(stats(&a), before_stats);

        drop((file, a));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_held_file_pending_release_avoids_copy_on_other_sharer() {
        use std::io::Read;
        let (s, dir) = temp_store("deleted_held_release");
        let read = |s: &Store, ino| {
            let mut v = Vec::new();
            s.open_object(ino, false)
                .unwrap()
                .read_to_end(&mut v)
                .unwrap();
            v
        };
        let (a, mut fa) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        fa.write_all(b"shared payload").unwrap();
        drop(fa);
        let (b, fb) = s.create_file(ROOT, b"b", 0o644, 0, 0).unwrap();
        drop(fb);
        s.share(a, b).unwrap();
        assert!(s.held(a).unwrap() && s.held(b).unwrap());

        // Unlink `a` while it might still be open: its share stays pending instead of being dropped.
        s.unlink(ROOT, b"a").unwrap();
        assert!(s.has_pending_release());
        assert_eq!(s.pending_releases(), vec![a]);
        assert_eq!(s.users_of(a).unwrap(), 2);

        // Once `a` closes and `release(a)` runs, `b` is the sole user and settles in place with no copy.
        s.release(a).unwrap();
        assert!(!s.has_pending_release());
        assert_eq!(s.users_of(a).unwrap(), 1);
        assert!(
            s.unshare(b, None).unwrap().is_none(),
            "sole remaining sharer must settle in place without copying"
        );
        assert!(!s.held(b).unwrap());
        assert_eq!(read(&s, b), b"shared payload");

        // Also check the case where a deleted held file settles back to its own object before close:
        // releasing it afterward must still doom its object once committed.
        let (c, mut fc) = s.create_file(ROOT, b"c", 0o644, 0, 0).unwrap();
        fc.write_all(b"payload c").unwrap();
        drop(fc);
        let (d, fd) = s.create_file(ROOT, b"d", 0o644, 0, 0).unwrap();
        drop(fd);
        s.share(c, d).unwrap();
        s.unlink(ROOT, b"c").unwrap();
        assert!(s.pending_releases().contains(&c));
        s.unlink(ROOT, b"d").unwrap();
        s.release(d).unwrap();
        assert!(s.unshare(c, None).unwrap().is_none());
        s.release(c).unwrap();
        s.commit().unwrap();
        drop(s);
        assert!(
            !dir.join("objects").join(c.to_string()).exists(),
            "settled deleted held file's own object must be reaped after release"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tree_root_separates_rootfs_and_detached_trees() {
        let (s, dir) = temp_store("tree_root");
        let sub = s.mkdir(ROOT, b"sub", 0o755, 0, 0).unwrap();
        let (rf, _) = s.create_file(sub, b"rf", 0o644, 0, 0).unwrap();
        s.link(ROOT, b"rf_link", rf).unwrap();
        let t1 = s.create_detached_dir(0o1777, 0, 0).unwrap();
        let t1_sub = s.mkdir(t1, b"nested", 0o755, 0, 0).unwrap();
        let (t1_file, _) = s.create_file(t1_sub, b"f", 0o644, 0, 0).unwrap();
        let t2 = s.create_detached_dir(0o1777, 0, 0).unwrap();
        let (t2_file, _) = s.create_file(t2, b"g", 0o644, 0, 0).unwrap();
        let (gone, _) = s.create_file(ROOT, b"gone", 0o644, 0, 0).unwrap();
        s.unlink(ROOT, b"gone").unwrap();

        assert_eq!(s.tree_root(ROOT).unwrap(), Some(ROOT));
        assert_eq!(s.tree_root(sub).unwrap(), Some(ROOT));
        assert_eq!(s.tree_root(rf).unwrap(), Some(ROOT));
        assert_eq!(s.tree_root(t1).unwrap(), Some(t1));
        assert_eq!(s.tree_root(t1_sub).unwrap(), Some(t1));
        assert_eq!(s.tree_root(t1_file).unwrap(), Some(t1));
        assert_eq!(s.tree_root(t2).unwrap(), Some(t2));
        assert_eq!(s.tree_root(t2_file).unwrap(), Some(t2));
        assert_eq!(s.tree_root(gone).unwrap(), None);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tmpfile_linkability_follows_store_rollback() {
        let (s, dir) = temp_store("tmpfile-rollback");
        let (ino, _file) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
        s.commit().unwrap();
        let result = s.transaction(|s| {
            s.link(ROOT, b"rolled-back", ino)?;
            s.create_tmpfile(0o600, 0, 0, true, None)?;
            Err::<(), _>(Errno::EIO)
        });
        assert_eq!(result, Err(Errno::EIO));
        assert_eq!(s.linkable_tmpfiles(), vec![ino]);
        assert_eq!(s.lookup(ROOT, b"rolled-back").unwrap(), None);
        let result = s.transaction(|s| {
            s.release_tmpfile(ino)?;
            Err::<(), _>(Errno::EIO)
        });
        assert_eq!(result, Err(Errno::EIO));
        // Make SQLite reject the deferred commit after link has already returned success.
        s.commit().unwrap();
        s.exec("PRAGMA foreign_keys = ON").unwrap();
        s.exec("CREATE TEMP TABLE parent (id INTEGER PRIMARY KEY)")
            .unwrap();
        s.exec(
            "CREATE TEMP TABLE child (id INTEGER REFERENCES parent DEFERRABLE INITIALLY DEFERRED)",
        )
        .unwrap();
        s.link(ROOT, b"deferred", ino).unwrap();
        s.exec("INSERT INTO child VALUES (1)").unwrap();
        assert_eq!(s.commit(), Err(Errno::EIO));
        assert!(s.is_linkable_tmpfile(ino));
        assert_eq!(s.lookup(ROOT, b"deferred").unwrap(), None);
        s.link(ROOT, b"retry", ino).unwrap();
        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tmpfile_create_link_and_release_lifecycle() {
        use std::io::Read;
        let (s, dir) = temp_store("tmpfile_lifecycle");

        // 1. Linkable O_TMPFILE (without O_EXCL): nlink 0, object kept on disk until linked.
        let (ino, mut file) = s.create_tmpfile(0o600, 1000, 1000, true, None).unwrap();
        assert_eq!(s.stat(ino).unwrap().nlink, 0);
        assert!(s.is_linkable_tmpfile(ino));
        assert!(dir.join("objects").join(ino.to_string()).exists());
        file.write_all(b"tmpfile payload").unwrap();

        // Linking onto an existing name fails with EEXIST and leaves it linkable.
        let (_existing, _) = s.create_file(ROOT, b"taken", 0o644, 0, 0).unwrap();
        assert_eq!(s.link(ROOT, b"taken", ino), Err(Errno::EEXIST));
        assert!(s.is_linkable_tmpfile(ino));
        assert_eq!(s.stat(ino).unwrap().nlink, 0);

        // Linking to a new name materializes it (nlink 0 -> 1) and clears I_LINKABLE.
        s.link(ROOT, b"materialized", ino).unwrap();
        assert!(!s.is_linkable_tmpfile(ino));
        assert_eq!(s.stat(ino).unwrap().nlink, 1);
        assert_eq!(s.tree_root(ino).unwrap(), Some(ROOT));
        let mut buf = Vec::new();
        s.open_object(ino, false)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"tmpfile payload");
        drop(file);

        // Unlinking back to nlink 0 does NOT make it linkable again.
        s.unlink(ROOT, b"materialized").unwrap();
        assert_eq!(s.stat(ino).unwrap().nlink, 0);
        assert_eq!(s.link(ROOT, b"relinked", ino), Err(Errno::ENOENT));

        // 2. Linkable O_TMPFILE closed without linking: release_tmpfile reaps its object on disk.
        let (unlinked_ino, mut f2) = s.create_tmpfile(0o600, 0, 0, true, None).unwrap();
        f2.write_all(b"discarded").unwrap();
        drop(f2);
        assert!(s.has_linkable_tmpfiles());
        assert!(dir.join("objects").join(unlinked_ino.to_string()).exists());
        s.release_tmpfile(unlinked_ino).unwrap();
        assert!(!s.is_linkable_tmpfile(unlinked_ino));

        // 3. Non-linkable O_TMPFILE | O_EXCL: object unlinked immediately, link refused with ENOENT.
        let (excl_ino, mut f3) = s.create_tmpfile(0o600, 0, 0, false, None).unwrap();
        assert_eq!(s.attrs(excl_ino).unwrap().nlink, 0);
        assert_eq!(s.stat_open(excl_ino, &f3).unwrap().nlink, 0);
        assert!(!s.is_linkable_tmpfile(excl_ino));
        assert!(!dir.join("objects").join(excl_ino.to_string()).exists());
        f3.write_all(b"private").unwrap();
        assert_eq!(s.link(ROOT, b"cant_link", excl_ino), Err(Errno::ENOENT));
        drop(f3);

        s.commit().unwrap();
        drop(s);
        assert!(
            !dir.join("objects").join(unlinked_ino.to_string()).exists(),
            "closed unlinked O_TMPFILE object must be reaped"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regular_file_stat_cache_hits_and_invalidates_on_mutations() {
        let (s, dir) = temp_store("stat-cache-mutations");
        let tick = || std::thread::sleep(Duration::from_millis(25));
        let host_stats = |s: &Store| s.meta.host_stats.load(Ordering::Relaxed);

        let (f, mut file) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        file.write_all(b"hello").unwrap();
        s.object_modified(f);

        // First Store::stat misses object_stats and populates it.
        let before = host_stats(&s);
        let st1 = s.stat(f).unwrap();
        assert_eq!(st1.size, 5);
        assert_eq!(host_stats(&s), before + 1);

        // Warm Store::stat and Reader::stat hit cached object_stats with zero host fstatat calls.
        let before = host_stats(&s);
        for _ in 0..20 {
            assert_eq!(s.stat(f).unwrap(), st1);
            assert_eq!(s.meta().reader().unwrap().stat(f).unwrap(), st1);
        }
        assert_eq!(host_stats(&s), before, "warm stat must skip host fstatat");

        // 1. Write + object_modified invalidates cached object_stats.
        tick();
        file.write_all(b" world").unwrap();
        s.object_modified(f);
        // Reader::stat miss drops the read lock and fetches fresh host stat without BKL.
        let before = host_stats(&s);
        let r_st = s.meta().reader().unwrap().stat(f).unwrap();
        assert_eq!(r_st.size, 11);
        assert!(r_st.mtime_ns > st1.mtime_ns);
        assert_eq!(host_stats(&s), before + 1);
        // Store::stat re-populates the cache; subsequent reads are warm hits again.
        let st2 = s.stat(f).unwrap();
        assert_eq!(st2.size, 11);
        let before = host_stats(&s);
        assert_eq!(s.meta().reader().unwrap().stat(f).unwrap(), st2);
        assert_eq!(host_stats(&s), before);

        // 2. Store::truncate invalidates cached object_stats.
        tick();
        s.truncate(f, 3).unwrap();
        let st3 = s.stat(f).unwrap();
        assert_eq!(st3.size, 3);
        assert!(st3.mtime_ns > st2.mtime_ns);

        // 3. set_mode (chmod) and set_owner bump ctime and invalidate cached object_stats.
        tick();
        s.set_mode(f, 0o600).unwrap();
        let st4 = s.stat(f).unwrap();
        assert_eq!(st4.mode & 0o7777, 0o600);
        assert!(st4.ctime_ns > st3.ctime_ns);
        tick();
        s.set_owner(f, Some(1000), Some(1000), false).unwrap();
        let st5 = s.stat(f).unwrap();
        assert_eq!((st5.uid, st5.gid), (1000, 1000));
        assert!(st5.ctime_ns > st4.ctime_ns);

        // 4. set_times (both mtime-only and explicit atime+mtime) invalidates cached object_stats.
        tick();
        s.set_times(f, None, Some(FileTime::At(4_000_000_000)))
            .unwrap();
        let st6 = s.stat(f).unwrap();
        assert_eq!(st6.mtime_ns, 4_000_000_000);
        assert!(st6.ctime_ns > st5.ctime_ns);
        tick();
        s.set_times(
            f,
            Some(FileTime::At(2_000_000_000)),
            Some(FileTime::At(5_000_000_000)),
        )
        .unwrap();
        let st7 = s.stat(f).unwrap();
        assert_eq!(st7.mtime_ns, 5_000_000_000);
        assert!(st7.ctime_ns > st6.ctime_ns);

        // 5. Held (shared) files cache (size, blocks) and skip host fstatat; unshare invalidates.
        let (g, _) = s.create_file(ROOT, b"g", 0o644, 0, 0).unwrap();
        s.share(f, g).unwrap();
        let before = host_stats(&s);
        let h1 = s.stat(g).unwrap();
        assert_eq!(h1.size, 3);
        assert_eq!(host_stats(&s), before + 1);
        let before = host_stats(&s);
        for _ in 0..10 {
            assert_eq!(s.stat(g).unwrap(), h1);
            assert_eq!(s.meta().reader().unwrap().stat(g).unwrap(), h1);
        }
        assert_eq!(
            host_stats(&s),
            before,
            "warm held stat must skip host fstatat"
        );
        s.make_private(g, None).unwrap();
        let mut gw = s.open_object(g, true).unwrap();
        gw.write_all(b"abcdef").unwrap();
        s.object_modified(g);
        assert_eq!(s.stat(g).unwrap().size, 6);

        // 6. Writable shared mapping disables stat caching for that inode even without object_modified.
        let _pin = s.mapping_object(g, true).unwrap().unwrap();
        let before = host_stats(&s);
        assert_eq!(s.stat(g).unwrap().size, 6);
        assert_eq!(host_stats(&s), before + 1);
        gw.write_all(b"1234").unwrap();
        // Deliberately do NOT call s.object_modified(g).
        assert_eq!(s.stat(g).unwrap().size, 10);
        assert_eq!(s.meta().reader().unwrap().stat(g).unwrap().size, 10);

        drop((_pin, gw, file, s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regular_file_stat_cache_invalidates_on_host_writers_and_peers() {
        let (a, dir) = temp_store("stat-cache-external");
        let host_stats = |s: &Store| s.meta.host_stats.load(Ordering::Relaxed);

        let home = a.mkdir(ROOT, b"home", 0o755, 0, 0).unwrap();
        let alice = a.mkdir(home, b"alice", 0o755, 1000, 1000).unwrap();
        let (f, mut file) = a.create_file(alice, b"doc.txt", 0o644, 1000, 1000).unwrap();
        file.write_all(b"v1").unwrap();
        a.object_modified(f);
        a.commit().unwrap();

        // Warm up object_stats on connection `a`.
        assert_eq!(a.stat(f).unwrap().size, 2);
        let before = host_stats(&a);
        assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 2);
        assert_eq!(host_stats(&a), before);

        // 1. Multi-connection (`active_users > 1`): neither Store::stat nor Reader::stat caches
        // regular-file host metadata while a peer connection is open.
        {
            let b = Store::open(&dir, &[]).unwrap();
            assert_eq!(a.stat(f).unwrap().size, 2);
            let before = host_stats(&a);
            assert_eq!(a.stat(f).unwrap().size, 2);
            assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 2);
            assert_eq!(
                host_stats(&a),
                before + 2,
                "multi-connection stats must not use cached object_stats"
            );
            let mut bf = b.open_number(f, libc::O_RDWR).unwrap();
            bf.write_all(b"v2-longer").unwrap();
            assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 9);
            drop((bf, b));
        }
        assert_eq!(a.stat(f).unwrap().size, 9);
        // Alone again: re-cached.
        let before = host_stats(&a);
        assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 9);
        assert_eq!(host_stats(&a), before);

        // 2. Peer opens, modifies the host object WITHOUT any SQLite commit, and closes:
        // bumped open epoch in Commits word 1 invalidates `a`'s cached object_stats even though
        // `commits` generation did not move.
        {
            let b = Store::open(&dir, &[]).unwrap();
            let mut bf = b.open_number(f, libc::O_RDWR).unwrap();
            bf.write_all(b"v2-no-sql-commit").unwrap();
            drop((bf, b));
        }
        assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 16);
        assert_eq!(a.stat(f).unwrap().size, 16);
        let before = host_stats(&a);
        assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 16);
        assert_eq!(host_stats(&a), before);

        // 3. DocumentsProvider writer (`HOST_WRITERS`) bypasses stat caching while fd is open.
        let mut changes = Vec::new();
        let mut host_fd = {
            let b = Store::open(&dir, &[]).unwrap();
            crate::vfs::browse::open_write(
                &b,
                b"/home/alice",
                b"/home/alice/doc.txt",
                false,
                false,
                &mut changes,
            )
            .unwrap()
        };
        assert_eq!(a.stat(f).unwrap().size, 16);
        host_fd.write_all(b"v3-provider-write").unwrap();
        assert_eq!(a.stat(f).unwrap().size, 17);
        assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 17);
        drop(host_fd);
        {
            let b = Store::open(&dir, &[]).unwrap();
            crate::vfs::browse::written(&b, b"/home/alice", b"/home/alice/doc.txt", &mut changes)
                .unwrap();
        }
        assert_eq!(a.stat(f).unwrap().size, 17);
        let before = host_stats(&a);
        assert_eq!(a.meta().reader().unwrap().stat(f).unwrap().size, 17);
        assert_eq!(host_stats(&a), before);

        // 4. Foreign SQLite commit invalidates the whole cache.
        {
            let b = Store::open(&dir, &[]).unwrap();
            b.set_mode(f, 0o600).unwrap();
            drop(b);
        }
        assert!(a.meta().reader().is_none());
        assert_eq!(a.stat(f).unwrap().mode & 0o7777, 0o600);

        drop((file, a));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_rotates_generations_incrementally_and_isolates_negative_dentries() {
        let mut cache = Cache::default();

        // Fill generation 0 to just below rotation, then push over GEN_MAX_ENTRIES.
        for i in 0..Cache::GEN_MAX_ENTRIES {
            let name = format!("f{i}").into_bytes();
            let (pos, neg) = cache.insert_dentry(ROOT, name, Some(i as Ino + 10));
            assert!(neg.is_none());
            if i + 1 < Cache::GEN_MAX_ENTRIES {
                assert!(pos.is_none());
            } else {
                assert!(pos.is_some());
            }
        }
        // Generation 0 rotated into `cold` (retained warm), while `hot` is now empty.
        assert_eq!(cache.hot.entries, 0);
        assert_eq!(cache.cold.entries, Cache::GEN_MAX_ENTRIES);
        assert_eq!(cache.lookup(ROOT, b"f0"), Some(Some(10)));
        assert_eq!(
            cache.lookup(ROOT, format!("f{}", Cache::GEN_MAX_ENTRIES - 1).as_bytes()),
            Some(Some(Cache::GEN_MAX_ENTRIES as Ino + 9))
        );

        // Negative dentry storm must rotate independently without evicting any positive entries.
        let mut neg_rotations = 0;
        for i in 0..(Cache::NEG_GEN_MAX_ENTRIES * 2 + 100) {
            let name = format!("missing{i}").into_bytes();
            let (pos, neg) = cache.insert_dentry(ROOT, name, None);
            assert!(pos.is_none());
            if neg.is_some() {
                neg_rotations += 1;
            }
        }
        assert_eq!(neg_rotations, 2);
        assert!(cache.neg_hot.entries < Cache::NEG_GEN_MAX_ENTRIES);
        assert_eq!(cache.neg_cold.entries, Cache::NEG_GEN_MAX_ENTRIES);
        // Oldest negative entries from generation 0 were evicted; newest remain cached.
        assert_eq!(cache.lookup(ROOT, b"missing0"), None);
        assert_eq!(
            cache.lookup(
                ROOT,
                format!("missing{}", Cache::NEG_GEN_MAX_ENTRIES * 2 + 50).as_bytes()
            ),
            Some(None)
        );
        // Positive entries in `cold` are completely untouched by negative dentry eviction.
        assert_eq!(cache.lookup(ROOT, b"f0"), Some(Some(10)));

        // Fill generation 1 past GEN_MAX_ENTRIES: generation 0 drops, generation 1 stays warm.
        for i in 0..Cache::GEN_MAX_ENTRIES {
            let name = format!("g{i}").into_bytes();
            let _ = cache.insert_dentry(ROOT, name, Some(1_000_000 + i as Ino));
        }
        assert_eq!(cache.lookup(ROOT, b"f0"), None);
        assert_eq!(cache.lookup(ROOT, b"g0"), Some(Some(1_000_000)));
        assert_eq!(cache.hot.entries, 0);
        assert_eq!(cache.cold.entries, Cache::GEN_MAX_ENTRIES);
    }

    #[test]
    fn reader_stat_releases_lock_and_bails_on_uncommitted_mutations() {
        let (s, dir) = temp_store("reader-stat-uncommitted-race");
        let (f, mut file) = s.create_file(ROOT, b"f", 0o644, 0, 0).unwrap();
        let (g, _) = s.create_file(ROOT, b"g", 0o644, 0, 0).unwrap();
        file.write_all(b"hello world").unwrap();
        s.object_modified(f);
        s.commit().unwrap();

        // Populate `rows` without populating `object_stats` by reading `attrs(f)` (and verifying
        // `stat_in` enters the unlocked miss path).
        let gen_before = s.meta.commits.get();
        let _ = s.attrs(f).unwrap();

        // Each mutation below runs inside `on_miss` AFTER `Reader` drops `Meta::lock.read()` and
        // BEFORE `stat_host_object`. Running on the same thread proves `Meta::lock.read()` was
        // released (otherwise `Meta::lock.write()` would deadlock), and `temp_store`'s 3600s delay
        // keeps `commits` unchanged while proving `Reader::stat` bails (`None`) instead of
        // returning a torn `Stat`.

        // 1. Deferred `set_mode` (chmod) mutates row + host ctime without committing.
        let r = s.meta().reader().unwrap().stat_in(f, || {
            s.set_mode(f, 0o600).unwrap();
        });
        assert_eq!(r, None, "uncommitted set_mode must make Reader::stat bail");
        assert_eq!(s.meta.commits.get(), gen_before);

        // 2. Re-populate `rows`, then run `truncate` without committing.
        let _ = s.attrs(f).unwrap();
        let r = s.meta().reader().unwrap().stat_in(f, || {
            s.truncate(f, 5).unwrap();
        });
        assert_eq!(r, None, "uncommitted truncate must make Reader::stat bail");
        assert_eq!(s.meta.commits.get(), gen_before);

        // 3. Re-populate `rows`, then run mtime-only `set_times` without committing.
        let _ = s.attrs(f).unwrap();
        let r = s.meta().reader().unwrap().stat_in(f, || {
            s.set_times(f, None, Some(FileTime::At(3_000_000_000)))
                .unwrap();
        });
        assert_eq!(r, None, "uncommitted set_times must make Reader::stat bail");
        assert_eq!(s.meta.commits.get(), gen_before);

        // 4. Re-populate `rows`, then call `object_modified` (even when `f` is absent from
        // `object_stats` and `relatime_fresh`).
        let _ = s.attrs(f).unwrap();
        let r = s.meta().reader().unwrap().stat_in(f, || {
            s.object_modified(f);
        });
        assert_eq!(r, None, "object_modified must make Reader::stat bail");
        assert_eq!(s.meta.commits.get(), gen_before);

        // 5. Re-populate `rows`, then run deferred `share` (transitions `f` to held).
        let _ = s.attrs(f).unwrap();
        let r = s.meta().reader().unwrap().stat_in(f, || {
            s.share(f, g).unwrap();
        });
        assert_eq!(r, None, "uncommitted share must make Reader::stat bail");
        assert_eq!(s.meta.commits.get(), gen_before);

        // 6. Without a racing mutation, the unlocked miss succeeds with accurate metadata.
        let _ = s.attrs(f).unwrap();
        let st = s.meta().reader().unwrap().stat_in(f, || {}).unwrap();
        assert_eq!((st.mode & 0o7777, st.size), (0o600, 5));

        drop((file, s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_short_skips_reaper_and_batches_host_writes_with_single_sync() {
        let (s, dir) = temp_store("open-short-batch");
        // Seed one file so meta.db-wal exists when the store reopens exclusively.
        let (_, mut f) = s.create_file(ROOT, b"seed", 0o644, 0, 0).unwrap();
        f.write_all(b"seed").unwrap();
        drop(f);
        drop(s);

        crate::with_store(&dir, |store| {
            assert!(
                store.reaper.borrow().is_none(),
                "open_short must not spawn a reaper thread"
            );
            let syncs_after_open = store.meta.syncs.load(Ordering::Relaxed);
            assert_eq!(syncs_after_open, 1, "exclusive open syncs metadata once");

            crate::write_file_in(store, "/etc/a", b"alpha", 0o644, false, 0, 0)?;
            crate::write_file_in(store, "/etc/b", b"beta", 0o755, true, 1000, 1000)?;
            // No-op overwrite=false on an existing file does not disturb content or sync.
            crate::write_file_in(store, "/etc/a", b"changed", 0o644, false, 0, 0)?;
            assert_eq!(crate::read_file_in(store, "/etc/a")?, b"alpha");
            assert_eq!(crate::read_file_in(store, "/etc/b")?, b"beta");
            assert_eq!(
                crate::read_file_in(store, "/etc/missing"),
                Err(Errno::ENOENT)
            );

            // A failing step (obstructed path) must leave prior committed writes intact.
            let etc = store.lookup(ROOT, b"etc")?.unwrap();
            store.symlink(etc, b"blocked", b"/nonexistent", 0, 0)?;
            store.commit()?;
            assert_eq!(
                crate::write_file_in(store, "/etc/blocked/file", b"x", 0o644, true, 0, 0),
                Err(Errno::ENOTDIR)
            );
            crate::write_file_in(store, "/etc/c", b"gamma", 0o644, true, 0, 0)?;

            // All writes committed without extra WAL fdatasyncs.
            assert_eq!(store.meta.syncs.load(Ordering::Relaxed), syncs_after_open);
            assert!(store.pending.get().is_none());

            // Unlinking a file still reaps its host object inline without a reaper thread.
            let doomed_ino = store.lookup(etc, b"c")?.unwrap();
            assert!(dir.join("objects").join(doomed_ino.to_string()).exists());
            store.unlink(etc, b"c")?;
            store.commit()?;
            assert!(!dir.join("objects").join(doomed_ino.to_string()).exists());
            Ok(())
        })
        .unwrap();

        // Reopen and verify all prior steps persisted cleanly.
        assert_eq!(crate::read_file(&dir, "/etc/a").unwrap(), b"alpha");
        assert_eq!(crate::read_file(&dir, "/etc/b").unwrap(), b"beta");
        assert_eq!(crate::read_file(&dir, "/etc/c"), Err(Errno::ENOENT));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_listing_serves_positive_and_negative_dentry_lookups_until_mutated() {
        let (s, dir) = temp_store("readdir-dentry-warm");
        let sub = s.mkdir(ROOT, b"big", 0o755, 0, 0).unwrap();
        let (a_ino, _) = s.create_file(sub, b"alpha", 0o644, 0, 0).unwrap();
        let (m_ino, _) = s.create_file(sub, b"middle", 0o644, 0, 0).unwrap();
        let (z_ino, _) = s.create_file(sub, b"zeta", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        drop(s);

        // Reopen with a completely cold cache.
        let s = Store::open(&dir, &[]).unwrap();
        {
            let reader = s.meta().reader().unwrap();
            assert_eq!(reader.lookup(sub, b"alpha"), None);
            assert_eq!(reader.lookup(sub, b"missing"), None);
        }

        // One readdir populates `listings[sub]` and serves both hits and misses without SQLite.
        let entries = s.readdir(sub).unwrap();
        assert_eq!(entries.len(), 3);
        {
            let reader = s.meta().reader().unwrap();
            assert_eq!(reader.lookup(sub, b"alpha"), Some(Some(a_ino)));
            assert_eq!(reader.lookup(sub, b"middle"), Some(Some(m_ino)));
            assert_eq!(reader.lookup(sub, b"zeta"), Some(Some(z_ino)));
            assert_eq!(reader.lookup(sub, b"missing"), Some(None));
            assert_eq!(reader.lookup(sub, b"aaa"), Some(None));
            assert_eq!(reader.lookup(sub, b"zzz"), Some(None));
        }

        // Creating a file invalidates `listings[sub]`: the new file is visible and old uncached
        // misses fall back instead of returning stale negative results.
        let (b_ino, _) = s.create_file(sub, b"beta", 0o644, 0, 0).unwrap();
        {
            let reader = s.meta().reader().unwrap();
            assert_eq!(reader.lookup(sub, b"beta"), Some(Some(b_ino)));
            assert_eq!(reader.lookup(sub, b"alpha"), None);
            assert_eq!(reader.lookup(sub, b"missing"), None);
        }

        // Re-listing warms the updated set, and unlinking invalidates it again.
        assert_eq!(s.readdir(sub).unwrap().len(), 4);
        assert_eq!(
            s.meta().reader().unwrap().lookup(sub, b"beta"),
            Some(Some(b_ino))
        );
        s.unlink(sub, b"middle").unwrap();
        assert_eq!(s.meta().reader().unwrap().lookup(sub, b"middle"), None);
        assert_eq!(s.lookup(sub, b"middle").unwrap(), None);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_prefills_plain_rows_and_symlink_targets_without_skipping_acls_or_shared() {
        let (s, dir) = temp_store("readdir-prefill-rows");
        let sub = s.mkdir(ROOT, b"dir", 0o755, 0, 0).unwrap();
        let (reg, _) = s.create_file(sub, b"plain", 0o644, 1000, 1000).unwrap();
        let link = s.symlink(sub, b"sym", b"/target/path", 0, 0).unwrap();
        let (acl_ino, _) = s.create_file(sub, b"with_acl", 0o644, 0, 0).unwrap();
        let acl_val = acl::acl_encode(&[
            (0x01, 6, u32::MAX),
            (0x02, 4, 1234),
            (0x04, 4, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 4, u32::MAX),
        ]);
        s.set_xattr(acl_ino, ACL_ACCESS, &acl_val, false, false)
            .unwrap();
        let (src, _) = s.create_file(sub, b"shared_src", 0o644, 0, 0).unwrap();
        let (dst, _) = s.create_file(sub, b"shared_dst", 0o644, 0, 0).unwrap();
        assert!(s.try_share(src, dst).unwrap());
        s.commit().unwrap();
        drop(s);

        // Cold reopen: one readdir warms plain rows and symlink targets for no-BKL Reader,
        // while leaving ACL and shared inodes uncached so they take the full join query.
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.readdir(sub).unwrap().len(), 5);
        {
            let reader = s.meta().reader().unwrap();
            let reg_attrs = reader.attrs(reg).expect("plain file row warmed by readdir");
            assert_eq!(reg_attrs.uid, 1000);
            assert_eq!(reg_attrs.gid, 1000);
            let link_attrs = reader.attrs(link).expect("symlink row warmed by readdir");
            assert_eq!(link_attrs.size, b"/target/path".len() as u64);
            assert_eq!(reader.readlink(link), Some(b"/target/path".as_slice()));
            assert!(reader.attrs(acl_ino).is_none());
            assert!(reader.attrs(dst).is_none());
        }

        // Direct stat on ACL and shared inodes still decodes their full metadata.
        let acl_st = s.stat(acl_ino).unwrap();
        assert!(acl_st.access_acl.is_some());
        assert!(s.held(dst).unwrap());

        // Cold stat on a plain symlink (without readdir) also warms readlink in one query.
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.stat(link).unwrap().size, b"/target/path".len() as u64);
        assert_eq!(
            s.meta().reader().unwrap().readlink(link),
            Some(b"/target/path".as_slice())
        );

        // Adding an ACL to a previously plain file invalidates acl_inos so future reads see it.
        s.set_xattr(reg, ACL_ACCESS, &acl_val, false, false)
            .unwrap();
        s.commit().unwrap();
        assert!(s.stat(reg).unwrap().access_acl.is_some());

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_prefills_dir_parents_and_names_until_renamed_or_removed() {
        let (s, dir) = temp_store("readdir-prefill-dir-parents-names");
        let parent = s.mkdir(ROOT, b"parent", 0o755, 0, 0).unwrap();
        let child_a = s.mkdir(parent, b"alpha", 0o755, 0, 0).unwrap();
        let child_b = s.mkdir(parent, b"beta", 0o755, 0, 0).unwrap();
        let other = s.mkdir(ROOT, b"other", 0o755, 0, 0).unwrap();
        let (file, _) = s.create_file(parent, b"file", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        drop(s);

        // Cold reopen: one readdir(parent) prefills `parents` and `names` for S_IFDIR children.
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.meta().reader().unwrap().parent(child_a), None);
        assert_eq!(s.cached(|c| c.name_of(parent, child_a).cloned()), None);

        assert_eq!(s.readdir(parent).unwrap().len(), 3);
        {
            let reader = s.meta().reader().unwrap();
            assert_eq!(reader.parent(child_a), Some(parent));
            assert_eq!(reader.parent(child_b), Some(parent));
            assert_eq!(reader.parent(file), None);
        }
        assert_eq!(
            s.cached(|c| c.name_of(parent, child_a).cloned()),
            Some(Some(b"alpha".to_vec()))
        );
        assert_eq!(
            s.cached(|c| c.name_of(parent, child_b).cloned()),
            Some(Some(b"beta".to_vec()))
        );
        assert_eq!(s.cached(|c| c.name_of(parent, file).cloned()), None);

        // Moving child_a to `other` invalidates its cached parent and old directory's names.
        s.rename(parent, b"alpha", other, b"moved", false, false)
            .unwrap();
        assert_eq!(s.meta().reader().unwrap().parent(child_a), None);
        assert_eq!(s.cached(|c| c.name_of(parent, child_a).cloned()), None);
        assert_eq!(s.parent(child_a).unwrap(), other);
        assert_eq!(s.name_of(other, child_a).unwrap(), Some(b"moved".to_vec()));

        // Re-listing warms child_b again; rmdir invalidates its cached parent and name.
        assert_eq!(s.readdir(parent).unwrap().len(), 2);
        assert_eq!(s.meta().reader().unwrap().parent(child_b), Some(parent));
        s.rmdir(parent, b"beta").unwrap();
        assert_eq!(s.meta().reader().unwrap().parent(child_b), None);
        assert_eq!(s.cached(|c| c.name_of(parent, child_b).cloned()), None);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accessed_updates_cached_atime_in_place_without_evicting_row() {
        let (s, dir) = temp_store("accessed-inplace-atime");
        let sub = s.mkdir(ROOT, b"sub", 0o755, 0, 0).unwrap();
        s.set_times(sub, Some(FileTime::At(1_000)), Some(FileTime::At(2_000)))
            .unwrap();
        s.commit().unwrap();
        drop(s);

        // Cold reopen: readdir(ROOT) warms `sub`'s row and parent in the cache.
        let s = Store::open(&dir, &[]).unwrap();
        let _ = s.readdir(ROOT).unwrap();
        {
            let reader = s.meta().reader().unwrap();
            assert_eq!(reader.attrs(sub).unwrap().atime_ns, 1_000);
            assert_eq!(reader.parent(sub), Some(ROOT));
        }

        // Store::accessed updates atime_ns in SQLite AND in place in Cache without evicting
        // `sub`'s cached row or parent pointer.
        s.accessed(sub, None, true).unwrap();
        let updated_cached = {
            let reader = s.meta().reader().unwrap();
            let attrs = reader
                .attrs(sub)
                .expect("accessed must update cached row in place rather than evicting it");
            assert_eq!(
                reader.parent(sub),
                Some(ROOT),
                "accessed must preserve cached parent pointer"
            );
            attrs.atime_ns
        };
        assert!(updated_cached > 2_000);

        // Persisted SQLite value matches the in-place cached atime_ns.
        s.commit().unwrap();
        drop(s);
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.attrs(sub).unwrap().atime_ns, updated_cached);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_obj_stat_backfills_survives_reopen_and_relatime() {
        let (s, dir) = temp_store("persisted-obj-stat-backfill");
        let sub = s.mkdir(ROOT, b"sub", 0o755, 0, 0).unwrap();
        s.set_times(sub, Some(FileTime::At(1_000)), Some(FileTime::At(2_000)))
            .unwrap();
        let (f1, mut file1) = s.create_file(sub, b"a", 0o644, 0, 0).unwrap();
        file1.write_all(b"hello world").unwrap();
        drop(file1);
        let (f2, mut file2) = s.create_file(sub, b"b", 0o644, 0, 0).unwrap();
        file2.write_all(b"second file payload").unwrap();
        drop(file2);
        let expected1 = s.stat(f1).unwrap();
        let expected2 = s.stat(f2).unwrap();
        s.commit().unwrap();
        drop(s);

        // Cold reopen #1 (simulates v1 -> v2 store with obj_size = NULL):
        // readdir warms rows, Reader::stat misses once per file and queues PendingObjStat.
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.readdir(sub).unwrap().len(), 2);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 0);

        let r1 = s.meta().reader().unwrap().stat(f1).unwrap();
        let r2 = s.meta().reader().unwrap().stat(f2).unwrap();
        assert_eq!(
            (r1.size, r1.mtime_ns, r1.ctime_ns),
            (11, expected1.mtime_ns, expected1.ctime_ns)
        );
        assert_eq!(
            (r2.size, r2.mtime_ns, r2.ctime_ns),
            (19, expected2.mtime_ns, expected2.ctime_ns)
        );
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 2);

        // Directory relatime update must NOT discard queued PendingObjStat backfills.
        s.accessed(sub, None, true).unwrap();
        s.flush_pending_obj_stats();

        // Warm Reader::stat and Store::stat now hit persisted obj_stat with 0 extra fstatat.
        let before = s.meta.host_stats.load(Ordering::Relaxed);
        assert_eq!(s.meta().reader().unwrap().stat(f1).unwrap().size, 11);
        assert_eq!(s.stat(f2).unwrap().size, 19);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), before);

        // File relatime update preserves persisted obj_size/obj_blocks.
        s.accessed(f1, None, false).unwrap();
        drop(s);

        // Cold reopen #2: 0 host fstatat calls for both Reader::stat and Store::stat!
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.readdir(sub).unwrap().len(), 2);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 0);
        let c1 = s.meta().reader().unwrap().stat(f1).unwrap();
        let c2 = s.stat(f2).unwrap();
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 0);
        assert_eq!(
            (c1.size, c1.blocks, c1.mtime_ns, c1.ctime_ns),
            (
                expected1.size,
                expected1.blocks,
                expected1.mtime_ns,
                expected1.ctime_ns
            )
        );
        assert_eq!(
            (c2.size, c2.blocks, c2.mtime_ns, c2.ctime_ns),
            (
                expected2.size,
                expected2.blocks,
                expected2.mtime_ns,
                expected2.ctime_ns
            )
        );

        // Corrupt/negative obj_size in SQLite safely falls back to host fstatat.
        s.db()
            .execute("UPDATE inodes SET obj_size = -1 WHERE ino = ?1", [f1])
            .unwrap();
        s.clear_cache(None);
        let fallback = s.stat(f1).unwrap();
        assert_eq!(fallback.size, 11);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 1);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dirty_session_files_cache_in_ram_without_persisting_obj_size() {
        let (s, dir) = temp_store("dirty-session-ram-only");
        let sub = s.mkdir(ROOT, b"sub", 0o755, 0, 0).unwrap();
        let (f, mut file) = s.create_file(sub, b"fresh", 0o644, 0, 0).unwrap();
        file.write_all(b"abcdef").unwrap();
        drop(file);
        s.commit().unwrap();

        // Warm the row via readdir, then Reader::stat misses once and queues PendingObjStat.
        let _ = s.readdir(sub).unwrap();
        let st = s.meta().reader().unwrap().stat(f).unwrap();
        assert_eq!(st.size, 6);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 1);

        // Flush populates RAM object_stats for warm Reader::stat hits, while keeping SQLite
        // obj_size NULL because `f` was created/dirty in this session.
        s.flush_pending_obj_stats();
        assert_eq!(s.meta().reader().unwrap().stat(f).unwrap().size, 6);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 1);

        let persisted: Option<i64> = s
            .db()
            .query_row("SELECT obj_size FROM inodes WHERE ino = ?1", [f], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            persisted, None,
            "dirty-in-session file must not persist obj_size"
        );

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_obj_stat_invalidates_on_every_mutation_and_peer_or_host_writer() {
        let (s, dir) = temp_store("persisted-obj-stat-invalidation");
        let make = |s: &Store, name: &[u8], body: &[u8]| -> Ino {
            let (ino, mut f) = s.create_file(ROOT, name, 0o644, 0, 0).unwrap();
            f.write_all(body).unwrap();
            s.cache_object_stat(ino, &f).unwrap();
            ino
        };
        let f_write = make(&s, b"write", b"12345");
        let f_append = make(&s, b"append", b"12345");
        let f_trunc = make(&s, b"trunc", b"12345");
        let f_mmap = make(&s, b"mmap", b"12345");
        let f_prov = make(&s, b"prov", b"12345");
        let f_host = make(&s, b"host", b"12345");
        let f_chmod = make(&s, b"chmod", b"12345");
        let f_chown = make(&s, b"chown", b"12345");
        let f_link = make(&s, b"link", b"12345");
        let f_time = make(&s, b"time", b"12345");
        let f_xattr = make(&s, b"xattr", b"12345");
        let f_flag = make(&s, b"flag", b"12345");
        let f_share_a = make(&s, b"share_a", b"12345");
        let f_share_b = make(&s, b"share_b", b"67890");
        let f_peer = make(&s, b"peer", b"12345");
        s.commit().unwrap();
        drop(s);

        let s = Store::open(&dir, &[]).unwrap();
        let sql_obj_size = |s: &Store, ino: Ino| -> Option<i64> {
            s.db()
                .query_row("SELECT obj_size FROM inodes WHERE ino = ?1", [ino], |r| {
                    r.get(0)
                })
                .unwrap()
        };

        // 1. open_object(true) clears obj_size and commits immediately before returning fd.
        assert_eq!(sql_obj_size(&s, f_write), Some(5));
        let mut wf = s.open_object(f_write, true).unwrap();
        assert_eq!(sql_obj_size(&s, f_write), None);
        assert!(
            s.pending.get().is_none(),
            "clear before write must commit immediately"
        );
        wf.write_all(b"123456789").unwrap();
        drop(wf);
        assert_eq!(s.stat(f_write).unwrap().size, 9);

        // 2. open_object_append clears obj_size immediately.
        let mut af = s.open_object_append(f_append, true).unwrap();
        assert_eq!(sql_obj_size(&s, f_append), None);
        af.write_all(b"67").unwrap();
        drop(af);
        assert_eq!(s.stat(f_append).unwrap().size, 7);

        // 3. truncate clears obj_size.
        s.truncate(f_trunc, 2).unwrap();
        assert_eq!(sql_obj_size(&s, f_trunc), None);
        assert_eq!(s.stat(f_trunc).unwrap().size, 2);

        // 4. mapping_object(_, true) clears obj_size.
        let map = s.mapping_object(f_mmap, true).unwrap().unwrap();
        assert_eq!(sql_obj_size(&s, f_mmap), None);
        drop(map);

        // 5. open_provider_object clears obj_size.
        let (pf, _) = s.open_provider_object(f_prov, false, false).unwrap();
        assert_eq!(sql_obj_size(&s, f_prov), None);
        drop(pf);

        // 6. host_opened clears obj_size and bypasses persisted stats while open.
        s.host_opened(f_host, b"/host").unwrap();
        assert_eq!(sql_obj_size(&s, f_host), None);
        let before = s.meta.host_stats.load(Ordering::Relaxed);
        assert_eq!(s.stat(f_peer).unwrap().size, 5);
        assert_eq!(
            s.meta.host_stats.load(Ordering::Relaxed),
            before + 1,
            "active HOST_WRITERS must bypass persisted obj_stat"
        );
        s.host_closed(b"/host");

        // 7. chmod / chown / link / unlink / set_times / set_xattr / set_flags / share+unshare.
        s.set_mode(f_chmod, 0o600).unwrap();
        assert_eq!(sql_obj_size(&s, f_chmod), None);
        s.set_owner(f_chown, Some(1000), None, false).unwrap();
        assert_eq!(sql_obj_size(&s, f_chown), None);
        s.link(ROOT, b"link2", f_link).unwrap();
        assert_eq!(sql_obj_size(&s, f_link), None);
        s.set_times(f_time, None, Some(FileTime::At(42_000_000_000)))
            .unwrap();
        assert_eq!(sql_obj_size(&s, f_time), None);
        assert_eq!(s.stat(f_time).unwrap().mtime_ns, 42_000_000_000);
        s.set_xattr(f_xattr, b"user.k", b"v", false, false).unwrap();
        assert_eq!(sql_obj_size(&s, f_xattr), None);
        s.set_flags(f_flag, inode_flags::NOATIME).unwrap();
        assert_eq!(sql_obj_size(&s, f_flag), None);
        assert!(s.try_share(f_share_a, f_share_b).unwrap());
        assert_eq!(sql_obj_size(&s, f_share_a), None);
        assert_eq!(sql_obj_size(&s, f_share_b), None);

        // 8. Second open connection (Store::open_short) bypasses persisted obj_stat and does
        // not backfill SQLite.
        s.commit().unwrap();
        let peer = Store::open_short(&dir).unwrap();
        let before = s.meta.host_stats.load(Ordering::Relaxed);
        assert_eq!(s.stat(f_peer).unwrap().size, 5);
        assert_eq!(
            s.meta.host_stats.load(Ordering::Relaxed),
            before + 1,
            "multi-connection store must bypass persisted obj_stat"
        );
        assert_eq!(peer.stat(f_write).unwrap().size, 9);
        peer.flush_pending_obj_stats();
        assert_eq!(
            sql_obj_size(&peer, f_write),
            None,
            "open_short must not backfill SQLite"
        );
        drop(peer);
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_obj_stat_cleared_on_unclean_reboot_and_kept_on_clean_reboot() {
        let (s, dir) = temp_store("persisted-obj-stat-reboot");
        let (f, mut file) = s.create_file(ROOT, b"file", 0o644, 0, 0).unwrap();
        file.write_all(b"payload").unwrap();
        s.cache_object_stat(f, &file).unwrap();
        drop(file);
        s.commit().unwrap();
        s.meta().sync_metadata().unwrap();
        let commits = s.meta.commits.get();
        drop(s);

        // 1. Clean reboot (different boot token, durable_mark == commits + 1): preserves obj_size.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("lock"))
            .unwrap();
        lock.write_all_at(b"00000000-0000-0000-0000-000000000000", BOOT_TOKEN_OFFSET)
            .unwrap();
        lock.write_all_at(&(commits + 1).to_le_bytes(), DURABLE_MARK_OFFSET)
            .unwrap();
        drop(lock);

        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 0);
        assert_eq!(s.stat(f).unwrap().size, 7);
        assert_eq!(
            s.meta.host_stats.load(Ordering::Relaxed),
            0,
            "clean reboot must preserve persisted obj_size"
        );
        drop(s);

        // 2. Unclean reboot (different boot token, durable_mark == 0): clears obj_size.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("lock"))
            .unwrap();
        lock.write_all_at(b"11111111-1111-1111-1111-111111111111", BOOT_TOKEN_OFFSET)
            .unwrap();
        lock.write_all_at(&0u64.to_le_bytes(), DURABLE_MARK_OFFSET)
            .unwrap();
        drop(lock);

        let s = Store::open(&dir, &[]).unwrap();
        let persisted: Option<i64> = s
            .db()
            .query_row("SELECT obj_size FROM inodes WHERE ino = ?1", [f], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            persisted, None,
            "unclean reboot must clear persisted obj_size"
        );
        assert_eq!(s.stat(f).unwrap().size, 7);
        assert_eq!(s.meta.host_stats.load(Ordering::Relaxed), 1);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn row_query_populates_dir_parents_and_readdir_shares_arc() {
        let (s, dir) = temp_store("row-parents-and-arc-readdir");
        let a = s.mkdir(ROOT, b"a", 0o755, 0, 0).unwrap();
        let b = s.mkdir(a, b"b", 0o755, 0, 0).unwrap();
        let c = s.mkdir(b, b"c", 0o755, 0, 0).unwrap();
        let acl_dir = s.mkdir(b, b"acl_dir", 0o755, 0, 0).unwrap();
        let acl_val = acl::acl_encode(&[
            (0x01, 7, u32::MAX),
            (0x02, 5, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 5, u32::MAX),
            (0x20, 5, u32::MAX),
        ]);
        s.set_xattr(acl_dir, ACL_ACCESS, &acl_val, false, false)
            .unwrap();
        let (f, _) = s.create_file(b, b"f", 0o644, 0, 0).unwrap();
        s.commit().unwrap();
        drop(s);

        // Cold reopen: query_plain_row (`c`) and query_row_with_target (`acl_dir`) both populate
        // `Cache::parents` for directories, while non-directories (`f`) do not.
        let s = Store::open(&dir, &[]).unwrap();
        assert_eq!(s.cached(|cache| cache.parent(c)), None);
        assert_eq!(s.cached(|cache| cache.parent(acl_dir)), None);
        assert!(s.attrs(c).unwrap().is_dir());
        assert_eq!(s.cached(|cache| cache.parent(c)), Some(b));
        assert_eq!(s.parent(c), Ok(b));

        assert!(s.attrs(acl_dir).unwrap().is_dir());
        assert_eq!(s.cached(|cache| cache.parent(acl_dir)), Some(b));
        assert_eq!(s.parent(acl_dir), Ok(b));

        assert!(!s.attrs(f).unwrap().is_dir());
        assert_eq!(s.cached(|cache| cache.parent(f)), None);

        // Store::readdir shares the cached `Arc<[DirEntry]>` without deep cloning on hits.
        let list1 = s.readdir(b).unwrap();
        let list2 = s.readdir(b).unwrap();
        assert!(Arc::ptr_eq(&list1.clone().into_arc(), &list2.into_arc()));
        assert_eq!(list1.len(), 3);

        // Mutating the directory invalidates the cached listing so a fresh Arc is built.
        s.unlink(b, b"f").unwrap();
        let list3 = s.readdir(b).unwrap();
        assert!(!Arc::ptr_eq(&list1.into_arc(), &list3.clone().into_arc()));
        assert_eq!(list3.len(), 2);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_open_and_inode_times_use_persisted_obj_stat_and_fallback_on_dirty_unlink_clone() {
        let (s, dir) = temp_store("stat-open-persisted");
        let make = |s: &Store, name: &[u8], body: &[u8]| -> Ino {
            let (ino, mut f) = s.create_file(ROOT, name, 0o644, 0, 0).unwrap();
            f.write_all(body).unwrap();
            s.cache_object_stat(ino, &f).unwrap();
            ino
        };
        let clean = make(&s, b"clean", b"hello world");
        let dirty = make(&s, b"dirty", b"12345");
        let unlinked = make(&s, b"unlinked", b"abcdef");
        let share_src = make(&s, b"share_src", b"shared-body");
        let share_dst = make(&s, b"share_dst", b"old");
        s.commit().unwrap();
        drop(s);

        let s = Store::open(&dir, &[]).unwrap();
        let open_stats = |s: &Store| s.meta.open_stats.load(Ordering::Relaxed);
        let accessed_stats = |s: &Store| s.meta.accessed_stats.load(Ordering::Relaxed);

        // 1. Clean persisted file: stat_open and accessed(Some(&file)) skip host fstat.
        let clean_fd = s.open_object_readonly(clean).unwrap();
        let expected_host = appine_hal::fstat(clean_fd.as_raw_fd()).unwrap();
        let st = s.stat_open(clean, &clean_fd).unwrap();
        assert_eq!(
            open_stats(&s),
            0,
            "clean stat_open must serve persisted obj_stat"
        );
        assert_eq!(st.size, expected_host.st_size as u64);
        assert_eq!(st.blocks, Some(expected_host.st_blocks as u64));

        let before_acc = accessed_stats(&s);
        s.accessed(clean, Some(&clean_fd), true).unwrap();
        assert_eq!(
            accessed_stats(&s),
            before_acc,
            "clean inode_times(Some(&file)) must serve persisted timestamps without fstat"
        );

        // Commit deferred atime transaction before opening a peer connection on the same thread.
        s.commit().unwrap();

        // 2. Peer connection disables persisted obj_stat fast path in stat_open.
        {
            let peer = Store::open(&dir, &[]).unwrap();
            let before = open_stats(&s);
            let st_peer = s.stat_open(clean, &clean_fd).unwrap();
            assert_eq!(open_stats(&s), before + 1);
            assert_eq!(st_peer.size, 11);
            drop(peer);
        }

        // 3. Writable open clears persisted obj_stat so stat_open reflects new host size.
        let mut dirty_fd = s.open_object(dirty, true).unwrap();
        dirty_fd.write_all(b"1234567890").unwrap();
        let before = open_stats(&s);
        let st_dirty = s.stat_open(dirty, &dirty_fd).unwrap();
        assert_eq!(open_stats(&s), before + 1);
        assert_eq!(st_dirty.size, 10);

        // 4. Unlinking while open clears nlink and persisted obj_stat; stat_open falls back.
        let unlinked_fd = s.open_object_readonly(unlinked).unwrap();
        s.unlink(ROOT, b"unlinked").unwrap();
        let before = open_stats(&s);
        let st_unlinked = s.stat_open(unlinked, &unlinked_fd).unwrap();
        assert_eq!(open_stats(&s), before + 1);
        assert_eq!(st_unlinked.nlink, 0);
        assert_eq!(st_unlinked.size, 6);

        // 5. Cloning/sharing marks both files held and clears persisted obj_stat.
        assert!(s.try_share(share_src, share_dst).unwrap());
        let dst_fd = s.open_object_readonly(share_dst).unwrap();
        let before = open_stats(&s);
        let st_shared = s.stat_open(share_dst, &dst_fd).unwrap();
        assert_eq!(open_stats(&s), before + 1);
        assert_eq!(st_shared.size, b"shared-body".len() as u64);

        // 6. Ephemeral tmpfs regular file always stats host fd.
        let tmp_root = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
        let (eph, mut eph_fd) = s.create_file(tmp_root, b"eph", 0o644, 0, 0).unwrap();
        eph_fd.write_all(b"tmpdata").unwrap();
        let before = open_stats(&s);
        let st_eph = s.stat_open(eph, &eph_fd).unwrap();
        assert_eq!(open_stats(&s), before + 1);
        assert_eq!(st_eph.size, 7);

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xattr_inos_lists_distinct_persistent_inodes_only() {
        let (s, dir) = temp_store("xattr-inos");
        assert!(s.xattr_inos().unwrap().is_empty());

        let (a, _) = s.create_file(ROOT, b"a", 0o644, 0, 0).unwrap();
        let (b, _) = s.create_file(ROOT, b"b", 0o644, 0, 0).unwrap();
        let (_c, _) = s.create_file(ROOT, b"c", 0o644, 0, 0).unwrap();
        s.set_xattr(a, b"user.one", b"1", false, false).unwrap();
        s.set_xattr(a, b"user.two", b"2", false, false).unwrap();
        s.set_xattr(b, b"user.only", b"3", false, false).unwrap();

        // Ephemeral tmpfs xattrs must not appear in persistent xattr_inos.
        let tmp = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
        let (eph, _) = s.create_file(tmp, b"e", 0o644, 0, 0).unwrap();
        s.set_xattr(eph, b"user.tmp", b"x", false, false).unwrap();

        assert_eq!(s.xattr_inos().unwrap(), HashSet::from([a, b]));
        s.remove_xattr(b, b"user.only").unwrap();
        assert_eq!(s.xattr_inos().unwrap(), HashSet::from([a]));

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn can_reuse_readonly_mapping_fd_rejects_modified_and_writably_mapped_files() {
        let (s, dir) = temp_store("ro-map-reuse");
        let (clean, mut f) = s.create_file(ROOT, b"libclean.so", 0o755, 0, 0).unwrap();
        f.write_all(b"clean-elf-bytes").unwrap();
        drop(f);
        let (mutated, mut g) = s.create_file(ROOT, b"libmut.so", 0o755, 0, 0).unwrap();
        g.write_all(b"mut-elf-bytes").unwrap();
        drop(g);
        let (mapped, mut h) = s.create_file(ROOT, b"libmap.so", 0o755, 0, 0).unwrap();
        h.write_all(b"map-elf-bytes").unwrap();
        drop(h);
        drop(s);

        // Reopen cleanly as a fresh session (matching installed rootfs libraries).
        let s = Store::open(&dir, &[]).unwrap();
        assert!(s.can_reuse_readonly_mapping_fd(clean));
        assert!(s.can_reuse_readonly_mapping_fd(mutated));
        assert!(s.can_reuse_readonly_mapping_fd(mapped));

        // Same-jiffy in-place write or writable open immediately invalidates reuse/caching.
        s.object_modified(mutated);
        assert!(!s.can_reuse_readonly_mapping_fd(mutated));
        assert!(s.can_reuse_readonly_mapping_fd(clean));

        // Writable MAP_SHARED immediately invalidates reuse/caching.
        let _pin = s.mapping_object(mapped, true).unwrap();
        assert!(!s.can_reuse_readonly_mapping_fd(mapped));

        // Ephemeral tmpfs files are never eligible.
        let tmp = s.create_ephemeral_dir(0o755, 0, 0).unwrap();
        let (eph, _) = s.create_file(tmp, b"tmp.so", 0o755, 0, 0).unwrap();
        assert!(!s.can_reuse_readonly_mapping_fd(eph));

        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }
}
