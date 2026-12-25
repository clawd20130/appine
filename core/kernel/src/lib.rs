//! The Appine kernel layer: the Linux user-space ABI implemented in-process (design doc §3 and
//! each module's map).
//!
//! Every guest thread runs on its own host thread, and the kernel layer is protected by one big
//! kernel lock; through [`Machine`] the host starts processes and opens consoles (the Android
//! terminal tabs, `appine-run`). The root filesystem is the inode store.

pub mod audio;
mod bpf;
mod bug;
mod cell;
mod cgroup;
mod coredump;
mod cred;
mod dbt_cache;
mod debug;
mod direct_arena;
pub mod display;
pub mod dmabuf;
pub mod errno;
mod fd;
mod forward;
mod futex;
pub mod gpu;
mod inittab;
mod ipc;
mod itimer;
mod kernel;
mod klog;
mod loadavg;
mod loader;
mod locks;
mod machine;
mod mm;
mod native;
mod net;
mod netconf;
mod netdev;
mod netns;
mod nft;
mod nsproxy;
mod oom;
mod origdst;
mod pidns;
mod pipe;
mod portmap;
mod process;
mod pseudo;
mod ptrace;
mod rawicmp;
mod route;
mod seccomp;
mod signal;
mod stub;
mod syscall;
mod task;
mod terminal;
mod traffic;
mod tty;
mod uaccess;
mod unix;
mod vdso;
pub mod vfs;
mod watchdog;

pub use appine_engine::DbtStats;
pub use appine_hal::net::Route as HostRoute;
pub use bug::{KillReason, KillReport};
pub use direct_arena::is_supported as direct_arena_supported;
pub use inittab::Power;
pub use loader::LoadError;
pub use machine::{HostPoll, Machine, MachineOptions, SHUTDOWN_TIMEOUT, Stdio, run};
pub use native::is_supported as native_supported;
pub use portmap::ListenEvent;
pub use process::{ExitStatus, RunError, RunOptions, RunReport, Signal, Tier};
pub use terminal::{ConsoleForeground, ConsoleForegroundKey, ConsoleRead, Terminal};
pub use vfs::export::{BackupDistro, BackupValidationError, ExportReport};
pub use watchdog::Stall;

use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use errno::Errno;
use vfs::import::ImportReport;
use vfs::store::Store;

/// Creates a new inode store in host directory `store` and imports a rootfs tar.gz into it (the
/// android/setup map).
///
/// Returns `EEXIST` when the directory already holds a store. If the import fails the store stays
/// empty.
pub fn import_rootfs(store: &Path, tarball: &Path) -> Result<ImportReport, Errno> {
    bug::host_call("import_rootfs", || {
        let file = std::fs::File::open(tarball)
            .map_err(|e| Errno(e.raw_os_error().unwrap_or(Errno::EIO.0)))?;
        let cancel = AtomicBool::new(false);
        import_rootfs_in(store, file, &cancel, |_| {})
    })
    .unwrap_or(Err(Errno::EIO))
}

/// Creates a new inode store in host directory `store` and streams a rootfs `.tar.gz` archive from
/// `reader`, checking `cancel` mid-stream and reporting compressed bytes read to `on_progress`.
pub fn import_rootfs_reader(
    store: &Path,
    reader: impl Read,
    cancel: &AtomicBool,
    on_progress: impl FnMut(u64),
) -> Result<ImportReport, Errno> {
    bug::host_call("import_rootfs_reader", || {
        import_rootfs_in(store, reader, cancel, on_progress)
    })
    .unwrap_or(Err(Errno::EIO))
}

fn import_rootfs_in(
    store: &Path,
    reader: impl Read,
    cancel: &AtomicBool,
    on_progress: impl FnMut(u64),
) -> Result<ImportReport, Errno> {
    let store = Store::create(store)?;
    store.transaction(|store| {
        let report = vfs::import::import_tar_gz_cancellable(
            store,
            std::io::BufReader::new(reader),
            cancel,
            on_progress,
        )?;
        vfs::dev::ensure_dev_nodes(store)?;
        Ok(report)
    })
}

/// Streams a stopped inode store at `store` as a PAX `.tar.gz` backup archive into `writer`.
pub fn export_rootfs(
    store: &Path,
    writer: impl Write,
    cancel: &AtomicBool,
    on_progress: impl FnMut(u64, u64, u64),
) -> Result<ExportReport, Errno> {
    bug::host_call("export_rootfs", || {
        let store = Store::open_short(store)?;
        vfs::export::export_tar_gz(&store, writer, cancel, on_progress)
    })
    .unwrap_or(Err(Errno::EIO))
}

/// Validates an imported backup store before publication, returning its detected distribution or a
/// structured validation error.
pub fn validate_backup_store(store: &Path) -> Result<BackupDistro, BackupValidationError> {
    bug::host_call("validate_backup_store", || {
        let store = Store::open_short(store).map_err(BackupValidationError::Io)?;
        vfs::export::validate_imported_store(&store)
    })
    .unwrap_or(Err(BackupValidationError::Io(Errno::EIO)))
}

/// Writes the inode store in host directory `store` (along with the whole host filesystem it is on)
/// to disk: after importing the rootfs and writing the configuration, before renaming it into place
/// (the android/setup map). Otherwise after a power loss the store could be there while its objects
/// are still empty.
pub fn sync_store(store: &Path) -> Result<(), Errno> {
    let dir =
        std::fs::File::open(store).map_err(|e| Errno(e.raw_os_error().unwrap_or(Errno::EIO.0)))?;
    appine_hal::syncfs(std::os::fd::AsRawFd::as_raw_fd(&dir)).map_err(Errno)
}

fn write_file_committed(
    store: &Store,
    path: &str,
    data: &[u8],
    mode: u32,
    overwrite: bool,
    uid: u32,
    gid: u32,
) -> Result<(), Errno> {
    let r = vfs::write_file_owned(store, path.as_bytes(), data, mode, overwrite, uid, gid);
    // Commit immediately so an error on a later step in a batched session cannot roll back an
    // earlier independent write, and surface any commit failure (such as ENOSPC) on this step.
    let commit = store.commit();
    r.and(commit)
}

/// Opens the inode store once without spawning a background reaper thread and runs `f` on it
/// (for batched host configuration reads and writes such as `Rootfs.prepareStart`).
pub fn with_store<R>(store: &Path, f: impl FnOnce(&Store) -> Result<R, Errno>) -> Result<R, Errno> {
    bug::host_call("with_store", || {
        let store = Store::open_short(store)?;
        f(&store)
    })
    .unwrap_or(Err(Errno::EIO))
}

/// Writes a file on an already-open [`Store`] (from [`with_store`]) and commits any metadata
/// changes immediately without syncing the WAL. See [`vfs::write_file_owned`].
pub fn write_file_in(
    store: &Store,
    path: &str,
    data: &[u8],
    mode: u32,
    overwrite: bool,
    uid: u32,
    gid: u32,
) -> Result<(), Errno> {
    bug::host_call("write_file", || {
        write_file_committed(store, path, data, mode, overwrite, uid, gid)
    })
    .unwrap_or(Err(Errno::EIO))
}

/// Reads a regular file on an already-open [`Store`] (from [`with_store`]). See [`vfs::read_file`].
pub fn read_file_in(store: &Store, path: &str) -> Result<Vec<u8>, Errno> {
    bug::host_call("read_file", || vfs::read_file(store, path.as_bytes()))
        .unwrap_or(Err(Errno::EIO))
}

/// Writes a file in the inode store (for the host to prepare configuration files, such as
/// `/etc/profile.d/appine.sh` on first start); `path` is a guest path, and new files belong to
/// `uid` and `gid`. See [`vfs::write_file_owned`].
pub fn write_file(
    store: &Path,
    path: &str,
    data: &[u8],
    mode: u32,
    overwrite: bool,
    uid: u32,
    gid: u32,
) -> Result<(), Errno> {
    bug::host_call("write_file", || {
        let store = Store::open_short(store)?;
        write_file_committed(&store, path, data, mode, overwrite, uid, gid)
    })
    .unwrap_or(Err(Errno::EIO))
}

/// Reads a regular file in the inode store (for the host to read configuration files); `path` is
/// a guest path. See [`vfs::read_file`].
pub fn read_file(store: &Path, path: &str) -> Result<Vec<u8>, Errno> {
    bug::host_call("read_file", || {
        let store = Store::open_short(store)?;
        vfs::read_file(&store, path.as_bytes())
    })
    .unwrap_or(Err(Errno::EIO))
}

/// The host browses the store (the app's DocumentsProvider, the android/documents map): opens the
/// store a second time and calls `f` on it (the functions in [`vfs::browse`]). This works while the
/// kernel is running too: when the store is opened separately the kernel first commits its deferred
/// write transaction, so what is seen is up to date; while this connection is open the kernel no
/// longer defers commits, so it is closed after every use rather than kept open.
pub fn browse<R>(store: &Path, f: impl FnOnce(&Store) -> Result<R, Errno>) -> Result<R, Errno> {
    bug::host_call("browse", || {
        let store = Store::open_short(store)?;
        f(&store)
    })
    .unwrap_or(Err(Errno::EIO))
}

/// The host modifies the store (the app's DocumentsProvider creating, deleting, renaming, moving,
/// writing): opens the store a second time like [`browse`], and `f` records what it changed in
/// `changes` ([`vfs::browse::Change`]). After the store is closed (committed), they are handed to
/// the running kernel that uses the same store, which reports inotify events
/// ([`machine::store_changed`]): programs watching in the guest learn that the Files app changed
/// something. On an error midway, what was already done is handed over all the same.
pub fn browse_changing<R>(
    store: &Path,
    f: impl FnOnce(&Store, &mut Vec<vfs::browse::Change>) -> Result<R, Errno>,
) -> Result<R, Errno> {
    bug::host_call("browse", || {
        let mut changes = Vec::new();
        let r = Store::open_short(store).and_then(|s| f(&s, &mut changes));
        machine::store_changed(store, &changes);
        r
    })
    .unwrap_or(Err(Errno::EIO))
}
