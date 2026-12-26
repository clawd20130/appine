//! The kernel layer's global state, the big kernel lock and the unified wait mechanism (the
//! kernel/process map).
//!
//! All guest threads share one [`Kernel`], protected by one big kernel lock (BKL): held while
//! handling syscalls and delivering signals, not held while running guest code, and released
//! before waiting. Kernel objects are shared among themselves through `Rc`/`RefCell` and are
//! accessed only while holding the BKL; the only exception is a thread's own [`TaskState`], which
//! only the thread it belongs to accesses, and which stays borrowed even while waiting. Neither
//! `Rc` counts nor `RefCell` borrow flags are atomic, so without the BKL not even clone or drop is
//! allowed: the only things that release the BKL in the middle of a syscall are the waits
//! ([`Cx::wait_on`] and the like) and [`Cx::unlocked`], whose closure must be `Send` and so cannot
//! touch kernel objects; on a panic in either place the BKL is also taken again first, so that
//! the `Rc`s dropped by the outer frames during unwinding do not change counts at the same time
//! as other threads. Kernel objects must not still be borrowed when the BKL is released either;
//! debug builds and builds with the `borrow-check` feature check this through [`crate::cell`].
//!
//! Every wait goes through the host `poll()`: each thread has an eventfd, and while waiting polls
//! it together with the host fds it waits on. Every change that might make someone else's wait
//! condition true requests a wake-up ([`request_wake_on`], [`request_wake_object`],
//! [`request_wake`]), and when the BKL is released the matching waiting threads are woken and each
//! re-checks its own condition. Changes are distinguished by channel ([`wake`]) or by object, and
//! only the waiters interested in that channel or object are woken: changes such as closing files
//! or reading and writing pipes are very frequent, and need not wake the shell waiting for
//! children in wait4 and the timer thread every time. Futexes are the exception: many threads park
//! on locks and condition variables; they wait with [`Cx::wait_alone`] and are notified directly,
//! only by FUTEX_WAKE, signals and the ending of the thread group.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Instant;

use appine_engine::DbtStats;
use appine_hal::Event;

use crate::cell::{Ref, RefCell, RefMut};
use crate::errno::Errno;
use crate::fd::{FdTable, FileRef};
use crate::futex::Futexes;
use crate::mm::Mm;
use crate::process::{CpuTime, ExitStatus, ThreadGroup, Tier};
use crate::task::{Task, TaskState};
use crate::tty::{Tty, TtyOutput};
use crate::uaccess::UserSlice;
use crate::vfs::store::Ino;
use crate::vfs::{Node, Vfs};

/// Thread ID; the thread group ID (pid) is the tid of the group's first thread.
pub(crate) type Tid = i32;

/// The kernel layer's built-in init (the kernel/boot map): it only adopts orphans and reaps
/// zombies.
pub(crate) const INIT: Tid = 1;

/// The largest tid, the same as the upper bound of `pid_max` on 64-bit Linux.
pub(crate) const PID_MAX: Tid = 4 << 20;

/// Lowest value `/proc/sys/kernel/pid_max` accepts (Linux 6.1's `pid_max_min`:
/// `max(RESERVED_PIDS + 1, num_possible_cpus() * PIDS_PER_CPU_MIN)`).
pub(crate) fn pid_max_min() -> Tid {
    (crate::pidns::RESERVED_PIDS + 1).max(appine_hal::host_cpus().len() as Tid * 8)
}

/// Maximum length of the host name and domain name (`__NEW_UTS_LEN`).
pub(crate) const UTS_LEN: usize = 64;

/// Wake-up channels: waiters register which ones they are interested in ([`Cx::wait_on`]), and a
/// change wakes only the waiters interested in it.
pub(crate) mod wake {
    /// Changes on open files (pipes, sockets, PTYs, message queues...). These changes are all
    /// requested per object ([`super::request_wake_object`]): a waiter listening only on this
    /// channel is woken by changes on the objects it registered (one that registered no objects,
    /// by changes on any object) and by changes that request all channels.
    pub const FILE: u32 = 1;
    /// Everything else: setting timers, signals and so on.
    pub const OTHER: u32 = 2;
    /// Child status changes (exit, stop, continue): wait4 and waitid listen only to this.
    pub const CHILD: u32 = 4;
    /// A process the host is waiting for (started by [`crate::Machine::spawn`]) has ended:
    /// `Machine::wait` listens only to this.
    pub const WATCHED: u32 = 8;
    /// A thread has ended (execve waits for the other threads to end, shutdown waits for all
    /// threads to end).
    pub const EXITED: u32 = 16;
    /// File locks (flock, fcntl record locks and OFD locks), leases and open-file position locks
    /// (f_pos_lock) were released or changed: only the threads waiting for them listen. These
    /// used to go through the file channel, and every unlock woke every thread parked in poll or
    /// epoll.
    pub const LOCK: u32 = 32;
    /// A blocked signal became pending (one sent to the process and blocked by every thread, or
    /// one sent to a thread and blocked by it): only the threads waiting for them listen
    /// (sigtimedwait, signalfd reads, poll and epoll watching a signalfd). This used to wake every
    /// waiter: musl's fork blocks all signals around clone, and a child exiting at that moment has
    /// its SIGCHLD blocked by every thread, which a shell setting up a pipeline often runs into.
    pub const SIGNAL: u32 = 64;
    pub const ALL: u32 = FILE | OTHER | CHILD | WATCHED | EXITED | LOCK | SIGNAL;
    /// There are changes that affect only some objects ([`super::request_wake_object`]); not a
    /// channel waiters are interested in.
    pub(super) const OBJECTS: u32 = 1 << 31;

    /// An object a waiter waits on (pipe, eventfd, PTY, AF_UNIX channel...): the object's address.
    pub type Object = usize;

    /// The wake object of object `c` in a `RefCell`: the address of the value inside, the same as
    /// [`of_value`] inside the object's own methods.
    pub fn of<T>(c: &crate::cell::RefCell<T>) -> Object {
        c.as_ptr() as Object
    }

    /// Inside the object's own methods (with only `&self`): the same address as [`of`].
    pub fn of_value<T>(v: &T) -> Object {
        v as *const T as Object
    }
}

thread_local! {
    /// Events to signal, recorded while holding the BKL ([`signal_later`]).
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static SIGNALS: std::cell::RefCell<Vec<Arc<Event>>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The BKL this thread holds ([`Shared::id`]), 0 meaning none.
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// What the guest thread on this host thread entered the kernel for ([`doing`]), copied into
    /// [`Hold`] each time this thread takes a BKL.
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static DOING: std::cell::Cell<Entry> = const { std::cell::Cell::new(Entry::NONE) };
    /// This host thread's tid, read at its first BKL ([`Hold::host_tid`]).
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static HOST_TID: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    /// Wake-ups requested while this thread holds the BKL: channels ([`wake`]) and objects,
    /// processed by the same thread when it releases the BKL ([`Kernel::flush_wakeups`]).
    /// Recorded per thread rather than globally: one host process can contain several kernels
    /// (tests, the app switching kernels, [`crate::machine::store_changed`] taking another
    /// kernel's BKL when the host changed the store), each with its own BKL and waiters; kept
    /// globally, the requests would be taken and cleared when another kernel releases its lock,
    /// and the waiters here would sleep forever.
    #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
    static PENDING: std::cell::RefCell<(u32, Vec<wake::Object>)> =
        const { std::cell::RefCell::new((0, Vec::new())) };
}

// ---- Global state ----

/// Objects a [`Waiter`] listens for on [`wake::FILE`]: any object, up to two objects stored inline
/// without heap allocation or sorting, or a sorted heap slice for 3+ objects.
enum Wanted {
    Any,
    Inline([wake::Object; 2], u8),
    Many(Box<[wake::Object]>),
}

impl Wanted {
    fn from_slice(objects: Option<&[wake::Object]>) -> Self {
        match objects {
            None => Self::Any,
            Some([]) => Self::Inline([0, 0], 0),
            Some(&[a]) => Self::Inline([a, 0], 1),
            Some(&[a, b]) => Self::Inline([a, b], 2),
            Some(slice) => {
                let mut boxed = Box::<[wake::Object]>::from(slice);
                boxed.sort_unstable();
                Self::Many(boxed)
            }
        }
    }

    fn as_slice(&self) -> Option<&[wake::Object]> {
        match self {
            Self::Any => None,
            Self::Inline(arr, n) => Some(&arr[..usize::from(*n)]),
            Self::Many(boxed) => Some(boxed),
        }
    }

    fn contains(&self, obj: wake::Object) -> bool {
        match self {
            Self::Any => true,
            Self::Inline(_, 0) => false,
            Self::Inline([a, _], 1) => *a == obj,
            Self::Inline([a, b], _) => *a == obj || *b == obj,
            Self::Many(boxed) => boxed.binary_search(&obj).is_ok(),
        }
    }

    fn contains_any(&self, objects: &[wake::Object]) -> bool {
        match self {
            Self::Any => true,
            Self::Inline(_, 0) => false,
            Self::Inline([a, _], 1) => objects.contains(a),
            Self::Inline([a, b], _) => objects.iter().any(|o| *o == *a || *o == *b),
            Self::Many(boxed) => objects.iter().any(|o| boxed.binary_search(o).is_ok()),
        }
    }

    fn affects_pipe_watch_mask(&self) -> bool {
        !matches!(self, Self::Inline(_, 0))
    }
}

/// A waiting thread: its event, the channels it is interested in ([`wake`]) and the objects it
/// waits on ([`Wanted`]). One poll may watch thousands of files, so 3+ objects stay sorted for
/// binary search while 0–2 objects stay inline without heap allocation.
type Waiter = (Arc<Event>, u32, Wanted);
/// Pid 1 of a pid namespace waiting for the processes in the namespace to be reaped: the
/// namespace, the process, and the process groups that may become orphaned.
type HeldReaper = (Rc<crate::pidns::PidNs>, Rc<RefCell<ThreadGroup>>, Vec<Tid>);

/// The kernel layer's global state.
pub(crate) struct Kernel {
    /// All live threads.
    pub tasks: BTreeMap<Tid, Rc<Task>>,
    /// All thread groups, including zombies and init.
    pub groups: BTreeMap<Tid, Rc<RefCell<ThreadGroup>>>,
    /// For threads and processes in a new pid namespace, the namespace they are in
    /// ([`crate::pidns`]); removed from each level's tables when the number is no longer used.
    pid_nss: std::collections::HashMap<Tid, Rc<crate::pidns::PidNs>>,
    /// Pid 1 processes of pid namespaces that have exited and are waiting for the other processes
    /// in the namespace to be reaped.
    held_reapers: Vec<HeldReaper>,
    /// Execution engine.
    pub tier: Tier,
    /// Resolved Tier 3 native guest launch target for this machine (`None` outside
    /// [`Tier::Native`]).
    pub native_guest: Option<Arc<crate::native::HelperLaunch>>,
    /// Processes whose end the host is waiting for (started by [`crate::Machine::spawn`]): how each
    /// ended is recorded once it ends.
    pub watched: BTreeMap<Tid, Option<ExitStatus>>,
    /// Root filesystem; without it the guest sees no filesystem at all.
    pub gpu: Option<Arc<dyn crate::gpu::Renderer>>,
    /// Virtual ALSA audio card when the host supplied an audio backend.
    pub audio: Option<Arc<crate::audio::AudioCard>>,
    /// Host Wayland display backend when enabled.
    pub display: Option<Arc<dyn crate::display::DisplayBackend>>,
    /// Pinned listening AF_UNIX socket for `/run/appine/wayland-0` so [`crate::unix::Names`]'s
    /// weak entry stays live until kernel teardown.
    pub display_listener: Option<crate::syscall::SocketRef>,
    pub vfs: Option<Rc<crate::vfs::Vfs>>,
    /// The Machine is shutting down: the timer thread exits.
    pub shutting_down: bool,
    /// The sum of exited threads' Tier 1 statistics.
    pub dbt_stats: Option<DbtStats>,
    /// The total CPU time used by exited threads (`/proc/stat`).
    pub cpu: CpuTime,
    /// The number of tasks created, threads included (processes in `/proc/stat`).
    pub forks: u64,
    /// `/proc/sys/kernel/random/boot_id` of this run.
    pub boot_id: [u8; 16],
    /// All PTYs, by their devpts instance (device number) and their number within the instance; an
    /// entry becomes stale once both master and slave are closed.
    pub ptys: BTreeMap<(u64, u32), Weak<RefCell<Tty>>>,
    /// PTYs whose master the host holds ([`crate::terminal`]), by PTY number.
    pub consoles: BTreeMap<u32, crate::terminal::Console>,
    /// flock(2) locks: for each inode, the open files holding a lock and whether it is exclusive.
    /// Once an open file is closed its weak reference dies and the lock is released with it.
    pub flocks: crate::locks::Flocks,
    /// fcntl(2) record locks.
    pub locks: crate::locks::Locks,
    /// The boot-time UTS, IPC, network, cgroup and time namespaces ([`crate::nsproxy`]).
    pub init_ns: crate::nsproxy::NsProxy,
    /// Queue capacity by user, including unlinked queues held open.
    pub mq_usage: crate::syscall::MqUsage,
    /// The System V IPC objects and POSIX message queues of each IPC namespace, by namespace id;
    /// namespaces with no remaining holders are dropped ([`Kernel::collect_ipc`]).
    pub ipcs: BTreeMap<u64, (Weak<crate::nsproxy::IpcNs>, crate::ipc::Ipc)>,
    /// Shared with every [`crate::nsproxy::IpcNs`] of this kernel; set by `Drop for IpcNs` so
    /// [`Kernel::collect_ipc`] skips scanning `ipcs` when nothing dropped.
    ipc_dead: Rc<Cell<bool>>,
    /// The cgroup tree ([`crate::cgroup`]).
    pub cgroups: crate::cgroup::Cgroups,
    /// Ids of loaded eBPF programs ([`crate::bpf`]).
    pub bpf: crate::bpf::Registry,
    /// Newly created network namespaces ([`crate::nsproxy::NetNs`]): host loopback addresses still
    /// in use are avoided when allocating.
    pub(crate) net_nss: Vec<Weak<crate::nsproxy::NetNs>>,
    /// Addresses bound by AF_UNIX sockets.
    pub unix: crate::unix::Names,
    /// AF_UNIX channels with open files in their messages (for `unix::collect`).
    pub unix_inflight: Vec<Weak<RefCell<crate::unix::Channel>>>,
    /// SCM_RIGHTS held by sendmsg before the first bytes are queued.
    pub unix_sending: Vec<Weak<crate::unix::SendingRights>>,
    /// Dequeued SCM_RIGHTS being copied to a receiver's control buffer.
    pub unix_receiving: Vec<Weak<crate::unix::PendingRights>>,
    /// Named pipes (FIFOs) currently open: all opens of one inode share one pipe object.
    pub fifos: BTreeMap<Ino, Weak<RefCell<crate::pipe::Pipe>>>,
    /// The loop devices (`syscall::loopdev`).
    pub loops: crate::syscall::Loops,
    /// memfd seals (F_ADD_SEALS), keyed by inode; files not in here cannot be sealed.
    pub seals: BTreeMap<Ino, u32>,
    /// Held files whose data is being copied to an object of their own with the BKL released
    /// (`syscall::fs::make_private`): others wanting to change them wait
    /// ([`wake::LOCK`]).
    pub unsharing: std::collections::BTreeSet<Ino>,
    /// `/proc/sys/kernel/core_pattern`, `core_uses_pid` (`crate::coredump`).
    pub core_pattern: Vec<u8>,
    pub core_uses_pid: bool,
    /// Kernel log (`syscall::misc::syslog`): the four levels of `/proc/sys/kernel/printk`
    /// (console, default message, minimum console, default console), the console level saved by
    /// `SYSLOG_ACTION_CONSOLE_OFF`, and `/proc/sys/kernel/dmesg_restrict`.
    pub printk: [i32; 4],
    pub saved_console_loglevel: Option<i32>,
    pub dmesg_restrict: bool,
    /// `/proc/sys/kernel/panic`: only recorded; Appine's kernel layer has no panic (a kernel bug
    /// ends only the process that hits it).
    pub panic: i32,
    /// `/proc/sys/fs/protected_symlinks`, `protected_hardlinks` (Linux's `may_follow_link`,
    /// `may_linkat`), on by default, as systemd and Android set them.
    pub protected_symlinks: bool,
    pub protected_hardlinks: bool,
    /// `/proc/sys/kernel/unprivileged_bpf_disabled`: at 0, processes without capabilities may also
    /// use some bpf(2) commands; at 1 it cannot be changed back; at 2 (the default,
    /// `BPF_UNPRIV_DEFAULT_OFF`) root can change it to 0.
    pub unprivileged_bpf_disabled: u8,
    /// The host has booted from inittab ([`crate::Machine::boot`]): the built-in init then handles
    /// SIGTERM, SIGUSR1 and SIGUSR2 like busybox's ([`crate::Power`]); what it receives is recorded
    /// in `power` and taken by the host ([`crate::Machine::take_power`]) to shut down.
    pub init_handlers: bool,
    pub power: Option<crate::Power>,
    /// The host has started shutting down and ending all processes ([`crate::Machine::shutdown`],
    /// `kill_all`): a [`crate::Machine::boot`] still booting runs no further commands.
    pub stopping: bool,
    /// The kernel log records ([`crate::klog`]): open files of `/dev/kmsg` hold it too.
    pub klog: Rc<RefCell<crate::klog::Klog>>,
    /// `/proc/sys/fs/pipe-max-size`: the largest pipe capacity without `CAP_SYS_RESOURCE`.
    pub pipe_max_size: usize,
    /// `/proc/sys/fs/nr_open`: the fd ceiling (`RLIMIT_NOFILE` cannot exceed it).
    pub nr_open: usize,
    /// `/proc/sys/fs/mount-max`: the most mounts one mount namespace may hold (Linux's
    /// `sysctl_mount_max`); adding more is `ENOSPC`.
    pub mount_max: usize,
    /// `/proc/sys/kernel/threads-max`: the upper bound on the number of threads existing at once;
    /// it applies to root too.
    pub threads_max: usize,
    /// `/proc/sys/kernel/pid_max`: exclusive upper bound on allocated tids/pids across all pid
    /// namespaces (default [`PID_MAX`], minimum [`pid_max_min`]).
    pub pid_max: Tid,
    /// The app's memory limit and the OOM killer ([`crate::oom`]).
    pub oom: crate::oom::Oom,
    /// Guest processes the kernel layer ended (kernel bugs, host faults in the engine, the OOM
    /// killer), waiting for the app to take them ([`crate::Machine::take_kills`]).
    pub kills: RefCell<Vec<crate::bug::KillReport>>,
    /// The paths the kernel layer does not implement that the guest has reached ([`crate::stub`]);
    /// in a cell, since procfs lookups record them through a shared view.
    pub stubs: RefCell<crate::stub::Stubs>,
    /// Groups in which address spaces of the same program share Tier 1 translations
    /// ([`crate::mm::CodeGroup`]).
    pub dbt_cache: Option<Arc<crate::dbt_cache::DbtDiskCache>>,
    pub dbt_quiescent: crate::dbt_cache::QuiescentTracker,
    pub code_groups: crate::mm::CodeGroups,
    pub direct_arenas: RefCell<crate::direct_arena::ArenaOwners>,
    /// Load average ([`crate::loadavg`]).
    pub load: crate::loadavg::LoadAvg,
    /// Exits of traced threads not yet taken by the tracer's wait ([`crate::ptrace`]).
    pub trace_exits: Vec<crate::ptrace::TraceExit>,
    next_tid: Tid,
    /// Waiting threads.
    waiters: Vec<Waiter>,
    /// Waiting epoll_waits that, because of edge triggering, leave some events out of what they
    /// wait for (`syscall::poll`).
    pub edge_waiters: Vec<Arc<Event>>,
    /// Threads waiting on files watched with `EPOLLEXCLUSIVE` (the exclusive gates of
    /// `syscall::poll`), checked by the timer thread.
    pub ex_gates: Vec<crate::syscall::ExGate>,
    /// Object-to-epoll subscriptions for event-driven epoll readiness tracking (`syscall::poll`).
    pub epoll_watches: Rc<RefCell<crate::syscall::EpollWatches>>,
    /// Cached Bloom filter of `waiters` and `epoll_watches` objects for [`Kernel::pipe_watch_mask`].
    pipe_watch_cache: Cell<u64>,
    /// Shared with [`Kernel::epoll_watches`]; set whenever `waiters` or watched epoll objects change.
    pipe_watch_dirty: Rc<Cell<bool>>,
    /// Open files with `O_ASYNC` set (the fasync of `syscall::poll`).
    pub fasync: Vec<crate::syscall::Fasync>,
    /// AIO contexts with a pending poll that signals an eventfd, completed by the timer thread
    /// (`syscall::aio`).
    pub aio_polls: Vec<Weak<RefCell<crate::syscall::AioContext>>>,
    /// The ICMP taps of the network namespaces ([`crate::rawicmp`]), watched by the timer thread.
    pub icmp_taps: Vec<std::rc::Weak<crate::cell::RefCell<crate::rawicmp::Tap>>>,
    /// The `NETLINK_ROUTE` sockets, which link, address and route notifications go to
    /// (`syscall::net`, [`crate::net::Snapshot`]).
    pub rtnl_sockets: Vec<std::rc::Weak<crate::cell::RefCell<crate::net::Socket>>>,
    /// DNS stub queries being resolved by host threads: the socket each answer goes to
    /// ([`Shared::dns_answers`], `syscall::net`).
    pub dns_queries: HashMap<u64, std::rc::Weak<crate::cell::RefCell<crate::net::Socket>>>,
    /// The number of the last DNS stub query sent.
    pub dns_last: u64,
    /// File leases, by inode (`syscall::lease`).
    pub leases: BTreeMap<Ino, Vec<crate::syscall::Lease>>,
    /// `/proc/sys/fs/lease-break-time`: the most seconds to wait when breaking a lease.
    pub lease_break_time: u64,
    /// `/proc/sys/kernel/seccomp/actions_logged`: which seccomp actions are logged
    /// (`seccomp::logged`).
    pub seccomp_logged: u32,
    /// Network interface traffic counters ([`crate::traffic`]).
    pub traffic: crate::traffic::Traffic,
    /// The mapping of ports below 1024 and the guest's listeners on non-loopback addresses
    /// ([`crate::portmap`]). Socket leases also refer to it, so it is shared through Rc.
    pub portmap: std::rc::Rc<crate::cell::RefCell<crate::portmap::PortMap>>,
    /// Forwarding of connections from outside the host to published ports ([`crate::forward`]).
    pub forward: crate::forward::Forwarder,
    /// The host address that TCP connections dropped by the filter chain connect to
    /// (`syscall::net::blackhole`), created on first use.
    pub blackhole: std::cell::OnceCell<Option<Vec<u8>>>,
    /// The original destination addresses of TCP connections whose destination was rewritten by
    /// nat and that have not been accepted yet ([`crate::origdst`], `SO_ORIGINAL_DST`).
    pub orig_dst: crate::origdst::Table,
    /// Main-table routes handed over by the host ([`crate::Machine::set_routes`], taken from
    /// `LinkProperties` on Android); when None, the host's are read ([`crate::route`]).
    pub host_routes: Option<Vec<appine_hal::net::Route>>,
    /// The events taken by AIO contexts (`/proc/sys/fs/aio-nr`) and the limit (`aio-max-nr`).
    pub aio_nr: u64,
    pub aio_max_nr: u64,
    /// The namespaces each user has created per user namespace, and the limits on them
    /// (`/proc/sys/user/max_*_namespaces`).
    pub ucounts: crate::nsproxy::Ucounts,
    /// The written values of the sysctls procfs only records (`crate::pseudo::RECORDED`, by path);
    /// a missing one still has its default.
    pub sysctls: BTreeMap<&'static [u8], i64>,
    /// Backs `/proc/sys/dev/tty/legacy_tiocsti`.
    pub legacy_tiocsti: bool,
    /// `/proc/sys/kernel/modprobe` (only recorded: there are no modules).
    pub modprobe: Vec<u8>,
    /// `/proc/sys/kernel/tainted`: the taint flags written by privileged processes (Appine itself
    /// taints nothing).
    pub tainted: u64,
    /// The ratelimit of unhandled-exception reports, kernel-wide as in arm64 Linux's
    /// `arm64_show_signal` (crate::signal).
    pub unhandled_rs: crate::klog::Ratelimit,
    /// All inotify watches. Open files must report `IN_CLOSE_*` when destroyed, so it is shared
    /// through Rc.
    pub inotify: Rc<RefCell<crate::syscall::Registry>>,
    /// Per-instance eventfd ID allocator (`eventfd-id` in `/proc/<pid>/fdinfo`). Shared through
    /// `Rc` so dropping an `EventFd` returns its ID.
    pub eventfd_ids: Rc<RefCell<crate::fd::EventFdIds>>,
    /// Read-only file mappings shared by all address spaces ([`crate::mm::FileMaps`]).
    pub file_maps: crate::mm::FileMaps,
    /// Shared with [`Shared::fast`]: incremented by [`Kernel::fast_changed`] and
    /// [`Shared::fast_changed`] whenever state recorded for no-BKL syscalls may be stale.
    fast: Arc<AtomicU64>,
    /// Shared with [`Shared::consoles_out`]: lock-free lookup of host-console output channels.
    consoles_out: Arc<RwLock<BTreeMap<u32, Arc<TtyOutput>>>>,
    /// Shared with [`Shared::console_meta_epoch`]: bumped whenever `ConsoleRead` metadata
    /// (foreground pgrp, session, termios lflag, foreground task comm/args/mm) may have changed.
    console_meta_epoch: Arc<AtomicU64>,
    /// Shared with [`Shared::shutting_down`]: mirrors `self.shutting_down` for lock-free host
    /// console readers.
    shutting_down_flag: Arc<AtomicBool>,
    /// Shared with [`Shared::ovl_stat`]: generation-invalidated OverlayFS path-stat cache.
    ovl_stat: Arc<crate::syscall::fast::OverlayStatCache>,
}

// SAFETY: Kernel and the Rc/RefCell in it are accessed only while holding the BKL (the
// Shared::kernel lock), see the module docs
unsafe impl Send for Kernel {}

impl Kernel {
    pub fn new(tier: Tier) -> Kernel {
        // Record the host's CPUs before any guest thread changes the host affinity
        appine_hal::host_cpus();
        let init_ns = crate::nsproxy::NsProxy::init();
        let pipe_watch_dirty = Rc::new(Cell::new(false));
        Kernel {
            tasks: BTreeMap::new(),
            groups: BTreeMap::new(),
            pid_nss: Default::default(),
            held_reapers: Vec::new(),
            tier,
            native_guest: None,
            watched: BTreeMap::new(),
            gpu: None,
            audio: None,
            display: None,
            display_listener: None,
            vfs: None,
            shutting_down: false,
            dbt_stats: None,
            cpu: CpuTime::default(),
            forks: 0,
            boot_id: {
                let mut id = [0u8; 16];
                let _ = appine_hal::fill_random(&mut id);
                id[6] = (id[6] & 0x0f) | 0x40;
                id[8] = (id[8] & 0x3f) | 0x80;
                id
            },
            ptys: BTreeMap::new(),
            consoles: BTreeMap::new(),
            flocks: crate::locks::Flocks::default(),
            locks: crate::locks::Locks::default(),
            init_ns: init_ns.clone(),
            net_nss: Vec::new(),
            cgroups: Default::default(),
            bpf: Default::default(),
            mq_usage: Default::default(),
            ipcs: BTreeMap::from([(
                init_ns.ipc.id,
                (Rc::downgrade(&init_ns.ipc), crate::ipc::Ipc::default()),
            )]),
            ipc_dead: init_ns.ipc.dead.clone(),
            unix: Default::default(),
            unix_inflight: Vec::new(),
            unix_sending: Vec::new(),
            unix_receiving: Vec::new(),
            fifos: BTreeMap::new(),
            loops: crate::syscall::Loops::new(),
            seals: BTreeMap::new(),
            unsharing: Default::default(),
            core_pattern: b"core".to_vec(),
            core_uses_pid: false,
            // The default configuration of CONSOLE_LOGLEVEL_DEFAULT, MESSAGE_LOGLEVEL_DEFAULT and
            // CONSOLE_LOGLEVEL_MIN; no CONFIG_SECURITY_DMESG_RESTRICT
            printk: [7, 4, 1, 7],
            saved_console_loglevel: None,
            dmesg_restrict: false,
            panic: 0,
            protected_symlinks: true,
            protected_hardlinks: true,
            unprivileged_bpf_disabled: 2,
            init_handlers: false,
            power: None,
            stopping: false,
            klog: Default::default(),
            kills: Default::default(),
            stubs: Default::default(),
            pipe_max_size: crate::pipe::PIPE_MAX_SIZE,
            nr_open: crate::fd::MAX_FDS,
            mount_max: 100_000,
            threads_max: crate::process::default_threads_max(),
            pid_max: PID_MAX,
            oom: Default::default(),
            dbt_cache: None,
            dbt_quiescent: crate::dbt_cache::QuiescentTracker::new(),
            code_groups: Default::default(),
            direct_arenas: Default::default(),
            load: crate::loadavg::LoadAvg::new(Instant::now()),
            trace_exits: Vec::new(),
            next_tid: INIT + 1,
            waiters: Vec::new(),
            edge_waiters: Vec::new(),
            ex_gates: Vec::new(),
            epoll_watches: Rc::new(RefCell::new(crate::syscall::EpollWatches::new(
                pipe_watch_dirty.clone(),
            ))),
            pipe_watch_cache: Cell::new(0),
            pipe_watch_dirty,
            fasync: Vec::new(),
            aio_polls: Vec::new(),
            icmp_taps: Vec::new(),
            rtnl_sockets: Vec::new(),
            dns_queries: HashMap::new(),
            dns_last: 0,
            leases: BTreeMap::new(),
            lease_break_time: 45,
            seccomp_logged: crate::seccomp::logged::DEFAULT,
            traffic: Default::default(),
            portmap: Default::default(),
            forward: Default::default(),
            blackhole: Default::default(),
            orig_dst: Default::default(),
            host_routes: None,
            aio_nr: 0,
            aio_max_nr: 65536,
            ucounts: Default::default(),
            sysctls: BTreeMap::new(),
            legacy_tiocsti: false,
            modprobe: b"/sbin/modprobe".to_vec(),
            tainted: 0,
            unhandled_rs: Default::default(),
            inotify: Rc::default(),
            eventfd_ids: Rc::default(),
            file_maps: Default::default(),
            fast: Arc::new(AtomicU64::new(0)),
            consoles_out: Arc::new(RwLock::new(BTreeMap::new())),
            console_meta_epoch: Arc::new(AtomicU64::new(1)),
            shutting_down_flag: Arc::new(AtomicBool::new(false)),
            ovl_stat: Arc::new(crate::syscall::fast::OverlayStatCache::new()),
        }
    }

    /// Marks state recorded for no-BKL syscalls (`syscall::fast`) as stale. Called while holding
    /// the BKL from paths that hold only `&Kernel` (such as `/proc/<pid>/uid_map` and `gid_map`
    /// writes).
    pub fn fast_changed(&self) {
        self.fast.fetch_add(1, Ordering::Release);
        self.ovl_stat.invalidate();
    }

    pub(crate) fn ovl_stat(&self) -> &crate::syscall::fast::OverlayStatCache {
        &self.ovl_stat
    }

    /// Invalidates cached host-console `ConsoleRead` metadata (`password_input`, `fg_pgrp`,
    /// `fg_key`). Called under the BKL whenever termios, foreground group, process group/session,
    /// comm, args/mm, or group membership changes.
    pub(crate) fn console_meta_changed(&self) {
        self.console_meta_epoch.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn register_console_output(&self, id: u32, out: Arc<TtyOutput>) {
        self.consoles_out
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, out);
    }

    pub(crate) fn unregister_console_output(&self, id: u32) -> Option<Arc<TtyOutput>> {
        self.consoles_out
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
    }

    /// Marks shutdown for lock-free host console readers and wakes every console reader parked on
    /// its per-console event.
    pub(crate) fn close_all_consoles(&self) {
        self.shutting_down_flag.store(true, Ordering::Release);
        let outputs: Vec<Arc<TtyOutput>> = {
            let mut map = self
                .consoles_out
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *map).into_values().collect()
        };
        for out in outputs {
            out.mark_console_closed();
        }
    }

    /// Wakes every lock-free host console reader parked on its per-console event so test hooks
    /// (`Trap::HostCall`) re-check without closing any console.
    #[cfg(any(debug_assertions, feature = "test-hooks"))]
    pub(crate) fn wake_all_consoles(&self) {
        let outputs: Vec<Arc<TtyOutput>> = self
            .consoles_out
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for out in outputs {
            out.wake_host();
        }
    }

    /// Chooses the global number for a new thread or process in pid namespace `ns` (the checking
    /// part of Linux's `alloc_pid`). `set_tid` holds the numbers clone3 specified for each level,
    /// from the level of `ns` outwards: there may not be more levels than `ns` has; each number
    /// must be between 1 and pid_max, and must be 1 while the namespace has no process yet
    /// (EINVAL); `cred` must have `CAP_SYS_ADMIN` or `CAP_CHECKPOINT_RESTORE` in that level's
    /// owner (EPERM); a number already in use is EEXIST. If the global number is specified it is
    /// used, otherwise one is allocated.
    pub fn choose_pid(
        &mut self,
        ns: &Rc<crate::pidns::PidNs>,
        cred: &crate::cred::Cred,
        set_tid: &[Tid],
    ) -> Result<Tid, Errno> {
        use crate::cred::cap;
        let levels = ns.levels_from(0);
        if set_tid.len() > levels.len() {
            return Err(Errno::EINVAL);
        }
        for (n, &tid) in levels.iter().rev().zip(set_tid) {
            if !(1..self.pid_max).contains(&tid)
                || tid != 1 && n.level > 0 && n.reaper.get().is_none()
            {
                return Err(Errno::EINVAL);
            }
            if !cred.ns_capable(&n.owner, cap::SYS_ADMIN)
                && !cred.ns_capable(&n.owner, cap::CHECKPOINT_RESTORE)
            {
                return Err(Errno::EPERM);
            }
            let taken = if n.level == 0 {
                self.tasks.contains_key(&tid) || self.groups.contains_key(&tid)
            } else {
                n.find(tid).is_some()
            };
            if taken {
                return Err(Errno::EEXIST);
            }
        }
        match set_tid.get(ns.level as usize) {
            Some(&tid) => Ok(tid),
            None => self.alloc_tid(),
        }
    }

    /// Allocates a tid not taken by a thread or a thread group (zombies included): the numbers
    /// after the last one below `pid_max`, then from 300 again (Linux's `RESERVED_PIDS` in
    /// `alloc_pid`).
    pub fn alloc_tid(&mut self) -> Result<Tid, Errno> {
        let max = self.pid_max;
        let min = if max <= crate::pidns::RESERVED_PIDS {
            INIT + 1
        } else {
            crate::pidns::RESERVED_PIDS
        };
        let steps = if self.next_tid >= max {
            max - min
        } else {
            (max - self.next_tid) + self.next_tid.saturating_sub(min)
        };
        for _ in 0..steps {
            let tid = if self.next_tid >= max {
                min
            } else {
                self.next_tid
            };
            self.next_tid = tid + 1;
            if !self.tasks.contains_key(&tid) && !self.groups.contains_key(&tid) {
                return Ok(tid);
            }
        }
        Err(Errno::EAGAIN)
    }

    /// Creates an empty IPC namespace owned by user namespace `owner` (Linux's `create_ipc_ns`:
    /// all limits at their defaults). `creator` is the fsuid and fsgid of the process creating it:
    /// the root directory of the mqueue filesystem belongs to them (`mqueue_get_inode` in
    /// `mq_init_ns` takes `current_fsuid()`).
    pub fn new_ipc_ns(
        &mut self,
        owner: Rc<crate::cred::UserNs>,
        creator: (u32, u32),
    ) -> Rc<crate::nsproxy::IpcNs> {
        let ns = Rc::new(crate::nsproxy::IpcNs {
            id: crate::vfs::new_ns_id(),
            owner,
            dead: self.ipc_dead.clone(),
        });
        let ipc = crate::ipc::Ipc {
            mq_dir: crate::cell::RefCell::new(crate::syscall::MqDir::new(creator.0, creator.1)),
            ..Default::default()
        };
        let objects = (Rc::downgrade(&ns), ipc);
        self.ipcs.insert(ns.id, objects);
        ns
    }

    /// Creates a network namespace owned by user namespace `owner`: it contains only a down lo;
    /// it takes a host loopback range 127.a.b.0/24 that no namespace uses yet (a and b not both
    /// 0); the IPv4 sysctls are copied from the boot-time namespace's current ones
    /// ([`crate::netconf`]).
    pub fn new_net_ns(
        &mut self,
        owner: Rc<crate::cred::UserNs>,
    ) -> Result<Rc<crate::nsproxy::NetNs>, Errno> {
        self.net_nss.retain(|w| w.strong_count() > 0);
        let used: std::collections::HashSet<[u8; 2]> = self
            .net_nss
            .iter()
            .filter_map(|w| w.upgrade().and_then(|n| n.host_net))
            .collect();
        // 127.0.0.0/24 and 127.0.1.0/24 stay reserved for initial-namespace loopback (127.0.0.1,
        // DNS stub 127.0.0.53, Debian's 127.0.1.1); 127.255.0.0/16 is reserved for virtual
        // addresses in the boot-time namespace (crate::netns::INIT_BLOCK), and 127.254.0.0/16 for
        // connections forwarded in from outside (crate::forward::OUTSIDE_BLOCK).
        let net = (crate::netns::FIRST_BLOCK..=u16::MAX)
            .map(u16::to_be_bytes)
            .find(|n| {
                n[0] != crate::netns::INIT_BLOCK
                    && n[0] != crate::forward::OUTSIDE_BLOCK
                    && !used.contains(n)
            })
            .ok_or(Errno::ENOMEM)?;
        let devs = crate::netdev::Devices::for_new_ns(&self.init_ns.net.devs.borrow().conf);
        let ns = Rc::new(crate::nsproxy::NetNs {
            id: crate::vfs::new_ns_id(),
            owner,
            host_net: Some(net),
            lo: Default::default(),
            devs: crate::cell::RefCell::new(devs),
            nft: Default::default(),
            listeners: Default::default(),
        });
        self.net_nss.push(Rc::downgrade(&ns));
        Ok(ns)
    }

    /// All live network namespaces, the boot-time one first (for address translation,
    /// [`crate::netns::World`]).
    pub fn world(&self) -> crate::netns::World {
        let mut all = vec![self.init_ns.net.clone()];
        all.extend(self.net_nss.iter().filter_map(Weak::upgrade));
        crate::netns::World { all }
    }

    /// The objects in IPC namespace `id`.
    pub fn ipc(&self, id: u64) -> &crate::ipc::Ipc {
        &self.ipcs[&id].1
    }

    pub fn ipc_mut(&mut self, id: u64) -> &mut crate::ipc::Ipc {
        &mut self.ipcs.get_mut(&id).expect("IPC namespace in use").1
    }

    /// Whether any [`crate::nsproxy::IpcNs`] of this kernel dropped since the last [`collect_ipc`].
    #[inline]
    pub fn ipc_dead(&self) -> bool {
        self.ipc_dead.get()
    }

    /// Drops the objects of IPC namespaces with no remaining references (Linux's `free_ipc_ns`;
    /// for shared memory segments still mapped, the mappings keep the memory). Returns immediately
    /// unless an [`crate::nsproxy::IpcNs`] dropped since the last sweep.
    pub fn collect_ipc(&mut self) {
        while self.ipc_dead.get() {
            self.ipc_dead.set(false);
            self.ipcs.retain(|_, (ns, _)| ns.strong_count() > 0);
        }
    }

    /// New thread or process `tid` is in pid namespace `ns`: allocates its number at each level
    /// ([`crate::pidns`]); for `set_tid` see [`Kernel::choose_pid`].
    pub fn register_pid(
        &mut self,
        ns: &Rc<crate::pidns::PidNs>,
        tid: Tid,
        set_tid: &[Tid],
    ) -> Result<(), Errno> {
        if ns.level == 0 {
            return Ok(());
        }
        crate::pidns::PidNs::register_with_max(ns, tid, set_tid, self.pid_max)?;
        self.pid_nss.insert(tid, ns.clone());
        Ok(())
    }

    /// After a thread exits or a zombie is reaped: when number `tid` is used by neither a thread
    /// nor a process any more, removes it from each level's tables. A pid 1 waiting for all
    /// processes in its namespace to be reaped ([`Kernel::hold_reaper`]) finishes at this point
    /// if its wait is over.
    pub fn release_pid(&mut self, tid: Tid) {
        if !self.tasks.contains_key(&tid)
            && !self.groups.contains_key(&tid)
            && let Some(ns) = self.pid_nss.remove(&tid)
        {
            crate::pidns::PidNs::unregister(&ns, tid);
            while let Some(i) = self.held_reapers.iter().position(|(ns, g, _)| {
                let tgid = g.borrow().tgid;
                ns.members().iter().all(|&m| m == tgid)
            }) {
                let (_, group, pgrps) = self.held_reapers.swap_remove(i);
                crate::process::finish_reported(self, &group, pgrps);
            }
        }
    }

    /// Pid 1 `group` of pid namespace `ns` has exited while other processes remain in the
    /// namespace: reports to the parent only once they have all been reaped (`pgrps` are the
    /// process groups [`crate::process::finish_group`] computed).
    pub fn hold_reaper(
        &mut self,
        ns: Rc<crate::pidns::PidNs>,
        group: Rc<RefCell<ThreadGroup>>,
        pgrps: Vec<Tid>,
    ) {
        self.held_reapers.push((ns, group, pgrps));
    }

    /// The number of global number `g` in the pid namespace of process `viewer`, 0 when it cannot
    /// be seen.
    pub fn pid_seen_by(&self, viewer: Tid, g: Tid) -> Tid {
        self.pid_ns_of(viewer).vnr(g).unwrap_or(0)
    }

    /// The credentials of thread `tid` (a thread ID, or a pid standing for its main thread): its
    /// own while it runs, otherwise its process's, which keep the main thread's after it ended
    /// ([`ThreadGroup::cred`]). None for a thread that does not exist.
    pub fn cred_of(&self, tid: Tid) -> Option<crate::cred::Cred> {
        match self.tasks.get(&tid) {
            Some(t) => Some(t.cred.borrow().clone()),
            None => self.groups.get(&tid).map(|g| g.borrow().cred.clone()),
        }
    }

    /// The pid namespace that process `tgid` is in.
    pub fn pid_ns_of(&self, tgid: Tid) -> Rc<crate::pidns::PidNs> {
        self.groups
            .get(&tgid)
            .map_or_else(crate::pidns::PidNs::init, |g| g.borrow().pid_ns.clone())
    }

    /// The last allocated tid (`/proc/sys/kernel/ns_last_pid`).
    pub fn last_pid(&self) -> Tid {
        self.next_tid - 1
    }

    /// Writes `ns_last_pid`: allocation then starts from `pid + 1` (skipping those taken), or
    /// from 300 after the largest number.
    pub fn set_last_pid(&mut self, pid: Tid) {
        self.next_tid = (pid.saturating_add(1)).clamp(INIT + 1, self.pid_max);
    }

    /// The open files in all fd tables. An open file in several fd tables appears that many times.
    pub(crate) fn open_files(&self) -> Vec<FileRef> {
        self.open_files_matching(|_| true)
    }

    pub(crate) fn open_files_matching(
        &self,
        mut matches: impl FnMut(&FileRef) -> bool,
    ) -> Vec<FileRef> {
        let mut tables = HashSet::new();
        let mut files = Vec::new();
        for task in self.tasks.values() {
            let res = task.res.borrow();
            if tables.insert(Rc::as_ptr(&res.fds)) {
                files.extend(res.fds.borrow().files().filter(|f| matches(f)).cloned());
            }
        }
        files
    }

    pub(crate) fn has_object_watchers(&self, obj: wake::Object) -> bool {
        let epoll_watching = self
            .epoll_watches
            .try_borrow()
            .map_or(true, |w| w.has_object(obj));
        epoll_watching
            || !self.ex_gates.is_empty()
            || self
                .waiters
                .iter()
                .any(|(_, interest, wanted)| interest & wake::FILE != 0 && wanted.contains(obj))
    }

    pub(crate) fn has_edge_pipe_watchers(&self) -> bool {
        !self.edge_waiters.is_empty()
            || !self.ex_gates.is_empty()
            || !self.fasync.is_empty()
            || self
                .epoll_watches
                .try_borrow()
                .map_or(true, |w| w.has_et_pipes())
    }

    /// A 64-bit Bloom filter for object-specific FILE waits and tracked epoll objects. Collisions
    /// send I/O through the BKL. Global watchers (edge waiters, exclusive gates, O_ASYNC, AIO
    /// polls, and wildcard FILE waiters) cover every pipe and PTY.
    fn pipe_watch_mask(&self) -> u64 {
        if !self.edge_waiters.is_empty()
            || !self.ex_gates.is_empty()
            || !self.fasync.is_empty()
            || !self.aio_polls.is_empty()
        {
            return u64::MAX;
        }
        if !self.pipe_watch_dirty.get() {
            return self.pipe_watch_cache.get();
        }
        let Ok(watches) = self.epoll_watches.try_borrow() else {
            return u64::MAX;
        };
        let mut mask = watches.watch_mask();
        drop(watches);
        for (_, interest, wanted) in &self.waiters {
            if interest & wake::FILE == 0 {
                continue;
            }
            let Some(objects) = wanted.as_slice() else {
                self.pipe_watch_cache.set(u64::MAX);
                self.pipe_watch_dirty.set(false);
                return u64::MAX;
            };
            for &obj in objects {
                mask |= pipe_watch_bit(obj);
            }
        }
        self.pipe_watch_cache.set(mask);
        self.pipe_watch_dirty.set(false);
        mask
    }

    fn flush_wakeups(&self) {
        let (channels, mut objects) = PENDING.with_borrow_mut(|(c, o)| {
            let channels = *c;
            *c = 0;
            let objects = if o.is_empty() {
                Vec::new()
            } else {
                std::mem::take(o)
            };
            (channels, objects)
        });
        if channels == 0 {
            return;
        }
        if !objects.is_empty() {
            self.epoll_watches.borrow_mut().notify_objects(&objects);
        }
        for (event, interest, wanted) in &self.waiters {
            let hit = interest & channels & wake::ALL != 0
                || interest & wake::FILE != 0
                    && !objects.is_empty()
                    && wanted.contains_any(&objects);
            if hit {
                signal_later(event);
            }
        }
        // Return the buffer to PENDING so repeated wake-ups reuse its allocation instead of
        // re-allocating on every BKL hold, capped to avoid pinning a one-off huge burst.
        if objects.capacity() > 0 && objects.capacity() <= 1024 {
            objects.clear();
            PENDING.with_borrow_mut(|(_, o)| {
                if o.is_empty() && objects.capacity() > o.capacity() {
                    *o = objects;
                }
            });
        }
    }
}

/// Whether this thread recorded any pending wake-up requests while holding the BKL.
#[inline]
pub(crate) fn has_pending_wakeups() -> bool {
    PENDING.with_borrow(|(c, _)| *c != 0)
}

// ---- The BKL ----

/// How long at most to spin when taking the BKL ([`Shared::lock`]). It used to spin 100 times
/// (under 1 µs), and with four processes starting processes at once the total throughput was lower
/// than with one: as soon as the holder released the lock, the waiters had all gone to sleep, and
/// the lock stayed free while they were being woken. Anything from 10 to 60 µs is about the same;
/// with longer spins the spinning threads take the holder's core instead.
const BKL_SPIN: std::time::Duration = std::time::Duration::from_micros(30);

/// DNS stub answers resolved by host threads: (query number, answer message)
/// ([`Shared::dns_answers`]).
pub(crate) type DnsAnswers = Mutex<Vec<(u64, Vec<u8>)>>;

/// Hash object addresses including their higher bits (allocator alignment varies).
pub(crate) fn pipe_watch_bit(obj: wake::Object) -> u64 {
    1 << ((obj as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58)
}

const BKL_ACTIVE: usize = 1 << (usize::BITS - 1);

/// Isolate gate traffic from the watchdog's Hold::held and other Shared fields.
#[repr(align(64))]
#[derive(Default)]
struct FastPipeSync {
    /// BKL_ACTIVE closes admission. The low bits count admitted fast callers.
    gate: AtomicUsize,
    watch_mask: AtomicU64,
}

/// Pins a period in which the owning kernel cannot access pipe cores or change waiters.
pub(crate) struct FastPipeGate<'a>(&'a Shared);

impl FastPipeGate<'_> {
    pub(crate) fn kernel_id(&self) -> usize {
        self.0.id()
    }

    pub(crate) fn pipe_watched(&self, bit: u64) -> bool {
        self.0.fast_pipe.watch_mask.load(Ordering::Relaxed) & bit != 0
    }
}

impl Drop for FastPipeGate<'_> {
    fn drop(&mut self) {
        self.0.fast_pipe.gate.fetch_sub(1, Ordering::Release);
    }
}

/// Kernel objects shared by all guest threads.
pub(crate) struct Shared {
    kernel: Mutex<Kernel>,
    /// Whether some thread holds the BKL, and which ([`Hold`]).
    hold: Hold,
    fast_pipe: FastPipeSync,
    /// The latest hold of the BKL that the watchdog found too long ([`crate::watchdog`]).
    pub stall: Mutex<Option<crate::watchdog::Stall>>,
    /// The number of threads spinning for the BKL: at most [`max_spinners`]; the others go
    /// straight to sleep rather than wasting cores.
    spinning: AtomicU32,
    /// Wakes the timer thread.
    pub timers: Arc<Event>,
    /// DNS stub answers the host threads resolved, by query number ([`Kernel::dns_queries`]), for
    /// the timer thread to queue on their sockets. The host threads hold only this and
    /// [`Shared::timers`], never the kernel.
    pub dns_answers: Arc<DnsAnswers>,
    /// The timer thread's periodic checks (memory limit [`crate::oom`], load average
    /// [`crate::loadavg`]) have stopped: all threads are waiting.
    pub checks_idle: AtomicBool,
    /// Incremented whenever the state threads recorded for no-BKL syscalls may be stale
    /// ([`Shared::fast_changed`], [`Kernel::fast_changed`]).
    fast: Arc<AtomicU64>,
    /// Per-console decoupled output channels for lock-free `Machine::read_console*`.
    consoles_out: Arc<RwLock<BTreeMap<u32, Arc<TtyOutput>>>>,
    /// Generation counter for cached `ConsoleRead` metadata.
    console_meta_epoch: Arc<AtomicU64>,
    /// Lock-free mirror of `Kernel::shutting_down`.
    shutting_down: Arc<AtomicBool>,
    /// The sharded futex wait queues. No-BKL futexes (`syscall::fast`) lock only the relevant
    /// bucket; bucket locks may also be taken while holding the BKL, but never the reverse.
    futexes: Futexes,
    /// Generation-invalidated BKL-free cache for OverlayFS path-stat/readlink/access lookups
    /// and read-only OverlayFS `fstat` inside container root filesystems.
    ovl_stat: Arc<crate::syscall::fast::OverlayStatCache>,
}

/// RAII guard returned by [`Shared::ovl_mutation_guard`] pairing `enter_mutation` /
/// `leave_mutation` on [`Shared::ovl_stat`].
pub(crate) struct OvlMutationGuard<'a>(&'a Shared);

impl Drop for OvlMutationGuard<'_> {
    fn drop(&mut self) {
        self.0.ovl_stat.leave_mutation();
    }
}

/// Borrowed handle to [`Shared::futexes`]. Implements `Drop` so callers written against the
/// former `MutexGuard<'_, Futexes>` keep working unchanged.
pub(crate) struct FutexesRef<'a>(&'a Futexes);

impl Deref for FutexesRef<'_> {
    type Target = Futexes;
    fn deref(&self) -> &Futexes {
        self.0
    }
}

impl Drop for FutexesRef<'_> {
    fn drop(&mut self) {}
}

impl Shared {
    pub fn new(kernel: Kernel) -> Shared {
        let fast = kernel.fast.clone();
        let consoles_out = kernel.consoles_out.clone();
        let console_meta_epoch = kernel.console_meta_epoch.clone();
        let shutting_down = kernel.shutting_down_flag.clone();
        let ovl_stat = kernel.ovl_stat.clone();
        Shared {
            kernel: Mutex::new(kernel),
            hold: Hold::default(),
            fast_pipe: FastPipeSync::default(),
            stall: Mutex::new(None),
            spinning: AtomicU32::new(0),
            timers: Arc::new(Event::new().expect("cannot create an eventfd for the timers")),
            dns_answers: Arc::new(Mutex::new(Vec::new())),
            checks_idle: AtomicBool::new(false),
            fast,
            consoles_out,
            console_meta_epoch,
            shutting_down,
            futexes: Futexes::new(),
            ovl_stat,
        }
    }

    pub(crate) fn console_output(&self, id: u32) -> Option<Arc<TtyOutput>> {
        self.consoles_out
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()
    }

    pub(crate) fn console_meta_epoch(&self) -> u64 {
        self.console_meta_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(crate) fn try_enter_fast_pipe(&self) -> Option<FastPipeGate<'_>> {
        let gate = &self.fast_pipe.gate;
        let mut count = gate.load(Ordering::Relaxed);
        while count < BKL_ACTIVE - 1 {
            match gate.compare_exchange_weak(count, count + 1, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return Some(FastPipeGate(self)),
                Err(current) => count = current,
            }
        }
        None
    }

    /// Takes the BKL. A kernel-layer panic poisons the lock: the offending process has already
    /// been ended ([`crate::bug`]), and the rest go on using it as usual.
    ///
    /// The lock is usually held for only a few microseconds (one lstat), and long holds (execve,
    /// fork, process exit) last from about ten to several tens of microseconds, so first spin for
    /// at most [`BKL_SPIN`]: going to sleep and being woken takes tens of microseconds, the
    /// releasing side needs one more futex wake, and the lock stays free meanwhile. Parallel
    /// lstat in `git status` used to be slower than single-threaded. Spinning reads only
    /// [`Hold::held`] and tries to take the lock only when it looks free; when [`max_spinners`]
    /// threads are already spinning, go straight to sleep.
    pub fn lock(&self) -> Bkl<'_> {
        if let Ok(k) = self.kernel.try_lock() {
            return Bkl::new(k, self);
        }
        if self.spinning.fetch_add(1, Ordering::Acquire) < max_spinners() {
            if let Some(k) = self.spin() {
                return k;
            }
        } else {
            self.spinning.fetch_sub(1, Ordering::Release);
        }
        Bkl::new(
            self.kernel.lock().unwrap_or_else(PoisonError::into_inner),
            self,
        )
    }

    /// Spins for the BKL, for at most [`BKL_SPIN`]; the caller has already incremented
    /// [`Shared::spinning`], and it is decremented here.
    fn spin(&self) -> Option<Bkl<'_>> {
        let mut deadline = None;
        for i in 0u32.. {
            if !self.hold.held.load(Ordering::Relaxed) {
                let k = match self.kernel.try_lock() {
                    Ok(k) => Some(k),
                    Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
                    Err(std::sync::TryLockError::WouldBlock) => None,
                };
                if let Some(k) = k {
                    self.spinning.fetch_sub(1, Ordering::Release);
                    return Some(Bkl::new(k, self));
                }
            }
            std::hint::spin_loop();
            // Reading the clock costs much more than one spin iteration, so look only every so
            // often
            if i % 64 == 63 {
                let now = Instant::now();
                if now >= *deadline.get_or_insert(now + BKL_SPIN) {
                    break;
                }
            }
        }
        self.spinning.fetch_sub(1, Ordering::Release);
        None
    }

    /// Distinguishes the kernels in one host process (in tests, when the app switches kernels):
    /// [`bkl_holder`] uses it to tell which BKL is held. It is the address of [`Hold::held`],
    /// which does not change while Shared lives and is never 0.
    pub fn id(&self) -> usize {
        &self.hold.held as *const AtomicBool as usize
    }

    /// Who holds the BKL, read without it ([`crate::watchdog`]).
    pub fn hold(&self) -> &Hold {
        &self.hold
    }

    /// The state threads recorded for no-BKL syscalls (`syscall::fast`) may be stale: some
    /// thread's root directory, current directory, credentials or user-namespace ID maps changed.
    /// Called while holding the BKL.
    pub fn fast_changed(&self) {
        self.fast.fetch_add(1, Ordering::Release);
        self.ovl_stat.invalidate();
    }

    pub fn ovl_stat(&self) -> &crate::syscall::fast::OverlayStatCache {
        &self.ovl_stat
    }

    pub fn ovl_stat_arc(&self) -> Arc<crate::syscall::fast::OverlayStatCache> {
        self.ovl_stat.clone()
    }

    pub fn invalidate_ovl_stat(&self) {
        self.ovl_stat.invalidate();
    }

    /// Marks an in-flight FS-mutating section (syscall or coredump write) for the lifetime of the
    /// returned RAII guard so [`OverlayStatCache`] stays bypassed until mutation finishes.
    pub(crate) fn ovl_mutation_guard(&self) -> OvlMutationGuard<'_> {
        self.ovl_stat.enter_mutation();
        OvlMutationGuard(self)
    }

    /// The number of [`Shared::fast_changed`] calls.
    pub fn fast_epoch(&self) -> u64 {
        self.fast.load(Ordering::Acquire)
    }

    /// The sharded futex wait queues ([`Shared::futexes`]).
    pub fn futexes(&self) -> FutexesRef<'_> {
        FutexesRef(&self.futexes)
    }

    /// The thread is about to go on running guest code: wakes the timer thread if the periodic
    /// checks are stopped. Does not need the BKL. The thread has already cleared its `sleeping`
    /// flag (SeqCst) before this SeqCst read, pairing with [`stop_checks`](Self::stop_checks).
    pub fn resume_checks(&self) {
        if self.checks_idle.load(Ordering::SeqCst) && self.checks_idle.swap(false, Ordering::SeqCst)
        {
            self.timers.signal();
        }
    }

    /// The timer thread saw every thread waiting and stops its periodic checks: sets
    /// `checks_idle`, then looks at the threads again with `idle` and clears it when one has woken
    /// meanwhile. Returns whether the checks stopped. With every `sleeping` store and load and both
    /// sides' `checks_idle` accesses SeqCst, either a waking thread reads the flag set and wakes
    /// the timer thread, or this second look sees it running; one look alone could miss a thread
    /// that woke between the look and the store, stopping the OOM and load checks until something
    /// else woke the timer thread.
    pub fn stop_checks(&self, idle: impl Fn() -> bool) -> bool {
        self.checks_idle.store(true, Ordering::SeqCst);
        if idle() {
            return true;
        }
        self.checks_idle.store(false, Ordering::SeqCst);
        false
    }
}

/// Proof of holding the BKL; on release it wakes the waiting threads, then returns to the host
/// the host memory released while it was held ([`crate::mm::release_unmapped`]).
pub(crate) struct Bkl<'a>(ManuallyDrop<MutexGuard<'a, Kernel>>, &'a Shared);

impl<'a> Bkl<'a> {
    fn new(guard: MutexGuard<'a, Kernel>, shared: &'a Shared) -> Bkl<'a> {
        let gate = &shared.fast_pipe.gate;
        // Close admission before draining existing callers. Yield after a short
        // spin so a preempted caller can finish its copy and release the gate.
        if gate.fetch_or(BKL_ACTIVE, Ordering::Acquire) != 0 {
            let mut spins = 0u32;
            while gate.load(Ordering::Acquire) != BKL_ACTIVE {
                if spins < 64 {
                    std::hint::spin_loop();
                    spins += 1;
                } else {
                    std::thread::yield_now();
                }
            }
        }
        let hold = &shared.hold;
        hold.held.store(true, Ordering::Relaxed);
        hold.record();
        HELD.set(&hold.held as *const AtomicBool as usize);
        crate::mm::defer_unmaps();
        Bkl(ManuallyDrop::new(guard), shared)
    }
}

impl Deref for Bkl<'_> {
    type Target = Kernel;
    fn deref(&self) -> &Kernel {
        &self.0
    }
}

impl DerefMut for Bkl<'_> {
    fn deref_mut(&mut self) -> &mut Kernel {
        &mut self.0
    }
}

impl Drop for Bkl<'_> {
    fn drop(&mut self) {
        // A terminal whose last master was closed while the lock was held must be hung up, and
        // hanging up sends signals and wakes waiters. Skip catch_unwind when nothing closed.
        let k: &mut Kernel = &mut self.0;
        if crate::tty::has_closed()
            && crate::bug::catch(|| crate::syscall::hang_up_closed(k)).is_none()
        {
            crate::bug::report(format_args!("kernel panic while hanging up terminals"));
        }
        // Any IPC namespace whose last holder (task, nsfs file, pinned sysctl, or mount) dropped
        // while the BKL was held is reaped here so its SharedMemory unmaps flush below
        if k.ipc_dead.get() && crate::bug::catch(|| k.collect_ipc()).is_none() {
            crate::bug::report(format_args!("kernel panic while collecting IPC namespaces"));
        }
        // Contain wake-up matching so a panic can never skip releasing the BKL; on failure, wake
        // all waiters directly so none remain parked forever. Skip catch_unwind when no wake-ups
        // were queued during this hold.
        let k: &Kernel = &self.0;
        if has_pending_wakeups() && crate::bug::catch(|| k.flush_wakeups()).is_none() {
            crate::bug::report(format_args!("kernel panic while flushing wake-ups"));
            for (event, ..) in &k.waiters {
                signal_later(event);
            }
        }
        let sync = &self.1.fast_pipe;
        let mask = k.pipe_watch_mask();
        if sync.watch_mask.load(Ordering::Relaxed) != mask {
            sync.watch_mask.store(mask, Ordering::Relaxed);
        }
        // Publish the mask, fd epochs and all BKL-side core mutations to the next fast entrant.
        sync.gate.fetch_and(!BKL_ACTIVE, Ordering::Release);
        self.1.hold.held.store(false, Ordering::Relaxed);
        // SAFETY: self.0 is not used after this
        unsafe { ManuallyDrop::drop(&mut self.0) };
        HELD.set(0);
        crate::task::pool::notify_pending();
        flush_signals();
        crate::mm::release_unmapped();
        crate::mm::spare::refill();
    }
}

/// The most threads waiting for the BKL that spin at once ([`Shared::lock`]); the rest go straight
/// to sleep: half the host CPUs, 1 to 4. It used to let only one spin; with 8 processes starting
/// processes at once on 8 cores the lock almost always had waiters, and as soon as the spinning one
/// got the lock, the next handover could only wake a sleeper, with the lock free while it woke
/// (30% of the time). Letting 4 spin makes concurrent exec 7–10% faster and pipelines 13% faster,
/// using 18% more CPU; go build and Maven are unchanged. More is not faster; the spinning threads
/// would take the holder's core instead.
fn max_spinners() -> u32 {
    static N: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *N.get_or_init(|| (appine_hal::host_cpus().len() / 2).clamp(1, 4) as u32)
}

/// Watchdog metadata written on each BKL acquisition ([`Hold::record`]), packed onto one 64-byte
/// cache line separate from [`Hold::held`] so spinning waiters reading `held` do not contend with
/// the holder's relaxed metadata stores.
#[derive(Default)]
#[repr(C, align(64))]
struct HoldInfo {
    /// How many times the lock was taken (wrapping): a different count is a different hold.
    count: AtomicU32,
    /// The holder's host tid.
    host_tid: AtomicI32,
    /// The guest thread on the holder's host thread and its process ([`Entry`]); 0 when the
    /// holder runs none (the timer thread, the host calling [`crate::Machine`]).
    tid: AtomicI32,
    tgid: AtomicI32,
    /// That thread's name, 16 bytes in two words.
    comm: [AtomicU64; 2],
    /// What that guest thread entered the kernel for ([`Doing::bits`]).
    doing: AtomicU64,
    /// The guest pc at that entry.
    pc: AtomicU64,
}

/// Whether some thread holds the BKL, and which, for the watchdog ([`crate::watchdog`]) that reads
/// it without the lock. `held` sits on its own cache line away from [`HoldInfo`] so BKL spinners
/// polling `held` do not false-share with the holder's [`Hold::record`] stores; it reads no clock.
#[derive(Default)]
#[repr(C, align(64))]
pub(crate) struct Hold {
    /// Some thread holds the BKL (only a hint): waiters read only this while spinning and try to
    /// take the lock only when it looks free, so that the lock's cache line does not bounce
    /// between cores.
    held: AtomicBool,
    info: HoldInfo,
}

/// One look at [`Hold`] while the BKL was held: the same values seen again mean the same hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HoldSample {
    pub count: u32,
    pub host_tid: i32,
    pub entry: Entry,
}

impl Hold {
    /// Records the calling thread as the holder; called just after taking the lock. Only the
    /// holder writes, so the count needs no read-modify-write.
    fn record(&self) {
        let host_tid = match HOST_TID.get() {
            0 => {
                let tid = appine_hal::gettid();
                HOST_TID.set(tid);
                tid
            }
            tid => tid,
        };
        let e = DOING.get();
        let info = &self.info;
        info.host_tid.store(host_tid, Ordering::Relaxed);
        info.tid.store(e.tid, Ordering::Relaxed);
        info.tgid.store(e.tgid, Ordering::Relaxed);
        for (word, bytes) in info.comm.iter().zip(e.comm.chunks_exact(8)) {
            word.store(
                u64::from_ne_bytes(bytes.try_into().unwrap()),
                Ordering::Relaxed,
            );
        }
        info.doing.store(e.doing.bits(), Ordering::Relaxed);
        info.pc.store(e.pc, Ordering::Relaxed);
        let count = info.count.load(Ordering::Relaxed).wrapping_add(1);
        info.count.store(count, Ordering::Relaxed);
    }

    /// The current holder, None when the lock looks free. The fields are read one by one without
    /// the lock: a sample taken while a new holder writes them can mix two holders, and differs
    /// from the samples before and after it, so it only looks like another hold.
    pub fn sample(&self) -> Option<HoldSample> {
        if !self.held.load(Ordering::Relaxed) {
            return None;
        }
        let info = &self.info;
        let mut comm = [0; 16];
        for (bytes, word) in comm.chunks_exact_mut(8).zip(&info.comm) {
            bytes.copy_from_slice(&word.load(Ordering::Relaxed).to_ne_bytes());
        }
        Some(HoldSample {
            count: info.count.load(Ordering::Relaxed),
            host_tid: info.host_tid.load(Ordering::Relaxed),
            entry: Entry {
                tid: info.tid.load(Ordering::Relaxed),
                tgid: info.tgid.load(Ordering::Relaxed),
                comm,
                doing: Doing::from_bits(info.doing.load(Ordering::Relaxed)),
                pc: info.pc.load(Ordering::Relaxed),
            },
        })
    }
}

/// Why a guest thread is in the kernel ([`doing`]): what a long hold of the BKL is reported with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub tid: Tid,
    /// 0 before the thread has found its process (while it starts).
    pub tgid: Tid,
    /// The thread's name at the entry (`Task::comm`), copied so that a report needs neither the
    /// BKL nor the thread still being there; zeros while it starts.
    pub comm: [u8; 16],
    pub doing: Doing,
    /// The guest pc at the entry.
    pub pc: u64,
}

impl Entry {
    const NONE: Entry = Entry {
        tid: 0,
        tgid: 0,
        comm: [0; 16],
        doing: Doing::Nothing,
        pc: 0,
    };
}

/// What a guest thread entered the kernel for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Doing {
    /// Not on a guest thread.
    Nothing,
    /// Starting the thread.
    Start,
    /// A syscall: its number, the low 56 bits of x8.
    Syscall(u64),
    /// A memory fault.
    Fault,
    /// A kick: signals, stops, a TLB shootdown.
    Kick,
    /// Any other exception (undefined instruction, breakpoint, code invalidation, a host fault).
    Exception,
    /// Ending the thread.
    Exit,
}

impl Doing {
    /// The kind in the top byte, a syscall number below it.
    const fn bits(self) -> u64 {
        match self {
            Doing::Nothing => 0,
            Doing::Start => 1 << 56,
            Doing::Syscall(nr) => 2 << 56 | nr & ((1 << 56) - 1),
            Doing::Fault => 3 << 56,
            Doing::Kick => 4 << 56,
            Doing::Exception => 5 << 56,
            Doing::Exit => 6 << 56,
        }
    }

    const fn from_bits(bits: u64) -> Doing {
        match bits >> 56 {
            1 => Doing::Start,
            2 => Doing::Syscall(bits & ((1 << 56) - 1)),
            3 => Doing::Fault,
            4 => Doing::Kick,
            5 => Doing::Exception,
            6 => Doing::Exit,
            _ => Doing::Nothing,
        }
    }
}

impl std::fmt::Display for Doing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Doing::Nothing => f.write_str("outside the guest"),
            Doing::Start => f.write_str("starting the thread"),
            Doing::Syscall(nr) => write!(f, "in syscall {nr}"),
            Doing::Fault => f.write_str("handling a memory fault"),
            Doing::Kick => f.write_str("handling a kick"),
            Doing::Exception => f.write_str("handling an exception"),
            Doing::Exit => f.write_str("ending the thread"),
        }
    }
}

/// The guest thread on this host thread enters the kernel for `entry`: every BKL it takes until
/// the next call (waits inside a syscall take it again) records this in [`Hold`].
pub(crate) fn doing(entry: Entry) {
    DOING.set(entry);
}

/// This host thread no longer runs a guest thread.
pub(crate) fn done() {
    DOING.set(Entry::NONE);
}

/// Signals the events collected by [`signal_later`].
pub(crate) fn flush_signals() {
    SIGNALS.with_borrow_mut(|s| s.drain(..).for_each(|e| e.signal()));
}

/// Whether the current thread holds the BKL.
pub(crate) fn bkl_held() -> bool {
    HELD.get() != 0
}

/// Which kernel's BKL the current thread holds ([`Shared::id`]), 0 meaning none.
pub(crate) fn bkl_holder() -> usize {
    HELD.get()
}

// ---- Syscall context ----

/// The context of one entry into the kernel (syscall, signal delivery): the proof of holding the
/// BKL, and the current thread.
pub(crate) struct Cx<'a> {
    pub shared: &'a Arc<Shared>,
    k: Option<Bkl<'a>>,
    /// The part of the current thread that other threads also access.
    pub task: &'a Rc<Task>,
    /// The current thread's private state.
    pub t: &'a mut TaskState,
}

impl<'a> Cx<'a> {
    pub fn new(
        shared: &'a Arc<Shared>,
        k: Bkl<'a>,
        task: &'a Rc<Task>,
        t: &'a mut TaskState,
    ) -> Cx<'a> {
        Cx {
            shared,
            k: Some(k),
            task,
            t,
        }
    }

    /// Global state.
    pub fn k(&mut self) -> &mut Kernel {
        self.k.as_mut().expect("BKL is held")
    }

    /// Read-only global state.
    pub fn kr(&self) -> &Kernel {
        self.k.as_ref().expect("BKL is held")
    }

    /// The current thread's tid.
    pub fn tid(&self) -> Tid {
        self.task.tid.get()
    }

    /// The current process's pid (thread group ID).
    pub fn tgid(&self) -> Tid {
        self.task.tgid
    }

    /// Address space.
    pub fn mm(&self) -> Ref<'_, Mm> {
        self.t.mm.borrow()
    }

    /// Mutable address space.
    pub fn mm_mut(&self) -> RefMut<'_, Mm> {
        self.t.mm.borrow_mut()
    }

    /// Grows the grows-down mapping (the main thread's stack, `MAP_GROWSDOWN`) right above `addr`
    /// to reach the page containing it, to a size of at most the current `RLIMIT_STACK` and within
    /// `RLIMIT_MEMLOCK` when locked ([`Mm::grow_down_limited`]).
    pub fn grow_stack(&self, addr: u64) -> bool {
        let limit = self.stack_limit();
        let memlock = self.memlock_limit();
        self.mm_mut().grow_down_limited(addr, limit, memlock)
    }

    /// Reads guest memory as the kernel does (`copy_from_user`, [`Mm::read`]); an unmapped address
    /// below a grows-down mapping grows it first, as Linux's fault handler does for kernel accesses
    /// ([`Mm::grow_for`]).
    pub fn read_user(&self, src: UserSlice, dst: &mut [u8]) -> Result<(), Errno> {
        if self.task.native_inline_active.get() && self.try_inline_read(src.addr, dst)? {
            return Ok(());
        }
        let r = self.mm().read(src, dst);
        if r.is_err() && self.grow_for(src) {
            return self.mm().read(src, dst);
        }
        r
    }

    /// Writes guest memory as the kernel does (`copy_to_user`, [`Mm::write`]), growing grows-down
    /// mappings like [`Cx::read_user`].
    pub fn write_user(&self, dst: UserSlice, data: &[u8]) -> Result<(), Errno> {
        if self.task.native_inline_active.get() && self.try_inline_write(dst.addr, data)? {
            return Ok(());
        }
        let r = self.mm().write(dst, data);
        if r.is_err() && self.grow_for(dst) {
            return self.mm().write(dst, data);
        }
        r
    }

    fn try_inline_read(&self, addr: u64, dst: &mut [u8]) -> Result<bool, Errno> {
        let need_flush = {
            let borrow = self.task.native_inline_io.borrow();
            let Some(io) = borrow.as_deref() else {
                return Ok(false);
            };
            if let Some(err) = io.flush_fault {
                return Err(err);
            }
            if io.out_cnt == 0 && io.try_read(addr, dst) {
                return Ok(true);
            }
            io.out_cnt > 0
        };
        if need_flush {
            self.flush_native_inline_out()?;
        }
        Ok(false)
    }

    fn try_inline_write(&self, addr: u64, data: &[u8]) -> Result<bool, Errno> {
        let need_flush = {
            let mut borrow = self.task.native_inline_io.borrow_mut();
            let Some(io) = borrow.as_deref_mut() else {
                return Ok(false);
            };
            if let Some(err) = io.flush_fault {
                return Err(err);
            }
            if data.is_empty() {
                return Ok(false);
            }
            if io.try_stage_write(addr, data) {
                return Ok(true);
            }
            io.out_cnt > 0
        };
        if need_flush {
            self.flush_native_inline_out()?;
        }
        Ok(false)
    }

    /// Flushes any staged native inline output slices to guest memory in strict order and
    /// invalidates cached inline input slices. Records any flush `Errno` as a sticky fault so
    /// callers without a `Result` return (such as [`Cx::unlocked`]) still propagate `EFAULT`.
    pub(crate) fn flush_native_inline_out(&self) -> Result<(), Errno> {
        if !self.task.native_inline_active.get() {
            return Ok(());
        }
        let has_staged = {
            let mut borrow = self.task.native_inline_io.borrow_mut();
            let Some(io) = borrow.as_deref_mut() else {
                return Ok(());
            };
            io.in_cnt = 0;
            if let Some(err) = io.flush_fault {
                io.clear_staged();
                return Err(err);
            }
            io.out_cnt > 0
        };
        if has_staged {
            self.flush_staged_out_slices()?;
        }
        Ok(())
    }

    #[inline(never)]
    fn flush_staged_out_slices(&self) -> Result<(), Errno> {
        let mut staged_buf = [0u8; crate::native::NATIVE_INLINE_OUT_MAX];
        let (slices, cnt) = {
            let mut borrow = self.task.native_inline_io.borrow_mut();
            let Some(io) = borrow.as_deref_mut() else {
                return Ok(());
            };
            let used = usize::from(io.out_used);
            staged_buf[..used].copy_from_slice(&io.out_buf[..used]);
            let out = (io.out_slices, io.out_cnt);
            io.clear_staged();
            out
        };
        let mm = self.mm();
        for s in &slices[..usize::from(cnt)] {
            let start = usize::from(s.off);
            let end = start + usize::from(s.len);
            if let Err(err) = mm.write(
                UserSlice::new(s.va, usize::from(s.len)),
                &staged_buf[start..end],
            ) {
                drop(mm);
                if let Some(io) = self.task.native_inline_io.borrow_mut().as_deref_mut()
                    && io.flush_fault.is_none()
                {
                    io.flush_fault = Some(err);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Flushes staged output and invalidates both inline input slices and output capabilities
    /// (used before blocking waits or FUSE syscall retries).
    pub(crate) fn invalidate_native_inline_io(&self) -> Result<(), Errno> {
        if !self.task.native_inline_active.get() {
            return Ok(());
        }
        let res = self.flush_native_inline_out();
        if let Some(io) = self.task.native_inline_io.borrow_mut().as_deref_mut() {
            io.in_cnt = 0;
            io.out_cap_cnt = 0;
        }
        res
    }

    pub(crate) fn has_native_staged_out(&self) -> bool {
        self.task.native_inline_active.get()
            && self
                .task
                .native_inline_io
                .borrow()
                .as_deref()
                .is_some_and(|io| io.out_cnt > 0)
    }

    pub(crate) fn native_flush_fault(&self) -> Option<Errno> {
        if !self.task.native_inline_active.get() {
            return None;
        }
        self.task
            .native_inline_io
            .borrow()
            .as_deref()
            .and_then(|io| io.flush_fault)
    }

    pub(crate) fn has_native_flush_fault(&self) -> bool {
        self.native_flush_fault().is_some()
    }

    pub(crate) fn take_native_flush_fault(&self) -> Option<Errno> {
        if !self.task.native_inline_active.get() {
            return None;
        }
        self.task
            .native_inline_io
            .borrow_mut()
            .as_deref_mut()
            .and_then(|io| {
                let err = io.flush_fault.take();
                if err.is_some() {
                    io.clear_staged();
                }
                err
            })
    }

    /// Writes `data` to guest memory at `addr` and returns how much was written: like Linux's
    /// copy_to_user, it stops at the first page that cannot be written ([`Cx::write_user`]), and
    /// what came before it stays written.
    pub fn write_user_partial(&self, addr: u64, data: &[u8]) -> usize {
        if self
            .write_user(UserSlice::new(addr, data.len()), data)
            .is_ok()
        {
            return data.len();
        }
        if self.has_native_flush_fault() {
            return 0;
        }
        let mm = self.mm();
        let mut done = 0;
        while done < data.len() {
            let at = addr.wrapping_add(done as u64);
            let n = ((appine_engine::PAGE_SIZE - at % appine_engine::PAGE_SIZE) as usize)
                .min(data.len() - done);
            if mm
                .write(UserSlice::new(at, n), &data[done..done + n])
                .is_err()
            {
                break;
            }
            done += n;
        }
        done
    }

    /// The current `RLIMIT_STACK`, which bounds every growth of a grows-down mapping.
    pub fn stack_limit(&self) -> u64 {
        self.t.group.borrow().rlimits[crate::process::RLIMIT_STACK as usize].0
    }

    /// The current `RLIMIT_MEMLOCK` for locked-memory checks (`u64::MAX` with `CAP_IPC_LOCK`).
    pub fn memlock_limit(&self) -> u64 {
        if self.cred().capable(crate::cred::cap::IPC_LOCK) {
            u64::MAX
        } else {
            self.t.group.borrow().rlimits[crate::process::RLIMIT_MEMLOCK as usize].0
        }
    }

    fn grow_for(&self, range: UserSlice) -> bool {
        let limit = self.stack_limit();
        let memlock = self.memlock_limit();
        self.mm_mut()
            .grow_for_limited(range.addr, range.len, limit, memlock)
    }

    /// Syscall entry: when SP is already below the bottom of the main thread's stack (the program
    /// allocated a large stack frame but has not touched it yet), first grow the stack to SP. The
    /// on-stack buffers syscalls use are all above SP (arm64 has no red zone), so the kernel
    /// accessing them does not get EFAULT, as on Linux. When SP is within the stack (the common
    /// case) this is a single comparison.
    pub fn grow_stack_to(&self, sp: u64) {
        if sp >= self.mm().stack_low() {
            return;
        }
        let limit = self.stack_limit();
        // Other threads' stacks are in the mmap area, much farther from the main thread's stack:
        // no need to check
        if crate::loader::STACK_TOP - sp <= limit {
            let memlock = self.memlock_limit();
            self.mm_mut().grow_down_limited(sp, limit, memlock);
        }
    }

    /// Soft descriptor limit of the calling process, even when it shares its fd table.
    pub fn nofile(&self) -> usize {
        self.t.group.borrow().nofile()
    }

    /// Records the calling thread as opener before publishing a new file description.
    pub fn record_opener(&self, file: &FileRef) {
        file.borrow_mut()
            .f_cred
            .get_or_insert_with(|| self.task.cred.borrow().file_cred());
    }

    /// Installs a newly opened file for the calling process.
    pub fn install_fd(&self, file: FileRef, cloexec: bool) -> Result<i32, Errno> {
        self.record_opener(&file);
        self.duplicate_fd(file, cloexec)
    }

    /// Adds a descriptor for an existing open file, preserving its opener.
    pub fn duplicate_fd(&self, file: FileRef, cloexec: bool) -> Result<i32, Errno> {
        self.fds_mut()
            .install_capped(file, cloexec, 0..self.nofile(), self.kr().nr_open)
    }

    /// Reserves a new descriptor for the calling process.
    pub fn reserve_fd(&self) -> Result<i32, Errno> {
        self.fds_mut().reserve(0..self.nofile(), self.kr().nr_open)
    }

    /// fd table.
    pub fn fds(&self) -> Ref<'_, FdTable> {
        self.t.fds.borrow()
    }

    /// Mutable fd table.
    pub fn fds_mut(&self) -> RefMut<'_, FdTable> {
        self.t.fds.borrow_mut()
    }

    /// Root filesystem; without a rootfs the guest sees no files.
    pub fn vfs(&self) -> Result<Rc<Vfs>, Errno> {
        self.t.vfs.clone().ok_or(Errno::ENOENT)
    }

    /// Current directory.
    pub fn cwd(&self) -> Node {
        self.t.fs.borrow().cwd.clone()
    }

    /// Root directory (chroot).
    pub fn root(&self) -> Node {
        self.t.fs.borrow().root.clone()
    }

    /// The mount namespace's id.
    pub fn mnt_ns(&self) -> u64 {
        self.t.fs.borrow().mnt_ns.id
    }

    /// Replaces the address space (execve), also updating the copy procfs sees.
    pub fn set_mm(&mut self, mm: Rc<RefCell<Mm>>) {
        self.task.res.borrow_mut().mm = mm.clone();
        self.t.mm = mm;
    }

    /// Replaces the fd table (when execve or close_range stops sharing it), also updating the
    /// copy procfs sees.
    pub fn set_fds(&mut self, fds: Rc<RefCell<FdTable>>) {
        self.task.res.borrow_mut().fds = fds.clone();
        self.t.fds = fds;
    }

    /// Replaces the root directory, current directory and umask (unshare), also updating the copy
    /// procfs sees.
    pub fn set_fs(&mut self, fs: Rc<RefCell<crate::task::FsContext>>) {
        self.task.res.borrow_mut().fs = fs.clone();
        self.t.fs = fs;
        self.shared.fast_changed();
    }

    /// The procfs and devpts view (for path resolution).
    pub fn view<'v>(&'v self, vfs: &'v Vfs) -> crate::pseudo::View<'v> {
        crate::pseudo::View {
            k: self.kr(),
            vfs,
            tid: self.tid(),
            tgid: self.tgid(),
            cred: None,
            opening: false,
        }
    }

    /// The offset (nanoseconds) of clock `clock` in the thread's time namespace.
    pub fn time_offset(&self, clock: i32) -> i64 {
        self.task.ns.borrow().time.offset(clock)
    }

    /// The UTS, IPC, network, cgroup and time namespaces it is in ([`Task::ns`]).
    pub fn ns(&self) -> crate::nsproxy::NsProxy {
        self.task.ns.borrow().clone()
    }

    /// The objects in its IPC namespace.
    pub fn ipc(&self) -> &crate::ipc::Ipc {
        let id = self.task.ns.borrow().ipc.id;
        self.kr().ipc(id)
    }

    pub fn ipc_mut(&mut self) -> &mut crate::ipc::Ipc {
        let id = self.task.ns.borrow().ipc.id;
        self.k().ipc_mut(id)
    }

    /// The pid namespace it is in.
    pub fn pid_ns(&self) -> Rc<crate::pidns::PidNs> {
        self.t.group.borrow().pid_ns.clone()
    }

    /// The pid namespace new child processes go into.
    pub fn pid_ns_children(&self) -> Rc<crate::pidns::PidNs> {
        let ns = self.task.pid_ns_children.borrow().clone();
        ns.unwrap_or_else(|| self.pid_ns())
    }

    /// The number of global number `g` in its own pid namespace, 0 when it cannot be seen (the pid
    /// returned to the guest).
    pub fn pid_out(&self, g: Tid) -> Tid {
        self.pid_ns().vnr(g).unwrap_or(0)
    }

    /// The global number for a pid given by the guest (a number in its own pid namespace); one
    /// that cannot be seen becomes a number that does not exist; 0 and negatives are unchanged
    /// (Linux's `find_vpid`).
    pub fn pid_in(&self, l: Tid) -> Tid {
        if l <= 0 {
            return l;
        }
        self.pid_ns().find(l).unwrap_or(crate::syscall::NO_PID)
    }

    /// The current thread's credentials.
    pub fn cred(&self) -> crate::cred::Cred {
        self.task.cred.borrow().clone()
    }

    /// Replaces the current thread's credentials (without the side effects of Linux's
    /// `commit_creds`, which `syscall::cred` adds): the main thread's are also the process's
    /// ([`ThreadGroup::cred`]). The no-BKL path records them ([`Shared::fast_changed`]).
    pub fn set_cred(&self, mut cred: crate::cred::Cred) {
        cred.mint_identity();
        if self.tid() == self.tgid() {
            self.t.group.borrow_mut().cred = cred.clone();
        }
        *self.task.cred.borrow_mut() = cred;
        self.shared.fast_changed();
    }

    /// AF_UNIX `SO_PEERCRED`: the pid and the current thread's effective user and group IDs
    /// (kernel IDs, Linux's `cred_to_ucred`).
    pub fn ucred(&self) -> crate::unix::Ucred {
        let c = self.task.cred.borrow();
        crate::unix::Ucred::new(self.tgid(), &self.t.group, c.euid, c.egid)
    }

    /// The `SCM_CREDENTIALS` attached when none is declared: the pid and the current thread's real
    /// user and group IDs (Linux's `maybe_add_creds` uses `current_uid_gid`).
    pub fn scm_cred(&self) -> crate::unix::Ucred {
        let c = self.task.cred.borrow();
        crate::unix::Ucred::new(self.tgid(), &self.t.group, c.ruid, c.rgid)
    }

    /// File-creation mask.
    pub fn umask(&self) -> u32 {
        self.t.fs.borrow().umask
    }

    /// Whether there is a deliverable signal, or the thread has been asked to exit.
    pub fn interrupted(&self) -> bool {
        crate::signal::interrupted(self)
    }

    /// Releases the BKL and waits, see [`block`]. No shared kernel object may be borrowed while
    /// waiting.
    pub fn wait(
        &mut self,
        deadline: Option<Instant>,
        host: &mut [(i32, i16, i16)],
    ) -> Result<(), Errno> {
        self.wait_on(deadline, host, wake::ALL)
    }

    /// Waits only for a direct notification (futex wake, signal, being ended) or a timeout;
    /// [`request_wake`] does not wake it. The caller must make sure that every place that makes
    /// its condition true notifies `self.task.event` directly.
    pub fn wait_alone(&mut self, deadline: Option<Instant>) -> Result<(), Errno> {
        self.wait_on(deadline, &mut [], 0)
    }

    /// The same as [`Cx::wait`], but woken only by the channels in `interest` ([`wake`]). The
    /// caller must make sure that the changes that make its condition true all request these
    /// channels.
    pub fn wait_on(
        &mut self,
        deadline: Option<Instant>,
        host: &mut [(i32, i16, i16)],
        interest: u32,
    ) -> Result<(), Errno> {
        self.wait_for(deadline, host, interest, None)
    }

    /// Waits, with no deadline, for a change on object `object` (a pipe, the kernel log)
    /// ([`request_wake_object`]), a change that requests [`wake::FILE`] or all channels, or a
    /// direct notification.
    pub fn wait_object(&mut self, object: wake::Object) -> Result<(), Errno> {
        self.wait_for(None, &mut [], wake::FILE, Some(&[object]))
    }

    /// The same as [`Cx::wait`], but changes that affect only objects ([`request_wake_object`])
    /// wake it only when the object is one in `objects`. The caller must make sure that each change
    /// that makes its condition true either requests one of these objects or requests some
    /// channel in `interest` ([`request_wake_on`], [`request_wake`]).
    pub fn wait_objects(
        &mut self,
        deadline: Option<Instant>,
        host: &mut [(i32, i16, i16)],
        interest: u32,
        objects: &[wake::Object],
    ) -> Result<(), Errno> {
        self.wait_for(deadline, host, interest, Some(objects))
    }

    fn wait_for(
        &mut self,
        deadline: Option<Instant>,
        host: &mut [(i32, i16, i16)],
        interest: u32,
        objects: Option<&[wake::Object]>,
    ) -> Result<(), Errno> {
        self.invalidate_native_inline_io()?;
        let k = self.k.take().expect("BKL is held");
        self.task.sleeping.store(true, Ordering::SeqCst);
        let relock = Relock(self);
        let cx = &mut *relock.0;
        let event = &cx.task.event;
        let (k, r) = block_for(cx.shared, k, event, deadline, host, interest, objects);
        cx.k = Some(k);
        r
    }

    /// Runs `f` (host I/O that may block) with the BKL released. `f` must not access any kernel
    /// object: it is `Send`, so it cannot capture `Rc`, `RefCell` or references to them.
    ///
    /// Flushes any staged native inline writes beforehand (recording a sticky `flush_fault` if
    /// flushing fails). Callers that must abort before running `f` when a prior user write cannot
    /// be committed should call [`Cx::invalidate_native_inline_io`] first.
    pub fn unlocked<R>(&mut self, f: impl FnOnce() -> R + Send) -> R {
        // Flush any already-staged inline writes before releasing the BKL and invalidate cached
        // inputs (recording any flush EFAULT on `NativeInlineIo::flush_fault` for propagation).
        // When other threads share the native helper, also invalidate output capabilities across
        // the BKL release so concurrent `mprotect`/`munmap` cannot race with later output staging.
        if self.task.native_inline_active.get() {
            let multi_threaded = self
                .task
                .native
                .borrow()
                .as_ref()
                .is_some_and(|nt| nt.proc().is_multithreaded());
            let _ = if multi_threaded {
                self.invalidate_native_inline_io()
            } else {
                self.flush_native_inline_out()
            };
        }
        crate::cell::assert_none_held();
        self.task.sleeping.store(true, Ordering::SeqCst);
        drop(self.k.take());
        let _relock = Relock(self);
        f()
    }
}

/// A [`Cx`] that has released the BKL ([`Cx::wait_on`] and the like, [`Cx::unlocked`]): on drop,
/// takes the BKL if it has not been taken again yet. On a normal return that is just re-taking
/// the lock; the same happens on a panic while the lock is released (a kernel-layer bug,
/// [`crate::bug`]): the `Rc`s (vfs, open files...) dropped by the outer frames the unwinding
/// passes through must be dropped while holding the BKL, because their counts are not atomic and
/// would be changed together with a thread holding the BKL at the same time; a lost update frees
/// them early.
struct Relock<'c, 'a>(&'c mut Cx<'a>);

impl Drop for Relock<'_, '_> {
    fn drop(&mut self) {
        if self.0.k.is_none() {
            self.0.k = Some(self.0.shared.lock());
        }
        self.0.task.sleeping.store(false, Ordering::SeqCst);
    }
}

// ---- Waiting and waking ----

/// Releases the BKL and waits: re-takes the BKL and returns when the event is signalled
/// ([`request_wake`], signals), a host fd in `host` becomes ready, or `deadline` is reached. The
/// caller re-checks its own condition. `interest` is the channels of interest ([`wake`]); when it
/// is 0 the waiter is not put on the list [`request_wake`] wakes, and wakes only when `event` is
/// signalled directly (futex).
pub(crate) fn block<'a>(
    shared: &'a Shared,
    k: Bkl<'a>,
    event: &Arc<Event>,
    deadline: Option<Instant>,
    host: &mut [(i32, i16, i16)],
    interest: u32,
) -> (Bkl<'a>, Result<(), Errno>) {
    block_for(shared, k, event, deadline, host, interest, None)
}

/// [`block`]; when `objects` is not None, changes that affect only other objects
/// ([`request_wake_object`]) do not wake it.
pub(crate) fn block_for<'a>(
    shared: &'a Shared,
    mut k: Bkl<'a>,
    event: &Arc<Event>,
    deadline: Option<Instant>,
    host: &mut [(i32, i16, i16)],
    interest: u32,
    objects: Option<&[wake::Object]>,
) -> (Bkl<'a>, Result<(), Errno>) {
    crate::cell::assert_none_held();
    let listed = interest != 0;
    let mut dirty_watch = false;
    if listed {
        let wanted = Wanted::from_slice(objects);
        dirty_watch = interest & wake::FILE != 0 && wanted.affects_pipe_watch_mask();
        k.waiters.push((event.clone(), interest, wanted));
        if dirty_watch {
            k.pipe_watch_dirty.set(true);
        }
    }
    drop(k);
    let timeout = deadline.map(|d| d.saturating_duration_since(Instant::now()));
    let wait_res = if host.is_empty() {
        event.wait(timeout)
    } else {
        event.poll_with(host, timeout).map(|(_, signaled)| signaled)
    };
    let (r, event_signaled) = match wait_res {
        Ok(signaled) => (Ok(()), signaled),
        // A host signal interrupted the wait (a debugger, say): treat it as an ordinary wake-up;
        // conservatively clear the event on any error in case a signal raced with teardown.
        Err(e) if e == Errno::EINTR.0 => (Ok(()), true),
        Err(e) => (Err(Errno(e)), true),
    };
    let mut k = shared.lock();
    if event_signaled || event.is_signaled() {
        event.clear();
    }
    if listed {
        k.waiters.retain(|(e, ..)| !Arc::ptr_eq(e, event));
        if dirty_watch {
            k.pipe_watch_dirty.set(true);
        }
    }
    (k, r)
}

/// Requests that all waiting threads be woken when the BKL is released. The caller holds the BKL.
pub(crate) fn request_wake() {
    note_wake(wake::ALL, None);
}

/// A file lock, lease or open-file position lock was released or changed: wakes only the waiters
/// interested in [`wake::LOCK`]. The caller holds the BKL.
pub(crate) fn request_wake_locks() {
    request_wake_on(wake::LOCK);
}

/// Requests that, when the BKL is released, the waiters interested in any channel in `channels`
/// ([`wake`]) be woken. The caller holds the BKL.
pub(crate) fn request_wake_on(channels: u32) {
    note_wake(channels, None);
}

/// A change that affects only object `object` (data in a pipe, an eventfd's count, a PTY's input
/// and output, messages in an AF_UNIX channel...): wakes only the waiters that registered this
/// object ([`Cx::wait_object`], [`Cx::wait_objects`]), plus [`wake::FILE`] waiters that named no
/// objects. Every pipe read or write of a shell used to wake the processes reading other pipes
/// (the shell outside `$(...)`, `tail`), and poll and epoll waiters were also woken by every such
/// change. The caller holds the BKL.
pub(crate) fn request_wake_object(object: wake::Object) {
    note_wake(wake::OBJECTS, Some(object));
}

/// Records a wake request ([`request_wake`] and the like) on the current thread while holding the
/// BKL. Requests made without the BKL (standalone unit tests exercising kernel objects directly)
/// are ignored rather than stored in a cross-kernel global fallback.
fn note_wake(channels: u32, object: Option<wake::Object>) {
    if HELD.get() == 0 {
        return;
    }
    PENDING.with_borrow_mut(|(c, objects)| {
        *c |= channels;
        if let Some(o) = object
            && !objects.contains(&o)
        {
            objects.push(o);
        }
    });
}

/// Signals `event` only after the BKL is released. The woken thread will take the BKL right away:
/// woken before the release, it would only go back to sleep waiting for the lock, and would need
/// waking once more when this side releases it (every time a shell waits for a child). The caller
/// holds the BKL.
pub(crate) fn signal_later(event: &Arc<Event>) {
    SIGNALS.with_borrow_mut(|s| {
        if !s.iter().any(|e| Arc::ptr_eq(e, event)) {
            s.push(event.clone());
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::process::Tier;

    /// Tids run up to `PID_MAX - 1`, never `PID_MAX`, and then start again from 300, as after a
    /// write of `ns_last_pid`.
    #[test]
    fn tids_wrap_to_300_below_pid_max() {
        let mut k = Kernel::new(Tier::Interpreter);
        k.set_last_pid(PID_MAX - 2);
        assert_eq!(k.alloc_tid(), Ok(PID_MAX - 1));
        assert_eq!(k.last_pid(), PID_MAX - 1);
        assert_eq!(k.alloc_tid(), Ok(crate::pidns::RESERVED_PIDS));
        assert_eq!(k.last_pid(), crate::pidns::RESERVED_PIDS);
        // Nothing took 300 (no task was created): after the largest number it is free again
        k.set_last_pid(PID_MAX);
        assert_eq!(k.alloc_tid(), Ok(crate::pidns::RESERVED_PIDS));

        // Lowering pid_max wraps allocation below the new bound and rejects set_tid >= pid_max
        k.pid_max = 303;
        k.set_last_pid(301);
        assert_eq!(k.alloc_tid(), Ok(302));
        assert_eq!(k.alloc_tid(), Ok(300));
        assert_eq!(k.alloc_tid(), Ok(301));
        assert_eq!(k.alloc_tid(), Ok(302));
        let pid_ns = crate::pidns::PidNs::init();
        let cred = crate::cred::Cred::root();
        assert_eq!(k.choose_pid(&pid_ns, &cred, &[303]), Err(Errno::EINVAL));
        assert_eq!(k.choose_pid(&pid_ns, &cred, &[302]), Ok(302));
    }

    /// Two kernels in one host process: wake-ups requested while A holds its lock are not taken by
    /// B releasing its lock in the meantime ([`PENDING`]). They used to be global; B's release
    /// cleared them, and A's waiters slept forever.
    #[test]
    fn wakeups_stay_with_their_kernel() {
        let a = Shared::new(Kernel::new(Tier::Interpreter));
        let b = Shared::new(Kernel::new(Tier::Interpreter));
        let event = Arc::new(Event::new().unwrap());
        a.lock()
            .waiters
            .push((event.clone(), wake::LOCK, Wanted::Any));
        // Requests made without holding the BKL are ignored rather than leaking into a later
        // kernel's lock release
        request_wake_on(wake::LOCK);
        drop(a.lock());
        assert!(!event.is_signaled());
        let k = a.lock();
        request_wake_on(wake::LOCK);
        std::thread::scope(|s| {
            s.spawn(|| drop(b.lock())).join().unwrap();
        });
        assert!(!event.is_signaled());
        drop(k);
        assert!(event.is_signaled());
    }

    fn populated_ipc_ns(k: &mut Kernel) -> Rc<crate::nsproxy::IpcNs> {
        use crate::cred::Cred;
        use crate::ipc::{IPC_CREAT, Msg, MsgQueue, SemSet, ShmSeg};
        use crate::mm::SharedMemory;
        let ns = k.new_ipc_ns(k.init_ns.ipc.owner.clone(), (0, 0));
        let root = Cred::root();
        let owner = (&root, root.user_ns.as_ref());
        let ipc = k.ipc_mut(ns.id);
        let msg_id = ipc
            .msg
            .get_or_create(
                10,
                IPC_CREAT | 0o600,
                owner,
                16,
                |_| Ok(()),
                || Ok(MsgQueue::new(16384)),
            )
            .unwrap();
        ipc.msg.get_mut(msg_id).unwrap().1.msgs.push_back(Msg {
            mtype: 1,
            text: vec![0xaa; 64],
        });
        ipc.sem
            .get_or_create(
                20,
                IPC_CREAT | 0o600,
                owner,
                16,
                |_| Ok(()),
                || SemSet::new(2),
            )
            .unwrap();
        ipc.shm
            .get_or_create(
                30,
                IPC_CREAT | 0o600,
                owner,
                16,
                |_| Ok(()),
                || {
                    Ok(ShmSeg {
                        mem: SharedMemory::new(4096)?,
                        size: 4096,
                        atime: 0,
                        dtime: 0,
                        ctime: 0,
                        cpid: 1,
                        lpid: 1,
                    })
                },
            )
            .unwrap();
        assert_eq!((ipc.msg.len(), ipc.sem.len(), ipc.shm.len()), (1, 1, 1));
        ns
    }

    pub(crate) fn nsfs_ipc_file(ns: Rc<crate::nsproxy::IpcNs>) -> FileRef {
        use crate::cred::Cred;
        use crate::fd::{FileKind, OpenFile, oflags};
        use crate::nsproxy::NsRef;
        use crate::pseudo::{NsKind, PseudoNode};
        let id = ns.id;
        OpenFile::new(
            FileKind::Proc {
                mnt: crate::vfs::PROC_MOUNT,
                node: PseudoNode::NsFile(NsKind::Ipc, id),
                data: Vec::new(),
                fresh: false,
                mm: None,
                ns: Some(NsRef::Ipc(ns)),
                klog: None,
                opener: Rc::new(Cred::root()),
                event: None,
            },
            oflags::O_RDONLY,
        )
    }

    /// Closing the last `/proc/<pid>/ns/ipc` fd pinning an IPC namespace whose processes have
    /// already exited reaps its `Kernel::ipcs` entry and SysV objects without waiting for any
    /// unrelated process to exit.
    #[test]
    fn closing_last_nsfs_fd_reaps_ipc_namespace() {
        let shared = Shared::new(Kernel::new(Tier::Interpreter));
        let (init_id, ns_id) = {
            let mut k = shared.lock();
            let init_id = k.init_ns.ipc.id;
            let ns = populated_ipc_ns(&mut k);
            let ns_id = ns.id;

            let mut fds = FdTable::new();
            let fd = fds.install(nsfs_ipc_file(ns), false, 0..64).unwrap();
            // All processes in the namespace exited, leaving only the open nsfs fd
            k.collect_ipc();
            assert!(k.ipcs.contains_key(&ns_id));

            // Closing the last nsfs fd drops the last IpcNs reference; releasing the BKL reaps it
            drop(fds.close(fd).unwrap());
            (init_id, ns_id)
        };
        let k = shared.lock();
        assert!(!k.ipcs.contains_key(&ns_id));
        assert!(k.ipcs.contains_key(&init_id));
    }

    /// Unmounting the last nsfs bind mount (or tearing down a mount namespace holding an mqueue or
    /// nsfs mount) pinning an IPC namespace immediately frees its `Kernel::ipcs` entry.
    #[test]
    fn unmounting_last_pinned_mount_reaps_ipc_namespace() {
        use crate::nsproxy::NsRef;
        use crate::pseudo::{NsKind, PseudoNode};
        use crate::vfs::{Fs, INIT_MNT_NS, Node, PROC_MOUNT, ROOT_MOUNT, store::ROOT};
        use std::collections::HashSet;

        let dir = std::env::temp_dir().join(format!(
            "appine-ipc-reap-mnt-{}-{}",
            std::process::id(),
            crate::vfs::new_ns_id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        drop(crate::vfs::store::Store::create(&dir).unwrap());
        let vfs = Vfs::open(&dir).unwrap();
        let (pin_ino, _) = vfs
            .store()
            .create_file(ROOT, b"ipc-pin", 0o444, 0, 0)
            .unwrap();
        let point = (
            Node::Store(ROOT_MOUNT, pin_ino),
            Some((Node::ROOT, b"ipc-pin".to_vec())),
        );

        let shared = Shared::new(Kernel::new(Tier::Interpreter));
        let (ns1_id, ns2_id) = {
            let mut k = shared.lock();

            // Case 1: bind-mounted nsfs file in the boot mount namespace
            let ns1 = populated_ipc_ns(&mut k);
            let ns1_id = ns1.id;
            let mnt_id = vfs.add_mount(
                Fs::Nsfs,
                Node::Pseudo(PROC_MOUNT, PseudoNode::NsFile(NsKind::Ipc, ns1_id)),
                point,
                0,
                b"nsfs".to_vec(),
                Some(Fs::Nsfs.dev()),
            );
            vfs.update_mount(mnt_id, |m| m.pin = Some(NsRef::Ipc(ns1)));
            k.collect_ipc();
            assert!(k.ipcs.contains_key(&ns1_id));

            // Unmounting and collecting drops the mount and its pin; collect_ipc reaps it
            vfs.umount_tree(mnt_id);
            vfs.collect(&HashSet::new());
            k.collect_ipc();
            assert!(!k.ipcs.contains_key(&ns1_id));

            // Case 2: mqueue mount inside a non-initial mount namespace torn down on collect
            let (child_mnt_ns, remapped) = vfs.copy_ns(INIT_MNT_NS, k.init_ns.ipc.owner.clone());
            let child_root_mnt = remapped[&ROOT_MOUNT];
            let mq_dir = vfs.store().mkdir(ROOT, b"mq", 0o755, 0, 0).unwrap();
            let mq_point = (
                Node::Store(child_root_mnt, mq_dir),
                Some((Node::Store(child_root_mnt, ROOT), b"mq".to_vec())),
            );
            let ns2 = populated_ipc_ns(&mut k);
            let ns2_id = ns2.id;
            let mq_mnt = vfs.add_mount(
                Fs::Mqueue,
                Node::Pseudo(0, PseudoNode::MqRoot(ns2_id)),
                mq_point,
                0,
                b"mqueue".to_vec(),
                Some(vfs.mq_dev(ns2_id)),
            );
            vfs.update_mount(mq_mnt, |m| m.pin = Some(NsRef::Ipc(ns2)));
            k.collect_ipc();
            assert!(k.ipcs.contains_key(&ns2_id));

            // Dropping the last reference to the mount namespace tears down its mounts on collect;
            // Bkl::drop reaps ns2 as at the end of a syscall or exit
            drop(child_mnt_ns);
            vfs.collect(&HashSet::new());
            (ns1_id, ns2_id)
        };
        let k = shared.lock();
        assert!(!k.ipcs.contains_key(&ns1_id));
        assert!(!k.ipcs.contains_key(&ns2_id));
        drop(k);
        drop(vfs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Closing the last `O_PATH` or open fd on a pinned IPC sysctl (`/proc/sys/kernel/shmmax`)
    /// reaps the IPC namespace once no other holder remains.
    #[test]
    fn dropping_last_ipc_sysctl_fd_reaps_ipc_namespace() {
        use crate::fd::{FileKind, OpenFile, oflags};
        use crate::pseudo::{PinnedIpc, PseudoNode};

        let shared = Shared::new(Kernel::new(Tier::Interpreter));
        let ns_id = {
            let mut k = shared.lock();
            let ns = populated_ipc_ns(&mut k);
            let ns_id = ns.id;
            let file = OpenFile::new(
                FileKind::Path(Node::Pseudo(
                    crate::vfs::PROC_MOUNT,
                    PseudoNode::IpcSysctl(b"sys/kernel/shmmax", PinnedIpc(ns)),
                )),
                oflags::O_PATH,
            );
            k.collect_ipc();
            assert!(k.ipcs.contains_key(&ns_id));
            drop(file);
            ns_id
        };
        assert!(!shared.lock().ipcs.contains_key(&ns_id));
    }

    /// Breaking an `AF_UNIX` `SCM_RIGHTS` cycle carrying the last IPC nsfs fd reaps the IPC
    /// namespace.
    #[test]
    fn scm_rights_gc_reaps_pinned_ipc_namespace() {
        use crate::fd::{FileKind, OpenFile, oflags};
        use crate::net::Socket;
        use crate::unix::{Link, Packet, SendingRights, Ucred, UnixSocket};

        let shared = Shared::new(Kernel::new(Tier::Interpreter));
        let ns_id = {
            let mut k = shared.lock();
            let ns = populated_ipc_ns(&mut k);
            let ns_id = ns.id;
            let nsfs = nsfs_ipc_file(ns);

            let (a, b) = UnixSocket::pair(1, Ucred::of(1, 0, 0));
            let to_b = match &a.link {
                Link::Stream { tx, .. } => tx.clone(),
                _ => unreachable!(),
            };
            let sock = |s| {
                OpenFile::new(
                    FileKind::Socket(Rc::new(RefCell::new(Socket::Unix(s)))),
                    oflags::O_RDWR,
                )
            };
            let (a_file, b_file) = (sock(a), sock(b));
            let fds = SendingRights::track(&mut k, vec![b_file.clone(), nsfs])
                .unwrap()
                .into_packet(&mut k, &to_b);
            to_b.borrow_mut().push(Packet {
                data: b"x".to_vec(),
                off: 0,
                fds,
                cred: Ucred::of(1, 0, 0),
                from: Vec::new(),
                outq: None,
                time: None,
            });
            drop((a_file, b_file, to_b));

            // Still pinned inside the cyclic SCM_RIGHTS packet
            k.collect_ipc();
            assert!(k.ipcs.contains_key(&ns_id));

            crate::unix::collect(&mut k);
            ns_id
        };
        assert!(!shared.lock().ipcs.contains_key(&ns_id));
    }

    /// `ipc_dead` is per-kernel: another kernel releasing its BKL cannot steal the flag for a dead
    /// IPC namespace belonging to this kernel.
    #[test]
    fn ipc_reap_stays_with_its_kernel() {
        let a = Shared::new(Kernel::new(Tier::Interpreter));
        let b = Shared::new(Kernel::new(Tier::Interpreter));
        let ns_id = {
            let mut ka = a.lock();
            let owner = ka.init_ns.ipc.owner.clone();
            let ns = ka.new_ipc_ns(owner, (0, 0));
            let ns_id = ns.id;
            drop(ns);
            // Another kernel takes and drops its BKL while `a` still holds its own
            std::thread::scope(|s| {
                s.spawn(|| drop(b.lock())).join().unwrap();
            });
            assert!(ka.ipcs.contains_key(&ns_id));
            ns_id
        };
        assert!(!a.lock().ipcs.contains_key(&ns_id));
    }

    #[test]
    fn hold_separates_held_from_watchdog_info_cache_line() {
        assert!(std::mem::offset_of!(Hold, info) >= 64);
        assert!(std::mem::size_of::<HoldInfo>() <= 64);
    }

    #[test]
    fn pending_wakeups_reuses_object_vec_capacity() {
        let shared = Shared::new(Kernel::new(Tier::Interpreter));
        {
            let _k = shared.lock();
            request_wake_object(0x1000);
            request_wake_object(0x2000);
            assert!(has_pending_wakeups());
        }
        assert!(!has_pending_wakeups());
        let cap_after_first = PENDING.with_borrow(|(_, o)| {
            assert!(o.is_empty());
            o.capacity()
        });
        assert!(cap_after_first >= 2);
        {
            let _k = shared.lock();
            request_wake_object(0x3000);
        }
        let cap_after_second = PENDING.with_borrow(|(_, o)| {
            assert!(o.is_empty());
            o.capacity()
        });
        assert_eq!(cap_after_second, cap_after_first);
    }

    #[test]
    fn wanted_inline_and_many_matching() {
        let any = Wanted::from_slice(None);
        assert!(matches!(any, Wanted::Any));
        assert!(any.as_slice().is_none());
        assert!(any.contains(0x100));
        assert!(any.contains_any(&[0x100]));
        assert!(any.affects_pipe_watch_mask());

        let empty = Wanted::from_slice(Some(&[]));
        assert!(matches!(empty, Wanted::Inline(_, 0)));
        assert_eq!(empty.as_slice(), Some(&[][..]));
        assert!(!empty.contains(0x100));
        assert!(!empty.contains_any(&[0x100]));
        assert!(!empty.affects_pipe_watch_mask());

        let one = Wanted::from_slice(Some(&[0x200]));
        assert!(matches!(one, Wanted::Inline(_, 1)));
        assert_eq!(one.as_slice(), Some(&[0x200][..]));
        assert!(one.contains(0x200));
        assert!(!one.contains(0x300));
        assert!(one.contains_any(&[0x100, 0x200]));
        assert!(!one.contains_any(&[0x100, 0x300]));
        assert!(one.affects_pipe_watch_mask());

        // 2 objects stay inline without sorting.
        let two = Wanted::from_slice(Some(&[0x400, 0x200]));
        assert!(matches!(two, Wanted::Inline(_, 2)));
        assert_eq!(two.as_slice(), Some(&[0x400, 0x200][..]));
        assert!(two.contains(0x200));
        assert!(two.contains(0x400));
        assert!(!two.contains(0x300));
        assert!(two.contains_any(&[0x100, 0x200]));
        assert!(two.contains_any(&[0x400]));
        assert!(!two.contains_any(&[0x100, 0x300]));
        assert!(two.affects_pipe_watch_mask());

        // 3+ objects spill to a sorted boxed slice for binary search.
        let many = Wanted::from_slice(Some(&[0x500, 0x100, 0x300, 0x200]));
        assert!(matches!(many, Wanted::Many(_)));
        assert_eq!(many.as_slice(), Some(&[0x100, 0x200, 0x300, 0x500][..]));
        for obj in [0x100, 0x200, 0x300, 0x500] {
            assert!(many.contains(obj));
            assert!(many.contains_any(&[0x999, obj]));
        }
        assert!(!many.contains(0x400));
        assert!(!many.contains_any(&[0x050, 0x400, 0x600]));
        assert!(many.affects_pipe_watch_mask());
    }

    #[test]
    fn pipe_watch_mask_cache_invalidation() {
        let shared = Arc::new(Shared::new(Kernel::new(Tier::Interpreter)));
        {
            let k = shared.lock();
            assert!(!k.pipe_watch_dirty.get());
            assert_eq!(k.pipe_watch_mask(), 0);
        }

        // Helper that runs one block_for wait on a background thread and lets `check` inspect
        // `Kernel` while the waiter is parked.
        let run_wait =
            |interest: u32, objects: Option<Vec<wake::Object>>, check: &dyn Fn(&Kernel)| {
                let event = Arc::new(Event::new().unwrap());
                let wake_ev = event.clone();
                let s = shared.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                let handle = std::thread::spawn(move || {
                    let k = s.lock();
                    tx.send(()).unwrap();
                    let (_k, r) = block_for(
                        &s,
                        k,
                        &event,
                        Some(Instant::now() + std::time::Duration::from_secs(5)),
                        &mut [],
                        interest,
                        objects.as_deref(),
                    );
                    r.unwrap();
                });
                rx.recv().unwrap();
                {
                    let k = shared.lock();
                    check(&k);
                }
                wake_ev.signal();
                handle.join().unwrap();
            };

        // Non-FILE waiters and 0-object FILE waiters leave the cache clean at 0.
        run_wait(wake::CHILD, None, &|k| {
            assert!(!k.pipe_watch_dirty.get());
            assert_eq!(k.pipe_watch_mask(), 0);
        });
        run_wait(wake::FILE, Some(Vec::new()), &|k| {
            assert!(!k.pipe_watch_dirty.get());
            assert_eq!(k.pipe_watch_mask(), 0);
        });

        // Object-specific FILE waiter dirties the cache on push, Bkl::drop recomputes and clears
        // dirty, and waiter exit dirties and restores the mask to 0.
        let obj1: wake::Object = 0x1234_5000;
        let obj2: wake::Object = 0x5678_9000;
        run_wait(wake::FILE, Some(vec![obj1, obj2]), &|k| {
            let expected = pipe_watch_bit(obj1) | pipe_watch_bit(obj2);
            assert!(!k.pipe_watch_dirty.get());
            assert_eq!(k.pipe_watch_cache.get(), expected);
            assert_eq!(
                shared.fast_pipe.watch_mask.load(Ordering::Relaxed),
                expected
            );
            assert_eq!(k.pipe_watch_mask(), expected);
        });
        {
            let k = shared.lock();
            assert!(!k.pipe_watch_dirty.get());
            assert_eq!(k.pipe_watch_cache.get(), 0);
            assert_eq!(shared.fast_pipe.watch_mask.load(Ordering::Relaxed), 0);
            assert_eq!(k.pipe_watch_mask(), 0);
        }

        // Wildcard FILE waiter forces u64::MAX and clears on exit.
        run_wait(wake::FILE, None, &|k| {
            assert_eq!(k.pipe_watch_mask(), u64::MAX);
        });
        assert_eq!(shared.lock().pipe_watch_mask(), 0);

        // Global watchers (edge_waiters) override cached mask to u64::MAX and restore cleanly.
        {
            let mut k = shared.lock();
            let ev = Arc::new(Event::new().unwrap());
            k.edge_waiters.push(ev);
            assert_eq!(k.pipe_watch_mask(), u64::MAX);
            k.edge_waiters.clear();
            assert_eq!(k.pipe_watch_mask(), 0);
        }
    }
}
