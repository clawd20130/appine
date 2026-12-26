//! Namespaces (the kernel/ns map): `clone` and `unshare` create mount, user, pid
//! (`crate::pidns`), UTS, IPC, network, cgroup and time namespaces (`crate::nsproxy`; a new time
//! namespace is the one for children, and of the clone calls only clone3 can ask for it);
//! `/proc/<pid>/ns/*` (`crate::pseudo::NsKind`); ioctls on namespace files; setns(2) through a
//! namespace file or a pidfd. Namespace files that are open or bind-mounted elsewhere keep their
//! namespace alive ([`NsRef`]).

use std::rc::Rc;

use super::SysResult;
use crate::cred::{Cred, MAX_USER_NS_LEVEL, UserNs, cap};
use crate::errno::Errno;
use crate::fd::{FileKind, Pidfd};
use crate::kernel::{Cx, Kernel};
use crate::nsproxy::{CgroupNs, Counted, IpcNs, NetNs, NsRef, TimeNs, UtsNs};
use crate::pidns::{MAX_PID_NS_LEVEL, PidNs};
use crate::pseudo::{NsKind, PseudoNode};
use crate::task::FsContext;
use crate::vfs::{MntNs, MountId, Node, Vfs, new_ns_id};

// ---- Creating namespaces (clone, unshare) ----

/// Creates a user namespace (Linux 6.1's `create_user_ns`) and moves `cred` into it: nesting goes
/// up to level 33 at most and the user namespaces counted under the parent stay within their limits
/// (ENOSPC; older kernels give EUSERS for the level), a chrooted process may not (EPERM), and the
/// creator's effective user ID and group ID must be mapped in the old namespace (EPERM).
/// `chrooted` means the root directory is not the mount namespace's root.
pub(super) fn new_user_ns(cx: &mut Cx<'_>, cred: &mut Cred, chrooted: bool) -> Result<(), Errno> {
    let parent = cred.user_ns.clone();
    if parent.level > MAX_USER_NS_LEVEL {
        return Err(Errno::ENOSPC);
    }
    check_counts(cx.k(), &[Counted::User], &parent, cred.euid)?;
    if chrooted {
        return Err(Errno::EPERM);
    }
    if parent.uid_map.borrow().up(cred.euid).is_none()
        || parent.gid_map.borrow().up(cred.egid).is_none()
    {
        return Err(Errno::EPERM);
    }
    let setfcap = cred.cap_effective & 1 << cap::SETFCAP != 0;
    let ns = UserNs::child(&parent, cred.euid, setfcap);
    ns.mq_max
        .set(cx.t.group.borrow().rlimits[crate::process::RLIMIT_MSGQUEUE as usize].0);
    cx.k()
        .ucounts
        .add(Counted::User, &parent, cred.euid, ns.clone(), Some(ns.id));
    cred.enter_user_ns(ns);
    Ok(())
}

/// Whether namespaces of `kinds` that effective user `euid` creates in user namespace `owner` stay
/// within the limits of `/proc/sys/user/max_*_namespaces` ([`crate::nsproxy::Ucounts`]): ENOSPC
/// if not, before anything is created (Linux's `inc_ucount` failing in `copy_namespaces`).
pub(super) fn check_counts(
    k: &mut Kernel,
    kinds: &[Counted],
    owner: &UserNs,
    euid: u32,
) -> Result<(), Errno> {
    let init = crate::nsproxy::default_ns_limit(k.threads_max);
    for &kind in kinds {
        k.ucounts.check(kind, owner, euid, init)?;
    }
    Ok(())
}

/// Counts namespace `ns` of `kind`, created by `euid` in user namespace `owner` after
/// [`check_counts`], for as long as it lives.
pub(super) fn count(
    k: &mut Kernel,
    kind: Counted,
    owner: &UserNs,
    euid: u32,
    ns: Rc<dyn std::any::Any>,
) {
    k.ucounts.add(kind, owner, euid, ns, None);
}

/// The root directory is not the mount namespace's root (chrooted; Linux's `current_chrooted`).
pub(super) fn chrooted(cx: &Cx<'_>) -> bool {
    let Ok(vfs) = cx.vfs() else {
        return false;
    };
    vfs.ns_root(cx.mnt_ns())
        .is_some_and(|root| root != cx.root())
}

/// Creates a pid namespace (Linux 6.1's `copy_pid_ns`, `create_pid_namespace`) under `parent` (the
/// one new children are in), owned by user namespace `owner`: `parent` must be the caller's own
/// namespace (EINVAL after unshare but before entering it), `owner` must be `parent`'s owner or
/// one of its descendants (EPERM), and nesting goes up to 32 levels (ENOSPC).
pub(super) fn new_pid_ns(
    active: &PidNs,
    parent: &Rc<PidNs>,
    owner: Rc<UserNs>,
) -> Result<Rc<PidNs>, Errno> {
    if parent.id != active.id {
        return Err(Errno::EINVAL);
    }
    if !parent.owner.is_ancestor_of(&owner) {
        return Err(Errno::EPERM);
    }
    if parent.level + 1 > MAX_PID_NS_LEVEL {
        return Err(Errno::ENOSPC);
    }
    Ok(PidNs::child(parent, owner))
}

/// Gives `fs` a new mount namespace owned by user namespace `owner`: copies every mount in the old
/// one and moves the root and the current directory onto the copied mounts (Linux's
/// `copy_mnt_ns`). Without a rootfs only the number changes.
pub(super) fn new_mnt_ns(vfs: Option<&Vfs>, fs: &mut FsContext, owner: Rc<UserNs>) {
    let Some(vfs) = vfs else {
        fs.mnt_ns = MntNs::standalone(new_ns_id(), owner);
        return;
    };
    let (ns, map) = vfs.copy_ns(fs.mnt_ns.id, owner);
    let remap = |n: &Node| match map.get(&n.mnt()) {
        Some(&id) => n.clone().in_mount(id),
        None => n.clone(),
    };
    let (root, cwd) = (remap(&fs.root), remap(&fs.cwd));
    fs.set_root(root);
    fs.set_cwd(cwd);
    fs.mnt_ns = ns;
}

/// A new cgroup namespace owned by user namespace `owner`, rooted at the caller's cgroup `root`.
pub(super) fn new_cgroup_ns(owner: Rc<UserNs>, root: u64) -> Rc<crate::nsproxy::CgroupNs> {
    Rc::new(crate::nsproxy::CgroupNs {
        id: new_ns_id(),
        root,
        owner,
    })
}

// ---- Opening namespace files ----

/// The namespace of kind `kind` numbered `id` (when opening a namespace file): one that still has
/// threads in it (or below it), or one kept by a namespace file that is open or bind-mounted
/// elsewhere.
pub(crate) fn find(k: &Kernel, vfs: Option<&Vfs>, kind: NsKind, id: u64) -> Option<NsRef> {
    let live = match kind {
        NsKind::Mnt => vfs.and_then(|v| v.find_ns(id)).map(NsRef::Mnt),
        NsKind::User => find_user_ns(k, id).map(NsRef::User),
        NsKind::Pid | NsKind::PidForChildren => find_pid_ns(k, id).map(NsRef::Pid),
        NsKind::Uts => find_nsproxy(k, |p| (p.uts.id == id).then(|| NsRef::Uts(p.uts.clone()))),
        NsKind::Ipc => find_nsproxy(k, |p| (p.ipc.id == id).then(|| NsRef::Ipc(p.ipc.clone()))),
        NsKind::Net => find_nsproxy(k, |p| (p.net.id == id).then(|| NsRef::Net(p.net.clone()))),
        NsKind::Cgroup => find_nsproxy(k, |p| {
            (p.cgroup.id == id).then(|| NsRef::Cgroup(p.cgroup.clone()))
        }),
        NsKind::Time | NsKind::TimeForChildren => find_nsproxy(k, |p| {
            [&p.time, &p.time_for_children]
                .into_iter()
                .find(|n| n.id == id)
                .map(|n| NsRef::Time(n.clone()))
        }),
    };
    live.or_else(|| vfs.and_then(|v| v.pinned_ns(id)))
        .or_else(|| {
            // Open namespace files
            k.tasks.values().find_map(|t| {
                let res = t.res.borrow();
                let fds = res.fds.borrow();
                fds.open_fds()
                    .into_iter()
                    .filter_map(|fd| fds.get(fd).ok())
                    .find_map(|f| match &f.borrow().kind {
                        FileKind::Proc { ns: Some(r), .. } if r.id() == id => Some(r.clone()),
                        _ => None,
                    })
            })
        })
}

/// The user namespace numbered `id` that still has processes in it (or below it).
fn find_user_ns(k: &Kernel, id: u64) -> Option<Rc<UserNs>> {
    k.groups.values().find_map(|g| {
        let mut ns = Some(g.borrow().cred.user_ns.clone());
        while let Some(n) = ns {
            if n.id == id {
                return Some(n);
            }
            ns = n.parent.clone();
        }
        None
    })
}

/// The pid namespace numbered `id` that still has processes in it (or below it), or that some
/// thread uses for its children.
fn find_pid_ns(k: &Kernel, id: u64) -> Option<Rc<PidNs>> {
    let up = |ns: Rc<PidNs>| {
        let mut ns = Some(ns);
        while let Some(n) = ns {
            if n.id == id {
                return Some(n);
            }
            ns = n.parent.clone();
        }
        None
    };
    k.groups
        .values()
        .find_map(|g| up(g.borrow().pid_ns.clone()))
        .or_else(|| {
            k.tasks
                .values()
                .find_map(|t| t.pid_ns_children.borrow().clone().and_then(up))
        })
}

/// The UTS, IPC, network or cgroup namespace picked by `f` among those that still have threads.
fn find_nsproxy<T>(k: &Kernel, f: impl Fn(&crate::nsproxy::NsProxy) -> Option<T>) -> Option<T> {
    k.tasks.values().find_map(|t| f(&t.ns.borrow()))
}

// ---- setns ----

/// The namespaces setns switches to (Linux's `struct nsset`): only the one kind for a namespace
/// file, the requested kinds of the target thread for a pidfd.
#[derive(Default)]
struct NsSet {
    user: Option<Rc<UserNs>>,
    mnt: Option<Rc<MntNs>>,
    uts: Option<Rc<UtsNs>>,
    ipc: Option<Rc<IpcNs>>,
    pid: Option<Rc<PidNs>>,
    cgroup: Option<Rc<CgroupNs>>,
    net: Option<Rc<NetNs>>,
    time: Option<Rc<TimeNs>>,
}

impl NsSet {
    fn one(ns: NsRef) -> NsSet {
        let mut set = NsSet::default();
        match ns {
            NsRef::Mnt(n) => set.mnt = Some(n),
            NsRef::User(n) => set.user = Some(n),
            NsRef::Pid(n) => set.pid = Some(n),
            NsRef::Uts(n) => set.uts = Some(n),
            NsRef::Ipc(n) => set.ipc = Some(n),
            NsRef::Net(n) => set.net = Some(n),
            NsRef::Cgroup(n) => set.cgroup = Some(n),
            NsRef::Time(n) => set.time = Some(n),
        }
        set
    }

    /// Snapshot the target thread's active namespaces under PTRACE_MODE_READ_REALCREDS.
    fn of(cx: &Cx<'_>, p: &Pidfd, flags: u64) -> Result<NsSet, Errno> {
        let k = cx.kr();
        let task = p.task(k).ok_or(Errno::ESRCH)?;
        if !super::proc::may_ptrace(cx, p.tid) {
            return Err(Errno::EPERM);
        }
        let want = |kind: NsKind| flags & kind.clone_flag() != 0;
        let ns = task.ns.borrow();
        Ok(NsSet {
            user: want(NsKind::User).then(|| task.cred.borrow().user_ns.clone()),
            mnt: want(NsKind::Mnt).then(|| task.res.borrow().fs.borrow().mnt_ns.clone()),
            uts: want(NsKind::Uts).then(|| ns.uts.clone()),
            ipc: want(NsKind::Ipc).then(|| ns.ipc.clone()),
            pid: want(NsKind::Pid).then(|| k.pid_ns_of(task.tgid)),
            cgroup: want(NsKind::Cgroup).then(|| ns.cgroup.clone()),
            net: want(NsKind::Net).then(|| ns.net.clone()),
            time: want(NsKind::Time).then(|| ns.time.clone()),
        })
    }
}

/// setns(2): `fd` is an open namespace file (`/proc/<pid>/ns/<kind>`, or one
/// bind-mounted elsewhere), and `nstype` is 0 or its matching `CLONE_NEW*`; or `fd` is a pidfd and
/// `nstype` is the kinds of that thread's namespaces to switch to (not 0), all at once. An open
/// namespace file keeps its namespace alive, so it can be entered even after all its processes
/// have exited.
pub(super) fn setns(cx: &mut Cx<'_>, fd: i32, nstype: i32) -> SysResult {
    let file = cx.fds().get(fd)?;
    let nstype = nstype as u32 as u64;
    let (flags, set) = match &file.borrow().kind {
        FileKind::Proc {
            node: PseudoNode::NsFile(kind, _),
            ns: Some(ns),
            ..
        } => {
            if nstype != 0 && nstype != kind.clone_flag() {
                return Err(Errno::EINVAL);
            }
            (kind.clone_flag(), NsSet::one(ns.clone()))
        }
        FileKind::Pidfd(p) => {
            if nstype == 0 || nstype & !super::proc::CLONE_NEW_MASK != 0 {
                return Err(Errno::EINVAL);
            }
            (nstype, NsSet::of(cx, p, nstype)?)
        }
        _ => return Err(Errno::EINVAL),
    };
    let root = validate(cx, &set, flags)?;
    commit(cx, set, root);
    Ok(0)
}

/// Checks, in Linux's order (user, mount, UTS, IPC, pid, cgroup, network, time), whether each kind
/// in `set` may be entered (each namespace type's `install`); if any may not, none is switched.
/// `flags` is the `CLONE_NEW*` kinds to switch. Returns the mount namespace's root directory.
///
/// When a user namespace is entered at the same time, the "capability in one's own user
/// namespace" that the later kinds require is judged in the namespace being entered (Linux's
/// `nsset->cred`), while the capabilities still come from the original credentials: the user who
/// created that user namespace can enter it and its other namespaces at once without
/// `CAP_SYS_ADMIN`.
fn validate(cx: &Cx<'_>, set: &NsSet, flags: u64) -> Result<Option<Node>, Errno> {
    let cred = cx.cred();
    // Each thread's TaskState and TaskRes each hold one reference
    let fs_shared = Rc::strong_count(&cx.t.fs) > 2;
    let threaded = cx.t.group.borrow().threads.len() > 1;
    let here = set.user.clone().unwrap_or_else(|| cred.user_ns.clone());
    // Linux's utsns_install and the like: CAP_SYS_ADMIN is needed both in its owner and in one's
    // own user namespace
    let may_enter = |owner: &UserNs| {
        if cred.ns_capable(owner, cap::SYS_ADMIN) && cred.ns_capable(&here, cap::SYS_ADMIN) {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    };
    // Linux's userns_install: one's own namespace cannot be re-entered (to regain capabilities
    // that way), not allowed for a multithreaded process or a shared fs, and CAP_SYS_ADMIN is
    // needed in the target namespace
    if let Some(ns) = &set.user {
        if ns.id == cred.user_ns.id || threaded || fs_shared {
            return Err(Errno::EINVAL);
        }
        if !cred.ns_capable(ns, cap::SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
    }
    // Linux's mntns_install: first the capabilities, then whether the fs is shared with other
    // threads or processes. When only the mount namespace is switched, one's own fs is checked;
    // when others are switched too, Linux checks the temporary copy (prepare_nsset), which only
    // the caller ever uses
    let mut root = None;
    if let Some(ns) = &set.mnt {
        let vfs = cx.vfs()?;
        if !cred.ns_capable(&ns.owner, cap::SYS_ADMIN)
            || !cred.ns_capable(&here, cap::SYS_CHROOT)
            || !cred.ns_capable(&here, cap::SYS_ADMIN)
        {
            return Err(Errno::EPERM);
        }
        if fs_shared && flags == NsKind::Mnt.clone_flag() {
            return Err(Errno::EINVAL);
        }
        root = Some(vfs.ns_root(ns.id).ok_or(Errno::EINVAL)?);
    }
    if let Some(ns) = &set.uts {
        may_enter(&ns.owner)?;
    }
    if let Some(ns) = &set.ipc {
        may_enter(&ns.owner)?;
    }
    // Linux's pidns_install: only one's own namespace or a descendant of it
    if let Some(ns) = &set.pid {
        may_enter(&ns.owner)?;
        if !cx.pid_ns().is_ancestor_of(ns) {
            return Err(Errno::EINVAL);
        }
    }
    if let Some(ns) = &set.cgroup {
        may_enter(&ns.owner)?;
    }
    if let Some(ns) = &set.net {
        may_enter(&ns.owner)?;
    }
    // Linux's timens_install: not allowed for a multithreaded process (EUSERS), then capabilities
    // are checked like the others
    if let Some(ns) = &set.time {
        if threaded {
            return Err(Errno::EUSERS);
        }
        may_enter(&ns.owner)?;
    }
    Ok(root)
}

/// Switches to the namespaces in `set` (Linux's `commit_nsset`), with `root` the mount namespace's
/// root directory: the root and current directory move there; before switching the IPC namespace,
/// SEM_UNDO adjustments are applied and dropped (`exit_sem`); the pid namespace is the one later
/// children are created in (one whose process 1 has exited cannot get any, ENOMEM). Both the time
/// namespace of the caller and the one for its children become it, and its offsets can no longer
/// be changed (Linux's `timens_commit`).
fn commit(cx: &mut Cx<'_>, set: NsSet, root: Option<Node>) {
    if let Some(ns) = set.user {
        let old = cx.cred();
        let mut cred = old.clone();
        cred.enter_user_ns(ns);
        // Linux's commit_creds sets dumpable to fs.suid_dumpable and clears pdeathsig when
        // entering a user namespace not owned by the caller's euid (!cred_cap_issubset(old, new))
        if !cred.caps_subset_of(&old) {
            let mode = crate::coredump::suid_dumpable(cx.kr());
            cx.t.group.borrow_mut().set_dumpable_mode(mode);
            cx.task.pdeathsig.set(0);
        }
        cx.set_cred(cred);
    }
    if let (Some(ns), Some(root)) = (set.mnt, root) {
        // When a pidfd setns combines CLONE_NEWNS with other namespace types while the fs context
        // is shared (Linux's prepare_nsset copies fs_struct), switch only the caller's own copy
        // rather than mutating the shared FsContext seen by other tasks
        if Rc::strong_count(&cx.t.fs) > 2 {
            let umask = cx.t.fs.borrow().umask;
            let copy = FsContext {
                root: root.clone(),
                cwd: root,
                umask,
                mnt_ns: ns,
            };
            cx.set_fs(Rc::new(crate::cell::RefCell::new(copy)));
        } else {
            let mut fs = cx.t.fs.borrow_mut();
            fs.set_root(root.clone());
            fs.set_cwd(root);
            fs.mnt_ns = ns;
        }
        cx.shared.fast_changed();
    }
    if set.ipc.is_some() {
        crate::ipc::leave_undo(cx);
    }
    {
        let mut p = cx.task.ns.borrow_mut();
        if let Some(ns) = set.uts {
            p.uts = ns;
        }
        if let Some(ns) = set.ipc {
            p.ipc = ns;
        }
        if let Some(ns) = set.cgroup {
            p.cgroup = ns;
        }
        if let Some(ns) = set.net {
            p.net = ns;
        }
    }
    if let Some(ns) = set.pid {
        *cx.task.pid_ns_children.borrow_mut() = Some(ns);
    }
    if let Some(ns) = set.time {
        ns.frozen.set(true);
        // With offsets, the vDSO's clock functions must enter the kernel layer, which adds them
        // (writing into the vDSO mapped at execve cannot fail)
        if ns.offsets_ns() != [0, 0] {
            let _ = cx.mm_mut().vdso_syscalls();
        }
        let mut p = cx.task.ns.borrow_mut();
        p.time = ns.clone();
        p.time_for_children = ns;
        drop(p);
        // The no-BKL clock-reading path caches the offsets
        cx.shared.fast_changed();
    }
}

// ---- ioctls on namespace files ----

const NS_GET_USERNS: u32 = 0xb701;
const NS_GET_PARENT: u32 = 0xb702;
const NS_GET_NSTYPE: u32 = 0xb703;
const NS_GET_OWNER_UID: u32 = 0xb704;

const NS_GET_MNTNS_ID: u32 = 0x8008_b705;

const NS_GET_PID_FROM_PIDNS: u32 = 0x8004_b706;
const NS_GET_TGID_FROM_PIDNS: u32 = 0x8004_b707;
const NS_GET_PID_IN_PIDNS: u32 = 0x8004_b708;
const NS_GET_TGID_IN_PIDNS: u32 = 0x8004_b709;

// Mount namespace commands accept an extensible _IOC_SIZE.
const MNT_INFO: u32 = 0xb70a;
const MNT_NEXT: u32 = 0xb70b;
const MNT_PREV: u32 = 0xb70c;
const MNT_NS_INFO_SIZE_VER0: usize = 16;

/// ioctls on namespace files (`ns_ioctl`): `NS_GET_USERNS` and `NS_GET_PARENT` open the
/// owner and the parent namespace, giving a new fd (with `FD_CLOEXEC`); `NS_GET_NSTYPE` is its
/// `CLONE_NEW*`; `NS_GET_OWNER_UID` is the user ID of the user namespace's creator in the caller's
/// user namespace. The PID translation and mount namespace query commands use the caller's active
/// namespaces and credentials.
pub(super) fn ioctl(
    cx: &mut Cx<'_>,
    mnt: MountId,
    kind: NsKind,
    ns: &NsRef,
    request: u32,
    arg: u64,
) -> SysResult {
    let (kind, related) = match request {
        NS_GET_PID_FROM_PIDNS
        | NS_GET_TGID_FROM_PIDNS
        | NS_GET_PID_IN_PIDNS
        | NS_GET_TGID_IN_PIDNS => {
            return translate_pid(cx, ns, request, arg as i32);
        }
        _ if matches!(request & 0xffff, MNT_INFO | MNT_NEXT | MNT_PREV) => {
            return mount_ns_ioctl(cx, mnt, ns, request, arg);
        }
        NS_GET_MNTNS_ID => {
            let NsRef::Mnt(ns) = ns else {
                return Err(Errno::EINVAL);
            };
            return super::put(cx, arg, ns.unique_ns_id.to_le_bytes()).map(|()| 0);
        }
        NS_GET_NSTYPE => return Ok(kind.clone_flag()),
        NS_GET_OWNER_UID => {
            let NsRef::User(user) = ns else {
                return Err(Errno::EINVAL);
            };
            let uid = cx.cred().uid_out(user.owner);
            return super::put(cx, arg, uid.to_le_bytes()).map(|()| 0);
        }
        // A user namespace's parent is its owner
        NS_GET_USERNS | NS_GET_PARENT if matches!(ns, NsRef::User(_)) => {
            (NsKind::User, NsRef::User(visible_owner(cx, ns)?))
        }
        NS_GET_USERNS => (NsKind::User, NsRef::User(visible_owner(cx, ns)?)),
        // The parent must be the caller's pid namespace or below it (Linux's pidns_get_parent)
        NS_GET_PARENT => match ns {
            NsRef::Pid(p) => {
                let parent = p.parent.clone().ok_or(Errno::EPERM)?;
                if !cx.pid_ns().is_ancestor_of(&parent) {
                    return Err(Errno::EPERM);
                }
                (NsKind::Pid, NsRef::Pid(parent))
            }
            _ => return Err(Errno::EINVAL),
        },
        _ => return Err(Errno::ENOTTY),
    };
    open_ns_fd(cx, mnt, kind, related)
}

fn translate_pid(cx: &Cx<'_>, ns: &NsRef, request: u32, pid: i32) -> SysResult {
    let NsRef::Pid(target) = ns else {
        return Err(Errno::EINVAL);
    };
    let caller = cx.pid_ns();
    let (src, dst) = if matches!(request, NS_GET_PID_FROM_PIDNS | NS_GET_TGID_FROM_PIDNS) {
        (target, &caller)
    } else {
        (&caller, target)
    };
    if pid <= 0 {
        return Err(Errno::ESRCH);
    }
    let global = src.find(pid).ok_or(Errno::ESRCH)?;
    let k = cx.kr();
    // Leaders keep their PID until reap, even after their task exits.
    let tgid = match k.tasks.get(&global) {
        Some(task) => task.tgid,
        None if k.groups.contains_key(&global) => global,
        None => return Err(Errno::ESRCH),
    };
    let id = if matches!(request, NS_GET_TGID_FROM_PIDNS | NS_GET_TGID_IN_PIDNS) {
        tgid
    } else {
        global
    };
    dst.vnr(id)
        .filter(|&p| p > 0)
        .map(|p| p as u64)
        .ok_or(Errno::ESRCH)
}

fn mount_ns_ioctl(cx: &mut Cx<'_>, mnt: MountId, ns: &NsRef, request: u32, arg: u64) -> SysResult {
    let command = request & 0xffff;
    if command != MNT_INFO && (cx.pid_ns().level != 0 || !cx.cred().capable(cap::SYS_ADMIN)) {
        return Err(Errno::EPERM);
    }
    let NsRef::Mnt(ns) = ns else {
        return Err(Errno::EINVAL);
    };
    if ((request >> 16) & 0x3fff) < MNT_NS_INFO_SIZE_VER0 as u32
        || (command == MNT_INFO && arg == 0)
    {
        return Err(Errno::EINVAL);
    }
    if command == MNT_INFO {
        return put_mnt_ns_info(cx, ns, arg).map(|()| 0);
    }

    let neighbor = cx
        .vfs()?
        .adjacent_ns(ns.unique_ns_id, command == MNT_NEXT)
        .ok_or(Errno::ENOENT)?;
    // Ensure `put_mnt_ns_info` writes synchronously before filling the FD table.
    cx.invalidate_native_inline_io()?;
    let fd = cx.reserve_fd()?;
    if arg != 0
        && let Err(e) = put_mnt_ns_info(cx, &neighbor, arg)
    {
        cx.fds_mut().unreserve(fd);
        return Err(e);
    }
    let file = ns_file(cx, mnt, NsKind::Mnt, NsRef::Mnt(neighbor));
    cx.record_opener(&file);
    cx.fds_mut().fill(fd, file, true);
    Ok(fd as u64)
}

fn put_mnt_ns_info(cx: &Cx<'_>, ns: &MntNs, arg: u64) -> Result<(), Errno> {
    // Standalone namespaces used by guests without a rootfs have no attached mounts.
    let mounts = cx.t.vfs.as_ref().map_or(0, |vfs| vfs.count_in(ns.id)) as u32;
    let mut info = [0; MNT_NS_INFO_SIZE_VER0];
    info[..4].copy_from_slice(&(MNT_NS_INFO_SIZE_VER0 as u32).to_le_bytes());
    info[4..8].copy_from_slice(&mounts.to_le_bytes());
    info[8..].copy_from_slice(&ns.unique_ns_id.to_le_bytes());
    super::put(cx, arg, info)
}

fn open_ns_fd(cx: &mut Cx<'_>, mnt: MountId, kind: NsKind, ns: NsRef) -> SysResult {
    cx.install_fd(ns_file(cx, mnt, kind, ns), true)
        .map(|fd| fd as u64)
}

fn ns_file(cx: &Cx<'_>, mnt: MountId, kind: NsKind, ns: NsRef) -> crate::fd::FileRef {
    let id = ns.id();
    let name = format!("{}:[{id}]", kind.type_name());
    // Opened read-only as in Linux's open_related_ns (without the O_LARGEFILE that open adds)
    let file = crate::fd::OpenFile::with_path(
        FileKind::Proc {
            mnt,
            node: PseudoNode::NsFile(kind, id),
            data: Vec::new(),
            fresh: false,
            mm: None,
            ns: Some(ns),
            klog: None,
            opener: Rc::new(cx.cred()),
            event: None,
        },
        crate::fd::oflags::O_RDONLY,
        Some(Rc::from(name.into_bytes())),
    );
    file.borrow_mut().pin_ns(cx.kr());
    file
}

const PIDFD_GET_CGROUP_NAMESPACE: u32 = 0xff01;
const PIDFD_GET_IPC_NAMESPACE: u32 = 0xff02;
const PIDFD_GET_MNT_NAMESPACE: u32 = 0xff03;
const PIDFD_GET_NET_NAMESPACE: u32 = 0xff04;
const PIDFD_GET_PID_NAMESPACE: u32 = 0xff05;
const PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE: u32 = 0xff06;
const PIDFD_GET_TIME_NAMESPACE: u32 = 0xff07;
const PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE: u32 = 0xff08;
const PIDFD_GET_USER_NAMESPACE: u32 = 0xff09;
const PIDFD_GET_UTS_NAMESPACE: u32 = 0xff0a;

pub(super) fn pidfd_ioctl(cx: &mut Cx<'_>, p: &Pidfd, request: u32, arg: u64) -> SysResult {
    let kind = match request {
        PIDFD_GET_CGROUP_NAMESPACE => NsKind::Cgroup,
        PIDFD_GET_IPC_NAMESPACE => NsKind::Ipc,
        PIDFD_GET_MNT_NAMESPACE => NsKind::Mnt,
        PIDFD_GET_NET_NAMESPACE => NsKind::Net,
        PIDFD_GET_PID_NAMESPACE => NsKind::Pid,
        PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE => NsKind::PidForChildren,
        PIDFD_GET_TIME_NAMESPACE => NsKind::Time,
        PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE => NsKind::TimeForChildren,
        PIDFD_GET_USER_NAMESPACE => NsKind::User,
        PIDFD_GET_UTS_NAMESPACE => NsKind::Uts,
        _ => {
            crate::stub::ioctl(cx, request, "pidfd");
            return Err(Errno::ENOTTY);
        }
    };
    if arg != 0 {
        return Err(Errno::EINVAL);
    }
    let task = p.task(cx.kr()).ok_or(Errno::ESRCH)?;
    if !super::proc::may_ptrace_fs(cx, p.tid) {
        return Err(Errno::EACCES);
    }
    let ns = match kind {
        NsKind::Cgroup => NsRef::Cgroup(task.ns.borrow().cgroup.clone()),
        NsKind::Ipc => NsRef::Ipc(task.ns.borrow().ipc.clone()),
        NsKind::Mnt => NsRef::Mnt(task.res.borrow().fs.borrow().mnt_ns.clone()),
        NsKind::Net => NsRef::Net(task.ns.borrow().net.clone()),
        NsKind::Pid => NsRef::Pid(cx.kr().pid_ns_of(task.tgid)),
        NsKind::PidForChildren => NsRef::Pid(
            task.pid_ns_children
                .borrow()
                .clone()
                .unwrap_or_else(|| cx.kr().pid_ns_of(task.tgid)),
        ),
        NsKind::Time => NsRef::Time(task.ns.borrow().time.clone()),
        NsKind::TimeForChildren => NsRef::Time(task.ns.borrow().time_for_children.clone()),
        NsKind::User => NsRef::User(task.cred.borrow().user_ns.clone()),
        NsKind::Uts => NsRef::Uts(task.ns.borrow().uts.clone()),
    };
    let file_kind = match kind {
        NsKind::PidForChildren => NsKind::Pid,
        NsKind::TimeForChildren => NsKind::Time,
        k => k,
    };
    open_ns_fd(cx, crate::vfs::ANON_MOUNT, file_kind, ns)
}

/// The owner of namespace `ns`, which must be the caller's user namespace or below it (Linux's
/// `ns_get_owner`); otherwise (including the boot user namespace, which has no owner) EPERM.
fn visible_owner(cx: &Cx<'_>, ns: &NsRef) -> Result<Rc<UserNs>, Errno> {
    let owner = ns.owner().ok_or(Errno::EPERM)?;
    if !cx.cred().user_ns.is_ancestor_of(&owner) {
        return Err(Errno::EPERM);
    }
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidfd_namespace_ioctls_and_612_boundary() {
        use crate::syscall::{fs, fs::tests::with_guest, proc};
        const PIDFD_GET_INFO_64: u32 = 0xc040_ff0b;
        const PIDFD_GET_INFO_80: u32 = 0xc050_ff0b;
        with_guest(0, |cx, _, _| {
            let me = cx.tid();
            let fd = proc::pidfd_open(cx, me, 0).unwrap() as i32;
            proc::unshare(cx, NsKind::Pid.clone_flag() | NsKind::Time.clone_flag()).unwrap();
            for (request, kind) in [
                (PIDFD_GET_CGROUP_NAMESPACE, NsKind::Cgroup),
                (PIDFD_GET_IPC_NAMESPACE, NsKind::Ipc),
                (PIDFD_GET_MNT_NAMESPACE, NsKind::Mnt),
                (PIDFD_GET_NET_NAMESPACE, NsKind::Net),
                (PIDFD_GET_PID_NAMESPACE, NsKind::Pid),
                (PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE, NsKind::PidForChildren),
                (PIDFD_GET_TIME_NAMESPACE, NsKind::Time),
                (
                    PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE,
                    NsKind::TimeForChildren,
                ),
                (PIDFD_GET_USER_NAMESPACE, NsKind::User),
                (PIDFD_GET_UTS_NAMESPACE, NsKind::Uts),
            ] {
                let nsfd = fs::ioctl(cx, fd, request, 0).unwrap() as i32;
                assert_eq!(fs::ioctl(cx, nsfd, NS_GET_NSTYPE, 0), Ok(kind.clone_flag()));
                let file = cx.fds().get(nsfd).unwrap();
                let f = file.borrow();
                let FileKind::Proc { ns: Some(ns), .. } = &f.kind else {
                    panic!("expected namespace file");
                };
                let id = if kind == NsKind::PidForChildren {
                    cx.pid_ns_children().id
                } else {
                    kind.id_of(cx.kr(), cx.task).unwrap()
                };
                assert_eq!(ns.id(), id);
                assert_eq!(f.flags, crate::fd::oflags::O_RDONLY);
                assert!(cx.fds().cloexec(nsfd).unwrap());
            }
            assert_eq!(
                fs::ioctl(cx, fd, PIDFD_GET_UTS_NAMESPACE, 1),
                Err(Errno::EINVAL)
            );
            for request in [PIDFD_GET_INFO_64, PIDFD_GET_INFO_80] {
                assert_eq!(fs::ioctl(cx, fd, request, 0), Err(Errno::ENOTTY));
            }
        });
    }

    #[test]
    fn pidfd_namespace_access_and_exit() {
        use crate::syscall::{fs, fs::tests::with_guest, proc};
        const TARGET: i32 = 30;
        with_guest(1000, |cx, _, _| {
            let (_, _, _cpu) = crate::pseudo::tests::add_task(cx.k(), TARGET, 0, true, b"");
            let fd = proc::pidfd_open(cx, TARGET, 0).unwrap() as i32;
            assert_eq!(
                fs::ioctl(cx, fd, PIDFD_GET_UTS_NAMESPACE, 0),
                Err(Errno::EACCES)
            );
            cx.k().tasks.remove(&TARGET);
            cx.kr().groups[&TARGET].borrow_mut().threads.clear();
            assert_eq!(
                fs::ioctl(cx, fd, PIDFD_GET_UTS_NAMESPACE, 0),
                Err(Errno::ESRCH)
            );
            cx.k().groups.remove(&TARGET);
            assert_eq!(
                fs::ioctl(cx, fd, PIDFD_GET_UTS_NAMESPACE, 0),
                Err(Errno::ESRCH)
            );
        });
    }

    #[test]
    fn mount_namespace_id_ioctl_respects_namespace_kind_and_abi_version() {
        use crate::syscall::fs::{
            self, AT_FDCWD,
            tests::{with_guest, write_cstr},
        };
        const NS_GET_ID: u32 = 0x8008_b70d;
        with_guest(0, |cx, path, _| {
            let out = path + 256;
            let ns = cx.vfs().unwrap().init_ns();
            cx.t.fs.borrow_mut().mnt_ns = ns.clone();
            for kind in ["mnt", "pid", "user", "net", "uts", "ipc", "cgroup", "time"] {
                write_cstr(cx, path, format!("/proc/self/ns/{kind}").as_bytes());
                let fd = fs::openat(cx, AT_FDCWD, path, 0, 0).unwrap() as i32;
                if kind == "mnt" {
                    assert_eq!(fs::ioctl(cx, fd, NS_GET_MNTNS_ID, out), Ok(0));
                    assert_eq!(
                        u64::from_le_bytes(crate::syscall::get(cx, out).unwrap()),
                        ns.unique_ns_id
                    );
                } else {
                    assert_eq!(fs::ioctl(cx, fd, NS_GET_MNTNS_ID, out), Err(Errno::EINVAL));
                }
                for request in [NS_GET_ID, NS_GET_ID & 0xffff] {
                    assert_eq!(fs::ioctl(cx, fd, request, out), Err(Errno::ENOTTY));
                }
            }
        });
    }

    #[test]
    fn pid_namespace_translation_tracks_threads_and_unreaped_leaders() {
        use crate::pseudo::tests::{add_task, add_thread};
        use crate::syscall::fs::{ioctl, tests::with_guest};
        with_guest(0, |cx, _, _| {
            let root = cx.pid_ns();
            let child = PidNs::child(&root, root.owner.clone());
            let nested = PidNs::child(&child, root.owner.clone());
            let sibling = PidNs::child(&child, root.owner.clone());
            let mnt = crate::vfs::ANON_MOUNT;
            let nsfd = |cx: &mut Cx<'_>, ns: &Rc<PidNs>| {
                open_ns_fd(cx, mnt, NsKind::Pid, NsRef::Pid(ns.clone())).unwrap() as i32
            };
            let target = nsfd(cx, &nested);
            let ancestor = nsfd(cx, &child);
            let other = nsfd(cx, &sibling);
            let wrong =
                open_ns_fd(cx, mnt, NsKind::User, NsRef::User(root.owner.clone())).unwrap() as i32;
            let (_, _, _leader_cpu) = add_task(cx.k(), 30, 0, true, b"");
            let group = cx.kr().groups[&30].clone();
            group.borrow_mut().pid_ns = nested.clone();
            let (_, _worker_cpu) = add_thread(cx.k(), 31, &group, b"");
            PidNs::register(&nested, 30, &[1, 8]).unwrap();
            PidNs::register(&nested, 31, &[2, 9]).unwrap();
            let (_, _, _sibling_cpu) = add_task(cx.k(), 32, 0, true, b"");
            cx.kr().groups[&32].borrow_mut().pid_ns = sibling.clone();
            PidNs::register(&sibling, 32, &[1, 10]).unwrap();

            for (from, into, global_result, ancestor_result, child_result) in [
                (NS_GET_PID_FROM_PIDNS, NS_GET_PID_IN_PIDNS, 31, 9, 2),
                (NS_GET_TGID_FROM_PIDNS, NS_GET_TGID_IN_PIDNS, 30, 8, 1),
            ] {
                for request in [from, into] {
                    for invalid in [0, u64::MAX, 424242] {
                        assert_eq!(ioctl(cx, target, request, invalid), Err(Errno::ESRCH));
                    }
                    assert_eq!(ioctl(cx, wrong, request, 0), Err(Errno::EINVAL));
                }
                assert_eq!(ioctl(cx, target, from, 2), Ok(global_result));
                assert_eq!(ioctl(cx, target, into, 31), Ok(child_result));

                cx.t.group.borrow_mut().pid_ns = nested.clone();
                assert_eq!(ioctl(cx, ancestor, from, 9), Ok(child_result));
                assert_eq!(ioctl(cx, ancestor, into, 2), Ok(ancestor_result));
                assert_eq!(ioctl(cx, other, into, 1), Err(Errno::ESRCH));
                assert_eq!(ioctl(cx, other, from, 1), Err(Errno::ESRCH));
                cx.t.group.borrow_mut().pid_ns = root.clone();
            }

            cx.k().tasks.remove(&30);
            assert_eq!(ioctl(cx, target, NS_GET_TGID_FROM_PIDNS, 2), Ok(30));
            cx.k().tasks.remove(&31);
            group.borrow_mut().threads.clear();
            let leader_queries = [
                (NS_GET_PID_FROM_PIDNS, 1, 30),
                (NS_GET_TGID_FROM_PIDNS, 1, 30),
                (NS_GET_PID_IN_PIDNS, 30, 1),
                (NS_GET_TGID_IN_PIDNS, 30, 1),
            ];
            for (request, arg, expected) in leader_queries {
                assert_eq!(ioctl(cx, target, request, arg), Ok(expected));
            }
            cx.k().groups.remove(&30);
            for (request, arg, _) in leader_queries {
                assert_eq!(ioctl(cx, target, request, arg), Err(Errno::ESRCH));
            }
        });
    }

    #[test]
    fn mount_namespace_info_and_walk() {
        use crate::syscall::{fs::ioctl, fs::tests::with_guest, get, put};
        const INFO: u32 = 0x8010_b70a;
        const NEXT: u32 = 0x8010_b70b;
        const PREV: u32 = 0x8010_b70c;
        with_guest(0, |cx, addr, _| {
            let vfs = cx.vfs().unwrap();
            let root = vfs.init_ns();
            let _anon = vfs.anon_ns(root.owner.clone());
            let (child, _) = vfs.copy_ns(root.id, root.owner.clone());
            let fd = open_ns_fd(
                cx,
                crate::vfs::ANON_MOUNT,
                NsKind::Mnt,
                NsRef::Mnt(root.clone()),
            )
            .unwrap() as i32;
            let pid_ns = cx.pid_ns();
            let wrong = open_ns_fd(
                cx,
                crate::vfs::ANON_MOUNT,
                NsKind::Pid,
                NsRef::Pid(pid_ns.clone()),
            )
            .unwrap() as i32;
            let check_info = |cx: &Cx<'_>, ns: &MntNs| {
                let info = get::<24>(cx, addr).unwrap();
                assert_eq!(&info[..4], &16u32.to_le_bytes());
                assert_eq!(&info[4..8], &(vfs.count_in(ns.id) as u32).to_le_bytes());
                assert_eq!(&info[8..16], &ns.unique_ns_id.to_le_bytes());
                assert_eq!(&info[16..], &[0xaa; 8]);
            };
            put(cx, addr, [0xaa; 24]).unwrap();
            for request in [0x8018_b70a, 0x1001_b70a] {
                assert_eq!(ioctl(cx, fd, request, addr), Ok(0));
                check_info(cx, &root);
            }
            assert_eq!(ioctl(cx, fd, INFO, 0), Err(Errno::EINVAL));
            assert_eq!(ioctl(cx, fd, INFO, 1), Err(Errno::EFAULT));
            for request in [INFO, NEXT, PREV] {
                assert_eq!(ioctl(cx, wrong, request, addr), Err(Errno::EINVAL));
                assert_eq!(ioctl(cx, fd, request - (8 << 16), addr), Err(Errno::EINVAL));
                assert_eq!(ioctl(cx, fd, request - (8 << 16), 0), Err(Errno::EINVAL));
            }
            assert_eq!(ioctl(cx, fd, PREV, 1), Err(Errno::ENOENT));
            let nofile = crate::process::RLIMIT_NOFILE as usize;
            let saved = cx.t.group.borrow().rlimits[nofile];
            cx.t.group.borrow_mut().rlimits[nofile].0 = 0;
            assert_eq!(ioctl(cx, fd, NEXT, 1), Err(Errno::EMFILE));
            assert_eq!(ioctl(cx, fd, NEXT, addr), Err(Errno::EMFILE));
            check_info(cx, &root);
            cx.t.group.borrow_mut().rlimits[nofile] = saved;
            let free = cx.reserve_fd().unwrap();
            cx.fds_mut().unreserve(free);
            assert_eq!(ioctl(cx, fd, NEXT, 1), Err(Errno::EFAULT));
            let next = ioctl(cx, fd, NEXT, addr).unwrap() as i32;
            assert_eq!(next, free);
            assert!(cx.fds().cloexec(next).unwrap());
            assert_eq!(
                cx.fds().get(next).unwrap().borrow().flags,
                crate::fd::oflags::O_RDONLY
            );
            check_info(cx, &child);
            assert_eq!(ioctl(cx, next, NEXT, 0), Err(Errno::ENOENT));
            assert_eq!(ioctl(cx, next, PREV, 1), Err(Errno::EFAULT));
            let prev = ioctl(cx, next, PREV, 0).unwrap() as i32;
            assert_eq!(prev, next + 1);
            assert_eq!(ioctl(cx, prev, INFO, addr), Ok(0));
            check_info(cx, &root);
            assert!(ioctl(cx, prev, NEXT, 0).is_ok());

            let check_access = |cx: &mut Cx<'_>| {
                assert_eq!(ioctl(cx, fd, INFO, addr), Ok(0));
                for request in [NEXT, PREV] {
                    assert_eq!(ioctl(cx, fd, request, 0), Err(Errno::EPERM));
                    assert_eq!(ioctl(cx, wrong, request & 0xffff, 0), Err(Errno::EPERM));
                }
            };
            cx.t.group.borrow_mut().pid_ns = PidNs::child(&pid_ns, root.owner.clone());
            check_access(cx);
            cx.t.group.borrow_mut().pid_ns = pid_ns;
            let mut cred = cx.cred();
            let mut unprivileged = cred.clone();
            unprivileged.setuid(1000).unwrap();
            cx.set_cred(unprivileged);
            check_access(cx);
            cred.enter_user_ns(UserNs::child(&cred.user_ns, 0, true));
            cx.set_cred(cred);
            check_access(cx);

            cx.t.vfs = None;
            let standalone = cx.t.fs.borrow().mnt_ns.clone();
            let fd = open_ns_fd(
                cx,
                crate::vfs::ANON_MOUNT,
                NsKind::Mnt,
                NsRef::Mnt(standalone.clone()),
            )
            .unwrap() as i32;
            assert_eq!(ioctl(cx, fd, INFO, addr), Ok(0));
            assert_eq!(get::<4>(cx, addr + 4).unwrap(), [0; 4]);
            assert_eq!(
                get::<8>(cx, addr + 8).unwrap(),
                standalone.unique_ns_id.to_le_bytes()
            );
        });
    }

    #[test]
    fn pid_namespace_limits() {
        let init = PidNs::init();
        let user = UserNs::init();
        // At most 32 levels: creation still works in level 31, and is ENOSPC in level 32
        let mut ns = init.clone();
        for level in 1..=MAX_PID_NS_LEVEL {
            ns = new_pid_ns(&ns, &ns, user.clone()).unwrap();
            assert_eq!(ns.level, level);
        }
        assert_eq!(
            new_pid_ns(&ns, &ns, user.clone()).unwrap_err(),
            Errno::ENOSPC
        );
        // After unshare but before entering: EINVAL when the namespace for children differs from
        // one's own
        let child = new_pid_ns(&init, &init, user.clone()).unwrap();
        assert_eq!(
            new_pid_ns(&init, &child, user.clone()).unwrap_err(),
            Errno::EINVAL
        );
        // The owner must be the parent namespace's owner or a descendant of it
        let other = UserNs::child(&user, 1000, false);
        let owned = new_pid_ns(&init, &init, other.clone()).unwrap();
        assert_eq!(new_pid_ns(&owned, &owned, user).unwrap_err(), Errno::EPERM);
        assert!(new_pid_ns(&owned, &owned, other).is_ok());
    }
}
