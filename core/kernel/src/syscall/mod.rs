//! Syscall dispatch (the kernel/process map; restarts and unimplemented syscalls: the kernel/signal
//! map).
//!
//! Numbers and argument layouts follow aarch64 Linux (asm-generic). Unimplemented syscalls always
//! return `-ENOSYS`, never crash, and record a local debug log line. Handlers run holding the BKL;
//! those that need to wait release it temporarily through [`Cx::wait`].

mod aio;
mod audio;
pub(crate) use audio::{AlsaControlFile, AlsaPcmFile, AlsaTimerFile};
mod bpf;
mod cred;
#[cfg(test)]
mod display_tests;
pub(crate) mod fast;
mod fs;
pub(crate) mod gpu;
#[cfg(test)]
mod gpu_tests;
pub(crate) use gpu::RenderFile;
mod fuse;
pub(crate) use fuse::{fill, fill_for_dump, flush_at_exit, flush_mappings};
mod inotify;
mod ipc;
mod lease;
mod loopdev;
mod mem;
mod misc;
mod mount;
mod mqueue;
mod net;
mod ns;
mod poll;
mod posix_timer;
mod proc;
mod ptrace;
mod sched;
mod sig;
mod timerfd;
mod tty;
mod unix;
mod xattr;

pub(crate) use aio::{AioContext, check_polls as check_aio_polls, released as aio_released};
pub(crate) use fs::ENTROPY;
pub(crate) use fs::{close_replaced, create_exclusive, dev_ino, unlink_path, write_at};
pub(crate) use inotify::unlinked as dentry_unlinked;
pub(crate) use inotify::{Inotify, NsPin, Opened, Registry, host_change, kernfs_modified, pin_ns};
pub(crate) use lease::Lease;
pub(crate) use loopdev::{LoopOpen, Loops};
pub(crate) use misc::Restart;
pub(crate) use mount::{FsContextFile, collect_unused};
pub(crate) use mqueue::{
    Limits as MqLimits, MessageQueue, MqDir, MqUsage, closed as mqueue_closed, find as mqueue_find,
};
pub(crate) use net::{SocketRef, deliver_dns, unmap_addr};
pub(crate) use poll::{Epoll, EpollWatches, ExGate, Fasync, check_exclusive, check_fasync};
pub(crate) use proc::{interp_label, label_image};
pub(crate) use ptrace::encode_regset;
pub(crate) use sched::host_started;
pub(crate) use tty::{hang_up, hang_up_closed};

use std::rc::Rc;
use std::sync::atomic::Ordering;

use appine_engine::Cpu;

use crate::debug;
use crate::errno::Errno;
use crate::kernel::{Cx, Tid};
use crate::process::ExitStatus;
use crate::signal;
use crate::uaccess::UserSlice;

/// How the run loop should continue after handling one entry into the kernel.
pub(crate) enum Flow {
    /// Continue running the guest.
    Continue,
    /// execve replaced the address space and the program: flush the translation cache, then
    /// continue.
    Exec,
    /// The thread exits.
    Exit,
}

/// A syscall's return value: on success, the value written back to x0.
type SysResult = Result<u64, Errno>;

/// The most bytes copied between guest and host at once, so as not to allocate memory in one go
/// by a length the guest gives.
const IO_CHUNK: usize = 64 * 1024;

/// The most one read or write of `/dev/fuse` or of a FUSE file moves at once: a FUSE message must
/// be read and written whole (up to 256 pages of data and its header), and a FUSE file's reads and
/// writes are split into requests by the negotiated size anyway.
const FUSE_CHUNK: usize = 8 << 20;

/// The most sendfile and copy_file_range copy at once, the same as Linux's `MAX_RW_COUNT`.
const MAX_COPY: usize = 0x7fff_f000;

/// Maximum length of a path argument (including the NUL), the same as Linux's `PATH_MAX`.
const PATH_MAX: usize = 4096;

/// The number of restart_syscall: after a signal without a handler interrupts an
/// `ERESTART_RESTARTBLOCK` syscall, the re-executed svc is changed to it
/// ([`crate::signal::deliver`]).
pub(crate) const NR_RESTART_SYSCALL: u64 = 128;

/// The most times one syscall is run again for FUSE replies its walks needed (a path has at
/// most 2048 components and 40 links, each needing a lookup, an attribute fetch and a readlink);
/// past it the syscall fails with EIO rather than looping on a daemon whose replies never stay
/// valid.
const FUSE_RETRIES: u32 = 16384;

/// Number -1: when the tracer changes the number to it at entry, this system call is skipped
/// (Linux's `NO_SYSCALL`).
const NO_SYSCALL: u64 = u64::MAX;

/// The number a process invisible in the pid namespace is translated to: lookups everywhere fail
/// to find it and report ESRCH, ECHILD etc. by their own rules (it is larger than `PID_MAX`).
pub(crate) const NO_PID: Tid = 0x3fff_ffff;

/// Handles one `svc #0` by the aarch64 Linux convention: x8 is the number, x0–x5 the arguments,
/// and the return value is written back to x0.
pub(crate) fn dispatch(cx: &mut Cx<'_>, cpu: &mut Cpu) -> Flow {
    let state = cpu.state_mut();
    state.orig_x0 = state.x[0];
    let mut nr = state.x[8];
    cx.grow_stack_to(state.sp);
    // PTRACE_SYSCALL: stop at entry, where the tracer may change the number (NT_ARM_SYSTEM_CALL)
    // and the arguments. When the number is changed to -1 this system call is skipped, and x0 is
    // the return value the tracer set; when the program itself uses -1 it is ENOSYS, as on Linux
    // (crate::ptrace)
    let watched = crate::ptrace::syscall_start(cx, cpu, nr);
    let traced = watched == Some(true);
    let filtered = cx.task.seccomp_on.load(Ordering::Relaxed);
    if (traced || filtered) && nr == NO_SYSCALL {
        cpu.state_mut().x[0] = Errno::ENOSYS.to_syscall_return();
    }
    if traced {
        match crate::ptrace::syscall_entry(cx, cpu) {
            Some(n) => nr = n,
            None => return Flow::Exit,
        }
    }
    // seccomp: checked after the entry stop, as on arm64 Linux, including calls the tracer wants
    // skipped (-1). For calls not executed, x0 is already the return value (crate::seccomp)
    let mut restart_syscall = false;
    if filtered {
        match crate::seccomp::check(cx, cpu, nr) {
            crate::seccomp::Verdict::Run(n) => nr = n,
            crate::seccomp::Verdict::Skip => nr = NO_SYSCALL,
            crate::seccomp::Verdict::Restart => {
                nr = NO_SYSCALL;
                restart_syscall = true;
            }
            crate::seccomp::Verdict::Exit => return Flow::Exit,
        }
    }
    // Whether to stop at exit depends, as on arm64 Linux, on the tracing state at exit
    // (syscall_trace_exit rereads the flags): when, at a stop in the middle of the system call
    // (PTRACE_EVENT_SECCOMP, the PTRACE_EVENT_* of fork and clone), the tracer switches to
    // continuing with PTRACE_SYSCALL, it stops at exit too, even if it never stopped at entry (this
    // is how strace --seccomp-bpf gets return values). The vDSO's clock-reading stubs do not enter
    // the kernel on Linux, so with seccomp there is no exit stop for them either
    let exit_stop = watched.is_some() || (filtered && !crate::vdso::clock_stub(cx, cpu, nr));
    if (traced || filtered) && nr == NO_SYSCALL {
        if !crate::ptrace::syscall_exit(cx, cpu) {
            return Flow::Exit;
        }
        crate::ptrace::syscall_stepped(cx);
        // On arm64 Linux, `in_syscall(regs)` is false for `NO_SYSCALL` so a tracer or seccomp
        // setting x0 to `-512..-516` must not rewind pc; only a signal-interrupted USER_NOTIF
        // (`Verdict::Restart`) still applies syscall restart rules.
        if !restart_syscall {
            cx.task.sync.entry.forget_syscall(cpu.state());
        }
        return signal::deliver(cx, cpu, restart_syscall);
    }
    let mut a: [u64; 6] = cpu.state().x[..6].try_into().unwrap();
    let entry_pc = cpu.state().pc;
    let entry_sp = cpu.state().sp;
    // In a new pid namespace: pids in the arguments are translated to global numbers, and pids
    // returned are translated back
    let pid_ns = {
        let g = cx.t.group.borrow();
        (g.pid_ns.level > 0).then(|| g.pid_ns.clone())
    };
    if let Some(ns) = &pid_ns {
        pid_args(ns, nr, &mut a);
    }
    let started = debug::trace_start();
    use xattr::Target::{Fd, Path};

    // A walk that needs a FUSE daemon's reply asks for it and runs the syscall again from the
    // start (crate::vfs::fuse); every retry finds one more thing in the cache. So does a copy
    // finding a page of a FUSE file's mapping not yet read (crate::mm::Fill), though the buffers
    // of reads and writes are read in first
    crate::vfs::fuse::new_syscall();
    fuse::prefault(cx, nr, &a);
    crate::mm::take_wanted();
    // Until the end of the syscall, other threads see that this one may hold overlay nodes it
    // looked up (mount::sweep_overlays)
    let in_syscall = InSyscall::enter(cx.task, nr);
    let _ovl_invalidate =
        (!should_skip_ovl_invalidate(cx, nr, &a)).then(|| cx.shared.ovl_mutation_guard());
    let mut retries = 0;
    let mut exec_opens = inotify::ExecOpens::default();
    let mut exec = None;
    let result = loop {
        let result = match nr {
            // These do not return, or set all registers themselves. When traced they may stop to
            // report before exiting (PTRACE_EVENT_EXIT), and after execve the exec and the system
            // call exit must be reported
            93 => {
                let flow = proc::exit(cx, a[0] as i32);
                crate::ptrace::exit(cx, cpu, ExitStatus::Exited(a[0] as i32 & 0xff));
                return flow;
            }
            94 => {
                let flow = proc::exit_group(cx, a[0] as i32);
                crate::ptrace::exit(cx, cpu, ExitStatus::Exited(a[0] as i32 & 0xff));
                return flow;
            }
            139 => return signal::sigreturn(cx, cpu),
            #[cfg(any(debug_assertions, feature = "test-hooks"))]
            crate::bug::TEST_SYSCALL => crate::bug::test_hook(cx, cpu, a[0], a[1]),
            221 => {
                let tid = cx.tid();
                match proc::execve(cx, cpu, a[0], a[1], a[2], &mut exec_opens) {
                    Ok(doomed) => {
                        exec = Some((tid, doomed));
                        Ok(0)
                    }
                    Err(e) => Err(e),
                }
            }
            281 => {
                let tid = cx.tid();
                match proc::execveat(
                    cx,
                    cpu,
                    a[0] as i32,
                    a[1],
                    (a[2], a[3]),
                    a[4] as u32,
                    &mut exec_opens,
                ) {
                    Ok(doomed) => {
                        exec = Some((tid, doomed));
                        Ok(0)
                    }
                    Err(e) => Err(e),
                }
            }
            117 => ptrace::ptrace(cx, a[0] as i64, a[1] as i32, a[2], a[3]),
            277 => crate::seccomp::seccomp(cx, a[0] as u32, a[1] as u32, a[2]),
            270 | 271 => {
                ptrace::process_vm(cx, a[0] as i32, (a[1], a[2]), (a[3], a[4]), a[5], nr == 271)
            }

            5 | 6 => xattr::setxattr(
                cx,
                Path(a[0], nr == 5),
                a[1],
                a[2],
                a[3] as usize,
                a[4] as u32,
            ),
            7 => xattr::setxattr(cx, Fd(a[0] as i32), a[1], a[2], a[3] as usize, a[4] as u32),
            8 | 9 => xattr::getxattr(cx, Path(a[0], nr == 8), a[1], a[2], a[3] as usize),
            0 => aio::io_setup(cx, a[0] as u32, a[1]),
            1 => aio::io_destroy(cx, a[0]),
            2 => aio::io_submit(cx, a[0], a[1] as i64, a[2]),
            3 => aio::io_cancel(cx, a[0], a[1], a[2]),
            4 => aio::io_getevents(cx, a[0], a[1] as i64, a[2] as i64, a[3], a[4], None),
            292 => match aio::sigmask_arg(cx, a[5]) {
                Ok(mask) => aio::io_getevents(cx, a[0], a[1] as i64, a[2] as i64, a[3], a[4], mask),
                Err(e) => Err(e),
            },
            10 => xattr::getxattr(cx, Fd(a[0] as i32), a[1], a[2], a[3] as usize),
            11 | 12 => xattr::listxattr(cx, Path(a[0], nr == 11), a[1], a[2] as usize),
            13 => xattr::listxattr(cx, Fd(a[0] as i32), a[1], a[2] as usize),
            14 | 15 => xattr::removexattr(cx, Path(a[0], nr == 14), a[1]),
            16 => xattr::removexattr(cx, Fd(a[0] as i32), a[1]),
            17 => fs::getcwd(cx, a[0], a[1]),
            19 => poll::eventfd2(cx, a[0] as u32, a[1] as u32),
            20 => poll::epoll_create1(cx, a[0] as u32),
            21 => poll::epoll_ctl(cx, a[0] as i32, a[1] as u32, a[2] as i32, a[3]),
            22 => {
                let deadline = poll::deadline_ms(a[3] as i32);
                poll::epoll_pwait(
                    cx,
                    a[0] as i32,
                    a[1],
                    a[2] as i32,
                    deadline,
                    a[4],
                    a[5] as usize,
                )
            }
            23 => fs::dup(cx, a[0] as i32),
            24 => fs::dup3(cx, a[0] as i32, a[1] as i32, a[2] as u32),
            25 => fs::fcntl(cx, a[0] as i32, a[1] as u32, a[2]),
            26 => inotify::inotify_init1(cx, a[0] as u32),
            27 => inotify::inotify_add_watch(cx, a[0] as i32, a[1], a[2] as u32),
            28 => inotify::inotify_rm_watch(cx, a[0] as i32, a[1] as i32),
            29 => fs::ioctl(cx, a[0] as i32, a[1] as u32, a[2]),
            30 => sched::ioprio_set(cx, a[0] as i32, a[1] as i32, a[2] as i32),
            31 => sched::ioprio_get(cx, a[0] as i32, a[1] as i32),
            32 => fs::flock(cx, a[0] as i32, a[1] as u32),
            33 => fs::mknodat(cx, a[0] as i32, a[1], a[2] as u32, a[3]),
            34 => fs::mkdirat(cx, a[0] as i32, a[1], a[2] as u32),
            35 => fs::unlinkat(cx, a[0] as i32, a[1], a[2] as u32),
            36 => fs::symlinkat(cx, a[0], a[1] as i32, a[2]),
            37 => fs::linkat(cx, a[0] as i32, a[1], a[2] as i32, a[3], a[4] as u32),
            38 => fs::renameat2(cx, a[0] as i32, a[1], a[2] as i32, a[3], 0),
            39 => mount::umount2(cx, a[0], a[1] as u32),
            40 => mount::mount(cx, a[0], a[1], a[2], a[3], a[4]),
            41 => mount::pivot_root(cx, a[0], a[1]),
            268 => ns::setns(cx, a[0] as i32, a[1] as i32),
            43 => fs::statfs(cx, a[0], a[1]),
            44 => fs::fstatfs(cx, a[0] as i32, a[1]),
            45 => fs::truncate(cx, a[0], a[1] as i64),
            46 => fs::ftruncate(cx, a[0] as i32, a[1] as i64),
            47 => fs::fallocate(cx, a[0] as i32, a[1] as u32, a[2] as i64, a[3] as i64),
            48 => fs::faccessat(cx, a[0] as i32, a[1], a[2] as u32, 0),
            49 => fs::chdir(cx, a[0]),
            50 => fs::fchdir(cx, a[0] as i32),
            51 => fs::chroot(cx, a[0]),
            52 => fs::fchmod(cx, a[0] as i32, a[1] as u32),
            53 => fs::fchmodat(cx, a[0] as i32, a[1], a[2] as u32),
            54 => fs::fchownat(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32, a[4] as u32),
            55 => fs::fchown(cx, a[0] as i32, a[1] as u32, a[2] as u32),
            56 => fs::openat(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32),
            437 => fs::openat2(cx, a[0] as i32, a[1], a[2], a[3] as usize),
            57 => fs::close(cx, a[0] as i32),
            58 => tty::vhangup_ctty(cx),
            59 => fs::pipe2(cx, a[0], a[1] as u32),
            61 => fs::getdents64(cx, a[0] as i32, a[1], a[2] as usize),
            62 => fs::lseek(cx, a[0] as i32, a[1] as i64, a[2] as u32),
            63 => fs::read(cx, a[0] as i32, a[1], a[2] as usize),
            64 => fs::write(cx, a[0] as i32, a[1], a[2] as usize),
            65 => fs::readv(cx, a[0] as i32, a[1], a[2] as usize),
            66 => fs::writev(cx, a[0] as i32, a[1], a[2] as usize),
            67 => fs::pread(cx, a[0] as i32, a[1], a[2] as usize, a[3] as i64),
            68 => fs::pwrite(cx, a[0] as i32, a[1], a[2] as usize, a[3] as i64),
            // On 64-bit, pos_h does not take part in the offset (Linux's pos_from_hilo)
            69 | 70 => fs::pvectored(
                cx,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3] as i64,
                None,
                nr == 70,
            ),
            71 => fs::sendfile(cx, a[0] as i32, a[1] as i32, a[2], a[3] as usize),
            72 => poll::pselect6(cx, a[0] as i32, [a[1], a[2], a[3]], a[4], a[5]),
            73 => poll::ppoll(cx, a[0], a[1] as usize, a[2], a[3], a[4] as usize),
            74 => sig::signalfd4(cx, a[0] as i32, a[1], a[2] as usize, a[3] as u32),
            75 => fs::vmsplice(cx, a[0] as i32, a[1], a[2] as usize, a[3] as u32),
            76 => fs::splice(
                cx,
                a[0] as i32,
                a[1],
                a[2] as i32,
                a[3],
                a[4] as usize,
                a[5] as u32,
            ),
            77 => fs::tee(cx, a[0] as i32, a[1] as i32, a[2] as usize, a[3] as u32),
            78 => fs::readlinkat(cx, a[0] as i32, a[1], a[2], a[3] as usize),
            79 => fs::newfstatat(cx, a[0] as i32, a[1], a[2], a[3] as u32),
            80 => fs::fstat(cx, a[0] as i32, a[1]),
            81 => fs::sync(cx),
            82 => fs::fsync(cx, a[0] as i32, false),
            83 => fs::fsync(cx, a[0] as i32, true),
            84 => fs::cache_hint(cx, a[0] as i32, a[1] as i64, a[2] as i64, a[3] as u32, 0),
            85 => timerfd::timerfd_create(cx, a[0] as i32, a[1] as u32),
            86 => timerfd::timerfd_settime(cx, a[0] as i32, a[1] as u32, a[2], a[3]),
            87 => timerfd::timerfd_gettime(cx, a[0] as i32, a[1]),
            88 => fs::utimensat(cx, a[0] as i32, a[1], a[2], a[3] as u32),
            90 => cred::capget(cx, a[0], a[1]),
            91 => cred::capset(cx, a[0], a[1]),
            95 => proc::waitid(cx, a[0] as u32, a[1] as i32, a[2], a[3] as u32, a[4]),
            96 => proc::set_tid_address(cx, a[0]),
            98 => misc::futex(cx, a[0], a[1] as u32, a[2] as u32, a[3], a[4], a[5] as u32),
            92 => misc::personality(cx, a[0] as u32),
            99 => misc::set_robust_list(cx, a[0], a[1]),
            100 => misc::get_robust_list(cx, a[0] as i32, a[1], a[2]),
            101 => misc::nanosleep(cx, a[0], a[1]),
            102 => misc::getitimer(cx, a[0] as i32, a[1]),
            103 => misc::setitimer(cx, a[0] as i32, a[1], a[2]),
            107 => posix_timer::timer_create(cx, a[0] as i32, a[1], a[2]),
            108 => posix_timer::timer_gettime(cx, a[0] as i32, a[1]),
            109 => posix_timer::timer_getoverrun(cx, a[0] as i32),
            110 => posix_timer::timer_settime(cx, a[0] as i32, a[1] as u32, a[2], a[3]),
            111 => posix_timer::timer_delete(cx, a[0] as i32),
            112 => misc::clock_settime(cx, a[0] as i32, a[1]),
            113 => misc::clock_gettime(cx, a[0] as i32, a[1]),
            114 => misc::clock_getres(cx, a[0] as i32, a[1]),
            115 => misc::clock_nanosleep(cx, a[0] as i32, a[1] as u32, a[2], a[3]),
            116 => misc::syslog(cx, a[0] as i32, a[1], a[2] as i32),
            118 => sched::sched_setparam(cx, a[0] as i32, a[1]),
            119 => sched::sched_setscheduler(cx, a[0] as i32, a[1] as i32, a[2]),
            120 => sched::sched_getscheduler(cx, a[0] as i32),
            121 => sched::sched_getparam(cx, a[0] as i32, a[1]),
            122 => sched::sched_setaffinity(cx, a[0] as i32, a[1] as usize, a[2]),
            123 => sched::sched_getaffinity(cx, a[0] as i32, a[1] as usize, a[2]),
            124 => sched::sched_yield(cx),
            125 | 126 => sched::sched_priority_range(a[0] as i32, nr == 125),
            127 => sched::sched_rr_get_interval(cx, a[0] as i32, a[1]),
            NR_RESTART_SYSCALL => misc::restart_syscall(cx),
            129 => sig::kill(cx, a[0] as i32, a[1] as i32),
            130 => sig::tkill(cx, a[0] as i32, a[1] as i32),
            131 => sig::tgkill(cx, a[0] as i32, a[1] as i32, a[2] as i32),
            132 => sig::sigaltstack(cx, cpu.state().sp, a[0], a[1]),
            133 => sig::rt_sigsuspend(cx, a[0], a[1] as usize),
            134 => sig::rt_sigaction(cx, a[0] as i32, a[1], a[2], a[3] as usize),
            135 => sig::rt_sigprocmask(cx, a[0] as u32, a[1], a[2], a[3] as usize),
            136 => sig::rt_sigpending(cx, a[0], a[1] as usize),
            137 => sig::rt_sigtimedwait(cx, a[0], a[1], a[2], a[3] as usize),
            138 => sig::sigqueueinfo(cx, a[0] as i32, None, a[1] as i32, a[2]),
            140 => sched::setpriority(cx, a[0] as i32, a[1] as i32, a[2] as i32),
            141 => sched::getpriority(cx, a[0] as i32, a[1] as i32),
            142 => misc::reboot(cx, a[0] as u32, a[1] as u32, a[2] as u32),
            143 => cred::setregid(cx, a[0], a[1]),
            144 => cred::setgid(cx, a[0]),
            145 => cred::setreuid(cx, a[0], a[1]),
            146 => cred::setuid(cx, a[0]),
            147 => cred::setresuid(cx, a[0], a[1], a[2]),
            148 => cred::getres(cx, false, [a[0], a[1], a[2]]),
            149 => cred::setresgid(cx, a[0], a[1], a[2]),
            150 => cred::getres(cx, true, [a[0], a[1], a[2]]),
            151 => cred::setfsuid(cx, a[0]),
            152 => cred::setfsgid(cx, a[0]),
            153 => misc::times(cx, a[0]),
            154 => proc::setpgid(cx, a[0] as i32, a[1] as i32),
            155 => proc::getpgid(cx, a[0] as i32),
            156 => proc::getsid(cx, a[0] as i32),
            157 => proc::setsid(cx),
            158 => cred::getgroups(cx, a[0] as i32, a[1]),
            159 => cred::setgroups(cx, a[0] as i32, a[1]),
            160 => misc::uname(cx, a[0]),
            161 => misc::set_uts_name(cx, a[0], a[1] as i64, false),
            162 => misc::set_uts_name(cx, a[0], a[1] as i64, true),
            163 => misc::prlimit(cx, 0, a[0] as u32, 0, a[1]),
            164 => misc::prlimit(cx, 0, a[0] as u32, a[1], 0),
            165 => misc::getrusage(cx, a[0] as i32, a[1]),
            166 => misc::umask(cx, a[0] as u32),
            167 => misc::prctl(cx, a[0] as i32, [a[1], a[2], a[3], a[4]]),
            169 => misc::gettimeofday(cx, a[0], a[1]),
            170 => misc::settimeofday(cx, a[0], a[1]),
            171 => misc::adjtimex(cx, None, a[0]),
            172 => Ok(cx.tgid() as u64),                // getpid
            173 => Ok(cx.t.group.borrow().ppid as u64), // getppid
            174 | 175 => cred::getuid(cx, nr == 175),
            176 | 177 => cred::getgid(cx, nr == 177),
            168 => misc::getcpu(cx, a[0], a[1]),
            178 => Ok(cx.tid() as u64), // gettid
            179 => misc::sysinfo(cx, a[0]),
            186 => ipc::msgget(cx, a[0] as i32, a[1] as i32),
            187 => ipc::msgctl(cx, a[0] as i32, a[1] as i32, a[2]),
            188 => ipc::msgrcv(cx, a[0] as i32, a[1], a[2], a[3] as i64, a[4] as i32),
            189 => ipc::msgsnd(cx, a[0] as i32, a[1], a[2], a[3] as i32),
            190 => ipc::semget(cx, a[0] as i32, a[1] as i32, a[2] as i32),
            191 => ipc::semctl(cx, a[0] as i32, a[1] as i32, a[2] as i32, a[3]),
            192 => ipc::semtimedop(cx, a[0] as i32, a[1], a[2], a[3]),
            193 => ipc::semtimedop(cx, a[0] as i32, a[1], a[2], 0),
            194 => ipc::shmget(cx, a[0] as i32, a[1], a[2] as i32),
            195 => ipc::shmctl(cx, a[0] as i32, a[1] as i32, a[2]),
            196 => ipc::shmat(cx, a[0] as i32, a[1], a[2] as i32),
            97 => proc::unshare(cx, a[0]),
            180 => mqueue::mq_open(cx, a[0], a[1] as u32, a[2] as u32, a[3]),
            181 => mqueue::mq_unlink(cx, a[0]),
            182 => mqueue::mq_timedsend(cx, a[0] as i32, a[1], a[2] as usize, a[3] as u32, a[4]),
            183 => mqueue::mq_timedreceive(cx, a[0] as i32, a[1], a[2] as usize, a[3], a[4]),
            184 => mqueue::mq_notify(cx, a[0] as i32, a[1]),
            185 => mqueue::mq_getsetattr(cx, a[0] as i32, a[1], a[2]),
            197 => ipc::shmdt(cx, a[0]),
            198 => net::socket(cx, a[0] as i32, a[1] as u32, a[2] as i32),
            199 => net::socketpair(cx, a[0] as i32, a[1] as u32, a[2] as i32, a[3]),
            200 => net::bind(cx, a[0] as i32, a[1], a[2] as u32),
            201 => net::listen(cx, a[0] as i32, a[1] as i32),
            202 => net::accept4(cx, a[0] as i32, a[1], a[2], 0),
            203 => net::connect(cx, a[0] as i32, a[1], a[2] as u32),
            204 => net::getsockname(cx, a[0] as i32, a[1], a[2]),
            205 => net::getpeername(cx, a[0] as i32, a[1], a[2]),
            206 => net::sendto(
                cx,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3] as u32,
                a[4],
                a[5] as u32,
            ),
            207 => net::recvfrom(
                cx,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3] as u32,
                a[4],
                a[5],
            ),
            208 => net::setsockopt(cx, a[0] as i32, a[1] as i32, a[2] as i32, a[3], a[4] as u32),
            209 => net::getsockopt(cx, a[0] as i32, a[1] as i32, a[2] as i32, a[3], a[4]),
            210 => net::shutdown(cx, a[0] as i32, a[1] as i32),
            211 => net::sendmsg(cx, a[0] as i32, a[1], a[2] as u32),
            212 => net::recvmsg(cx, a[0] as i32, a[1], a[2] as u32),
            214 => mem::brk(cx, a[0]),
            223 => fs::fadvise64(cx, a[0] as i32, a[2] as i64, a[3] as i32),
            213 => fs::cache_hint(cx, a[0] as i32, a[1] as i64, a[2] as i64, 0, 1),
            215 => {
                if cx.task.native_exec.get() {
                    mem::munmap_native(cx, a[0], a[1], a[2])
                } else {
                    mem::munmap(cx, a[0], a[1])
                }
            }
            216 => mem::mremap(cx, a[0], a[1], a[2], a[3] as u32, a[4], a[5]),
            220 => proc::clone(cx, cpu, a[0], a[1], a[2], a[3], a[4]),
            222 => mem::mmap(cx, a[0], a[1], a[2] as u32, a[3] as u32, a[4] as i32, a[5]),
            226 => mem::mprotect(cx, a[0], a[1], a[2] as u32),
            227 => mem::msync(cx, a[0], a[1], a[2] as u32),
            228 => mem::mlock(cx, a[0], a[1], 0, true),
            229 => mem::mlock(cx, a[0], a[1], 0, false),
            230 => mem::mlockall(cx, a[0] as u32),
            231 => mem::munlockall(cx),
            232 => mem::mincore(cx, a[0], a[1], a[2]),
            233 => mem::madvise(cx, a[0], a[1], a[2] as i32),
            234 => mem::remap_file_pages(cx, a[0], a[1], a[2], a[3], a[4] as u32),
            240 => sig::sigqueueinfo(cx, a[0] as i32, Some(a[1] as i32), a[2] as i32, a[3]),
            242 => net::accept4(cx, a[0] as i32, a[1], a[2], a[3] as u32),
            243 => net::recvmmsg(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32, a[4]),
            260 => proc::wait4(cx, a[0] as i32, a[1], a[2] as u32, a[3]),
            261 => misc::prlimit(cx, a[0] as i32, a[1] as u32, a[2], a[3]),
            266 => misc::adjtimex(cx, Some(a[0] as i32), a[1]),
            267 => fs::cache_hint(cx, a[0] as i32, 0, 0, 0, 2).and_then(|_| fs::sync(cx)),
            264 => fs::name_to_handle_at(cx, a[0] as i32, a[1], a[2], a[3], a[4] as u32),
            265 => fs::open_by_handle_at(cx, a[0] as i32, a[1], a[2] as u32),
            269 => net::sendmmsg(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32),
            272 => proc::kcmp(cx, a[0] as i32, a[1] as i32, a[2] as i32, a[3], a[4]),
            274 => sched::sched_setattr(cx, a[0] as i32, a[1], a[2] as u32),
            275 => sched::sched_getattr(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32),
            276 => fs::renameat2(cx, a[0] as i32, a[1], a[2] as i32, a[3], a[4] as u32),
            278 => misc::getrandom(cx, a[0], a[1] as usize, a[2] as u32),
            283 => misc::membarrier(cx, a[0] as i32, a[1] as u32),
            279 => fs::memfd_create(cx, a[0], a[1] as u32),
            280 => bpf::bpf(cx, a[0] as i32, a[1], a[2] as u32),
            428 => mount::open_tree(cx, a[0] as i32, a[1], a[2] as u32),
            429 => mount::sys_move_mount(cx, (a[0] as i32, a[1]), (a[2] as i32, a[3]), a[4] as u32),
            430 => mount::fsopen(cx, a[0], a[1] as u32),
            431 => mount::fsconfig(cx, a[0] as i32, a[1] as u32, a[2], a[3], a[4] as i32),
            432 => mount::fsmount(cx, a[0] as i32, a[1] as u32, a[2] as u32),
            433 => mount::fspick(cx, a[0] as i32, a[1], a[2] as u32),
            442 => mount::mount_setattr(cx, (a[0] as i32, a[1]), a[2] as u32, a[3], a[4] as usize),
            284 => mem::mlock(cx, a[0], a[1], a[2] as u32, true),
            285 => fs::copy_file_range(
                cx,
                a[0] as i32,
                a[1],
                a[2] as i32,
                a[3],
                a[4] as usize,
                a[5] as u32,
            ),
            286 | 287 => fs::pvectored(
                cx,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3] as i64,
                Some(a[5] as u32),
                nr == 287,
            ),
            291 => fs::statx(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32, a[4]),
            424 => sig::pidfd_send_signal(cx, a[0] as i32, a[1] as i32, a[2], a[3] as u32),
            434 => proc::pidfd_open(cx, a[0] as i32, a[1] as u32),
            435 => proc::clone3(cx, cpu, a[0], a[1] as usize),
            436 => fs::close_range(cx, a[0] as u32, a[1] as u32, a[2] as u32),
            438 => proc::pidfd_getfd(cx, a[0] as i32, a[1] as i32, a[2] as u32),
            439 => fs::faccessat(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32),
            441 => match poll::deadline_ts(cx, a[3]) {
                Ok(deadline) => poll::epoll_pwait(
                    cx,
                    a[0] as i32,
                    a[1],
                    a[2] as i32,
                    deadline,
                    a[4],
                    a[5] as usize,
                ),
                Err(e) => Err(e),
            },
            448 => mem::process_mrelease(cx, a[0] as i32, a[1] as u32),
            449 => misc::futex_waitv(cx, a[0], a[1] as u32, a[2] as u32, a[3], a[4] as i32),
            451 => fs::cachestat(cx, a[0] as i32, a[1], a[2], a[3] as u32),
            452 => fs::fchmodat2(cx, a[0] as i32, a[1], a[2] as u32, a[3] as u32),
            453 => Err(Errno::ENOSYS), // map_shadow_stack is x86-only on Linux 6.12.
            454 => misc::futex_wake(cx, a[0], a[1], a[2] as i32, a[3] as u32),
            455 => misc::futex_wait(cx, a[0], a[1], a[2], a[3] as u32, a[4], a[5] as i32),
            456 => misc::futex_requeue(cx, a[0], a[1] as u32, a[2] as i32, a[3] as i32),
            457 => mount::statmount(cx, a[0], a[1], a[2] as usize, a[3] as u32),
            458 => mount::listmount(cx, a[0], a[1], a[2] as usize, a[3] as u32),
            459 => cred::lsm_get_self_attr(cx, a[0] as u32, a[1], a[2], a[3] as u32),
            460 => cred::lsm_set_self_attr(cx, a[0] as u32, a[1], a[2] as u32, a[3] as u32),
            461 => cred::lsm_list_modules(cx, a[0], a[1], a[2] as u32),
            462 => mem::mseal(cx, a[0], a[1], a[2] as u32),
            _ => {
                // -1 from the program itself is ENOSYS on Linux too
                if nr != NO_SYSCALL {
                    crate::stub::hit(cx, crate::stub::Stub::Syscall(nr));
                }
                Err(Errno::ENOSYS)
            }
        };
        if result == Err(Errno::FUSE_RETRY) {
            if let Err(err) = cx.invalidate_native_inline_io() {
                let _ = cx.take_native_flush_fault();
                break Err(err);
            }
            retries += 1;
            if retries > FUSE_RETRIES {
                break Err(Errno::EIO);
            }
            let served = match crate::mm::take_wanted() {
                // A copy that cannot be completed is EFAULT, as on Linux; a signal before the
                // daemon took the read restarts the syscall
                Some(w) => fuse::fill(cx, w).map_err(|e| match e {
                    Errno::EINTR => Errno::ERESTARTSYS,
                    _ => Errno::EFAULT,
                }),
                None => crate::vfs::fuse::serve(cx, |k, id| {
                    exec_opens.fuse_opened(k, crate::vfs::fuse::key(id))
                }),
            };
            match served {
                Ok(()) => {
                    exec_opens.retry();
                    continue;
                }
                Err(e) => break Err(e),
            }
        }
        break result;
    };
    // A failed exec (including a failed FUSE request) releases the files already opened; on a
    // successful exec `exec_opens` is already empty.
    if matches!(nr, 221 | 281) {
        exec_opens.close();
    }
    post_syscall_sweeps(cx);
    drop(in_syscall);
    if let Some((old_tid, doomed)) = exec {
        // Drain any dirty/code/graveyard state accumulated while building the new image (such as
        // overlapping PT_LOAD segments or vDSO syscall patching) before exec_done.
        let sync = cx.task.sync.clone();
        cx.mm_mut().sync(&sync);
        return exec_done(cx, cpu, old_tid, doomed);
    }
    // pids returned by set_tid_address, getpgid, getsid, setsid, getpid, getppid and gettid, and
    // the pid or negative process group ID returned by fcntl(F_GETOWN) (wait4's are translated
    // before reaping)
    let result = match &pid_ns {
        Some(ns) if matches!(nr, 96 | 155 | 156 | 157 | 172 | 173 | 178) => {
            result.map(|v| ns.vnr(v as Tid).unwrap_or(0) as u64)
        }
        Some(ns) if nr == 25 && a[1] == 9 => result.map(|v| {
            let v = v as i32;
            let l = ns.vnr(v.abs()).unwrap_or(0);
            (if v < 0 { -l } else { l }) as u32 as u64
        }),
        _ => result,
    };
    // A read or write on an fd returned EAGAIN, or read, write, recvfrom or sendto did not
    // transfer the full length asked for: the program has used up, in this direction, the event
    // EPOLLET last reported (poll::drained). The table holds (argument index, direction):
    // sendfile writes a[0] and reads a[1], splice and tee read a[0] and write a[2]
    let dirs: &[(usize, usize)] = match nr {
        63 | 65 | 202 | 207 | 212 | 242 | 243 => &[(0, 0)],
        64 | 66 | 206 | 211 | 269 => &[(0, 1)],
        71 => &[(0, 1), (1, 0)],
        76 | 77 => &[(0, 0), (2, 1)],
        _ => &[],
    };
    let short = matches!((nr, &result), (63 | 64 | 206 | 207, Ok(n)) if *n < a[2]);
    if !dirs.is_empty() && (short || result == Err(Errno::EAGAIN)) {
        for &(i, dir) in dirs {
            let file = cx.fds().get(a[i] as i32);
            if let Ok(file) = file {
                poll::drained(cx, &file, dir);
            }
        }
    }
    let mut result = result;
    finalize_native_inline_io(cx, cpu, entry_pc, entry_sp, exit_stop, &mut result);
    debug::trace_syscall(started, cx.tid(), nr, &a, &result);
    cpu.state_mut().x[0] = match result {
        Ok(v) => v,
        Err(errno) => errno.to_syscall_return(),
    };
    // Mappings were removed or permissions changed: other threads sharing the address space must
    // flush their TLBs first before the host memory can be freed
    if cx.mm().needs_sync() {
        let sync = cx.task.sync.clone();
        cx.mm_mut().sync(&sync);
    }
    // PTRACE_SYSCALL: stop at exit, where the tracer sees the return value; a single-stepped svc is
    // reported here
    if exit_stop && !crate::ptrace::syscall_exit(cx, cpu) {
        return Flow::Exit;
    }
    crate::ptrace::syscall_stepped(cx);
    // Handle pending signals and syscall restarts before returning to user space, as on Linux
    signal::deliver(cx, cpu, true)
}

fn is_restart_errno(err: Errno) -> bool {
    matches!(
        err,
        Errno::ERESTARTSYS
            | Errno::ERESTARTNOINTR
            | Errno::ERESTARTNOHAND
            | Errno::ERESTART_RESTARTBLOCK
    )
}

/// Propagates any sticky native inline flush fault and flushes remaining staged inline writes
/// before ptrace stops, signal delivery, or PC/SP redirects so guest memory reflects them in order.
fn finalize_native_inline_io(
    cx: &Cx<'_>,
    cpu: &Cpu,
    entry_pc: u64,
    entry_sp: u64,
    exit_stop: bool,
    result: &mut SysResult,
) {
    if !cx.task.native_inline_active.get() {
        return;
    }
    let flush_overrides = |res: &SysResult| {
        res.is_ok() || matches!(*res, Err(e) if e == Errno::EINTR || is_restart_errno(e))
    };
    if let Some(err) = cx.take_native_flush_fault()
        && flush_overrides(result)
    {
        *result = Err(err);
    }
    if !cx.has_native_staged_out() {
        return;
    }
    let may_redirect_or_stop = exit_stop
        || cx.task.stepping.load(Ordering::Relaxed)
        || crate::ptrace::traced(cx.task)
        || cpu.state().pc != entry_pc
        || cpu.state().sp != entry_sp
        || cx.task.killed.get()
        || cx.task.stop_pending.get()
        || cx.task.pending.borrow().set() != 0
        || {
            let g = cx.t.group.borrow();
            g.stopped || g.frozen || g.pending.set() != 0
        }
        || matches!(*result, Err(e) if is_restart_errno(e));
    if may_redirect_or_stop && let Err(err) = cx.flush_native_inline_out() {
        let _ = cx.take_native_flush_fault();
        if flush_overrides(result) {
            *result = Err(err);
        }
    }
}

/// Thread-local dirty bits for [`post_syscall_sweeps`] producers that run inside `Drop` without
/// `&Kernel` or `&Vfs`.
pub(crate) mod tl_sweep {
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub const FUSE_RELEASED: u32 = 1 << 0;
    pub const UNIX_DEFERRED: u32 = 1 << 1;
    pub const VFS_RELEASED: u32 = 1 << 2;
    pub const EPHEMERAL_CLOSED: u32 = 1 << 3;
    pub const INODE_RELEASED: u32 = 1 << 4;

    const RELEASED_INO_CAP: usize = 16;

    /// Inodes whose descriptor, mapping, or `unsharing` hold dropped during the current syscall.
    pub(crate) enum ReleasedInos {
        None,
        Some {
            inos: [u64; RELEASED_INO_CAP],
            len: usize,
        },
        Any,
    }

    impl ReleasedInos {
        #[inline]
        pub(crate) fn is_empty(&self) -> bool {
            matches!(self, Self::None)
        }
    }

    struct ReleasedInoBuf {
        inos: [u64; RELEASED_INO_CAP],
        len: usize,
        any: bool,
    }

    /// Number of active `Vfs`/`Store` evictable-inode presence bits across live instances. When
    /// zero, `OpenFile::drop`, `Opened::drop`, `Mm::munmap`, and `Mm::drop` skip recording
    /// released inodes so ordinary closes/unmaps never enter `run_post_syscall_sweeps`.
    static EVICTABLE_INODES: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        #[allow(clippy::missing_const_for_thread_local)] // already const; Android clippy misfires
        static BITS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        static RELEASED_INOS: RefCell<ReleasedInoBuf> = const {
            RefCell::new(ReleasedInoBuf { inos: [0; RELEASED_INO_CAP], len: 0, any: false })
        };
    }

    /// Marks `bit` as pending for the next [`super::post_syscall_sweeps`].
    #[inline]
    pub fn note(bit: u32) {
        BITS.set(BITS.get() | bit);
    }

    /// Records that `n` `Vfs`/`Store` presence bits became non-empty.
    #[inline]
    pub fn inc_evictable(n: usize) {
        if n > 0 {
            EVICTABLE_INODES.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// Records that `n` `Vfs`/`Store` presence bits became empty or were dropped.
    #[inline]
    pub fn dec_evictable(n: usize) {
        if n > 0 {
            EVICTABLE_INODES.fetch_sub(n, Ordering::Relaxed);
        }
    }

    /// Notes that a store-inode reference (open file, mapping, or `unsharing` guard) for `ino`
    /// was released when at least one unlinked tmpfs, pending shared hold, linkable tmpfile, or
    /// sparse memfd entry exists.
    #[inline]
    pub fn note_inode_released(ino: u64) {
        if EVICTABLE_INODES.load(Ordering::Relaxed) == 0 {
            return;
        }
        RELEASED_INOS.with(|cell| {
            let mut buf = cell.borrow_mut();
            if buf.any {
                return;
            }
            if ino == 0 {
                buf.any = true;
                buf.len = 0;
            } else if !buf.inos[..buf.len].contains(&ino) {
                if buf.len < RELEASED_INO_CAP {
                    let i = buf.len;
                    buf.inos[i] = ino;
                    buf.len = i + 1;
                } else {
                    buf.any = true;
                    buf.len = 0;
                }
            }
        });
        note(INODE_RELEASED);
    }

    /// Notes that an open reference whose underlying store inode is not directly known (e.g. an
    /// overlay `O_PATH` handle) dropped, requiring a full candidate check on the next sweep.
    #[inline]
    pub fn note_any_inode_released() {
        note_inode_released(0);
    }

    /// Drains the thread-local released-inode set and clears [`INODE_RELEASED`].
    pub(crate) fn take_released_inos() -> ReleasedInos {
        if !take(INODE_RELEASED) {
            return ReleasedInos::None;
        }
        RELEASED_INOS.with(|cell| {
            let mut buf = cell.borrow_mut();
            if buf.any {
                buf.any = false;
                buf.len = 0;
                ReleasedInos::Any
            } else if buf.len == 0 {
                ReleasedInos::None
            } else {
                let len = buf.len;
                buf.len = 0;
                ReleasedInos::Some {
                    inos: buf.inos,
                    len,
                }
            }
        })
    }

    /// Clears `bit`.
    #[inline]
    pub fn clear(bit: u32) {
        BITS.set(BITS.get() & !bit);
    }

    /// Clears `bit` and returns whether it was set.
    #[inline]
    pub fn take(bit: u32) -> bool {
        let cur = BITS.get();
        if cur & bit != 0 {
            BITS.set(cur & !bit);
            true
        } else {
            false
        }
    }

    /// Whether any thread-local sweep bit is set.
    #[inline]
    pub fn any() -> bool {
        BITS.get() != 0
    }

    /// Whether `bit` is currently set.
    #[inline]
    pub fn has(bit: u32) -> bool {
        BITS.get() & bit != 0
    }
}

/// Whether any per-thread, per-`Vfs`/`Store`, or per-`Kernel` sweep flag is set.
#[inline]
fn has_local_sweeps(cx: &Cx<'_>) -> bool {
    let k = cx.kr();
    tl_sweep::any()
        || cx
            .t
            .vfs
            .as_deref()
            .is_some_and(crate::vfs::Vfs::has_sweep_work)
        || k.ipc_dead()
        || k.cgroups.has_pending()
}

/// Runs the end-of-syscall cleanup sweeps after a handler completes (including successful
/// `execve`/`execveat`), before `InSyscall` is dropped and before any ptrace or signal stops.
///
/// Ordinary syscalls with no pending sweep work skip all seven subsystems in one branch without
/// cloning `Rc<Vfs>` or borrowing any `RefCell`.
#[inline]
fn post_syscall_sweeps(cx: &mut Cx<'_>) {
    if !has_local_sweeps(cx)
        && !crate::vfs::fuse::SWEEP.load(Ordering::Relaxed)
        && !crate::mm::has_unmapped_fills()
    {
        return;
    }
    run_post_syscall_sweeps(cx);
}

#[cold]
#[inline(never)]
fn run_post_syscall_sweeps(cx: &mut Cx<'_>) {
    // Releases of FUSE files dropped while their connection was borrowed (may set fuse::SWEEP)
    if tl_sweep::has(tl_sweep::FUSE_RELEASED) {
        crate::vfs::fuse::flush_released();
    }
    // AF_UNIX cycles left by drops that had no &mut Kernel (UnixSocket::drop, AIO polls, accept4;
    // dropping closed files may trigger VFS_RELEASED or ipc_dead below)
    if tl_sweep::has(tl_sweep::UNIX_DEFERRED) {
        crate::unix::collect_deferred(cx.k());
    }
    // Between syscalls nothing holds a FUSE node but what in_use finds
    if crate::mm::has_unmapped_fills() || crate::vfs::fuse::SWEEP.load(Ordering::Relaxed) {
        fuse::sweep(cx);
    }
    // A detached mount whose last open file or directory this syscall let go of, or unlinked
    // tmpfs / pending store releases / ephemeral memfds / linkable O_TMPFILE / closed memfd sizes
    let check_ephemeral = tl_sweep::take(tl_sweep::EPHEMERAL_CLOSED);
    let released_inos = tl_sweep::take_released_inos();
    let sweep_vfs = cx.t.vfs.as_ref().and_then(|vfs| {
        (check_ephemeral
            || !released_inos.is_empty()
            || tl_sweep::has(tl_sweep::VFS_RELEASED)
            || vfs.has_mount_or_tmpfs_sweep())
        .then(|| vfs.clone())
    });
    if let Some(vfs) = sweep_vfs {
        mount::collect_released(cx.k(), &vfs, check_ephemeral, released_inos);
    }
    // IPC namespaces whose last nsfs file, pinned sysctl or mount went away
    if cx.kr().ipc_dead() {
        cx.k().collect_ipc();
    }
    // Removed overlay nodes nothing uses any more
    if cx
        .t
        .vfs
        .as_deref()
        .is_some_and(crate::vfs::Vfs::has_overlay_sweep)
    {
        mount::sweep_overlays(cx);
    }
    // Changes to watched cgroup files (crate::cgroup::notify_changes)
    if cx.kr().cgroups.has_pending() {
        crate::cgroup::notify_changes(cx.k());
    }
}

/// The thread is inside BKL system call `nr` while this lives ([`crate::task::Task::syscall`]),
/// left on every way out of [`dispatch`].
struct InSyscall(Rc<crate::task::Task>);

impl InSyscall {
    fn enter(task: &Rc<crate::task::Task>, nr: u64) -> InSyscall {
        let n = crate::task::SYSCALLS.fetch_add(1, Ordering::Relaxed) + 1;
        task.syscall.set((n, nr));
        InSyscall(task.clone())
    }
}

impl Drop for InSyscall {
    fn drop(&mut self) {
        self.0.syscall.set((0, 0));
    }
}

/// Calling `nr` in pid namespace `ns`: pids, tids and process group IDs in the arguments are
/// translated to global numbers (Linux's `find_vpid`), and invisible ones to [`NO_PID`]. Special
/// values such as 0 and -1 are unchanged, and a negative process group ID is translated negated.
/// Those inside structs (capget, `F_SETOWN_EX`, `TIOCSPGRP`, `SCM_CREDENTIALS`) are each
/// translated on their own.
fn pid_args(ns: &crate::pidns::PidNs, nr: u64, a: &mut [u64; 6]) {
    let global = |v: u64| -> u64 {
        let p = v as i32;
        let g = |l: Tid| ns.find(l).unwrap_or(NO_PID);
        (match p {
            p if p > 0 => g(p),
            p if p < -1 && p != i32::MIN => -g(-p),
            p => p,
        }) as u32 as u64
    };
    let idx: &[usize] = match nr {
        // process_vm_readv/writev, get_robust_list, sched_*, kill, tkill, rt_sigqueueinfo,
        // getpgid, getsid, prlimit64, wait4, sched_setattr/getattr, pidfd_open
        270
        | 271
        | 100
        | 118..=123
        | 127
        | 129
        | 130
        | 138
        | 155
        | 156
        | 261
        | 260
        | 274
        | 275
        | 434 => &[0],
        // ptrace (the first argument is the request)
        117 => &[1],
        // tgkill, rt_tgsigqueueinfo, setpgid, kcmp
        131 | 240 | 154 | 272 => &[0, 1],
        // waitid(P_PID or P_PGID), setpriority/getpriority(PRIO_PROCESS or PRIO_PGRP)
        95 if matches!(a[0], 1 | 2) => &[1],
        140 | 141 if matches!(a[0], 0 | 1) => &[1],
        // ioprio_set/ioprio_get(IOPRIO_WHO_PROCESS or IOPRIO_WHO_PGRP)
        30 | 31 if matches!(a[0], 1 | 2) => &[1],
        // fcntl(F_SETOWN)
        25 if a[1] == 8 => &[2],
        _ => &[],
    };
    for &i in idx {
        a[i] = global(a[i]);
    }
    // fcntl(F_SETOWN): -1 is process group 1 there, not every process as for kill
    if nr == 25 && a[1] == 8 && a[2] as i32 == -1 {
        a[2] = (-ns.find(1).unwrap_or(NO_PID)) as u32 as u64;
    }
}

/// execve succeeded (`old_tid` is the tid before): when traced, reports the exec
/// (`PTRACE_EVENT_EXEC` or SIGTRAP) and the system call exit, and delivers signals before the
/// first instruction of the new program runs. A doomed image failed after the point of no return
/// and dies by forced `SIGSEGV` without reporting a successful exec or syscall exit.
fn exec_done(cx: &mut Cx<'_>, cpu: &mut Cpu, old_tid: crate::kernel::Tid, doomed: bool) -> Flow {
    crate::ptrace::exec_hw_flush(cx, cpu);
    if doomed {
        return match signal::deliver(cx, cpu, false) {
            Flow::Exit => Flow::Exit,
            _ => Flow::Exec,
        };
    }
    if !crate::ptrace::traced(cx.task) {
        return Flow::Exec;
    }
    if !crate::ptrace::exec(cx, cpu, old_tid) || !crate::ptrace::syscall_exit(cx, cpu) {
        return Flow::Exit;
    }
    crate::ptrace::syscall_stepped(cx);
    match signal::deliver(cx, cpu, false) {
        Flow::Exit => Flow::Exit,
        _ => Flow::Exec,
    }
}

/// Guest path bytes stored inline on the stack for typical paths (up to 256 bytes) and spilled
/// to the heap only for longer paths up to `PATH_MAX - 1`.
#[allow(clippy::large_enum_variant)]
pub(super) enum PathBytes {
    Inline { buf: [u8; 256], len: u16 },
    Heap(Vec<u8>),
}

impl PathBytes {
    #[inline]
    pub(super) fn empty() -> Self {
        Self::Inline {
            buf: [0; 256],
            len: 0,
        }
    }
}

impl std::ops::Deref for PathBytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len as usize],
            Self::Heap(v) => v,
        }
    }
}

/// Returns true when syscall `nr(a)` cannot mutate any overlay-visible path or metadata and can
/// safely skip taking an [`OvlMutationGuard`](crate::kernel::OvlMutationGuard).
fn should_skip_ovl_invalidate(cx: &Cx<'_>, nr: u64, a: &[u64; 6]) -> bool {
    if fast::is_non_fs_mutating_syscall(nr, a) {
        return true;
    }
    match nr {
        29 | 46 | 47 | 52 | 55 | 64 | 66 | 68 | 70 => cx.fds().get(a[0] as i32).is_ok_and(|f| {
            let fb = f.borrow();
            if fb.ovl.is_some() || matches!(fb.node(), Some(crate::vfs::Node::Overlay(..))) {
                return false;
            }
            let is_unpinned_store_node = |n: &crate::vfs::Node, ino: crate::vfs::store::Ino| {
                fb.pseudo
                    || cx.t.vfs.as_ref().is_some_and(|vfs| {
                        vfs.mapped_tmpfs_dev(n, ino)
                            .is_some_and(|dev| !vfs.overlay().pinned().any(|p| p == dev))
                    })
            };
            if matches!(nr, 52 | 55) {
                // `fchmod` / `fchown` mutate Store inode metadata for any fd backed by a
                // `Node::Store` (named FIFOs, dev-node PTYs, Render/ALSA device nodes, regular
                // files). Skip only when there is no Store backing node or it lives on a pseudo
                // file or unpinned tmpfs.
                return match fb.node() {
                    None | Some(crate::vfs::Node::Pseudo(..)) => true,
                    Some(n @ crate::vfs::Node::Store(_, ino)) => is_unpinned_store_node(&n, ino),
                    _ => false,
                };
            }
            match &fb.kind {
                crate::fd::FileKind::Pipe(_)
                | crate::fd::FileKind::Socket(_)
                | crate::fd::FileKind::EventFd(_)
                | crate::fd::FileKind::TimerFd(_)
                | crate::fd::FileKind::SignalFd(_)
                | crate::fd::FileKind::Epoll(_)
                | crate::fd::FileKind::Inotify(_)
                | crate::fd::FileKind::Pidfd(_)
                | crate::fd::FileKind::Render { .. }
                | crate::fd::FileKind::DmaBuf(_)
                | crate::fd::FileKind::GpuFence(_)
                | crate::fd::FileKind::AlsaControl { .. }
                | crate::fd::FileKind::AlsaPcm { .. }
                | crate::fd::FileKind::AlsaTimer { .. }
                | crate::fd::FileKind::Pty(_) => true,
                crate::fd::FileKind::Regular { ino, .. } => {
                    fb.pseudo || fb.node().is_some_and(|n| is_unpinned_store_node(&n, *ino))
                }
                _ => false,
            }
        }),
        215 => {
            let start = a[0];
            let page = appine_engine::PAGE_SIZE.max(crate::native::host_page_size());
            match a[1]
                .checked_next_multiple_of(page)
                .and_then(|l| start.checked_add(l))
            {
                Some(end) => {
                    let sm = cx.mm().shared_maps();
                    let guard = sm.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    !guard.iter().any(|&(s, e)| s < end && start < e)
                        && !cx.mm().native_maps_overlap(start, end)
                }
                None => false,
            }
        }
        _ => false,
    }
}

/// Reads a guest path argument without heap allocation when it fits in 256 bytes.
pub(super) fn read_path_buf(cx: &Cx<'_>, addr: u64) -> Result<PathBytes, Errno> {
    if cx.task.native_exec.get()
        && !cx.task.syscall_traced.load(Ordering::Relaxed)
        && !cx.task.seccomp_on.load(Ordering::Relaxed)
        && let Some((hint_va, buf, len)) = *cx.task.native_inline_path.borrow()
        && hint_va == addr
    {
        return Ok(PathBytes::Inline { buf, len });
    }
    let mut buf = [0u8; 256];
    let mm = cx.mm();
    if let Some(len) = mm.read_cstr_into(addr, &mut buf, PATH_MAX - 1)? {
        return Ok(PathBytes::Inline {
            buf,
            len: len as u16,
        });
    }
    mm.read_cstr(addr, PATH_MAX - 1).map(PathBytes::Heap)
}

/// Reads a guest path argument.
fn read_path(cx: &Cx<'_>, addr: u64) -> Result<Vec<u8>, Errno> {
    cx.mm().read_cstr(addr, PATH_MAX - 1)
}

/// Reads a `struct timespec` ([`timespec`]); returns EINVAL when the seconds or nanoseconds are
/// out of range.
fn read_timespec(cx: &Cx<'_>, addr: u64) -> Result<std::time::Duration, Errno> {
    let b: [u8; 16] = get(cx, addr)?;
    let sec = i64::from_le_bytes(b[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(b[8..].try_into().unwrap());
    timespec(sec, nsec).ok_or(Errno::EINVAL)
}

/// Reads a fixed-length byte array from guest memory.
fn get<const N: usize>(cx: &Cx<'_>, addr: u64) -> Result<[u8; N], Errno> {
    let mut b = [0u8; N];
    cx.read_user(UserSlice::new(addr, N), &mut b)?;
    Ok(b)
}

/// The longest time span Linux represents (`KTIME_MAX`, about 292 years). Longer timeouts and
/// timer values saturate to it, as in `timespec64_to_ktime`: they never expire in practice (GNU
/// `sleep infinity` sleeps for `i64::MAX` seconds), and adding them to the current instant cannot
/// overflow.
const KTIME_MAX: std::time::Duration = std::time::Duration::from_nanos(i64::MAX as u64);

/// The time span of a `struct timespec`, saturated at [`KTIME_MAX`]; None when the seconds or
/// nanoseconds are out of range.
fn timespec(sec: i64, nsec: i64) -> Option<std::time::Duration> {
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return None;
    }
    Some(std::time::Duration::new(sec as u64, nsec as u32).min(KTIME_MAX))
}

/// Writes a pair of 64-bit integers (timespec, timeval, rlimit).
fn write_pair(cx: &Cx<'_>, addr: u64, a: i64, b: i64) -> Result<(), Errno> {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&a.to_le_bytes());
    buf[8..].copy_from_slice(&b.to_le_bytes());
    put(cx, addr, buf)
}

/// After consuming an event or message, retry its result copy without repeating the operation.
fn copy_result<T>(
    cx: &mut Cx<'_>,
    mut copy: impl FnMut(&Cx<'_>) -> Result<T, Errno>,
) -> Result<T, Errno> {
    retry_user_pages(cx, Errno::EFAULT, |cx| copy(cx))
}

pub(crate) fn retry_user_pages<T>(
    cx: &mut Cx<'_>,
    interrupted: Errno,
    mut op: impl FnMut(&mut Cx<'_>) -> Result<T, Errno>,
) -> Result<T, Errno> {
    for _ in 0..=FUSE_RETRIES {
        match op(cx) {
            Err(Errno::FUSE_RETRY) => {
                let page = crate::mm::take_wanted().ok_or(Errno::EFAULT)?;
                fuse::fill(cx, page).map_err(|e| {
                    if e == Errno::EINTR {
                        interrupted
                    } else {
                        Errno::EFAULT
                    }
                })?;
            }
            result => return result,
        }
    }
    Err(Errno::EFAULT)
}

/// Writes an integer type to guest memory.
fn put<const N: usize>(cx: &Cx<'_>, addr: u64, bytes: [u8; N]) -> Result<(), Errno> {
    cx.write_user(UserSlice::new(addr, bytes.len()), &bytes)
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::cred::UserNs;
    use crate::kernel::{Kernel, Shared};
    use crate::process::Tier;
    use crate::vfs::Vfs;

    fn dispatch_nr(cx: &mut Cx<'_>, cpu: &mut appine_engine::Cpu, nr: u64) -> u64 {
        let s = cpu.state_mut();
        s.x[..6].fill(0);
        s.x[8] = nr;
        let _ = dispatch(cx, cpu);
        cpu.state().x[0]
    }

    #[test]
    fn post_syscall_sweeps_stays_clean_and_fires_for_each_producer() {
        let dir = std::env::temp_dir().join(format!(
            "appine-sweep-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let s = crate::vfs::store::Store::create(&dir).unwrap();
            let dev = s
                .mkdir(crate::vfs::store::ROOT, b"dev", 0o755, 0, 0)
                .unwrap();
            s.mkdir(dev, b"shm", 0o1777, 0, 0).unwrap();
        }
        let vfs = Rc::new(Vfs::open(&dir).unwrap());

        let mut kernel = Kernel::new(Tier::Interpreter);
        kernel.vfs = Some(vfs.clone());
        let (proc, _, mut cpu) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        kernel.tasks[&proc.pid].state.borrow_mut().vfs = Some(vfs.clone());
        let shared = Arc::new(Shared::new(kernel));
        {
            let k = shared.lock();
            let task = k.tasks[&proc.pid].clone();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);

            // Clear any thread-local state left by earlier tests on this worker thread.
            post_syscall_sweeps(&mut cx);
            assert!(!has_local_sweeps(&cx));

            // Ordinary BKL syscalls (getppid) leave all per-kernel/TLS sweep flags clean.
            let expected_ppid = cx.t.group.borrow().ppid as u64;
            assert_eq!(dispatch_nr(&mut cx, &mut cpu, 173), expected_ppid);
            assert!(!has_local_sweeps(&cx));

            // 1. FUSE deferred handle release bit.
            tl_sweep::note(tl_sweep::FUSE_RELEASED);
            assert!(tl_sweep::has(tl_sweep::FUSE_RELEASED));
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!tl_sweep::has(tl_sweep::FUSE_RELEASED));

            // 2. AF_UNIX deferred GC flag.
            crate::unix::defer_collect();
            assert!(tl_sweep::has(tl_sweep::UNIX_DEFERRED));
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!tl_sweep::has(tl_sweep::UNIX_DEFERRED));

            // 3. FUSE node sweep flag (serialized with FUSE unit tests sharing fuse::SWEEP).
            {
                let _sweep_guard = crate::vfs::fuse::tests::SWEEP_TEST
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                crate::vfs::fuse::SWEEP.store(true, Ordering::Relaxed);
                dispatch_nr(&mut cx, &mut cpu, 173);
                assert!(!crate::vfs::fuse::SWEEP.load(Ordering::Relaxed));
            }

            // 4. Dead mount namespace (MntNs::drop sets VFS_DEAD_MNT_NS).
            let ns = vfs.anon_ns(UserNs::init());
            assert!(!vfs.has_dead_ns());
            drop(ns);
            assert!(vfs.has_dead_ns());
            assert!(vfs.has_sweep_work());
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!vfs.has_dead_ns());
            assert!(!vfs.has_sweep_work());

            // 5. Deferred detached-mount collection (Vfs::defer_collect).
            vfs.defer_collect();
            assert!(vfs.has_sweep_work());
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!vfs.has_sweep_work());

            // 6. Closed sparse memfd size eviction.
            vfs.set_memfd_size(0xdead_beef, 1 << 40);
            assert!(vfs.has_sweep_work());
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert_eq!(vfs.memfd_size(0xdead_beef), None);
            assert!(!vfs.has_sweep_work());

            // 7. Unlinked tmpfs file eviction clears VFS_UNLINKED_TMPFS.
            let tmp_dev = vfs.mount(crate::vfs::SHM_MOUNT).unwrap().dev;
            let dummy = appine_hal::memfd(c"sweep-tmpfs").unwrap();
            vfs.tmpfs_unlinked(tmp_dev, 0xfeed_face, 1, dummy);
            assert!(vfs.has_unlinked_tmpfs());
            assert!(vfs.has_sweep_work());
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!vfs.has_unlinked_tmpfs());
            assert!(!vfs.has_sweep_work());

            // 7b. A still-open unlinked tmpfs file clears the edge sweep bit after one check so
            // subsequent unrelated syscalls skip `run_post_syscall_sweeps`, and closing its last
            // descriptor sets `INODE_RELEASED` and evicts it.
            let tmp_root = vfs
                .mount(crate::vfs::SHM_MOUNT)
                .unwrap()
                .root
                .ino()
                .unwrap();
            let (tmp_ino, opened) = vfs
                .store()
                .create_file(tmp_root, b"live-unlinked", 0o600, 0, 0)
                .unwrap();
            let tracked = vfs.store().open_object(tmp_ino, true).unwrap();
            let fd_file = crate::fd::OpenFile::new(
                crate::fd::FileKind::Regular {
                    file: opened,
                    ino: tmp_ino,
                    cow: false,
                },
                crate::fd::oflags::O_RDWR,
            );
            let fd_num = cx.install_fd(fd_file, false).unwrap();
            vfs.tmpfs_unlinked(tmp_dev, tmp_ino, 1, tracked);
            assert!(vfs.has_unlinked_tmpfs());
            assert!(vfs.has_sweep_work());
            // First syscall sweeps once, finds the file still open, and clears the edge bit.
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(vfs.has_unlinked_tmpfs());
            assert!(!vfs.has_sweep_work());
            assert!(!has_local_sweeps(&cx));
            // Unrelated syscalls stay off `run_post_syscall_sweeps` while the file remains open.
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(vfs.has_unlinked_tmpfs());
            assert!(!has_local_sweeps(&cx));
            // Closing the last descriptor notes `INODE_RELEASED` and evicts on the next sweep.
            cx.fds_mut().close(fd_num).unwrap();
            assert!(tl_sweep::has(tl_sweep::INODE_RELEASED));
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!vfs.has_unlinked_tmpfs());
            assert!(!vfs.has_sweep_work());
            assert!(!has_local_sweeps(&cx));

            // 7c. A mapped-only unlinked tmpfs file stays pinned until `Mm::munmap`, stays off
            // `run_post_syscall_sweeps` for unrelated syscalls, and evicts on unmap.
            use std::os::fd::AsRawFd;
            let (map_ino, map_file) = vfs
                .store()
                .create_file(tmp_root, b"mapped-unlinked", 0o600, 0, 0)
                .unwrap();
            let map_tracked = vfs.store().open_object(map_ino, true).unwrap();
            let map_addr = 0x5000_0000u64;
            cx.mm_mut()
                .mmap(
                    map_addr,
                    4096,
                    appine_engine::prot::READ,
                    crate::mm::flags::MAP_PRIVATE | crate::mm::flags::MAP_FIXED,
                    Some((map_file.as_raw_fd(), 0, false)),
                )
                .unwrap();
            cx.mm_mut().label(map_addr, 4096, None, map_ino);
            drop(map_file);
            vfs.tmpfs_unlinked(tmp_dev, map_ino, 1, map_tracked);
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(vfs.has_unlinked_tmpfs());
            assert!(!vfs.has_sweep_work());
            assert!(!has_local_sweeps(&cx));
            cx.mm_mut().munmap(map_addr, 4096).unwrap();
            assert!(tl_sweep::has(tl_sweep::INODE_RELEASED));
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!vfs.has_unlinked_tmpfs());
            assert!(!vfs.has_sweep_work());
            assert!(!has_local_sweeps(&cx));

            // 8. Dead IPC namespace collection.
            let ipc = cx.k().new_ipc_ns(UserNs::init(), (0, 0));
            let ipc_id = ipc.id;
            assert!(cx.kr().ipcs.contains_key(&ipc_id));
            assert!(!cx.kr().ipc_dead());
            drop(ipc);
            assert!(cx.kr().ipc_dead());
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!cx.kr().ipc_dead());
            assert!(!cx.kr().ipcs.contains_key(&ipc_id));

            // 9. Pending cgroup notification.
            cx.kr().cgroups.mark_pending();
            dispatch_nr(&mut cx, &mut cpu, 173);
            assert!(!cx.kr().cgroups.has_pending());

            assert!(!has_local_sweeps(&cx));
        }
        drop(cpu);
        drop(shared);
        drop(vfs);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
