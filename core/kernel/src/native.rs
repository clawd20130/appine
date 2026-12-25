//! Native Execution Backend (`APPINE_NATIVE_EXEC=auto|1|0`, default `auto`).
//!
//! Reuses Appine's Rust `core/kernel` (VFS, FDs, pipes, sockets, procfs, signals, process tree)
//! while executing unmodified ARM64 Linux binaries natively inside a freestanding Bionic-free
//! static-PIE helper (`libappine_native_guest.so`) with IP-filtered stacked `seccomp-bpf`
//! (`SECCOMP_RET_TRAP` for `pc < 0x40_0000_0000`), load-time Fast-SVC trampoline rewriting, and
//! adaptive short-spin-then-futex shared-memory RPC.

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use appine_engine::{Cpu, CpuState, PAGE_SIZE};

use crate::errno::Errno;
use crate::kernel::{Cx, Doing, Entry, Shared};
use crate::loader::{self, Args, LoadError, NativeElfPlan, Prepared};
use crate::process::{Signal, Tier};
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

const BOOT_GO_FLAG_FAST_SVC: u32 = 1 << 0;

const BOOT_CMD_MAP_SEG: u32 = 1;
const BOOT_CMD_MAP_STACK: u32 = 2;
const BOOT_CMD_GO: u32 = 3;

const DEFAULT_MAX_NATIVE_PROCS: usize = 16;

/// Host Linux kernel page size (4 KiB, 16 KiB, or 64 KiB) used by the native helper.
#[inline]
pub(crate) fn host_page_size() -> u64 {
    let p = appine_hal::page_size() as u64;
    if p >= PAGE_SIZE && p.is_power_of_two() {
        p
    } else {
        PAGE_SIZE
    }
}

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
    _pad2: [u64; 6],
}

#[repr(C)]
struct NativeShm {
    hdr: NativeShmHeader,
    slots: [NativeSlot; NATIVE_MAX_SLOTS],
}

const _: () = assert!(std::mem::size_of::<NativeShmHeader>() == 64);
const _: () = assert!(std::mem::size_of::<NativeSlot>() == 1024);
const _: () = assert!(std::mem::size_of::<BootHello>() == 48);
const _: () = assert!(std::mem::size_of::<BootMsg>() == 56);

// ---- Global native backend state ----

static ACTIVE_PROCS: AtomicUsize = AtomicUsize::new(0);
static HOST_HWCAP: AtomicU64 = AtomicU64::new(0);
static HOST_HWCAP2: AtomicU64 = AtomicU64::new(0);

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
    ];
    if LIGHTWEIGHT.contains(&base) {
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

const ANDROID_LINKER64: &CStr = c"/system/bin/linker64";

/// How to `execve` `libappine_native_guest.so`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HelperLaunch {
    /// Direct `execve(exe, [exe, NULL], envp)` for an extracted or host-filesystem binary.
    Direct { exe: CString },
    /// In-APK launch via `/system/bin/linker64 <apk>!/lib/<abi>/libappine_native_guest.so` when
    /// `jniLibs.useLegacyPackaging = false` stores native libraries uncompressed inside the APK.
    AndroidLinker { linker: CString, target: CString },
}

/// Derives the sibling `libappine_native_guest.so` path or `<apk>!/<entry>` spec from the
/// `dladdr` `dli_fname` of `libappine.so`.
fn sibling_helper_spec(so_path: &str) -> Option<String> {
    if let Some((apk, entry)) = so_path.split_once("!/") {
        if apk.is_empty() {
            return None;
        }
        return match entry.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => {
                Some(format!("{apk}!/{dir}/libappine_native_guest.so"))
            }
            _ => Some(format!("{apk}!/libappine_native_guest.so")),
        };
    }
    if so_path.ends_with(".apk") {
        return Some(format!(
            "{so_path}!/lib/arm64-v8a/libappine_native_guest.so"
        ));
    }
    let dir = PathBuf::from(so_path).parent()?.to_path_buf();
    dir.join("libappine_native_guest.so")
        .to_str()
        .map(str::to_owned)
}

fn resolve_helper_spec_with(
    spec: &str,
    linker_path: &CStr,
    mut access_ok: impl FnMut(&CStr, libc::c_int) -> bool,
) -> Option<HelperLaunch> {
    if spec.is_empty() {
        return None;
    }
    if let Some((apk, entry)) = spec.split_once("!/") {
        if apk.is_empty() || entry.is_empty() {
            return None;
        }
        let apk_c = CString::new(apk).ok()?;
        let target = CString::new(spec).ok()?;
        if access_ok(&apk_c, libc::R_OK) && access_ok(linker_path, libc::X_OK) {
            return Some(HelperLaunch::AndroidLinker {
                linker: linker_path.to_owned(),
                target,
            });
        }
        return None;
    }
    let exe = CString::new(spec).ok()?;
    access_ok(&exe, libc::X_OK).then_some(HelperLaunch::Direct { exe })
}

fn resolve_helper_spec(spec: &str) -> Option<HelperLaunch> {
    resolve_helper_spec_with(spec, ANDROID_LINKER64, |path, mode| unsafe {
        libc::access(path.as_ptr(), mode) == 0
    })
}

/// Resolves the launch target for `libappine_native_guest.so`.
/// When `override_path` is provided (via `--native-guest` / `MachineOptions::native_guest`),
/// only that path or `<apk>!/<entry>` spec is validated (no fallback to auto-discovery).
/// Otherwise discovers the sibling `libappine_native_guest.so` beside the loaded host library
/// via `dladdr` (supporting both uncompressed `<apk>!/lib/<abi>/libappine_native_guest.so` via
/// `/system/bin/linker64` and extracted filesystem paths).
pub(crate) fn resolve_helper_launch(override_path: Option<&Path>) -> Option<HelperLaunch> {
    if let Some(p) = override_path {
        return p.to_str().and_then(resolve_helper_spec);
    }
    // Discover the APK or nativeLibraryDir containing this loaded library.
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    if unsafe { libc::dladdr(helper_path_anchor as *const libc::c_void, &mut info) } != 0
        && !info.dli_fname.is_null()
        && let Ok(so_path) = unsafe { CStr::from_ptr(info.dli_fname) }.to_str()
        && let Some(spec) = sibling_helper_spec(so_path)
    {
        return resolve_helper_spec(&spec);
    }
    None
}

/// Whether this host supports Tier 3 (`Tier::Native`) with the auto-discovered helper beside the
/// host library (for example `libappine_native_guest.so` packaged alongside `libappine.so`).
pub fn is_supported() -> bool {
    cfg!(target_arch = "aarch64")
        && appine_engine::Dbt::is_supported()
        && resolve_helper_launch(None).is_some()
}

/// Checks whether a given `execve` or `Machine::spawn` should launch under Tier 3
/// (`Tier::Native`) and atomically reserves a slot in the bounded helper pool (returning `None`
/// for seamless Tier 1 DBT fallback).
pub(crate) fn reserve_for_exec(
    tier: Tier,
    helper: Option<&Arc<HelperLaunch>>,
    envp: &[Vec<u8>],
    exe_path: &[u8],
    task: Option<&Task>,
) -> Option<(ProcReservation, Arc<HelperLaunch>)> {
    if !tier.uses_native() {
        return None;
    }
    let helper = helper?.clone();
    match mode_for_envp(envp) {
        NativeMode::Disabled => return None,
        NativeMode::Always => {}
        NativeMode::Auto => {
            if !is_auto_eligible(exe_path) {
                return None;
            }
        }
    }
    if let Some(task) = task
        && (crate::ptrace::traced(task) || task.seccomp_on.load(Ordering::Relaxed))
    {
        return None;
    }
    let cap = max_native_procs(envp);
    let Some(reservation) = ProcReservation::try_acquire(cap) else {
        crate::debug::log(format_args!(
            "native_exec: active cap ({cap}) reached; falling back to DBT"
        ));
        return None;
    };
    Some((reservation, helper))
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
        let map_len = std::mem::size_of::<NativeShm>().next_multiple_of(host_page_size() as usize);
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
    fn new_with_reservation(
        host_pid: i32,
        direct_child: bool,
        shm: ShmMapping,
        ctrl: OwnedFd,
        reservation: ProcReservation,
    ) -> Arc<Self> {
        reservation.commit();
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

    fn new_forked(host_pid: i32, shm: ShmMapping, ctrl: OwnedFd) -> Arc<Self> {
        let mut slots = [false; NATIVE_MAX_SLOTS];
        slots[0] = true;
        ACTIVE_PROCS.fetch_add(1, Ordering::AcqRel);
        Arc::new(Self {
            host_pid,
            direct_child: false,
            reaped: AtomicBool::new(false),
            exit_status: AtomicI32::new(-1),
            shm,
            ctrl: Mutex::new(ctrl),
            slot_alloc: Mutex::new(slots),
        })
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
        label: Option<(Option<Vec<u8>>, u64)>,
        pinned: Option<Arc<dyn crate::gpu::Mapping>>,
    ) -> Result<(), Errno> {
        self.proc.send_ctrl(&[0u8], &[host_fd])?;
        self.pending_action = Some(PendingAction::MapFd {
            addr,
            len,
            prot,
            flags,
            offset,
            label,
            pinned,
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

/// Adaptive short-spin-then-futex wait for the helper thread to post `SLOT_REQ_READY`.
/// Returns `false` if the helper process died unexpectedly.
fn wait_slot_req(proc: &NativeProc, slot_idx: usize) -> bool {
    let slot = proc.shm.slot(slot_idx);
    loop {
        for _ in 0..2000 {
            if slot.state.load(Ordering::Acquire) == SLOT_REQ_READY {
                return true;
            }
            std::hint::spin_loop();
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
    }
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
    helper: &HelperLaunch,
) -> Result<SpawnedNative, LoadError> {
    let host_page = host_page_size();
    let plan: NativeElfPlan = prepared.plan_native_with_page_size(host_page)?;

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

    let (exec_prog, argv): (*const libc::c_char, [*const libc::c_char; 3]) = match helper {
        HelperLaunch::Direct { exe } => (
            exe.as_ptr(),
            [exe.as_ptr(), std::ptr::null(), std::ptr::null()],
        ),
        HelperLaunch::AndroidLinker { linker, target } => (
            linker.as_ptr(),
            [linker.as_ptr(), target.as_ptr(), std::ptr::null()],
        ),
    };
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    let shm_raw = shm.fd.as_raw_fd();
    let gctrl_raw = guest_ctrl.as_raw_fd();

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(LoadError::Memory(Errno::EAGAIN));
    }
    if pid == 0 {
        // Async-signal-safe child path ONLY!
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
        // Close all other inherited fds (>= 5) so the helper holds no Appine store/socket fds
        let cr = unsafe {
            libc::syscall(436 /* SYS_close_range */, 5u32, u32::MAX, 0u32)
        };
        if cr != 0 {
            for fd in 5..1024 {
                unsafe { libc::close(fd) };
            }
        }
        unsafe {
            libc::execve(exec_prog, argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    drop(guest_ctrl);

    // Wrap immediately in NativeProc so any early error reaps `pid` and releases the reservation!
    let proc = NativeProc::new_with_reservation(pid, true, shm, host_ctrl, reservation);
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
            aux0: if temp_memfd.is_some() { 0 } else { fast_flag },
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
        (AT_PAGESZ, host_page),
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
pub(crate) fn run_loop(shared: &Arc<Shared>, task: &Rc<Task>, cpu: &mut Cpu) -> NativeExit {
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
            }
            let slot = unsafe { proc.shm.slot_mut(slot_idx) };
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

        let (op, nr, fault_addr, fault_code, fault_esr, kick_restart, old_pc, old_sp) = {
            let slot = proc.shm.slot(slot_idx);
            load_slot_into_cpu(slot, cpu.state_mut());
            (
                slot.op,
                slot.nr,
                slot.args[0],
                slot.args[1] as i32,
                slot.args[2],
                slot.aux0,
                slot.pc,
                slot.sp,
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

        let flow = crate::bug::catch(|| {
            let k = shared.lock();
            if let Some(nt) = task.native.borrow_mut().as_mut() {
                nt.in_rpc = true;
            }
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(shared, k, task, &mut state);
            let flow = if cx.task.killed.get() {
                Flow::Exit
            } else {
                match op {
                    RPC_SYSCALL => {
                        let f = syscall::dispatch(&mut cx, cpu);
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
            } else if let Flow::Continue = flow
                && let Some(nt) = cx.task.native.borrow_mut().as_mut()
            {
                pending_action = nt.pending_action.take();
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
                    match pending_action {
                        Some(PendingAction::MapFd {
                            addr,
                            len,
                            prot,
                            flags,
                            offset,
                            label,
                            pinned,
                        }) => {
                            let need_ack = label.is_some() || pinned.is_some();
                            let mut aux_flags = prot & 7;
                            if pinned.is_some() {
                                aux_flags |= MAP_FD_FLAG_PINNED | MAP_FD_FLAG_NO_REWRITE;
                            }
                            if need_ack {
                                aux_flags |= MAP_FD_FLAG_ACK_VA;
                                map_ack = Some(MapAck {
                                    offset,
                                    label,
                                    pinned,
                                });
                            }
                            slot.action = ACT_MAP_FD;
                            slot.aux_u32 = aux_flags;
                            slot.aux0 = addr;
                            slot.aux1 = len;
                            slot.aux2 = offset;
                            slot.aux3 = flags as u64;
                            wake_guest_slot(slot);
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
                                store_cpu_into_slot(cur, slot);
                                slot.action = if op == RPC_SYSCALL && nr == 139 {
                                    ACT_SIGRETURN
                                } else {
                                    ACT_DELIVER_SIG
                                };
                            } else {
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
    filter_and_overlay_proc_maps(&raw, mm, host_page_size())
}

fn filter_and_overlay_proc_maps(raw: &str, mm: &crate::mm::Mm, host_page: u64) -> String {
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
        if start == SIGRET_STUB_VA && end == SIGRET_STUB_VA + host_page {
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
            assert!(enabled_for_envp(&[entry]));
        }

        // Explicit Disabled escape hatches: 0, false, off, disabled
        for val in [b"0".as_slice(), b"false", b"off", b"disabled", b"DISABLED"] {
            let entry = [b"APPINE_NATIVE_EXEC=".as_slice(), val].concat();
            assert_eq!(
                mode_for_envp(std::slice::from_ref(&entry)),
                NativeMode::Disabled
            );
            assert!(!enabled_for_envp(&[entry]));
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

        let rendered = filter_and_overlay_proc_maps(fake_host_maps, &mm, PAGE_SIZE);
        assert!(rendered.contains("/usr/bin/demo"));
        assert!(rendered.contains("/dev/dri/renderD128"));
        assert!(!rendered.contains("libappine_native_guest.so"));
        assert!(!rendered.contains("3ff8000000"));
        assert!(!dropped.load(Ordering::SeqCst));

        // 16 KiB host kernels map SIGRET_STUB_VA as a 16 KiB page (3ff8000000-3ff8004000).
        let fake_host_maps_16k = "\
0400000000-0400010000 r-xp 00000000 00:00 0 \n\
3ff8000000-3ff8004000 r-xp 00000000 00:00 0 \n\
55a0000000-55a0010000 r-xp 00000000 fd:00 555 /system/bin/linker64\n";
        let rendered_16k = filter_and_overlay_proc_maps(fake_host_maps_16k, &mm, 16384);
        assert!(rendered_16k.contains("/usr/bin/demo"));
        assert!(!rendered_16k.contains("3ff8000000"));
        assert!(!rendered_16k.contains("linker64"));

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
    fn helper_launch_resolves_apk_zip_path_via_linker64_and_direct_paths() {
        assert_eq!(
            sibling_helper_spec(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine.so"
            ),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so"
                    .to_owned()
            )
        );
        assert_eq!(
            sibling_helper_spec(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/split_config.arm64_v8a.apk!/lib/arm64-v8a/libappine.so"
            ),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/split_config.arm64_v8a.apk!/lib/arm64-v8a/libappine_native_guest.so"
                    .to_owned()
            )
        );
        assert_eq!(
            sibling_helper_spec("/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk"),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so"
                    .to_owned()
            )
        );
        assert_eq!(
            sibling_helper_spec(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/lib/arm64/libappine.so"
            ),
            Some(
                "/data/app/~~abc==/io.github.mthli.appine-xyz==/lib/arm64/libappine_native_guest.so"
                    .to_owned()
            )
        );

        let apk = "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk";
        let zip_spec = "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so";
        let launch = resolve_helper_spec_with(zip_spec, ANDROID_LINKER64, |p, mode| {
            let s = p.to_str().unwrap();
            (s == apk && mode == libc::R_OK) || (s == "/system/bin/linker64" && mode == libc::X_OK)
        });
        assert_eq!(
            launch,
            Some(HelperLaunch::AndroidLinker {
                linker: CString::new("/system/bin/linker64").unwrap(),
                target: CString::new(zip_spec).unwrap(),
            })
        );

        // Missing linker64 or unreadable APK returns None cleanly for DBT fallback
        assert_eq!(
            resolve_helper_spec_with(zip_spec, ANDROID_LINKER64, |p, mode| {
                p.to_str().unwrap() == apk && mode == libc::R_OK
            }),
            None
        );
        assert_eq!(
            resolve_helper_spec_with(zip_spec, ANDROID_LINKER64, |p, mode| {
                p.to_str().unwrap() == "/system/bin/linker64" && mode == libc::X_OK
            }),
            None
        );

        // Extracted or host-filesystem executable uses Direct launch
        let direct_spec = "/tmp/libappine_native_guest.so";
        assert_eq!(
            resolve_helper_spec_with(direct_spec, ANDROID_LINKER64, |p, mode| {
                p.to_str().unwrap() == direct_spec && mode == libc::X_OK
            }),
            Some(HelperLaunch::Direct {
                exe: CString::new(direct_spec).unwrap(),
            })
        );

        // Explicit missing override must return None rather than falling back to dladdr
        assert_eq!(
            resolve_helper_launch(Some(Path::new("/nonexistent/appine_native_guest_missing.so"))),
            None
        );
    }

    #[test]
    fn reserve_for_exec_only_activates_on_tier_3() {
        let helper = Arc::new(HelperLaunch::Direct {
            exe: CString::new("/tmp/libappine_native_guest.so").unwrap(),
        });
        let force_env = [b"APPINE_NATIVE_EXEC=1".to_vec()];
        for non_native in [Tier::Interpreter, Tier::Dbt, Tier::DirectArena] {
            assert!(
                reserve_for_exec(non_native, Some(&helper), &force_env, b"/usr/bin/python3", None)
                    .is_none(),
                "{non_native:?} must never enter native execution"
            );
        }
        assert!(
            reserve_for_exec(Tier::Native, None, &force_env, b"/usr/bin/python3", None).is_none(),
            "Tier::Native without resolved helper must stay in DBT"
        );
        let reserved = reserve_for_exec(
            Tier::Native,
            Some(&helper),
            &force_env,
            b"/bin/busybox",
            None,
        );
        assert!(reserved.is_some(), "Tier::Native with APPINE_NATIVE_EXEC=1 should reserve");
        drop(reserved);

        // Tier::Native in default auto mode still filters lightweight commands to Tier 1 DBT
        assert!(
            reserve_for_exec(Tier::Native, Some(&helper), &[], b"/bin/busybox", None).is_none()
        );
        let auto_reserved =
            reserve_for_exec(Tier::Native, Some(&helper), &[], b"/usr/bin/python3", None);
        assert!(auto_reserved.is_some());
        drop(auto_reserved);
    }
}
