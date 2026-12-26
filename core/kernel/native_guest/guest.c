/*
 * Appine Native Execution Backend — Freestanding Bionic-free static-PIE ARM64 guest helper.
 *
 * Runs unmodified ARM64 Linux binaries natively inside [64 KiB, 256 GiB) under Android 17
 * untrusted_app (targetSdk=37) using:
 *   - 6-instruction arch+IP-filtered stacked seccomp-bpf (SECCOMP_RET_TRAP for pc < 0x40_0000_0000)
 *   - 256 KiB aligned per-thread sigaltstack (ThreadCtx at sp & ~0x3ffff; zero TPIDR_EL0/X18 conflict)
 *   - Helper-local fast syscalls (cached IDs getpid..gettid, futex, anon mmap/munmap/mprotect/
 *     mremap/madvise/brk, clocks, nanosleep, sched_yield, prctl PR_{SME,SVE}_GET_VL, rseq)
 *   - Adaptive short-spin-then-futex shared-memory RPC to Appine Rust core/kernel
 *   - Real host clone(CLONE_THREAD) for native multi-threading and vfork, and real host fork()
 *     for hardware CoW process creation.
 */

#include "protocol.h"
#include <stddef.h>
#include <stdint.h>

/* ---- AArch64 Linux syscall numbers ---- */
#define SYS_io_getevents    4
#define SYS_getcwd          17
#define SYS_epoll_pwait     22
#define SYS_dup3            24
#define SYS_fcntl           25
#define SYS_ioctl           29
#define SYS_flock           32
#define SYS_statfs          43
#define SYS_fstatfs         44
#define SYS_faccessat       48
#define SYS_openat          56
#define SYS_close           57
#define SYS_getdents64      61
#define SYS_read            63
#define SYS_write           64
#define SYS_pread64         67
#define SYS_pwrite64        68
#define SYS_pselect6        72
#define SYS_ppoll           73
#define SYS_readlinkat      78
#define SYS_newfstatat      79
#define SYS_fstat           80
#define SYS_exit            93
#define SYS_exit_group      94
#define SYS_waitid          95
#define SYS_set_tid_address 96
#define SYS_futex           98
#define SYS_nanosleep       101
#define SYS_clock_gettime   113
#define SYS_clock_getres    114
#define SYS_clock_nanosleep 115
#define SYS_sched_yield     124
#define SYS_sigaltstack     132
#define SYS_rt_sigsuspend   133
#define SYS_rt_sigaction    134
#define SYS_rt_sigprocmask  135
#define SYS_rt_sigtimedwait 137
#define SYS_rt_sigreturn    139
#define SYS_prctl           167
#define SYS_gettimeofday    169
#define SYS_getpid          172
#define SYS_getppid         173
#define SYS_getuid          174
#define SYS_geteuid         175
#define SYS_getgid          176
#define SYS_getegid         177
#define SYS_gettid          178
#define SYS_mq_timedreceive 183
#define SYS_msgrcv          188
#define SYS_semtimedop      192
#define SYS_semop           193
#define SYS_accept          202
#define SYS_sendto          206
#define SYS_recvfrom        207
#define SYS_sendmsg         211
#define SYS_recvmsg         212
#define SYS_brk             214
#define SYS_munmap          215
#define SYS_mremap          216
#define SYS_clone           220
#define SYS_mmap            222
#define SYS_mprotect        226
#define SYS_madvise         233
#define SYS_accept4         242
#define SYS_wait4           260
#define SYS_prlimit64       261
#define SYS_seccomp         277
#define SYS_statx           291
#define SYS_io_pgetevents   292
#define SYS_rseq            293
#define SYS_io_uring_enter  426
#define SYS_clone3          435
#define SYS_close_range     436
#define SYS_faccessat2      439
#define SYS_epoll_pwait2    441

#define WNOHANG                         1ULL
#define F_SETLKW                        7ULL
#define F_OFD_SETLKW                    38ULL
#define IOCTL_DMABUF_EXPORT_SYNC_FILE   0x6202u
#define IOCTL_DRM_VERSION               0x6400u
#define IOCTL_DRM_GET_CAP               0x640cu
#define IOCTL_DRM_PRIME_HANDLE_TO_FD    0x642du
#define IOCTL_DRM_PRIME_FD_TO_HANDLE    0x642eu
#define IOCTL_VIRTGPU_MAP               0x6441u
#define IOCTL_VIRTGPU_EXECBUFFER        0x6442u
#define IOCTL_VIRTGPU_GETPARAM          0x6443u
#define IOCTL_VIRTGPU_RESOURCE_INFO     0x6445u
#define IOCTL_VIRTGPU_GET_CAPS          0x6449u
#define IOCTL_VIRTGPU_RESOURCE_CREATE   0x644au
#define IOCTL_NS_MNT_GET_NEXT           0xb70bu
#define IOCTL_NS_MNT_GET_PREV           0xb70cu
#define IOCTL_SYNC_IOC_FILE_INFO_CMD    0xc0383e04u

/* ---- Linux ABI constants ---- */
#define THREAD_CTX_HEADER_SIZE   4096ULL
#define ABI_STAT_SIZE            128u
#define ABI_STATX_SIZE           256u
#define ABI_STATFS_SIZE          120u
#define ABI_POLLFD_SIZE          8u
#define ABI_SYNC_FILE_INFO_SIZE  56u
#define ABI_SYNC_FENCE_INFO_SIZE 80u

#define PROT_NONE           0
#define PROT_READ           1
#define PROT_WRITE          2
#define PROT_EXEC           4

#define MAP_SHARED          0x01
#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_LOCKED          0x2000
#define MAP_NORESERVE       0x4000
#define MAP_FIXED_NOREPLACE 0x100000

#define MREMAP_MAYMOVE      1
#define MREMAP_FIXED        2
#define MREMAP_DONTUNMAP    4

#define FUTEX_WAIT          0
#define FUTEX_WAKE          1
#define FUTEX_REQUEUE       3
#define FUTEX_CMP_REQUEUE   4
#define FUTEX_WAKE_OP       5
#define FUTEX_LOCK_PI       6
#define FUTEX_WAIT_BITSET   9
#define FUTEX_WAIT_REQUEUE_PI 11
#define FUTEX_CMP_REQUEUE_PI  12
#define FUTEX_LOCK_PI2      13
#define FUTEX_PRIVATE_FLAG  128
#define FUTEX_CMD_MASK      (~(FUTEX_PRIVATE_FLAG | 256))

#define CLONE_VM            0x00000100ULL
#define CLONE_FS            0x00000200ULL
#define CLONE_FILES         0x00000400ULL
#define CLONE_SIGHAND       0x00000800ULL
#define CLONE_PIDFD         0x00001000ULL
#define CLONE_THREAD        0x00010000ULL
#define CLONE_SETTLS        0x00080000ULL

#define SIGILL              4
#define SIGTRAP             5
#define SIGBUS              7
#define SIGFPE              8
#define SIGKILL             9
#define SIGSEGV             11
#define SIGUSR2             12
#define SIGCHLD             17
#define SIGSTOP             19
#define SIGSYS              31

#define SA_NOCLDWAIT        0x00000002UL
#define SA_SIGINFO          0x00000004UL
#define SA_RESTORER         0x04000000UL
#define SA_ONSTACK          0x08000000UL
#define SA_NODEFER          0x40000000UL

#define SIG_UNBLOCK         1
#define SIG_SETMASK         2

#define PR_SET_PDEATHSIG    1
#define PR_SET_NO_NEW_PRIVS 38
#define PR_SVE_GET_VL       51
#define PR_SME_GET_VL       64
#define PR_SET_PTRACER      0x59616d61
#define PR_SET_PTRACER_ANY  ((unsigned long)-1)

#define HWCAP2_SME_BIT      (1ULL << 23)

#define SECCOMP_SET_MODE_FILTER     1
#define SECCOMP_FILTER_FLAG_TSYNC   1
#define SECCOMP_RET_TRAP            0x00030000U
#define SECCOMP_RET_ALLOW           0x7fff0000U
#define AUDIT_ARCH_AARCH64          0xc00000b7U

#define SOL_SOCKET          1
#define SCM_RIGHTS          1
#define MSG_CTRUNC          0x08u
#define MSG_NOSIGNAL        0x4000u

#define RLIMIT_NOFILE       7

#define AT_NULL             0
#define AT_PAGESZ           6
#define AT_HWCAP            16
#define AT_HWCAP2           26
#define AT_SYSINFO_EHDR     33

#define EPERM               1
#define EINTR               4
#define EIO                 5
#define EAGAIN              11
#define ENOMEM              12
#define EACCES              13
#define EFAULT              14
#define EEXIST              17
#define EINVAL              22
#define ENOSYS              38

#define FPSIMD_MAGIC        0x46508001U
#define ESR_MAGIC           0x45535201U

/* ---- Kernel ABI structures (verified via _Static_assert against NDK) ---- */
struct k_sigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    uint64_t mask;
};

struct k_stack_t {
    void *ss_sp;
    int ss_flags;
    int _pad;
    size_t ss_size;
};

struct k_siginfo {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t _pad0;
    uint64_t si_addr; /* fault address or call_addr */
};

struct k_aarch64_ctx {
    uint32_t magic;
    uint32_t size;
};

struct k_fpsimd_ctx {
    struct k_aarch64_ctx head;
    uint32_t fpsr;
    uint32_t fpcr;
    uint64_t vregs[64];
};

struct k_esr_ctx {
    struct k_aarch64_ctx head;
    uint64_t esr;
};

struct k_sigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint64_t _pad;
    uint8_t  reserved[4096];
};

struct k_ucontext {
    uint64_t uc_flags;
    uint64_t uc_link;
    struct k_stack_t uc_stack;
    uint64_t uc_sigmask[16]; /* 128 bytes (uapi sigset_t + padding) */
    uint64_t _pad_mc;        /* 16-byte align mcontext at offset 176 */
    struct k_sigcontext mcontext;
};

struct k_rt_sigframe {
    uint8_t info[128];
    struct k_ucontext uc;
};

struct k_rlimit64 {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

_Static_assert(offsetof(struct k_ucontext, uc_stack) == 16, "k_ucontext.uc_stack offset");
_Static_assert(offsetof(struct k_ucontext, uc_sigmask) == 40, "k_ucontext.uc_sigmask offset");
_Static_assert(offsetof(struct k_ucontext, mcontext) == 176, "k_ucontext.mcontext offset");
_Static_assert(sizeof(struct k_ucontext) == 4560, "k_ucontext size");
_Static_assert(sizeof(struct k_sigcontext) == 4384, "k_sigcontext size");
_Static_assert(offsetof(struct k_sigcontext, reserved) == 288, "k_sigcontext.reserved offset");
_Static_assert(sizeof(struct k_fpsimd_ctx) == 528, "k_fpsimd_ctx size");
_Static_assert(sizeof(struct k_rt_sigframe) == 4688, "k_rt_sigframe size");

struct k_iovec {
    void *iov_base;
    size_t iov_len;
};

struct k_msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    struct k_iovec *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    uint32_t msg_flags;
    uint32_t _pad1;
};

struct k_cmsghdr {
    size_t cmsg_len;
    int32_t cmsg_level;
    int32_t cmsg_type;
};

_Static_assert(sizeof(struct k_cmsghdr) == 16, "k_cmsghdr size");

struct k_sock_filter {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct k_sock_fprog {
    uint16_t len;
    uint16_t _pad[3];
    struct k_sock_filter *filter;
};

/* Layout shared with native_fast_svc_entry in guest_asm.S (offsets locked via _Static_assert). */
struct GuestStartRegs {
    uint64_t x[31];     /* 0..248 */
    uint64_t sp;        /* 248 */
    uint64_t pc;        /* 256 */
    uint64_t pstate;    /* 264 */
    uint64_t tpidr;     /* 272 */
    uint32_t fpcr;      /* 280 */
    uint32_t fpsr;      /* 284 */
    uint64_t v[64];     /* 288..800 */
};

_Static_assert(sizeof(struct GuestStartRegs) == 800, "GuestStartRegs size");
_Static_assert(offsetof(struct GuestStartRegs, sp) == 248, "GuestStartRegs.sp offset");
_Static_assert(offsetof(struct GuestStartRegs, pc) == 256, "GuestStartRegs.pc offset");
_Static_assert(offsetof(struct GuestStartRegs, pstate) == 264, "GuestStartRegs.pstate offset");
_Static_assert(offsetof(struct GuestStartRegs, tpidr) == 272, "GuestStartRegs.tpidr offset");
_Static_assert(offsetof(struct GuestStartRegs, fpcr) == 280, "GuestStartRegs.fpcr offset");
_Static_assert(offsetof(struct GuestStartRegs, fpsr) == 284, "GuestStartRegs.fpsr offset");
_Static_assert(offsetof(struct GuestStartRegs, v) == 288, "GuestStartRegs.v offset");

/* Matches native_fast_svc_entry frame layout in guest_asm.S (offset 1024 inside ThreadCtx). */
struct FastSvcFrame {
    struct GuestStartRegs regs; /* 0..800 */
    uint64_t stub_ret_lr;       /* 800: stub_i + 16 */
    uint64_t _pad[3];           /* 808..832 */
};

_Static_assert(sizeof(struct FastSvcFrame) == 832, "FastSvcFrame size");
_Static_assert(offsetof(struct FastSvcFrame, stub_ret_lr) == 800, "FastSvcFrame.stub_ret_lr offset");

/* Lives at offset 0 of each thread's 256 KiB aligned sigaltstack.
 * Bytes [0..4096) are OUTSIDE the registered sigaltstack [4096..256 KiB), so fast_frame
 * cannot be overwritten by a host SIGUSR2 signal frame. */
struct ThreadCtx {
    uint32_t slot_idx;          /* 0 */
    uint32_t ready_flag;        /* 4 */
    int32_t  alive_tid;         /* 8 (read by guest_asm.S .Lfind_tctx_mt / .Ltid_scan) */
    int32_t  guest_tid;         /* 12 */
    uint32_t pending_kick;      /* 16 */
    uint32_t _pad0;             /* 20 */
    uint64_t fault_recover_pc;  /* 24 (written by guest_asm.S safe_* guest access helpers) */
    struct GuestStartRegs start_regs; /* 32..832 */
    uint8_t  _pad1[1024 - 832]; /* 832..1024 */
    struct FastSvcFrame fast_frame;   /* 1024..1856 */
};

_Static_assert(offsetof(struct ThreadCtx, alive_tid) == 8, "ThreadCtx.alive_tid offset");
_Static_assert(offsetof(struct ThreadCtx, fault_recover_pc) == 24, "ThreadCtx.fault_recover_pc offset");
_Static_assert(offsetof(struct ThreadCtx, fast_frame) == 1024, "ThreadCtx.fast_frame offset");
_Static_assert(sizeof(struct ThreadCtx) <= THREAD_CTX_HEADER_SIZE, "ThreadCtx must fit in 4 KiB header");

/* ---- Extern assembly functions (hidden visibility -> pure PC-relative ADRP+ADD, 0 GOT/relocs) ---- */
extern void _start(void) __attribute__((visibility("hidden")));
extern void host_rt_sigreturn(void) __attribute__((visibility("hidden")));
extern void host_sigreturn_frame(const void *rt_sigframe, uint64_t tpidr)
    __attribute__((noreturn, visibility("hidden")));
extern long safe_copy_from_guest(struct ThreadCtx *tctx, void *dst, const void *src, size_t len)
    __attribute__((visibility("hidden")));
extern long safe_copy_to_guest(struct ThreadCtx *tctx, void *dst, const void *src, size_t len)
    __attribute__((visibility("hidden")));
extern long safe_probe_writable(struct ThreadCtx *tctx, void *addr, size_t len,
                                uint64_t page_mask)
    __attribute__((visibility("hidden")));
extern long safe_store_u32_guest(struct ThreadCtx *tctx, uint32_t *addr, uint32_t val)
    __attribute__((visibility("hidden")));
extern long safe_copy_cstr_from_guest(struct ThreadCtx *tctx, uint8_t *dst, uint64_t src_va,
                                      size_t max_len) __attribute__((visibility("hidden")));
extern const uint8_t guest_sigret_stub_start[] __attribute__((visibility("hidden")));
extern const uint8_t guest_sigret_stub_end[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_island_dispatch_start[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_island_dispatch_end[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_stub_template_start[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_stub_template_end[] __attribute__((visibility("hidden")));
extern void native_fast_svc_entry(void) __attribute__((visibility("hidden")));
extern void enter_guest_initial(uint64_t entry, uint64_t guest_sp) __attribute__((noreturn, visibility("hidden")));
extern long host_clone_thread(uint64_t flags, void *child_stack_top,
                              void (*fn)(void *), void *arg) __attribute__((visibility("hidden")));

/* C helper called from guest_asm.S and C */
__attribute__((noreturn, visibility("hidden")))
void jump_guest_regs(const struct GuestStartRegs *regs);

/* ---- Raw syscalls ---- */
static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static inline long sc1(long nr, long a0) { return sc6(nr, a0, 0, 0, 0, 0, 0); }
static inline long sc2(long nr, long a0, long a1) { return sc6(nr, a0, a1, 0, 0, 0, 0); }
static inline long sc3(long nr, long a0, long a1, long a2) { return sc6(nr, a0, a1, a2, 0, 0, 0); }
static inline long sc4(long nr, long a0, long a1, long a2, long a3) {
    return sc6(nr, a0, a1, a2, a3, 0, 0);
}

static __attribute__((noreturn)) void host_exit_group(int code) {
    sc1(SYS_exit_group, code);
    for (;;) {}
}

/* ---- Freestanding memcpy / memset ---- */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8) {
        uint64_t v;
        __builtin_memcpy(&v, s, 8);
        __builtin_memcpy(d, &v, 8);
        d += 8;
        s += 8;
        n -= 8;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    while (n--) *d++ = b;
    return dst;
}

static void debug_err(const char *msg) {
    size_t n = 0;
    while (msg[n]) n++;
    sc3(SYS_write, 2, (long)msg, (long)n);
}

static void close_fds_from(uint32_t first_fd) {
    if (sc3(SYS_close_range, (long)first_fd, (long)~0U, 0) != 0) {
        uint32_t limit = 1024u;
        struct k_rlimit64 rl;
        if (sc4(SYS_prlimit64, 0, RLIMIT_NOFILE, 0, (long)&rl) == 0 && rl.rlim_cur > 0) {
            if (rl.rlim_cur > 65536ULL) {
                limit = 65536u;
            } else {
                limit = (uint32_t)rl.rlim_cur;
            }
        }
        if (limit <= first_fd) return;
        for (uint32_t fd = first_fd; fd < limit; fd++) {
            sc1(SYS_close, (long)fd);
        }
    }
}

/* Flush ARM64 D-cache to PoU and invalidate I-cache for [start, start + len). */
static void clear_icache(uint64_t start, uint64_t len) {
    if (len == 0) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
    uint64_t iline = 4ULL << (ctr & 0xf);
    uint64_t end = start + len;
    for (uint64_t p = start & ~(dline - 1ULL); p < end; p += dline) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (uint64_t p = start & ~(iline - 1ULL); p < end; p += iline) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

/* ---- Lightweight futex mutex ---- */
static void lock_acquire(uint32_t *lk) {
    for (;;) {
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(lk, &expected, 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        for (int spin = 0; spin < 200; spin++) {
            if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 0) break;
            __asm__ volatile("yield" ::: "memory");
        }
        if (__atomic_load_n(lk, __ATOMIC_RELAXED) != 0) {
            sc6(SYS_futex, (long)lk, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
        }
    }
}

static void lock_release(uint32_t *lk) {
    __atomic_store_n(lk, 0, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)lk, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
}

/* ---- Global helper state (zero static pointer initializers -> 0 ELF relocs) ---- */
/* Symbols referenced from guest_asm.S use hidden visibility (pure PC-relative ADRP). */
__attribute__((visibility("hidden"))) struct NativeShm *g_shm;
__attribute__((visibility("hidden"))) struct ThreadCtx *g_altstacks[NATIVE_MAX_SLOTS];
__attribute__((visibility("hidden"))) struct ThreadCtx *g_tid_hint[256];
__attribute__((visibility("hidden"))) uint32_t g_ever_multithreaded;
__attribute__((visibility("hidden"))) uint32_t g_has_sme;
static uint64_t g_spin_active_ticks;
static uint64_t g_spin_short_ticks;

static inline uint64_t read_cntvct(void) {
    uint64_t v;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline uint64_t read_cntfrq(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

static uint64_t spin_ticks_for_us(uint64_t frq, uint64_t us) {
    uint64_t q = frq / 1000000ULL;
    uint64_t r = frq % 1000000ULL;
    uint64_t ticks = q * us + (r * us) / 1000000ULL;
    return (ticks < 16ULL) ? 16ULL : ticks;
}

static uint32_t g_mem_lock;
static uint32_t g_ctrl_lock;
static uint32_t g_fast_svc_enabled;
static uint32_t g_memfd_exec_blocked;
static uint64_t g_map_commit_seq;

static uint64_t g_page_size;
static uint64_t g_page_mask;
static uint64_t g_sigret_va;
static uint64_t g_brk_start;
static uint64_t g_brk_cur;
static uint64_t g_brk_limit;
static uint64_t g_mmap_cursor;

#define FREE_VA_CAP 256
struct FreeVa {
    uint64_t start;
    uint64_t len;
};
static struct FreeVa g_free_va[FREE_VA_CAP];
static uint32_t g_free_va_cnt;

/* Active Fast-SVC trampoline islands (cleaned up automatically when their segment is unmapped).
 * Each slot uses a per-slot seqlock (`seq` odd while mutating, even when stable) so
 * async-signal-safe `pc_in_fast_island` in sigusr2_handler can scan lock-free. */
#define FAST_ISLAND_CAP 128
struct FastIsland {
    uint32_t seq;
    uint32_t _pad;
    uint64_t seg_start;
    uint64_t seg_end;
    uint64_t island_va;
    uint64_t island_len;
};
static struct FastIsland g_islands[FAST_ISLAND_CAP];
static uint32_t g_island_hi;

/* Tracked guest VMAs: kernel-labeled / pinned GPU/audio mappings (whose munmap / MAP_FIXED
 * overwrite / mremap must notify core/kernel), MAP_SHARED ranges (which must never take
 * handle_mprotect's private anonymous copy fallback), and writable MAP_SHARED overlay/tmpfs
 * hold_ids (tracked independently of guest VA reuse). */
#define TRACKED_VA_CAP    4096
#define RELEASED_HOLD_CAP TRACKED_VA_CAP
#define VA_FLAG_TRACKED (1u << 0)
#define VA_FLAG_PINNED  (1u << 1)
#define VA_FLAG_SHARED  (1u << 2)
struct TrackedVa {
    uint64_t start;
    uint64_t end;
    uint64_t hold_id;
    uint32_t flags;
    uint32_t _pad;
};
static struct TrackedVa g_tracked_vas[TRACKED_VA_CAP];
static uint32_t g_tracked_va_cnt;
static uint32_t g_shared_va_cnt;
static uint32_t g_shared_va_overflow;
static uint32_t g_hold_va_overflow;
static uint64_t g_released_holds[RELEASED_HOLD_CAP];
static uint32_t g_released_hold_cnt;

static inline struct ThreadCtx *current_tctx(void) {
    uint64_t sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    return (struct ThreadCtx *)(sp & NATIVE_ALTSTACK_MASK);
}

static inline int in_guest_va(uint64_t addr, uint64_t len) {
    if (addr < NATIVE_GUEST_VA_MIN) return 0;
    if (len == 0) return addr < NATIVE_GUEST_VA_LIMIT;
    if (addr >= NATIVE_GUEST_VA_LIMIT) return 0;
    if (len > NATIVE_GUEST_VA_LIMIT - addr) return 0;
    return 1;
}

static inline uint64_t page_up(uint64_t v) {
    return (v + g_page_size - 1ULL) & g_page_mask;
}

static inline uint64_t page_down(uint64_t v) {
    return v & g_page_mask;
}

static inline int is_page_aligned(uint64_t v) {
    return (v & (g_page_size - 1ULL)) == 0;
}

/* Rounds a positive guest mapping length up to a host page multiple, returning 0 on 0 or overflow
 * at/above NATIVE_GUEST_VA_LIMIT. */
static inline uint64_t page_up_guest_len(uint64_t len) {
    if (len == 0 || len >= NATIVE_GUEST_VA_LIMIT) return 0;
    uint64_t alen = page_up(len);
    return (alen == 0 || alen >= NATIVE_GUEST_VA_LIMIT) ? 0 : alen;
}

static inline int ranges_overlap(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return a0 < b1 && b0 < a1;
}

/* Async-signal-safe, lock-free check whether `pc` is inside any active Fast-SVC island. */
static int pc_in_fast_island(uint64_t pc) {
    uint32_t hi = __atomic_load_n(&g_island_hi, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < hi; i++) {
        for (int attempt = 0; attempt < 4; attempt++) {
            uint32_t s1 = __atomic_load_n(&g_islands[i].seq, __ATOMIC_ACQUIRE);
            if (s1 & 1u) {
                __asm__ volatile("yield" ::: "memory");
                continue;
            }
            uint64_t va = __atomic_load_n(&g_islands[i].island_va, __ATOMIC_RELAXED);
            uint64_t len = __atomic_load_n(&g_islands[i].island_len, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            uint32_t s2 = __atomic_load_n(&g_islands[i].seq, __ATOMIC_RELAXED);
            if (s1 == s2) {
                if (va != 0 && pc >= va && pc < va + len) {
                    return 1;
                }
                break;
            }
        }
    }
    return 0;
}

/* Returns non-zero if [addr, addr + len) overlaps g_sigret_va or any active Fast-SVC island.
 * Caller must hold g_mem_lock. */
static int overlaps_protected_va_locked(uint64_t addr, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = addr + len;
    if (g_sigret_va != 0 && ranges_overlap(addr, end, g_sigret_va, g_sigret_va + g_page_size)) {
        return 1;
    }
    uint32_t hi = g_island_hi;
    for (uint32_t i = 0; i < hi; i++) {
        uint64_t va = g_islands[i].island_va;
        if (va != 0 && ranges_overlap(addr, end, va, va + g_islands[i].island_len)) {
            return 1;
        }
    }
    return 0;
}

static void tracked_va_append_locked(uint64_t start, uint64_t end,
                                     uint32_t flags, uint64_t hold_id) {
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (g_tracked_vas[i].flags == flags && g_tracked_vas[i].hold_id == hold_id) {
            if (g_tracked_vas[i].end == start) {
                g_tracked_vas[i].end = end;
                return;
            }
            if (g_tracked_vas[i].start == end) {
                g_tracked_vas[i].start = start;
                return;
            }
        }
    }
    if (g_tracked_va_cnt < TRACKED_VA_CAP) {
        g_tracked_vas[g_tracked_va_cnt].start = start;
        g_tracked_vas[g_tracked_va_cnt].end = end;
        g_tracked_vas[g_tracked_va_cnt].hold_id = hold_id;
        g_tracked_vas[g_tracked_va_cnt].flags = flags;
        g_tracked_vas[g_tracked_va_cnt]._pad = 0;
        g_tracked_va_cnt++;
        if ((flags & VA_FLAG_SHARED) != 0) {
            __atomic_store_n(&g_shared_va_cnt, g_shared_va_cnt + 1u, __ATOMIC_RELEASE);
        }
    } else {
        if ((flags & (VA_FLAG_SHARED | VA_FLAG_PINNED)) != 0) {
            __atomic_store_n(&g_shared_va_overflow, 1u, __ATOMIC_RELEASE);
        }
        if (hold_id != 0) {
            /* Fail-safe: if tracked VA table overflows, never release holds until process exit. */
            g_hold_va_overflow = 1u;
        }
    }
}

static void tracked_va_maybe_release_hold_locked(uint64_t hold_id) {
    if (hold_id == 0 || g_hold_va_overflow) return;
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (g_tracked_vas[i].hold_id == hold_id) {
            return;
        }
    }
    uint32_t cnt = __atomic_load_n(&g_released_hold_cnt, __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < cnt; i++) {
        if (g_released_holds[i] == hold_id) {
            return;
        }
    }
    if (cnt < RELEASED_HOLD_CAP) {
        g_released_holds[cnt] = hold_id;
        __atomic_store_n(&g_released_hold_cnt, cnt + 1u, __ATOMIC_RELEASE);
    }
}

static uint64_t pop_released_hold_locked(void) {
    uint32_t cnt = __atomic_load_n(&g_released_hold_cnt, __ATOMIC_RELAXED);
    if (cnt == 0) return 0;
    uint64_t hid = g_released_holds[cnt - 1u];
    __atomic_store_n(&g_released_hold_cnt, cnt - 1u, __ATOMIC_RELEASE);
    return hid;
}

/* Removes, trims, or splits any tracked VA entries overlapping [start, start + len).
 * Returns the bitwise OR of VA_FLAG_* across all overlapped entries, and queues any
 * hold_id whose final tracked range was removed. */
static uint32_t tracked_va_remove_range_locked(uint64_t start, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    uint32_t hit_flags = 0;
    for (uint32_t i = 0; i < g_tracked_va_cnt; ) {
        uint64_t es = g_tracked_vas[i].start;
        uint64_t ee = g_tracked_vas[i].end;
        if (ee <= start || end <= es) {
            i++;
            continue;
        }
        uint32_t ef = g_tracked_vas[i].flags;
        uint64_t eh = g_tracked_vas[i].hold_id;
        hit_flags |= ef;
        if (start <= es && end >= ee) {
            /* Fully covered: remove entry and release hold_id once no other range references it. */
            g_tracked_vas[i] = g_tracked_vas[g_tracked_va_cnt - 1];
            g_tracked_va_cnt--;
            if ((ef & VA_FLAG_SHARED) != 0 && g_shared_va_cnt > 0) {
                __atomic_store_n(&g_shared_va_cnt, g_shared_va_cnt - 1u, __ATOMIC_RELEASE);
            }
            tracked_va_maybe_release_hold_locked(eh);
            continue;
        }
        if (start <= es && end < ee) {
            /* Left trimmed */
            g_tracked_vas[i].start = end;
        } else if (start > es && end >= ee) {
            /* Right trimmed */
            g_tracked_vas[i].end = start;
        } else {
            /* Strict interior punch-out: split into [es, start) and [end, ee) */
            g_tracked_vas[i].end = start;
            tracked_va_append_locked(end, ee, ef, eh);
        }
        i++;
    }
    return hit_flags;
}

static uint32_t tracked_va_add_locked(uint64_t start, uint64_t len,
                                      uint32_t flags, uint64_t hold_id) {
    if (len == 0 || (flags == 0 && hold_id == 0)) return 0;
    uint32_t hit = tracked_va_remove_range_locked(start, len);
    tracked_va_append_locked(start, start + len, flags, hold_id);
    return hit;
}

static uint64_t tracked_va_hold_id_locked(uint64_t start, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (ranges_overlap(g_tracked_vas[i].start, g_tracked_vas[i].end, start, end) &&
            g_tracked_vas[i].hold_id != 0) {
            return g_tracked_vas[i].hold_id;
        }
    }
    return 0;
}

static int tracked_va_has_flag_locked(uint64_t start, uint64_t len, uint32_t mask) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (ranges_overlap(g_tracked_vas[i].start, g_tracked_vas[i].end, start, end) &&
            (g_tracked_vas[i].flags & mask) != 0) {
            return 1;
        }
    }
    return 0;
}

static void island_slot_write_locked(struct FastIsland *isl,
                                     uint64_t seg_start, uint64_t seg_end,
                                     uint64_t island_va, uint64_t island_len) {
    uint32_t seq = isl->seq;
    __atomic_store_n(&isl->seq, seq + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    isl->seg_start = seg_start;
    isl->seg_end = seg_end;
    isl->island_len = island_len;
    isl->island_va = island_va;
    __atomic_store_n(&isl->seq, seq + 2u, __ATOMIC_RELEASE);
}

/* ---- Guest VA allocator (< 256 GiB) ---- */
static void free_va_record_locked(uint64_t addr, uint64_t len) {
    if (len == 0 || addr < NATIVE_MMAP_FLOOR || addr + len > NATIVE_MMAP_TOP) return;
    /* Coalesce with existing entry if adjacent */
    for (uint32_t i = 0; i < g_free_va_cnt; i++) {
        if (g_free_va[i].start + g_free_va[i].len == addr) {
            g_free_va[i].len += len;
            return;
        }
        if (addr + len == g_free_va[i].start) {
            g_free_va[i].start = addr;
            g_free_va[i].len += len;
            return;
        }
    }
    if (g_free_va_cnt < FREE_VA_CAP) {
        g_free_va[g_free_va_cnt].start = addr;
        g_free_va[g_free_va_cnt].len = len;
        g_free_va_cnt++;
    }
}

static void islands_cleanup_on_munmap_locked(uint64_t start, uint64_t len) {
    if (len == 0) return;
    uint64_t end = start + len;
    uint32_t hi = g_island_hi;
    for (uint32_t i = 0; i < hi; i++) {
        uint64_t iva = g_islands[i].island_va;
        if (iva == 0) continue;
        if (start <= g_islands[i].seg_start && end >= g_islands[i].seg_end) {
            uint64_t ilen = g_islands[i].island_len;
            island_slot_write_locked(&g_islands[i], 0, 0, 0, 0);
            sc2(SYS_munmap, (long)iva, (long)ilen);
            free_va_record_locked(iva, ilen);
        }
    }
}

/* Maps [va, va + len) strictly below NATIVE_GUEST_VA_LIMIT using MAP_FIXED_NOREPLACE. */
static long map_guest_region_locked(uint64_t hint, uint64_t len, uint32_t prot,
                                    uint32_t flags, int fd, uint64_t off) {
    uint64_t aligned_len = page_up_guest_len(len);
    if (aligned_len == 0) return -ENOMEM;

    uint32_t base_flags = (flags & ~(uint32_t)(MAP_FIXED | MAP_FIXED_NOREPLACE)) | MAP_FIXED_NOREPLACE;

    /* 1. Explicit MAP_FIXED or MAP_FIXED_NOREPLACE */
    if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) {
        if (!is_page_aligned(hint)) return -EINVAL;
        if (!in_guest_va(hint, aligned_len)) return -ENOMEM;
        /* Never overwrite the sigreturn stub page or active Fast-SVC islands */
        if (overlaps_protected_va_locked(hint, aligned_len)) {
            return -ENOMEM;
        }
        return sc6(SYS_mmap, (long)hint, (long)aligned_len, (long)prot,
                   (long)flags, (long)fd, (long)off);
    }

    /* 2. Respect non-zero hint if inside safe guest window */
    if (hint != 0) {
        uint64_t h = page_down(hint);
        uint64_t hint_limit = NATIVE_STACK_TOP - NATIVE_STACK_SIZE;
        if (h >= NATIVE_GUEST_VA_MIN && h < hint_limit &&
            aligned_len <= hint_limit - h &&
            !overlaps_protected_va_locked(h, aligned_len)) {
            long r = sc6(SYS_mmap, (long)h, (long)aligned_len, (long)prot,
                         (long)base_flags, (long)fd, (long)off);
            if (r == (long)h) return r;
        }
    }

    /* 3. Try reusing a freed VA range */
    for (uint32_t i = 0; i < g_free_va_cnt; i++) {
        if (g_free_va[i].len >= aligned_len) {
            uint64_t va = g_free_va[i].start + g_free_va[i].len - aligned_len;
            long r = sc6(SYS_mmap, (long)va, (long)aligned_len, (long)prot,
                         (long)base_flags, (long)fd, (long)off);
            if (r == (long)va) {
                g_free_va[i].len -= aligned_len;
                if (g_free_va[i].len == 0) {
                    g_free_va[i] = g_free_va[g_free_va_cnt - 1];
                    g_free_va_cnt--;
                }
                return r;
            }
            if (r == -EEXIST) {
                /* Stale free entry: remove */
                g_free_va[i] = g_free_va[g_free_va_cnt - 1];
                g_free_va_cnt--;
                i--;
                continue;
            }
            return r;
        }
    }

    /* 4. Top-down bump cursor with wrap-around retry */
    uint64_t align = (aligned_len >= (2ULL << 20)) ? (2ULL << 20) : g_page_size;
    for (int wrap = 0; wrap < 2; wrap++) {
        for (int tries = 0; tries < 4096; tries++) {
            if (g_mmap_cursor < NATIVE_MMAP_FLOOR + aligned_len) break;
            uint64_t cand = (g_mmap_cursor - aligned_len) & ~(align - 1ULL);
            if (cand < NATIVE_MMAP_FLOOR) break;
            long r = sc6(SYS_mmap, (long)cand, (long)aligned_len, (long)prot,
                         (long)base_flags, (long)fd, (long)off);
            if (r == (long)cand) {
                g_mmap_cursor = cand;
                return r;
            }
            if (r == -EEXIST) {
                uint64_t step = aligned_len > (64ULL << 10) ? aligned_len : (64ULL << 10);
                if (cand <= NATIVE_MMAP_FLOOR + step) break;
                g_mmap_cursor = cand - (step - aligned_len);
                continue;
            }
            return r;
        }
        g_mmap_cursor = NATIVE_MMAP_TOP;
    }
    return -ENOMEM;
}

/* ---- Control socket helpers (SCM_RIGHTS) ---- */
static long recv_ctrl(void *buf, size_t len, int *fds_out, int max_fds, int *nfds_out) {
    struct k_iovec iov;
    iov.iov_base = buf;
    iov.iov_len = len;

    _Alignas(size_t) uint8_t cbuf[64];
    memset(cbuf, 0, sizeof(cbuf));

    struct k_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fds_out && max_fds > 0) {
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
    }

    long r;
    do {
        r = sc3(SYS_recvmsg, NATIVE_FD_CTRL, (long)&msg, 0);
    } while (r == -EINTR);
    if (nfds_out) *nfds_out = 0;
    if (r < 0) return r;

    if (fds_out && max_fds > 0) {
        size_t clen = msg.msg_controllen;
        if (clen > sizeof(cbuf)) clen = sizeof(cbuf);
        int truncated = (msg.msg_flags & MSG_CTRUNC) != 0;
        if (clen >= sizeof(struct k_cmsghdr)) {
            struct k_cmsghdr *cm = (struct k_cmsghdr *)cbuf;
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= sizeof(struct k_cmsghdr) && cm->cmsg_len <= clen) {
                size_t data_bytes = cm->cmsg_len - sizeof(struct k_cmsghdr);
                int total_fds = (int)(data_bytes / sizeof(int));
                int keep = truncated ? 0 : (total_fds > max_fds ? max_fds : total_fds);
                if (keep > 0) {
                    memcpy(fds_out, cbuf + sizeof(struct k_cmsghdr),
                           (size_t)keep * sizeof(int));
                }
                for (int i = keep; i < total_fds; i++) {
                    int fd = -1;
                    memcpy(&fd, cbuf + sizeof(struct k_cmsghdr) + (size_t)i * sizeof(int),
                           sizeof(int));
                    if (fd >= 0) sc1(SYS_close, fd);
                }
                if (nfds_out) *nfds_out = keep;
            }
        }
        if (truncated) return -EIO;
    }
    return r;
}

static long send_ctrl_with_fd(const void *buf, size_t len, int fd) {
    struct k_iovec iov;
    iov.iov_base = (void *)buf;
    iov.iov_len = len;

    _Alignas(size_t) uint8_t cbuf[32];
    memset(cbuf, 0, sizeof(cbuf));

    struct k_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fd >= 0) {
        size_t cmsg_len = sizeof(struct k_cmsghdr) + sizeof(int);
        size_t cmsg_space = (cmsg_len + sizeof(size_t) - 1u) & ~(sizeof(size_t) - 1u);
        msg.msg_control = cbuf;
        msg.msg_controllen = cmsg_space;
        struct k_cmsghdr *cm = (struct k_cmsghdr *)cbuf;
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = cmsg_len;
        memcpy(cbuf + sizeof(struct k_cmsghdr), &fd, sizeof(int));
    }
    long r;
    do {
        r = sc3(SYS_sendmsg, NATIVE_FD_CTRL, (long)&msg, (long)MSG_NOSIGNAL);
    } while (r == -EINTR);
    return r;
}

static long send_ctrl(const void *buf, size_t len) {
    return send_ctrl_with_fd(buf, len, -1);
}

static long pread_all(int fd, uint8_t *dst, uint64_t len, uint64_t off) {
    uint64_t done = 0;
    while (done < len) {
        long r = sc4(SYS_pread64, fd, (long)(dst + done), (long)(len - done), (long)(off + done));
        if (r == -EINTR) continue;
        if (r < 0) return r;
        if (r == 0) break; /* EOF: remaining bytes already zeroed */
        done += (uint64_t)r;
    }
    return (long)done;
}

/* ---- Phase 2 Safe Load-Time ARM64 ELF .text SVC #0 Rewriter ---- */
struct Elf64_Ehdr_Min {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64_Shdr_Min {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

_Static_assert(sizeof(struct Elf64_Ehdr_Min) == 64, "Elf64_Ehdr size");
_Static_assert(sizeof(struct Elf64_Shdr_Min) == 64, "Elf64_Shdr size");

struct FastSvcIslandHdr {
    uint64_t fast_svc_entry;
    uint64_t stub_base;
    uint64_t ret_pc_table;
    uint64_t count;
    uint64_t _pad[4];
};
_Static_assert(sizeof(struct FastSvcIslandHdr) == 64, "FastSvcIslandHdr size");

#define INSN_SVC0           0xd4000001u
#define MAX_PATCH_SITES     2048u

/* Skip `svc #0` when preceded by `mov x8, #imm` (0xd280xxxx) or `mov w8, #imm` (0x5280xxxx)
 * for syscalls that must trap via SIGSYS (sigreturn, clone/clone3, exit/exit_group, munmap). */
static inline int is_skip_fast_svc_prev(uint32_t insn) {
    if ((insn & 0x7fe0001fu) != 0x52800008u) return 0;
    uint32_t nr = (insn >> 5) & 0xffffu;
    return nr == SYS_exit || nr == SYS_exit_group || nr == SYS_rt_sigreturn ||
           nr == SYS_munmap || nr == SYS_clone || nr == SYS_clone3;
}

static inline int in_branch_range(uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)(target - pc);
    return (diff & 3LL) == 0 && diff >= -(1LL << 27) && diff < (1LL << 27);
}

static inline uint32_t encode_branch(int is_bl, uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)(target - pc);
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03ffffffLL);
    return (is_bl ? 0x94000000u : 0x14000000u) | imm26;
}

static long try_map_near_candidate_locked(uint64_t cand, uint64_t island_len) {
    if (g_brk_limit > g_brk_start &&
        ranges_overlap(cand, cand + island_len, g_brk_start, g_brk_limit)) {
        return -EEXIST;
    }
    if (overlaps_protected_va_locked(cand, island_len)) {
        return -EEXIST;
    }
    return sc6(SYS_mmap, (long)cand, (long)island_len, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
}

/* Allocates an anonymous RW trampoline island strictly within +/-64 MiB of [seg_start, seg_end),
 * avoiding [g_brk_start, g_brk_limit), g_sigret_va, and active islands. */
static long map_near_locked(uint64_t seg_start, uint64_t seg_end, uint64_t island_len) {
    uint64_t step = 64ULL << 10;
    uint64_t up_base = (seg_end + step - 1ULL) & ~(step - 1ULL);
    for (uint32_t i = 0; i < 1024; i++) {
        uint64_t cand = up_base + (uint64_t)i * step;
        if (!in_guest_va(cand, island_len)) break;
        if (cand + island_len - seg_start >= (126ULL << 20)) break;
        long r = try_map_near_candidate_locked(cand, island_len);
        if (r == (long)cand) return r;
    }
    uint64_t dn_base = seg_start & ~(step - 1ULL);
    for (uint32_t i = 0; i < 1024; i++) {
        uint64_t off = (uint64_t)i * step + island_len;
        if (dn_base < NATIVE_GUEST_VA_MIN + off) break;
        uint64_t cand = page_down(dn_base - off);
        if (!in_guest_va(cand, island_len)) break;
        if (seg_end - cand >= (126ULL << 20)) break;
        long r = try_map_near_candidate_locked(cand, island_len);
        if (r == (long)cand) return r;
    }
    return -ENOMEM;
}

/* Safely scans verified ELF64 SHT_PROGBITS|SHF_EXECINSTR sections within [file_off, file_off+filesz)
 * and rewrites eligible `svc #0` instructions into direct branches to a nearby Fast-SVC island.
 * Caller holds `g_mem_lock` and writable memory at [seg_vaddr, seg_vaddr + filesz), and flushes
 * icache afterward. On any parse/range mismatch, leaves code untouched (seccomp-bpf stays armed). */
static void patch_elf_exec_segment_locked(int fd, uint64_t seg_vaddr, uint64_t seg_map_start,
                                          uint64_t seg_map_end, uint64_t file_off,
                                          uint64_t filesz) {
    if (!g_fast_svc_enabled || fd < 0 || filesz < 4) return;
    if ((seg_vaddr & 3ULL) != 0) return;
    if (filesz > UINT64_MAX - file_off) return;

    struct Elf64_Ehdr_Min eh;
    if (pread_all(fd, (uint8_t *)&eh, sizeof(eh), 0) != (long)sizeof(eh)) return;
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F') return;
    if (eh.e_ident[4] != 2 /* ELFCLASS64 */ || eh.e_ident[5] != 1 /* ELFDATA2LSB */) return;
    if (eh.e_machine != 183 /* EM_AARCH64 */) return;
    if (eh.e_shoff == 0 || eh.e_shentsize != sizeof(struct Elf64_Shdr_Min) ||
        eh.e_shnum == 0 || eh.e_shnum > 256) return;

    uint32_t site_offs[MAX_PATCH_SITES];
    uint32_t site_cnt = 0;

    uint64_t seg_file_end = file_off + filesz;
    for (uint16_t i = 0; i < eh.e_shnum && site_cnt < MAX_PATCH_SITES; i++) {
        struct Elf64_Shdr_Min sh;
        uint64_t sh_pos = eh.e_shoff + (uint64_t)i * sizeof(sh);
        if (pread_all(fd, (uint8_t *)&sh, sizeof(sh), sh_pos) != (long)sizeof(sh)) return;
        /* Only scan SHT_PROGBITS (1) with SHF_EXECINSTR (4) */
        if (sh.sh_type != 1u || (sh.sh_flags & 4ULL) == 0 || sh.sh_size < 4) continue;
        if (sh.sh_size > UINT64_MAX - sh.sh_offset) continue;
        uint64_t s_lo = sh.sh_offset > file_off ? sh.sh_offset : file_off;
        uint64_t s_hi = (sh.sh_offset + sh.sh_size) < seg_file_end
                            ? (sh.sh_offset + sh.sh_size)
                            : seg_file_end;
        if (s_lo >= s_hi) continue;
        uint64_t rel_lo = (s_lo - file_off + 3ULL) & ~3ULL;
        uint64_t rel_hi = (s_hi - file_off) & ~3ULL;
        const uint32_t *words = (const uint32_t *)(uintptr_t)seg_vaddr;
        for (uint64_t off = rel_lo; off + 4 <= rel_hi && site_cnt < MAX_PATCH_SITES; off += 4) {
            if (off >= (1ULL << 32)) break;
            uint32_t w = words[off >> 2];
            if (w != INSN_SVC0) continue;
            if (off >= 4 && is_skip_fast_svc_prev(words[(off >> 2) - 1])) {
                continue;
            }
            site_offs[site_cnt++] = (uint32_t)off;
        }
    }
    if (site_cnt == 0) return;

    size_t disp_len = (size_t)(fast_svc_island_dispatch_end - fast_svc_island_dispatch_start);
    size_t stub_len = (size_t)(fast_svc_stub_template_end - fast_svc_stub_template_start);
    if (disp_len > 64 || stub_len != 32) return;

    uint64_t stubs_off = 128ULL;
    uint64_t table_off = stubs_off + (uint64_t)site_cnt * 32ULL;
    uint64_t total_len = page_up(table_off + (uint64_t)site_cnt * 8ULL);

    long isl = map_near_locked(seg_map_start, seg_map_end, total_len);
    if (isl < 0) return;

    uint64_t island_va = (uint64_t)isl;
    uint64_t dispatch_va = island_va + 64ULL;
    uint64_t stub_base = island_va + stubs_off;
    uint64_t table_va = island_va + table_off;

    /* Verify every site and stub branch fits inside +/-128 MiB before mutating any guest code */
    for (uint32_t i = 0; i < site_cnt; i++) {
        uint64_t site_va = seg_vaddr + (uint64_t)site_offs[i];
        uint64_t stub_va = stub_base + (uint64_t)i * 32ULL;
        if (!in_branch_range(site_va, stub_va) ||
            !in_branch_range(stub_va + 12ULL, dispatch_va) ||
            !in_branch_range(stub_va + 28ULL, site_va + 4ULL)) {
            sc2(SYS_munmap, (long)island_va, (long)total_len);
            return;
        }
    }

    struct FastSvcIslandHdr *hdr = (struct FastSvcIslandHdr *)(uintptr_t)island_va;
    memset(hdr, 0, sizeof(*hdr));
    hdr->fast_svc_entry = (uint64_t)(uintptr_t)&native_fast_svc_entry;
    hdr->stub_base = stub_base;
    hdr->ret_pc_table = table_va;
    hdr->count = site_cnt;

    memcpy((void *)(uintptr_t)dispatch_va, fast_svc_island_dispatch_start, disp_len);
    uint64_t *ret_table = (uint64_t *)(uintptr_t)table_va;
    uint32_t *guest_words = (uint32_t *)(uintptr_t)seg_vaddr;

    for (uint32_t i = 0; i < site_cnt; i++) {
        uint64_t site_va = seg_vaddr + (uint64_t)site_offs[i];
        uint64_t stub_va = stub_base + (uint64_t)i * 32ULL;
        memcpy((void *)(uintptr_t)stub_va, fast_svc_stub_template_start, 32);
        uint32_t *sw = (uint32_t *)(uintptr_t)stub_va;
        sw[3] = encode_branch(1 /* bl */, stub_va + 12ULL, dispatch_va);
        sw[7] = encode_branch(0 /* b  */, stub_va + 28ULL, site_va + 4ULL);
        ret_table[i] = site_va + 4ULL;
        guest_words[site_offs[i] >> 2] = encode_branch(0 /* b */, site_va, stub_va);
    }

    clear_icache(island_va, total_len);
    sc3(SYS_mprotect, (long)island_va, (long)total_len, PROT_READ | PROT_EXEC);

    for (uint32_t i = 0; i < FAST_ISLAND_CAP; i++) {
        if (g_islands[i].island_va == 0) {
            island_slot_write_locked(&g_islands[i], seg_map_start, seg_map_end,
                                     island_va, total_len);
            if (i + 1u > g_island_hi) {
                __atomic_store_n(&g_island_hi, i + 1u, __ATOMIC_RELEASE);
            }
            break;
        }
    }
}

static void patch_elf_exec_segment(int fd, uint64_t seg_vaddr, uint64_t seg_map_start,
                                   uint64_t seg_map_end, uint64_t file_off, uint64_t filesz) {
    lock_acquire(&g_mem_lock);
    patch_elf_exec_segment_locked(fd, seg_vaddr, seg_map_start, seg_map_end, file_off, filesz);
    lock_release(&g_mem_lock);
}

/* ---- ucontext FPSIMD / ESR helpers ---- */
static void *ucontext_find_ctx(struct k_ucontext *uc, uint32_t magic, size_t min_size) {
    uint8_t *p = uc->mcontext.reserved;
    size_t off = 0;
    while (off + sizeof(struct k_aarch64_ctx) <= sizeof(uc->mcontext.reserved)) {
        struct k_aarch64_ctx *h = (struct k_aarch64_ctx *)(p + off);
        if (h->magic == 0 || h->size == 0) break;
        if (h->magic == magic && h->size >= min_size) {
            return p + off;
        }
        off += h->size;
    }
    return (void *)0;
}

static void ucontext_read_fpsimd(const struct k_ucontext *uc,
                                 uint64_t *v64, uint32_t *fpcr, uint32_t *fpsr) {
    const struct k_fpsimd_ctx *fp = (const struct k_fpsimd_ctx *)ucontext_find_ctx(
        (struct k_ucontext *)uc, FPSIMD_MAGIC, sizeof(struct k_fpsimd_ctx));
    if (fp) {
        *fpsr = fp->fpsr;
        *fpcr = fp->fpcr;
        memcpy(v64, fp->vregs, 64 * sizeof(uint64_t));
        return;
    }
    *fpsr = 0;
    *fpcr = 0;
    memset(v64, 0, 64 * sizeof(uint64_t));
}

static void ucontext_write_fpsimd(struct k_ucontext *uc,
                                  const uint64_t *v64, uint32_t fpcr, uint32_t fpsr) {
    struct k_fpsimd_ctx *fp = (struct k_fpsimd_ctx *)ucontext_find_ctx(
        uc, FPSIMD_MAGIC, sizeof(struct k_fpsimd_ctx));
    if (fp) {
        fp->fpsr = fpsr;
        fp->fpcr = fpcr;
        memcpy(fp->vregs, v64, 64 * sizeof(uint64_t));
    }
}

static uint64_t ucontext_read_esr(const struct k_ucontext *uc) {
    const struct k_esr_ctx *e = (const struct k_esr_ctx *)ucontext_find_ctx(
        (struct k_ucontext *)uc, ESR_MAGIC, sizeof(struct k_esr_ctx));
    return e ? e->esr : 0;
}

static void save_regs_to_slot(struct NativeSlot *slot, const struct GuestStartRegs *r) {
    for (int i = 0; i < 31; i++) slot->x[i] = r->x[i];
    slot->sp = r->sp;
    slot->pc = r->pc;
    slot->pstate = r->pstate;
    slot->tpidr = r->tpidr;
    slot->fpcr = r->fpcr;
    slot->fpsr = r->fpsr;
    memcpy(slot->v, r->v, 64 * sizeof(uint64_t));
    slot->regs_valid = 1;
}

static void restore_regs_from_slot(struct GuestStartRegs *r, const struct NativeSlot *slot) {
    for (int i = 0; i < 31; i++) r->x[i] = slot->x[i];
    r->sp = slot->sp;
    r->pc = slot->pc;
    r->pstate = slot->pstate;
    r->tpidr = slot->tpidr;
    r->fpcr = slot->fpcr;
    r->fpsr = slot->fpsr;
    memcpy(r->v, slot->v, 64 * sizeof(uint64_t));
}

static void ucontext_to_regs(const struct k_ucontext *uc, struct GuestStartRegs *r) {
    for (int i = 0; i < 31; i++) r->x[i] = uc->mcontext.regs[i];
    r->sp = uc->mcontext.sp;
    r->pc = uc->mcontext.pc;
    r->pstate = uc->mcontext.pstate;
    uint64_t tp = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    r->tpidr = tp;
    ucontext_read_fpsimd(uc, r->v, &r->fpcr, &r->fpsr);
}

static void regs_to_ucontext(const struct GuestStartRegs *r, struct k_ucontext *uc) {
    for (int i = 0; i < 31; i++) uc->mcontext.regs[i] = r->x[i];
    uc->mcontext.sp = r->sp;
    uc->mcontext.pc = r->pc;
    uc->mcontext.pstate = r->pstate;
    ucontext_write_fpsimd(uc, r->v, r->fpcr, r->fpsr);
}

/* Restores ALL 31 GPRs (including x16 and x17), SP, PC, NZCV, TPIDR_EL0, FPCR/FPSR, and
 * NEON v0..v31 by constructing a valid AArch64 rt_sigframe on the host altstack and invoking
 * host SYS_rt_sigreturn(139). Never touches guest stack memory. */
__attribute__((noreturn, visibility("hidden")))
void jump_guest_regs(const struct GuestStartRegs *regs) {
    _Alignas(16) struct k_rt_sigframe frame;
    /* Zero everything through the fpsimd record + null terminator record. */
    size_t zero_len = offsetof(struct k_rt_sigframe, uc) +
                      offsetof(struct k_ucontext, mcontext) +
                      offsetof(struct k_sigcontext, reserved) +
                      sizeof(struct k_fpsimd_ctx) + 16;
    memset(&frame, 0, zero_len);

    struct ThreadCtx *tctx = current_tctx();
    frame.uc.uc_stack.ss_sp = (void *)((uint8_t *)tctx + THREAD_CTX_HEADER_SIZE);
    frame.uc.uc_stack.ss_flags = 0;
    frame.uc.uc_stack.ss_size = (size_t)(NATIVE_ALTSTACK_SIZE - THREAD_CTX_HEADER_SIZE);

    for (int i = 0; i < 31; i++) {
        frame.uc.mcontext.regs[i] = regs->x[i];
    }
    frame.uc.mcontext.sp = regs->sp;
    frame.uc.mcontext.pc = regs->pc;
    frame.uc.mcontext.pstate = regs->pstate & 0xf0000000ULL;

    struct k_fpsimd_ctx *fp = (struct k_fpsimd_ctx *)frame.uc.mcontext.reserved;
    fp->head.magic = FPSIMD_MAGIC;
    fp->head.size = sizeof(struct k_fpsimd_ctx);
    fp->fpsr = regs->fpsr;
    fp->fpcr = regs->fpcr;
    memcpy(fp->vregs, regs->v, 64 * sizeof(uint64_t));

    host_sigreturn_frame(&frame, regs->tpidr);
}

/* ---- Allocate 256 KiB aligned per-thread sigaltstack ---- */
static struct ThreadCtx *alloc_altstack_for_slot(uint32_t slot_idx) {
    if (slot_idx >= NATIVE_MAX_SLOTS) return (struct ThreadCtx *)0;
    struct ThreadCtx *existing = __atomic_load_n(&g_altstacks[slot_idx], __ATOMIC_ACQUIRE);
    if (existing) {
        /* If a previous thread used this slot, wait until it has exited kernel-side */
        while (__atomic_load_n(&existing->alive_tid, __ATOMIC_ACQUIRE) != 0) {
            __asm__ volatile("yield" ::: "memory");
        }
        return existing;
    }
    long raw = sc6(SYS_mmap, 0, (long)(2ULL * NATIVE_ALTSTACK_SIZE),
                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw < 0) return (struct ThreadCtx *)0;
    uint64_t u = (uint64_t)raw;
    uint64_t aligned = (u + NATIVE_ALTSTACK_SIZE - 1ULL) & NATIVE_ALTSTACK_MASK;
    if (aligned > u) {
        sc2(SYS_munmap, (long)u, (long)(aligned - u));
    }
    uint64_t end = u + 2ULL * NATIVE_ALTSTACK_SIZE;
    if (end > aligned + NATIVE_ALTSTACK_SIZE) {
        sc2(SYS_munmap, (long)(aligned + NATIVE_ALTSTACK_SIZE),
            (long)(end - (aligned + NATIVE_ALTSTACK_SIZE)));
    }
    struct ThreadCtx *ctx = (struct ThreadCtx *)aligned;
    memset(ctx, 0, sizeof(*ctx));
    ctx->slot_idx = slot_idx;
    __atomic_store_n(&g_altstacks[slot_idx], ctx, __ATOMIC_RELEASE);
    return ctx;
}

static void register_altstack(struct ThreadCtx *ctx) {
    struct k_stack_t ss;
    ss.ss_sp = (void *)((uint8_t *)ctx + THREAD_CTX_HEADER_SIZE);
    ss.ss_flags = 0;
    ss._pad = 0;
    ss.ss_size = (size_t)(NATIVE_ALTSTACK_SIZE - THREAD_CTX_HEADER_SIZE);
    sc2(SYS_sigaltstack, (long)&ss, 0);
}

static void register_thread_tid(struct ThreadCtx *ctx, int32_t htid) {
    __atomic_store_n(&ctx->alive_tid, htid, __ATOMIC_RELEASE);
    __atomic_store_n(&g_tid_hint[(uint32_t)htid & 255u], ctx, __ATOMIC_RELEASE);
    /* Tell host kernel to zero ctx->alive_tid when this host thread exits */
    sc1(SYS_set_tid_address, (long)&ctx->alive_tid);
}

/* ---- Child host thread entry (for CLONE_VM: pthread_create and vfork) ---- */
static void clone_child_entry(void *arg) {
    struct ThreadCtx *ctx = (struct ThreadCtx *)arg;
    register_altstack(ctx);

    int32_t htid = (int32_t)sc1(SYS_gettid, 0);
    register_thread_tid(ctx, htid);

    struct NativeSlot *slot = &g_shm->slots[ctx->slot_idx];
    __atomic_store_n(&slot->host_tid, htid, __ATOMIC_RELEASE);

    /* Copy start_regs into ctx->fast_frame.regs (below ctx + 4096, outside sigaltstack)
     * BEFORE unblocking signals and waking parent, so an async SIGUSR2 on sigaltstack
     * cannot overwrite our register snapshot before jump_guest_regs reads it. */
    ctx->fast_frame.regs = ctx->start_regs;

    /* Parent spawned this thread from inside sigsys_handler (where SIGSYS may be masked).
     * Unblock all host signals before entering guest code so SECCOMP_RET_TRAP delivers SIGSYS. */
    uint64_t unblock_all = ~0ULL;
    sc4(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock_all, 0, 8);

    __atomic_store_n(&ctx->ready_flag, 1, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)&ctx->ready_flag, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);

    jump_guest_regs(&ctx->fast_frame.regs);
}

/* ---- Adaptive CNTVCT_EL0 time-bounded short-spin-then-futex RPC round-trip ---- */
static void rpc_exchange(struct NativeSlot *slot, uint64_t spin_ticks) {
    __atomic_store_n(&slot->state, SLOT_REQ_READY, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&slot->host_wait, __ATOMIC_SEQ_CST) != 0) {
        sc6(SYS_futex, (long)&slot->state, FUTEX_WAKE, 1, 0, 0, 0);
    }

    for (;;) {
        if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
            return;
        }
        uint64_t deadline = read_cntvct() + spin_ticks;
        for (;;) {
            for (int i = 0; i < 16; i++) {
                if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
                    return;
                }
                __asm__ volatile("yield" ::: "memory");
            }
            if ((int64_t)(read_cntvct() - deadline) >= 0) {
                break;
            }
        }
        __atomic_store_n(&slot->guest_wait, 1, __ATOMIC_SEQ_CST);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (__atomic_load_n(&slot->state, __ATOMIC_SEQ_CST) == SLOT_RESP_READY) {
            __atomic_store_n(&slot->guest_wait, 0, __ATOMIC_RELAXED);
            return;
        }
        sc6(SYS_futex, (long)&slot->state, FUTEX_WAIT, SLOT_REQ_READY, 0, 0, 0);
        __atomic_store_n(&slot->guest_wait, 0, __ATOMIC_RELAXED);
        spin_ticks = g_spin_short_ticks;
    }
}

static int guest_timespec_is_zero(struct ThreadCtx *tctx, uint64_t ts_va) {
    if (ts_va == 0 || !in_guest_va(ts_va, 16)) return 0;
    uint64_t ts[2];
    return safe_copy_from_guest(tctx, ts, (const void *)(uintptr_t)ts_va, sizeof(ts)) == 0 &&
           ts[0] == 0 && ts[1] == 0;
}

static uint64_t spin_ticks_for_rpc(struct ThreadCtx *tctx, uint32_t op, uint64_t nr,
                                   uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    if (op == RPC_VFORK_WAIT) {
        return g_spin_short_ticks;
    }
    if (op != RPC_SYSCALL) {
        return g_spin_active_ticks;
    }
    switch (nr) {
    case SYS_epoll_pwait:
        return ((int32_t)a3 == 0) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_epoll_pwait2:
        return guest_timespec_is_zero(tctx, a3) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_ppoll:
        return guest_timespec_is_zero(tctx, a2) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_pselect6:
        return guest_timespec_is_zero(tctx, a4) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_wait4:
        return (a2 & WNOHANG) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_waitid:
        return (a3 & WNOHANG) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_fcntl:
        return (a1 == F_SETLKW || a1 == F_OFD_SETLKW) ? g_spin_short_ticks : g_spin_active_ticks;
    case SYS_flock:
    case SYS_rt_sigsuspend:
    case SYS_rt_sigtimedwait:
    case SYS_accept:
    case SYS_accept4:
    case SYS_io_getevents:
    case SYS_io_pgetevents:
    case SYS_mq_timedreceive:
    case SYS_msgrcv:
    case SYS_semop:
    case SYS_semtimedop:
    case SYS_io_uring_enter:
        return g_spin_short_ticks;
    default:
        return g_spin_active_ticks;
    }
}

/* Signals the host that one runtime control-socket message has been dequeued so a concurrent
 * thread waiting to send another SCM_RIGHTS message can proceed without FD interleaving. */
static void signal_ctrl_rx(void) {
    __atomic_fetch_add(&g_shm->hdr.ctrl_rx_seq, 1u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&g_shm->hdr.ctrl_rx_wait, __ATOMIC_SEQ_CST) != 0) {
        sc6(SYS_futex, (long)&g_shm->hdr.ctrl_rx_seq, FUTEX_WAKE, 1, 0, 0, 0);
    }
}

/* Publishes deferred piggyback VA metadata and advances the helper-global commit counter while
 * holding `g_mem_lock` so any thread observing a subsequent unmap/remap sees `last_map_seq`
 * via `g_mem_lock` release-acquire transitivity. */
static inline uint64_t publish_deferred_map_locked(struct NativeSlot *slot, uint64_t map_seq,
                                                   long map_res, uint64_t mlen) {
    uint64_t commit_seq = ++g_map_commit_seq;
    if (map_seq != 0) {
        slot->last_map_va = (uint64_t)map_res;
        slot->last_map_len = (map_res >= 0) ? mlen : 0ULL;
        slot->last_map_commit_seq = commit_seq;
        __atomic_store_n(&slot->last_map_seq, map_seq, __ATOMIC_RELEASE);
    }
    return commit_seq;
}

/* Encodes an optional 32-bit tracked-unmap sequence number into a 64-bit slot aux field
 * (bit 32 = valid; 0 = absent). Incremented strictly under `g_mem_lock` so `ACT_FORK_PROC`
 * captures the exact pre-fork vs post-fork boundary for concurrent unmaps. */
#define UNMAP_SEQ_VALID_BIT (1ULL << 32)

static inline uint64_t alloc_unmap_seq_locked(void) {
    uint32_t seq = __atomic_add_fetch(&g_shm->hdr.unmap_tx_seq, 1u, __ATOMIC_SEQ_CST);
    return UNMAP_SEQ_VALID_BIT | (uint64_t)seq;
}

static inline uint64_t maybe_alloc_map_fd_unmap_seq_locked(uint32_t aux_u32, uint64_t map_seq,
                                                           long map_res,
                                                           uint32_t overwritten_tracked) {
    if ((aux_u32 & MAP_FD_FLAG_ACK_VA) == 0 &&
        (overwritten_tracked & VA_FLAG_TRACKED) != 0 &&
        (map_res < 0 || map_seq == 0)) {
        return alloc_unmap_seq_locked();
    }
    return 0ULL;
}

/* Records direct file/memfd mapping cleanup & tracked VA metadata. Caller holds g_mem_lock. */
static void finish_direct_fd_map_locked(long map_res, uint64_t mlen, uint64_t flags,
                                        uint32_t tflags, uint64_t hold_id,
                                        uint32_t *overwritten_tracked_out) {
    if (map_res < 0) return;
    if ((flags & MAP_FIXED) != 0) {
        islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
        *overwritten_tracked_out = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
    }
    if (tflags != 0 || hold_id != 0) {
        *overwritten_tracked_out |=
            tracked_va_add_locked((uint64_t)map_res, mlen, tflags, hold_id);
    }
}

/* Maps private PROT_EXEC file/memfd contents into anonymous RW guest memory below 256 GiB,
 * copies bytes via pread_all, optionally patches Fast-SVC sites, flushes icache, applies final
 * prot, and records tracked VA flags. Caller holds g_mem_lock. */
static long map_fd_anon_exec_locked(int recv_fd, uint64_t addr, uint64_t mlen,
                                    uint64_t copy_len, uint64_t copy_off, uint32_t prot,
                                    uint64_t flags, uint32_t tflags, int patch_fast_svc,
                                    uint32_t *overwritten_tracked_out) {
    uint32_t aflags = ((uint32_t)flags & (MAP_FIXED | MAP_FIXED_NOREPLACE | MAP_LOCKED)) |
                      MAP_PRIVATE | MAP_ANONYMOUS;
    long map_res = map_guest_region_locked(addr, mlen, PROT_READ | PROT_WRITE, aflags, -1, 0);
    if (map_res < 0) {
        return map_res;
    }
    if ((flags & MAP_FIXED) != 0) {
        islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
        *overwritten_tracked_out = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
    }
    long pr = pread_all(recv_fd, (uint8_t *)map_res, copy_len, copy_off);
    if (pr < 0) {
        sc2(SYS_munmap, map_res, (long)mlen);
        free_va_record_locked((uint64_t)map_res, mlen);
        return pr;
    }
    if (patch_fast_svc) {
        patch_elf_exec_segment_locked(recv_fd, (uint64_t)map_res, (uint64_t)map_res,
                                      (uint64_t)map_res + mlen, copy_off, (uint64_t)pr);
    }
    clear_icache((uint64_t)map_res, mlen);
    long mp = 0;
    if (prot != (PROT_READ | PROT_WRITE)) {
        mp = sc3(SYS_mprotect, map_res, (long)mlen, (long)prot);
    }
    if (mp < 0) {
        sc2(SYS_munmap, map_res, (long)mlen);
        free_va_record_locked((uint64_t)map_res, mlen);
        return mp;
    }
    if (tflags != 0) {
        *overwritten_tracked_out |= tracked_va_add_locked((uint64_t)map_res, mlen, tflags, 0);
    }
    return map_res;
}

/* Executes ACT_MAP_FD: receives 1 FD over ctrl_sock, maps it into guest VA (< 256 GiB),
 * optionally uses a sealed exec memfd or runs Fast-SVC patching on private PROT_EXEC file maps,
 * publishes deferred piggyback metadata under g_mem_lock, and closes the FD. */
static long handle_act_map_fd(struct NativeSlot *slot, uint32_t aux_u32, uint64_t addr,
                              uint64_t len, uint64_t offset, uint64_t flags, uint64_t map_seq,
                              uint64_t hold_id, uint64_t *mlen_out, uint64_t *commit_seq_out,
                              uint32_t *overwritten_tracked_out, uint64_t *unmap_seq_tag_out) {
    uint8_t dummy = 0;
    int recv_fd = -1;
    int nfds = 0;
    lock_acquire(&g_ctrl_lock);
    long rr = recv_ctrl(&dummy, 1, &recv_fd, 1, &nfds);
    lock_release(&g_ctrl_lock);
    signal_ctrl_rx();

    long map_res = -EIO;
    uint64_t mlen = page_up_guest_len(len);
    *mlen_out = mlen;
    *commit_seq_out = 0ULL;
    *overwritten_tracked_out = 0;
    *unmap_seq_tag_out = 0ULL;
    if (rr < 0 || nfds != 1 || recv_fd < 0) {
        lock_acquire(&g_mem_lock);
        *commit_seq_out = publish_deferred_map_locked(slot, map_seq, map_res, 0);
        lock_release(&g_mem_lock);
        return map_res;
    }
    if (mlen == 0) {
        sc1(SYS_close, recv_fd);
        lock_acquire(&g_mem_lock);
        *commit_seq_out = publish_deferred_map_locked(slot, map_seq, -ENOMEM, 0);
        lock_release(&g_mem_lock);
        return -ENOMEM;
    }

    uint32_t prot = aux_u32 & 7u;
    int is_exec_memfd = (aux_u32 & MAP_FD_FLAG_EXEC_MEMFD) != 0;
    uint32_t tflags = 0;
    if ((aux_u32 & MAP_FD_FLAG_PINNED) != 0) {
        tflags |= VA_FLAG_TRACKED | VA_FLAG_PINNED;
    }
    if ((aux_u32 & MAP_FD_FLAG_ACK_VA) != 0 || map_seq != 0 || hold_id != 0) {
        tflags |= VA_FLAG_TRACKED;
    }
    if ((flags & MAP_SHARED) != 0) {
        tflags |= VA_FLAG_SHARED;
    }

    lock_acquire(&g_mem_lock);
    if (is_exec_memfd && (prot & PROT_EXEC) != 0 && (flags & MAP_PRIVATE) != 0) {
        /* Fast zero-copy path: sealed memfd already holds segment bytes at offset 0.
         * Attempt direct PROT_EXEC mmap; if Android SELinux denies it, fall back cleanly
         * to anonymous pread_all from the memfd and latch g_memfd_exec_blocked. */
        int tried_direct = 0;
        if (!__atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED)) {
            tried_direct = 1;
            map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, 0);
        }
        int selinux_denied =
            tried_direct &&
            (map_res == -EACCES || (map_res == -EPERM && (flags & MAP_LOCKED) == 0));
        if (!tried_direct || selinux_denied) {
            if (selinux_denied) {
                __atomic_store_n(&g_shm->hdr.memfd_exec_blocked, 1u, __ATOMIC_RELEASE);
                if (__atomic_exchange_n(&g_memfd_exec_blocked, 1u, __ATOMIC_RELAXED) == 0) {
                    debug_err("appine_native_guest: memfd PROT_EXEC denied by SELinux, using anon fallback\n");
                }
            }
            map_res = map_fd_anon_exec_locked(recv_fd, addr, mlen, mlen, 0, prot, flags, tflags,
                                              0, overwritten_tracked_out);
        } else {
            finish_direct_fd_map_locked(map_res, mlen, flags, tflags, 0, overwritten_tracked_out);
        }
    } else if ((prot & PROT_EXEC) != 0 && (flags & MAP_PRIVATE) != 0) {
        /* Android 17 SELinux forbids PROT_EXEC mmap on app_data_file:
         * map anonymous RW below 256 GiB, pread file contents, patch SVC #0, then mprotect! */
        int patch_fast_svc = (aux_u32 & MAP_FD_FLAG_NO_REWRITE) == 0;
        map_res = map_fd_anon_exec_locked(recv_fd, addr, mlen, len, offset, prot, flags, tflags,
                                          patch_fast_svc, overwritten_tracked_out);
    } else {
        map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, offset);
        finish_direct_fd_map_locked(map_res, mlen, flags, tflags, hold_id,
                                    overwritten_tracked_out);
    }
    *commit_seq_out = publish_deferred_map_locked(slot, map_seq, map_res, mlen);
    *unmap_seq_tag_out = maybe_alloc_map_fd_unmap_seq_locked(aux_u32, map_seq, map_res,
                                                             *overwritten_tracked_out);
    lock_release(&g_mem_lock);
    sc1(SYS_close, recv_fd);
    return map_res;
}

/* Executes ACT_CLONE_THREAD: allocates altstack, spawns host thread, waits for child ready_flag,
 * and aborts child slot on failure. Returns child host tid (> 0) on success or negative errno. */
static long handle_act_clone_thread(const struct GuestStartRegs *regs,
                                    uint32_t cslot, uint64_t child_sp, uint64_t child_tls,
                                    uint64_t clone_flags, int32_t child_vtid) {
    struct ThreadCtx *cctx = alloc_altstack_for_slot(cslot);
    long clone_err = 0;
    if (!cctx) {
        clone_err = -ENOMEM;
    } else {
        cctx->slot_idx = cslot;
        cctx->ready_flag = 0;
        cctx->guest_tid = child_vtid;
        cctx->pending_kick = 0;
        cctx->fault_recover_pc = 0;

        cctx->start_regs = *regs;
        cctx->start_regs.x[0] = 0;
        cctx->start_regs.sp = (child_sp != 0) ? child_sp : regs->sp;
        if (clone_flags & CLONE_SETTLS) {
            cctx->start_regs.tpidr = child_tls;
        }

        /* Monotonic flag: permanently disable single-thread shortcuts once any thread clones. */
        __atomic_store_n(&g_ever_multithreaded, 1u, __ATOMIC_RELEASE);
        void *tramp_top = (void *)((uint8_t *)cctx + NATIVE_ALTSTACK_SIZE);
        uint64_t hflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        long tid_rc = host_clone_thread(hflags, tramp_top, clone_child_entry, cctx);
        if (tid_rc >= 0) {
            /* Wait briefly for child host thread to finish reading start_regs and set host_tid */
            while (__atomic_load_n(&cctx->ready_flag, __ATOMIC_ACQUIRE) == 0) {
                sc6(SYS_futex, (long)&cctx->ready_flag, FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                    0, 0, 0, 0);
            }
            return tid_rc;
        }
        clone_err = tid_rc;
    }
    /* Wake any Rust child thread waiting on cslot so it exits immediately on clone failure. */
    if (cslot < NATIVE_MAX_SLOTS) {
        struct NativeSlot *child_slot = &g_shm->slots[cslot];
        __atomic_store_n(&child_slot->host_tid, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&child_slot->state, SLOT_REQ_READY, __ATOMIC_SEQ_CST);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        sc6(SYS_futex, (long)&child_slot->state, FUTEX_WAKE, 1, 0, 0, 0);
    }
    return clone_err;
}

/* Moves shm_fd -> NATIVE_FD_SHM (3) and ctrl_fd -> NATIVE_FD_CTRL (4) without clobbering on
 * collision, then closes all inherited fds >= 5. */
static void install_helper_fds(int shm_fd, int ctrl_fd, int fail_code) {
    int tmp_ctrl = ctrl_fd;
    if (tmp_ctrl == NATIVE_FD_SHM) {
        int spare = (shm_fd == 10) ? 11 : 10;
        tmp_ctrl = (int)sc3(SYS_dup3, ctrl_fd, spare, 0);
        if (tmp_ctrl < 0) host_exit_group(fail_code);
        sc1(SYS_close, ctrl_fd);
    }
    if (shm_fd != NATIVE_FD_SHM) {
        if (sc3(SYS_dup3, shm_fd, NATIVE_FD_SHM, 0) < 0) {
            host_exit_group(fail_code);
        }
        sc1(SYS_close, shm_fd);
    }
    if (tmp_ctrl != NATIVE_FD_CTRL) {
        if (sc3(SYS_dup3, tmp_ctrl, NATIVE_FD_CTRL, 0) < 0) {
            host_exit_group(fail_code);
        }
        sc1(SYS_close, tmp_ctrl);
    }
    close_fds_from(5u);
}

static inline void clear_slot_inline_io(struct NativeSlot *slot) {
    slot->inline_flags = 0;
    slot->inline_path_len = 0;
    slot->inline_in_cnt = 0;
    slot->inline_out_cap_cnt = 0;
    slot->inline_out_cnt = 0;
}

/* Reinitializes a freshly forked child helper: swaps fds 3/4 to child SHM/ctrl, unmaps parent SHM
 * and foreign thread altstacks, resets single-thread state, and returns child slot 0. */
static struct NativeSlot *fork_child_reinit(struct ThreadCtx *tctx,
                                            int child_shm_fd, int child_ctrl_fd) {
    g_mem_lock = 0;
    g_ctrl_lock = 0;
    /* Do NOT die if parent helper exits on execve; NativeProc::drop reaps us cleanly. */
    sc6(SYS_prctl, PR_SET_PDEATHSIG, 0, 0, 0, 0, 0);

    /* Unmap parent's shm, switch fds 3 and 4 to child's shm and ctrl */
    struct NativeShm *old_shm = g_shm;
    sc2(SYS_munmap, (long)old_shm, (long)page_up(sizeof(struct NativeShm)));

    install_helper_fds(child_shm_fd, child_ctrl_fd, 125);

    long m = sc6(SYS_mmap, 0, (long)page_up(sizeof(struct NativeShm)),
                 PROT_READ | PROT_WRITE, MAP_SHARED, NATIVE_FD_SHM, 0);
    if (m < 0) host_exit_group(125);
    g_shm = (struct NativeShm *)m;

    /* Unmap and clear stale altstacks from other parent threads */
    for (uint32_t i = 0; i < NATIVE_MAX_SLOTS; i++) {
        if (g_altstacks[i] && g_altstacks[i] != tctx) {
            sc2(SYS_munmap, (long)g_altstacks[i], (long)NATIVE_ALTSTACK_SIZE);
            g_altstacks[i] = (struct ThreadCtx *)0;
        }
    }
    if (tctx->slot_idx != 0) {
        g_altstacks[tctx->slot_idx] = (struct ThreadCtx *)0;
    }
    tctx->slot_idx = 0;
    tctx->pending_kick = 0;
    tctx->fault_recover_pc = 0;
    g_altstacks[0] = tctx;
    memset(g_tid_hint, 0, sizeof(g_tid_hint));
    __atomic_store_n(&g_ever_multithreaded, 0u, __ATOMIC_RELEASE);

    int32_t cpid = (int32_t)sc1(SYS_getpid, 0);
    int32_t ctid = (int32_t)sc1(SYS_gettid, 0);
    register_thread_tid(tctx, ctid);

    struct NativeSlot *slot = &g_shm->slots[0];
    slot->host_tid = ctid;
    slot->op = RPC_FORK_DONE;
    slot->aux0 = (uint64_t)(uint32_t)cpid;
    slot->aux1 = (uint64_t)(uint32_t)ctid;
    clear_slot_inline_io(slot);
    return slot;
}

/* Copies a short NUL-terminated path (`path_va`) into `slot->inline_path` for path-stat and
 * `openat` syscalls so the host avoids `process_vm_readv` and serves BKL-free cache hits inline. */
static void maybe_fill_inline_path(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                   uint64_t nr, uint64_t path_va) {
    if (nr != SYS_faccessat && nr != SYS_openat && nr != SYS_readlinkat &&
        nr != SYS_newfstatat && nr != SYS_statx && nr != SYS_faccessat2) {
        return;
    }
    if (path_va < NATIVE_GUEST_VA_MIN || path_va >= NATIVE_GUEST_VA_LIMIT) {
        return;
    }
    uint64_t rem = NATIVE_GUEST_VA_LIMIT - path_va;
    size_t avail = (rem < NATIVE_INLINE_PATH_MAX) ? (size_t)rem
                                                  : (size_t)NATIVE_INLINE_PATH_MAX;
    long plen = safe_copy_cstr_from_guest(tctx, slot->inline_path, path_va, avail);
    if (plen >= 0 && plen < (long)NATIVE_INLINE_PATH_MAX) {
        slot->inline_path_len = (uint16_t)plen;
        slot->inline_flags |= INLINE_FLAG_PATH_VALID;
    }
}

/* Copies a small guest input buffer into slot->inline_in under tctx->fault_recover_pc.
 * On fault or overflow, leaves inline_in_cnt unchanged so core/kernel runs the normal path. */
static int push_inline_in(struct ThreadCtx *tctx, struct NativeSlot *slot,
                          size_t *in_used, uint64_t va, size_t len) {
    uint8_t idx = slot->inline_in_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 ||
        len > NATIVE_INLINE_IN_MAX - *in_used) {
        return -1;
    }
    if (!in_guest_va(va, len)) return -1;
    size_t off = *in_used;
    if (safe_copy_from_guest(tctx, slot->inline_in + off,
                             (const void *)(uintptr_t)va, len) != 0) {
        return -1;
    }
    slot->inline_in_slices[idx].va = va;
    slot->inline_in_slices[idx].off = (uint16_t)off;
    slot->inline_in_slices[idx].len = (uint16_t)len;
    slot->inline_in_slices[idx]._pad = 0;
    slot->inline_in_cnt = (uint8_t)(idx + 1u);
    *in_used = off + len;
    return (int)off;
}

/* Probes writability of [va, va + len) under tctx->fault_recover_pc and registers an output
 * capability slice so core/kernel can stage output inline instead of calling process_vm_writev.
 * Never probes MAP_SHARED ranges (avoids dirtying shared file pages or external SIGBUS). When
 * multi-threaded, holds g_mem_lock across the shared-VMA check and probe to prevent concurrent
 * mmap(MAP_SHARED) from racing into the probe window. */
static void push_inline_out_cap(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                uint64_t va, size_t len, int single_threaded) {
    uint8_t idx = slot->inline_out_cap_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 || len > NATIVE_INLINE_OUT_MAX) {
        return;
    }
    if (!in_guest_va(va, len)) return;
    long probe_rc = -1;
    if (single_threaded) {
        if (g_shared_va_overflow != 0) return;
        if (g_shared_va_cnt != 0 &&
            tracked_va_has_flag_locked(va, len, VA_FLAG_SHARED)) {
            return;
        }
        probe_rc = safe_probe_writable(tctx, (void *)(uintptr_t)va, len, g_page_mask);
    } else {
        lock_acquire(&g_mem_lock);
        if (!g_shared_va_overflow &&
            (g_shared_va_cnt == 0 ||
             !tracked_va_has_flag_locked(va, len, VA_FLAG_SHARED))) {
            /* fault_handler never acquires g_mem_lock on fault_recover_pc recovery. */
            probe_rc = safe_probe_writable(tctx, (void *)(uintptr_t)va, len, g_page_mask);
        }
        lock_release(&g_mem_lock);
    }
    if (probe_rc == 0) {
        slot->inline_out_caps[idx].va = va;
        slot->inline_out_caps[idx].off = 0;
        slot->inline_out_caps[idx].len = (uint16_t)len;
        slot->inline_out_caps[idx]._pad = 0;
        slot->inline_out_cap_cnt = (uint8_t)(idx + 1u);
    }
}

static void stage_inline_sendmsg(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                 size_t *in_used, uint64_t fd, uint64_t msg_va) {
    if ((int32_t)fd < 0) return;
    int hdr_off = push_inline_in(tctx, slot, in_used, msg_va, sizeof(struct k_msghdr));
    if (hdr_off < 0) return;

    struct k_msghdr mh;
    memcpy(&mh, slot->inline_in + hdr_off, sizeof(mh));
    if (mh.msg_iovlen >= 1 && mh.msg_iovlen <= 2 && mh.msg_iov != 0) {
        int iv_off = push_inline_in(tctx, slot, in_used,
                                    (uint64_t)(uintptr_t)mh.msg_iov,
                                    mh.msg_iovlen * sizeof(struct k_iovec));
        if (iv_off >= 0) {
            for (size_t k = 0; k < mh.msg_iovlen; k++) {
                struct k_iovec iv;
                memcpy(&iv, slot->inline_in + iv_off + k * sizeof(iv), sizeof(iv));
                push_inline_in(tctx, slot, in_used,
                               (uint64_t)(uintptr_t)iv.iov_base, iv.iov_len);
            }
        }
    }
    if (mh.msg_control != 0 && mh.msg_controllen <= 256) {
        push_inline_in(tctx, slot, in_used,
                       (uint64_t)(uintptr_t)mh.msg_control, mh.msg_controllen);
    }
}

static void stage_inline_recvmsg(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                 size_t *in_used, uint64_t fd, uint64_t msg_va,
                                 int single_threaded) {
    if ((int32_t)fd < 0) return;
    int hdr_off = push_inline_in(tctx, slot, in_used, msg_va, sizeof(struct k_msghdr));
    if (hdr_off < 0) return;

    struct k_msghdr mh;
    memcpy(&mh, slot->inline_in + hdr_off, sizeof(mh));
    if (single_threaded) {
        push_inline_out_cap(tctx, slot, msg_va, sizeof(struct k_msghdr), single_threaded);
        if (mh.msg_name != 0 && mh.msg_namelen > 0 && mh.msg_namelen <= 128) {
            push_inline_out_cap(tctx, slot, (uint64_t)(uintptr_t)mh.msg_name,
                                mh.msg_namelen, single_threaded);
        }
    }
    if (mh.msg_iovlen >= 1 && mh.msg_iovlen <= 2 && mh.msg_iov != 0) {
        int iv_off = push_inline_in(tctx, slot, in_used,
                                    (uint64_t)(uintptr_t)mh.msg_iov,
                                    mh.msg_iovlen * sizeof(struct k_iovec));
        if (iv_off >= 0 && single_threaded) {
            for (size_t k = 0; k < mh.msg_iovlen; k++) {
                struct k_iovec iv;
                memcpy(&iv, slot->inline_in + iv_off + k * sizeof(iv), sizeof(iv));
                push_inline_out_cap(tctx, slot,
                                    (uint64_t)(uintptr_t)iv.iov_base, iv.iov_len,
                                    single_threaded);
            }
        }
    }
}

static void stage_inline_ioctl(struct ThreadCtx *tctx, struct NativeSlot *slot,
                               size_t *in_used, uint64_t fd, uint64_t cmd, uint64_t arg,
                               int single_threaded) {
    if ((int32_t)fd < 0) return;
    uint32_t dir = (uint32_t)((cmd >> 30) & 3u);
    size_t sz = (size_t)((cmd >> 16) & 0x3fffu);
    uint32_t tn = (uint32_t)(cmd & 0xffffu);
    int req_off = -1;
    if ((dir & 1u) != 0) {
        req_off = push_inline_in(tctx, slot, in_used, arg, sz);
        if (req_off >= 0) {
            if (tn == IOCTL_VIRTGPU_EXECBUFFER && sz >= 28) {
                uint32_t clen = 0, handles = 0;
                uint64_t cptr = 0, hptr = 0;
                memcpy(&clen, slot->inline_in + req_off + 4, 4);
                memcpy(&cptr, slot->inline_in + req_off + 8, 8);
                memcpy(&hptr, slot->inline_in + req_off + 16, 8);
                memcpy(&handles, slot->inline_in + req_off + 24, 4);
                push_inline_in(tctx, slot, in_used, cptr, clen);
                if (handles <= 64) {
                    push_inline_in(tctx, slot, in_used, hptr, (size_t)handles * 4u);
                }
            } else if (tn == IOCTL_VIRTGPU_RESOURCE_CREATE && sz >= 40) {
                uint32_t clen = 0;
                uint64_t cptr = 0;
                memcpy(&clen, slot->inline_in + req_off + 28, 4);
                memcpy(&cptr, slot->inline_in + req_off + 32, 8);
                push_inline_in(tctx, slot, in_used, cptr, clen);
            }
        }
    }
    /* Skip optimistic output staging for ioctls that install FDs or publish GEM handles so
     * core/kernel writes synchronously before committing resources. In multi-threaded mode,
     * only stage output for verified stateless query ioctls so stateful ioctls (e.g. ALSA
     * PCM rewind/forward/hw_params) cannot commit state before a concurrent mprotect EFAULT. */
    int publishes_resource = (tn == IOCTL_VIRTGPU_EXECBUFFER ||
                              tn == IOCTL_VIRTGPU_RESOURCE_CREATE ||
                              tn == IOCTL_DRM_PRIME_HANDLE_TO_FD ||
                              tn == IOCTL_DRM_PRIME_FD_TO_HANDLE ||
                              tn == IOCTL_DMABUF_EXPORT_SYNC_FILE ||
                              tn == IOCTL_NS_MNT_GET_NEXT ||
                              tn == IOCTL_NS_MNT_GET_PREV);
    int stateless_ioctl = (cmd == IOCTL_SYNC_IOC_FILE_INFO_CMD ||
                           (dir == 3u &&
                            (tn == IOCTL_DRM_VERSION ||
                             tn == IOCTL_DRM_GET_CAP ||
                             tn == IOCTL_VIRTGPU_MAP ||
                             tn == IOCTL_VIRTGPU_GETPARAM ||
                             tn == IOCTL_VIRTGPU_RESOURCE_INFO ||
                             tn == IOCTL_VIRTGPU_GET_CAPS)));
    if ((dir & 2u) != 0 && !publishes_resource && (single_threaded || stateless_ioctl)) {
        push_inline_out_cap(tctx, slot, arg, sz, single_threaded);
        if (cmd == IOCTL_SYNC_IOC_FILE_INFO_CMD && req_off >= 0 && sz >= ABI_SYNC_FILE_INFO_SIZE) {
            uint32_t nfences = 0;
            uint64_t fptr = 0;
            memcpy(&nfences, slot->inline_in + req_off + 40, 4);
            memcpy(&fptr, slot->inline_in + req_off + 48, 8);
            if (nfences > 0 && fptr != 0) {
                push_inline_out_cap(tctx, slot, fptr, ABI_SYNC_FENCE_INFO_SIZE, single_threaded);
            }
        }
    }
}

static void stage_inline_io_for_syscall(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                        uint64_t nr, uint64_t a0, uint64_t a1,
                                        uint64_t a2, uint64_t a3, uint64_t a4) {
    size_t in_used = 0;
    /* In multi-threaded processes, another thread may mprotect/munmap an output buffer between
     * safe_probe_writable and apply_inline_out_slices. Only register inline output capabilities
     * for rollback/consume/state-mutating syscalls when single-threaded (where no concurrent VA
     * mutation is possible and MAP_SHARED is excluded). Inline input staging and verified
     * stateless output syscalls stay active in both single-threaded and multi-threaded processes. */
    int single_threaded = (__atomic_load_n(&g_ever_multithreaded, __ATOMIC_ACQUIRE) == 0);
    switch (nr) {
    case SYS_read:
    case SYS_pread64:
    case SYS_getdents64:
    case SYS_recvfrom:
        if (single_threaded && (int32_t)a0 >= 0) {
            push_inline_out_cap(tctx, slot, a1, (size_t)a2, single_threaded);
        }
        break;
    case SYS_write:
    case SYS_pwrite64:
    case SYS_sendto:
        if ((int32_t)a0 >= 0) {
            push_inline_in(tctx, slot, &in_used, a1, (size_t)a2);
        }
        break;
    /* Only pre-probe output caps for fast-path stat/readlink syscalls when single-threaded so
     * multi-threaded BKL-free hits (`try_fast_native_rpc`, which replies inline via
     * `write_inline_resume` without consulting `out_caps`) never contend on `g_mem_lock`. */
    case SYS_fstat:
        if (single_threaded && (int32_t)a0 >= 0) {
            push_inline_out_cap(tctx, slot, a1, ABI_STAT_SIZE, single_threaded);
        }
        break;
    case SYS_newfstatat:
        if (single_threaded) {
            push_inline_out_cap(tctx, slot, a2, ABI_STAT_SIZE, single_threaded);
        }
        break;
    case SYS_statx:
        if (single_threaded) {
            push_inline_out_cap(tctx, slot, a4, ABI_STATX_SIZE, single_threaded);
        }
        break;
    case SYS_readlinkat:
        if (single_threaded && (int64_t)a3 > 0) {
            push_inline_out_cap(tctx, slot, a2, (size_t)a3, single_threaded);
        }
        break;
    case SYS_getcwd:
        push_inline_out_cap(tctx, slot, a0, (size_t)a1, single_threaded);
        break;
    case SYS_statfs:
        push_inline_out_cap(tctx, slot, a1, ABI_STATFS_SIZE, single_threaded);
        break;
    case SYS_fstatfs:
        if ((int32_t)a0 >= 0) {
            push_inline_out_cap(tctx, slot, a1, ABI_STATFS_SIZE, single_threaded);
        }
        break;
    case SYS_ppoll:
        if (a1 > 0 && a1 <= NATIVE_INLINE_IN_MAX / ABI_POLLFD_SIZE) {
            size_t bytes = (size_t)a1 * ABI_POLLFD_SIZE;
            push_inline_in(tctx, slot, &in_used, a0, bytes);
            push_inline_out_cap(tctx, slot, a0, bytes, single_threaded);
        }
        break;
    case SYS_sendmsg:
        stage_inline_sendmsg(tctx, slot, &in_used, a0, a1);
        break;
    case SYS_recvmsg:
        stage_inline_recvmsg(tctx, slot, &in_used, a0, a1, single_threaded);
        break;
    case SYS_ioctl:
        stage_inline_ioctl(tctx, slot, &in_used, a0, a1, a2, single_threaded);
        break;
    default:
        break;
    }
}

static int apply_inline_out_slices(struct ThreadCtx *tctx, const struct NativeSlot *slot) {
    uint8_t ocnt = slot->inline_out_cnt;
    if (ocnt > NATIVE_INLINE_MAX_SLICES) return -EFAULT;
    for (uint8_t i = 0; i < ocnt; i++) {
        uint64_t ova = slot->inline_out_slices[i].va;
        uint16_t ooff = slot->inline_out_slices[i].off;
        uint16_t olen = slot->inline_out_slices[i].len;
        if (olen == 0) continue;
        if ((uint32_t)ooff + (uint32_t)olen > NATIVE_INLINE_OUT_MAX ||
            !in_guest_va(ova, olen) ||
            safe_copy_to_guest(tctx, (void *)(uintptr_t)ova,
                               slot->inline_out + ooff, olen) != 0) {
            return -EFAULT;
        }
    }
    return 0;
}

/* ---- Execute host action returned by core/kernel (shared by SIGSYS and Fast-SVC) ----
 * Returns 0 for normal return to next instruction (`regs->x[0]` updated),
 * or 1 if full register context was redirected (signal delivery, sigreturn, vfork parent). */
static int handle_rpc_loop_regs(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                uint32_t op, uint64_t nr,
                                uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5,
                                uint64_t kick_restart, uint64_t unmap_seq_tag) {
    struct NativeSlot *slot = &g_shm->slots[tctx->slot_idx];
    int force_jump = 0;

    slot->op = op;
    slot->nr = nr;
    slot->args[0] = a0;
    slot->args[1] = a1;
    slot->args[2] = a2;
    slot->args[3] = a3;
    slot->args[4] = a4;
    slot->args[5] = a5;
    slot->aux0 = kick_restart;
    slot->aux1 = unmap_seq_tag;
    clear_slot_inline_io(slot);
    if (op == RPC_SYSCALL) {
        maybe_fill_inline_path(tctx, slot, nr, a1);
        stage_inline_io_for_syscall(tctx, slot, nr, a0, a1, a2, a3, a4);
    }
    save_regs_to_slot(slot, regs);

    for (;;) {
        rpc_exchange(slot, spin_ticks_for_rpc(tctx, op, nr, a1, a2, a3, a4));
        uint32_t action = slot->action;
        uint64_t ret = slot->ret;
        uint32_t aux_u32 = slot->aux_u32;
        uint64_t aux0 = slot->aux0;
        uint64_t aux1 = slot->aux1;
        uint64_t aux2 = slot->aux2;
        uint64_t aux3 = slot->aux3;

        if (action == ACT_RESUME) {
            if (op == RPC_FORK_DONE && ret == 0) {
                /* Fork child: refresh guest_tid from shared header */
                tctx->guest_tid = (int32_t)__atomic_load_n(&g_shm->hdr.ids[0], __ATOMIC_ACQUIRE);
            }
            if ((slot->inline_flags & INLINE_FLAG_OUT_VALID) != 0) {
                if (apply_inline_out_slices(tctx, slot) != 0) {
                    ret = (uint64_t)(-EFAULT);
                }
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            if (op == RPC_SYSCALL || op == RPC_FORK_DONE || op == RPC_VFORK_WAIT ||
                op == RPC_MAP_DONE) {
                regs->x[0] = ret;
            }
            return force_jump;
        }

        if (action == ACT_DELIVER_SIG || action == ACT_SIGRETURN) {
            restore_regs_from_slot(regs, slot);
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            return 1;
        }

        if (action == ACT_EXIT_THREAD) {
            /* Wake pthread_join waiter directly on host futex if clear_child_tid is set.
             * Protect the guest store with fault recovery so an invalid/RO pointer never crashes. */
            if (aux0 != 0 && in_guest_va(aux0, 4) && (aux0 & 3ULL) == 0) {
                if (safe_store_u32_guest(tctx, (uint32_t *)(uintptr_t)aux0, 0u) == 0) {
                    sc6(SYS_futex, (long)aux0, FUTEX_WAKE, 1, 0, 0, 0);
                }
            }
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            sc1(SYS_exit, 0);
            for (;;) {}
        }

        if (action == ACT_EXIT_GROUP) {
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            host_exit_group(0);
        }

        if (action == ACT_MAP_FD) {
            /* aux0=addr, aux1=len, aux2=off, aux3=flags, aux4=map_seq,
             * aux_u32=prot|MAP_FD_FLAG_*, ret=hold_id */
            uint64_t map_seq = slot->aux4;
            uint64_t mlen = 0;
            uint64_t commit_seq = 0;
            uint32_t overwritten_tracked = 0;
            uint64_t unmap_seq_tag = 0ULL;
            long map_res = handle_act_map_fd(slot, aux_u32, aux0, aux1, aux2, aux3, map_seq, ret,
                                             &mlen, &commit_seq, &overwritten_tracked,
                                             &unmap_seq_tag);
            if ((aux_u32 & MAP_FD_FLAG_ACK_VA) != 0) {
                op = RPC_MAP_DONE;
                slot->op = RPC_MAP_DONE;
                slot->aux0 = (uint64_t)map_res;
                slot->aux1 = mlen;
                slot->aux2 = commit_seq;
                slot->aux3 = (overwritten_tracked & VA_FLAG_TRACKED) ? 1ULL : 0ULL;
                clear_slot_inline_io(slot);
                continue;
            }
            if ((overwritten_tracked & VA_FLAG_TRACKED) != 0 &&
                (map_res < 0 || map_seq == 0)) {
                uint64_t unmap_va = (map_res >= 0) ? (uint64_t)map_res : aux0;
                int j = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                             unmap_va, mlen, commit_seq, 0, 0, 0, 0,
                                             unmap_seq_tag);
                if (!j) regs->x[0] = (uint64_t)map_res;
                return j || force_jump;
            }
            if ((overwritten_tracked & VA_FLAG_PINNED) != 0 && map_res >= 0 && map_seq != 0) {
                /* A concurrent thread installed a pinned GPU/ALSA mapping at this VA after our
                 * BKL staging check: trigger an immediate deferred drain (no-op unmap(0, 0)) so
                 * the overwritten Arc<dyn Mapping> drops immediately while keeping the new label. */
                int j = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                             0, 0, 0, 0, 0, 0, 0, 0ULL);
                if (!j) regs->x[0] = (uint64_t)map_res;
                return j || force_jump;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)map_res;
            return force_jump;
        }

        if (action == ACT_MAP_ANON) {
            uint64_t mlen = page_up_guest_len(aux1);
            uint32_t hit = 0;
            uint64_t unmap_commit_seq = 0ULL;
            uint64_t unmap_seq_tag = 0ULL;
            lock_acquire(&g_mem_lock);
            long map_res = map_guest_region_locked(aux0, aux1, aux_u32 & 7u,
                                                   (uint32_t)aux3 | MAP_ANONYMOUS, -1, 0);
            if (map_res >= 0 && mlen > 0) {
                if ((aux3 & MAP_FIXED) != 0) {
                    islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
                    hit = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
                    if ((hit & VA_FLAG_TRACKED) != 0) {
                        unmap_commit_seq = ++g_map_commit_seq;
                        unmap_seq_tag = alloc_unmap_seq_locked();
                    }
                }
                if ((aux3 & MAP_SHARED) != 0) {
                    tracked_va_add_locked((uint64_t)map_res, mlen, VA_FLAG_SHARED, 0);
                }
            }
            lock_release(&g_mem_lock);
            if (map_res >= 0 && (hit & VA_FLAG_TRACKED) != 0) {
                uint64_t saved = (uint64_t)map_res;
                int j = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                             saved, mlen, unmap_commit_seq, 0, 0, 0, 0,
                                             unmap_seq_tag);
                if (!j) regs->x[0] = saved;
                return j || force_jump;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)map_res;
            return force_jump;
        }

        if (action == ACT_CLONE_THREAD) {
            /* aux_u32 = child_slot_idx, aux0 = child_sp (0=inherit), aux1 = child_tls,
             * aux2 = guest_clone_flags, aux3 = is_vfork, ret = child_vtid */
            long clone_rc = handle_act_clone_thread(regs, aux_u32, aux0, aux1, aux2, (int32_t)ret);
            if (aux3 != 0) {
                /* CLONE_VFORK: child may overwrite parent's guest stack below sp, so resume parent
                 * via jump_guest_regs from host-stack `regs` instead of reading guest stub frame! */
                force_jump = 1;
                op = RPC_VFORK_WAIT;
                slot->op = RPC_VFORK_WAIT;
                slot->aux0 = (uint64_t)clone_rc;
                clear_slot_inline_io(slot);
                continue;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (clone_rc >= 0) ? ret : (uint64_t)clone_rc;
            return force_jump;
        }

        if (action == ACT_FORK_PROC) {
            /* Receive [child_shm_fd, child_ctrl_fd] over ctrl_sock */
            uint8_t dummy = 0;
            int rfds[2] = { -1, -1 };
            int nfds = 0;
            lock_acquire(&g_ctrl_lock);
            long rr = recv_ctrl(&dummy, 1, rfds, 2, &nfds);
            lock_release(&g_ctrl_lock);
            signal_ctrl_rx();

            if (rr < 0 || nfds != 2 || rfds[0] < 0 || rfds[1] < 0) {
                if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
                if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
                op = RPC_FORK_DONE;
                slot->op = RPC_FORK_DONE;
                slot->aux0 = (uint64_t)(-EAGAIN);
                clear_slot_inline_io(slot);
                continue;
            }
            int child_shm_fd = rfds[0];
            int child_ctrl_fd = rfds[1];

            /* Acquire locks around fork() so child inherits unlocked state cleanly */
            lock_acquire(&g_mem_lock);
            lock_acquire(&g_ctrl_lock);
            uint32_t fork_unmap_seq =
                __atomic_load_n(&g_shm->hdr.unmap_tx_seq, __ATOMIC_ACQUIRE);
            long fpid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (fpid == 0) {
                slot = fork_child_reinit(tctx, child_shm_fd, child_ctrl_fd);
                op = RPC_FORK_DONE;
                continue;
            }
            /* ---- Parent process ---- */
            lock_release(&g_ctrl_lock);
            lock_release(&g_mem_lock);
            sc1(SYS_close, child_shm_fd);
            sc1(SYS_close, child_ctrl_fd);

            op = RPC_FORK_DONE;
            slot->op = RPC_FORK_DONE;
            slot->aux0 = (uint64_t)fpid;
            slot->aux1 = (uint64_t)fork_unmap_seq;
            clear_slot_inline_io(slot);
            continue;
        }

        /* Unknown action: resume safely */
        __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
        return force_jump;
    }
}

struct KernelUnmapList {
    uint64_t addr[2];
    uint64_t len[2];
    uint64_t commit_seq[2];
    uint64_t seq_tag[2];
    uint32_t cnt;
    uint32_t has_mremap;
    uint64_t mremap_old_addr;
    uint64_t mremap_old_len;
    uint64_t mremap_new_len;
    uint64_t mremap_flags;
    uint64_t mremap_new_addr;
    uint64_t mremap_seq;
    uint64_t mremap_seq_tag;
};

static inline void unmap_list_set_mremap_locked(struct KernelUnmapList *unmaps,
                                                uint64_t old_addr, uint64_t old_len,
                                                uint64_t new_len, uint64_t flags,
                                                uint64_t new_addr) {
    if (unmaps) {
        unmaps->has_mremap = 1u;
        unmaps->mremap_old_addr = old_addr;
        unmaps->mremap_old_len = old_len;
        unmaps->mremap_new_len = new_len;
        unmaps->mremap_flags = flags;
        unmaps->mremap_new_addr = new_addr;
        unmaps->mremap_seq = ++g_map_commit_seq;
        unmaps->mremap_seq_tag = alloc_unmap_seq_locked();
    }
}

static inline void unmap_list_push_locked(struct KernelUnmapList *unmaps,
                                          uint64_t addr, uint64_t len) {
    if (unmaps && unmaps->cnt < 2) {
        unmaps->addr[unmaps->cnt] = addr;
        unmaps->len[unmaps->cnt] = len;
        unmaps->commit_seq[unmaps->cnt] = ++g_map_commit_seq;
        unmaps->seq_tag[unmaps->cnt] = alloc_unmap_seq_locked();
        unmaps->cnt++;
    }
}

static uint32_t release_guest_range_locked(uint64_t addr, uint64_t len, int record_free,
                                           struct KernelUnmapList *unmaps) {
    islands_cleanup_on_munmap_locked(addr, len);
    if (record_free) {
        free_va_record_locked(addr, len);
    }
    uint32_t hit = tracked_va_remove_range_locked(addr, len);
    if ((hit & VA_FLAG_TRACKED) != 0) {
        unmap_list_push_locked(unmaps, addr, len);
    }
    return hit;
}

/* ---- Helper-local mprotect with Android 17 SELinux PROT_EXEC fallback ---- */
static long handle_mprotect(struct ThreadCtx *tctx, uint64_t addr, uint64_t len, uint64_t prot) {
    if (!is_page_aligned(addr)) return -EINVAL;
    if (len == 0) return 0;
    uint64_t alen = page_up_guest_len(len);
    if (alen == 0 || !in_guest_va(addr, alen)) return -ENOMEM;

    lock_acquire(&g_mem_lock);
    if (overlaps_protected_va_locked(addr, alen)) {
        lock_release(&g_mem_lock);
        return -ENOMEM;
    }
    lock_release(&g_mem_lock);

    uint32_t p = (uint32_t)(prot & 7ULL);
    long r = sc3(SYS_mprotect, (long)addr, (long)alen, (long)p);
    if (r == -EACCES && (p & PROT_EXEC) != 0) {
        /* Copy-to-anonymous fallback when SELinux denies PROT_EXEC on a private app_data_file
         * mapping. NEVER replace MAP_SHARED or pinned mappings, and protect the guest read
         * with fault recovery so PROT_NONE / unmapped / truncated pages fail cleanly. */
        lock_acquire(&g_mem_lock);
        if (g_shared_va_overflow ||
            tracked_va_has_flag_locked(addr, alen, VA_FLAG_SHARED | VA_FLAG_PINNED)) {
            lock_release(&g_mem_lock);
            return r;
        }
        long tmp = sc6(SYS_mmap, 0, (long)alen, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tmp < 0) {
            lock_release(&g_mem_lock);
            return r;
        }
        long cp = safe_copy_from_guest(tctx, (void *)tmp,
                                       (const void *)(uintptr_t)addr, (size_t)alen);
        if (cp < 0) {
            sc2(SYS_munmap, tmp, (long)alen);
            lock_release(&g_mem_lock);
            return r;
        }
        long rm = sc6(SYS_mmap, (long)addr, (long)alen, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (rm == (long)addr) {
            memcpy((void *)(uintptr_t)addr, (const void *)tmp, (size_t)alen);
            clear_icache(addr, alen);
            r = sc3(SYS_mprotect, (long)addr, (long)alen, (long)p);
        }
        sc2(SYS_munmap, tmp, (long)alen);
        lock_release(&g_mem_lock);
    }
    return r;
}

/* ---- Helper-local brk ---- */
static long handle_brk(uint64_t req) {
    lock_acquire(&g_mem_lock);
    if (req == 0 || req < g_brk_start || req >= g_brk_limit) {
        long cur = (long)g_brk_cur;
        lock_release(&g_mem_lock);
        return cur;
    }
    uint64_t old_end = page_up(g_brk_cur);
    uint64_t new_end = page_up(req);
    if (new_end > old_end) {
        long r = sc6(SYS_mmap, (long)old_end, (long)(new_end - old_end),
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (r == (long)old_end) {
            g_brk_cur = req;
        }
    } else if (new_end < old_end) {
        sc2(SYS_munmap, (long)new_end, (long)(old_end - new_end));
        g_brk_cur = req;
    } else {
        g_brk_cur = req;
    }
    long cur = (long)g_brk_cur;
    lock_release(&g_mem_lock);
    return cur;
}

/* ---- Helper-local mremap ---- */
static long handle_mremap(uint64_t old_addr, uint64_t old_size, uint64_t new_size,
                          uint64_t flags, uint64_t new_addr, struct KernelUnmapList *unmaps) {
    if (!is_page_aligned(old_addr)) return -EINVAL;
    if (old_size >= NATIVE_GUEST_VA_LIMIT) return -EFAULT;
    uint64_t old_len = page_up(old_size);
    if (!in_guest_va(old_addr, old_len)) return -EFAULT;
    if (new_size == 0) return -EINVAL;
    uint64_t new_len = page_up_guest_len(new_size);
    if (new_len == 0) return -ENOMEM;

    /* mremap(old_addr, 0, new_size, MREMAP_MAYMOVE|MREMAP_FIXED) duplicates a MAP_SHARED VMA
     * at old_addr; probe at least one host page so protected/shared/pinned checks still apply. */
    uint64_t check_len = (old_len == 0) ? g_page_size : old_len;
    lock_acquire(&g_mem_lock);
    if (overlaps_protected_va_locked(old_addr, check_len)) {
        lock_release(&g_mem_lock);
        return -EINVAL;
    }
    int old_shared = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_SHARED);
    int old_pinned = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_PINNED);
    int old_tracked = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_TRACKED);
    uint64_t old_hold_id = tracked_va_hold_id_locked(old_addr, check_len);
    uint32_t keep_flags = (old_shared ? VA_FLAG_SHARED : 0u) |
                          (old_tracked ? VA_FLAG_TRACKED : 0u) |
                          (old_pinned ? VA_FLAG_PINNED : 0u);

    if (flags & MREMAP_FIXED) {
        if (!is_page_aligned(new_addr)) {
            lock_release(&g_mem_lock);
            return -EINVAL;
        }
        if (!in_guest_va(new_addr, new_len) || overlaps_protected_va_locked(new_addr, new_len)) {
            lock_release(&g_mem_lock);
            return -ENOMEM;
        }
        if (old_pinned && new_addr != old_addr) {
            lock_release(&g_mem_lock);
            return -EINVAL;
        }
        long r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
                     (long)flags, (long)new_addr, 0);
        if (r >= 0) {
            /* Clear destination and install new_addr with old_hold_id BEFORE releasing old_addr
             * so old_hold_id is never transiently absent from g_tracked_vas. */
            release_guest_range_locked(new_addr, new_len, 0,
                                       old_tracked ? (struct KernelUnmapList *)0 : unmaps);
            if (keep_flags != 0 || old_hold_id != 0) {
                tracked_va_add_locked(new_addr, new_len, keep_flags, old_hold_id);
            }
            if ((flags & MREMAP_DONTUNMAP) == 0 && old_len > 0) {
                release_guest_range_locked(old_addr, old_len, 1,
                                           old_tracked ? (struct KernelUnmapList *)0 : unmaps);
            }
            if (old_tracked) {
                unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len, flags, (uint64_t)r);
            }
        }
        lock_release(&g_mem_lock);
        return r;
    }

    /* Try in-place ONLY after verifying [old_addr, old_addr + new_len) stays strictly
     * inside guest VA and avoids protected regions. */
    long r = -ENOMEM;
    if ((flags & MREMAP_DONTUNMAP) == 0 && old_len > 0 &&
        in_guest_va(old_addr, new_len) &&
        !overlaps_protected_va_locked(old_addr, new_len)) {
        r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
                (long)(flags & ~(uint64_t)MREMAP_MAYMOVE), 0, 0);
        if (r >= 0) {
            if (in_guest_va((uint64_t)r, new_len)) {
                if (new_len < old_len) {
                    release_guest_range_locked(old_addr + new_len, old_len - new_len, 1, unmaps);
                } else if (new_len > old_len) {
                    if (keep_flags != 0 || old_hold_id != 0) {
                        tracked_va_add_locked(old_addr + old_len, new_len - old_len,
                                              keep_flags, old_hold_id);
                    }
                    if (old_tracked) {
                        unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len,
                                                     0, old_addr);
                    }
                }
                lock_release(&g_mem_lock);
                return r;
            }
            /* Defensive: never return an out-of-window address */
            r = -ENOMEM;
        }
    }
    if ((flags & MREMAP_MAYMOVE) == 0) {
        lock_release(&g_mem_lock);
        return r;
    }
    if (old_pinned) {
        lock_release(&g_mem_lock);
        return -EINVAL;
    }

    /* Reserve a destination VA strictly below 256 GiB, then MREMAP_FIXED into it */
    long dst = map_guest_region_locked(0, new_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst < 0) {
        lock_release(&g_mem_lock);
        return dst;
    }
    r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
            (long)(flags | MREMAP_FIXED), dst, 0);
    if (r < 0) {
        sc2(SYS_munmap, dst, (long)new_len);
        free_va_record_locked((uint64_t)dst, new_len);
    } else {
        /* Install dst with old_hold_id BEFORE releasing old_addr so old_hold_id stays pinned. */
        if (keep_flags != 0 || old_hold_id != 0) {
            tracked_va_add_locked((uint64_t)dst, new_len, keep_flags, old_hold_id);
        }
        if ((flags & MREMAP_DONTUNMAP) == 0 && old_len > 0) {
            release_guest_range_locked(old_addr, old_len, 1,
                                       old_tracked ? (struct KernelUnmapList *)0 : unmaps);
        }
        if (old_tracked) {
            unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len,
                                         flags | MREMAP_FIXED, (uint64_t)dst);
        }
    }
    lock_release(&g_mem_lock);
    return r;
}

/* ---- Unified helper-local fast syscall dispatcher (zero cross-process RPC) ----
 * Returns:
 *   0 = not handled locally (caller must send RPC_SYSCALL)
 *   1 = handled locally, *ret_out holds guest x0 (and unmaps may hold ranges to notify kernel)
 *   2 = handled locally, returned -EINTR -> caller must run RPC_KICK (*kick_restart_out set) */
static int try_local_syscall(struct ThreadCtx *tctx, uint64_t nr,
                             uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5,
                             uint64_t *ret_out, uint64_t *kick_restart_out,
                             struct KernelUnmapList *unmaps) {
    *kick_restart_out = 0;
    unmaps->cnt = 0;
    unmaps->has_mremap = 0;

    /* Immutable ID cache (also serves SIGSYS-trapped sites and multi-threaded gettid!) */
    if (nr >= SYS_getpid && nr <= SYS_gettid &&
        __atomic_load_n(&g_shm->hdr.id_valid, __ATOMIC_ACQUIRE) != 0) {
        if (nr == SYS_gettid) {
            if (tctx->guest_tid > 0) {
                *ret_out = (uint64_t)(uint32_t)tctx->guest_tid;
                return 1;
            }
        } else {
            *ret_out = (uint64_t)g_shm->hdr.ids[nr - SYS_getpid];
            return 1;
        }
    }

    if (nr == SYS_futex) {
        if (!in_guest_va(a0, 4)) {
            *ret_out = (uint64_t)(-EFAULT);
            return 1;
        }
        uint32_t cmd = (uint32_t)a1 & (uint32_t)FUTEX_CMD_MASK;
        if (cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE || cmd == FUTEX_WAKE_OP ||
            cmd == FUTEX_WAIT_REQUEUE_PI || cmd == FUTEX_CMP_REQUEUE_PI) {
            if (!in_guest_va(a4, 4)) {
                *ret_out = (uint64_t)(-EFAULT);
                return 1;
            }
        }
        if (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_LOCK_PI ||
            cmd == FUTEX_LOCK_PI2 || cmd == FUTEX_WAIT_REQUEUE_PI) {
            if (a3 != 0 && !in_guest_va(a3, 16)) {
                *ret_out = (uint64_t)(-EFAULT);
                return 1;
            }
        }
        long r = sc6(SYS_futex, (long)a0, (long)a1, (long)a2, (long)a3, (long)a4, (long)a5);
        *ret_out = (uint64_t)r;
        if (r == -EINTR) {
            /* Unbounded FUTEX_WAIT / FUTEX_WAIT_BITSET is ERESTARTSYS-eligible per Linux ABI */
            if (a3 == 0 && (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET)) {
                *kick_restart_out = 1;
            }
            return 2;
        }
        return 1;
    }

    if (nr == SYS_mmap && (a3 & MAP_ANONYMOUS) != 0) {
        if (a1 == 0) {
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        uint64_t alen = page_up_guest_len(a1);
        if (alen == 0) {
            *ret_out = (uint64_t)(-ENOMEM);
            return 1;
        }
        lock_acquire(&g_mem_lock);
        long r = map_guest_region_locked(a0, a1, (uint32_t)(a2 & 7ULL), (uint32_t)a3, -1, 0);
        if (r >= 0) {
            if ((a3 & MAP_FIXED) != 0) {
                release_guest_range_locked((uint64_t)r, alen, 0, unmaps);
            }
            if ((a3 & MAP_SHARED) != 0) {
                tracked_va_add_locked((uint64_t)r, alen, VA_FLAG_SHARED, 0);
            }
        }
        lock_release(&g_mem_lock);
        *ret_out = (uint64_t)r;
        return 1;
    }

    if (nr == SYS_munmap) {
        uint64_t alen = page_up_guest_len(a1);
        if (!is_page_aligned(a0) || alen == 0 || !in_guest_va(a0, alen)) {
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        lock_acquire(&g_mem_lock);
        if (overlaps_protected_va_locked(a0, alen)) {
            lock_release(&g_mem_lock);
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        long r = sc2(SYS_munmap, (long)a0, (long)alen);
        if (r == 0) {
            release_guest_range_locked(a0, alen, 1, unmaps);
        }
        lock_release(&g_mem_lock);
        *ret_out = (uint64_t)r;
        return 1;
    }

    if (nr == SYS_mprotect) {
        *ret_out = (uint64_t)handle_mprotect(tctx, a0, a1, a2);
        return 1;
    }

    if (nr == SYS_brk) {
        *ret_out = (uint64_t)handle_brk(a0);
        return 1;
    }

    if (nr == SYS_mremap) {
        *ret_out = (uint64_t)handle_mremap(a0, a1, a2, a3, a4, unmaps);
        return 1;
    }

    if (nr == SYS_madvise) {
        /* MADV_REMOVE only mutates writable MAP_SHARED file mappings, which already hold
         * OvlWritableMapHold in core/kernel for their entire lifetime (bypassing OverlayStatCache
         * and invalidating on unmap), so executing madvise locally preserves host hole-punching. */
        if (!is_page_aligned(a0)) {
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        if (a1 == 0) {
            *ret_out = 0;
            return 1;
        }
        uint64_t alen = page_up_guest_len(a1);
        if (alen == 0 || !in_guest_va(a0, alen)) {
            *ret_out = (uint64_t)(-ENOMEM);
            return 1;
        }
        lock_acquire(&g_mem_lock);
        if (overlaps_protected_va_locked(a0, alen)) {
            lock_release(&g_mem_lock);
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        lock_release(&g_mem_lock);
        *ret_out = (uint64_t)sc3(SYS_madvise, (long)a0, (long)alen, (long)a2);
        return 1;
    }

    if (nr == SYS_clock_gettime || nr == SYS_clock_getres) {
        if (a1 != 0 && !in_guest_va(a1, 16)) {
            *ret_out = (uint64_t)(-EFAULT);
            return 1;
        }
        *ret_out = (uint64_t)sc2((long)nr, (long)a0, (long)a1);
        return 1;
    }

    if (nr == SYS_gettimeofday) {
        if ((a0 != 0 && !in_guest_va(a0, 16)) || (a1 != 0 && !in_guest_va(a1, 8))) {
            *ret_out = (uint64_t)(-EFAULT);
            return 1;
        }
        *ret_out = (uint64_t)sc2(SYS_gettimeofday, (long)a0, (long)a1);
        return 1;
    }

    if (nr == SYS_sched_yield) {
        *ret_out = (uint64_t)sc1(SYS_sched_yield, 0);
        return 1;
    }

    if (nr == SYS_nanosleep) {
        if (!in_guest_va(a0, 16) || (a1 != 0 && !in_guest_va(a1, 16))) {
            *ret_out = (uint64_t)(-EFAULT);
            return 1;
        }
        long r = sc2(SYS_nanosleep, (long)a0, (long)a1);
        *ret_out = (uint64_t)r;
        if (r == -EINTR) return 2;
        return 1;
    }

    if (nr == SYS_clock_nanosleep) {
        if (!in_guest_va(a2, 16) || (a3 != 0 && !in_guest_va(a3, 16))) {
            *ret_out = (uint64_t)(-EFAULT);
            return 1;
        }
        long r = sc4(SYS_clock_nanosleep, (long)a0, (long)a1, (long)a2, (long)a3);
        *ret_out = (uint64_t)r;
        if (r == -EINTR) return 2;
        return 1;
    }

    if (nr == SYS_rseq) {
        *ret_out = (uint64_t)(-ENOSYS);
        return 1;
    }

    if (nr == SYS_prctl && (a0 == PR_SME_GET_VL || a0 == PR_SVE_GET_VL)) {
        *ret_out = (uint64_t)sc6(SYS_prctl, (long)a0, (long)a1, (long)a2,
                                 (long)a3, (long)a4, 0);
        return 1;
    }

    return 0;
}

/* Side-effect-only RPC releasing completed OvlWritableMapHold ids in core/kernel without
 * entering syscall::dispatch, touching guest regs->x[0], triggering ptrace, or delivering signals. */
static void drain_released_holds(struct ThreadCtx *tctx) {
    if (__atomic_load_n(&g_released_hold_cnt, __ATOMIC_ACQUIRE) == 0) {
        return;
    }
    struct NativeSlot *slot = &g_shm->slots[tctx->slot_idx];
    for (;;) {
        lock_acquire(&g_mem_lock);
        uint64_t hid = pop_released_hold_locked();
        uint64_t seq_tag = (hid != 0) ? alloc_unmap_seq_locked() : 0ULL;
        lock_release(&g_mem_lock);
        if (hid == 0) {
            break;
        }
        slot->op = RPC_RELEASE_HOLD;
        slot->nr = 0;
        clear_slot_inline_io(slot);
        slot->regs_valid = 0;
        slot->aux0 = hid;
        slot->aux1 = seq_tag;
        rpc_exchange(slot, g_spin_short_ticks);
        uint32_t action = slot->action;
        __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
        if (action == ACT_EXIT_THREAD) {
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            sc1(SYS_exit, 0);
            for (;;) {}
        }
        if (action == ACT_EXIT_GROUP) {
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            host_exit_group(0);
        }
    }
}

/* Shared post-dispatch path for Fast-SVC and SIGSYS: notifies kernel of any locally unmapped
 * tracked ranges, falls through to RPC_KICK / RPC_SYSCALL as needed, drains released holds,
 * and drains pending_kick. */
static int finish_syscall_dispatch(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                   uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                   uint64_t a3, uint64_t a4, uint64_t a5,
                                   int local, uint64_t local_ret, uint64_t kick_restart,
                                   const struct KernelUnmapList *unmaps) {
    int jumped = 0;
    if (local == 1) {
        regs->x[0] = local_ret;
        if (unmaps->has_mremap) {
            jumped = handle_rpc_loop_regs(tctx, regs, RPC_SYSCALL, SYS_mremap,
                                          unmaps->mremap_old_addr, unmaps->mremap_old_len,
                                          unmaps->mremap_new_len, unmaps->mremap_flags,
                                          unmaps->mremap_new_addr, unmaps->mremap_seq,
                                          0, unmaps->mremap_seq_tag);
            if (!jumped) {
                regs->x[0] = local_ret;
            }
        }
        for (uint32_t i = 0; i < unmaps->cnt && !jumped; i++) {
            jumped = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                          unmaps->addr[i], unmaps->len[i],
                                          unmaps->commit_seq[i], 0, 0, 0, 0,
                                          unmaps->seq_tag[i]);
            if (!jumped) {
                regs->x[0] = local_ret;
            }
        }
    } else if (local == 2) {
        regs->x[0] = local_ret;
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_KICK, nr, a0, a1, a2, a3, a4, a5,
                                      kick_restart, 0ULL);
    } else {
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_SYSCALL, nr, a0, a1, a2, a3, a4, a5, 0,
                                      0ULL);
    }

    drain_released_holds(tctx);

    if (!jumped && __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL) != 0) {
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL);
    }
    return jumped;
}

/* ---- C entry called from native_fast_svc_entry in guest_asm.S ---- */
__attribute__((visibility("hidden")))
long fast_svc_dispatch(struct ThreadCtx *tctx, struct FastSvcFrame *frame) {
    struct GuestStartRegs *regs = &frame->regs;
    uint64_t nr = regs->x[8];
    uint64_t a0 = regs->x[0];
    uint64_t a1 = regs->x[1];
    uint64_t a2 = regs->x[2];
    uint64_t a3 = regs->x[3];
    uint64_t a4 = regs->x[4];
    uint64_t a5 = regs->x[5];

    uint64_t local_ret = 0;
    uint64_t kick_restart = 0;
    struct KernelUnmapList unmaps;

    int local = try_local_syscall(tctx, nr, a0, a1, a2, a3, a4, a5,
                                  &local_ret, &kick_restart, &unmaps);
    int jumped = finish_syscall_dispatch(tctx, regs, nr, a0, a1, a2, a3, a4, a5,
                                         local, local_ret, kick_restart, &unmaps);

    /* If a Fast-SVC SYS_munmap unmapped memory overlapping [regs->sp - 64, regs->sp]
     * (e.g. musl __unmapself via generic syscall wrapper), return via jump_guest_regs
     * instead of writing back into the now-unmapped guest stack frame in .Lfast_ret_normal. */
    if (!jumped && nr == SYS_munmap && regs->x[0] == 0) {
        uint64_t alen = page_up_guest_len(a1);
        if (alen != 0 && in_guest_va(a0, alen)) {
            uint64_t sp_lo = (regs->sp >= 64ULL) ? (regs->sp - 64ULL) : 0ULL;
            uint64_t sp_hi = regs->sp;
            if (ranges_overlap(a0, a0 + alen, sp_lo, sp_hi)) {
                jumped = 1;
            }
        }
    }
    return jumped;
}

/* ---- SIGSYS handler (fallback for un-rewritten SVC #0, rt_sigreturn, clone) ---- */
static void sigsys_handler(int sig, void *si_ptr, void *uc_ptr) {
    (void)sig;
    (void)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    struct ThreadCtx *tctx = current_tctx();

    uint64_t nr = uc->mcontext.regs[8];
    uint64_t a0 = uc->mcontext.regs[0];
    uint64_t a1 = uc->mcontext.regs[1];
    uint64_t a2 = uc->mcontext.regs[2];
    uint64_t a3 = uc->mcontext.regs[3];
    uint64_t a4 = uc->mcontext.regs[4];
    uint64_t a5 = uc->mcontext.regs[5];

    uint64_t local_ret = 0;
    uint64_t kick_restart = 0;
    struct KernelUnmapList unmaps;
    int local = try_local_syscall(tctx, nr, a0, a1, a2, a3, a4, a5,
                                  &local_ret, &kick_restart, &unmaps);
    if (local == 1 && unmaps.cnt == 0 && !unmaps.has_mremap &&
        __atomic_load_n(&tctx->pending_kick, __ATOMIC_ACQUIRE) == 0) {
        drain_released_holds(tctx);
        uc->mcontext.regs[0] = local_ret;
        return;
    }

    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    finish_syscall_dispatch(tctx, &regs, nr, a0, a1, a2, a3, a4, a5,
                            local, local_ret, kick_restart, &unmaps);
    regs_to_ucontext(&regs, uc);
}

/* ---- SIGUSR2 kick handler (asynchronous signals / kill from core/kernel) ---- */
static void sigusr2_handler(int sig, void *si_ptr, void *uc_ptr) {
    (void)sig;
    (void)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    struct ThreadCtx *tctx = current_tctx();
    /* If helper code or an active Fast-SVC island trampoline was running, record pending_kick
     * and return so any blocking host futex/sleep wakes up with EINTR and guest signals are
     * never delivered with trampoline scratch sp/x16/x17/x30. */
    if (uc->mcontext.pc >= NATIVE_GUEST_VA_LIMIT || pc_in_fast_island(uc->mcontext.pc)) {
        __atomic_store_n(&tctx->pending_kick, 1u, __ATOMIC_RELEASE);
        return;
    }
    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    handle_rpc_loop_regs(tctx, &regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL);
    regs_to_ucontext(&regs, uc);
}

/* ---- Synchronous fault handler (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP) ---- */
static void fault_handler(int sig, void *si_ptr, void *uc_ptr) {
    struct k_siginfo *si = (struct k_siginfo *)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    if (uc->mcontext.pc >= NATIVE_GUEST_VA_LIMIT) {
        if (sig == SIGSEGV || sig == SIGBUS) {
            struct ThreadCtx *tctx = current_tctx();
            uint64_t rec = __atomic_load_n(&tctx->fault_recover_pc, __ATOMIC_RELAXED);
            if (rec != 0) {
                __atomic_store_n(&tctx->fault_recover_pc, 0ULL, __ATOMIC_RELAXED);
                uc->mcontext.pc = rec;
                return;
            }
        }
        debug_err("appine_native_guest: fatal host fault inside helper\n");
        host_exit_group(128 + sig);
    }
    struct ThreadCtx *tctx = current_tctx();
    uint64_t esr = ucontext_read_esr(uc);
    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    handle_rpc_loop_regs(tctx, &regs, RPC_FAULT, (uint64_t)sig,
                         si->si_addr, (uint64_t)(int64_t)si->si_code, esr, 0, 0, 0, 0, 0ULL);
    regs_to_ucontext(&regs, uc);
}

static void install_signal_handlers(void) {
    /* Reset any handlers installed by /system/bin/linker64 (e.g. debuggerd on SIGABRT or Bionic
     * RT signals, which assume Bionic's TPIDR_EL0) back to SIG_DFL and clear the signal mask. */
    struct k_sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        sc4(SYS_rt_sigaction, sig, (long)&dfl, 0, 8);
    }
    uint64_t zero_mask = 0;
    sc4(SYS_rt_sigprocmask, SIG_SETMASK, (long)&zero_mask, 0, 8);

    /* Auto-reap any host-forked child helpers so we never leave host zombies */
    struct k_sigaction chld;
    memset(&chld, 0, sizeof(chld));
    chld.handler = (void (*)(int, void *, void *))1; /* SIG_IGN */
    chld.flags = SA_NOCLDWAIT;
    sc4(SYS_rt_sigaction, SIGCHLD, (long)&chld, 0, 8);

    struct k_sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    sa.restorer = host_rt_sigreturn;

    /* SIGSYS handler: do NOT block SIGSYS recursively, allow SIGUSR2 to interrupt blocking futex */
    sa.handler = sigsys_handler;
    sa.mask = 0;
    sc4(SYS_rt_sigaction, SIGSYS, (long)&sa, 0, 8);

    /* SIGUSR2 kick handler */
    sa.handler = sigusr2_handler;
    sa.mask = 1ULL << (SIGUSR2 - 1);
    sc4(SYS_rt_sigaction, SIGUSR2, (long)&sa, 0, 8);

    /* Synchronous guest fault handlers: set SA_NODEFER on SIGSEGV/SIGBUS so
     * fault_recover_pc recovery (for example safe_store_u32_guest during ACT_EXIT_THREAD
     * inside fault_handler) traps cleanly instead of being killed by force_sig_fault. */
    sa.handler = fault_handler;
    sa.mask = 0;
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER | SA_NODEFER;
    sc4(SYS_rt_sigaction, SIGSEGV, (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGBUS,  (long)&sa, 0, 8);
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    sc4(SYS_rt_sigaction, SIGILL,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGFPE,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGTRAP, (long)&sa, 0, 8);
}

static long install_seccomp_ip_filter(void) {
    /* 6-instruction BPF filter:
     *   0: A = seccomp_data.arch (offset 4)
     *   1: if A != AUDIT_ARCH_AARCH64 -> jump +2 (TRAP), else +0
     *   2: A = seccomp_data.instruction_pointer_hi32 (offset 12 on LE arm64)
     *   3: if A >= 0x40 -> jump +1 (ALLOW), else +0 (TRAP)
     *   4: return SECCOMP_RET_TRAP
     *   5: return SECCOMP_RET_ALLOW
     */
    struct k_sock_filter filter[6];
    /* BPF_LD | BPF_W | BPF_ABS = 0x20 */
    filter[0].code = 0x20; filter[0].jt = 0; filter[0].jf = 0; filter[0].k = 4;
    /* BPF_JMP | BPF_JEQ | BPF_K = 0x15 */
    filter[1].code = 0x15; filter[1].jt = 0; filter[1].jf = 2; filter[1].k = AUDIT_ARCH_AARCH64;
    /* BPF_LD | BPF_W | BPF_ABS = 0x20 */
    filter[2].code = 0x20; filter[2].jt = 0; filter[2].jf = 0; filter[2].k = 12;
    /* BPF_JMP | BPF_JGE | BPF_K = 0x35 */
    filter[3].code = 0x35; filter[3].jt = 1; filter[3].jf = 0; filter[3].k = NATIVE_GUEST_VA_HI32;
    /* BPF_RET | BPF_K = 0x06 */
    filter[4].code = 0x06; filter[4].jt = 0; filter[4].jf = 0; filter[4].k = SECCOMP_RET_TRAP;
    filter[5].code = 0x06; filter[5].jt = 0; filter[5].jf = 0; filter[5].k = SECCOMP_RET_ALLOW;

    struct k_sock_fprog prog;
    memset(&prog, 0, sizeof(prog));
    prog.len = 6;
    prog.filter = filter;

    long rc = sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0);
    if (rc < 0) return rc;
    return sc3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, (long)&prog);
}

#define MAX_BOOT_SEGS 64
struct PendingBootSeg {
    uint64_t seg_start;
    uint64_t seg_end;
    uint64_t vaddr;
    uint64_t file_off;
    uint64_t filesz;
    uint32_t prot;
    int      patch_fd;
};

static __attribute__((noreturn)) void boot_fail(int32_t st, int exit_code) {
    send_ctrl(&st, sizeof(st));
    host_exit_group(exit_code);
}

static int32_t boot_map_seg(const struct BootMsg *msg, int *recv_fd_ptr, int nfds,
                            uint64_t *prev_seg_end, uint32_t *prev_seg_prot,
                            struct PendingBootSeg *boot_segs, uint32_t *boot_seg_cnt) {
    int recv_fd = *recv_fd_ptr;
    if ((msg->aux0 & BOOT_GO_FLAG_FAST_SVC) != 0) {
        g_fast_svc_enabled = 1u;
    }
    if (msg->memsz == 0 || msg->memsz >= NATIVE_GUEST_VA_LIMIT ||
        msg->vaddr >= NATIVE_GUEST_VA_LIMIT ||
        msg->memsz > NATIVE_GUEST_VA_LIMIT - msg->vaddr ||
        msg->filesz > msg->memsz) {
        return -ENOMEM;
    }

    uint64_t seg_start = page_down(msg->vaddr);
    uint64_t seg_end = page_up(msg->vaddr + msg->memsz);
    uint64_t seg_len = seg_end - seg_start;
    if (!in_guest_va(seg_start, seg_len)) {
        return -ENOMEM;
    }

    /* Preserve bytes from a preceding PT_LOAD if two or more segments share a host page. */
    int shares_first = (seg_start < *prev_seg_end && seg_start + g_page_size == *prev_seg_end);
    int32_t st = 0;
    if (shares_first) {
        long mp = sc3(SYS_mprotect, (long)seg_start, (long)g_page_size, PROT_READ | PROT_WRITE);
        if (mp < 0) st = (int32_t)mp;
        if (st == 0 && seg_end > *prev_seg_end) {
            long m = sc6(SYS_mmap, (long)*prev_seg_end, (long)(seg_end - *prev_seg_end),
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m != (long)*prev_seg_end) st = (m < 0) ? (int32_t)m : -ENOMEM;
        }
    } else {
        long m = sc6(SYS_mmap, (long)seg_start, (long)seg_len,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (m != (long)seg_start) st = (m < 0) ? (int32_t)m : -ENOMEM;
    }
    if (st == 0 && msg->filesz > 0) {
        if (nfds != 1 || recv_fd < 0) {
            st = -EINVAL;
        } else {
            long pr = pread_all(recv_fd, (uint8_t *)msg->vaddr, msg->filesz, msg->file_off);
            if (pr < 0) st = (int32_t)pr;
        }
    }
    if (st != 0) {
        return st;
    }

    uint32_t prot = msg->prot & 7u;
    uint32_t first_prot = shares_first ? (prot | *prev_seg_prot) : prot;
    if (*boot_seg_cnt < MAX_BOOT_SEGS) {
        struct PendingBootSeg *bs = &boot_segs[(*boot_seg_cnt)++];
        bs->seg_start = seg_start;
        bs->seg_end = seg_end;
        bs->vaddr = msg->vaddr;
        bs->file_off = msg->file_off;
        bs->filesz = msg->filesz;
        bs->prot = prot;
        bs->patch_fd = -1;
        if ((prot & PROT_EXEC) != 0 && msg->filesz > 0 && recv_fd >= 0 &&
            (msg->aux0 & BOOT_GO_FLAG_FAST_SVC) != 0) {
            /* Keep segment FD open until BOOT_CMD_GO runs deferred Fast-SVC patching. */
            bs->patch_fd = recv_fd;
            *recv_fd_ptr = -1;
        }
    } else {
        /* Fallback if an ELF somehow exceeds MAX_BOOT_SEGS: finalize immediately. */
        if ((first_prot | prot) & PROT_EXEC) {
            clear_icache(seg_start, seg_len);
        }
        if (shares_first) {
            long mp1 = sc3(SYS_mprotect, (long)seg_start, (long)g_page_size, (long)first_prot);
            if (mp1 < 0) st = (int32_t)mp1;
            if (st == 0 && seg_end > *prev_seg_end && prot != (PROT_READ | PROT_WRITE)) {
                long mp2 = sc3(SYS_mprotect, (long)*prev_seg_end,
                               (long)(seg_end - *prev_seg_end), (long)prot);
                if (mp2 < 0) st = (int32_t)mp2;
            }
        } else if (prot != (PROT_READ | PROT_WRITE)) {
            long mp = sc3(SYS_mprotect, (long)seg_start, (long)seg_len, (long)prot);
            if (mp < 0) st = (int32_t)mp;
        }
    }
    *prev_seg_prot = (shares_first && seg_end == *prev_seg_end) ? first_prot : prot;
    *prev_seg_end = seg_end;
    return st;
}

static void boot_finalize_segments(struct PendingBootSeg *boot_segs, uint32_t boot_seg_cnt) {
    /* Run deferred Fast-SVC patching on all queued executable PT_LOAD segments now that every
     * segment, stack, g_sigret_va, and [g_brk_start, g_brk_limit) is mapped/known. */
    for (uint32_t i = 0; i < boot_seg_cnt; i++) {
        if (boot_segs[i].patch_fd >= 0) {
            if (g_fast_svc_enabled) {
                patch_elf_exec_segment(boot_segs[i].patch_fd,
                                       boot_segs[i].vaddr,
                                       boot_segs[i].seg_start,
                                       boot_segs[i].seg_end,
                                       boot_segs[i].file_off,
                                       boot_segs[i].filesz);
            }
            sc1(SYS_close, boot_segs[i].patch_fd);
            boot_segs[i].patch_fd = -1;
        }
    }

    /* Flush icache and apply exact final permissions across all boot segments (preserving
     * cumulative permissions whenever 2+ PT_LOAD segments share a host page). */
    for (uint32_t i = 0; i < boot_seg_cnt; i++) {
        uint64_t s = boot_segs[i].seg_start;
        uint64_t e = boot_segs[i].seg_end;
        uint32_t p = boot_segs[i].prot;
        uint32_t p_first = p;
        uint32_t p_last = p;
        uint64_t last_pg = e - g_page_size;
        for (uint32_t j = 0; j < boot_seg_cnt; j++) {
            if (boot_segs[j].seg_start <= s && s < boot_segs[j].seg_end) {
                p_first |= boot_segs[j].prot;
            }
            if (boot_segs[j].seg_start <= last_pg && last_pg < boot_segs[j].seg_end) {
                p_last |= boot_segs[j].prot;
            }
        }
        if ((p | p_first | p_last) & PROT_EXEC) {
            clear_icache(s, e - s);
        }
        long mp = 0;
        if (p_first != (PROT_READ | PROT_WRITE)) {
            mp = sc3(SYS_mprotect, (long)s, (long)g_page_size, (long)p_first);
        }
        if (e - s > g_page_size) {
            if (mp == 0 && e - s > 2ULL * g_page_size && p != (PROT_READ | PROT_WRITE)) {
                mp = sc3(SYS_mprotect, (long)(s + g_page_size),
                         (long)(e - s - 2ULL * g_page_size), (long)p);
            }
            if (mp == 0 && p_last != (PROT_READ | PROT_WRITE)) {
                mp = sc3(SYS_mprotect, (long)last_pg, (long)g_page_size, (long)p_last);
            }
        }
        if (mp < 0) {
            boot_fail((int32_t)mp, 125);
        }
    }
}

static int str_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static __attribute__((noreturn)) void guest_bootstrap_and_run(uint64_t hwcap, uint64_t hwcap2,
                                                              uint64_t host_vdso,
                                                              int32_t expected_ppid) {
    /* Die immediately if parent (Appine or Zygote) dies unexpectedly (cleared in forked children). */
    sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);
    if (expected_ppid > 0 && (int32_t)sc1(SYS_getppid, 0) != expected_ppid) {
        host_exit_group(126);
    }
    /* Allow parent/grandparent Appine process to call process_vm_readv/writev */
    sc6(SYS_prctl, PR_SET_PTRACER, (long)PR_SET_PTRACER_ANY, 0, 0, 0, 0);

    /* Map shared memory ring (fd 3) above NATIVE_GUEST_VA_LIMIT */
    long shm_map = sc6(SYS_mmap, 0, (long)page_up(sizeof(struct NativeShm)),
                       PROT_READ | PROT_WRITE, MAP_SHARED, NATIVE_FD_SHM, 0);
    if (shm_map < 0 || (uint64_t)shm_map < NATIVE_GUEST_VA_LIMIT) {
        debug_err("appine_native_guest: shm mmap failed or below 256 GiB\n");
        host_exit_group(120);
    }
    g_shm = (struct NativeShm *)shm_map;

    /* Send BootHello to Appine core/kernel */
    struct BootHello hello;
    memset(&hello, 0, sizeof(hello));
    hello.magic = NATIVE_SHM_MAGIC;
    hello.version = NATIVE_SHM_VERSION;
    hello.host_pid = (int32_t)sc1(SYS_getpid, 0);
    hello.host_tid = (int32_t)sc1(SYS_gettid, 0);
    hello.hwcap = hwcap;
    hello.hwcap2 = hwcap2;
    hello.host_vdso = host_vdso;
    hello.helper_base = (uint64_t)(uintptr_t)&_start;

    if (send_ctrl(&hello, sizeof(hello)) != (long)sizeof(hello)) {
        host_exit_group(121);
    }

    /* Process bootstrap commands until BOOT_CMD_GO.
     * Defer Fast-SVC patching and final mprotect until BOOT_CMD_GO so all PT_LOAD segments,
     * stack, g_sigret_va, and g_brk_start..g_brk_limit are established before island placement. */
    uint64_t entry = 0, guest_sp = 0;
    int32_t guest_tid = 0;
    uint64_t prev_seg_end = 0;
    uint32_t prev_seg_prot = 0;
    struct PendingBootSeg boot_segs[MAX_BOOT_SEGS];
    uint32_t boot_seg_cnt = 0;

    for (;;) {
        struct BootMsg msg;
        int recv_fd = -1;
        int nfds = 0;
        long rr = recv_ctrl(&msg, sizeof(msg), &recv_fd, 1, &nfds);
        if (rr != (long)sizeof(msg)) {
            if (recv_fd >= 0) sc1(SYS_close, recv_fd);
            host_exit_group(122);
        }

        if (msg.cmd == BOOT_CMD_MAP_SEG) {
            int32_t st = boot_map_seg(&msg, &recv_fd, nfds, &prev_seg_end, &prev_seg_prot,
                                      boot_segs, &boot_seg_cnt);
            if (recv_fd >= 0) sc1(SYS_close, recv_fd);
            if (st < 0) boot_fail(st, 123);
            send_ctrl(&st, sizeof(st));
            continue;
        }

        if (msg.cmd == BOOT_CMD_MAP_STACK) {
            if (recv_fd >= 0) sc1(SYS_close, recv_fd);
            int32_t st = 0;
            if (!in_guest_va(msg.vaddr, msg.memsz)) {
                st = -ENOMEM;
            } else {
                long m = sc6(SYS_mmap, (long)msg.vaddr, (long)msg.memsz,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
                if (m != (long)msg.vaddr) st = (m < 0) ? (int32_t)m : -ENOMEM;
            }
            if (st < 0) boot_fail(st, 123);
            send_ctrl(&st, sizeof(st));
            continue;
        }

        if (msg.cmd == BOOT_CMD_GO) {
            if (recv_fd >= 0) sc1(SYS_close, recv_fd);
            entry = msg.vaddr;
            guest_sp = msg.memsz;
            g_brk_start = page_up(msg.file_off);
            g_brk_cur = g_brk_start;
            g_brk_limit = NATIVE_MMAP_FLOOR;
            g_mmap_cursor = (msg.filesz != 0) ? msg.filesz : NATIVE_MMAP_TOP;
            guest_tid = (int32_t)msg.aux0;
            if (msg.aux1 != 0) g_sigret_va = msg.aux1;
            g_fast_svc_enabled = (msg.prot & BOOT_GO_FLAG_FAST_SVC) ? 1u : 0u;
            break;
        }

        if (recv_fd >= 0) sc1(SYS_close, recv_fd);
        host_exit_group(124);
    }

    /* Map one host-page guest rt_sigreturn stub (< 256 GiB) BEFORE deferred Fast-SVC island
     * placement so map_near_locked sees g_sigret_va both logically and in the kernel VMA map. */
    if (!in_guest_va(g_sigret_va, g_page_size) || !is_page_aligned(g_sigret_va)) {
        boot_fail(-EINVAL, 125);
    }
    long stub = sc6(SYS_mmap, (long)g_sigret_va, (long)g_page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (stub != (long)g_sigret_va) {
        boot_fail(-ENOMEM, 125);
    }
    size_t stub_len = (size_t)(guest_sigret_stub_end - guest_sigret_stub_start);
    memcpy((void *)(uintptr_t)g_sigret_va, guest_sigret_stub_start, stub_len);
    clear_icache(g_sigret_va, g_page_size);
    sc3(SYS_mprotect, (long)g_sigret_va, (long)g_page_size, PROT_READ | PROT_EXEC);

    boot_finalize_segments(boot_segs, boot_seg_cnt);

    /* Allocate 256 KiB aligned sigaltstack for thread 0 */
    struct ThreadCtx *t0 = alloc_altstack_for_slot(0);
    if (!t0) {
        boot_fail(-ENOMEM, 125);
    }
    t0->guest_tid = guest_tid;
    register_thread_tid(t0, hello.host_tid);
    register_altstack(t0);

    g_shm->slots[0].host_tid = hello.host_tid;
    g_shm->slots[0].guest_tid = guest_tid;
    __atomic_store_n(&g_shm->slots[0].state, SLOT_IDLE, __ATOMIC_RELEASE);

    install_signal_handlers();

    long sec_rc = install_seccomp_ip_filter();
    int32_t go_st = (int32_t)sec_rc;
    if (sec_rc < 0) {
        boot_fail(go_st, 126);
    }
    send_ctrl(&go_st, sizeof(go_st));

    /* Jump into guest ARM64 code natively! */
    enter_guest_initial(entry, guest_sp);
}

/* Single-threaded pre-forked Zygote loop: forks fresh helpers without paying execve() + linker64. */
static __attribute__((noreturn)) void zygote_loop(uint64_t hwcap, uint64_t hwcap2,
                                                  uint64_t host_vdso) {
    /* Close fd 3 in case /system/bin/linker64 opened its APK ZipArchiveCache fd there. */
    sc1(SYS_close, NATIVE_FD_SHM);
    sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);

    /* Clear any signal mask inherited from /system/bin/linker64 and auto-reap spawned children. */
    uint64_t zero_mask = 0;
    sc4(SYS_rt_sigprocmask, SIG_SETMASK, (long)&zero_mask, 0, 8);
    struct k_sigaction chld;
    memset(&chld, 0, sizeof(chld));
    chld.handler = (void (*)(int, void *, void *))1; /* SIG_IGN */
    chld.flags = SA_NOCLDWAIT;
    sc4(SYS_rt_sigaction, SIGCHLD, (long)&chld, 0, 8);

    for (;;) {
        struct ZygoteReq req;
        int rfds[2] = { -1, -1 };
        int nfds = 0;
        long rr = recv_ctrl(&req, sizeof(req), rfds, 2, &nfds);
        if (rr <= 0) {
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            host_exit_group(0);
        }
        if (rr != (long)sizeof(req) || req.magic != ZYGOTE_MAGIC ||
            req.cmd != ZYGOTE_CMD_SPAWN || nfds != 2 || rfds[0] < 0 || rfds[1] < 0) {
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            struct ZygoteResp err_resp = { -1, EINVAL };
            if (send_ctrl(&err_resp, sizeof(err_resp)) != (long)sizeof(err_resp)) {
                host_exit_group(0);
            }
            continue;
        }

        int shm_fd = rfds[0];
        int ctrl_fd = rfds[1];
        int32_t expected_ppid = (int32_t)sc1(SYS_getpid, 0);
        int child_pidfd = -1;
        long fpid = sc6(SYS_clone, SIGCHLD | CLONE_PIDFD, 0, (long)&child_pidfd, 0, 0, 0);
        if (fpid == -EINVAL) {
            child_pidfd = -1;
            fpid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        }
        if (fpid == 0) {
            /* Move shm_fd -> 3 and ctrl_fd -> 4 safely (replacing inherited zygote fd 4). */
            install_helper_fds(shm_fd, ctrl_fd, 126);
            guest_bootstrap_and_run(hwcap, hwcap2, host_vdso, expected_ppid);
        }

        sc1(SYS_close, shm_fd);
        sc1(SYS_close, ctrl_fd);
        struct ZygoteResp resp;
        if (fpid > 0) {
            resp.child_pid = (int32_t)fpid;
            resp.err = 0;
        } else {
            resp.child_pid = -1;
            resp.err = (int32_t)(-fpid);
            if (child_pidfd >= 0) {
                sc1(SYS_close, child_pidfd);
                child_pidfd = -1;
            }
        }
        long sr = send_ctrl_with_fd(&resp, sizeof(resp), child_pidfd);
        if (child_pidfd >= 0) {
            sc1(SYS_close, child_pidfd);
        }
        if (sr != (long)sizeof(resp)) {
            host_exit_group(0);
        }
    }
}

/* ---- Main bootstrap entry called from _start(initial_sp) ---- */
void guest_helper_main(uint64_t *init_sp) {
    /* Parse host argv & auxv from initial Linux stack to capture real AT_HWCAP/AT_HWCAP2/vDSO */
    uint64_t argc = init_sp[0];
    const char **argv = (const char **)(init_sp + 1);
    uint64_t *p = init_sp + 1 + argc + 1; /* past argv + NULL */
    while (*p != 0) p++;                  /* past envp */
    p++;                                  /* past envp NULL -> auxv */

    uint64_t hwcap = 0, hwcap2 = 0, host_vdso = 0, host_pagesz = 4096ULL;
    while (p[0] != AT_NULL) {
        if (p[0] == AT_PAGESZ) host_pagesz = p[1];
        else if (p[0] == AT_HWCAP) hwcap = p[1];
        else if (p[0] == AT_HWCAP2) hwcap2 = p[1];
        else if (p[0] == AT_SYSINFO_EHDR) host_vdso = p[1];
        p += 2;
    }

    if (host_pagesz < 4096ULL || host_pagesz > 65536ULL ||
        (host_pagesz & (host_pagesz - 1ULL)) != 0) {
        host_pagesz = 4096ULL;
    }
    g_page_size = host_pagesz;
    g_page_mask = ~(host_pagesz - 1ULL);
    g_sigret_va = NATIVE_SIGRET_STUB_VA;

    g_has_sme = (hwcap2 & HWCAP2_SME_BIT) ? 1u : 0u;
    g_ever_multithreaded = 0u;
    uint64_t cntfrq = read_cntfrq();
    if (cntfrq == 0) cntfrq = 19200000ULL;
    g_spin_active_ticks = spin_ticks_for_us(cntfrq, 40ULL);
    g_spin_short_ticks = spin_ticks_for_us(cntfrq, 5ULL);

    /* Close any extra fds >= 5 opened by /system/bin/linker64 (e.g. ZipArchiveCache APK fd)
     * while preserving 0..2, NATIVE_FD_SHM (3), and NATIVE_FD_CTRL (4). */
    close_fds_from(5u);

    /* Abort immediately if the helper, initial stack, or host vDSO landed inside the guest VA
     * window (< 256 GiB): installing seccomp here would cause infinite SIGSYS recursion. */
    if ((uint64_t)(uintptr_t)&_start < NATIVE_GUEST_VA_LIMIT ||
        (uint64_t)(uintptr_t)init_sp < NATIVE_GUEST_VA_LIMIT ||
        (host_vdso != 0 && host_vdso < NATIVE_GUEST_VA_LIMIT)) {
        debug_err("appine_native_guest: helper/stack/vdso mapped below 256 GiB\n");
        host_exit_group(119);
    }

    /* Ensure the entire [64 KiB, 256 GiB) guest VA window starts unmapped. */
    sc2(SYS_munmap, (long)NATIVE_GUEST_VA_MIN,
        (long)(NATIVE_GUEST_VA_LIMIT - NATIVE_GUEST_VA_MIN));

    for (uint64_t i = 1; i < argc; i++) {
        if (str_eq(argv[i], "--zygote")) {
            zygote_loop(hwcap, hwcap2, host_vdso);
        }
    }

    guest_bootstrap_and_run(hwcap, hwcap2, host_vdso, 0);
}
