/*
 * Appine Native Execution Backend — Freestanding Bionic-free static-PIE ARM64 guest helper.
 *
 * Runs unmodified ARM64 Linux binaries natively inside [64 KiB, 256 GiB) under Android 17
 * untrusted_app (targetSdk=37) using:
 *   - 4-instruction IP-filtered stacked seccomp-bpf (SECCOMP_RET_TRAP for pc < 0x40_0000_0000)
 *   - 256 KiB aligned per-thread sigaltstack (ThreadCtx at sp & ~0x3ffff; zero TPIDR_EL0/X18 conflict)
 *   - Helper-local fast syscalls (futex, anon mmap/munmap/mprotect/mremap/madvise/brk, clocks,
 *     nanosleep, sched_yield, prctl SME/SVE, robust_list, rseq)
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
#define SYS_ioctl           29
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
#define SYS_set_robust_list 99
#define SYS_get_robust_list 100
#define SYS_nanosleep       101
#define SYS_clock_gettime   113
#define SYS_clock_getres    114
#define SYS_clock_nanosleep 115
#define SYS_sched_yield     124
#define SYS_tgkill          131
#define SYS_sigaltstack     132
#define SYS_rt_sigsuspend   133
#define SYS_rt_sigaction    134
#define SYS_rt_sigprocmask  135
#define SYS_rt_sigtimedwait 137
#define SYS_rt_sigreturn    139
#define SYS_prctl           167
#define SYS_getcpu          168
#define SYS_gettimeofday    169
#define SYS_getpid          172
#define SYS_getppid         173
#define SYS_getuid          174
#define SYS_geteuid         175
#define SYS_getgid          176
#define SYS_getegid         177
#define SYS_gettid          178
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
#define SYS_seccomp         277
#define SYS_membarrier      283
#define SYS_statx           291
#define SYS_io_pgetevents   292
#define SYS_rseq            293
#define SYS_clone3          435
#define SYS_dup3            24
#define SYS_close_range     436
#define SYS_faccessat2      439
#define SYS_epoll_pwait2    441

#define WNOHANG                         1ULL
#define IOCTL_VIRTGPU_EXECBUFFER        0x6442u
#define IOCTL_VIRTGPU_RESOURCE_CREATE   0x644au
#define IOCTL_SYNC_IOC_FILE_INFO        0x3e04u

/* ---- Linux ABI constants ---- */
#define PAGE_SIZE           4096ULL
#define PAGE_MASK           (~(PAGE_SIZE - 1ULL))

#define PROT_NONE           0
#define PROT_READ           1
#define PROT_WRITE          2
#define PROT_EXEC           4

#define MAP_SHARED          0x01
#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_NORESERVE       0x4000
#define MAP_FIXED_NOREPLACE 0x100000

#define MREMAP_MAYMOVE      1
#define MREMAP_FIXED        2

#define FUTEX_WAIT          0
#define FUTEX_WAKE          1
#define FUTEX_WAIT_BITSET   9
#define FUTEX_PRIVATE_FLAG  128
#define FUTEX_CMD_MASK      (~(FUTEX_PRIVATE_FLAG | 256))

#define CLONE_VM            0x00000100ULL
#define CLONE_FS            0x00000200ULL
#define CLONE_FILES         0x00000400ULL
#define CLONE_SIGHAND       0x00000800ULL
#define CLONE_THREAD        0x00010000ULL
#define CLONE_SYSVSEM       0x00040000ULL
#define CLONE_SETTLS        0x00080000ULL
#define CLONE_CHILD_CLEARTID 0x00200000ULL

#define SIGILL              4
#define SIGTRAP             5
#define SIGBUS              7
#define SIGFPE              8
#define SIGKILL             9
#define SIGSEGV             11
#define SIGUSR2             12
#define SIGCHLD             17
#define SIGSYS              31

#define SA_NOCLDWAIT        0x00000002UL
#define SA_SIGINFO          0x00000004UL
#define SA_RESTORER         0x04000000UL
#define SA_ONSTACK          0x08000000UL

#define SIG_BLOCK           0
#define SIG_UNBLOCK         1

#define PR_SET_PDEATHSIG    1
#define PR_SET_NO_NEW_PRIVS 38
#define PR_SVE_SET_VL       50
#define PR_SVE_GET_VL       51
#define PR_SME_SET_VL       63
#define PR_SME_GET_VL       64
#define PR_SET_PTRACER      0x59616d61
#define PR_SET_PTRACER_ANY  ((unsigned long)-1)

#define HWCAP2_SME_BIT      (1ULL << 23)

#define SECCOMP_SET_MODE_FILTER     1
#define SECCOMP_FILTER_FLAG_TSYNC   1
#define SECCOMP_RET_TRAP            0x00030000U
#define SECCOMP_RET_ALLOW           0x7fff0000U

#define SOL_SOCKET          1
#define SCM_RIGHTS          1

#define AT_NULL             0
#define AT_HWCAP            16
#define AT_HWCAP2           26
#define AT_SYSINFO_EHDR     33

#define EINTR               4
#define EIO                 5
#define EPERM               1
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
    uint8_t _head[176];
    struct k_sigcontext mcontext;
};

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

/* Matches jump_guest_regs layout in guest_asm.S exactly. */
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

/* Matches native_fast_svc_entry frame layout in guest_asm.S (offset 1024 inside ThreadCtx). */
struct FastSvcFrame {
    struct GuestStartRegs regs; /* 0..800 */
    uint64_t stub_ret_lr;       /* 800: stub_i + 16 */
    uint64_t orig_x0;           /* 808 */
    uint64_t _pad[2];           /* 816..832 */
};

_Static_assert(sizeof(struct FastSvcFrame) == 832, "FastSvcFrame size");

/* Lives at offset 0 of each thread's 256 KiB aligned sigaltstack.
 * Bytes [0..4096) are OUTSIDE the registered sigaltstack [4096..256 KiB), so fast_frame
 * cannot be overwritten by a host SIGUSR2 signal frame. */
struct ThreadCtx {
    uint32_t slot_idx;          /* 0 */
    uint32_t ready_flag;        /* 4 */
    int32_t  alive_tid;         /* 8 (read by guest_asm.S .Ltid_scan) */
    int32_t  guest_tid;         /* 12 */
    uint32_t pending_kick;      /* 16 */
    uint32_t _pad0;             /* 20 */
    uint64_t registered_tls;    /* 24 */
    struct GuestStartRegs start_regs; /* 32..832 */
    uint8_t  _pad1[1024 - 832]; /* 832..1024 */
    struct FastSvcFrame fast_frame;   /* 1024..1856 */
};

_Static_assert(offsetof(struct ThreadCtx, alive_tid) == 8, "ThreadCtx.alive_tid offset");
_Static_assert(offsetof(struct ThreadCtx, fast_frame) == 1024, "ThreadCtx.fast_frame offset");
_Static_assert(sizeof(struct ThreadCtx) <= PAGE_SIZE, "ThreadCtx must fit in 4 KiB header page");

/* ---- Extern assembly functions (hidden visibility -> pure PC-relative ADRP+ADD, 0 GOT/relocs) ---- */
extern void _start(void) __attribute__((visibility("hidden")));
extern void host_rt_sigreturn(void) __attribute__((visibility("hidden")));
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
extern void jump_guest_regs(const struct GuestStartRegs *regs) __attribute__((noreturn, visibility("hidden")));
extern const uint8_t uaccess_safe_start[] __attribute__((visibility("hidden")));
extern const uint8_t uaccess_safe_end[] __attribute__((visibility("hidden")));
extern void uaccess_fault_resume(void) __attribute__((visibility("hidden")));
extern long safe_copy_cstr_from_guest(uint64_t src_va, uint8_t *dst, size_t max_len) __attribute__((visibility("hidden")));
extern long safe_copy_from_guest(uint64_t src_va, uint8_t *dst, size_t len) __attribute__((visibility("hidden")));
extern long safe_copy_to_guest(uint64_t dst_va, const uint8_t *src, size_t len) __attribute__((visibility("hidden")));
extern long safe_probe_writable(uint64_t va, size_t len) __attribute__((visibility("hidden")));

static inline uint64_t read_cntvct(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline uint64_t read_cntfrq(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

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
__attribute__((visibility("hidden"))) uint32_t g_thread_count;
__attribute__((visibility("hidden"))) uint32_t g_tls_unique;
__attribute__((visibility("hidden"))) uint32_t g_has_sme;

#define TLS_MAP_SIZE 256u
#define TLS_TOMBSTONE 1ULL
struct TlsMapEntry {
    uint64_t tpidr;
    struct ThreadCtx *ctx;
};
__attribute__((visibility("hidden"))) struct TlsMapEntry g_tls_map[TLS_MAP_SIZE];

static uint32_t g_tls_lock;
static uint32_t g_mem_lock;
static uint32_t g_ctrl_lock;
static uint32_t g_fast_svc_enabled;
static uint32_t g_memfd_exec_blocked;
static uint64_t g_spin_active_ticks;
static uint64_t g_spin_short_ticks;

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

/* Active Fast-SVC trampoline islands (cleaned up automatically when their segment is unmapped). */
#define FAST_ISLAND_CAP 128
struct FastIsland {
    uint64_t seg_start;
    uint64_t seg_end;
    uint64_t island_va;
    uint64_t island_len;
};
static struct FastIsland g_islands[FAST_ISLAND_CAP];
static uint32_t g_island_cnt;

/* Pinned cross-process GPU/audio mappings whose munmap must notify core/kernel to release Arc<dyn Mapping>. */
#define PINNED_VA_CAP 128
struct PinnedVa {
    uint64_t start;
    uint64_t end;
};
static struct PinnedVa g_pinned_vas[PINNED_VA_CAP];
static uint32_t g_pinned_va_cnt;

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
    return (v + PAGE_SIZE - 1ULL) & PAGE_MASK;
}

/* ---- Per-thread TLS -> ThreadCtx fast lookup map ---- */
static void tls_map_rebuild_locked(void) {
    memset(g_tls_map, 0, sizeof(g_tls_map));
    for (uint32_t i = 0; i < NATIVE_MAX_SLOTS; i++) {
        struct ThreadCtx *c = g_altstacks[i];
        if (!c || c->alive_tid == 0 || c->registered_tls <= TLS_TOMBSTONE) continue;
        uint32_t idx = (uint32_t)((c->registered_tls >> 6) & (TLS_MAP_SIZE - 1u));
        for (uint32_t p = 0; p < TLS_MAP_SIZE; p++) {
            uint32_t s = (idx + p) & (TLS_MAP_SIZE - 1u);
            if (g_tls_map[s].tpidr == 0) {
                g_tls_map[s].ctx = c;
                __atomic_store_n(&g_tls_map[s].tpidr, c->registered_tls, __ATOMIC_RELEASE);
                break;
            }
        }
    }
}

static void tls_map_register(struct ThreadCtx *ctx, uint64_t tpidr) {
    if (tpidr <= TLS_TOMBSTONE) {
        __atomic_store_n(&g_tls_unique, 0, __ATOMIC_RELEASE);
        return;
    }
    lock_acquire(&g_tls_lock);
    /* Check if another live thread already owns this exact tpidr */
    for (uint32_t i = 0; i < NATIVE_MAX_SLOTS; i++) {
        struct ThreadCtx *o = g_altstacks[i];
        if (o && o != ctx && o->alive_tid != 0 && o->registered_tls == tpidr) {
            __atomic_store_n(&g_tls_unique, 0, __ATOMIC_RELEASE);
            lock_release(&g_tls_lock);
            return;
        }
    }
    /* Remove old entry for ctx if its tpidr changed */
    if (ctx->registered_tls > TLS_TOMBSTONE && ctx->registered_tls != tpidr) {
        uint32_t old_idx = (uint32_t)((ctx->registered_tls >> 6) & (TLS_MAP_SIZE - 1u));
        for (uint32_t p = 0; p < TLS_MAP_SIZE; p++) {
            uint32_t s = (old_idx + p) & (TLS_MAP_SIZE - 1u);
            if (g_tls_map[s].tpidr == 0) break;
            if (g_tls_map[s].tpidr == ctx->registered_tls && g_tls_map[s].ctx == ctx) {
                g_tls_map[s].ctx = (struct ThreadCtx *)0;
                __atomic_store_n(&g_tls_map[s].tpidr, TLS_TOMBSTONE, __ATOMIC_RELEASE);
                break;
            }
        }
    }
    ctx->registered_tls = tpidr;
    uint32_t idx = (uint32_t)((tpidr >> 6) & (TLS_MAP_SIZE - 1u));
    int inserted = 0;
    for (uint32_t p = 0; p < 16; p++) {
        uint32_t s = (idx + p) & (TLS_MAP_SIZE - 1u);
        if (g_tls_map[s].tpidr == 0 || g_tls_map[s].tpidr == TLS_TOMBSTONE ||
            g_tls_map[s].tpidr == tpidr) {
            g_tls_map[s].ctx = ctx;
            __atomic_store_n(&g_tls_map[s].tpidr, tpidr, __ATOMIC_RELEASE);
            inserted = 1;
            break;
        }
    }
    if (!inserted) {
        tls_map_rebuild_locked();
    }
    lock_release(&g_tls_lock);
}

static void tls_map_unregister(struct ThreadCtx *ctx) {
    lock_acquire(&g_tls_lock);
    uint64_t tp = ctx->registered_tls;
    ctx->registered_tls = 0;
    if (tp > TLS_TOMBSTONE) {
        uint32_t idx = (uint32_t)((tp >> 6) & (TLS_MAP_SIZE - 1u));
        for (uint32_t p = 0; p < TLS_MAP_SIZE; p++) {
            uint32_t s = (idx + p) & (TLS_MAP_SIZE - 1u);
            if (g_tls_map[s].tpidr == 0) break;
            if (g_tls_map[s].tpidr == tp && g_tls_map[s].ctx == ctx) {
                g_tls_map[s].ctx = (struct ThreadCtx *)0;
                __atomic_store_n(&g_tls_map[s].tpidr, TLS_TOMBSTONE, __ATOMIC_RELEASE);
                break;
            }
        }
    }
    lock_release(&g_tls_lock);
}

static void pinned_va_add_locked(uint64_t start, uint64_t len) {
    if (len == 0 || g_pinned_va_cnt >= PINNED_VA_CAP) return;
    g_pinned_vas[g_pinned_va_cnt].start = start;
    g_pinned_vas[g_pinned_va_cnt].end = start + len;
    g_pinned_va_cnt++;
}

static int pinned_va_overlaps_and_trim_locked(uint64_t start, uint64_t len) {
    uint64_t end = start + len;
    int hit = 0;
    for (uint32_t i = 0; i < g_pinned_va_cnt; ) {
        if (g_pinned_vas[i].start < end && start < g_pinned_vas[i].end) {
            hit = 1;
            if (start <= g_pinned_vas[i].start && end >= g_pinned_vas[i].end) {
                g_pinned_vas[i] = g_pinned_vas[g_pinned_va_cnt - 1];
                g_pinned_va_cnt--;
                continue;
            }
        }
        i++;
    }
    return hit;
}

static void free_va_record_locked(uint64_t addr, uint64_t len);

static void islands_cleanup_on_munmap_locked(uint64_t start, uint64_t len) {
    uint64_t end = start + len;
    for (uint32_t i = 0; i < g_island_cnt; ) {
        if (start <= g_islands[i].seg_start && end >= g_islands[i].seg_end) {
            sc2(SYS_munmap, (long)g_islands[i].island_va, (long)g_islands[i].island_len);
            free_va_record_locked(g_islands[i].island_va, g_islands[i].island_len);
            g_islands[i] = g_islands[g_island_cnt - 1];
            g_island_cnt--;
            continue;
        }
        i++;
    }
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

/* Maps [va, va + len) strictly below NATIVE_GUEST_VA_LIMIT using MAP_FIXED_NOREPLACE. */
static long map_guest_region_locked(uint64_t hint, uint64_t len, uint32_t prot,
                                    uint32_t flags, int fd, uint64_t off) {
    uint64_t aligned_len = page_up(len);
    if (aligned_len == 0 || aligned_len >= NATIVE_GUEST_VA_LIMIT) return -ENOMEM;

    uint32_t base_flags = (flags & ~(uint32_t)(MAP_FIXED | MAP_FIXED_NOREPLACE)) | MAP_FIXED_NOREPLACE;

    /* 1. Explicit MAP_FIXED or MAP_FIXED_NOREPLACE */
    if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) {
        if ((hint & (PAGE_SIZE - 1ULL)) != 0) return -EINVAL;
        if (!in_guest_va(hint, aligned_len)) return -ENOMEM;
        /* Never overwrite the sigreturn stub page */
        if (hint < NATIVE_SIGRET_STUB_VA + PAGE_SIZE &&
            hint + aligned_len > NATIVE_SIGRET_STUB_VA) {
            return -ENOMEM;
        }
        return sc6(SYS_mmap, (long)hint, (long)aligned_len, (long)prot,
                   (long)flags, (long)fd, (long)off);
    }

    /* 2. Respect non-zero hint if inside safe guest window */
    if (hint != 0) {
        uint64_t h = hint & PAGE_MASK;
        if (h >= NATIVE_GUEST_VA_MIN &&
            aligned_len <= (NATIVE_STACK_TOP - NATIVE_STACK_SIZE) - h) {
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
    uint64_t align = (aligned_len >= (2ULL << 20)) ? (2ULL << 20) : PAGE_SIZE;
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
                g_mmap_cursor = cand;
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

    uint8_t cbuf[64];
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

    if (fds_out && max_fds > 0 && msg.msg_controllen >= sizeof(struct k_cmsghdr)) {
        struct k_cmsghdr *cm = (struct k_cmsghdr *)cbuf;
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len > sizeof(struct k_cmsghdr)) {
            size_t data_bytes = cm->cmsg_len - sizeof(struct k_cmsghdr);
            int cnt = (int)(data_bytes / sizeof(int));
            if (cnt > max_fds) cnt = max_fds;
            memcpy(fds_out, cbuf + sizeof(struct k_cmsghdr), (size_t)cnt * sizeof(int));
            if (nfds_out) *nfds_out = cnt;
        }
    }
    return r;
}

static long send_ctrl(const void *buf, size_t len) {
    struct k_iovec iov;
    iov.iov_base = (void *)buf;
    iov.iov_len = len;
    struct k_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    long r;
    do {
        r = sc3(SYS_sendmsg, NATIVE_FD_CTRL, (long)&msg, 0);
    } while (r == -EINTR);
    return r;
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
#define INSN_MOV_X8_SIGRET  0xd2801168u /* mov x8, #139 (SYS_rt_sigreturn) */
#define INSN_MOV_X8_CLONE   0xd2801b88u /* mov x8, #220 (SYS_clone) */
#define INSN_MOV_X8_CLONE3  0xd2803668u /* mov x8, #435 (SYS_clone3) */
#define MAX_PATCH_SITES     2048u

static inline int in_branch_range(uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)(target - pc);
    return (diff & 3LL) == 0 && diff >= -(1LL << 27) && diff < (1LL << 27);
}

static inline uint32_t encode_branch(int is_bl, uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)(target - pc);
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03ffffffLL);
    return (is_bl ? 0x94000000u : 0x14000000u) | imm26;
}

/* Allocates an anonymous RW trampoline island strictly within +/-64 MiB of [seg_start, seg_end). */
static long map_near_locked(uint64_t seg_start, uint64_t seg_end, uint64_t island_len) {
    uint64_t step = 64ULL << 10;
    uint64_t up_base = (seg_end + step - 1ULL) & ~(step - 1ULL);
    for (uint32_t i = 0; i < 1024; i++) {
        uint64_t cand = up_base + (uint64_t)i * step;
        if (!in_guest_va(cand, island_len)) break;
        if (cand + island_len - seg_start >= (126ULL << 20)) break;
        if (cand < NATIVE_SIGRET_STUB_VA + PAGE_SIZE &&
            cand + island_len > NATIVE_SIGRET_STUB_VA) continue;
        long r = sc6(SYS_mmap, (long)cand, (long)island_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (r == (long)cand) return r;
    }
    uint64_t dn_base = seg_start & ~(step - 1ULL);
    for (uint32_t i = 0; i < 1024; i++) {
        uint64_t off = (uint64_t)i * step + island_len;
        if (dn_base < NATIVE_GUEST_VA_MIN + off) break;
        uint64_t cand = (dn_base - off) & PAGE_MASK;
        if (!in_guest_va(cand, island_len)) break;
        if (seg_end - cand >= (126ULL << 20)) break;
        if (cand < NATIVE_SIGRET_STUB_VA + PAGE_SIZE &&
            cand + island_len > NATIVE_SIGRET_STUB_VA) continue;
        long r = sc6(SYS_mmap, (long)cand, (long)island_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (r == (long)cand) return r;
    }
    return -ENOMEM;
}

/* Safely scans verified ELF64 SHT_PROGBITS|SHF_EXECINSTR sections within [file_off, file_off+filesz)
 * and rewrites eligible `svc #0` instructions into direct branches to a nearby Fast-SVC island.
 * Caller holds writable memory at [seg_vaddr, seg_vaddr + filesz) and flushes icache afterward.
 * On any parse/range mismatch, leaves code untouched (seccomp-bpf remains 100% armed). */
static void patch_elf_exec_segment(int fd, uint64_t seg_vaddr, uint64_t seg_map_start,
                                   uint64_t seg_map_end, uint64_t file_off, uint64_t filesz) {
    if (!g_fast_svc_enabled || fd < 0 || filesz < 4) return;
    if ((seg_vaddr & 3ULL) != 0) return;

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
        uint64_t s_lo = sh.sh_offset > file_off ? sh.sh_offset : file_off;
        uint64_t s_hi = (sh.sh_offset + sh.sh_size) < seg_file_end
                            ? (sh.sh_offset + sh.sh_size)
                            : seg_file_end;
        if (s_lo >= s_hi) continue;
        uint64_t rel_lo = (s_lo - file_off + 3ULL) & ~3ULL;
        uint64_t rel_hi = (s_hi - file_off) & ~3ULL;
        const uint32_t *words = (const uint32_t *)(uintptr_t)seg_vaddr;
        for (uint64_t off = rel_lo; off + 4 <= rel_hi && site_cnt < MAX_PATCH_SITES; off += 4) {
            uint32_t w = words[off >> 2];
            if (w != INSN_SVC0) continue;
            if (off >= 4) {
                uint32_t prev = words[(off >> 2) - 1];
                if (prev == INSN_MOV_X8_SIGRET ||
                    prev == INSN_MOV_X8_CLONE ||
                    prev == INSN_MOV_X8_CLONE3) {
                    continue;
                }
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

    lock_acquire(&g_mem_lock);
    long isl = map_near_locked(seg_map_start, seg_map_end, total_len);
    lock_release(&g_mem_lock);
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
            lock_acquire(&g_mem_lock);
            sc2(SYS_munmap, (long)island_va, (long)total_len);
            lock_release(&g_mem_lock);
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

    lock_acquire(&g_mem_lock);
    if (g_island_cnt < FAST_ISLAND_CAP) {
        g_islands[g_island_cnt].seg_start = seg_map_start;
        g_islands[g_island_cnt].seg_end = seg_map_end;
        g_islands[g_island_cnt].island_va = island_va;
        g_islands[g_island_cnt].island_len = total_len;
        g_island_cnt++;
    }
    lock_release(&g_mem_lock);
}

/* ---- ucontext FPSIMD / ESR helpers ---- */
static void ucontext_read_fpsimd(const struct k_ucontext *uc,
                                 uint64_t *v64, uint32_t *fpcr, uint32_t *fpsr) {
    const uint8_t *p = uc->mcontext.reserved;
    size_t off = 0;
    while (off + sizeof(struct k_aarch64_ctx) <= sizeof(uc->mcontext.reserved)) {
        const struct k_aarch64_ctx *h = (const struct k_aarch64_ctx *)(p + off);
        if (h->magic == 0 || h->size == 0) break;
        if (h->magic == FPSIMD_MAGIC && h->size >= sizeof(struct k_fpsimd_ctx)) {
            const struct k_fpsimd_ctx *fp = (const struct k_fpsimd_ctx *)(p + off);
            *fpsr = fp->fpsr;
            *fpcr = fp->fpcr;
            memcpy(v64, fp->vregs, 64 * sizeof(uint64_t));
            return;
        }
        off += h->size;
    }
    *fpsr = 0;
    *fpcr = 0;
    memset(v64, 0, 64 * sizeof(uint64_t));
}

static void ucontext_write_fpsimd(struct k_ucontext *uc,
                                  const uint64_t *v64, uint32_t fpcr, uint32_t fpsr) {
    uint8_t *p = uc->mcontext.reserved;
    size_t off = 0;
    while (off + sizeof(struct k_aarch64_ctx) <= sizeof(uc->mcontext.reserved)) {
        struct k_aarch64_ctx *h = (struct k_aarch64_ctx *)(p + off);
        if (h->magic == 0 || h->size == 0) break;
        if (h->magic == FPSIMD_MAGIC && h->size >= sizeof(struct k_fpsimd_ctx)) {
            struct k_fpsimd_ctx *fp = (struct k_fpsimd_ctx *)(p + off);
            fp->fpsr = fpsr;
            fp->fpcr = fpcr;
            memcpy(fp->vregs, v64, 64 * sizeof(uint64_t));
            return;
        }
        off += h->size;
    }
}

static uint64_t ucontext_read_esr(const struct k_ucontext *uc) {
    const uint8_t *p = uc->mcontext.reserved;
    size_t off = 0;
    while (off + sizeof(struct k_aarch64_ctx) <= sizeof(uc->mcontext.reserved)) {
        const struct k_aarch64_ctx *h = (const struct k_aarch64_ctx *)(p + off);
        if (h->magic == 0 || h->size == 0) break;
        if (h->magic == ESR_MAGIC && h->size >= sizeof(struct k_esr_ctx)) {
            const struct k_esr_ctx *e = (const struct k_esr_ctx *)(p + off);
            return e->esr;
        }
        off += h->size;
    }
    return 0;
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

/* ---- Allocate 256 KiB aligned per-thread sigaltstack ---- */
static struct ThreadCtx *alloc_altstack_for_slot(uint32_t slot_idx) {
    if (slot_idx >= NATIVE_MAX_SLOTS) return (struct ThreadCtx *)0;
    struct ThreadCtx *existing = g_altstacks[slot_idx];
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
    g_altstacks[slot_idx] = ctx;
    return ctx;
}

static void register_altstack(struct ThreadCtx *ctx) {
    struct k_stack_t ss;
    ss.ss_sp = (void *)((uint8_t *)ctx + PAGE_SIZE);
    ss.ss_flags = 0;
    ss._pad = 0;
    ss.ss_size = (size_t)(NATIVE_ALTSTACK_SIZE - PAGE_SIZE);
    sc2(SYS_sigaltstack, (long)&ss, 0);
}

/* ---- Child host thread entry (for CLONE_VM: pthread_create and vfork) ---- */
static void clone_child_entry(void *arg) {
    struct ThreadCtx *ctx = (struct ThreadCtx *)arg;
    register_altstack(ctx);

    int32_t htid = (int32_t)sc1(SYS_gettid, 0);
    __atomic_store_n(&ctx->alive_tid, htid, __ATOMIC_RELEASE);
    /* Tell host kernel to zero ctx->alive_tid when this host thread exits */
    sc1(SYS_set_tid_address, (long)&ctx->alive_tid);

    struct NativeSlot *slot = &g_shm->slots[ctx->slot_idx];
    __atomic_store_n(&slot->host_tid, htid, __ATOMIC_RELEASE);

    /* Copy start_regs locally before waking parent so parent can return immediately */
    struct GuestStartRegs regs = ctx->start_regs;

    /* Parent spawned this thread from inside sigsys_handler (where SIGSYS is masked).
     * Unblock all host signals before entering guest code so SECCOMP_RET_TRAP delivers SIGSYS. */
    uint64_t unblock_all = ~0ULL;
    sc4(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock_all, 0, 8);

    __atomic_store_n(&ctx->ready_flag, 1, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)&ctx->ready_flag, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);

    jump_guest_regs(&regs);
}

static void rpc_exchange(struct NativeSlot *slot, uint64_t spin_ticks) {
    __atomic_store_n(&slot->state, SLOT_REQ_READY, __ATOMIC_RELEASE);
    if (__atomic_load_n(&slot->host_wait, __ATOMIC_ACQUIRE) != 0) {
        sc6(SYS_futex, (long)&slot->state, FUTEX_WAKE, 1, 0, 0, 0);
    }

    for (;;) {
        if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
            return;
        }
        uint64_t deadline = read_cntvct() + spin_ticks;
        do {
            for (int i = 0; i < 64; i++) {
                if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
                    return;
                }
                __asm__ volatile("yield" ::: "memory");
            }
        } while (read_cntvct() < deadline);

        __atomic_store_n(&slot->guest_wait, 1, __ATOMIC_RELEASE);
        if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
            __atomic_store_n(&slot->guest_wait, 0, __ATOMIC_RELAXED);
            return;
        }
        sc6(SYS_futex, (long)&slot->state, FUTEX_WAIT, SLOT_REQ_READY, 0, 0, 0);
        __atomic_store_n(&slot->guest_wait, 0, __ATOMIC_RELAXED);
        spin_ticks = g_spin_short_ticks;
    }
}

static int guest_timespec_is_zero(uint64_t ts_va) {
    if (ts_va == 0 || !in_guest_va(ts_va, 16)) return 0;
    uint64_t ts[2];
    return safe_copy_from_guest(ts_va, (uint8_t *)ts, 16) == 0 && ts[0] == 0 && ts[1] == 0;
}

static uint64_t spin_ticks_for_rpc(uint32_t op, uint64_t nr, uint64_t a2, uint64_t a3) {
    if (op != RPC_SYSCALL) {
        return g_spin_active_ticks;
    }
    switch (nr) {
    case SYS_epoll_pwait:
        return (a3 == 0) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_epoll_pwait2:
        return guest_timespec_is_zero(a3) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_ppoll:
        return guest_timespec_is_zero(a2) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_wait4:
        return (a2 & WNOHANG) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_waitid:
        return (a3 & WNOHANG) ? g_spin_active_ticks : g_spin_short_ticks;
    case SYS_pselect6:
    case SYS_rt_sigsuspend:
    case SYS_rt_sigtimedwait:
    case SYS_accept:
    case SYS_accept4:
    case SYS_io_getevents:
    case SYS_io_pgetevents:
        return g_spin_short_ticks;
    default:
        return g_spin_active_ticks;
    }
}

static int push_inline_in(struct NativeSlot *slot, size_t *in_used, uint64_t va, size_t len) {
    uint8_t idx = slot->inline_in_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 || len > NATIVE_INLINE_IN_MAX - *in_used) {
        return -1;
    }
    if (!in_guest_va(va, len)) return -1;
    size_t off = *in_used;
    if (safe_copy_from_guest(va, slot->inline_in + off, len) != 0) return -1;
    slot->inline_in_slices[idx].va = va;
    slot->inline_in_slices[idx].off = (uint16_t)off;
    slot->inline_in_slices[idx].len = (uint16_t)len;
    slot->inline_in_slices[idx]._pad = 0;
    slot->inline_in_cnt = (uint8_t)(idx + 1u);
    *in_used = off + len;
    return (int)off;
}

static void push_inline_out_cap(struct NativeSlot *slot, uint64_t va, size_t len) {
    uint8_t idx = slot->inline_out_cap_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 || len > NATIVE_INLINE_OUT_MAX) return;
    if (!in_guest_va(va, len)) return;
    if (safe_probe_writable(va, len) == 0) {
        slot->inline_out_caps[idx].va = va;
        slot->inline_out_caps[idx].off = 0;
        slot->inline_out_caps[idx].len = (uint16_t)len;
        slot->inline_out_caps[idx]._pad = 0;
        slot->inline_out_cap_cnt = (uint8_t)(idx + 1u);
    }
}

/* ---- Execute host action returned by core/kernel (shared by SIGSYS and Fast-SVC) ----
 * Returns 0 for normal return to next instruction (`regs->x[0]` updated),
 * or 1 if full register context was redirected (signal delivery, sigreturn, vfork parent). */
static int handle_rpc_loop_regs(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                uint32_t op, uint64_t nr,
                                uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5,
                                uint64_t kick_restart) {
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
    slot->inline_flags = 0;
    slot->inline_path_len = 0;
    slot->inline_in_cnt = 0;
    slot->inline_out_cap_cnt = 0;
    slot->inline_out_cnt = 0;
    if (op == RPC_SYSCALL) {
        size_t in_used = 0;
        if (nr == SYS_faccessat || nr == SYS_openat || nr == SYS_readlinkat ||
            nr == SYS_newfstatat || nr == SYS_statx || nr == SYS_faccessat2) {
            if (a1 >= NATIVE_GUEST_VA_MIN && a1 < NATIVE_GUEST_VA_LIMIT) {
                uint64_t rem = NATIVE_GUEST_VA_LIMIT - a1;
                size_t avail = (rem < NATIVE_INLINE_PATH_MAX) ? (size_t)rem : (size_t)NATIVE_INLINE_PATH_MAX;
                long plen = safe_copy_cstr_from_guest(a1, slot->inline_path, avail);
                if (plen >= 0 && plen < (long)NATIVE_INLINE_PATH_MAX) {
                    slot->inline_path_len = (uint16_t)plen;
                    slot->inline_flags |= INLINE_FLAG_PATH_VALID;
                }
            }
        }
        switch (nr) {
        case SYS_read:
        case SYS_pread64:
        case SYS_getdents64:
        case SYS_recvfrom:
            push_inline_out_cap(slot, a1, (size_t)a2);
            break;
        case SYS_write:
        case SYS_pwrite64:
        case SYS_sendto:
            push_inline_in(slot, &in_used, a1, (size_t)a2);
            break;
        case SYS_fstat:
            push_inline_out_cap(slot, a1, 128);
            break;
        case SYS_newfstatat:
            push_inline_out_cap(slot, a2, 128);
            break;
        case SYS_statx:
            push_inline_out_cap(slot, a4, 256);
            break;
        case SYS_readlinkat:
            push_inline_out_cap(slot, a2, (size_t)a3);
            break;
        case SYS_getcwd:
            push_inline_out_cap(slot, a0, (size_t)a1);
            break;
        case SYS_statfs:
        case SYS_fstatfs:
            push_inline_out_cap(slot, a1, 120);
            break;
        case SYS_ppoll:
            if (a1 > 0 && a1 <= 64) {
                size_t bytes = (size_t)a1 * 8u;
                push_inline_in(slot, &in_used, a0, bytes);
                push_inline_out_cap(slot, a0, bytes);
            }
            break;
        case SYS_sendmsg: {
            int hdr_off = push_inline_in(slot, &in_used, a1, sizeof(struct k_msghdr));
            if (hdr_off >= 0) {
                struct k_msghdr mh;
                __builtin_memcpy(&mh, slot->inline_in + hdr_off, sizeof(mh));
                if (mh.msg_iovlen == 1 && mh.msg_iov != 0) {
                    int iv_off = push_inline_in(slot, &in_used, (uint64_t)(uintptr_t)mh.msg_iov, 16);
                    if (iv_off >= 0) {
                        uint64_t base = 0, ilen = 0;
                        __builtin_memcpy(&base, slot->inline_in + iv_off, 8);
                        __builtin_memcpy(&ilen, slot->inline_in + iv_off + 8, 8);
                        if (ilen <= 1536) {
                            push_inline_in(slot, &in_used, base, (size_t)ilen);
                        }
                    }
                }
                if (mh.msg_control != 0 && mh.msg_controllen <= 256) {
                    push_inline_in(slot, &in_used, (uint64_t)(uintptr_t)mh.msg_control,
                                   (size_t)mh.msg_controllen);
                }
            }
            break;
        }
        case SYS_recvmsg: {
            int hdr_off = push_inline_in(slot, &in_used, a1, sizeof(struct k_msghdr));
            if (hdr_off >= 0) {
                struct k_msghdr mh;
                __builtin_memcpy(&mh, slot->inline_in + hdr_off, sizeof(mh));
                push_inline_out_cap(slot, a1, sizeof(struct k_msghdr));
                if (mh.msg_iovlen == 1 && mh.msg_iov != 0) {
                    int iv_off = push_inline_in(slot, &in_used, (uint64_t)(uintptr_t)mh.msg_iov, 16);
                    if (iv_off >= 0) {
                        uint64_t base = 0, ilen = 0;
                        __builtin_memcpy(&base, slot->inline_in + iv_off, 8);
                        __builtin_memcpy(&ilen, slot->inline_in + iv_off + 8, 8);
                        if (ilen <= 3072) {
                            push_inline_out_cap(slot, base, (size_t)ilen);
                        }
                    }
                }
            }
            break;
        }
        case SYS_ioctl: {
            uint32_t dir = (uint32_t)((a1 >> 30) & 3u);
            size_t sz = (size_t)((a1 >> 16) & 0x3fffu);
            uint32_t tn = (uint32_t)(a1 & 0xffffu);
            int req_off = -1;
            if ((dir & 1u) != 0) {
                req_off = push_inline_in(slot, &in_used, a2, sz);
                if (req_off >= 0) {
                    if (tn == IOCTL_VIRTGPU_EXECBUFFER && sz >= 28) {
                        uint32_t clen = 0, handles = 0;
                        uint64_t cptr = 0, hptr = 0;
                        __builtin_memcpy(&clen, slot->inline_in + req_off + 4, 4);
                        __builtin_memcpy(&cptr, slot->inline_in + req_off + 8, 8);
                        __builtin_memcpy(&hptr, slot->inline_in + req_off + 16, 8);
                        __builtin_memcpy(&handles, slot->inline_in + req_off + 24, 4);
                        push_inline_in(slot, &in_used, cptr, clen);
                        if (handles <= 64) {
                            push_inline_in(slot, &in_used, hptr, (size_t)handles * 4u);
                        }
                    } else if (tn == IOCTL_VIRTGPU_RESOURCE_CREATE && sz >= 40) {
                        uint32_t clen = 0;
                        uint64_t cptr = 0;
                        __builtin_memcpy(&clen, slot->inline_in + req_off + 28, 4);
                        __builtin_memcpy(&cptr, slot->inline_in + req_off + 32, 8);
                        push_inline_in(slot, &in_used, cptr, clen);
                    }
                }
            }
            if ((dir & 2u) != 0) {
                push_inline_out_cap(slot, a2, sz);
                if (tn == IOCTL_SYNC_IOC_FILE_INFO && req_off >= 0 && sz >= 56) {
                    uint32_t nfences = 0;
                    uint64_t fptr = 0;
                    __builtin_memcpy(&nfences, slot->inline_in + req_off + 40, 4);
                    __builtin_memcpy(&fptr, slot->inline_in + req_off + 48, 8);
                    if (nfences > 0 && fptr != 0) {
                        push_inline_out_cap(slot, fptr, 80);
                    }
                }
            }
            break;
        }
        default:
            break;
        }
    }
    save_regs_to_slot(slot, regs);

    uint64_t spin_ticks = spin_ticks_for_rpc(op, nr, a2, a3);
    for (;;) {
        rpc_exchange(slot, spin_ticks);
        spin_ticks = g_spin_active_ticks;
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
                uint8_t ocnt = slot->inline_out_cnt;
                if (ocnt > NATIVE_INLINE_MAX_SLICES) ocnt = NATIVE_INLINE_MAX_SLICES;
                for (uint8_t i = 0; i < ocnt; i++) {
                    uint64_t ova = slot->inline_out_slices[i].va;
                    uint16_t ooff = slot->inline_out_slices[i].off;
                    uint16_t olen = slot->inline_out_slices[i].len;
                    if (olen > 0 && (uint32_t)ooff + (uint32_t)olen <= NATIVE_INLINE_OUT_MAX) {
                        if (!in_guest_va(ova, olen) ||
                            safe_copy_to_guest(ova, slot->inline_out + ooff, olen) != 0) {
                            ret = (uint64_t)(-EFAULT);
                            break;
                        }
                    }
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
            tls_map_unregister(tctx);
            __atomic_fetch_sub(&g_thread_count, 1u, __ATOMIC_ACQ_REL);
            /* Wake pthread_join waiter directly on host futex if clear_child_tid is set */
            if (aux0 != 0 && in_guest_va(aux0, 4) && (aux0 & 3ULL) == 0) {
                __atomic_store_n((uint32_t *)aux0, 0, __ATOMIC_RELEASE);
                sc6(SYS_futex, (long)aux0, FUTEX_WAKE, 1, 0, 0, 0);
            }
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            sc1(SYS_exit, 0);
            for (;;) {}
        }

        if (action == ACT_EXIT_GROUP) {
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            sc1(SYS_exit_group, 0);
            for (;;) {}
        }

        if (action == ACT_MAP_FD) {
            /* aux0=addr, aux1=len, aux2=off, aux3=flags, aux4=record_seq, aux_u32=prot|MAP_FD_FLAG_* */
            uint64_t map_seq = slot->aux4;
            uint8_t dummy = 0;
            int recv_fd = -1;
            int nfds = 0;
            lock_acquire(&g_ctrl_lock);
            long rr = recv_ctrl(&dummy, 1, &recv_fd, 1, &nfds);
            lock_release(&g_ctrl_lock);

            long map_res = -EIO;
            uint64_t mlen = page_up(aux1);
            if (rr >= 0 && nfds == 1 && recv_fd >= 0) {
                uint32_t prot = aux_u32 & 7u;
                int is_exec_memfd = (aux_u32 & MAP_FD_FLAG_EXEC_MEMFD) != 0;
                lock_acquire(&g_mem_lock);
                if (is_exec_memfd && (prot & PROT_EXEC) != 0 && (aux3 & MAP_PRIVATE) != 0) {
                    /* Fast zero-copy path: sealed memfd already holds segment bytes at offset 0.
                     * Attempt direct PROT_EXEC mmap; if Android 17 SELinux denies it, fall back
                     * cleanly to anonymous pread_all from the memfd and latch g_memfd_exec_blocked. */
                    int tried_direct = 0;
                    if (!__atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED)) {
                        tried_direct = 1;
                        map_res = map_guest_region_locked(aux0, mlen, prot, (uint32_t)aux3,
                                                          recv_fd, 0);
                    }
                    if (!tried_direct || map_res == -EACCES || map_res == -EPERM) {
                        if (tried_direct &&
                            __atomic_exchange_n(&g_memfd_exec_blocked, 1u, __ATOMIC_RELAXED) == 0) {
                            debug_err("appine_native_guest: memfd PROT_EXEC denied by SELinux, using anon fallback\n");
                        }
                        uint32_t aflags = ((uint32_t)aux3 & (MAP_FIXED | MAP_FIXED_NOREPLACE)) |
                                          MAP_PRIVATE | MAP_ANONYMOUS;
                        map_res = map_guest_region_locked(aux0, mlen, PROT_READ | PROT_WRITE,
                                                          aflags, -1, 0);
                        lock_release(&g_mem_lock);
                        if (map_res >= 0) {
                            long pr = pread_all(recv_fd, (uint8_t *)map_res, aux1, 0);
                            if (pr < 0) {
                                lock_acquire(&g_mem_lock);
                                sc2(SYS_munmap, map_res, (long)mlen);
                                free_va_record_locked((uint64_t)map_res, mlen);
                                lock_release(&g_mem_lock);
                                map_res = pr;
                            } else {
                                clear_icache((uint64_t)map_res, mlen);
                                if (prot != (PROT_READ | PROT_WRITE)) {
                                    sc3(SYS_mprotect, map_res, (long)mlen, (long)prot);
                                }
                            }
                        }
                    } else {
                        lock_release(&g_mem_lock);
                    }
                } else if ((prot & PROT_EXEC) != 0 && (aux3 & MAP_PRIVATE) != 0) {
                    /* Android 17 SELinux forbids PROT_EXEC mmap on app_data_file:
                     * map anonymous RW below 256 GiB, pread file contents, patch SVC #0, then mprotect! */
                    uint32_t aflags = ((uint32_t)aux3 & (MAP_FIXED | MAP_FIXED_NOREPLACE)) |
                                      MAP_PRIVATE | MAP_ANONYMOUS;
                    map_res = map_guest_region_locked(aux0, mlen, PROT_READ | PROT_WRITE,
                                                      aflags, -1, 0);
                    lock_release(&g_mem_lock);
                    if (map_res >= 0) {
                        long pr = pread_all(recv_fd, (uint8_t *)map_res, aux1, aux2);
                        if (pr < 0) {
                            lock_acquire(&g_mem_lock);
                            sc2(SYS_munmap, map_res, (long)mlen);
                            free_va_record_locked((uint64_t)map_res, mlen);
                            lock_release(&g_mem_lock);
                            map_res = pr;
                        } else {
                            if ((aux_u32 & MAP_FD_FLAG_NO_REWRITE) == 0) {
                                patch_elf_exec_segment(recv_fd, (uint64_t)map_res,
                                                       (uint64_t)map_res,
                                                       (uint64_t)map_res + mlen,
                                                       aux2, (uint64_t)pr);
                            }
                            clear_icache((uint64_t)map_res, mlen);
                            if (prot != (PROT_READ | PROT_WRITE)) {
                                sc3(SYS_mprotect, map_res, (long)mlen, (long)prot);
                            }
                        }
                    }
                } else {
                    map_res = map_guest_region_locked(aux0, mlen, prot, (uint32_t)aux3,
                                                      recv_fd, aux2);
                    if (map_res >= 0 && (aux_u32 & MAP_FD_FLAG_PINNED) != 0) {
                        pinned_va_add_locked((uint64_t)map_res, mlen);
                    }
                    lock_release(&g_mem_lock);
                }
                sc1(SYS_close, recv_fd);
            }
            if ((aux_u32 & MAP_FD_FLAG_ACK_VA) != 0) {
                op = RPC_MAP_DONE;
                slot->op = RPC_MAP_DONE;
                slot->aux0 = (uint64_t)map_res;
                slot->aux1 = mlen;
                continue;
            }
            if (map_seq != 0) {
                slot->last_map_va = (uint64_t)map_res;
                slot->last_map_len = mlen;
                __atomic_store_n(&slot->last_map_seq, map_seq, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)map_res;
            return force_jump;
        }

        if (action == ACT_MAP_ANON) {
            lock_acquire(&g_mem_lock);
            long map_res = map_guest_region_locked(aux0, aux1, aux_u32 & 7u,
                                                   (uint32_t)aux3 | MAP_ANONYMOUS, -1, 0);
            lock_release(&g_mem_lock);
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)map_res;
            return force_jump;
        }

        if (action == ACT_CLONE_THREAD) {
            /* aux_u32 = child_slot_idx, aux0 = child_sp (0=inherit), aux1 = child_tls,
             * aux2 = guest_clone_flags, aux3 = is_vfork, ret = child_vtid */
            uint32_t cslot = aux_u32;
            struct ThreadCtx *cctx = alloc_altstack_for_slot(cslot);
            if (!cctx) {
                __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
                regs->x[0] = (uint64_t)(-ENOMEM);
                return force_jump;
            }
            /* Ensure calling thread's current TLS is registered before moving to multi-threaded mode */
            if (tctx->registered_tls == 0 && regs->tpidr > TLS_TOMBSTONE) {
                tls_map_register(tctx, regs->tpidr);
            }
            cctx->slot_idx = cslot;
            cctx->ready_flag = 0;
            cctx->guest_tid = (int32_t)ret;
            cctx->pending_kick = 0;

            cctx->start_regs = *regs;
            cctx->start_regs.x[0] = 0;
            cctx->start_regs.sp = (aux0 != 0) ? aux0 : regs->sp;
            if (aux2 & CLONE_SETTLS) {
                cctx->start_regs.tpidr = aux1;
                tls_map_register(cctx, aux1);
            } else {
                __atomic_store_n(&g_tls_unique, 0, __ATOMIC_RELEASE);
            }

            __atomic_fetch_add(&g_thread_count, 1u, __ATOMIC_ACQ_REL);
            void *tramp_top = (void *)((uint8_t *)cctx + NATIVE_ALTSTACK_SIZE);
            uint64_t hflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
            long tid_rc = host_clone_thread(hflags, tramp_top, clone_child_entry, cctx);
            if (tid_rc < 0) {
                tls_map_unregister(cctx);
                __atomic_fetch_sub(&g_thread_count, 1u, __ATOMIC_ACQ_REL);
                __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
                regs->x[0] = (uint64_t)tid_rc;
                return force_jump;
            }
            /* Wait briefly for child host thread to finish reading start_regs and set host_tid */
            while (__atomic_load_n(&cctx->ready_flag, __ATOMIC_ACQUIRE) == 0) {
                sc6(SYS_futex, (long)&cctx->ready_flag, FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                    0, 0, 0, 0);
            }
            if (aux3 != 0) {
                /* CLONE_VFORK: child may overwrite parent's guest stack below sp, so resume parent
                 * via jump_guest_regs from host-stack `regs` instead of reading guest stub frame! */
                force_jump = 1;
                op = RPC_VFORK_WAIT;
                slot->op = RPC_VFORK_WAIT;
                slot->aux0 = (uint64_t)tid_rc;
                continue;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = ret;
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

            if (rr < 0 || nfds != 2 || rfds[0] < 0 || rfds[1] < 0) {
                if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
                if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
                op = RPC_FORK_DONE;
                slot->op = RPC_FORK_DONE;
                slot->aux0 = (uint64_t)(-EAGAIN);
                continue;
            }
            int child_shm_fd = rfds[0];
            int child_ctrl_fd = rfds[1];

            /* Acquire locks around fork() so child inherits unlocked state cleanly */
            lock_acquire(&g_mem_lock);
            lock_acquire(&g_ctrl_lock);
            lock_acquire(&g_tls_lock);
            long fpid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (fpid == 0) {
                /* ---- Child process ---- */
                g_tls_lock = 0;
                g_mem_lock = 0;
                g_ctrl_lock = 0;
                /* Do NOT die if parent helper exits on execve; NativeProc::drop reaps us cleanly. */
                sc6(SYS_prctl, PR_SET_PDEATHSIG, 0, 0, 0, 0, 0);

                /* Unmap parent's shm, switch fds 3 and 4 to child's shm and ctrl */
                struct NativeShm *old_shm = g_shm;
                sc2(SYS_munmap, (long)old_shm, (long)page_up(sizeof(struct NativeShm)));

                /* Move child_shm_fd -> 3 and child_ctrl_fd -> 4 safely (handle collisions) */
                int tmp_ctrl = child_ctrl_fd;
                if (tmp_ctrl == NATIVE_FD_SHM) {
                    tmp_ctrl = (int)sc3(SYS_dup3, child_ctrl_fd, 10, 0);
                    sc1(SYS_close, child_ctrl_fd);
                }
                if (child_shm_fd != NATIVE_FD_SHM) {
                    sc3(SYS_dup3, child_shm_fd, NATIVE_FD_SHM, 0);
                    sc1(SYS_close, child_shm_fd);
                }
                if (tmp_ctrl != NATIVE_FD_CTRL) {
                    sc3(SYS_dup3, tmp_ctrl, NATIVE_FD_CTRL, 0);
                    sc1(SYS_close, tmp_ctrl);
                }
                sc3(SYS_close_range, 5, ~0U, 0);

                long m = sc6(SYS_mmap, 0, (long)page_up(sizeof(struct NativeShm)),
                             PROT_READ | PROT_WRITE, MAP_SHARED, NATIVE_FD_SHM, 0);
                if (m < 0) sc1(SYS_exit_group, 125);
                g_shm = (struct NativeShm *)m;

                /* Clear stale altstack and TLS entries from other parent threads */
                for (uint32_t i = 0; i < NATIVE_MAX_SLOTS; i++) {
                    if (g_altstacks[i] != tctx) g_altstacks[i] = (struct ThreadCtx *)0;
                }
                tctx->slot_idx = 0;
                tctx->pending_kick = 0;
                tctx->registered_tls = 0;
                g_altstacks[0] = tctx;
                memset(g_tls_map, 0, sizeof(g_tls_map));
                __atomic_store_n(&g_thread_count, 1u, __ATOMIC_RELEASE);
                __atomic_store_n(&g_tls_unique, 1u, __ATOMIC_RELEASE);

                int32_t cpid = (int32_t)sc1(SYS_getpid, 0);
                int32_t ctid = (int32_t)sc1(SYS_gettid, 0);
                tctx->alive_tid = ctid;
                sc1(SYS_set_tid_address, (long)&tctx->alive_tid);

                slot = &g_shm->slots[0];
                slot->host_tid = ctid;
                slot->op = RPC_FORK_DONE;
                slot->aux0 = (uint64_t)(uint32_t)cpid;
                slot->aux1 = (uint64_t)(uint32_t)ctid;
                op = RPC_FORK_DONE;
                continue;
            }
            /* ---- Parent process ---- */
            lock_release(&g_tls_lock);
            lock_release(&g_ctrl_lock);
            lock_release(&g_mem_lock);
            sc1(SYS_close, child_shm_fd);
            sc1(SYS_close, child_ctrl_fd);

            op = RPC_FORK_DONE;
            slot->op = RPC_FORK_DONE;
            slot->aux0 = (uint64_t)fpid;
            continue;
        }

        /* Unknown action: resume safely */
        __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
        return force_jump;
    }
}

/* ---- Helper-local mprotect with Android 17 SELinux PROT_EXEC fallback ---- */
static long handle_mprotect(uint64_t addr, uint64_t len, uint64_t prot) {
    if ((addr & (PAGE_SIZE - 1ULL)) != 0) return -EINVAL;
    if (len == 0) return 0;
    uint64_t alen = page_up(len);
    if (!in_guest_va(addr, alen)) return -ENOMEM;
    uint32_t p = (uint32_t)(prot & 7ULL);
    long r = sc3(SYS_mprotect, (long)addr, (long)alen, (long)p);
    if (r == -EACCES && (p & PROT_EXEC) != 0) {
        /* Copy-to-anonymous fallback when SELinux denies PROT_EXEC on an app_data_file mapping */
        long tmp = sc6(SYS_mmap, 0, (long)alen, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tmp < 0) return r;
        memcpy((void *)tmp, (const void *)addr, (size_t)alen);
        long rm = sc6(SYS_mmap, (long)addr, (long)alen, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (rm == (long)addr) {
            memcpy((void *)addr, (const void *)tmp, (size_t)alen);
            clear_icache(addr, alen);
            r = sc3(SYS_mprotect, (long)addr, (long)alen, (long)p);
        }
        sc2(SYS_munmap, tmp, (long)alen);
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
                          uint64_t flags, uint64_t new_addr) {
    if (!in_guest_va(old_addr, page_up(old_size))) return -EFAULT;
    uint64_t new_len = page_up(new_size);
    if (new_len == 0) return -EINVAL;
    if (flags & MREMAP_FIXED) {
        if (!in_guest_va(new_addr, new_len)) return -ENOMEM;
        return sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
                   (long)flags, (long)new_addr, 0);
    }
    /* Try in-place first */
    long r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
                 (long)(flags & ~(uint64_t)MREMAP_MAYMOVE), 0, 0);
    if (r >= 0 && (uint64_t)r < NATIVE_GUEST_VA_LIMIT) {
        return r;
    }
    if ((flags & MREMAP_MAYMOVE) == 0) return r;

    /* Reserve a destination VA strictly below 256 GiB, then MREMAP_FIXED into it */
    lock_acquire(&g_mem_lock);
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
        free_va_record_locked(old_addr, page_up(old_size));
    }
    lock_release(&g_mem_lock);
    return r;
}

/* ---- Unified helper-local fast syscall dispatcher (zero cross-process RPC) ----
 * Returns:
 *   0 = not handled locally (caller must send RPC_SYSCALL)
 *   1 = handled locally, *ret_out holds guest x0
 *   2 = handled locally, returned -EINTR -> caller must run RPC_KICK (*kick_restart_out set) */
static int try_local_syscall(struct ThreadCtx *tctx, uint64_t nr,
                             uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5,
                             uint64_t *ret_out, uint64_t *kick_restart_out) {
    *kick_restart_out = 0;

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
        long r = sc6(SYS_futex, (long)a0, (long)a1, (long)a2, (long)a3, (long)a4, (long)a5);
        *ret_out = (uint64_t)r;
        if (r == -EINTR) {
            uint32_t cmd = (uint32_t)a1 & (uint32_t)FUTEX_CMD_MASK;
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
        lock_acquire(&g_mem_lock);
        long r = map_guest_region_locked(a0, a1, (uint32_t)(a2 & 7ULL), (uint32_t)a3, -1, 0);
        lock_release(&g_mem_lock);
        *ret_out = (uint64_t)r;
        return 1;
    }

    if (nr == SYS_munmap) {
        if ((a0 & (PAGE_SIZE - 1ULL)) != 0 || a1 == 0) {
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        uint64_t alen = page_up(a1);
        if (!in_guest_va(a0, alen)) {
            *ret_out = (uint64_t)(-EINVAL);
            return 1;
        }
        lock_acquire(&g_mem_lock);
        long r = sc2(SYS_munmap, (long)a0, (long)alen);
        int notify_kernel = 0;
        if (r == 0) {
            free_va_record_locked(a0, alen);
            islands_cleanup_on_munmap_locked(a0, alen);
            notify_kernel = pinned_va_overlaps_and_trim_locked(a0, alen);
        }
        lock_release(&g_mem_lock);
        if (notify_kernel) {
            /* Let core/kernel release pinned Arc<dyn Mapping> / VMA label for this range */
            return 0;
        }
        *ret_out = (uint64_t)r;
        return 1;
    }

    if (nr == SYS_mprotect) {
        *ret_out = (uint64_t)handle_mprotect(a0, a1, a2);
        return 1;
    }

    if (nr == SYS_brk) {
        *ret_out = (uint64_t)handle_brk(a0);
        return 1;
    }

    if (nr == SYS_mremap) {
        *ret_out = (uint64_t)handle_mremap(a0, a1, a2, a3, a4);
        return 1;
    }

    if (nr == SYS_madvise) {
        if (a1 == 0) {
            *ret_out = 0;
            return 1;
        }
        uint64_t alen = page_up(a1);
        if (!in_guest_va(a0, alen)) {
            *ret_out = (uint64_t)(-ENOMEM);
            return 1;
        }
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
    int jumped = 0;

    int local = try_local_syscall(tctx, nr, a0, a1, a2, a3, a4, a5, &local_ret, &kick_restart);
    if (local == 1) {
        regs->x[0] = local_ret;
    } else if (local == 2) {
        regs->x[0] = local_ret;
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_KICK, nr, a0, a1, a2, a3, a4, a5, kick_restart);
    } else {
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_SYSCALL, nr, a0, a1, a2, a3, a4, a5, 0);
    }

    /* Check if an async SIGUSR2 arrived while we were inside fast_svc_dispatch */
    if (!jumped && __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL) != 0) {
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0);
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
    int local = try_local_syscall(tctx, nr, a0, a1, a2, a3, a4, a5, &local_ret, &kick_restart);
    if (local == 1) {
        uc->mcontext.regs[0] = local_ret;
        return;
    }

    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    if (local == 2) {
        regs.x[0] = local_ret;
        handle_rpc_loop_regs(tctx, &regs, RPC_KICK, nr, a0, a1, a2, a3, a4, a5, kick_restart);
    } else {
        handle_rpc_loop_regs(tctx, &regs, RPC_SYSCALL, nr, a0, a1, a2, a3, a4, a5, 0);
    }
    regs_to_ucontext(&regs, uc);
}

/* ---- SIGUSR2 kick handler (asynchronous signals / kill from core/kernel) ---- */
static void sigusr2_handler(int sig, void *si_ptr, void *uc_ptr) {
    (void)sig;
    (void)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    struct ThreadCtx *tctx = current_tctx();
    /* If helper code was running (e.g. fast_svc_dispatch or host futex), record pending_kick
     * and return so any blocking host futex/sleep wakes up with EINTR! */
    if (uc->mcontext.pc >= NATIVE_GUEST_VA_LIMIT) {
        __atomic_store_n(&tctx->pending_kick, 1u, __ATOMIC_RELEASE);
        return;
    }
    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    handle_rpc_loop_regs(tctx, &regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0);
    regs_to_ucontext(&regs, uc);
}

/* ---- Synchronous fault handler (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP) ---- */
static void fault_handler(int sig, void *si_ptr, void *uc_ptr) {
    struct k_siginfo *si = (struct k_siginfo *)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    /* Recover cleanly from expected guest-pointer faults inside safe_copy_* helpers. */
    if ((sig == SIGSEGV || sig == SIGBUS) &&
        uc->mcontext.pc >= (uint64_t)(uintptr_t)&uaccess_safe_start &&
        uc->mcontext.pc < (uint64_t)(uintptr_t)&uaccess_safe_end) {
        uc->mcontext.pc = (uint64_t)(uintptr_t)&uaccess_fault_resume;
        return;
    }
    if (uc->mcontext.pc >= NATIVE_GUEST_VA_LIMIT) {
        debug_err("appine_native_guest: fatal host fault inside helper\n");
        sc1(SYS_exit_group, 128 + sig);
        for (;;) {}
    }
    struct ThreadCtx *tctx = current_tctx();
    uint64_t esr = ucontext_read_esr(uc);
    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    handle_rpc_loop_regs(tctx, &regs, RPC_FAULT, (uint64_t)sig,
                         si->si_addr, (uint64_t)(int64_t)si->si_code, esr, 0, 0, 0, 0);
    regs_to_ucontext(&regs, uc);
}

static void install_signal_handlers(void) {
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

    /* Synchronous guest fault handlers */
    sa.handler = fault_handler;
    sa.mask = 0;
    sc4(SYS_rt_sigaction, SIGSEGV, (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGBUS,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGILL,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGFPE,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGTRAP, (long)&sa, 0, 8);
}

static long install_seccomp_ip_filter(void) {
    /* 4-instruction BPF filter:
     *   0: A = seccomp_data.instruction_pointer_hi32 (offset 12 on LE arm64)
     *   1: if A >= 0x40 -> jump +1 (ALLOW), else jump +0 (TRAP)
     *   2: return SECCOMP_RET_TRAP
     *   3: return SECCOMP_RET_ALLOW
     */
    struct k_sock_filter filter[4];
    /* BPF_LD | BPF_W | BPF_ABS = 0x20 */
    filter[0].code = 0x20; filter[0].jt = 0; filter[0].jf = 0; filter[0].k = 12;
    /* BPF_JMP | BPF_JGE | BPF_K = 0x35 */
    filter[1].code = 0x35; filter[1].jt = 1; filter[1].jf = 0; filter[1].k = NATIVE_GUEST_VA_HI32;
    /* BPF_RET | BPF_K = 0x06 */
    filter[2].code = 0x06; filter[2].jt = 0; filter[2].jf = 0; filter[2].k = SECCOMP_RET_TRAP;
    filter[3].code = 0x06; filter[3].jt = 0; filter[3].jf = 0; filter[3].k = SECCOMP_RET_ALLOW;

    struct k_sock_fprog prog;
    memset(&prog, 0, sizeof(prog));
    prog.len = 4;
    prog.filter = filter;

    long rc = sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0);
    if (rc < 0) return rc;
    return sc3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, (long)&prog);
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

static void guest_bootstrap_and_run(uint64_t hwcap, uint64_t hwcap2, uint64_t host_vdso) {
    g_has_sme = (hwcap2 & HWCAP2_SME_BIT) ? 1u : 0u;
    g_thread_count = 1u;
    g_tls_unique = 1u;
    uint64_t cntfrq = read_cntfrq();
    if (cntfrq == 0) cntfrq = 19200000ULL;
    g_spin_active_ticks = (cntfrq * 150ULL) / 1000000ULL;
    g_spin_short_ticks = (cntfrq * 5ULL) / 1000000ULL;
    if (g_spin_active_ticks < 64ULL) g_spin_active_ticks = 64ULL;
    if (g_spin_short_ticks < 8ULL) g_spin_short_ticks = 8ULL;

    /* Die immediately if parent (Appine or Zygote) dies unexpectedly (cleared in forked children). */
    sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);
    /* Allow parent/grandparent Appine process to call process_vm_readv/writev */
    sc6(SYS_prctl, PR_SET_PTRACER, (long)PR_SET_PTRACER_ANY, 0, 0, 0, 0);

    /* Map shared memory ring (fd 3) above NATIVE_GUEST_VA_LIMIT */
    long shm_map = sc6(SYS_mmap, 0, (long)page_up(sizeof(struct NativeShm)),
                       PROT_READ | PROT_WRITE, MAP_SHARED, NATIVE_FD_SHM, 0);
    if (shm_map < 0 || (uint64_t)shm_map < NATIVE_GUEST_VA_LIMIT) {
        debug_err("appine_native_guest: shm mmap failed or below 256 GiB\n");
        sc1(SYS_exit_group, 120);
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
        sc1(SYS_exit_group, 121);
    }

    /* Process bootstrap commands until BOOT_CMD_GO */
    uint64_t entry = 0, guest_sp = 0, sigret_va = NATIVE_SIGRET_STUB_VA;
    int32_t guest_tid = 0;
    uint64_t prev_seg_end = 0;
    uint32_t prev_seg_prot = 0;

    for (;;) {
        struct BootMsg msg;
        int recv_fd = -1;
        int nfds = 0;
        long rr = recv_ctrl(&msg, sizeof(msg), &recv_fd, 1, &nfds);
        if (rr != (long)sizeof(msg)) {
            if (recv_fd >= 0) sc1(SYS_close, recv_fd);
            sc1(SYS_exit_group, 122);
        }

        if (msg.cmd == BOOT_CMD_MAP_SEG) {
            int32_t st = 0;
            uint64_t seg_start = msg.vaddr & PAGE_MASK;
            uint64_t seg_end = page_up(msg.vaddr + msg.memsz);
            uint64_t seg_len = seg_end - seg_start;
            /* Must set before patch_elf_exec_segment() runs during BOOT_CMD_MAP_SEG (before BOOT_CMD_GO). */
            if ((msg.aux0 & BOOT_GO_FLAG_FAST_SVC) != 0) {
                g_fast_svc_enabled = 1u;
            }
            if (!in_guest_va(seg_start, seg_len)) {
                st = -ENOMEM;
            } else {
                /* Preserve bytes from a preceding PT_LOAD if two segments share a 4 KiB page. */
                int shares_first = (seg_start < prev_seg_end &&
                                    seg_start + PAGE_SIZE == prev_seg_end);
                if (shares_first) {
                    long mp = sc3(SYS_mprotect, (long)seg_start, (long)PAGE_SIZE,
                                  PROT_READ | PROT_WRITE);
                    if (mp < 0) st = (int32_t)mp;
                    if (st == 0 && seg_end > prev_seg_end) {
                        long m = sc6(SYS_mmap, (long)prev_seg_end, (long)(seg_end - prev_seg_end),
                                     PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                        if (m != (long)prev_seg_end) st = (m < 0) ? (int32_t)m : -ENOMEM;
                    }
                } else {
                    long m = sc6(SYS_mmap, (long)seg_start, (long)seg_len,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                    if (m != (long)seg_start) st = (m < 0) ? (int32_t)m : -ENOMEM;
                }
                if (st == 0 && msg.filesz > 0) {
                    if (nfds != 1 || recv_fd < 0) {
                        st = -EINVAL;
                    } else {
                        long pr = pread_all(recv_fd, (uint8_t *)msg.vaddr, msg.filesz, msg.file_off);
                        if (pr < 0) st = (int32_t)pr;
                    }
                }
                if (st == 0) {
                    uint32_t prot = msg.prot & 7u;
                    uint32_t first_prot = shares_first ? (prot | prev_seg_prot) : prot;
                    if ((prot & PROT_EXEC) != 0 && msg.filesz > 0 && recv_fd >= 0 &&
                        (msg.aux0 & BOOT_GO_FLAG_FAST_SVC) != 0) {
                        patch_elf_exec_segment(recv_fd, msg.vaddr, seg_start, seg_end,
                                               msg.file_off, msg.filesz);
                    }
                    if ((first_prot | prot) & PROT_EXEC) {
                        clear_icache(seg_start, seg_len);
                    }
                    if (shares_first) {
                        long mp1 = sc3(SYS_mprotect, (long)seg_start, (long)PAGE_SIZE,
                                       (long)first_prot);
                        if (mp1 < 0) st = (int32_t)mp1;
                        if (st == 0 && seg_end > prev_seg_end &&
                            prot != (PROT_READ | PROT_WRITE)) {
                            long mp2 = sc3(SYS_mprotect, (long)prev_seg_end,
                                           (long)(seg_end - prev_seg_end), (long)prot);
                            if (mp2 < 0) st = (int32_t)mp2;
                        }
                    } else if (prot != (PROT_READ | PROT_WRITE)) {
                        long mp = sc3(SYS_mprotect, (long)seg_start, (long)seg_len, (long)prot);
                        if (mp < 0) st = (int32_t)mp;
                    }
                    prev_seg_end = seg_end;
                    prev_seg_prot = prot;
                }
            }
            if (recv_fd >= 0) sc1(SYS_close, recv_fd);
            send_ctrl(&st, sizeof(st));
            if (st < 0) sc1(SYS_exit_group, 123);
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
            send_ctrl(&st, sizeof(st));
            if (st < 0) sc1(SYS_exit_group, 123);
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
            if (msg.aux1 != 0) sigret_va = msg.aux1;
            g_fast_svc_enabled = (msg.prot & BOOT_GO_FLAG_FAST_SVC) ? 1u : 0u;
            break;
        }

        if (recv_fd >= 0) sc1(SYS_close, recv_fd);
        sc1(SYS_exit_group, 124);
    }

    /* Map 4 KiB guest rt_sigreturn stub page (< 256 GiB) */
    long stub = sc6(SYS_mmap, (long)sigret_va, (long)PAGE_SIZE,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (stub != (long)sigret_va) {
        int32_t st = -ENOMEM;
        send_ctrl(&st, sizeof(st));
        sc1(SYS_exit_group, 125);
    }
    size_t stub_len = (size_t)(guest_sigret_stub_end - guest_sigret_stub_start);
    memcpy((void *)sigret_va, guest_sigret_stub_start, stub_len);
    clear_icache(sigret_va, PAGE_SIZE);
    sc3(SYS_mprotect, (long)sigret_va, (long)PAGE_SIZE, PROT_READ | PROT_EXEC);

    /* Allocate 256 KiB aligned sigaltstack for thread 0 */
    struct ThreadCtx *t0 = alloc_altstack_for_slot(0);
    if (!t0) {
        int32_t st = -ENOMEM;
        send_ctrl(&st, sizeof(st));
        sc1(SYS_exit_group, 125);
    }
    t0->alive_tid = hello.host_tid;
    t0->guest_tid = guest_tid;
    sc1(SYS_set_tid_address, (long)&t0->alive_tid);
    register_altstack(t0);

    g_shm->slots[0].host_tid = hello.host_tid;
    g_shm->slots[0].guest_tid = guest_tid;
    __atomic_store_n(&g_shm->slots[0].state, SLOT_IDLE, __ATOMIC_RELEASE);

    install_signal_handlers();

    long sec_rc = install_seccomp_ip_filter();
    int32_t go_st = (int32_t)sec_rc;
    send_ctrl(&go_st, sizeof(go_st));
    if (sec_rc < 0) {
        sc1(SYS_exit_group, 126);
    }

    /* Jump into guest ARM64 code natively! */
    enter_guest_initial(entry, guest_sp);
}

/* Single-threaded ~2 MB Zygote loop: forks fresh helpers in <0.3 ms without execve(). */
static void zygote_loop(uint64_t hwcap, uint64_t hwcap2, uint64_t host_vdso) {
    sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);

    /* Auto-reap all spawned guest helpers immediately on exit (zero host zombies). */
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
            sc1(SYS_exit_group, 0);
        }
        if (rr != (long)sizeof(req) || req.magic != ZYGOTE_MAGIC ||
            req.cmd != ZYGOTE_CMD_SPAWN || nfds != 2 || rfds[0] < 0 || rfds[1] < 0) {
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            struct ZygoteResp err_resp = { -1, EINVAL };
            send_ctrl(&err_resp, sizeof(err_resp));
            continue;
        }

        int shm_fd = rfds[0];
        int ctrl_fd = rfds[1];
        long fpid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (fpid == 0) {
            /* Move shm_fd -> 3 and ctrl_fd -> 4 safely (closing inherited zygote socket on fd 4). */
            int tmp_ctrl = ctrl_fd;
            if (tmp_ctrl == NATIVE_FD_SHM) {
                int spare = (shm_fd == 10) ? 11 : 10;
                tmp_ctrl = (int)sc3(SYS_dup3, ctrl_fd, spare, 0);
                sc1(SYS_close, ctrl_fd);
            }
            if (shm_fd != NATIVE_FD_SHM) {
                sc3(SYS_dup3, shm_fd, NATIVE_FD_SHM, 0);
                sc1(SYS_close, shm_fd);
            }
            if (tmp_ctrl != NATIVE_FD_CTRL) {
                sc3(SYS_dup3, tmp_ctrl, NATIVE_FD_CTRL, 0);
                sc1(SYS_close, tmp_ctrl);
            }
            sc3(SYS_close_range, 5, ~0U, 0);
            guest_bootstrap_and_run(hwcap, hwcap2, host_vdso);
            sc1(SYS_exit_group, 126);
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
        }
        if (send_ctrl(&resp, sizeof(resp)) != (long)sizeof(resp)) {
            sc1(SYS_exit_group, 0);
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

    uint64_t hwcap = 0, hwcap2 = 0, host_vdso = 0;
    while (p[0] != AT_NULL) {
        if (p[0] == AT_HWCAP) hwcap = p[1];
        else if (p[0] == AT_HWCAP2) hwcap2 = p[1];
        else if (p[0] == AT_SYSINFO_EHDR) host_vdso = p[1];
        p += 2;
    }

    if (argc >= 2 && str_eq(argv[1], "--zygote")) {
        zygote_loop(hwcap, hwcap2, host_vdso);
    }

    guest_bootstrap_and_run(hwcap, hwcap2, host_vdso);
}
