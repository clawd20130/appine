/*
 * Host-side fault guard (the engine map, design doc §12 item 5): when a bug in the engine itself
 * (wrongly translated code, a broken page-table entry) makes the host receive SIGSEGV, SIGBUS or
 * SIGILL, only the guest process running at the time is ended, instead of crashing the whole app.
 *
 * appine_cpu_run() and appine_dbt_run() run through appine_guard_run(), and during that time the
 * guard is "armed": when a fault happens then, the handler siglongjmps back to
 * appine_guard_run(), which returns APPINE_EXIT_HOST_FAULT. So during that time the engine does
 * not call back into the kernel layer and does not call malloc (except for writing the perf map
 * file when profiling with APPINE_PERF_MAP), and every lock it holds is registered with
 * appine_guard_hold() (or, for a set of locks taken together, appine_guard_hold_fn()) and
 * released after jumping back.
 *
 * Other faults (the kernel layer's own, other host threads') first write a one-line report to
 * stderr and are then passed to the original handler (on Android, debuggerd, which produces a
 * tombstone) or the default action.
 */
#define _GNU_SOURCE /* needed for sigjmp_buf, siginfo_t and ucontext_t under -std=c17 */
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <ucontext.h>
#ifdef __aarch64__
#include <asm/sigcontext.h>
#endif
#endif

#include <stdatomic.h>
#include <string.h>

#include "internal.h"

#define MAX_LOCKS 4

/* One per thread, allocated the first time it runs guest code and freed when the thread exits */
struct guard {
    sigjmp_buf env;
    volatile sig_atomic_t armed; /* the handler reads it on the same thread */
    uint64_t fpcr;               /* the host's FPCR when armed: translated code holds the guest's */
    /* Active Direct Arena fault-recovery context (NULL outside direct-arena Tier 1 runs). */
    const struct appine_arena_guard_ctx *arena;
    struct appine_cpu *arena_cpu;
    volatile sig_atomic_t arena_recovered; /* enum appine_arena_recover */
    /* Locks held, innermost last: the first MAX_LOCKS are recorded (nlocks), deeper ones only
     * counted, so that drops still pair with the right holds */
    unsigned depth;
    unsigned nlocks;
    struct {
        void *lock;
        void (*release)(void *);
    } locks[MAX_LOCKS];
    struct appine_host_fault fault;
};

static const int signals[] = {SIGSEGV, SIGBUS, SIGILL};
#define NSIGNALS (sizeof(signals) / sizeof(signals[0]))

static pthread_once_t once = PTHREAD_ONCE_INIT;
static pthread_key_t key;
static bool installed;
static struct sigaction previous[NSIGNALS];
/* Cached per-thread guard pointer for normal-context callers (avoids atomic load +
 * pthread_getspecific on every guarded run and lock hold/drop). handler() intentionally reads
 * pthread_getspecific(key) directly instead of tls_guard so a signal on an unrelated thread in a
 * dlopen'd shared library never triggers lazy dynamic-TLS allocation inside a signal handler. */
static _Thread_local struct guard *tls_guard;

static void destroy_guard(void *p)
{
    tls_guard = NULL;
    free(p);
}

static uint64_t read_fpcr(void)
{
    uint64_t v = 0;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, fpcr" : "=r"(v));
#endif
    return v;
}

static void write_fpcr(uint64_t v)
{
#ifdef __aarch64__
    __asm__ volatile("msr fpcr, %0" ::"r"(v));
#else
    (void)v;
#endif
}

static uint64_t context_pc(void *uc)
{
#if defined(__aarch64__) && defined(__linux__)
    return ((ucontext_t *)uc)->uc_mcontext.pc;
#else
    (void)uc;
    return 0;
#endif
}

/* ---- Signal handlers may only use async-signal-safe functions: build the report by hand ---- */

struct line {
    char buf[192];
    size_t n;
};

static void put_str(struct line *l, const char *s)
{
    while (*s && l->n < sizeof(l->buf))
        l->buf[l->n++] = *s++;
}

static void put_num(struct line *l, uint64_t v, unsigned base)
{
    char digits[20];
    unsigned n = 0;
    if (base == 16)
        put_str(l, "0x");
    do {
        digits[n++] = "0123456789abcdef"[v % base];
        v /= base;
    } while (v);
    while (n && l->n < sizeof(l->buf))
        l->buf[l->n++] = digits[--n];
}

static void report(int sig, const siginfo_t *info, void *uc)
{
    struct line l = {.n = 0};
    char name[17] = "?";
#ifdef __linux__
    prctl(PR_GET_NAME, name, 0, 0, 0);
    name[16] = 0;
#endif
    put_str(&l, "appine: host signal ");
    put_num(&l, (uint64_t)sig, 10);
    put_str(&l, " (code ");
    if (info->si_code < 0)
        put_str(&l, "-");
    put_num(&l, (uint64_t)(info->si_code < 0 ? -(int64_t)info->si_code : info->si_code), 10);
    put_str(&l, ") in thread ");
    put_str(&l, name);
    put_str(&l, " at pc ");
    put_num(&l, context_pc(uc), 16);
    put_str(&l, ", addr ");
    put_num(&l, (uint64_t)(uintptr_t)info->si_addr, 16);
    put_str(&l, "\n");
    ssize_t r = write(2, l.buf, l.n);
    (void)r;
}

/* Pass on to the handling in place before the guard was installed */
static void chain(int sig, siginfo_t *info, void *uc)
{
    const struct sigaction *old = &previous[0];
    for (size_t i = 0; i < NSIGNALS; i++) {
        if (signals[i] == sig)
            old = &previous[i];
    }
    if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
        if (old->sa_flags & SA_SIGINFO)
            old->sa_sigaction(sig, info, uc);
        else
            old->sa_handler(sig);
        return;
    }
    /* Default action (a synchronous fault that is ignored is also handled as default): restore
     * the default handling and return, and the host kernel ends the process when the faulting
     * instruction runs again. A signal someone else sent with kill does not recur, so send it
     * again ourselves */
    struct sigaction dfl = {.sa_flags = 0};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, NULL);
    if (info->si_code <= 0)
        raise(sig);
}

#if defined(__aarch64__) && defined(__linux__)
/* Lock-free, async-signal-safe binary search in the sorted direct-arena fault table. */
static const struct appine_arena_fault_entry *find_arena_fault(
    const struct appine_arena_guard_ctx *a, uint32_t word_off)
{
    size_t n = atomic_load_explicit(a->fault_count, memory_order_acquire);
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t m = a->faults[mid].host_word_off;
        if (m < word_off)
            lo = mid + 1;
        else if (m > word_off)
            hi = mid;
        else
            return &a->faults[mid];
    }
    return NULL;
}

/* Extract live FPSIMD register state from ucontext_t::__reserved when dbt_fp_loaded != 0. */
static void save_ucontext_fpsimd(struct appine_cpu *cpu, const ucontext_t *u)
{
    const uint8_t *p = (const uint8_t *)u->uc_mcontext.__reserved;
    const uint8_t *end = p + sizeof(u->uc_mcontext.__reserved);
    while (p + sizeof(struct _aarch64_ctx) <= end) {
        const struct _aarch64_ctx *hdr = (const struct _aarch64_ctx *)p;
        if (hdr->magic == 0 || hdr->size == 0)
            break;
        if (hdr->magic == FPSIMD_MAGIC &&
            hdr->size >= sizeof(struct fpsimd_context) &&
            p + sizeof(struct fpsimd_context) <= end) {
            const struct fpsimd_context *fp = (const struct fpsimd_context *)p;
            memcpy(cpu->v, fp->vregs, sizeof(cpu->v));
            cpu->fpsr = (uint64_t)(fp->fpsr & 0x0800009fu);
            return;
        }
        if (hdr->size > (size_t)(end - p))
            break;
        p += hdr->size;
    }
}

/* Attempt to recover a synchronous SIGSEGV/SIGBUS from a direct-arena Tier 1 memory instruction.
 * Returns APPINE_ARENA_RECOVER_FAULT (fault fields populated for APPINE_EXIT_FAULT),
 * APPINE_ARENA_RECOVER_STEP_TIER0 (step one instruction in Tier 0), or APPINE_ARENA_RECOVER_NONE
 * (not a direct-arena fault: fall through to fatal APPINE_EXIT_HOST_FAULT). */
static enum appine_arena_recover try_recover_arena_sigsegv(struct guard *g, int sig,
                                                           const siginfo_t *info, void *uc)
{
    const struct appine_arena_guard_ctx *a = g->arena;
    struct appine_cpu *cpu = g->arena_cpu;
    if (!a || !cpu || !a->faults || !a->fault_count)
        return APPINE_ARENA_RECOVER_NONE;
    uint64_t host_pc = ((const ucontext_t *)uc)->uc_mcontext.pc;
    if (host_pc < a->cache_start || host_pc >= a->cache_end || ((host_pc - a->cache_start) & 3u))
        return APPINE_ARENA_RECOVER_NONE;
    uint64_t fault_host_addr = (uint64_t)(uintptr_t)info->si_addr;
    if (fault_host_addr < a->arena_base - a->guard_bytes ||
        fault_host_addr >= a->arena_base + a->arena_size + a->guard_bytes)
        return APPINE_ARENA_RECOVER_NONE;
    uint32_t word_off = (uint32_t)((host_pc - a->cache_start) >> 2);
    if (UNLIKELY(a->nmemop_ranges && word_off >= a->memop_min_word && word_off < a->memop_max_word)) {
        for (unsigned i = 0; i < a->nmemop_ranges; i++) {
            const struct appine_arena_memop_range *mr = &a->memop_ranges[i];
            if (word_off < mr->start_word || word_off >= mr->end_word)
                continue;
            uint64_t fb = cpu->dbt_site;
            if (fb < a->cache_start + 8 || fb >= a->cache_end || (fb & 3u))
                break;
            uint64_t gpc;
            memcpy(&gpc, (const void *)(uintptr_t)(fb - 8), sizeof(gpc));
            const ucontext_t *u = (const ucontext_t *)uc;
            uint32_t skip = a->stolen_mask | (uint32_t)mr->borrow_mask;
            for (unsigned r = 0; r < 31; r++) {
                if (!((skip >> r) & 1u))
                    cpu->x[r] = u->uc_mcontext.regs[r];
            }
            cpu->sp = u->uc_mcontext.regs[a->sp_host_reg];
            cpu->nzcv = u->uc_mcontext.pstate & UINT64_C(0xf0000000);
            if (cpu->dbt_fp_loaded)
                save_ucontext_fpsimd(cpu, u);
            cpu->pc = gpc;
            return APPINE_ARENA_RECOVER_STEP_TIER0;
        }
    }
    const struct appine_arena_fault_entry *e = find_arena_fault(a, word_off);
    if (!e)
        return APPINE_ARENA_RECOVER_NONE;

    const ucontext_t *u = (const ucontext_t *)uc;
    const struct appine_arena_fast_fixup *fx = NULL;
    if (UNLIKELY(e->flags & ARENA_FAULT_FAST_LOOP)) {
        size_t nfx = a->fast_fixup_count
                         ? atomic_load_explicit(a->fast_fixup_count, memory_order_acquire)
                         : 0;
        if (!a->fast_fixups || (size_t)e->borrow_mask >= nfx)
            return APPINE_ARENA_RECOVER_NONE;
        fx = &a->fast_fixups[e->borrow_mask];
    }
    uint32_t skip = a->stolen_mask | (fx ? fx->borrow_mask : (uint32_t)e->borrow_mask);
    for (unsigned r = 0; r < 31; r++) {
        if (!((skip >> r) & 1u))
            cpu->x[r] = u->uc_mcontext.regs[r];
    }
    cpu->sp = u->uc_mcontext.regs[a->sp_host_reg];
    if (UNLIKELY(fx)) {
        for (unsigned k = 0; k < fx->npin && k < ARENA_FAST_FIXUP_MAX_PINS; k++) {
            unsigned gr = fx->pin_reg[k];
            unsigned hr = fx->pin_host[k];
            if (gr < 31 && hr < 31)
                cpu->x[gr] = u->uc_mcontext.regs[hr];
        }
        uint32_t sh = fx->shifted_mask;
        for (uint32_t bits = sh & UINT32_C(0x7fffffff); bits; bits &= bits - 1) {
            unsigned r = (unsigned)__builtin_ctz(bits);
            cpu->x[r] -= a->arena_base;
        }
        if (sh & UINT32_C(0x80000000))
            cpu->sp -= a->arena_base;
    }
    cpu->nzcv = u->uc_mcontext.pstate & UINT64_C(0xf0000000);
    if (cpu->dbt_fp_loaded)
        save_ucontext_fpsimd(cpu, u);
    cpu->pc = e->guest_pc;

    if (sig == SIGSEGV && fault_host_addr >= a->arena_base &&
        fault_host_addr < a->arena_base + a->arena_size) {
        cpu->excl_size = 0;
        cpu->fault_addr = fault_host_addr - a->arena_base;
        cpu->fault_access =
            (e->flags & ARENA_FAULT_WRITE) ? APPINE_ACCESS_WRITE : APPINE_ACCESS_READ;
        cpu->fault_kind = APPINE_FAULT_PAGE;
        return APPINE_ARENA_RECOVER_FAULT;
    }
    return APPINE_ARENA_RECOVER_STEP_TIER0;
}
#endif

static void handler(int sig, siginfo_t *info, void *uc)
{
    struct guard *g = pthread_getspecific(key);
    /* si_code > 0: generated by the host kernel for this instruction of this thread, not sent by
     * someone else */
    if (g && g->armed && info->si_code > 0) {
#if defined(__aarch64__) && defined(__linux__)
        if ((sig == SIGSEGV || sig == SIGBUS) && g->arena) {
            enum appine_arena_recover rec = try_recover_arena_sigsegv(g, sig, info, uc);
            if (rec != APPINE_ARENA_RECOVER_NONE) {
                g->armed = 0;
                g->arena_recovered = (sig_atomic_t)rec;
                siglongjmp(g->env, 2);
            }
        }
#endif
        g->armed = 0;
        g->fault = (struct appine_host_fault){
            .signo = sig,
            .code = info->si_code,
            .addr = (uint64_t)(uintptr_t)info->si_addr,
            .pc = context_pc(uc),
        };
        siglongjmp(g->env, 1);
    }
    report(sig, info, uc);
    chain(sig, info, uc);
}

static void install(void)
{
    if (pthread_key_create(&key, destroy_guard) != 0)
        return;
    struct sigaction sa = {.sa_flags = SA_SIGINFO | SA_ONSTACK};
    sa.sa_sigaction = handler;
    sigemptyset(&sa.sa_mask);
    for (size_t i = 0; i < NSIGNALS; i++)
        sigaction(signals[i], &sa, &previous[i]);
    __atomic_store_n(&installed, true, __ATOMIC_RELEASE);
}

void appine_fault_guard_install(void)
{
    pthread_once(&once, install);
}

/* The current thread's guard; NULL when the guard is not installed or not yet allocated on this
 * thread (normal thread context only; handler() uses pthread_getspecific directly). */
static inline struct guard *current(void)
{
    return tls_guard;
}

static void unlock_mutex(void *lock)
{
    pthread_mutex_unlock(lock);
}

static void unlock_rwlock(void *lock)
{
    pthread_rwlock_unlock(lock);
}

void appine_guard_hold_fn(void *lock, void (*release)(void *))
{
    struct guard *g = current();
    if (g && g->armed) {
        if (g->nlocks == g->depth && g->nlocks < MAX_LOCKS) {
            g->locks[g->nlocks].lock = lock;
            g->locks[g->nlocks].release = release;
            g->nlocks++;
        }
        g->depth++;
    }
}

void appine_guard_hold(void *lock, bool rw)
{
    appine_guard_hold_fn(lock, rw ? unlock_rwlock : unlock_mutex);
}

void appine_guard_drop(void)
{
    struct guard *g = current();
    if (g && g->armed && g->depth) {
        g->depth--;
        if (g->nlocks > g->depth)
            g->nlocks = g->depth;
    }
}

_Noreturn void appine_guard_fail(void)
{
    struct guard *g = current();
    if (g && g->armed) {
        g->armed = 0;
        g->fault = (struct appine_host_fault){
            .signo = SIGABRT,
            .code = 0,
            .addr = 0,
            .pc = (uint64_t)(uintptr_t)__builtin_return_address(0),
        };
        siglongjmp(g->env, 1);
    }
    abort();
}

/* For the engine's unit test: a run whose function fails an internal check returns
 * APPINE_EXIT_HOST_FAULT with SIGABRT recorded; returns that signal (-1 when the run returned
 * otherwise, -2 when the locks held were not released as registered). Only with the guard
 * installed: without it the check aborts the process */
static pthread_mutex_t test_locks[5] = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
                                        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
                                        PTHREAD_MUTEX_INITIALIZER};
static int test_released;

static void test_release(void *unused)
{
    (void)unused;
    test_released++;
}

/* Three locks and a released set are registered; two more locks nested inside them, beyond
 * MAX_LOCKS, are taken and given back before the check fails: the four registered are released */
static enum appine_exit fail_check(void *ctx, struct appine_cpu *cpu)
{
    (void)ctx;
    (void)cpu;
    for (unsigned i = 0; i < 3; i++) {
        pthread_mutex_lock(&test_locks[i]);
        appine_guard_hold(&test_locks[i], false);
    }
    appine_guard_hold_fn(NULL, test_release);
    for (unsigned i = 3; i < 5; i++) {
        pthread_mutex_lock(&test_locks[i]);
        appine_guard_hold(&test_locks[i], false);
    }
    for (unsigned i = 5; i-- > 3;) {
        appine_guard_drop();
        pthread_mutex_unlock(&test_locks[i]);
    }
    appine_guard_fail();
}

int appine_guard_selftest(void)
{
    if (appine_guard_run(fail_check, NULL, NULL) != APPINE_EXIT_HOST_FAULT)
        return -1;
    for (unsigned i = 0; i < 5; i++) {
        if (pthread_mutex_trylock(&test_locks[i]) != 0)
            return -2;
        pthread_mutex_unlock(&test_locks[i]);
    }
    if (test_released != 1)
        return -2;
    struct appine_host_fault f;
    appine_host_fault_last(&f);
    return f.signo;
}

/* Shared post-siglongjmp teardown: restore the host's FPCR, clear any lazy Tier 1 FP-loaded
 * flag, release registered locks newest-first, and clear active Direct Arena guard state. */
static void recover_common(struct guard *g, struct appine_cpu *cpu)
{
    if (read_fpcr() != g->fpcr)
        write_fpcr(g->fpcr);
    if (cpu)
        cpu->dbt_fp_loaded = 0;
    while (g->nlocks) {
        g->nlocks--;
        g->locks[g->nlocks].release(g->locks[g->nlocks].lock);
    }
    g->depth = 0;
    g->arena = NULL;
    g->arena_cpu = NULL;
}

/* After jumping back from the handler: fix any odd dbt_lookup_seq, run shared teardown, and
 * unblock this signal (it is blocked while the handler runs, and siglongjmp does not restore the
 * signal mask) */
static enum appine_exit recover(struct guard *g, struct appine_cpu *cpu)
{
    if (cpu) {
        /* A host fault inside dbt_table_lookup or emit_lookup can leave dbt_lookup_seq odd;
         * advance it before releasing locks so table_publish never spins forever against fault
         * recovery. */
        uint32_t seq = __atomic_load_n(&cpu->dbt_lookup_seq, __ATOMIC_RELAXED);
        if (seq & 1u)
            __atomic_store_n(&cpu->dbt_lookup_seq, seq + 1u, __ATOMIC_RELEASE);
    }
    recover_common(g, cpu);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, g->fault.signo);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
    return APPINE_EXIT_HOST_FAULT;
}

/* The current thread's guard, allocated on first use; NULL when the guard is not installed */
static struct guard *current_or_new(void)
{
    struct guard *g = tls_guard;
    if (LIKELY(g != NULL))
        return g;
    if (!__atomic_load_n(&installed, __ATOMIC_ACQUIRE))
        return NULL;
    g = calloc(1, sizeof(*g));
    if (!g)
        return NULL;
    if (pthread_setspecific(key, g) != 0) {
        free(g);
        return NULL;
    }
    tls_guard = g;
    return g;
}

static enum appine_exit recover_arena(struct guard *g, struct appine_cpu *cpu,
                                      enum appine_arena_recover *out_arena_status)
{
    recover_common(g, cpu);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGSEGV);
    sigaddset(&set, SIGBUS);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
    if (out_arena_status)
        *out_arena_status = (enum appine_arena_recover)g->arena_recovered;
    g->arena_recovered = APPINE_ARENA_RECOVER_NONE;
    return APPINE_EXIT_FAULT;
}

enum appine_exit appine_guard_run_arena(enum appine_exit (*fn)(void *, struct appine_cpu *),
                                        void *ctx, struct appine_cpu *cpu,
                                        const struct appine_arena_guard_ctx *arena,
                                        enum appine_arena_recover *out_arena_status)
{
    /* Still needed after siglongjmp returns: keep in memory, not only in registers that may be
     * clobbered */
    struct guard *volatile g = current_or_new();
    struct appine_cpu *volatile vcpu = cpu;
    enum appine_arena_recover *volatile vstatus = out_arena_status;
    if (!g) {
        if (out_arena_status)
            *out_arena_status = APPINE_ARENA_RECOVER_NONE;
        return fn(ctx, cpu);
    }
    int jumped = sigsetjmp(g->env, 0);
    if (UNLIKELY(jumped)) {
        if (jumped == 2)
            return recover_arena(g, vcpu, vstatus);
        return recover(g, vcpu);
    }
    g->fpcr = read_fpcr();
    g->depth = 0;
    g->nlocks = 0;
    /* Cache the arena binding across consecutive runs on the same DbtSpace/thread (e.g. tight SVC
     * loops). handler() only reads g->arena/g->arena_cpu while g->armed != 0, and any space switch,
     * soft-MMU run (arena == NULL), detach, or space free updates or clears the cached pointer
     * before g->armed is set. */
    if (UNLIKELY((uintptr_t)g->arena != (uintptr_t)arena ||
                 (uintptr_t)g->arena_cpu != (uintptr_t)cpu)) {
        g->arena = arena;
        g->arena_cpu = cpu;
    }
    __atomic_signal_fence(__ATOMIC_RELEASE);
    g->armed = 1;
    enum appine_exit r = fn(ctx, cpu);
    g->armed = 0;
    __atomic_signal_fence(__ATOMIC_RELEASE);
    return r;
}

void appine_guard_unbind_arena(const struct appine_arena_guard_ctx *arena)
{
    struct guard *g = tls_guard;
    if (g && (!arena || g->arena == arena)) {
        g->arena = NULL;
        g->arena_cpu = NULL;
    }
}

enum appine_exit appine_guard_run(enum appine_exit (*fn)(void *, struct appine_cpu *), void *ctx,
                                  struct appine_cpu *cpu)
{
    return appine_guard_run_arena(fn, ctx, cpu, NULL, NULL);
}

bool appine_guard_armed(void)
{
    struct guard *g = tls_guard;
    return g && g->armed;
}

void appine_host_fault_last(struct appine_host_fault *out)
{
    struct guard *g = current();
    *out = g ? g->fault : (struct appine_host_fault){0};
}
