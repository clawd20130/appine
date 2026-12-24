/*
 * Tier 1 code-cache management: W^X written-page tracking and cache sync, lock-free translation
 * table, block linking, retirement, content-based invalidation, recheck/revive, and the
 * process-global translation template arena.
 */
#define _GNU_SOURCE
#include <errno.h>
#include "dbt_internal.h"

#ifdef DBT_SUPPORTED

#ifndef MADV_POPULATE_READ
#define MADV_POPULATE_READ 22
#endif
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif

/* Page-fault amortization tuning (4 KiB & 16 KiB host-page aligned; all MADV_POPULATE_* paths
 * cache EINVAL for pre-5.14 host kernels and reclaim unused tails on pool return/trim). */
#define PREFAULT_CHUNK_BYTES ((size_t)(128u << 10))
#define PREFAULT_TABLE_CHUNK_BYTES ((size_t)(512u << 10))
#define PREFAULT_TABLE_MIN_BYTES ((size_t)(256u << 10))
#define PREFAULT_LINEAR_MIN_BYTES ((size_t)(256u << 10))
#define PREFAULT_ARENA_MIN_BYTES ((size_t)(512u << 10))
#define CODE_PREFAULT_THRESHOLD_WORDS ((size_t)(512u << 10) / 4)
#define CODE_PREFAULT_CHUNK_WORDS (PREFAULT_CHUNK_BYTES / 4)
#define CODE_PREFAULT_LOOKAHEAD_WORDS ((size_t)(32u << 10) / 4)

static _Atomic bool dbt_populate_unsupported;

static bool dbt_populate_range(void *addr, size_t len, int advice)
{
    if (atomic_load_explicit(&dbt_populate_unsupported, memory_order_relaxed))
        return false;
    if (madvise(addr, len, advice) == 0)
        return true;
    if (errno == EINVAL)
        atomic_store_explicit(&dbt_populate_unsupported, true, memory_order_relaxed);
    return false;
}

static void dbt_populate_chunked(void *addr, size_t len, int advice)
{
    size_t page = dbt_host_page_size();
    len = (len + page - 1) & ~(page - 1);
    for (size_t off = 0; off < len; off += PREFAULT_TABLE_CHUNK_BYTES) {
        size_t n = len - off < PREFAULT_TABLE_CHUNK_BYTES ? len - off : PREFAULT_TABLE_CHUNK_BYTES;
        if (!dbt_populate_range((uint8_t *)addr + off, n, advice))
            break;
    }
}

/* Compute the next host-page-aligned PREFAULT_CHUNK_BYTES window [from, to) covering `end_bytes`. */
static size_t dbt_prefault_window(size_t pf, size_t cur_bytes, size_t end_bytes, size_t limit,
                                  size_t *out_from)
{
    size_t page = dbt_host_page_size();
    size_t from = pf >= cur_bytes ? pf : (cur_bytes & ~(page - 1));
    size_t to = from + PREFAULT_CHUNK_BYTES;
    if (to < end_bytes)
        to = (end_bytes + page - 1) & ~(page - 1);
    if (to > limit)
        to = limit;
    *out_from = from;
    return to > from ? to : 0;
}

static void dbt_prefault_linear_slow(void *base, size_t limit, size_t cur_bytes, size_t end_bytes,
                                     size_t *prefault)
{
    if (atomic_load_explicit(&dbt_populate_unsupported, memory_order_relaxed))
        return;
    size_t from;
    size_t to = dbt_prefault_window(*prefault, cur_bytes, end_bytes, limit, &from);
    if (to && dbt_populate_range((uint8_t *)base + from, to - from, MADV_POPULATE_WRITE))
        *prefault = to;
}

static inline void dbt_prefault_linear(void *base, size_t limit, size_t cur_bytes,
                                       size_t end_bytes, size_t *prefault)
{
    if (UNLIKELY(end_bytes > *prefault && end_bytes >= PREFAULT_LINEAR_MIN_BYTES))
        dbt_prefault_linear_slow(base, limit, cur_bytes, end_bytes, prefault);
}

static inline bool block_cross_page(uint64_t pc, uint32_t nguest)
{
    return nguest > 0 && ((pc + 4ull * nguest - 1) >> APPINE_PAGE_SHIFT) != (pc >> APPINE_PAGE_SHIFT);
}

/* Host page size (4K, 16K): madvise ranges must be aligned to it */
size_t dbt_host_page_size(void)
{
    static size_t cached;
    size_t page = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (!page) {
        page = (size_t)sysconf(_SC_PAGESIZE);
        __atomic_store_n(&cached, page, __ATOMIC_RELAXED);
    }
    return page;
}

static unsigned dbt_host_page_shift(void)
{
    static unsigned cached;
    unsigned shift = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (!shift) {
        shift = (unsigned)__builtin_ctzll(dbt_host_page_size());
        __atomic_store_n(&cached, shift, __ATOMIC_RELAXED);
    }
    return shift;
}


/* Drop the pages recorded in the writable view */
void dbt_drop_written(const struct appine_dbt *d)
{
    struct written *w = d->written;
    if (!w || __atomic_load_n(&w->pages, __ATOMIC_RELAXED) <= 0 ||
        __atomic_exchange_n(&w->dropping, true, __ATOMIC_ACQUIRE))
        return;
    size_t lo = SIZE_MAX, hi = 0;
    int32_t n = 0;
    for (size_t i = 0; i < sizeof(w->bits) / sizeof(w->bits[0]); i++) {
        uint64_t bits = __atomic_exchange_n(&w->bits[i], 0, __ATOMIC_RELAXED);
        if (!bits)
            continue;
        n += (int32_t)__builtin_popcountll(bits);
        if (lo == SIZE_MAX)
            lo = i * 64 + (size_t)__builtin_ctzll(bits);
        hi = i * 64 + 63 - (size_t)__builtin_clzll(bits);
    }
    if (n) {
        __atomic_sub_fetch(&w->pages, n, __ATOMIC_RELAXED);
        size_t page = dbt_host_page_size();
        madvise((char *)rw(d, d->cache) + lo * page, (hi - lo + 1) * page, MADV_DONTNEED);
    }
    __atomic_store_n(&w->dropping, false, __ATOMIC_RELEASE);
}

/* [start, end) (execution addresses) was written through the writable view */
static void note_written(const struct appine_dbt *d, const void *start, const void *end)
{
    struct written *w = d->written;
    if (!w || start == end)
        return;
    unsigned shift = dbt_host_page_shift();
    size_t first = ((uintptr_t)start - (uintptr_t)d->cache) >> shift;
    size_t last = ((uintptr_t)end - 1 - (uintptr_t)d->cache) >> shift;
    for (size_t p = first; p <= last; p++) {
        uint64_t bit = UINT64_C(1) << (p & 63);
        if (!(__atomic_load_n(&w->bits[p / 64], __ATOMIC_RELAXED) & bit) &&
            !(__atomic_fetch_or(&w->bits[p / 64], bit, __ATOMIC_RELAXED) & bit))
            __atomic_add_fetch(&w->pages, 1, __ATOMIC_RELAXED);
    }
}

/* Make instruction fetch see several pieces of code after they are written */
static void sync_written(const struct appine_dbt *d, void *const *start, void *const *end, unsigned n)
{
    sync_code_ranges(start, end, n, d->rw_delta);
    for (unsigned i = 0; i < n; i++)
        note_written(d, start[i], end[i]);
}

/* Make instruction fetch see the new code after [start, end) is written */
void dbt_sync_range(const struct appine_dbt *d, const uint32_t *start, const uint32_t *end)
{
    void *s = (void *)start, *e = (void *)end;
    sync_written(d, &s, &e, 1);
}

/*
 * Do not wait for a rewritten link point to take effect: the rewriting thread goes on directly
 * into the target block and does not need the new instruction; other threads (and this one later)
 * execute the old instruction until they see the new one, jump to the exit routine, and the
 * dispatcher finds the target block just the same, with the same result. Cache maintenance is
 * still done and the new instruction is seen sooner or later, only without waiting for the dsb or
 * doing an isb: at java startup each block is linked once or twice, and a full sync each time
 * waits for the invalidation broadcast to complete, which took a fifth of the startup time.
 */
void dbt_publish_link(const struct appine_dbt *d, uint32_t *site)
{
    publish_code_lazily(site, site + 1, d->rw_delta);
    note_written(d, site, site + 1);
}


void dbt_sync_all(const struct appine_dbt *d, struct syncs *s)
{
    if (s->n)
        sync_written(d, s->start, s->end, s->n);
    s->n = 0;
}

/* Emit a 3-word NZCV-free `adrp + add + br` veneer in the center island using T0 (dead at every
 * block entry offset +0/+2/+4 and trampoline/forwarding entry). */
static void dbt_emit_veneer_at(const struct appine_dbt *d, uint32_t *veneer, const uint32_t *target)
{
    uintptr_t vpage = (uintptr_t)veneer & ~(uintptr_t)0xfffu;
    uintptr_t tpage = (uintptr_t)target & ~(uintptr_t)0xfffu;
    intptr_t imm_pages = (intptr_t)(tpage - vpage) / 4096;
    uint32_t page_off = (uint32_t)((uintptr_t)target & 0xfffu);
    unsigned t0 = d->r->t0;
    uint32_t *w = rw(d, veneer);
    w[0] = enc_adrp(t0, imm_pages);
    w[1] = enc_add_imm(t0, t0, page_off, 0);
    w[2] = enc_br(t0);
}

static inline size_t veneer_index(const uint32_t *target)
{
    return (size_t)((((uintptr_t)target >> 2) * GOLDEN) >> (64 - VENEER_MAP_BITS));
}

uint32_t *dbt_veneer_lookup_locked(const struct appine_dbt *d, const uint32_t *target)
{
    if (!d->veneer_map || !target)
        return NULL;
    size_t mask = VENEER_MAP_SIZE - 1;
    for (size_t i = veneer_index(target); d->veneer_map[i].target; i = (i + 1) & mask) {
        if (d->veneer_map[i].target == target)
            return d->veneer_map[i].veneer;
    }
    return NULL;
}

/* Return an already-synced center-island veneer for `target`, allocating and syncing a new 3-word
 * veneer on first cross-half use. Every veneer present in `d->veneer_map` is already I-cache
 * synced before publication, so any thread holding `d->lock` can safely patch a live branch to it.
 * Returns NULL if the veneer island or map allocation is exhausted. Lock held. */
uint32_t *dbt_veneer_for_locked(struct appine_dbt *d, const uint32_t *target)
{
    uint32_t *existing = dbt_veneer_lookup_locked(d, target);
    if (existing)
        return existing;
    if (!target || d->veneer_words + VENEER_WORDS > VENEER_MAX_WORDS)
        return NULL;
    if (!d->veneer_map) {
        d->veneer_map = dbt_zalloc(VENEER_MAP_BYTES);
        if (!d->veneer_map)
            return NULL;
    }
    uint32_t *v = d->cache + VENEER_BASE_WORDS + d->veneer_words;
    d->veneer_words += VENEER_WORDS;
    dbt_emit_veneer_at(d, v, target);
    dbt_sync_range(d, v, v + VENEER_WORDS);
    size_t mask = VENEER_MAP_SIZE - 1;
    size_t i = veneer_index(target);
    while (d->veneer_map[i].target)
        i = (i + 1) & mask;
    d->veneer_map[i] = (struct veneer_slot){target, v};
    return v;
}

uint32_t *dbt_branch_target_locked(struct appine_dbt *d, const uint32_t *site, uint32_t *target)
{
    if (LIKELY(dbt_in_b_range(site, target)))
        return target;
    return dbt_veneer_for_locked(d, target);
}

void dbt_prefault_cache_unlocked(struct appine_dbt *d)
{
    size_t used = __atomic_load_n(&d->used_words, __ATOMIC_RELAXED);
    if (atomic_load_explicit(&dbt_populate_unsupported, memory_order_relaxed))
        return;
    _Atomic size_t *pf_slot;
    size_t limit, threshold;
    size_t page_words = dbt_host_page_size() / 4;
    if (used < ARENA_A_END_WORDS) {
        pf_slot = &d->prefault_a_words;
        limit = __atomic_load_n(&d->cold_a_words, __ATOMIC_RELAXED) & ~(page_words - 1);
        threshold = CODE_PREFAULT_THRESHOLD_WORDS;
    } else {
        pf_slot = &d->prefault_b_words;
        limit = __atomic_load_n(&d->cold_b_words, __ATOMIC_RELAXED) & ~(page_words - 1);
        threshold = ARENA_B_START_WORDS + CODE_PREFAULT_THRESHOLD_WORDS;
    }
    size_t pf = atomic_load_explicit(pf_slot, memory_order_relaxed);
    if (LIKELY(used + CODE_PREFAULT_LOOKAHEAD_WORDS < pf) || used < threshold)
        return;
    size_t from = pf >= used ? pf : (used & ~(page_words - 1));
    size_t to = from + CODE_PREFAULT_CHUNK_WORDS;
    if (to > limit)
        to = limit;
    if (to <= from)
        return;
    if (!atomic_compare_exchange_strong_explicit(pf_slot, &pf, to, memory_order_acq_rel,
                                                 memory_order_relaxed))
        return;
    if (!dbt_populate_range(rw(d, d->cache + from), (to - from) * 4, MADV_POPULATE_WRITE))
        return;
    if (d->rw_delta) {
        note_written(d, d->cache + from, d->cache + to);
        (void)dbt_populate_range(d->cache + from, (to - from) * 4, MADV_POPULATE_READ);
    }
}

/* Prefault an exclusively reserved [start_words, end_words) slice of d->cache in 2 MiB abortable
 * chunks ahead of Phase 3 background prewarm staging to amortize thousands of minor page faults.
 * Returns false only if cancelled; silently falls back to demand faulting on pre-5.14 kernels. */
bool dbt_prefault_slice_unlocked(struct appine_dbt *d, size_t start_words, size_t end_words)
{
    if (start_words >= end_words ||
        atomic_load_explicit(&dbt_populate_unsupported, memory_order_relaxed))
        return true;
    size_t page_words = dbt_host_page_size() / 4;
    size_t from = start_words & ~(page_words - 1);
    size_t to = (end_words + page_words - 1) & ~(page_words - 1);
    size_t arena_end = start_words < ARENA_A_END_WORDS ? ARENA_A_END_WORDS : ARENA_B_END_WORDS;
    if (to > arena_end)
        to = arena_end;
    const size_t chunk_words = ((size_t)(2u << 20)) / 4;
    for (size_t cur = from; cur < to;) {
        if (dbt_flush_pending_relaxed(d) ||
            atomic_load_explicit(&d->bg_cancel, memory_order_acquire))
            return false;
        size_t rem = to - cur;
        size_t step = rem < chunk_words ? rem : chunk_words;
        if (!dbt_populate_range(rw(d, d->cache + cur), step * 4, MADV_POPULATE_WRITE))
            break;
        if (d->rw_delta) {
            note_written(d, d->cache + cur, d->cache + cur + step);
            (void)dbt_populate_range(d->cache + cur, step * 4, MADV_POPULATE_READ);
        }
        cur += step;
    }
    return true;
}

/* ---- Translation table and code cache ---- */

/* Point a conditional branch directly at the target block; if that is out of its offset range,
 * leave it unchanged (it still goes through the stub) and return false.
 * Does not sync the instruction cache */
bool dbt_relink_word(const struct appine_dbt *d, uint32_t *site, const uint32_t *target)
{
    /* Read through the execution address: a read fault on the writable alias makes the host also
     * map a dozen or so nearby pages (fault-around), which are not recorded in struct written */
    uint32_t insn = *site;
    bool test = (insn & 0x7e000000) == 0x36000000; /* TBZ/TBNZ: 14-bit offset, others 19 bits */
    /* A retired entry at code[ENTRY_CHECK_WORDS] can have been replaced by a forwarding B. */
    if (!test && (insn & 0x7e000000) != 0x34000000 && (insn & 0xff000010) != 0x54000000)
        return false;
    intptr_t off = target - site, limit = (intptr_t)1 << (test ? 13 : 18);
    if (off < -limit || off >= limit)
        return false;
    uint32_t mask = (test ? 0x3fffu : 0x7ffffu) << 5;
    *rw(d, site) = (insn & ~mask) | (((uint32_t)off << 5) & mask);
    return true;
}

/*
 * The instance and its tables are allocated with mmap, which guarantees zeroed pages committed on
 * demand: one instance per address space, one jump cache per thread, and the tables are allocated
 * at their largest size, with most pages never touched. calloc does not necessarily do this (glibc
 * raises the mmap threshold after a block of the same size has been freed, and then allocates from
 * the heap and zeroes byte by byte).
 */
void *dbt_zalloc(size_t bytes)
{
    void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

/* Return the first `bytes` bytes of memory from zalloc to the host; later reads see 0 */
void dbt_release_pages(void *p, size_t bytes)
{
    size_t page = dbt_host_page_size();
    if (bytes)
        madvise(p, (bytes + page - 1) & ~(page - 1), MADV_DONTNEED);
}

void dbt_zfree(void *p, size_t bytes)
{
    if (p)
        munmap(p, bytes);
}


/* Allocate an empty table of 2^bits entries */
struct table *dbt_table_new(unsigned bits)
{
    struct table *t = dbt_zalloc(TABLE_BYTES(bits));
    if (t) {
        t->bits = bits;
        t->shift = 64 - bits;
        t->mask = (UINT64_C(1) << bits) - 1;
    }
    return t;
}

/* Install the new table, and free the old one once the threads looking it up have finished. Lock
 * held */
static void table_publish(struct appine_dbt *d, struct table *table)
{
    struct table *old = d->table;
    __atomic_store_n(&d->table, table, __ATOMIC_SEQ_CST);
    /* Threads not in dbt_run do not look up the table; those entering later register their cpu
     * before reading table, so they read the new table */
    for (struct appine_dbt_thread *t = d->threads; t; t = t->next) {
        struct appine_cpu *c = __atomic_load_n(&t->cpu, __ATOMIC_SEQ_CST);
        if (!c)
            continue;
        unsigned seq = __atomic_load_n(&c->dbt_lookup_seq, __ATOMIC_SEQ_CST);
        while ((seq & 1) && __atomic_load_n(&c->dbt_lookup_seq, __ATOMIC_ACQUIRE) == seq)
            __asm__ volatile("yield");
    }
    dbt_zfree(old, TABLE_BYTES(old->bits));
}

/*
 * A block just built whose instruction cache is not synced yet (start pc `pc`; a private block
 * belongs to member `tag`): exits whose target is already translated are linked directly, the
 * same as the linking the dispatcher does the first time an exit is taken (R_CHAIN in dbt_run).
 * Shared blocks only link to shared blocks (TAG_SHIFT). The changes are synced together with the
 * whole block. Lock held
 */
static inline void link_one(struct appine_dbt *d, uint32_t *code, bool fp_entry, uint64_t pc,
                            unsigned tag, uint32_t stub, uint32_t branch_off, uint64_t target_pc,
                            const struct fresh *peers, unsigned npeers,
                            struct appine_dbt_thread *prof_t, bool self_prof,
                            struct staged_profs *staged_profs)
{
    uint32_t *site = code + (stub & ~LINK_FLAGS);
    unsigned raw_tag = tag & TAG_MASK;
    bool priv_only = (tag & TAG_PRIVATE_BIT) != 0;
    unsigned found = 0;
    bool from_table = false;
    bool from_peer = false;
    bool peer_fast_loop = false;
    bool self_link = target_pc == pc;
    uint32_t *target = self_link ? code : NULL;
    for (unsigned k = 0; !target && k < npeers; k++) {
        const struct prep *p = peers[k].prep;
        if (p->pc == target_pc && ((!priv_only && !p->tag) || p->tag == raw_tag)) {
            target = peers[k].code;
            found = p->tag;
            from_peer = true;
            peer_fast_loop = p->fast_loop;
        }
    }
    if (!target) {
        target = dbt_table_find_locked(d, target_pc, tag, &found);
        from_table = target != NULL;
    }
    bool linked = false;
    if (target) {
        uint32_t *base_code = target;
        target =
            dbt_link_entry_target(d, base_code, (stub & LINK_FWD) != 0, (stub & LINK_FP_LIVE) != 0);
        uint32_t *branch = branch_off != NO_BRANCH ? code + branch_off : NULL;
        uint32_t *link_target = target;
        if (prof_t && !priv_only && !(stub & LINK_PROF_SKIP) &&
            (from_table || (from_peer && !peer_fast_loop) || (self_link && self_prof))) {
            uint32_t *tramp = dbt_trace_trampoline_locked(
                d, prof_t, target_pc, base_code, site, branch, self_link ? raw_tag : found,
                self_link || from_peer, true, true, staged_profs);
            if (tramp != base_code)
                link_target = tramp;
        }
        if (link_target != site) {
            uint32_t *branch_target = dbt_branch_target_locked(d, site, link_target);
            if (branch_target) {
                *rw(d, site) = enc_b((intptr_t)branch_target - (intptr_t)site);
                if (branch)
                    dbt_relink_word(d, branch, link_target);
                linked = true;
            }
        }
    }
    dbt_link_finish_cold_locked(d, code, fp_entry, site, stub, branch_off, target_pc, raw_tag,
                                linked);
}

static inline void sync_link_allocs(struct appine_dbt *d, size_t tramp_before, size_t cold_a_before,
                                    size_t cold_b_before)
{
    if (d->used_words <= tramp_before && d->cold_a_words >= cold_a_before &&
        d->cold_b_words >= cold_b_before)
        return;
    struct syncs s = {.n = 0};
    dbt_sync_cache_span(d, &s, tramp_before, d->used_words);
    dbt_sync_cold_span(d, &s, cold_a_before, cold_b_before);
    dbt_sync_all(d, &s);
}

void dbt_link_block(struct appine_dbt *d, uint32_t *code, uint64_t pc, unsigned tag,
                    const struct link *links, unsigned n, const struct fresh *peers,
                    unsigned npeers, struct appine_dbt_thread *prof_t, bool self_prof,
                    bool defer_sync, struct staged_profs *staged_profs)
{
    if (!n)
        return;
    bool fp_entry = dbt_code_has_fp_entry(d, code);
    size_t tramp_before = d->used_words;
    size_t cold_a_before = d->cold_a_words, cold_b_before = d->cold_b_words;
    for (unsigned i = 0; i < n; i++) {
        const struct link *l = &links[i];
        link_one(d, code, fp_entry, pc, tag, l->stub, l->branch, l->pc, peers, npeers, prof_t,
                 self_prof, staged_profs);
    }
    if (!defer_sync)
        sync_link_allocs(d, tramp_before, cold_a_before, cold_b_before);
}

void dbt_link_block_raw(struct appine_dbt *d, uint32_t *code, uint64_t pc, unsigned tag,
                        const uint8_t *links_raw, unsigned n, struct appine_dbt_thread *prof_t,
                        bool self_prof, bool defer_sync, struct staged_profs *staged_profs)
{
    if (!n)
        return;
    bool fp_entry = dbt_code_has_fp_entry(d, code);
    size_t tramp_before = d->used_words;
    size_t cold_a_before = d->cold_a_words, cold_b_before = d->cold_b_words;
    for (unsigned i = 0; i < n; i++, links_raw += 16) {
        uint32_t stub, branch_off;
        uint64_t target_pc;
        memcpy(&stub, links_raw, 4);
        memcpy(&branch_off, links_raw + 4, 4);
        memcpy(&target_pc, links_raw + 8, 8);
        link_one(d, code, fp_entry, pc, tag, stub, branch_off, target_pc, NULL, 0, prof_t,
                 self_prof, staged_profs);
    }
    if (!defer_sync)
        sync_link_allocs(d, tramp_before, cold_a_before, cold_b_before);
}


/* Put the live blocks into a new table of 2^bits entries in their original insertion order,
 * leaving out invalidated blocks (tombstones), with table_used and blocks keeping matching
 * indices; returns false if allocation fails, leaving the original table unchanged. Lock held */
static void table_rebuild(struct appine_dbt *d, struct table *table);

bool dbt_table_resize(struct appine_dbt *d, unsigned bits)
{
    struct table *table = dbt_table_new(bits);
    if (!table)
        return false;
    table_rebuild(d, table);
    return true;
}

/* Fill the newly allocated table from blocks and install it (table_resize) */
static void table_rebuild(struct appine_dbt *d, struct table *table)
{
    if (d->table_count > 0 && TABLE_BYTES(table->bits) >= PREFAULT_TABLE_MIN_BYTES)
        dbt_populate_chunked(table, TABLE_BYTES(table->bits), MADV_POPULATE_WRITE);
    uint64_t *bloom = d->table_bloom;
    bool publish_bloom = false;
    if (!bloom && table->bits >= TABLE_BLOOM_MIN_BITS) {
        bloom = dbt_zalloc(TABLE_BLOOM_BYTES);
        publish_bloom = bloom != NULL;
    }
    size_t occupied = 0;
    for (size_t k = 0; k < d->table_count; k++) {
        const struct block *b = &d->blocks[k];
        if (!b->code || b->parked) {
            d->table_used[k] = SLOT_NONE;
            continue;
        }
        size_t i = table_index(table, block_key(b));
        while (table->slots[i].code)
            i = (i + 1) & table_mask(table);
        table->slots[i] = (struct dbt_slot){block_key(b), b->code};
        d->table_used[k] = (uint32_t)i;
        if (publish_bloom)
            dbt_table_bloom_add(bloom, b->pc);
        occupied++;
    }
    if (publish_bloom)
        __atomic_store_n(&d->table_bloom, bloom, __ATOMIC_RELEASE);
    d->table_occupied = occupied;
    d->table_dead = 0;
    table_publish(d, table);
}

/* Insert only when pc is not in the table (a private block belongs to member `tag`), using only
 * empty slots (see struct table). Lock held */
struct block *dbt_table_insert(struct appine_dbt *d, uint64_t pc, unsigned tag, uint32_t *code,
                               const void *guest, uint32_t nguest, uint32_t nhost)
{
    struct table *t = d->table;
    size_t i = table_index(t, tagged(pc, tag));
    while (t->slots[i].code)
        i = (i + 1) & table_mask(t);
    d->table_occupied++;
    if (d->table_bloom)
        dbt_table_bloom_add(d->table_bloom, pc);
    __atomic_store_n(&t->slots[i].pc, tagged(pc, tag), __ATOMIC_RELAXED);
    __atomic_store_n(&t->slots[i].code, code, __ATOMIC_RELEASE);
    unsigned h = page_bucket(pc >> APPINE_PAGE_SHIFT);
    /* If a parked block for the same key was left behind when dbt_revive stopped early at high
     * table load, retire it now so a later revive cannot insert a duplicate key */
    if (UNLIKELY(d->page_parked[h])) {
        for (uint32_t j = d->page_head[h]; j; j = d->blocks[j - 1].next) {
            struct block *old = &d->blocks[j - 1];
            if (old->parked && old->pc == pc && old->tag == tag)
                dbt_kill_parked(d, old);
        }
    }
    dbt_prefault_linear(d->words, WORDS_LIMIT * sizeof(*d->words),
                        d->words_used * sizeof(*d->words),
                        (d->words_used + nguest) * sizeof(*d->words), &d->words_prefault);
    dbt_prefault_linear(d->blocks, TABLE_LIMIT * sizeof(*d->blocks),
                        d->table_count * sizeof(*d->blocks),
                        (d->table_count + 1) * sizeof(*d->blocks), &d->blocks_prefault);
    dbt_prefault_linear(d->table_used, TABLE_LIMIT * sizeof(*d->table_used),
                        d->table_count * sizeof(*d->table_used),
                        (d->table_count + 1) * sizeof(*d->table_used), &d->table_used_prefault);
    memcpy(d->words + d->words_used, guest, nguest * 4);
    struct block *b = &d->blocks[d->table_count];
    bool startup = tag == 0 && d->generation == d->startup_gen &&
                   !atomic_load_explicit(&d->startup_sealed, memory_order_relaxed) &&
                   d->startup_shared_words < STARTUP_TAG_MAX_WORDS;
    if (startup)
        d->startup_shared_words += nhost;
    *b = (struct block){
        .pc = pc,
        .code = code,
        .next = d->page_head[h],
        .words = (uint32_t)d->words_used,
        .nguest = nguest,
        .startup = startup ? 1u : 0u,
        .parked = 0,
        .trace = 0,
        .fast_loop = 0,
        .tag = (uint16_t)tag,
        .first = 0,
    };
    d->words_used += nguest;
    if (block_cross_page(pc, nguest))
        d->cross_page_blocks++;
    if (tag)
        dbt_note_tagged_insert(d, d->table_count);
    d->table_used[d->table_count++] = (uint32_t)i;
    d->page_head[h] = (uint32_t)d->table_count;
    return b;
}

/*
 * Remove the block with key `key` from the translation table, leaving a tombstone that never
 * hits. Old entries in the threads' jump caches need not be removed: they point to the
 * invalidated block's entry, which jumps to the forwarding stub. Lock held
 */
void dbt_table_remove(struct appine_dbt *d, uint64_t key)
{
    struct table *t = d->table;
    for (size_t i = table_index(t, key); t->slots[i].code; i = (i + 1) & table_mask(t)) {
        if (t->slots[i].pc == key) {
            __atomic_store_n(&t->slots[i].pc, JC_EMPTY, __ATOMIC_RELEASE);
            d->table_dead++;
            break;
        }
    }
}

/* Replace the whole shadow return stack with empty entries: the code holding the landing pads is
 * about to be overwritten */
void dbt_rs_reset(struct appine_dbt_thread *t)
{
    for (unsigned i = 0; i < RS_ENTRIES; i++) {
        t->rs[i][0] = 1; /* misaligned, never a RET target; if matched, rs_miss still looks up */
        t->rs[i][1] = (uint64_t)(uintptr_t)t->d->rs_miss;
    }
    if (t->rs_prof_dirty) {
        memset((uint8_t *)t->rs + TRACE_PROF_OFF, 0, APPINE_PAGE_SIZE - TRACE_PROF_OFF);
        t->rs_prof_dirty = false;
    }
}

/*
 * blocks is full, but mostly with invalidated blocks (a JIT repeatedly rewriting and
 * retranslating the same code): remove their records, then rebuild the translation table at the
 * same size to remove the tombstones, with no full flush needed. The invalidated blocks' code stays
 * in the code cache, and their entries still jump to the forwarding stubs. Lock held; returns
 * false if allocating the new table fails
 */
bool dbt_compact_blocks(struct appine_dbt *d)
{
    struct table *table = dbt_table_new(d->table->bits);
    if (!table)
        return false;
    size_t n = 0, words = 0, cross = 0;
    size_t tagged_lo = 0, tagged_hi = 0, tagged_cnt = 0;
    memset(d->page_head, 0, sizeof(*d->page_head) << PAGE_BUCKET_BITS);
    for (size_t k = 0; k < d->table_count; k++) {
        struct block b = d->blocks[k];
        if (!b.code)
            continue;
        memmove(d->words + words, d->words + b.words, b.nguest * 4);
        b.words = (uint32_t)words;
        words += b.nguest;
        if (!b.trace && block_cross_page(b.pc, b.nguest))
            cross++;
        if (b.tag) {
            if (!tagged_cnt)
                tagged_lo = n;
            tagged_hi = n + 1;
            tagged_cnt++;
        }
        unsigned h = page_bucket(b.pc >> APPINE_PAGE_SHIFT);
        b.next = d->page_head[h];
        struct block *dst = &d->blocks[n++];
        *dst = b;
        if (b.trace)
            dbt_trace_on_move(d, &b, dst);
        d->page_head[h] = (uint32_t)n;
    }
    d->table_count = n;
    d->words_used = words;
    d->cross_page_blocks = cross;
    d->tagged_block_lo = tagged_lo;
    d->tagged_block_hi = tagged_hi;
    d->tagged_block_count = tagged_cnt;
    d->blocks_dead = 0;
    table_rebuild(d, table);
    return true;
}

/*
 * Discard all translations. Lock held, and no other thread is in translated code or looking up
 * the table without the lock: they have all stopped in the dispatcher, or are not in dbt_run
 * (flush_world).
 */
void dbt_flush_locked(struct appine_dbt *d)
{
    dbt_cache_note_end_locked(d, dbt_cache_used_a(d));
    if (d->used_words > ARENA_B_START_WORDS)
        dbt_cache_note_end_locked(d, d->used_words);
    dbt_cold_note_start_locked(d, d->cold_a_words);
    dbt_cold_note_start_locked(d, d->cold_b_words);
    if (d->veneer_words > d->high_veneer_words)
        d->high_veneer_words = d->veneer_words;
    struct table *t = d->table;
    for (size_t i = 0; i < d->table_count; i++) {
        if (d->table_used[i] != SLOT_NONE)
            t->slots[d->table_used[i]] = (struct dbt_slot){0, NULL};
        d->page_head[page_bucket(d->blocks[i].pc >> APPINE_PAGE_SHIFT)] = 0;
        d->page_parked[page_bucket(d->blocks[i].pc >> APPINE_PAGE_SHIFT)] = 0;
    }
    d->table_count = d->table_occupied = d->table_dead = d->blocks_dead = d->nparked = 0;
    if (d->table_bloom)
        dbt_release_pages(d->table_bloom, TABLE_BLOOM_BYTES);
    d->words_used = 0;
    d->cross_page_blocks = 0;
    d->tagged_block_lo = 0;
    d->tagged_block_hi = 0;
    d->tagged_block_count = 0;
    d->stale = false;
    d->has_ro_folded = false;
    d->has_ro_cross_file = false;
    d->ro_pool_stale = false;
    d->nsources = d->ntrusted = d->nparkable = 0;
    dbt_clear_flush_wanted(d);
    d->used_words = ARENA_A_START_WORDS;
    d->arena_a_used = 0;
    __atomic_store_n(&d->cold_a_words, ARENA_A_END_WORDS, __ATOMIC_RELAXED);
    __atomic_store_n(&d->cold_b_words, ARENA_B_END_WORDS, __ATOMIC_RELAXED);
    d->cold_reserve = 0;
    d->veneer_words = 0;
    if (d->veneer_map)
        dbt_release_pages(d->veneer_map, VENEER_MAP_BYTES);
    size_t nf = atomic_load_explicit(&d->arena_fault_count, memory_order_relaxed);
    if (nf > d->arena_fault_high)
        d->arena_fault_high = nf;
    atomic_store_explicit(&d->arena_fault_count, 0, memory_order_relaxed);
    size_t nfx = atomic_load_explicit(&d->arena_fast_fixup_count, memory_order_relaxed);
    if (nfx > d->arena_fast_fixup_high)
        d->arena_fast_fixup_high = nfx;
    atomic_store_explicit(&d->arena_fast_fixup_count, 0, memory_order_relaxed);
    __atomic_store_n(&d->bg_prewarm_words, 0, __ATOMIC_RELAXED);
    dbt_trace_flush_locked(d);
    __atomic_store_n(&d->retire_gen, d->retire_gen + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&d->generation, d->generation + 1, __ATOMIC_RELEASE);
    d->st->flushes++;
}

/*
 * Keep invalidated blocks from being executed: the entry (two places, before and after the kick
 * check) is changed to jump to a forwarding stub. The forwarding stub exits with R_CHAIN and the
 * old entry as the patch site, so after retranslation the old entry jumps directly to the new
 * block, and branches of other blocks linked to the old entry need not be found and rewritten.
 * Another thread may be executing this block: it still runs to the end of the block, just as on
 * hardware another core may still execute old instructions before a context synchronization.
 *
 * The forwarding stubs must be synced before the entries can jump to them, and every sync waits
 * for the instruction cache's invalidation broadcast to complete, so blocks are done in batches:
 * retire_add writes the forwarding stub, and retire_flush syncs all forwarding stubs, changes all
 * entries, then syncs once more.
 * Lock held
 */

void dbt_retire_flush(struct appine_dbt *d, struct retire_batch *r)
{
    if (!r->n)
        return;
    void *start[RETIRE_BATCH * 2], *end[RETIRE_BATCH * 2];
    unsigned nphase1 = 1;
    start[0] = r->fwd_start;
    end[0] = d->cache + d->used_words;
    if (r->veneer_start && r->veneer_end > r->veneer_start) {
        start[nphase1] = r->veneer_start;
        end[nphase1] = r->veneer_end;
        nphase1++;
    }
    sync_written(d, start, end, nphase1);
    unsigned nsync = 0;
    for (unsigned i = 0; i < r->n; i++) {
        struct block *b = r->blocks[i];
        uint32_t *code = b->code;
        uint32_t *target = r->targets[i];
        bool fp = dbt_code_has_fp_entry(d, code);
        unsigned body = fp ? 2 * ENTRY_CHECK_WORDS : ENTRY_CHECK_WORDS;
        if (r->park[i])
            b->first = code[body];
        *rw(d, code) = enc_b((intptr_t)target - (intptr_t)code);
        __atomic_store_n(rw(d, code + ENTRY_CHECK_WORDS), enc_b(-ENTRY_CHECK_WORDS * 4), __ATOMIC_RELAXED);
        if (fp)
            __atomic_store_n(rw(d, code + 2 * ENTRY_CHECK_WORDS),
                             enc_b(-2 * ENTRY_CHECK_WORDS * 4), __ATOMIC_RELAXED);
        start[nsync] = code;
        end[nsync] = code + body + 1;
        nsync++;
        if (b->trace && d->traces && b->first < TRACE_MAX) {
            uint16_t loff = d->traces[b->first].loop_off;
            if (loff > ENTRY_CHECK_WORDS) {
                uint32_t *loop = code + loff;
                __atomic_store_n(rw(d, loop), enc_b((intptr_t)target - (intptr_t)loop),
                                 __ATOMIC_RELAXED);
                start[nsync] = loop;
                end[nsync] = loop + 1;
                nsync++;
            }
        }
    }
    sync_written(d, start, end, nsync);
    for (unsigned i = 0; i < r->n; i++) {
        struct block *b = r->blocks[i];
        dbt_table_remove(d, block_key(b));
        if (r->park[i]) {
            b->parked = 1;
            d->nparked++;
            d->page_parked[page_bucket(b->pc >> APPINE_PAGE_SHIFT)]++;
            continue;
        }
        if (b->trace)
            dbt_trace_on_retire(d, b);
        if (b->tag)
            dbt_note_tagged_remove(d);
        b->code = NULL;
        d->blocks_dead++;
        d->st->invalidated++;
    }
    /* Readers observing this epoch must also see the forwarding entries and table removals. */
    __atomic_store_n(&d->retire_gen, d->retire_gen + 1, __ATOMIC_RELEASE);
    r->n = 0;
    r->veneer_start = r->veneer_end = NULL;
}

/* Invalidate a parked block: its entry already jumps to the forwarding stub */
void dbt_kill_parked(struct appine_dbt *d, struct block *b)
{
    b->parked = 0;
    if (b->tag)
        dbt_note_tagged_remove(d);
    b->code = NULL;
    d->nparked--;
    d->page_parked[page_bucket(b->pc >> APPINE_PAGE_SHIFT)]--;
    d->blocks_dead++;
    d->st->invalidated++;
}

/* Invalidate b: write its forwarding stub first (16 words each), and leave the entry for
 * retire_flush to change together with the others. With `park` it is only parked (revive).
 * Returns false if the code cache (or veneer island for cross-half forwarding) has no room. */
bool dbt_retire_add(struct appine_dbt *d, struct retire_batch *r, struct block *b, bool park)
{
    if (r->n == RETIRE_BATCH ||
        (r->n > 0 && dbt_cache_next_cursor(d, d->used_words, 16) != d->used_words))
        dbt_retire_flush(d, r);
    if (!dbt_cache_fits(d, d->used_words, 16))
        return false;
    size_t next = dbt_cache_next_cursor(d, d->used_words, 16);
    uint32_t *fwd_buf = d->cache + next;
    uint32_t *loop = NULL;
    if (b->trace && d->traces && b->first < TRACE_MAX &&
        d->traces[b->first].loop_off > ENTRY_CHECK_WORDS)
        loop = b->code + d->traces[b->first].loop_off;
    bool need_veneer = !dbt_in_b_range(b->code, fwd_buf) || (loop && !dbt_in_b_range(loop, fwd_buf));
    if (need_veneer && d->veneer_words + VENEER_WORDS > VENEER_MAX_WORDS)
        return false;

    size_t slot_w = dbt_cache_alloc_words(d, 16);
    struct xlate fwd = {.d = d, .buf = d->cache + slot_w, .wdelta = d->rw_delta, .st = d->st},
                 *x = &fwd;
    emit_mov_const(x, T1, (uint64_t)(uintptr_t)b->code);
    emit_mov_const(x, T0, b->pc);
    emit(x, enc_movz(T2, R_CHAIN | (b->tag ? 0 : LINK_SHARED), 0));
    emit(x, enc_b((intptr_t)d->exit - (intptr_t)here(x)));
    while (x->n < 16)
        emit(x, enc_b(4)); /* padding: forwarding stubs are laid out every 16 words */
    uint32_t *target = x->buf;
    if (need_veneer) {
        uint32_t *v = d->cache + VENEER_BASE_WORDS + d->veneer_words;
        d->veneer_words += VENEER_WORDS;
        dbt_emit_veneer_at(d, v, x->buf);
        if (!r->veneer_start)
            r->veneer_start = v;
        r->veneer_end = v + VENEER_WORDS;
        target = v;
    }
    if (!r->n)
        r->fwd_start = x->buf;
    r->targets[r->n] = target;
    r->park[r->n] = park;
    r->blocks[r->n++] = b;
    return true;
}

static bool block_matches(const struct appine_dbt *d, const struct appine_mmu *mmu,
                          const struct block *b, struct exec_span_view *view);

/*
 * Invalidate the blocks that start in the pages covered by [start, start + len); if a forwarding
 * stub does not fit, request a full flush instead, done by the next thread to enter the
 * dispatcher. With `mmu`, only blocks whose guest instruction words differ from the current ones
 * are invalidated (a translation depends only on the pc and the instruction words; literals are
 * also read only at run time): a JIT rewriting one piece of code issues ic ivau for only a line or
 * two, while ic ivau is recorded per page, so blocks of other methods in the same page remain
 * usable. HotSpot keeps rewriting inline caches and method entries, and invalidating the whole
 * page each time would retranslate 310,000 blocks per Maven build. After an unmap or the removal
 * of exec permission the page has no executable mapping, and all its blocks are invalidated.
 * Parked blocks are left alone: they are checked anyway when revived. Without `mmu` every block
 * in the range is invalidated, parked ones included. Lock held
 */
static void taint_immutable_table_locked(struct appine_dbt *d, struct immutable_sources *imm,
                                       uint64_t first_page, uint64_t last_page, bool flush_if_used)
{
    if (!imm || !imm->n)
        return;
    /* Find first entry whose last page >= first_page (entries are sorted, non-overlapping). */
    unsigned lo = 0, hi = imm->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        uint64_t s_last = (imm->s[mid].start + imm->s[mid].len - 1) >> APPINE_PAGE_SHIFT;
        if (s_last < first_page)
            lo = mid + 1;
        else
            hi = mid;
    }
    bool tainted = false;
    bool used_hit = false;
    for (unsigned i = lo; i < imm->n; i++) {
        uint64_t s_first = imm->s[i].start >> APPINE_PAGE_SHIFT;
        if (s_first > last_page)
            break;
        uint64_t bit = UINT64_C(1) << (i & 63);
        if (!(atomic_load_explicit(&imm->valid[i >> 6], memory_order_relaxed) & bit))
            continue;
        if (!tainted) {
            /* Advance inval_seq BEFORE clearing valid bits so unlocked prepare_block() readers
             * cannot observe a mid-translation valid==0 transition under the old inval_seq. */
            dbt_advance_inval_seq(d);
            tainted = true;
        }
        uint64_t prev = atomic_fetch_and_explicit(&imm->valid[i >> 6], ~bit, memory_order_release);
        if ((prev & bit) && flush_if_used &&
            (atomic_load_explicit(&imm->used[i >> 6], memory_order_relaxed) & bit))
            used_hit = true;
    }
    if (tainted)
        dbt_advance_inval_seq(d);
    if (used_hit && d->has_ro_folded)
        dbt_request_flush(d);
}

static void taint_immutable_locked(struct appine_dbt *d, uint64_t first_page, uint64_t last_page)
{
    taint_immutable_table_locked(d, d->immutable, first_page, last_page, false);
    taint_immutable_table_locked(d, d->ro_immutable, first_page, last_page, true);
}

static inline bool invalidate_block_locked(struct appine_dbt *d, const struct appine_mmu *mmu,
                                           struct block *b, struct exec_span_view *view,
                                           struct retire_batch *r)
{
    if (b->parked) {
        if (!mmu)
            dbt_kill_parked(d, b);
        return true;
    }
    if (mmu && block_matches(d, mmu, b, view))
        return true;
    return dbt_retire_add(d, r, b, false);
}

void dbt_invalidate_locked(struct appine_dbt *d, const struct appine_mmu *mmu, unsigned caller_tag,
                           uint64_t start, uint64_t len)
{
    if (!len)
        return;
    if (!mmu)
        dbt_advance_inval_seq(d);
    uint64_t end = start + len - 1, first = start >> APPINE_PAGE_SHIFT, last = end >> APPINE_PAGE_SHIFT;
    if (end < start)
        last = UINT64_MAX >> APPINE_PAGE_SHIFT;
    taint_immutable_locked(d, first, last);
    if (UNLIKELY(d->flushed_live))
        dbt_flushed_invalidate_range_locked(d, first, last);
    /* A very large range (unmapping a library): look at every block in turn, which is cheaper
     * than a full flush, and other threads need not retranslate either. In a CodeGroup
     * (caller_tag != 0), another member's private translations live in a distinct guest address
     * space and are skipped; if the range is also disjoint from `d->shared`, bound large scans
     * to `[tagged_block_lo, tagged_block_hi)`. */
    struct retire_batch r = {.n = 0};
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    if (end < start || last - first >= INVALIDATE_MAX_PAGES) {
        size_t lo = 0, hi = d->table_count;
        uint64_t shared_first = (first > 0 && d->cross_page_blocks > 0) ? first - 1 : first;
        if (caller_tag && d->shared && !dbt_flush_pending_relaxed(d) &&
            !shared_ranges_overlaps_pages(d->shared, shared_first, last)) {
            if (!d->tagged_block_count) {
                lo = hi = 0;
            } else {
                lo = d->tagged_block_lo;
                if (d->tagged_block_hi < hi)
                    hi = d->tagged_block_hi;
            }
        }
        for (size_t i = lo; i < hi; i++) {
            struct block *b = &d->blocks[i];
            if (!b->code || b->trace || !dbt_tag_matches_caller(b->tag, caller_tag))
                continue;
            uint64_t b_first = b->pc >> APPINE_PAGE_SHIFT;
            uint64_t b_last = (b->pc + 4ull * b->nguest - 1) >> APPINE_PAGE_SHIFT;
            if (b_last < first || b_first > last)
                continue;
            if (!invalidate_block_locked(d, mmu, b, &view, &r))
                goto full;
        }
        if (!dbt_trace_invalidate_locked(d, mmu, caller_tag, first, last, &r))
            goto full;
        dbt_retire_flush(d, &r);
        return;
    }
    if (first > 0 && d->cross_page_blocks > 0) {
        uint64_t prev = first - 1;
        uint32_t *link = &d->page_head[page_bucket(prev)];
        while (*link) {
            struct block *b = &d->blocks[*link - 1];
            if (!b->code) {
                *link = b->next;
                continue;
            }
            link = &b->next;
            if (b->trace || !dbt_tag_matches_caller(b->tag, caller_tag) ||
                b->pc >> APPINE_PAGE_SHIFT != prev ||
                ((b->pc + 4ull * b->nguest - 1) >> APPINE_PAGE_SHIFT) < first)
                continue;
            if (!invalidate_block_locked(d, mmu, b, &view, &r))
                goto full;
        }
    }
    for (uint64_t page = first; page <= last; page++) {
        uint32_t *link = &d->page_head[page_bucket(page)];
        while (*link) {
            struct block *b = &d->blocks[*link - 1];
            /* A JIT may rewrite one block thousands of times between compactions. */
            if (!b->code) {
                *link = b->next;
                continue;
            }
            link = &b->next;
            if (b->trace || !dbt_tag_matches_caller(b->tag, caller_tag) ||
                b->pc >> APPINE_PAGE_SHIFT != page)
                continue;
            if (!invalidate_block_locked(d, mmu, b, &view, &r))
                goto full;
        }
    }
    if (!dbt_trace_invalidate_locked(d, mmu, caller_tag, first, last, &r))
        goto full;
    dbt_retire_flush(d, &r);
    return;
full:
    dbt_retire_flush(d, &r);
    dbt_request_flush(d);
}

/*
 * Leader `pc` failed the shared check, and the dispatcher has Tier 0 execute the leader. The first
 * time it is only recorded: cases such as the stack not having grown that far yet are resolved
 * once the members' own accesses have run. The second time it goes into nogroup and covering
 * blocks (in pc's page, plus page - 1 for cross-page blocks, traces, and any enclosing caller that
 * inlined a cross-page leaf callee) are retired so retranslation skips grouping. Lock held.
 */
void dbt_ungroup(struct appine_dbt *d, uint64_t pc, const uint32_t *site)
{
    int empty = -1;
    for (unsigned i = 0; i < STRIKES; i++) {
        if (d->strikes[i] == pc) {
            d->strikes[i] = 0;
            goto ungroup;
        }
        if (empty < 0 && d->strikes[i] == 0)
            empty = (int)i;
    }
    unsigned slot = empty >= 0 ? (unsigned)empty : d->strikes_next++ % STRIKES;
    d->strikes[slot] = pc;
    return;
ungroup:
    {
        /* prepare reads these without the lock. An odd snapshot (or a changed even one)
         * cannot be installed or seed a template under an inconsistent grouping key. */
        uint64_t seq = atomic_load_explicit(&d->inval_seq, memory_order_relaxed);
        unsigned count = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
        atomic_store_explicit(&d->inval_seq, seq + 1, memory_order_relaxed);
        atomic_thread_fence(memory_order_release);
        dbt_nogroup_bloom_add(d, pc);
        atomic_store_explicit(&d->nogroup[d->nogroup_next++ % NOGROUP_MAX], pc, memory_order_relaxed);
        if (count < NOGROUP_MAX)
            atomic_store_explicit(&d->nogroup_count, count + 1, memory_order_relaxed);
        atomic_store_explicit(&d->inval_seq, seq + 2, memory_order_release);
    }
    d->st->ungrouped++;
    uint64_t page = pc >> APPINE_PAGE_SHIFT;
    struct retire_batch r = {.n = 0};
    bool ok = true;
    uint64_t first_p = (page > 0 && d->cross_page_blocks > 0) ? page - 1 : page;
    for (uint64_t p = first_p; p <= page && ok; p++) {
        for (uint32_t i = d->page_head[page_bucket(p)]; i; i = d->blocks[i - 1].next) {
            struct block *b = &d->blocks[i - 1];
            if (!b->code || b->trace || b->pc > pc || pc >= b->pc + 4ull * b->nguest)
                continue;
            if (b->parked) {
                dbt_kill_parked(d, b);
            } else if (!dbt_retire_add(d, &r, b, false)) {
                ok = false;
                break;
            }
        }
    }
    if (ok && !dbt_trace_ungroup(d, pc, &r))
        ok = false;
    /* A grouped access inside an inlined same-file leaf callee reports the callee's PC, which may
     * sit on a different page from the enclosing caller block: only scan d->blocks if neither the
     * page-bucket loop nor dbt_trace_ungroup already retired a block covering `site`. */
    if (ok && dbt_cache_contains_code(d, site)) {
        bool site_retired = false;
        for (unsigned k = 0; k < r.n; k++) {
            const struct block *b = r.blocks[k];
            if (b->code <= site && site < b->code + MAX_BLOCK_WORDS) {
                site_retired = true;
                break;
            }
        }
        if (!site_retired) {
            struct block *enclosing = NULL;
            for (size_t i = 0; i < d->table_count; i++) {
                struct block *b = &d->blocks[i];
                if (!b->code || b->parked || b->trace || !b->ro_folded)
                    continue;
                if (b->code <= site && site < b->code + MAX_BLOCK_WORDS &&
                    (!enclosing || b->code > enclosing->code))
                    enclosing = b;
            }
            if (enclosing &&
                !(enclosing->pc <= pc && pc < enclosing->pc + 4ull * enclosing->nguest) &&
                !dbt_retire_add(d, &r, enclosing, false))
                ok = false;
        }
    }
    if (!ok)
        dbt_request_flush(d);
    dbt_retire_flush(d, &r);
}


/* Retire every live or parked block starting at `pc`. Returns false if the code cache has no room
 * for a forwarding stub. Lock held (or no threads attached). */
bool dbt_retire_pc(struct appine_dbt *d, struct retire_batch *r, uint64_t pc)
{
    uint64_t page = pc >> APPINE_PAGE_SHIFT;
    for (uint32_t i = d->page_head[page_bucket(page)]; i; i = d->blocks[i - 1].next) {
        struct block *b = &d->blocks[i - 1];
        if (!b->code || b->pc != pc)
            continue;
        if (b->parked) {
            dbt_kill_parked(d, b);
        } else if (!dbt_retire_add(d, r, b, false)) {
            return false;
        }
    }
    return true;
}


/* Whether a block's guest instruction words at translation equal those at the same address in
 * `mmu` now; `view` caches the last 4 KiB page or 2 MiB superpage span looked up. */
static bool block_matches(const struct appine_dbt *d, const struct appine_mmu *mmu,
                          const struct block *b, struct exec_span_view *view)
{
    if (UNLIKELY(b->trace))
        return d->traces && b->first < TRACE_MAX && dbt_trace_matches(d, mmu, &d->traces[b->first]);
    size_t avail = 0;
    const uint8_t *host = dbt_exec_span_at(mmu, b->pc, view, &avail);
    if (!host)
        return false;
    size_t bytes = (size_t)b->nguest * 4;
    if (LIKELY(bytes <= avail))
        return memcmp(host, d->words + b->words, bytes) == 0;
    if (memcmp(host, d->words + b->words, avail) != 0)
        return false;
    const uint8_t *host1 = dbt_exec_span_at(mmu, b->pc + avail, view, NULL);
    return host1 && memcmp(host1, (const uint8_t *)(d->words + b->words) + avail, bytes - avail) == 0;
}

/* The block lies entirely within one of the previous user's file mappings (recorded by
 * appine_dbt_trust): while its page is not mapped yet it is worth parking, since the same content
 * will most likely be mapped back later; blocks in anonymous memory (JIT-generated code) will
 * most likely not match next time */
static bool block_parkable(const struct appine_dbt *d, const struct block *b, unsigned *last)
{
    unsigned n = d->nparkable;
    if (!n)
        return false;
    uint64_t end = b->pc + (uint64_t)b->nguest * 4;
    if (*last < n && b->pc >= d->parkable[*last][0] && end <= d->parkable[*last][1])
        return true;
    for (unsigned i = 0; i < n; i++) {
        if (b->pc >= d->parkable[i][0] && end <= d->parkable[i][1]) {
            *last = i;
            return true;
        }
    }
    return false;
}

/* The block lies entirely within a range given by appine_dbt_trust */
static bool block_trusted(const struct appine_dbt *d, const struct block *b, unsigned *last)
{
    if (UNLIKELY(b->trace))
        return false;
    unsigned n = d->ntrusted;
    if (!n)
        return false;
    uint64_t end = b->pc + (uint64_t)b->nguest * 4;
    if (*last < n && b->pc >= d->trusted[*last][0] && end <= d->trusted[*last][1])
        return true;
    for (unsigned i = 0; i < n; i++) {
        if (b->pc >= d->trusted[i][0] && end <= d->trusted[i][1]) {
            *last = i;
            return true;
        }
    }
    return false;
}

/*
 * After an instance changes address space and before its first run: check the guest instruction
 * words block by block in a single pass and invalidate or park those that do not match. It is the
 * same check as when copying a translation template, only done all at once, saving the per-block
 * copying, relinking and instruction-cache syncing. Blocks whose page is not mapped yet (shared
 * libraries waiting for the dynamic linker) are parked for lazy revival on first execution. When
 * more than half of live blocks fail to match (another program was exec'd), abandon without
 * flushing the pending retirement batch and request a full flush. Lock held
 */
void dbt_recheck(struct appine_dbt *d, const struct appine_cpu *c)
{
    d->stale = false;
    if (d->ro_pool_stale) {
        d->ro_pool_stale = false;
        d->ntrusted = d->nparkable = 0;
        dbt_request_flush(d);
        return;
    }
    const size_t live = d->table_count - d->blocks_dead - d->nparked;
    size_t bad = 0;
    unsigned last_trusted = 0, last_parkable = 0;
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    struct retire_batch r = {.n = 0};
    for (size_t i = 0; i < d->table_count; i++) {
        struct block *b = &d->blocks[i];
        if (!b->code || b->parked || block_trusted(d, b, &last_trusted) ||
            block_matches(d, c->mmu, b, &view))
            continue;
        bool park = !b->trace && !view.host && !block_cross_page(b->pc, b->nguest) &&
                    block_parkable(d, b, &last_parkable);
        if (!park && ++bad * 2 > live) {
            d->ntrusted = d->nparkable = 0;
            dbt_request_flush(d);
            return;
        }
        if (!dbt_retire_add(d, &r, b, park)) {
            d->ntrusted = d->nparkable = 0;
            dbt_request_flush(d);
            return;
        }
    }
    dbt_retire_flush(d, &r);
    d->ntrusted = d->nparkable = 0;
}

/*
 * Put a parked block back into the translation table (revive). If the tombstone left when it was
 * parked is still there (the table has not been rebuilt since), restore it in place: the code has
 * not changed, so a thread looking up the table without the lock is right whichever of the before
 * and after states it reads. If it were inserted into another empty slot, no record would point
 * to that tombstone any more, and after a full flush (flush_locked only clears the slots recorded
 * in table_used) it would still occupy its slot without being counted; with repeated parking,
 * reviving and flushing, the table would fill up, and neither insertion nor lookup would find an
 * empty slot. Lock held
 */
static bool table_has_key(const struct table *t, uint64_t key)
{
    for (size_t i = table_index(t, key); t->slots[i].code; i = (i + 1) & table_mask(t))
        if (t->slots[i].pc == key)
            return true;
    return false;
}

static void table_relink(struct appine_dbt *d, size_t k)
{
    struct table *t = d->table;
    const struct block *b = &d->blocks[k];
    if (d->table_bloom)
        dbt_table_bloom_add(d->table_bloom, b->pc);
    size_t i = d->table_used[k];
    if (i != SLOT_NONE && t->slots[i].pc == JC_EMPTY && t->slots[i].code == b->code) {
        d->table_dead--;
        __atomic_store_n(&t->slots[i].pc, block_key(b), __ATOMIC_RELEASE);
        return;
    }
    i = table_index(t, block_key(b));
    while (t->slots[i].code)
        i = (i + 1) & table_mask(t);
    d->table_occupied++;
    __atomic_store_n(&t->slots[i].pc, block_key(b), __ATOMIC_RELAXED);
    __atomic_store_n(&t->slots[i].code, b->code, __ATOMIC_RELEASE);
    d->table_used[k] = (uint32_t)i;
}

/*
 * The dispatcher did not find pc, and its page has parked blocks (recheck): check the parked
 * blocks of the same page together; those whose guest instruction words match the current ones
 * get their entries restored and go back into the table, with no retranslation or template copy
 * needed; those that do not match are invalidated. A page at a time: each parked block exits here
 * through the forwarding stub the first time it is executed, and when reviving them one by one,
 * those exits alone would use up the time saved. Links to a parked block always jump to its
 * entry, which while parked exits here through the forwarding stub, so code that has not been
 * checked is never executed. When the table is too full nothing is revived, and the normal
 * translation path grows the table. Lock held
 */
/* Sync the revived batch first, then put it into the table; only then can other threads jump
 * there */
static void revive_flush(struct appine_dbt *d, const uint32_t *idx, unsigned n)
{
    if (!n)
        return;
    void *start[RETIRE_BATCH], *end[RETIRE_BATCH];
    for (unsigned k = 0; k < n; k++) {
        uint32_t *code = d->blocks[idx[k]].code;
        unsigned body = dbt_code_has_fp_entry(d, code) ? 2 * ENTRY_CHECK_WORDS : ENTRY_CHECK_WORDS;
        start[k] = code;
        end[k] = code + body + 1;
    }
    sync_written(d, start, end, n);
    for (unsigned k = 0; k < n; k++)
        table_relink(d, idx[k]);
}

void dbt_revive(struct appine_dbt *d, const struct appine_cpu *c, uint64_t pc)
{
    uint64_t page = pc >> APPINE_PAGE_SHIFT;
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    uint32_t idx[RETIRE_BATCH];
    unsigned n = 0;
    /* The first instruction of each entry check is fixed for every block (prepare_block), so only
     * the first body instruction (`b->first`) needs to be saved across parking. */
    uint32_t check = enc_ldr_x(d->r->t0, d->r->ctx, offsetof(struct appine_cpu, pending));
    uint32_t fp_check = enc_ldr_w(d->r->t0, d->r->ctx, offsetof(struct appine_cpu, dbt_fp_loaded));
    for (uint32_t i = d->page_head[page_bucket(page)]; i; i = d->blocks[i - 1].next) {
        struct block *b = &d->blocks[i - 1];
        if (!b->parked || b->pc >> APPINE_PAGE_SHIFT != page)
            continue;
        if (table_has_key(d->table, block_key(b))) {
            dbt_kill_parked(d, b);
            continue;
        }
        if (!block_matches(d, c->mmu, b, &view)) {
            /* The page has no entry yet (large mappings fill entries on demand): keep it; when
             * the dispatcher cannot fetch the instruction, Tier 0 reports the page fault, and it
             * comes back after the kernel layer fills in the entry */
            if (!view.host)
                break;
            dbt_kill_parked(d, b);
            continue;
        }
        if (d->table_occupied + n >= ((size_t)3 << d->table->bits) / 4)
            break;
        if (n == RETIRE_BATCH) {
            revive_flush(d, idx, n);
            n = 0;
        }
        if (dbt_code_has_fp_entry(d, b->code)) {
            *rw(d, b->code) = fp_check;
            *rw(d, b->code + ENTRY_CHECK_WORDS) = check;
            *rw(d, b->code + 2 * ENTRY_CHECK_WORDS) = b->first;
        } else {
            *rw(d, b->code) = check;
            *rw(d, b->code + ENTRY_CHECK_WORDS) = b->first;
        }
        b->parked = 0;
        d->nparked--;
        d->page_parked[page_bucket(page)]--;
        idx[n++] = i - 1;
    }
    revive_flush(d, idx, n);
}


/* ---- Translation templates: shared by all instances (the engine/dbt-cache map) ---- */

/*
 * A block's translation depends only on its guest pc and the instruction words it translated
 * (plus the global feature set and the instance's register assignment), not on the process or
 * the mappings. Every translated block is stored as a template; when another instance (that of
 * another address space: the threads of one address space, and the address spaces of one code
 * group, share one instance) translates the same pc, it first compares the instruction words
 * recorded in the template with those in its own memory, and if they match it copies the template
 * into its own code cache, recomputing only the few b instructions that jump to routines. Links
 * between blocks are patched in each copy, so different processes mapping different code at the
 * same address do not affect each other. When the template arena is full it is discarded
 * entirely, since instances only copy templates and never reference them.
 *
 * All threads of all processes use the templates, and with a single lock, workloads such as go
 * build that start compiler processes concurrently spent a tenth of their time on the lock, so
 * locking is sharded by bucket; allocating from the template arena uses another lock held only
 * briefly, and discarding everything holds all the locks (shards first, then allocation, the same
 * order as when storing a template).
 */
/* Demand-paged process-global template arena (trimmed via MADV_DONTNEED under memory pressure).
 * Sized to retain large multi-process working sets (e.g. Firefox's libxul.so Parent U forkserver
 * `.dbt` import plus live translations) without mid-startup arena wipes. */
#define TEMPLATE_BYTES (UINT64_C(512) << 20)
#define TEMPLATE_BUCKET_BITS 19
#define TEMPLATE_BUCKETS_BYTES (sizeof(struct template *) << TEMPLATE_BUCKET_BITS)
#define TEMPLATE_BUCKET_TAGS_BYTES (sizeof(uint16_t) << TEMPLATE_BUCKET_BITS)
#define TEMPLATE_SHARDS 64
/* The most versions kept for one pc: when a JIT repeatedly rewrites the same code, only the newest
 * few are kept */
#define TEMPLATES_PER_PC 4

/* Lock-free seqlock-protected snapshot of trace-head hint filters for hinted mapped `.dbt`
 * images. All fields are _Atomic uint64_t so lock-free readers have no C11 data race. */
struct mapped_hint_entry {
    _Atomic uint64_t start;
    _Atomic uint64_t len;
    _Atomic uint64_t id[5];
    _Atomic uint64_t r;
    _Atomic uint64_t bloom[MAPPED_HINT_BLOOM_WORDS];
};

static struct {
    struct {
        _Alignas(64) pthread_mutex_t lock;
        _Atomic uint64_t stores; /* monotonic count of anonymous templates published in this shard */
    } shards[TEMPLATE_SHARDS]; /* shard i covers buckets whose index mod TEMPLATE_SHARDS is i */
    pthread_mutex_t arena_lock;
    uint8_t *arena; /* mapped on first use, cleared when full */
    size_t used;
    size_t high; /* furthest allocation since the last memory-pressure trim */
    _Atomic size_t prefault; /* furthest byte prefaulted via MADV_POPULATE_WRITE since last trim */
    bool full; /* full: cleared after the threads storing templates release their shard locks */
    _Atomic uint64_t generation; /* bumped on every template_reset() or mapped eviction */
    struct template **buckets;   /* lazily mmap'd (TEMPLATE_BUCKETS_BYTES), reclaimed on reset/trim */
    uint16_t *bucket_tags;       /* L2-resident 16-bit per-bucket Bloom signature (1 MiB demand-paged) */
    /* Zero-copy read-only mmap'd `.dbt` images indexed by open-addressed byte-offset tables. */
    struct mapped_template_image *mapped[MAX_MAPPED_TEMPLATE_IMAGES];
    unsigned mapped_count;
    uint64_t mapped_lo; /* conservative min start across active mapped images */
    uint64_t mapped_hi; /* conservative max end across active mapped images */
    _Atomic uint64_t hint_seq; /* odd while rebuilding hint_cache under dbt_template_lock_all() */
    _Atomic unsigned hint_count;
    _Atomic uint64_t hint_lo;
    _Atomic uint64_t hint_hi;
    struct mapped_hint_entry hint_cache[MAX_MAPPED_TEMPLATE_IMAGES];
} templates = {
    .shards = {[0 ... TEMPLATE_SHARDS - 1] = {.lock = PTHREAD_MUTEX_INITIALIZER}},
    .arena_lock = PTHREAD_MUTEX_INITIALIZER,
    .mapped_lo = UINT64_MAX,
    .mapped_hi = 0,
    .hint_lo = UINT64_MAX,
    .hint_hi = 0,
};

static void mapped_rebuild_hint_cache_locked(void)
{
    atomic_fetch_add_explicit(&templates.hint_seq, 1, memory_order_seq_cst);
    unsigned hc = 0;
    uint64_t lo = UINT64_MAX, hi = 0;
    for (unsigned i = 0; i < templates.mapped_count; i++) {
        const struct mapped_template_image *m = templates.mapped[i];
        if (!m->has_trace_hints)
            continue;
        struct mapped_hint_entry *dst = &templates.hint_cache[hc++];
        atomic_store_explicit(&dst->start, m->source.start, memory_order_relaxed);
        atomic_store_explicit(&dst->len, m->source.len, memory_order_relaxed);
        for (unsigned k = 0; k < 5; k++)
            atomic_store_explicit(&dst->id[k], m->source.id[k], memory_order_relaxed);
        atomic_store_explicit(&dst->r, (uint64_t)(uintptr_t)m->r, memory_order_relaxed);
        for (unsigned k = 0; k < MAPPED_HINT_BLOOM_WORDS; k++)
            atomic_store_explicit(&dst->bloom[k], m->trace_hint_bloom[k], memory_order_relaxed);
        if (m->source_start < lo)
            lo = m->source_start;
        if (m->source_end > hi)
            hi = m->source_end;
    }
    atomic_store_explicit(&templates.hint_lo, lo, memory_order_relaxed);
    atomic_store_explicit(&templates.hint_hi, hi, memory_order_relaxed);
    atomic_store_explicit(&templates.hint_count, hc, memory_order_relaxed);
    atomic_fetch_add_explicit(&templates.hint_seq, 1, memory_order_release);
}

/* Lock-free check: returns false only when `pc` belongs to an untainted immutable mapping backed
 * by a mapped `.dbt` image with RECORD_FLAG_TRACE_HEAD hints AND `pc` is absent from its Bloom
 * filter. Fails open (returns true) on concurrent updates, unhinted images, or non-immutable code. */
bool dbt_mapped_trace_hint_allows(const struct appine_dbt *d, uint64_t pc)
{
    unsigned n = atomic_load_explicit(&templates.hint_count, memory_order_relaxed);
    if (!n)
        return true;
    uint64_t lo = atomic_load_explicit(&templates.hint_lo, memory_order_relaxed);
    uint64_t hi = atomic_load_explicit(&templates.hint_hi, memory_order_relaxed);
    if (pc < lo || pc >= hi)
        return true;
    const struct immutable_sources *imm = __atomic_load_n(&d->immutable, __ATOMIC_ACQUIRE);
    if (!imm || !imm->n)
        return true;
    uint64_t s1 = atomic_load_explicit(&templates.hint_seq, memory_order_acquire);
    if (UNLIKELY(s1 & 1u))
        return true;
    n = atomic_load_explicit(&templates.hint_count, memory_order_relaxed);
    unsigned b0, b1;
    dbt_mapped_hint_bits(pc, &b0, &b1);
    uint64_t want_r = (uint64_t)(uintptr_t)d->r;
    bool reject = false;
    for (unsigned i = 0; i < n; i++) {
        const struct mapped_hint_entry *e = &templates.hint_cache[i];
        uint64_t start = atomic_load_explicit(&e->start, memory_order_relaxed);
        uint64_t len = atomic_load_explicit(&e->len, memory_order_relaxed);
        uint64_t r = atomic_load_explicit(&e->r, memory_order_relaxed);
        if (r != want_r || pc < start || pc >= start + len)
            continue;
        uint64_t w0 = atomic_load_explicit(&e->bloom[b0 >> 6], memory_order_relaxed);
        uint64_t w1 = atomic_load_explicit(&e->bloom[b1 >> 6], memory_order_relaxed);
        if (((w0 >> (b0 & 63)) & 1u) != 0 && ((w1 >> (b1 & 63)) & 1u) != 0)
            return true;
        struct appine_dbt_source src = {.start = start, .len = len};
        for (unsigned k = 0; k < 5; k++)
            src.id[k] = atomic_load_explicit(&e->id[k], memory_order_relaxed);
        if (immutable_source_matches_pc_mode(imm, &src, pc, 4, false)) {
            reject = true;
            break;
        }
    }
    if (!reject)
        return true;
    atomic_thread_fence(memory_order_acquire);
    if (UNLIKELY(atomic_load_explicit(&templates.hint_seq, memory_order_relaxed) != s1))
        return true;
    return false;
}

static inline bool mapped_might_contain(uint64_t pc)
{
    if (!__atomic_load_n(&templates.mapped_count, __ATOMIC_ACQUIRE))
        return false;
    uint64_t lo = __atomic_load_n(&templates.mapped_lo, __ATOMIC_ACQUIRE);
    uint64_t hi = __atomic_load_n(&templates.mapped_hi, __ATOMIC_ACQUIRE);
    return pc >= lo && pc < hi;
}

static void mapped_image_free(struct mapped_template_image *m)
{
    if (m->slots)
        dbt_zfree(m->slots, m->slots_bytes);
    if (m->owns_mmap && m->base && m->map_len)
        munmap((void *)m->base, m->map_len);
    free(m);
}

void dbt_mapped_release(struct mapped_template_image *m)
{
    if (!m)
        return;
    if (atomic_fetch_sub_explicit(&m->refs, 1, memory_order_acq_rel) == 1)
        mapped_image_free(m);
}

struct mapped_template_image *dbt_mapped_retain(const struct appine_dbt_source *source,
                                                const struct regs *r)
{
    if (!source || !r || !__atomic_load_n(&templates.mapped_count, __ATOMIC_ACQUIRE))
        return NULL;
    /* All mutations to templates.mapped[] hold every shard via dbt_template_lock_all(), so
     * locking shard 0 excludes publication, replacement, and trimming off the fault guard. */
    pthread_mutex_t *lock = &templates.shards[0].lock;
    pthread_mutex_lock(lock);
    struct mapped_template_image *found = NULL;
    for (unsigned i = templates.mapped_count; i-- > 0;) {
        struct mapped_template_image *m = templates.mapped[i];
        if (m->r == r && dbt_source_same_file_base(&m->source, source)) {
            atomic_fetch_add_explicit(&m->refs, 1, memory_order_relaxed);
            found = m;
            break;
        }
    }
    pthread_mutex_unlock(lock);
    return found;
}

static inline uint64_t template_hash(uint64_t pc)
{
    return (pc >> 2) * GOLDEN;
}

static inline unsigned template_index_from_hash(uint64_t h)
{
    return (unsigned)(h >> (64 - TEMPLATE_BUCKET_BITS));
}

/* 4-bit Bloom signature packed into 16 bits from bits 44..29 of template_hash(pc). Always
 * non-zero, rejecting both empty buckets and ~98.3% of cold hash-bucket collisions in one load. */
static inline uint16_t template_tag_from_hash(uint64_t h)
{
    unsigned t = (unsigned)(h >> (64 - TEMPLATE_BUCKET_BITS - 16));
    return (uint16_t)((1u << (t & 15u)) | (1u << ((t >> 4) & 15u)) |
                      (1u << ((t >> 8) & 15u)) | (1u << ((t >> 12) & 15u)));
}

static unsigned template_index(uint64_t pc)
{
    return template_index_from_hash(template_hash(pc));
}

static inline bool template_tag_matches_at(unsigned idx, uint16_t tag, bool locked)
{
    uint16_t *tags = __atomic_load_n(&templates.bucket_tags,
                                     locked ? __ATOMIC_RELAXED : __ATOMIC_ACQUIRE);
    if (!tags)
        return false;
    return (__atomic_load_n(&tags[idx], __ATOMIC_RELAXED) & tag) == tag;
}

static inline struct template *template_bucket_head_at(unsigned idx, uint16_t tag, bool locked)
{
    if (!template_tag_matches_at(idx, tag, locked))
        return NULL;
    struct template **buckets = __atomic_load_n(&templates.buckets,
                                                locked ? __ATOMIC_RELAXED : __ATOMIC_ACQUIRE);
    return buckets ? __atomic_load_n(&buckets[idx], __ATOMIC_RELAXED) : NULL;
}

static inline struct template *template_bucket_head_locked(uint64_t pc)
{
    uint64_t h = template_hash(pc);
    return template_bucket_head_at(template_index_from_hash(h), template_tag_from_hash(h), true);
}

bool dbt_templates_empty(void)
{
    return __atomic_load_n(&templates.used, __ATOMIC_ACQUIRE) == 0 &&
           __atomic_load_n(&templates.mapped_count, __ATOMIC_ACQUIRE) == 0;
}

size_t dbt_templates_used(void)
{
    return __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
}

bool dbt_template_bucket_nonempty(uint64_t pc)
{
    uint64_t h = template_hash(pc);
    return template_tag_matches_at(template_index_from_hash(h), template_tag_from_hash(h), false);
}

bool dbt_template_has_candidate(uint64_t pc)
{
    return dbt_template_bucket_nonempty(pc) || mapped_might_contain(pc);
}

static inline pthread_mutex_t *template_lock_index(unsigned idx)
{
    pthread_mutex_t *lock = &templates.shards[idx % TEMPLATE_SHARDS].lock;
    pthread_mutex_lock(lock);
    appine_guard_hold(lock, false);
    return lock;
}

/* The lock of pc's bucket, also registered with the guard */
pthread_mutex_t *dbt_template_lock_shard(uint64_t pc)
{
    return template_lock_index(template_index(pc));
}

void dbt_template_unlock_shard(pthread_mutex_t *lock)
{
    appine_guard_drop();
    pthread_mutex_unlock(lock);
}

static inline void template_unlock(pthread_mutex_t *lock)
{
    dbt_template_unlock_shard(lock);
}

/*
 * The grouping records that translating the block starting at pc uses (those recorded by ungroup
 * that affect leaders after pc in this page): if the instance's records differ, the translated
 * block may differ too, so translation templates are versioned by it. 0 if there are none.
 */
uint64_t dbt_nogroup_key(const struct appine_dbt *d, uint64_t pc)
{
    if (LIKELY(!dbt_nogroup_bloom_hit(d, pc)))
        return 0;
    uint64_t key = 0, end = pc + 4ull * MAX_BLOCK_INSNS;
    unsigned n = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
    for (unsigned i = 0; i < n; i++) {
        uint64_t q = atomic_load_explicit(&d->nogroup[i], memory_order_relaxed);
        if (q + NOGROUP_SPAN > pc && q < end)
            key += (q * UINT64_C(0x9e3779b97f4a7c15)) | 1;
    }
    return key;
}

/* The caller holds the lock of pc's shard */
static struct template *template_find_chain(struct template *head, uint64_t pc,
                                            const uint32_t *guest, uint32_t nguest, uint64_t key,
                                            const struct regs *r, bool shared, uint64_t ro_key,
                                            uint32_t ro_flags, const struct relro_dep *relro)
{
    for (struct template *t = head; t; t = t->next) {
        if (t->pc == pc && t->nguest == nguest && t->key == key && t->r == r && t->shared == shared &&
            t->ro_flags == ro_flags && t->ro_key == ro_key && dbt_relro_dep_eq(&t->relro, relro) &&
            memcmp(t->words, guest, t->nguest * 4) == 0)
            return t;
    }
    return NULL;
}

/* Probe one mapped image's open-addressed tagged-offset table for `pc`. */
bool dbt_mapped_lookup_record(const struct mapped_template_image *m, uint64_t pc,
                              struct dbt_disk_record *out_rec, const uint8_t **out_words)
{
    uint64_t h = dbt_mapped_pc_hash(pc);
    size_t slot = dbt_mapped_slot_index(h, m->slot_shift);
    uint32_t tag = dbt_mapped_slot_tag(h);
    uint32_t entry;
    while ((entry = m->slots[slot]) != 0) {
        if (dbt_mapped_slot_has_tag(entry, tag)) {
            const uint8_t *rp = m->base + dbt_mapped_slot_off(entry);
            uint64_t rec_pc;
            memcpy(&rec_pc, rp, sizeof(rec_pc));
            if (rec_pc == pc) {
                memcpy(out_rec, rp, sizeof(*out_rec));
                *out_words = rp + sizeof(*out_rec);
                return true;
            }
        }
        slot = (slot + 1) & m->slot_mask;
    }
    return false;
}

static const uint32_t *template_lookup_page1(uint64_t pc, const struct appine_mmu *mmu,
                                             const struct appine_dbt *d, bool shared,
                                             struct exec_span_view *view, const uint32_t **src1,
                                             bool *tried_src1)
{
    if (!*tried_src1) {
        *tried_src1 = true;
        uint64_t next_page = (pc & ~PAGE_MASK) + APPINE_PAGE_SIZE;
        if (next_page > pc && next_page < (UINT64_C(1) << APPINE_VA_BITS) &&
            (!shared || !__atomic_load_n(&d->shared, __ATOMIC_ACQUIRE) ||
             in_shared(d, next_page)))
            *src1 = (const uint32_t *)dbt_exec_span_at(mmu, next_page, view, NULL);
    }
    return *src1;
}

/* Lazily extend the caller's guest-word snapshot in `words` up to `nguest` (including into page 1
 * for cross-page fast-loop templates). Returns false if page 1 is unmapped or not shared. */
static bool template_extend_guest_words(uint64_t pc, unsigned nguest, const uint32_t *src,
                                        uint32_t *words, unsigned *copied, unsigned limit0,
                                        const struct appine_mmu *mmu, const struct appine_dbt *d,
                                        bool shared, struct exec_span_view *view,
                                        const uint32_t **src1, bool *tried_src1)
{
    if (nguest > limit0) {
        if (!template_lookup_page1(pc, mmu, d, shared, view, src1, tried_src1))
            return false;
        if (*copied < limit0) {
            memcpy(words + *copied, src + *copied, (limit0 - *copied) * 4);
            *copied = limit0;
        }
        if (nguest > *copied) {
            memcpy(words + *copied, *src1 + (*copied - limit0), (nguest - *copied) * 4);
            *copied = nguest;
        }
    } else if (nguest > *copied) {
        memcpy(words + *copied, src + *copied, (nguest - *copied) * 4);
        *copied = nguest;
    }
    return true;
}

static inline void decode_raw_links(const uint8_t *raw, unsigned n, struct link *out)
{
    for (unsigned i = 0; i < n; i++, raw += 16) {
        uint32_t stub, branch;
        uint64_t pc;
        memcpy(&stub, raw, 4);
        memcpy(&branch, raw + 4, 4);
        memcpy(&pc, raw + 8, 8);
        out[i] = (struct link){stub, branch, pc};
    }
}

/* Select up to 2 safe direct-branch successor PCs from raw `.dbt` link entries:
 * - Strictly unconditional blocks (!has_cond && nlinks <= 2, all NO_BRANCH): follow callee first
 *   then return landing pad for BL, or the single B/fallthrough target.
 * - Conditional blocks: follow only the same-page linear fallthrough (never a taken branch). */
static unsigned select_follow_raw(uint64_t pc, const uint32_t *words, unsigned nguest,
                                  const uint8_t *links_raw, unsigned nlinks, uint64_t out[2])
{
    if (!nlinks)
        return 0;
    bool has_cond = dbt_block_has_cond_branch(words, nguest);
    if (!has_cond && nlinks <= 2) {
        uint64_t lpcs[2];
        for (unsigned j = 0; j < nlinks; j++) {
            uint32_t br;
            memcpy(&br, links_raw + 16 * (size_t)j + 4, 4);
            if (br != NO_BRANCH)
                return 0;
            memcpy(&lpcs[j], links_raw + 16 * (size_t)j + 8, 8);
        }
        if (nlinks == 1) {
            out[0] = lpcs[0];
            return 1;
        }
        out[0] = lpcs[1]; /* BL callee */
        out[1] = lpcs[0]; /* pc+4 return landing pad */
        return 2;
    }
    if (has_cond) {
        uint64_t fall_pc = pc + (uint64_t)nguest * 4;
        if ((fall_pc >> APPINE_PAGE_SHIFT) == (pc >> APPINE_PAGE_SHIFT)) {
            for (unsigned j = 0; j < nlinks; j++) {
                uint32_t br;
                uint64_t lpc;
                memcpy(&br, links_raw + 16 * (size_t)j + 4, 4);
                memcpy(&lpc, links_raw + 16 * (size_t)j + 8, 8);
                if (br == NO_BRANCH && lpc == fall_pc) {
                    out[0] = fall_pc;
                    return 1;
                }
            }
        }
    }
    return 0;
}

static void template_copy_to_prep(const struct dbt_disk_record *e, const uint8_t *words,
                                  const uint32_t *guest1, bool from_disk, bool verified_immutable,
                                  const uint64_t ro_used_mask[IMMUTABLE_VALID_WORDS],
                                  struct prep *p, uint32_t *scratch, struct appine_dbt_stats *st)
{
    const uint8_t *host = words + 4 * (size_t)e->nguest;
    const uint8_t *relocs = host + 4 * (size_t)e->nhost;
    const uint8_t *links = relocs + 4 * (size_t)e->nrelocs;
    memcpy(scratch, host, 4 * (size_t)e->nhost);
    memcpy(p->relocs, relocs, 4 * (size_t)e->nrelocs);
    p->guest1 = guest1;
    p->host = scratch;
    p->nhost = e->nhost;
    p->nrelocs = e->nrelocs;
    p->nguest = e->nguest;
    decode_raw_links(links, e->nlinks, p->links);
    p->nlinks = e->nlinks;
    p->fast_loop = (e->flags & RECORD_FLAG_FAST_LOOP) != 0;
    p->from_disk = from_disk;
    p->verified_immutable = verified_immutable;
    p->ro_folded = (e->flags & RECORD_FLAG_ANY_RO) != 0;
    p->ro_cross_file = false;
    if (ro_used_mask)
        memcpy(p->ro_used_mask, ro_used_mask, sizeof(p->ro_used_mask));
    else
        memset(p->ro_used_mask, 0, sizeof(p->ro_used_mask));
    st->insns += e->nguest;
    st->insns_copied += e->copied;
    st->insns_remapped += e->remapped;
    st->insns_memory += e->memory;
    st->insns_fallback += e->fallback;
    st->insns_grouped += e->grouped;
    st->fast_loops += p->fast_loop ? 1u : 0u;
    st->blocks_shared++;
}

static struct dbt_disk_record record_from_template_entry(const struct template *t)
{
    return (struct dbt_disk_record){
        .pc = t->pc, .nguest = t->nguest, .nhost = t->nhost, .nrelocs = t->nrelocs,
        .nlinks = t->nlinks, .copied = t->copied, .remapped = t->remapped,
        .memory = t->memory, .fallback = t->fallback, .grouped = t->grouped,
        .flags = (t->fast_loops ? RECORD_FLAG_FAST_LOOP : 0) |
                 (t->ro_flags ? RECORD_FLAG_RO_FOLDED : 0) |
                 (t->relro.len ? RECORD_FLAG_RELRO_FOLDED : 0),
    };
}

/* Same as template_find_chain, extending the caller's snapshot in `words` lazily past 0 words only
 * when a matching template exists at `pc` (and into the next page when a cross-page fast-loop
 * template exists at `pc`). */
static struct template *template_find_fetch(struct template *head, uint64_t pc, const uint32_t *src,
                                            uint32_t *words, unsigned *copied, unsigned limit0,
                                            const struct appine_mmu *mmu, const struct appine_dbt *d,
                                            const struct immutable_sources *imm,
                                            const struct immutable_sources *ro_imm,
                                            const uint32_t **guest1, uint64_t key,
                                            const struct regs *r, bool shared, size_t max_host,
                                            struct exec_span_view *view,
                                            uint64_t out_used[IMMUTABLE_VALID_WORDS])
{
    const uint32_t *src1 = NULL;
    bool tried_src1 = false;
    const struct appine_dbt_source *text_src = NULL;
    uint64_t text_key = 0;
    bool text_checked = false;
    for (struct template *t = head; t; t = t->next) {
        if (t->pc != pc || t->key != key || t->r != r || t->shared != shared ||
            t->nguest > MAX_BLOCK_INSNS || t->nhost > max_host)
            continue;
        uint64_t used_mask[IMMUTABLE_VALID_WORDS] = {0};
        if (t->ro_flags || t->relro.len) {
            if (!text_checked) {
                text_checked = true;
                text_src = immutable_source_find(imm, pc);
                text_key = text_src ? dbt_source_id_hash(text_src) : 0;
            }
            if (!text_src || t->ro_key != text_key ||
                (t->ro_flags &&
                 !ro_immutable_satisfies_mode(ro_imm, text_src, t->ro_flags, false, used_mask)) ||
                (t->relro.len &&
                 !relro_immutable_satisfies_mode(ro_imm, text_src, &t->relro, false, used_mask)))
                continue;
        }
        if (!template_extend_guest_words(pc, t->nguest, src, words, copied, limit0, mmu, d, shared,
                                         view, &src1, &tried_src1))
            continue;
        if (memcmp(t->words, words, t->nguest * 4) == 0) {
            *guest1 = t->nguest > limit0 ? src1 : NULL;
            memcpy(out_used, used_mask, sizeof(used_mask));
            return t;
        }
    }
    if (*copied > limit0)
        *copied = limit0;
    return NULL;
}

/* Search zero-copy read-only mmap'd `.dbt` images under the shard lock (all mutations of
 * templates.mapped[] hold dbt_template_lock_all()). */
static bool template_fetch_mapped(uint64_t pc, const uint32_t *src, uint32_t *words,
                                  unsigned *copied, unsigned limit0,
                                  const struct appine_mmu *mmu, const struct appine_dbt *d,
                                  const struct immutable_sources *imm,
                                  const struct immutable_sources *ro_imm, const struct regs *r,
                                  struct prep *p, uint32_t *scratch, size_t max_host,
                                  struct exec_span_view *view, struct appine_dbt_stats *st)
{
    const uint32_t *src1 = NULL;
    bool tried_src1 = false;
    for (unsigned idx = templates.mapped_count; idx-- > 0;) {
        const struct mapped_template_image *m = templates.mapped[idx];
        struct dbt_disk_record e;
        const uint8_t *rec_words;
        if (m->r != r || pc < m->source_start || pc >= m->source_end ||
            !dbt_mapped_lookup_record(m, pc, &e, &rec_words))
            continue;
        if (e.nhost > max_host)
            continue;
        uint64_t used_mask[IMMUTABLE_VALID_WORDS] = {0};
        if ((e.flags & RECORD_FLAG_RO_FOLDED) &&
            !ro_immutable_satisfies_mode(ro_imm, &m->source, m->ro_flags, false, used_mask))
            continue;
        if ((e.flags & RECORD_FLAG_RELRO_FOLDED) &&
            !relro_immutable_satisfies_mode(ro_imm, &m->source, &m->relro, false, used_mask))
            continue;
        if (immutable_source_matches_pc_mode(imm, &m->source, pc, (uint64_t)e.nguest * 4, false)) {
            if (e.nguest > limit0 &&
                !template_lookup_page1(pc, mmu, d, true, view, &src1, &tried_src1))
                continue;
            memcpy(words, rec_words, (size_t)e.nguest * 4);
            *copied = e.nguest;
            template_copy_to_prep(&e, rec_words, e.nguest > limit0 ? src1 : NULL, true, true,
                                  used_mask, p, scratch, st);
            return true;
        }
        if (!template_extend_guest_words(pc, e.nguest, src, words, copied, limit0, mmu, d, true,
                                         view, &src1, &tried_src1))
            continue;
        if (memcmp(rec_words, words, (size_t)e.nguest * 4) == 0) {
            template_copy_to_prep(&e, rec_words, e.nguest > limit0 ? src1 : NULL, true, false,
                                  used_mask, p, scratch, st);
            return true;
        }
        if (*copied > limit0)
            *copied = limit0;
    }
    return false;
}

bool dbt_mapped_might_contain(uint64_t pc)
{
    return mapped_might_contain(pc);
}

/*
 * Direct zero-double-copy staging from a verified immutable mapped `.dbt` image straight into
 * `d->cache`. Caller holds `d->lock` and any one template shard lock (canonical order: `d->lock`
 * -> single `template_lock_index`, which blocks `dbt_template_lock_all()` so `templates.mapped[]` is
 * immutable across the entire batch).
 *
 * `*hint_m` caches the last matched mapped image during this lock hold so batch peers within the
 * same library skip the `templates.mapped[]` scan (per-PC immutability is still verified in
 * `stage_mapped_from_image`).
 */
struct mapped_stage_ctx {
    struct appine_dbt *d;
    struct appine_dbt_thread *t;
    const struct appine_mmu *mmu;
    const struct immutable_sources *imm;
    const struct immutable_sources *ro_imm;
    uint64_t pc;
    unsigned limit0;
    struct exec_span_view *view;
    size_t *cursor;
    bool is_main;
    size_t max_words;
    size_t arena_limit;
    size_t max_guest;
    bool alone;
    struct staged_profs *staged_profs;
    struct prep *out_prep;
    struct mapped_stage_out *out;
    const uint32_t *src1;
    bool tried_src1;
    bool stop_search;
};

static bool stage_mapped_from_image(struct mapped_stage_ctx *ctx,
                                    const struct mapped_template_image *m)
{
    struct appine_dbt *d = ctx->d;
    struct dbt_disk_record e;
    const uint8_t *rec_words;
    if (!dbt_mapped_lookup_record(m, ctx->pc, &e, &rec_words))
        return false;
    if (!immutable_source_matches_pc_mode(ctx->imm, &m->source, ctx->pc, (uint64_t)e.nguest * 4,
                                          true))
        return false;
    uint64_t used_mask[IMMUTABLE_VALID_WORDS] = {0};
    if ((e.flags & RECORD_FLAG_RO_FOLDED) &&
        !ro_immutable_satisfies_mode(ctx->ro_imm, &m->source, m->ro_flags, true, used_mask))
        return false;
    if ((e.flags & RECORD_FLAG_RELRO_FOLDED) &&
        !relro_immutable_satisfies_mode(ctx->ro_imm, &m->source, &m->relro, true, used_mask))
        return false;
    if (!dbt_exec_span_at(ctx->mmu, ctx->pc, ctx->view, NULL)) {
        ctx->stop_search = true;
        return false;
    }
    if (e.nguest > ctx->limit0 &&
        !template_lookup_page1(ctx->pc, ctx->mmu, d, true, ctx->view, &ctx->src1, &ctx->tried_src1))
        return false;
    size_t cold_need = (size_t)e.nlinks * COLD_STUB_WORDS;
    if (ctx->is_main) {
        if (!dbt_cache_fits_need(d, *ctx->cursor, e.nhost, cold_need) ||
            !dbt_make_table_room(d, e.nguest)) {
            ctx->out->need_flush = true;
            ctx->stop_search = true;
            return false;
        }
        size_t start = dbt_cache_next_cursor_need(d, *ctx->cursor, e.nhost, cold_need);
        if (start != *ctx->cursor) {
            d->arena_a_used = *ctx->cursor;
            *ctx->cursor = start;
        }
    } else if (*ctx->cursor + e.nhost > ctx->max_words ||
               *ctx->cursor + e.nhost + cold_need > ctx->arena_limit || e.nguest > ctx->max_guest) {
        ctx->stop_search = true;
        return false;
    }

    uint32_t *code = d->cache + *ctx->cursor;
    *ctx->cursor += e.nhost;
    const uint8_t *host = rec_words + 4 * (size_t)e.nguest;
    const uint8_t *relocs = host + 4 * (size_t)e.nhost;
    const uint8_t *links_raw = relocs + 4 * (size_t)e.nrelocs;

    memcpy(rw(d, code), host, 4 * (size_t)e.nhost);
    for (unsigned j = 0; j < e.nrelocs; j++) {
        uint32_t reloc;
        memcpy(&reloc, relocs + 4 * (size_t)j, 4);
        uint32_t *site = code + (reloc >> 4);
        *rw(d, site) = enc_b((intptr_t)routine(d, reloc & 15) - (intptr_t)site);
    }
    struct prep *p = ctx->out_prep;
    memcpy(p->words, rec_words, 4 * (size_t)e.nguest);
    p->pc = ctx->pc;
    p->tag = 0;
    p->nguest = e.nguest;
    p->nhost = e.nhost;
    p->fast_loop = (e.flags & RECORD_FLAG_FAST_LOOP) != 0;
    p->from_disk = true;
    p->verified_immutable = true;
    p->ro_folded = (e.flags & RECORD_FLAG_ANY_RO) != 0;
    p->ro_cross_file = false;
    p->ro_immutable = ctx->ro_imm;
    memcpy(p->ro_used_mask, used_mask, sizeof(p->ro_used_mask));
    p->nlinks = e.nlinks;

    unsigned nfollow =
        select_follow_raw(ctx->pc, p->words, e.nguest, links_raw, e.nlinks, ctx->out->follow);
    if (ctx->is_main && nfollow == 0) {
        /* Publish cursor before dbt_link_block_raw so any profiling trampoline appends after
         * this block cleanly. */
        __atomic_store_n(&d->used_words, *ctx->cursor, __ATOMIC_RELAXED);
        d->cold_reserve = cold_need;
        dbt_link_block_raw(d, code, ctx->pc, 0, links_raw, e.nlinks, ctx->t,
                           ctx->alone && !p->fast_loop, true, ctx->staged_profs);
        d->cold_reserve = 0;
        ctx->out->linked = true;
    } else {
        decode_raw_links(links_raw, e.nlinks, p->links);
    }
    ctx->out->rec = e;
    ctx->out->code = code;
    ctx->out->nfollow = nfollow;
    return true;
}

bool dbt_mapped_stage_locked(struct appine_dbt *d, struct appine_dbt_thread *t,
                             const struct appine_mmu *mmu, const struct immutable_sources *imm,
                             const struct immutable_sources *ro_imm, uint64_t pc,
                             struct exec_span_view *view, size_t *cursor, bool is_main,
                             size_t max_words, size_t arena_limit, size_t max_guest, bool alone,
                             struct staged_profs *staged_profs,
                             const struct mapped_template_image **hint_m, struct prep *out_prep,
                             struct mapped_stage_out *out)
{
    out->code = NULL;
    out->nfollow = 0;
    out->linked = false;
    out->need_flush = false;
    if (!templates.mapped_count || pc < templates.mapped_lo || pc >= templates.mapped_hi)
        return false;
    unsigned limit0 = (unsigned)((APPINE_PAGE_SIZE - (pc & PAGE_MASK)) / 4);
    if (limit0 > MAX_BLOCK_INSNS)
        limit0 = MAX_BLOCK_INSNS;

    struct mapped_stage_ctx ctx = {
        .d = d, .t = t, .mmu = mmu, .imm = imm, .ro_imm = ro_imm, .pc = pc, .limit0 = limit0,
        .view = view, .cursor = cursor, .is_main = is_main, .max_words = max_words,
        .arena_limit = arena_limit, .max_guest = max_guest, .alone = alone,
        .staged_profs = staged_profs, .out_prep = out_prep, .out = out,
    };
    const struct mapped_template_image *hint = hint_m ? *hint_m : NULL;
    if (hint && pc >= hint->source_start && pc < hint->source_end) {
        if (stage_mapped_from_image(&ctx, hint))
            return true;
        if (ctx.stop_search)
            return false;
    }
    for (unsigned idx = templates.mapped_count; idx-- > 0;) {
        const struct mapped_template_image *m = templates.mapped[idx];
        if (m == hint || m->r != d->r || pc < m->source_start || pc >= m->source_end ||
            !immutable_source_matches_pc_mode(imm, &m->source, pc, 4, true))
            continue;
        if (stage_mapped_from_image(&ctx, m)) {
            if (hint_m)
                *hint_m = m;
            return true;
        }
        if (ctx.stop_search)
            return false;
    }
    return false;
}

/* If there is a template matching `words` (lazily extended from `src` up to `limit0`, or into
 * page 1 for cross-page fast-loop templates — or eliding guest-word `memcmp` when backed by a
 * verified immutable mapped `.dbt` source), copy it into `scratch` (up to `max_host` words) and
 * record it in `p`. */
bool dbt_template_fetch(uint64_t pc, const uint32_t *src, uint32_t *words, unsigned *copied,
                        unsigned limit0, const struct appine_mmu *mmu, const struct appine_dbt *d,
                        const struct immutable_sources *imm, const struct immutable_sources *ro_imm,
                        uint64_t key, const struct regs *r, bool shared, struct prep *p,
                        uint32_t *scratch, size_t max_host, struct exec_span_view *view,
                        struct appine_dbt_stats *st)
{
    /* An empty or tag-mismatched bucket (and out-of-range mapped images) is a cold miss. A
     * concurrent insertion only costs a fresh translation; read the chain and mapped images under
     * the shard lock so a reset or trim cannot recycle or unmap them underneath us. */
    uint64_t h = template_hash(pc);
    unsigned idx = template_index_from_hash(h);
    uint16_t tag = template_tag_from_hash(h);
    bool check_mapped = (key == 0 && shared && mapped_might_contain(pc));
    if (!check_mapped && !template_tag_matches_at(idx, tag, false)) {
        struct template **buckets = __atomic_load_n(&templates.buckets, __ATOMIC_RELAXED);
        if (buckets)
            __builtin_prefetch(&buckets[idx], 1, 1);
        return false;
    }
    pthread_mutex_t *lock = template_lock_index(idx);
    bool hit = check_mapped &&
               template_fetch_mapped(pc, src, words, copied, limit0, mmu, d, imm, ro_imm, r, p,
                                     scratch, max_host, view, st);
    if (!hit) {
        struct template *head = template_bucket_head_at(idx, tag, true);
        if (head) {
            const uint32_t *guest1 = NULL;
            uint64_t used_mask[IMMUTABLE_VALID_WORDS] = {0};
            struct template *t =
                template_find_fetch(head, pc, src, words, copied, limit0, mmu, d, imm, ro_imm,
                                    &guest1, key, r, shared, max_host, view, used_mask);
            if (t) {
                struct dbt_disk_record e = record_from_template_entry(t);
                bool verified_imm =
                    shared &&
                    immutable_source_find_range_mode(imm, pc, (uint64_t)t->nguest * 4, false,
                                                     NULL) != NULL;
                template_copy_to_prep(&e, (const uint8_t *)t->words, guest1, t->from_disk,
                                      verified_imm, used_mask, p, scratch, st);
                hit = true;
            }
        }
    }
    template_unlock(lock);
    return hit;
}

/* One-time demand-zero arena/bucket/tag-table mapping under arena_lock (or dbt_template_lock_all).
 * Published in bucket_tags -> buckets -> arena RELEASE order so observing non-NULL arena guarantees
 * buckets and bucket_tags are already visible. */
static bool template_map_arena(void)
{
    if (!__atomic_load_n(&templates.bucket_tags, __ATOMIC_RELAXED)) {
        uint16_t *tags = dbt_zalloc(TEMPLATE_BUCKET_TAGS_BYTES);
        if (!tags)
            return false;
        __atomic_store_n(&templates.bucket_tags, tags, __ATOMIC_RELEASE);
    }
    if (!__atomic_load_n(&templates.buckets, __ATOMIC_RELAXED)) {
        struct template **buckets = dbt_zalloc(TEMPLATE_BUCKETS_BYTES);
        if (!buckets)
            return false;
        __atomic_store_n(&templates.buckets, buckets, __ATOMIC_RELEASE);
    }
    if (!__atomic_load_n(&templates.arena, __ATOMIC_RELAXED)) {
        void *arena = mmap(NULL, TEMPLATE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (arena == MAP_FAILED)
            return false;
        __atomic_store_n(&templates.arena, arena, __ATOMIC_RELEASE);
    }
    return true;
}

/* Prefault private anonymous template arena pages in PREFAULT_CHUNK_BYTES increments once cold
 * growth passes PREFAULT_ARENA_MIN_BYTES (caller holds a shard lock, excluding dbt_template_trim). */
static void template_prefault_arena(uint8_t *arena, size_t used, size_t end, size_t pf)
{
    if (atomic_load_explicit(&dbt_populate_unsupported, memory_order_relaxed))
        return;
    size_t from;
    size_t to = dbt_prefault_window(pf, used, end, TEMPLATE_BYTES, &from);
    if (to && atomic_compare_exchange_strong_explicit(&templates.prefault, &pf, to,
                                                      memory_order_acq_rel, memory_order_relaxed))
        dbt_populate_range(arena + from, to - from, MADV_POPULATE_WRITE);
}

/* Allocate `bytes` bytes from the template arena; when full, return NULL and mark it to be
 * cleared. The caller holds one of the shard locks, which excludes dbt_template_lock_all() (so
 * template_reset/trim cannot run concurrently); only concurrent shard-locked template_alloc()
 * calls race on templates.used, resolved lock-free via atomic CAS. */
static void *template_alloc(size_t bytes)
{
    uint8_t *arena = __atomic_load_n(&templates.arena, __ATOMIC_ACQUIRE);
    if (UNLIKELY(!arena)) {
        pthread_mutex_lock(&templates.arena_lock);
        appine_guard_hold(&templates.arena_lock, false);
        bool ok = template_map_arena();
        appine_guard_drop();
        pthread_mutex_unlock(&templates.arena_lock);
        if (!ok)
            return NULL;
        arena = __atomic_load_n(&templates.arena, __ATOMIC_ACQUIRE);
    }
    size_t used = __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
    for (;;) {
        if (UNLIKELY(bytes > TEMPLATE_BYTES - used)) {
            __atomic_store_n(&templates.full, true, __ATOMIC_RELAXED);
            return NULL;
        }
        size_t end = used + bytes;
        if (LIKELY(__atomic_compare_exchange_n(&templates.used, &used, end, true,
                                               __ATOMIC_RELEASE, __ATOMIC_RELAXED))) {
            size_t pf = atomic_load_explicit(&templates.prefault, memory_order_relaxed);
            if (UNLIKELY(end > pf && end >= PREFAULT_ARENA_MIN_BYTES))
                template_prefault_arena(arena, used, end, pf);
            return arena + used;
        }
    }
}

/* Release every template lock, as template_clear takes them (also after a host fault) */
static void template_unlock_all(void *unused)
{
    (void)unused;
    pthread_mutex_unlock(&templates.arena_lock);
    for (unsigned i = TEMPLATE_SHARDS; i-- > 0;)
        pthread_mutex_unlock(&templates.shards[i].lock);
}

void dbt_template_lock_all(void)
{
    for (unsigned i = 0; i < TEMPLATE_SHARDS; i++)
        pthread_mutex_lock(&templates.shards[i].lock);
    pthread_mutex_lock(&templates.arena_lock);
    appine_guard_hold_fn(NULL, template_unlock_all);
}

void dbt_template_unlock_all(void)
{
    appine_guard_drop();
    template_unlock_all(NULL);
}

static void template_release_index_pages(void)
{
    if (templates.buckets)
        dbt_release_pages(templates.buckets, TEMPLATE_BUCKETS_BYTES);
    if (templates.bucket_tags)
        dbt_release_pages(templates.bucket_tags, TEMPLATE_BUCKET_TAGS_BYTES);
}

/* All template locks held. Leave the arena pages resident for the next generation while
 * zeroing and reclaiming the bucket and tag arrays via MADV_DONTNEED. */
static void template_reset(void)
{
    size_t used = __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
    size_t pf = atomic_load_explicit(&templates.prefault, memory_order_relaxed);
    size_t peak = pf > used ? pf : used;
    if (peak > __atomic_load_n(&templates.high, __ATOMIC_RELAXED))
        __atomic_store_n(&templates.high, peak, __ATOMIC_RELEASE);
    if (used)
        template_release_index_pages();
    __atomic_store_n(&templates.used, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&templates.full, false, __ATOMIC_RELAXED);
    atomic_fetch_add_explicit(&templates.generation, 1, memory_order_release);
}

uint64_t appine_dbt_template_generation(void)
{
    return atomic_load_explicit(&templates.generation, memory_order_acquire);
}

void appine_dbt_template_stats(size_t *out_anon_bytes, uint64_t *out_stores)
{
    if (out_anon_bytes)
        *out_anon_bytes = __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
    if (out_stores) {
        uint64_t total = 0;
        for (unsigned i = 0; i < TEMPLATE_SHARDS; i++)
            total += atomic_load_explicit(&templates.shards[i].stores, memory_order_relaxed);
        *out_stores = total;
    }
}

/* Detach all active mapped images under dbt_template_lock_all(); caller releases `out[0..n]`
 * after releasing the locks so munmap never runs while holding template locks. */
static unsigned mapped_detach_all_locked(struct mapped_template_image *out[MAX_MAPPED_TEMPLATE_IMAGES])
{
    unsigned n = templates.mapped_count;
    if (!n)
        return 0;
    memcpy(out, templates.mapped, n * sizeof(*out));
    memset(templates.mapped, 0, n * sizeof(*out));
    __atomic_store_n(&templates.mapped_count, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&templates.mapped_lo, UINT64_MAX, __ATOMIC_RELEASE);
    __atomic_store_n(&templates.mapped_hi, 0, __ATOMIC_RELEASE);
    mapped_rebuild_hint_cache_locked();
    return n;
}

static void mapped_free_detached(struct mapped_template_image **items, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        dbt_mapped_release(items[i]);
}

/* Discard translation templates after filling the arena (if_full == true, keeping zero-copy
 * mapped `.dbt` images untouched and avoiding munmap inside appine_guard_run) or after a host
 * fault (if_full == false, clearing both anonymous and mapped templates). */
void dbt_template_clear(bool if_full)
{
    struct mapped_template_image *detached[MAX_MAPPED_TEMPLATE_IMAGES];
    unsigned ndetached = 0;
    dbt_template_lock_all();
    if (!if_full) {
        ndetached = mapped_detach_all_locked(detached);
        template_reset();
    } else if (__atomic_load_n(&templates.full, __ATOMIC_RELAXED)) {
        template_reset();
    }
    dbt_template_unlock_all();
    mapped_free_detached(detached, ndetached);
}

/* All template locks held. Reclaim the anonymous template arena, buckets, and bucket_tags via
 * MADV_DONTNEED. Bumps `templates.generation` only when `bump_generation` is true (full trim /
 * mapped detachment); live `RssAnon -> RssFile` hot-swap keeps `mapped[]` and generation intact. */
static void template_release_anon_locked(bool bump_generation)
{
    size_t used = __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
    size_t pf = atomic_load_explicit(&templates.prefault, memory_order_relaxed);
    size_t high = __atomic_load_n(&templates.high, __ATOMIC_RELAXED);
    size_t peak = used > pf ? used : pf;
    if (peak > high)
        high = peak;
    template_release_index_pages();
    __atomic_store_n(&templates.used, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&templates.full, false, __ATOMIC_RELAXED);
    if (bump_generation)
        atomic_fetch_add_explicit(&templates.generation, 1, memory_order_release);
    if (templates.arena && high) {
        dbt_release_pages(templates.arena, high);
        __atomic_store_n(&templates.high, 0, __ATOMIC_RELEASE);
        atomic_store_explicit(&templates.prefault, 0, memory_order_release);
    }
}

/* Called without the pool or instance lock. A previous reset may have rewound used while
 * leaving an entire generation resident, or zero-copy mapped `.dbt` images may be attached. */
void dbt_template_trim(void)
{
    if (__atomic_load_n(&templates.used, __ATOMIC_ACQUIRE) == 0 &&
        __atomic_load_n(&templates.high, __ATOMIC_ACQUIRE) == 0 &&
        atomic_load_explicit(&templates.prefault, memory_order_acquire) == 0 &&
        __atomic_load_n(&templates.mapped_count, __ATOMIC_ACQUIRE) == 0)
        return;
    struct mapped_template_image *detached[MAX_MAPPED_TEMPLATE_IMAGES];
    dbt_template_lock_all();
    unsigned ndetached = mapped_detach_all_locked(detached);
    template_release_anon_locked(true);
    dbt_template_unlock_all();
    mapped_free_detached(detached, ndetached);
}

/* Reclaim only the anonymous template arena and its bucket/tag index via MADV_DONTNEED while
 * keeping zero-copy mapped `.dbt` images in `templates.mapped[]` intact and preserving
 * `templates.generation` (which tracks mapped-template availability for ImportedTemplates and
 * `template_import_gen` delta exports). */
void dbt_template_trim_anon(void)
{
    if (__atomic_load_n(&templates.used, __ATOMIC_ACQUIRE) == 0 &&
        __atomic_load_n(&templates.high, __ATOMIC_ACQUIRE) == 0 &&
        atomic_load_explicit(&templates.prefault, memory_order_acquire) == 0)
        return;
    dbt_template_lock_all();
    template_release_anon_locked(false);
    dbt_template_unlock_all();
}

void appine_dbt_trim_anon_templates(void)
{
    dbt_template_trim_anon();
}

int dbt_template_publish_mapped(struct mapped_template_image *img, uint64_t expected_gen,
                                uint64_t *out_gen)
{
    struct mapped_template_image *old = NULL;
    dbt_template_lock_all();
    uint64_t cur_gen = atomic_load_explicit(&templates.generation, memory_order_relaxed);
    if (expected_gen != UINT64_MAX && cur_gen != expected_gen) {
        dbt_template_unlock_all();
        if (out_gen)
            *out_gen = cur_gen;
        return 1;
    }
    unsigned n = templates.mapped_count;
    unsigned dst = n;
    for (unsigned i = 0; i < n; i++) {
        if (templates.mapped[i]->r == img->r &&
            dbt_source_same_file_base(&templates.mapped[i]->source, &img->source)) {
            dst = i;
            break;
        }
    }
    if (dst < n) {
        old = templates.mapped[dst];
        templates.mapped[dst] = img;
    } else if (n == MAX_MAPPED_TEMPLATE_IMAGES) {
        old = templates.mapped[0];
        memmove(&templates.mapped[0], &templates.mapped[1],
                (MAX_MAPPED_TEMPLATE_IMAGES - 1) * sizeof(templates.mapped[0]));
        templates.mapped[MAX_MAPPED_TEMPLATE_IMAGES - 1] = img;
        cur_gen = atomic_fetch_add_explicit(&templates.generation, 1, memory_order_release) + 1;
    } else {
        templates.mapped[n] = img;
        n++;
    }
    uint64_t lo = __atomic_load_n(&templates.mapped_lo, __ATOMIC_RELAXED);
    uint64_t hi = __atomic_load_n(&templates.mapped_hi, __ATOMIC_RELAXED);
    if (img->source_start < lo)
        __atomic_store_n(&templates.mapped_lo, img->source_start, __ATOMIC_RELEASE);
    if (img->source_end > hi)
        __atomic_store_n(&templates.mapped_hi, img->source_end, __ATOMIC_RELEASE);
    __atomic_store_n(&templates.mapped_count, n, __ATOMIC_RELEASE);
    mapped_rebuild_hint_cache_locked();
    if (out_gen)
        *out_gen = cur_gen;
    dbt_template_unlock_all();
    dbt_mapped_release(old);
    return APPINE_OK;
}

static bool mapped_find_record(uint64_t pc, const uint32_t *guest, uint32_t nguest,
                               const struct regs *r, uint64_t ro_key,
                               struct dbt_disk_record *out_rec, const uint8_t **out_words,
                               uint32_t *out_ro_flags, struct relro_dep *out_relro)
{
    for (unsigned idx = templates.mapped_count; idx-- > 0;) {
        const struct mapped_template_image *m = templates.mapped[idx];
        struct dbt_disk_record e;
        const uint8_t *w;
        if (m->r != r || pc < m->source_start || pc >= m->source_end ||
            !dbt_mapped_lookup_record(m, pc, &e, &w))
            continue;
        if ((e.flags & RECORD_FLAG_ANY_RO) && dbt_source_id_hash(&m->source) != ro_key)
            continue;
        if (e.nguest == nguest && memcmp(w, guest, (size_t)nguest * 4) == 0) {
            e.flags &= (RECORD_FLAG_FAST_LOOP | RECORD_FLAG_ANY_RO);
            *out_rec = e;
            *out_words = w;
            if (out_ro_flags)
                *out_ro_flags = (e.flags & RECORD_FLAG_RO_FOLDED) ? m->ro_flags : 0;
            if (out_relro)
                *out_relro = (e.flags & RECORD_FLAG_RELRO_FOLDED) ? m->relro : (struct relro_dep){0};
            return true;
        }
    }
    return false;
}

static bool mapped_find_record_by_hash(uint64_t pc, uint32_t nguest, uint64_t words_hash,
                                       const struct regs *r, uint64_t ro_key, bool want_fast_loop,
                                       struct dbt_disk_record *out_rec, const uint8_t **out_words,
                                       uint32_t *out_ro_flags, struct relro_dep *out_relro)
{
    for (unsigned idx = templates.mapped_count; idx-- > 0;) {
        const struct mapped_template_image *m = templates.mapped[idx];
        struct dbt_disk_record e;
        const uint8_t *w;
        if (m->r != r || pc < m->source_start || pc >= m->source_end ||
            !dbt_mapped_lookup_record(m, pc, &e, &w))
            continue;
        if ((e.flags & RECORD_FLAG_ANY_RO) && dbt_source_id_hash(&m->source) != ro_key)
            continue;
        if (e.nguest == nguest && ((e.flags & RECORD_FLAG_FAST_LOOP) != 0) == want_fast_loop &&
            dbt_words_hash(w, e.nguest) == words_hash) {
            e.flags &= (RECORD_FLAG_FAST_LOOP | RECORD_FLAG_ANY_RO);
            *out_rec = e;
            *out_words = w;
            if (out_ro_flags)
                *out_ro_flags = (e.flags & RECORD_FLAG_RO_FOLDED) ? m->ro_flags : 0;
            if (out_relro)
                *out_relro = (e.flags & RECORD_FLAG_RELRO_FOLDED) ? m->relro : (struct relro_dep){0};
            return true;
        }
    }
    return false;
}

bool dbt_disk_find_template(uint64_t pc, const uint32_t *guest, uint32_t nguest,
                            const struct regs *r, uint64_t ro_key, struct dbt_disk_record *out_rec,
                            const uint8_t **out_words, uint32_t *out_ro_flags,
                            struct relro_dep *out_relro)
{
    for (const struct template *t = template_bucket_head_locked(pc); t; t = t->next) {
        if (t->pc == pc && t->nguest == nguest && t->key == 0 && t->r == r && t->shared &&
            ((!t->ro_flags && !t->relro.len) || t->ro_key == ro_key) &&
            memcmp(t->words, guest, t->nguest * 4) == 0) {
            *out_rec = record_from_template_entry(t);
            *out_words = (const uint8_t *)t->words;
            if (out_ro_flags)
                *out_ro_flags = t->ro_flags;
            if (out_relro)
                *out_relro = t->relro;
            return true;
        }
    }
    return mapped_find_record(pc, guest, nguest, r, ro_key, out_rec, out_words, out_ro_flags,
                              out_relro);
}

bool dbt_disk_find_template_by_hash(uint64_t pc, uint32_t nguest, uint64_t words_hash,
                                    const struct regs *r, uint64_t ro_key, bool want_fast_loop,
                                    struct dbt_disk_record *out_rec, const uint8_t **out_words,
                                    uint32_t *out_ro_flags, struct relro_dep *out_relro)
{
    for (const struct template *t = template_bucket_head_locked(pc); t; t = t->next) {
        if (t->pc == pc && t->nguest == nguest && t->key == 0 && t->r == r && t->shared &&
            ((!t->ro_flags && !t->relro.len) || t->ro_key == ro_key) &&
            (t->fast_loops != 0) == want_fast_loop &&
            dbt_words_hash(t->words, t->nguest) == words_hash) {
            *out_rec = record_from_template_entry(t);
            *out_words = (const uint8_t *)t->words;
            if (out_ro_flags)
                *out_ro_flags = t->ro_flags;
            if (out_relro)
                *out_relro = t->relro;
            return true;
        }
    }
    return mapped_find_record_by_hash(pc, nguest, words_hash, r, ro_key, want_fast_loop, out_rec,
                                      out_words, out_ro_flags, out_relro);
}

static struct template *template_find_exact(uint64_t pc, const void *guest, uint32_t nguest,
                                            const struct regs *r, bool want_fast_loop,
                                            uint64_t ro_key, uint32_t ro_flags,
                                            const struct relro_dep *relro)
{
    for (struct template *t = template_bucket_head_locked(pc); t; t = t->next) {
        if (t->pc == pc && t->nguest == nguest && t->key == 0 && t->r == r && t->shared &&
            t->ro_flags == ro_flags && t->ro_key == ro_key && dbt_relro_dep_eq(&t->relro, relro) &&
            (t->fast_loops != 0) == want_fast_loop && memcmp(t->words, guest, nguest * 4) == 0)
            return t;
    }
    return NULL;
}

bool dbt_template_has_exact(uint64_t pc, const void *guest, uint32_t nguest,
                            const struct regs *r, bool want_fast_loop, uint64_t ro_key,
                            uint32_t ro_flags, const struct relro_dep *relro)
{
    return template_find_exact(pc, guest, nguest, r, want_fast_loop, ro_key, ro_flags, relro) !=
           NULL;
}

bool dbt_template_mark_from_disk(uint64_t pc, const void *guest, uint32_t nguest,
                                 const struct regs *r, bool want_fast_loop, uint64_t ro_key,
                                 uint32_t ro_flags, const struct relro_dep *relro)
{
    struct template *t =
        template_find_exact(pc, guest, nguest, r, want_fast_loop, ro_key, ro_flags, relro);
    if (!t)
        return false;
    t->from_disk = true;
    return true;
}

bool dbt_disk_templates_fit(size_t bytes)
{
    return bytes <= TEMPLATE_BYTES - __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
}

void *dbt_disk_reserve_templates(size_t bytes)
{
    if (!bytes || bytes > TEMPLATE_BYTES || !template_map_arena())
        return NULL;
    size_t used = __atomic_load_n(&templates.used, __ATOMIC_RELAXED);
    if (bytes > TEMPLATE_BYTES - used) {
        template_reset();
        used = 0;
    }
    size_t end = used + bytes;
    __atomic_store_n(&templates.used, end, __ATOMIC_RELEASE);
    if (end > __atomic_load_n(&templates.high, __ATOMIC_RELAXED))
        __atomic_store_n(&templates.high, end, __ATOMIC_RELEASE);
    return templates.arena + used;
}

static void publish_template_at(struct template *t, unsigned idx, uint16_t tag)
{
    struct template **b = &templates.buckets[idx];
    t->next = *b;
    __atomic_store_n(b, t, __ATOMIC_RELEASE);
    uint16_t *tp = &templates.bucket_tags[idx];
    uint16_t cur = __atomic_load_n(tp, __ATOMIC_RELAXED);
    uint16_t next = cur | tag;
    if (next != cur)
        __atomic_store_n(tp, next, __ATOMIC_RELEASE);
    /* Newest first: old versions of the same pc beyond the limit (regardless of register
     * assignment) are unlinked from the chain (their space is reclaimed when the template
     * arena is cleared) */
    unsigned versions = 0;
    for (struct template **p = &t->next; *p;) {
        if ((*p)->pc == t->pc && ++versions >= TEMPLATES_PER_PC)
            *p = (*p)->next;
        else
            p = &(*p)->next;
    }
}

void dbt_publish_template(struct template *t)
{
    uint64_t h = template_hash(t->pc);
    publish_template_at(t, template_index_from_hash(h), template_tag_from_hash(h));
}

/* Store a just-translated block whose links have not been patched yet as a template */
void dbt_template_store(uint64_t pc, const uint32_t *guest, uint32_t nguest, uint64_t key,
                           const struct xlate *x, const struct appine_dbt_stats *before,
                           const struct link *links, unsigned nlinks)
{
    const struct appine_dbt_stats *after = x->st;
    uint32_t ro_flags = x->ro_folded ? x->ro_flags : 0;
    struct relro_dep relro =
        (x->ro_folded && x->ro_same_file && x->relro_dep.len) ? x->relro_dep : (struct relro_dep){0};
    uint64_t ro_key = (ro_flags || relro.len) && x->text_source ? dbt_source_id_hash(x->text_source) : 0;
    size_t bytes = sizeof(struct template) + 4 * (nguest + x->n + x->nrelocs + 4 * nlinks);
    bytes = (bytes + 7) & ~(size_t)7;
    uint64_t h = template_hash(pc);
    unsigned idx = template_index_from_hash(h);
    uint16_t tag = template_tag_from_hash(h);
    pthread_mutex_t *lock = template_lock_index(idx);
    struct template *head = template_bucket_head_at(idx, tag, true);
    struct template *t =
        (head && template_find_chain(head, pc, guest, nguest, key, x->d->r, x->shared, ro_key,
                                     ro_flags, &relro))
            ? NULL
            : template_alloc(bytes);
    if (t) {
        *t = (struct template){
            .pc = pc,
            .key = key,
            .r = x->d->r,
            .ro_key = ro_key,
            .ro_flags = ro_flags,
            .relro = relro,
            .shared = x->shared,
            .nguest = (uint16_t)nguest,
            .nhost = (uint16_t)x->n,
            .nrelocs = (uint16_t)x->nrelocs,
            .nlinks = (uint16_t)nlinks,
            .copied = (uint16_t)(after->insns_copied - before->insns_copied),
            .remapped = (uint16_t)(after->insns_remapped - before->insns_remapped),
            .memory = (uint16_t)(after->insns_memory - before->insns_memory),
            .fallback = (uint16_t)(after->insns_fallback - before->insns_fallback),
            .grouped = (uint16_t)(after->insns_grouped - before->insns_grouped),
            .fast_loops = (uint8_t)(after->fast_loops - before->fast_loops),
        };
        memcpy(t->words, guest, 4 * nguest);
        memcpy(t->words + nguest, x->buf, 4 * x->n);
        memcpy(t->words + nguest + x->n, x->relocs, 4 * x->nrelocs);
        uint32_t *l = t->words + nguest + x->n + x->nrelocs;
        for (unsigned i = 0; i < nlinks; i++, l += 4) {
            l[0] = links[i].stub;
            l[1] = links[i].branch;
            l[2] = (uint32_t)links[i].pc;
            l[3] = (uint32_t)(links[i].pc >> 32);
        }
        publish_template_at(t, idx, tag);
        _Atomic uint64_t *stores = &templates.shards[idx % TEMPLATE_SHARDS].stores;
        atomic_store_explicit(stores, atomic_load_explicit(stores, memory_order_relaxed) + 1,
                              memory_order_relaxed);
    }
    template_unlock(lock);
    if (__atomic_load_n(&templates.full, __ATOMIC_RELAXED))
        dbt_template_clear(true);
}

/*
 * For profiling: when the environment variable APPINE_PERF_MAP is set, write each block's
 * location in the code cache to /tmp/perf-<pid>.map, which perf report uses to attribute samples
 * to guest pcs (g_<pc>). Without the variable it costs only one extra check.
 */
void dbt_perf_map(const void *code, size_t bytes, uint64_t pc)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static FILE *file;
    static int enabled = -1;
    if (__atomic_load_n(&enabled, __ATOMIC_RELAXED) == 0)
        return;
    pthread_mutex_lock(&lock);
    appine_guard_hold(&lock, false);
    if (__atomic_load_n(&enabled, __ATOMIC_RELAXED) < 0) {
        int on = getenv("APPINE_PERF_MAP") != NULL;
        if (on) {
            char path[64];
            snprintf(path, sizeof path, "/tmp/perf-%d.map", (int)getpid());
            file = fopen(path, "w");
        }
        __atomic_store_n(&enabled, on, __ATOMIC_RELAXED);
    }
    if (file) {
        fprintf(file, "%lx %zx g_%lx\n", (unsigned long)(uintptr_t)code, bytes,
                (unsigned long)pc);
        fflush(file);
    }
    appine_guard_drop();
    pthread_mutex_unlock(&lock);
}


#endif /* DBT_SUPPORTED */
