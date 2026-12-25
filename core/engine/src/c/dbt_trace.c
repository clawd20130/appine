/*
 * Tier 1 canonical-ABI trace optimizer: detects hot backward-edge targets via NZCV-free per-thread
 * profiling trampolines, records hot multi-block paths using Tier 0 (NET recording), and compiles
 * canonical-ABI traces reusing dbt_translate.c and dbt_group.c.
 */
#define _GNU_SOURCE
#include "dbt_internal.h"

#ifdef DBT_SUPPORTED

/* ---- Trace blacklist and set-associative profiling helpers (d->lock held) ---- */

static inline unsigned trace_key_hash(uint64_t key)
{
    uint64_t mixed = (key ^ (key >> 32)) * GOLDEN;
    return (unsigned)(mixed >> 32);
}

static inline unsigned prof_set_base(uint64_t head_pc, unsigned tag)
{
    return trace_key_hash(tagged(head_pc, tag)) & (TRACE_PROF_SLOTS - TRACE_PROF_ASSOC);
}

static inline void prof_mark_used(struct appine_dbt *d, unsigned slot)
{
    d->prof_used[slot >> 6] |= UINT64_C(1) << (slot & 63);
}

static bool trace_is_rejected(const struct appine_dbt *d, uint64_t key)
{
    if (!d->reject_dirty)
        return false;
    unsigned base = trace_key_hash(key) & (TRACE_REJECT_CAP - 2u);
    return d->trace_reject[base] == key || d->trace_reject[base + 1] == key;
}

bool dbt_trace_is_rejected_locked(const struct appine_dbt *d, uint64_t head_pc)
{
    return trace_is_rejected(d, tagged(head_pc, 0));
}

static void trace_reject_add(struct appine_dbt *d, uint64_t key)
{
    unsigned base = trace_key_hash(key) & (TRACE_REJECT_CAP - 2u);
    if (d->trace_reject[base] == key || d->trace_reject[base + 1] == key)
        return;
    if (!d->trace_reject[base])
        d->trace_reject[base] = key;
    else if (!d->trace_reject[base + 1])
        d->trace_reject[base + 1] = key;
    else
        d->trace_reject[base + (d->trace_reject_next++ & 1u)] = key;
    d->reject_dirty = true;
}

/* Find the live block record for (pc, tag) in its page bucket. Lock held. */
static struct block *find_live_block(const struct appine_dbt *d, uint64_t pc, unsigned tag)
{
    uint64_t page = pc >> APPINE_PAGE_SHIFT;
    for (uint32_t i = d->page_head[page_bucket(page)]; i; i = d->blocks[i - 1].next) {
        struct block *b = &d->blocks[i - 1];
        if (b->code && !b->parked && b->pc == pc && b->tag == tag)
            return b;
    }
    return NULL;
}

/* O(1) exact live code lookup for (pc, tag) in d->table. Lock held. */
static uint32_t *find_live_code_exact(const struct appine_dbt *d, uint64_t pc, unsigned tag)
{
    if (pc & (3 | ~PC_MASK))
        return NULL;
    const struct table *t = d->table;
    uint64_t want = tagged(pc, tag);
    for (size_t i = table_index(t, pc);; i = (i + 1) & table_mask(t)) {
        uint32_t *code = t->slots[i].code;
        if (!code)
            return NULL;
        if (t->slots[i].pc == want)
            return code;
    }
}

bool dbt_trace_block_eligible_locked(const struct appine_dbt *d, uint64_t pc, unsigned tag,
                                     const uint32_t *code)
{
    if (atomic_load_explicit(&d->trace_live, memory_order_relaxed) >= TRACE_MAX ||
        atomic_load_explicit(&d->prof_tramps, memory_order_relaxed) >= TRACE_TRAMP_MAX)
        return false;
    if (trace_is_rejected(d, tagged(pc, tag)))
        return false;
    const struct block *b = find_live_block(d, pc, tag);
    return b && b->code == code && !b->trace && !b->fast_loop;
}

/* ---- Lifecycle and invalidation hooks ---- */

void dbt_trace_free(struct appine_dbt *d)
{
    dbt_zfree(d->traces, TRACE_MAX * sizeof(*d->traces));
    d->traces = NULL;
    atomic_store_explicit(&d->trace_live, 0, memory_order_relaxed);
    d->trace_high = 0;
    dbt_zfree(d->prof, TRACE_PROF_SLOTS * sizeof(*d->prof));
    d->prof = NULL;
    atomic_store_explicit(&d->prof_tramps, 0, memory_order_relaxed);
    d->prof_evict = 0;
    memset(d->prof_used, 0, sizeof(d->prof_used));
    d->reject_dirty = false;
    d->prewarm_next_slot = 0;
    d->prewarm_hint_slot = 0;
    memset(d->no_prof_bloom, 0, sizeof(d->no_prof_bloom));
}

static void prof_clear_state_locked(struct appine_dbt *d)
{
    if (d->prof) {
        for (unsigned w = 0; w < TRACE_PROF_SLOTS / 64; w++) {
            for (uint64_t bits = d->prof_used[w]; bits; bits &= bits - 1) {
                unsigned i = w * 64 + (unsigned)__builtin_ctzll(bits);
                d->prof[i] = (struct trace_prof){0};
            }
            d->prof_used[w] = 0;
        }
    } else {
        memset(d->prof_used, 0, sizeof(d->prof_used));
    }
    d->prof_evict = 0;
    if (d->reject_dirty) {
        memset(d->trace_reject, 0, sizeof(d->trace_reject));
        d->reject_dirty = false;
    }
    d->trace_reject_next = 0;
}

void dbt_trace_flush_locked(struct appine_dbt *d)
{
    if (d->traces && d->trace_high)
        memset(d->traces, 0, d->trace_high * sizeof(*d->traces));
    atomic_store_explicit(&d->trace_live, 0, memory_order_relaxed);
    d->trace_high = 0;
    atomic_store_explicit(&d->prof_tramps, 0, memory_order_relaxed);
    d->prewarm_next_slot = 0;
    d->prewarm_hint_slot = 0;
    memset(d->no_prof_bloom, 0, sizeof(d->no_prof_bloom));
    prof_clear_state_locked(d);
}

void dbt_trace_on_retire(struct appine_dbt *d, const struct block *b)
{
    if (!b->trace || !d->traces || b->first >= TRACE_MAX)
        return;
    if (d->traces[b->first].block) {
        d->traces[b->first].block = NULL;
        unsigned live = atomic_load_explicit(&d->trace_live, memory_order_relaxed);
        if (live)
            atomic_store_explicit(&d->trace_live, live - 1, memory_order_relaxed);
    }
    /* Release any DONE profiling slot for this trace head so invalidated/rewritten JIT code can
     * be re-profiled later unless blacklisted in trace_reject. */
    if (d->prof) {
        unsigned base = prof_set_base(b->pc, b->tag);
        for (unsigned k = 0; k < TRACE_PROF_ASSOC; k++) {
            struct trace_prof *pr = &d->prof[base + k];
            if (pr->state == TRACE_PROF_DONE && pr->head_pc == b->pc && pr->tag == b->tag) {
                pr->state = TRACE_PROF_UNUSED;
                break;
            }
        }
    }
}

void dbt_trace_on_move(struct appine_dbt *d, const struct block *b, struct block *dst)
{
    if (!b->trace || !d->traces || b->first >= TRACE_MAX)
        return;
    d->traces[b->first].block = dst;
}

static void prof_repatch_sites(struct appine_dbt *d, struct trace_prof *pr, uint32_t *final_target,
                               bool relink_branches, struct syncs *shared_sync);

void dbt_trace_prepare_pool(struct appine_dbt *d)
{
    /* Disarm any armed profiling trampolines before pooling so old slots cannot fire in the next
     * address space (no threads are attached during appine_dbt_free), while preserving live tag-0
     * traces so dbt_recheck can reuse them across warm sessions. Batch all relinked branch icache
     * syncs across armed slots through one shared syncs list. */
    if (d->prof) {
        struct syncs br_sync = {.n = 0};
        for (unsigned w = 0; w < TRACE_PROF_SLOTS / 64; w++) {
            for (uint64_t bits = d->prof_used[w]; bits; bits &= bits - 1) {
                unsigned i = w * 64 + (unsigned)__builtin_ctzll(bits);
                struct trace_prof *pr = &d->prof[i];
                if (pr->state == TRACE_PROF_ARMED && pr->tramp && pr->orig_target) {
                    uint32_t *cur = find_live_code_exact(d, pr->head_pc, pr->tag);
                    prof_repatch_sites(d, pr, cur ? cur : pr->orig_target, true, &br_sync);
                }
            }
        }
        if (br_sync.n)
            dbt_sync_all(d, &br_sync);
    }
    prof_clear_state_locked(d);
}

static bool segs_match_mmu(const struct appine_mmu *mmu, const struct trace_seg *segs,
                           unsigned nsegs, const uint32_t *words)
{
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    for (unsigned i = 0; i < nsegs; i++) {
        const struct trace_seg *s = &segs[i];
        const uint8_t *host = dbt_exec_span_at(mmu, s->pc, &view, NULL);
        if (!host)
            return false;
        if (memcmp(host, words + s->word_off, (size_t)s->nguest * 4) != 0)
            return false;
    }
    return true;
}

bool dbt_trace_matches(const struct appine_dbt *d, const struct appine_mmu *mmu,
                       const struct trace_meta *m)
{
    if (!m->block || !m->block->code)
        return false;
    return segs_match_mmu(mmu, m->segs, m->nsegs, d->words + m->block->words);
}

static bool trace_touches_pages(const struct trace_meta *m, uint64_t first, uint64_t last)
{
    for (unsigned i = 0; i < m->npages; i++) {
        if (m->pages[i] >= first && m->pages[i] <= last)
            return true;
    }
    return false;
}

bool dbt_trace_invalidate_locked(struct appine_dbt *d, const struct appine_mmu *mmu,
                                 unsigned caller_tag, uint64_t first_page, uint64_t last_page,
                                 struct retire_batch *r)
{
    if (!d->traces || !atomic_load_explicit(&d->trace_live, memory_order_relaxed))
        return true;
    for (unsigned i = 0; i < d->trace_high; i++) {
        const struct trace_meta *m = &d->traces[i];
        if (!m->block || !m->block->code || !dbt_tag_matches_caller(m->tag, caller_tag))
            continue;
        if (!trace_touches_pages(m, first_page, last_page))
            continue;
        if (mmu && dbt_trace_matches(d, mmu, m))
            continue;
        if (!dbt_retire_add(d, r, m->block, false))
            return false;
    }
    return true;
}

static bool trace_retire_outside(struct appine_dbt *d, const struct shared_ranges *ranges,
                                 const struct appine_dbt_source *s, size_t n,
                                 struct retire_batch *r)
{
    if (!d->traces || !atomic_load_explicit(&d->trace_live, memory_order_relaxed))
        return true;
    for (unsigned i = 0; i < d->trace_high; i++) {
        const struct trace_meta *m = &d->traces[i];
        if (!m->block || !m->block->code || m->tag)
            continue;
        bool all_inside = true;
        for (unsigned k = 0; k < m->nsegs && all_inside; k++) {
            uint64_t spc = m->segs[k].pc;
            uint64_t send = spc + 4ull * m->segs[k].nguest;
            if (ranges) {
                all_inside = shared_ranges_contains(ranges, spc, send);
            } else {
                bool seg_in = false;
                for (size_t j = 0; j < n && !seg_in; j++)
                    seg_in = spc >= s[j].start && send <= s[j].start + s[j].len;
                all_inside = seg_in;
            }
        }
        if (all_inside)
            continue;
        if (!dbt_retire_add(d, r, m->block, false))
            return false;
    }
    return true;
}

bool dbt_trace_retire_outside(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n,
                              struct retire_batch *r)
{
    return trace_retire_outside(d, NULL, s, n, r);
}

bool dbt_trace_retire_outside_ranges(struct appine_dbt *d, const struct shared_ranges *s,
                                     struct retire_batch *r)
{
    return trace_retire_outside(d, s, NULL, 0, r);
}

bool dbt_trace_ungroup(struct appine_dbt *d, uint64_t pc, struct retire_batch *r)
{
    if (!d->traces || !atomic_load_explicit(&d->trace_live, memory_order_relaxed))
        return true;
    for (unsigned i = 0; i < d->trace_high; i++) {
        const struct trace_meta *m = &d->traces[i];
        if (!m->block || !m->block->code)
            continue;
        bool hit = false;
        for (unsigned k = 0; k < m->nsegs && !hit; k++) {
            uint64_t spc = m->segs[k].pc;
            if (pc >= spc && pc < spc + 4ull * m->segs[k].nguest)
                hit = true;
        }
        if (!hit)
            continue;
        trace_reject_add(d, tagged(m->head_pc, m->tag));
        if (!dbt_retire_add(d, r, m->block, false))
            return false;
    }
    return true;
}

/* ---- NZCV-free profiling trampolines ---- */

static bool branch_points_to(const uint32_t *branch, const uint32_t *site)
{
    uint32_t insn = *branch;
    bool test = (insn & 0x7e000000u) == 0x36000000u;
    if (!test && (insn & 0x7e000000u) != 0x34000000u && (insn & 0xff000010u) != 0x54000000u)
        return false;
    int64_t off = test ? sext(FIELD(insn, 18, 5), 14) : sext(FIELD(insn, 23, 5), 19);
    return branch + off == site;
}

static bool prof_record_site(struct trace_prof *pr, uint32_t *site, uint32_t *branch)
{
    if (!site)
        return false;
    for (unsigned i = 0; i < pr->nsites; i++) {
        if (pr->sites[i] == site) {
            if (!pr->branches[i] && branch)
                pr->branches[i] = branch;
            return true;
        }
    }
    if (pr->nsites >= TRACE_PROF_SITES)
        return false;
    pr->sites[pr->nsites] = site;
    pr->branches[pr->nsites] = branch;
    pr->nsites++;
    return true;
}

static void prof_repatch_sites(struct appine_dbt *d, struct trace_prof *pr, uint32_t *final_target,
                               bool relink_branches, struct syncs *shared_sync)
{
    if (!pr->tramp || !final_target)
        return;
    /* Direct conditional-branch relinking is CMODX-safe only when no peer threads can run it.
     * Cold slot evictions skip branch relinking to avoid synchronous DSB+ISB storms; hot trace
     * publication and rejection restore direct conditional branches in one batched sync. */
    bool can_relink = relink_branches && __atomic_load_n(&d->nthreads, __ATOMIC_RELAXED) <= 1;
    struct syncs local_sync = {.n = 0};
    struct syncs *br_sync = shared_sync ? shared_sync : &local_sync;
    for (unsigned i = 0; i < pr->nsites; i++) {
        uint32_t *site = pr->sites[i];
        if (!site || site == final_target)
            continue;
        uint32_t *cur_tramp = dbt_in_b_range(site, pr->tramp)
                                  ? pr->tramp
                                  : dbt_veneer_lookup_locked(d, pr->tramp);
        uint32_t *new_target = dbt_branch_target_locked(d, site, final_target);
        if (!cur_tramp || !new_target)
            continue;
        uint32_t expected = enc_b((intptr_t)cur_tramp - (intptr_t)site);
        uint32_t replacement = enc_b((intptr_t)new_target - (intptr_t)site);
        if (__atomic_compare_exchange_n(rw(d, site), &expected, replacement, false,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            dbt_publish_link(d, site);
            uint32_t *br = pr->branches[i];
            if (can_relink && br && (branch_points_to(br, site) || branch_points_to(br, pr->tramp)) &&
                dbt_relink_word(d, br, final_target)) {
                if (br_sync->n == sizeof(br_sync->start) / sizeof(br_sync->start[0]))
                    dbt_sync_all(d, br_sync);
                dbt_sync_add(br_sync, br, br + 1);
            }
        }
    }
    if (!shared_sync && local_sync.n)
        dbt_sync_all(d, &local_sync);
    if (final_target != pr->tramp) {
        uint32_t *tramp_target = dbt_branch_target_locked(d, pr->tramp, final_target);
        if (tramp_target) {
            dbt_patch_stub(d, pr->tramp, enc_b((intptr_t)tramp_target - (intptr_t)pr->tramp),
                           false);
            dbt_publish_link(d, pr->tramp);
        }
    }
}

static void disarm_tramp_locked(struct appine_dbt *d, uint32_t *tramp, unsigned slot,
                                uint32_t *final_target, bool relink_branches)
{
    if (!final_target)
        return;
    if (d->prof && slot < TRACE_PROF_SLOTS) {
        struct trace_prof *pr = &d->prof[slot];
        if (pr->state != TRACE_PROF_UNUSED && pr->tramp) {
            prof_repatch_sites(d, pr, final_target, relink_branches, NULL);
            pr->state = TRACE_PROF_DONE;
            if (pr->tramp == tramp)
                return;
        }
    }
    if (tramp && final_target != tramp) {
        uint32_t *tramp_target = dbt_branch_target_locked(d, tramp, final_target);
        if (tramp_target) {
            dbt_patch_stub(d, tramp, enc_b((intptr_t)tramp_target - (intptr_t)tramp), false);
            dbt_publish_link(d, tramp);
        }
    }
}

bool dbt_trace_enabled(void)
{
    static _Atomic int cached = -1;
    int v = atomic_load_explicit(&cached, memory_order_relaxed);
    if (UNLIKELY(v < 0)) {
        const char *env = getenv("APPINE_DBT_TRACE");
        v = (env && env[0] == '0' && env[1] == '\0') ? 0 : 1;
        atomic_store_explicit(&cached, v, memory_order_relaxed);
    }
    return v != 0;
}

/*
 * Emit a 16-word (64 B cache-line padded) NZCV-free self-contained profiling trampoline at `tramp`:
 *   [0]      nop                   (CMODX-safe bypass slot patched to `b final_target` on disarm)
 *   [1..6]   counter ++ & tbnz     (per-thread halfword counter at t->rs + ctr_off)
 *   [7]      b orig_target         (TRACE_TRAMP_ORIG_IDX)
 *   [8]      strh wzr, [T1, off]   (TRACE_TRAMP_SITE_OFF; d->exit_stub subtracts 4 from [9])
 *   [9..12]  adr T1, . ; b exit_stub ; .quad (R_KICK | TRACE_HOT_DELTA | LINK_SHARED) << 48 | pc
 *   [13..15] nop padding to 64 B so trampoline allocation never shifts subsequent block alignment
 */
static void emit_prof_trampoline_at(struct appine_dbt *d, uint32_t *tramp, size_t ctr_off,
                                    unsigned shift, uint64_t head_pc, uint32_t *orig_target,
                                    unsigned found_tag)
{
    struct xlate tr = {.d = d, .buf = tramp, .wdelta = d->rw_delta, .st = NULL}, *x = &tr;
    /* tramp[0]: CMODX-safe NOP -> B bypass slot, falling straight through to tramp[1]. */
    emit(x, enc_nop());
    emit(x, enc_ldr_x(T1, CTX, offsetof(struct appine_cpu, dbt_rs)));
    emit(x, enc_and_clear_low(T1, T1, RS_SHIFT));
    emit(x, enc_ldr_h(T0, T1, ctr_off));
    emit(x, enc_add_imm(T0, T0, 1, 0));
    emit(x, enc_str_h(T0, T1, ctr_off));
    uint32_t *hit = here(x);
    emit(x, enc_tbnz(T0, shift));
    if ((unsigned)(here(x) - tramp) != TRACE_TRAMP_ORIG_IDX)
        appine_guard_fail();
    emit(x, enc_b((intptr_t)orig_target - (intptr_t)here(x)));
    patch_local(x, hit, here(x));
    if ((unsigned)(here(x) - tramp) != TRACE_TRAMP_SITE_OFF)
        appine_guard_fail();
    emit(x, enc_str_h(31, T1, ctr_off));
    emit(x, enc_adr_self(T1));
    uint64_t code = (uint64_t)R_KICK | ((uint64_t)TRACE_HOT_DELTA << REASON_BITS) |
                    (found_tag ? 0 : LINK_SHARED);
    uint64_t packed = head_pc | (code << PACKED_PC_BITS);
    emit(x, enc_b((intptr_t)d->exit_stub - (intptr_t)here(x)));
    emit(x, (uint32_t)packed);
    emit(x, (uint32_t)(packed >> 32));
    while (x->n < TRACE_TRAMP_WORDS)
        emit(x, enc_nop());
    if (x->n != TRACE_TRAMP_WORDS)
        appine_guard_fail();
}

static uint32_t *emit_prof_trampoline(struct appine_dbt *d, unsigned slot, uint64_t head_pc,
                                      uint32_t *orig_branch, unsigned found_tag, bool defer_sync)
{
    uint32_t *tramp = d->cache + dbt_cache_alloc_words(d, TRACE_TRAMP_WORDS);
    size_t ctr_off = TRACE_PROF_OFF + (size_t)slot * sizeof(uint16_t);
    emit_prof_trampoline_at(d, tramp, ctr_off, TRACE_HOT_SHIFT, head_pc, orig_branch, found_tag);
    if (!defer_sync)
        dbt_sync_range(d, tramp, tramp + TRACE_TRAMP_WORDS);
    return tramp;
}

static inline uint16_t prewarm_tramp_bank_limit(bool hinted)
{
    return hinted ? TRACE_PREWARM_HINT_SLOTS : TRACE_PREWARM_UNHINTED_SLOTS;
}

static inline size_t prewarm_tramp_ctr_off(uint16_t slot, bool hinted)
{
    unsigned ctr_slot = (unsigned)(hinted ? TRACE_PREWARM_HINT_BASE : 0) + slot;
    return TRACE_PREWARM_OFF + (size_t)ctr_slot * sizeof(uint16_t);
}

uint32_t *dbt_trace_emit_prewarm_trampoline(struct appine_dbt *d, uint32_t **cursor,
                                            uint64_t head_pc, uint32_t *orig_target,
                                            uint16_t *next_slot, bool hinted)
{
    if (!orig_target || (head_pc & (3 | ~PC_MASK)) || head_pc == 0 || !next_slot)
        return NULL;
    if (*next_slot >= prewarm_tramp_bank_limit(hinted))
        return NULL;
    if (atomic_load_explicit(&d->trace_live, memory_order_relaxed) >= TRACE_MAX)
        return NULL;
    unsigned tramps = atomic_load_explicit(&d->prof_tramps, memory_order_relaxed);
    size_t cur_w = (size_t)(*cursor - d->cache);
    size_t arena_end = dbt_cache_arena_end(d, cur_w);
    if (tramps >= TRACE_TRAMP_MAX || cur_w >= arena_end ||
        TRACE_TRAMP_WORDS + MAX_BLOCK_WORDS + d->cold_reserve > arena_end - cur_w)
        return NULL;
    if (trace_is_rejected(d, head_pc))
        return NULL;
    uint32_t *tramp = *cursor;
    uint32_t *orig_branch = dbt_branch_target_locked(d, tramp + TRACE_TRAMP_ORIG_IDX, orig_target);
    if (!orig_branch)
        return NULL;
    size_t ctr_off = prewarm_tramp_ctr_off((*next_slot)++, hinted);
    unsigned shift = hinted ? TRACE_HOT_SHIFT : TRACE_PREWARM_HOT_SHIFT;
    emit_prof_trampoline_at(d, tramp, ctr_off, shift, head_pc, orig_branch, 0);
    *cursor = tramp + TRACE_TRAMP_WORDS;
    atomic_store_explicit(&d->prof_tramps, tramps + 1, memory_order_relaxed);
    return tramp;
}

/* Lock-free variant for background prewarmers writing strictly into a pre-reserved [cursor, limit)
 * code-cache slice and [next_slot, slot_limit) counter-slot reservation. Caller updates
 * d->prof_tramps under d->lock before publishing blocks. */
uint32_t *dbt_trace_emit_bg_prewarm_trampoline(struct appine_dbt *d, uint32_t **cursor,
                                               uint32_t *limit, uint64_t head_pc,
                                               uint32_t *orig_target, uint16_t *next_slot,
                                               uint16_t slot_limit, bool hinted)
{
    if (!orig_target || (head_pc & (3 | ~PC_MASK)) || head_pc == 0 || !next_slot)
        return NULL;
    if (*next_slot >= slot_limit || *next_slot >= prewarm_tramp_bank_limit(hinted))
        return NULL;
    if (!cursor || !*cursor || *cursor + TRACE_TRAMP_WORDS > limit)
        return NULL;
    size_t ctr_off = prewarm_tramp_ctr_off((*next_slot)++, hinted);
    uint32_t *tramp = *cursor;
    unsigned shift = hinted ? TRACE_HOT_SHIFT : TRACE_PREWARM_HOT_SHIFT;
    emit_prof_trampoline_at(d, tramp, ctr_off, shift, head_pc, orig_target, 0);
    *cursor = tramp + TRACE_TRAMP_WORDS;
    return tramp;
}

/* Scan the 4-way profiling set for (head_pc, tag), also reporting the first UNUSED/DONE slots. */
static unsigned prof_find_set_slot(const struct appine_dbt *d, unsigned base, uint64_t head_pc,
                                   unsigned tag, unsigned *unused_out, unsigned *done_out)
{
    unsigned unused_slot = TRACE_PROF_SLOTS, done_slot = TRACE_PROF_SLOTS;
    unsigned hit = TRACE_PROF_SLOTS;
    if (d->prof) {
        for (unsigned k = 0; k < TRACE_PROF_ASSOC; k++) {
            unsigned idx = base + k;
            const struct trace_prof *pr = &d->prof[idx];
            if (pr->state == TRACE_PROF_UNUSED) {
                if (unused_slot == TRACE_PROF_SLOTS)
                    unused_slot = idx;
            } else if (pr->head_pc == head_pc && pr->tag == tag) {
                hit = idx;
                break;
            } else if (pr->state == TRACE_PROF_DONE && done_slot == TRACE_PROF_SLOTS) {
                done_slot = idx;
            }
        }
    }
    *unused_out = unused_slot;
    *done_out = done_slot;
    return hit;
}

/* Claim a free/DONE slot in `base`, or evict a cold ARMED victim via zero-sync B -> B bypass. */
static unsigned prof_alloc_or_evict_slot(struct appine_dbt *d, unsigned base, unsigned unused_slot,
                                         unsigned done_slot)
{
    unsigned slot = unused_slot != TRACE_PROF_SLOTS ? unused_slot : done_slot;
    if (slot != TRACE_PROF_SLOTS)
        return slot;
    unsigned start = d->prof_evict++ & (TRACE_PROF_ASSOC - 1u);
    for (unsigned k = 0; k < TRACE_PROF_ASSOC; k++) {
        unsigned idx = base + ((start + k) & (TRACE_PROF_ASSOC - 1u));
        if (d->prof[idx].state == TRACE_PROF_ARMED) {
            slot = idx;
            break;
        }
    }
    if (slot == TRACE_PROF_SLOTS)
        return TRACE_PROF_SLOTS;
    struct trace_prof *victim = &d->prof[slot];
    /* Cold eviction disarms directly to victim->orig_target (always valid until flush_world; if
     * retired, its forwarding stub exits R_CHAIN cleanly), avoiding a 16 MiB d->table miss. */
    disarm_tramp_locked(d, victim->tramp, slot, victim->orig_target, false);
    return slot;
}

void dbt_trace_commit_staged_locked(struct appine_dbt *d, struct staged_profs *staged_profs)
{
    if (!staged_profs || !staged_profs->n || !d->prof)
        return;
    for (unsigned i = 0; i < staged_profs->n; i++) {
        struct trace_prof *pr = &d->prof[staged_profs->slots[i]];
        if (pr->state == TRACE_PROF_STAGING)
            pr->state = TRACE_PROF_ARMED;
    }
    staged_profs->n = 0;
}

void dbt_trace_abort_staged_locked(struct appine_dbt *d, struct staged_profs *staged_profs)
{
    if (!staged_profs || !staged_profs->n || !d->prof)
        return;
    for (unsigned i = 0; i < staged_profs->n; i++) {
        struct trace_prof *pr = &d->prof[staged_profs->slots[i]];
        if (pr->state == TRACE_PROF_STAGING)
            *pr = (struct trace_prof){0};
    }
    staged_profs->n = 0;
}

static inline bool prof_target_eligible_locked(const struct appine_dbt *d, uint64_t head_pc,
                                               uint32_t *orig_target, unsigned found_tag,
                                               bool fresh, bool verified_live)
{
    if (fresh || (verified_live && !dbt_no_prof_bloom_hit(d, head_pc)))
        return true;
    struct block *b = find_live_block(d, head_pc, found_tag);
    return b && b->code == orig_target && !b->trace && !b->fast_loop;
}

uint32_t *dbt_trace_trampoline_locked(struct appine_dbt *d, struct appine_dbt_thread *t,
                                      uint64_t head_pc, uint32_t *orig_target, uint32_t *site,
                                      uint32_t *branch, unsigned found_tag, bool fresh,
                                      bool verified_live, bool defer_sync,
                                      struct staged_profs *staged_profs)
{
    if (!dbt_trace_enabled() || found_tag != 0)
        return orig_target;
    if (!site || !orig_target || (head_pc & (3 | ~PC_MASK)) || head_pc == 0)
        return orig_target;
    if (dbt_flush_pending_relaxed(d) || d->poisoned)
        return orig_target;
    if (atomic_load_explicit(&d->trace_live, memory_order_relaxed) >= TRACE_MAX)
        return orig_target;
    if (!found_tag && find_memop(d, head_pc) != APPINE_MEMOP_NONE)
        return orig_target;
    if (!dbt_mapped_trace_hint_allows(d, head_pc))
        return orig_target;
    uint64_t key = tagged(head_pc, found_tag);
    if (trace_is_rejected(d, key))
        return orig_target;

    unsigned base = prof_set_base(head_pc, found_tag);
    unsigned unused_slot, done_slot;
    unsigned hit = prof_find_set_slot(d, base, head_pc, found_tag, &unused_slot, &done_slot);
    if (hit != TRACE_PROF_SLOTS) {
        struct trace_prof *pr = &d->prof[hit];
        if (pr->state != TRACE_PROF_ARMED || !pr->tramp)
            return orig_target;
        if (pr->orig_target != orig_target) {
            if (!prof_target_eligible_locked(d, head_pc, orig_target, found_tag, fresh,
                                             verified_live))
                return orig_target;
            uint32_t *br = pr->tramp + TRACE_TRAMP_ORIG_IDX;
            uint32_t *br_target = dbt_branch_target_locked(d, br, orig_target);
            if (!br_target)
                return orig_target;
            dbt_patch_stub(d, br, enc_b((intptr_t)br_target - (intptr_t)br), false);
            dbt_publish_link(d, br);
            pr->orig_target = orig_target;
        }
        /* Do not route unrecorded callers through the trampoline: once sites[] is full, extra
         * back-edges link directly to orig_target so disarming never leaves permanent double-hops
         * on rejected polymorphic heads (compiled traces still catch them via block retirement). */
        if (!prof_record_site(pr, site, branch))
            return orig_target;
        return pr->tramp;
    }

    unsigned tramps = atomic_load_explicit(&d->prof_tramps, memory_order_relaxed);
    /* Keep MAX_BLOCK_WORDS headroom so trampoline creation inside stage_block never crowds main.
     * Check budget before scanning d->page_head via find_live_block. */
    if (tramps >= TRACE_TRAMP_MAX ||
        !dbt_cache_fits_need(d, d->used_words, TRACE_TRAMP_WORDS + MAX_BLOCK_WORDS, d->cold_reserve))
        return orig_target;
    if (staged_profs && staged_profs->n >= STAGED_PROF_MAX)
        return orig_target;
    if (!prof_target_eligible_locked(d, head_pc, orig_target, found_tag, fresh, verified_live))
        return orig_target;
    size_t tramp_w = dbt_cache_next_cursor(d, d->used_words, TRACE_TRAMP_WORDS);
    uint32_t *orig_branch =
        dbt_branch_target_locked(d, d->cache + tramp_w + TRACE_TRAMP_ORIG_IDX, orig_target);
    if (!orig_branch)
        return orig_target;
    if (!d->prof) {
        d->prof = dbt_zalloc(TRACE_PROF_SLOTS * sizeof(*d->prof));
        if (!d->prof)
            return orig_target;
        unused_slot = base;
    }

    unsigned slot = prof_alloc_or_evict_slot(d, base, unused_slot, done_slot);
    if (slot == TRACE_PROF_SLOTS)
        return orig_target;

    uint32_t *tramp = emit_prof_trampoline(d, slot, head_pc, orig_branch, found_tag, defer_sync);
    if (t && t->rs)
        *(uint16_t *)((uint8_t *)t->rs + TRACE_PROF_OFF + (size_t)slot * sizeof(uint16_t)) = 0;

    d->prof[slot] = (struct trace_prof){
        .head_pc = head_pc,
        .tramp = tramp,
        .orig_target = orig_target,
        .tag = (uint16_t)found_tag,
        .state = staged_profs ? TRACE_PROF_STAGING : TRACE_PROF_ARMED,
        .nsites = 0,
    };
    if (staged_profs)
        staged_profs->slots[staged_profs->n++] = (uint16_t)slot;
    prof_mark_used(d, slot);
    prof_record_site(&d->prof[slot], site, branch);
    atomic_store_explicit(&d->prof_tramps, tramps + 1, memory_order_relaxed);
    return tramp;
}

uint32_t *dbt_trace_maybe_trampoline(struct appine_dbt_thread *t, uint64_t head_pc,
                                     uint32_t *orig_target, uint32_t *site, uint32_t *branch,
                                     unsigned found_tag)
{
    if (!dbt_trace_enabled() || found_tag != 0)
        return orig_target;
    struct appine_dbt *d = t->d;
    /* Keep the lock-free existing-link path lock-free and sync-free when peers are attached. */
    if (__atomic_load_n(&d->nthreads, __ATOMIC_RELAXED) > 1)
        return orig_target;
    if (!site || !orig_target || (head_pc & (3 | ~PC_MASK)) || head_pc == 0)
        return orig_target;
    if (!found_tag && find_memop(d, head_pc) != APPINE_MEMOP_NONE)
        return orig_target;
    if (atomic_load_explicit(&d->trace_live, memory_order_relaxed) >= TRACE_MAX ||
        atomic_load_explicit(&d->prof_tramps, memory_order_relaxed) >= TRACE_TRAMP_MAX)
        return orig_target;
    if (!dbt_mapped_trace_hint_allows(d, head_pc))
        return orig_target;

    dbt_lock(d, &t->stats);
    uint32_t *ret = dbt_trace_trampoline_locked(d, t, head_pc, orig_target, site, branch, found_tag,
                                                false, false, false, NULL);
    dbt_unlock(d);
    return ret;
}

/* ---- Tier 0 NET trace recorder ---- */

/* Conservative check: whether executing `insn` could modify X30 (used for leaf RET detection). */
static bool insn_may_write_x30(uint32_t insn, uint64_t pc)
{
    if (dbt_is_nogpr_ctrl(insn))
        return false;
    unsigned top = FIELD(insn, 28, 25);
    if (top == 0x8 || top == 0x9 || top == 0x5 || top == 0xd)
        return (insn & 31) == 30;
    if ((top & 7) == 7) {
        struct native_desc nd;
        if (!appine_simd_dp_decode(insn, &nd))
            return true;
        for (unsigned i = 0; i < nd.n; i++) {
            if (nd.gpr[i].store && ((insn >> nd.gpr[i].pos) & 31) == 30)
                return true;
        }
        return false;
    }
    if (top == 0x4 || top == 0x6 || top == 0xc || top == 0xe) {
        if (dbt_is_atomic(insn))
            return true;
        struct memop m;
        if (!(BIT(insn, 26) ? dbt_decode_simd_memop(insn, pc, &m) : dbt_decode_memop(insn, pc, &m)))
            return true;
        if (m.prefetch)
            return false;
        if (m.load && !m.simd && (m.rt == 30 || (m.pair && m.rt2 == 30)))
            return true;
        if ((m.mode == M_PRE || m.mode == M_POST) && m.rn == 30)
            return true;
        return false;
    }
    return true;
}

/* Instructions that must terminate trace recording before execution. */
static bool trace_is_stop_insn(struct appine_dbt_thread *t, uint32_t insn, uint64_t pc)
{
    unsigned top = FIELD(insn, 28, 25);
    if ((top & 7) == 7) {
        struct native_desc nd;
        return !appine_has(APPINE_HWCAP_FP | APPINE_HWCAP_ASIMD) || !appine_native_available() ||
               !appine_simd_dp_decode(insn, &nd);
    }
    if (!dbt_tier0_defined(t->probe, t->defined, insn, pc))
        return true;
    /* SVC / BRK */
    if ((insn & 0xffe0001fu) == 0xd4000001u || (insn & 0xffe0001fu) == 0xd4200000u)
        return true;
    /* Barriers / CLREX */
    if ((insn & 0xfffff01fu) == 0xd503301fu)
        return true;
    /* DC ZVA / cache maintenance (incl. IC IVAU) */
    uint32_t cmo = insn & 0xffffffe0u;
    if (cmo == 0xd50b7420u || cmo == 0xd50b7a20u || cmo == 0xd50b7b20u || cmo == 0xd50b7e20u ||
        cmo == 0xd50b7520u || cmo == 0xd50b7c20u || cmo == 0xd50b7d20u)
        return true;
    /* MSR FPCR / MSR DIT / unknown sysregs */
    if ((insn & 0xffd00000u) == 0xd5100000u && !BIT(insn, 21)) {
        unsigned sysreg = FIELD(insn, 20, 5);
        if (sysreg == SYSREG_FPCR || sysreg == SYSREG_DIT)
            return true;
    }
    if ((insn & 0xfffff0ffu) == 0xd503405fu) /* MSR DIT, #imm */
        return true;
    /* Keep LDAR/STLR/LDAPR inline; stop on LL/SC exclusives and CAS/LSE loops. */
    if ((top == 0x4 || top == 0x6 || top == 0xc || top == 0xe) && dbt_is_atomic(insn)) {
        if (!dbt_is_ldar_stlr(insn) && !(dbt_is_ldapr(insn) && appine_has(APPINE_HWCAP_LRCPC)))
            return true;
    }
    return false;
}

/* Record `(pc, insn)` in `tb->segs`, `tb->pages`, and `tb->words`. Each segment stays inside one
 * 4 KiB guest page; duplicate visits to already-recorded instructions reuse their slot. */
static bool trace_add_word(struct trace_buf *tb, uint64_t pc, uint32_t insn)
{
    for (unsigned i = 0; i < tb->nsegs; i++) {
        const struct trace_seg *s = &tb->segs[i];
        if (pc >= s->pc && pc < s->pc + 4ull * s->nguest)
            return tb->words[s->word_off + (unsigned)((pc - s->pc) / 4)] == insn;
    }
    if (tb->total_words >= TRACE_MAX_INSNS)
        return false;
    uint64_t page = pc >> APPINE_PAGE_SHIFT;
    if (tb->nsegs > 0) {
        struct trace_seg *last = &tb->segs[tb->nsegs - 1];
        if (pc == last->pc + 4ull * last->nguest && (last->pc >> APPINE_PAGE_SHIFT) == page) {
            tb->words[tb->total_words++] = insn;
            last->nguest++;
            return true;
        }
    }
    if (tb->nsegs >= TRACE_MAX_SEGS)
        return false;
    bool have_page = false;
    for (unsigned i = 0; i < tb->npages; i++) {
        if (tb->pages[i] == page) {
            have_page = true;
            break;
        }
    }
    if (!have_page) {
        if (tb->npages >= TRACE_MAX_PAGES)
            return false;
        tb->pages[tb->npages++] = page;
    }
    tb->segs[tb->nsegs++] = (struct trace_seg){
        .pc = pc,
        .nguest = 1,
        .word_off = (uint16_t)tb->total_words,
    };
    tb->words[tb->total_words++] = insn;
    return true;
}

struct trace_call_frame {
    uint64_t ret_pc;
    bool x30_dirty;
};

static inline void trace_push_call(struct trace_call_frame *stack, unsigned *depth, uint64_t ret_pc)
{
    if (*depth > 0)
        stack[*depth - 1].x30_dirty = true;
    stack[(*depth)++] = (struct trace_call_frame){.ret_pc = ret_pc, .x30_dirty = false};
}

static inline void classify_cond_step(struct trace_step *step, uint64_t pc, uint64_t target,
                                      uint64_t next_pc, bool always)
{
    if (always || target == pc + 4) {
        step->kind = TRACE_STEP_B;
    } else if (next_pc == target) {
        step->kind = TRACE_STEP_COND_TAKEN;
        step->off_pc = pc + 4;
    } else {
        step->kind = TRACE_STEP_COND_NOT_TAKEN;
        step->off_pc = target;
    }
}

/* Execute one Tier 0 step during recording or indirect-target confirmation; absorbs IC IVAU
 * invalidation and reports any guest exit that must return to the caller. */
static bool trace_interp_step(struct appine_dbt_thread *t, struct appine_cpu *c,
                              enum appine_exit *exit_out)
{
    enum appine_exit r = appine_interp_step(c);
    if (r == APPINE_EXIT_CODE) {
        dbt_code_changed(t, c, c->fault_addr);
        return false;
    }
    if (r != APPINE_EXIT_NONE) {
        *exit_out = r;
        return false;
    }
    if (UNLIKELY(c->ivau_page)) {
        dbt_code_changed(t, c, c->ivau_page);
        c->ivau_page = 0;
        return false;
    }
    return true;
}

static bool trace_record(struct appine_dbt_thread *t, struct appine_cpu *c, struct appine_dbt *d,
                         struct trace_buf *tb, enum appine_exit *exit_out)
{
    *exit_out = APPINE_EXIT_NONE;
    tb->nsteps = 0;
    tb->nsegs = 0;
    tb->npages = 0;
    tb->total_words = 0;
    tb->is_loop = false;
    tb->tail_pc = tb->head_pc;

    struct trace_call_frame call_stack[TRACE_MAX_CALL_DEPTH];
    unsigned call_depth = 0;

    uint64_t cached_page = 1;
    const uint32_t *host_page = NULL;
    appine_sync_dit(c);

    for (;;) {
        uint64_t pc = c->pc;
        if (tb->nsteps >= TRACE_MAX_INSNS) {
            tb->tail_pc = pc;
            return true;
        }
        if ((pc & (3 | ~PC_MASK)) || pc == 0 || c->nwatch != 0 ||
            dbt_flush_pending_relaxed(d)) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }
        if ((tb->shared && __atomic_load_n(&d->shared, __ATOMIC_ACQUIRE) && !in_shared(d, pc)) ||
            (!tb->tag && find_memop(d, pc) != APPINE_MEMOP_NONE)) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }
        uint64_t page = pc & ~PAGE_MASK;
        if (page != cached_page) {
            cached_page = page;
            host_page = appine_mmu_translate(c->mmu, page, APPINE_PROT_EXEC);
        }
        if (!host_page) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }
        uint32_t insn = host_page[(pc & PAGE_MASK) / 4];
        if (trace_is_stop_insn(t, insn, pc)) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }

        /* Pre-check instructions that we refuse to record past when limits are hit. */
        bool is_bl = (insn & 0xfc000000u) == 0x94000000u;
        bool is_b = (insn & 0xfc000000u) == 0x14000000u;
        uint32_t reg_br = insn & 0xfffffc1fu;
        bool is_br = reg_br == 0xd61f0000u;
        bool is_blr = reg_br == 0xd63f0000u;
        bool is_ret = reg_br == 0xd65f0000u;
        if ((is_bl || is_blr) && call_depth >= TRACE_MAX_CALL_DEPTH) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }
        if (is_blr && pc == tb->head_pc) {
            tb->tail_pc = pc;
            return false;
        }
        if (is_ret && (FIELD(insn, 9, 5) != 30 || call_depth == 0)) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }

        if (!trace_interp_step(t, c, exit_out))
            return false;
        uint64_t next_pc = c->pc;
        struct trace_step step = {.pc = pc, .off_pc = 0, .insn = insn, .kind = TRACE_STEP_INSN, .rn = 0};

        if (is_b) {
            step.kind = TRACE_STEP_B;
        } else if (is_bl) {
            if (next_pc == tb->head_pc || (!tb->tag && find_memop(d, next_pc) != APPINE_MEMOP_NONE)) {
                tb->tail_pc = pc;
                return tb->nsteps > 0;
            }
            trace_push_call(call_stack, &call_depth, pc + 4);
            step.kind = TRACE_STEP_BL;
        } else if ((insn & 0xff000010u) == 0x54000000u) { /* B.cond */
            uint64_t target = pc + (uint64_t)(sext(FIELD(insn, 23, 5), 19) * 4);
            classify_cond_step(&step, pc, target, next_pc, (insn & 15u) >= 14);
        } else if ((insn & 0x7e000000u) == 0x34000000u) { /* CBZ/CBNZ */
            uint64_t target = pc + (uint64_t)(sext(FIELD(insn, 23, 5), 19) * 4);
            classify_cond_step(&step, pc, target, next_pc, false);
        } else if ((insn & 0x7e000000u) == 0x36000000u) { /* TBZ/TBNZ */
            uint64_t target = pc + (uint64_t)(sext(FIELD(insn, 18, 5), 14) * 4);
            classify_cond_step(&step, pc, target, next_pc, false);
        } else if (is_ret) {
            if (next_pc != call_stack[call_depth - 1].ret_pc) {
                tb->tail_pc = pc;
                return tb->nsteps > 0;
            }
            bool dirty = call_stack[--call_depth].x30_dirty;
            step.kind = dirty ? TRACE_STEP_RET_GUARD : TRACE_STEP_RET_LEAF;
            step.off_pc = next_pc;
        } else if (is_br) {
            unsigned rn = FIELD(insn, 9, 5);
            if (rn >= 31 || (next_pc & (3 | ~PC_MASK)) || next_pc == 0) {
                tb->tail_pc = pc;
                return tb->nsteps > 0;
            }
            step.kind = TRACE_STEP_BR_GUARD;
            step.rn = (uint8_t)rn;
            step.off_pc = next_pc;
        } else if (is_blr) {
            unsigned rn = FIELD(insn, 9, 5);
            if (rn >= 31 || (next_pc & (3 | ~PC_MASK)) || next_pc == 0 || next_pc == tb->head_pc ||
                (!tb->tag && find_memop(d, next_pc) != APPINE_MEMOP_NONE)) {
                tb->tail_pc = pc;
                return tb->nsteps > 0;
            }
            trace_push_call(call_stack, &call_depth, pc + 4);
            step.kind = TRACE_STEP_BLR_GUARD;
            step.rn = (uint8_t)rn;
            step.off_pc = next_pc;
        } else if (call_depth > 0 && !call_stack[call_depth - 1].x30_dirty &&
                   insn_may_write_x30(insn, pc)) {
            call_stack[call_depth - 1].x30_dirty = true;
        }

        if (!trace_add_word(tb, pc, insn)) {
            tb->tail_pc = pc;
            return tb->nsteps > 0;
        }
        tb->steps[tb->nsteps++] = step;

        if (next_pc == tb->head_pc) {
            tb->is_loop = true;
            tb->tail_pc = tb->head_pc;
            return true;
        }
    }
}

static bool trace_needs_confirm(const struct trace_buf *tb)
{
    for (unsigned i = 0; i < tb->nsteps; i++) {
        uint8_t k = tb->steps[i].kind;
        if (k == TRACE_STEP_BR_GUARD || k == TRACE_STEP_BLR_GUARD)
            return true;
        if (i + 1 < tb->nsteps &&
            (k == TRACE_STEP_COND_TAKEN || k == TRACE_STEP_COND_NOT_TAKEN))
            return true;
    }
    return false;
}

/*
 * Confirm that a closed-loop trace with indirect guards or internal conditional branches is
 * stable rather than a polymorphic switch or unpredictable branchy loop (e.g. quicksort): step
 * one more iteration in Tier 0 and verify that execution follows the exact recorded path back to
 * head_pc without diverging on an indirect target or internal branch.
 */
static bool trace_confirm_loop(struct appine_dbt_thread *t, struct appine_cpu *c,
                               const struct trace_buf *tb, enum appine_exit *exit_out)
{
    *exit_out = APPINE_EXIT_NONE;
    if (!tb->is_loop || c->pc != tb->head_pc)
        return true;
    appine_sync_dit(c);
    for (unsigned i = 0; i < tb->nsteps; i++) {
        if (c->pc != tb->steps[i].pc)
            return false;
        if (!trace_interp_step(t, c, exit_out))
            return false;
    }
    return c->pc == tb->head_pc;
}

static bool trace_is_worthwhile(const struct trace_buf *tb)
{
    /* Compile only closed multi-block/inlined/devirtualized hot loops: unclosed straight-line
     * traces bloat the code cache, retire shared plain blocks for one path, and bypass indirect
     * polymorphism confirmation. */
    if (!tb->is_loop || tb->nsteps < 2 || tb->nsegs == 0)
        return false;
    bool has_call = false, has_devirt = false;
    for (unsigned i = 0; i < tb->nsteps; i++) {
        uint8_t k = tb->steps[i].kind;
        if (k == TRACE_STEP_BL || k == TRACE_STEP_BLR_GUARD || k == TRACE_STEP_RET_LEAF ||
            k == TRACE_STEP_RET_GUARD)
            has_call = true;
        else if (k == TRACE_STEP_BR_GUARD)
            has_devirt = true;
    }
    return tb->nsegs >= 2 || has_call || has_devirt;
}

/* ---- Canonical-ABI trace compiler ---- */

static inline unsigned trace_chain_reason(uint64_t head_pc, uint64_t target)
{
    return target > head_pc ? R_CHAIN_FWD : R_CHAIN;
}

/* Emit an inverted or original conditional branch to an exit stub (no offset encoded yet). */
static void emit_trace_cond(struct xlate *x, uint32_t insn, bool invert, uint64_t head_pc,
                            uint64_t off_pc)
{
    unsigned reason = trace_chain_reason(head_pc, off_pc);
    if ((insn & 0xff000010u) == 0x54000000u) { /* B.cond */
        uint32_t base = invert ? (insn ^ 1u) : insn;
        emit_to_stub(x, base & ~(0x7ffffu << 5), FIX_IMM19, reason, off_pc);
    } else if ((insn & 0x7e000000u) == 0x34000000u) { /* CBZ/CBNZ */
        uint32_t base = dbt_branch_operand(x, invert ? (insn ^ (1u << 24)) : insn);
        emit_to_stub(x, base & ~(0x7ffffu << 5), FIX_IMM19, reason, off_pc);
    } else { /* TBZ/TBNZ */
        uint32_t base = dbt_branch_operand(x, invert ? (insn ^ (1u << 24)) : insn);
        emit_to_stub(x, base & ~(0x3fffu << 5), FIX_IMM14, reason, off_pc);
    }
}

/* Emit a direct loop-closing conditional back-edge to `target` (code + 0 or loop_entry). */
static void emit_trace_closing_cond(struct xlate *x, uint32_t insn, const uint32_t *target)
{
    uint32_t *site = here(x);
    if ((insn & 0xff000010u) == 0x54000000u) { /* B.cond */
        emit(x, insn & ~(0x7ffffu << 5));
    } else if ((insn & 0x7e000000u) == 0x34000000u) { /* CBZ/CBNZ */
        uint32_t base = dbt_branch_operand(x, insn);
        site = here(x);
        emit(x, base & ~(0x7ffffu << 5));
    } else { /* TBZ/TBNZ */
        uint32_t base = dbt_branch_operand(x, insn);
        site = here(x);
        emit(x, base & ~(0x3fffu << 5));
    }
    patch_local(x, site, target);
}

/* ---- Loop-invariant base Soft-TLB hoisting ---- */

enum hoist_cand_kind {
    HOIST_CAND_NONE = 0,
    HOIST_CAND_REG = 1,
    HOIST_CAND_CONST = 2,
    HOIST_CAND_MREG = 3,
};

struct hoist_cand {
    uint8_t kind;
    uint8_t base_reg; /* 0..30 = GPR, 31 = SP, 32 = HOIST_BASE_TPIDR */
    uint8_t idx_reg;  /* M_REG index GPR (0..30) */
    uint8_t option;
    uint8_t shift;
    uint8_t write;
    uint32_t bytes;
    int64_t val; /* signed offset from entry base for REG/MREG; guest VA for CONST */
};

#define TRACE_HOIST_PLAN_MAX 64
#define TRACE_HOIST_CONST_CANDS 16

struct hoist_plan_group {
    uint8_t kind;
    uint8_t rn;
    uint8_t rm;
    uint8_t option;
    uint8_t shift;
    bool write;
    unsigned count;
    int64_t lo, hi;
    int64_t anchor;
    uint64_t kval;
};

static bool trace_decode_step_memop(const struct trace_step *s, struct memop *m)
{
    return BIT(s->insn, 26) ? dbt_decode_simd_memop(s->insn, s->pc, m)
                            : dbt_decode_memop(s->insn, s->pc, m);
}

struct hoist_state {
    uint32_t valid;
    uint32_t konst;
    uint8_t root[32];
    int64_t off[32];
    uint64_t kval[31];
    bool sp_align_ok;
};

static inline void hoist_kill_reg(struct hoist_state *st, unsigned r)
{
    st->valid &= ~(1u << r);
    if (r < 31)
        st->konst &= ~(1u << r);
}

static inline void hoist_kill_all(struct hoist_state *st)
{
    st->valid = 0;
    st->konst = 0;
    st->sp_align_ok = false;
}

static inline bool hoist_sp_aligned(const struct hoist_state *st)
{
    return st->sp_align_ok && ((st->valid >> 31) & 1) && st->root[31] == 31 &&
           (st->off[31] & 15) == 0;
}

static inline bool hoist_const_addr_ok(uint64_t addr, unsigned bytes)
{
    return addr + bytes >= addr && (addr >> APPINE_VA_BITS) == 0 &&
           ((addr + bytes - 1) >> APPINE_VA_BITS) == 0;
}

/* Abstract-interpret `tb->steps` to record register-relative (including TPIDR_EL0), M_REG, and
 * compile-time constant memory candidates in `cand[]`, returning the bitmask of loop-invariant
 * bases (bits 0..30 = GPRs, 31 = aligned SP, 32 = HOIST_BASE_TPIDR). */
static uint64_t trace_collect_hoist_cands(const struct appine_dbt *d, const struct trace_buf *tb,
                                          struct hoist_cand *cand)
{
    struct hoist_state st = {.valid = ~0u, .konst = 0, .sp_align_ok = true};
    bool tpidr_invariant = true;
    for (unsigned r = 0; r < 32; r++) {
        st.root[r] = (uint8_t)r;
        st.off[r] = 0;
    }

    for (unsigned j = 0; j < tb->nsteps; j++) {
        const struct trace_step *s = &tb->steps[j];
        if (s->kind != TRACE_STEP_INSN) {
            if (s->kind == TRACE_STEP_BL || s->kind == TRACE_STEP_BLR_GUARD)
                hoist_kill_reg(&st, 30);
            else if (s->kind != TRACE_STEP_B && s->kind != TRACE_STEP_COND_NOT_TAKEN &&
                     s->kind != TRACE_STEP_COND_TAKEN && s->kind != TRACE_STEP_RET_LEAF &&
                     s->kind != TRACE_STEP_RET_GUARD && s->kind != TRACE_STEP_BR_GUARD)
                hoist_kill_all(&st);
            continue;
        }

        uint32_t insn = s->insn;
        uint64_t pc = s->pc;
        unsigned top = FIELD(insn, 28, 25);

        if ((top & 7) == 7) {
            struct native_desc nd;
            if (!appine_simd_dp_decode(insn, &nd)) {
                hoist_kill_all(&st);
                continue;
            }
            for (unsigned k = 0; k < nd.n; k++) {
                if (nd.gpr[k].store) {
                    unsigned r = (insn >> nd.gpr[k].pos) & 31;
                    if (r < 31)
                        hoist_kill_reg(&st, r);
                }
            }
            continue;
        }

        if (top == 0x8 || top == 0x9 || top == 0x5 || top == 0xd) {
            if (FIELD(insn, 28, 24) == 0x10) { /* ADR/ADRP */
                unsigned rd = insn & 31;
                if (rd < 31) {
                    st.valid &= ~(1u << rd);
                    st.kval[rd] = dbt_decode_adr(insn, pc);
                    st.konst |= 1u << rd;
                }
                continue;
            }
            struct operands o;
            if (!dbt_dp_operands(insn, &o)) {
                hoist_kill_all(&st);
                continue;
            }
            uint32_t op = insn & 0xff800000u;
            unsigned rd = insn & 31, rn = FIELD(insn, 9, 5);

            /* Update compile-time constant tracking. */
            if (dbt_is_addsub_imm64(op) && rd < 31 && rn < 31 && ((st.konst >> rn) & 1)) {
                st.kval[rd] = st.kval[rn] + (uint64_t)dbt_affine_addsub_delta(insn);
                st.konst |= 1u << rd;
            } else if ((insn & 0xffe0ffe0u) == 0xaa0003e0u && rd < 31) {
                unsigned rm = FIELD(insn, 20, 16);
                if (rm < 31 && ((st.konst >> rm) & 1)) {
                    st.kval[rd] = st.kval[rm];
                    st.konst |= 1u << rd;
                } else {
                    st.konst &= ~(1u << rd);
                }
            } else if (o.writes_rd && rd < 31) {
                st.konst &= ~(1u << rd);
            }

            /* Update loop-entry affine register tracking. */
            if (dbt_affine_addsub_imm(op, rd)) {
                if ((st.valid >> rn) & 1) {
                    int64_t noff = st.off[rn] + dbt_affine_addsub_delta(insn);
                    if (noff > -GROUP_OFF_LIMIT && noff < GROUP_OFF_LIMIT) {
                        st.root[rd] = st.root[rn];
                        st.off[rd] = noff;
                        st.valid |= 1u << rd;
                    } else {
                        st.valid &= ~(1u << rd);
                    }
                } else {
                    st.valid &= ~(1u << rd);
                }
                if (rd == 31 && !hoist_sp_aligned(&st))
                    st.sp_align_ok = false;
            } else if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) { /* MOV Xd, Xm */
                unsigned rm = FIELD(insn, 20, 16);
                if (rd < 31) {
                    if (rm < 31 && ((st.valid >> rm) & 1)) {
                        st.root[rd] = st.root[rm];
                        st.off[rd] = st.off[rm];
                        st.valid |= 1u << rd;
                    } else {
                        st.valid &= ~(1u << rd);
                    }
                }
            } else if (o.writes_rd && (rd < 31 || o.sp[0])) {
                st.valid &= ~(1u << rd);
                if (rd == 31)
                    st.sp_align_ok = false;
            }
            continue;
        }

        if (top == 0x4 || top == 0x6 || top == 0xc || top == 0xe) {
            if (dbt_is_atomic(insn)) {
                if (dbt_is_ldar_stlr(insn)) {
                    unsigned rt = insn & 31;
                    if (BIT(insn, 22) && rt < 31)
                        hoist_kill_reg(&st, rt);
                } else if (dbt_is_ldapr(insn)) {
                    unsigned rt = insn & 31;
                    if (rt < 31)
                        hoist_kill_reg(&st, rt);
                } else {
                    hoist_kill_all(&st);
                }
                continue;
            }
            struct memop m;
            if (!trace_decode_step_memop(s, &m)) {
                hoist_kill_all(&st);
                continue;
            }
            if (m.prefetch)
                continue;

            /* Record hoisting candidate before writeback/load clobbers registers. */
            if (!dbt_is_nogroup(d, pc)) {
                unsigned bytes = memop_bytes(&m);
                if (m.mode == M_LITERAL) {
                    uint64_t addr = (uint64_t)m.imm;
                    if (hoist_const_addr_ok(addr, bytes)) {
                        cand[j] = (struct hoist_cand){
                            .kind = HOIST_CAND_CONST,
                            .write = !m.load,
                            .bytes = bytes,
                            .val = (int64_t)addr,
                        };
                    }
                } else if (m.mode == M_REG) {
                    if (m.rm == 31) {
                        if ((st.valid >> m.rn) & 1) {
                            bool sp_ok = m.rn != 31 || hoist_sp_aligned(&st);
                            int64_t start = st.off[m.rn];
                            if (sp_ok && start > -GROUP_OFF_LIMIT && start < GROUP_OFF_LIMIT) {
                                cand[j] = (struct hoist_cand){
                                    .kind = HOIST_CAND_REG,
                                    .base_reg = st.root[m.rn],
                                    .write = !m.load,
                                    .bytes = bytes,
                                    .val = start,
                                };
                            }
                        } else if (m.rn < 31 && ((st.konst >> m.rn) & 1)) {
                            uint64_t addr = st.kval[m.rn];
                            if (hoist_const_addr_ok(addr, bytes)) {
                                cand[j] = (struct hoist_cand){
                                    .kind = HOIST_CAND_CONST,
                                    .write = !m.load,
                                    .bytes = bytes,
                                    .val = (int64_t)addr,
                                };
                            }
                        }
                    } else if (((st.valid >> m.rn) & 1) && ((st.valid >> m.rm) & 1) &&
                               st.root[m.rm] < 31) {
                        bool sp_ok = m.rn != 31 || hoist_sp_aligned(&st);
                        int64_t delta = st.off[m.rn];
                        bool rm_ok = st.off[m.rm] == 0;
                        if (!rm_ok && (m.option == 3 || m.option == 7)) {
                            delta += (int64_t)((uint64_t)st.off[m.rm] << m.shift);
                            rm_ok = true;
                        }
                        if (sp_ok && rm_ok && delta > -GROUP_OFF_LIMIT && delta < GROUP_OFF_LIMIT) {
                            cand[j] = (struct hoist_cand){
                                .kind = HOIST_CAND_MREG,
                                .base_reg = st.root[m.rn],
                                .idx_reg = st.root[m.rm],
                                .option = (uint8_t)m.option,
                                .shift = (uint8_t)m.shift,
                                .write = !m.load,
                                .bytes = bytes,
                                .val = delta,
                            };
                        }
                    }
                } else {
                    if ((st.valid >> m.rn) & 1) {
                        bool sp_ok = m.rn != 31 || hoist_sp_aligned(&st);
                        int64_t start = dbt_member_start(&m, st.off[m.rn]);
                        if (sp_ok && start > -GROUP_OFF_LIMIT && start < GROUP_OFF_LIMIT) {
                            cand[j] = (struct hoist_cand){
                                .kind = HOIST_CAND_REG,
                                .base_reg = st.root[m.rn],
                                .write = !m.load,
                                .bytes = bytes,
                                .val = start,
                            };
                        }
                    } else if (m.rn < 31 && ((st.konst >> m.rn) & 1)) {
                        uint64_t addr = st.kval[m.rn] + (uint64_t)dbt_member_start(&m, 0);
                        if (hoist_const_addr_ok(addr, bytes)) {
                            cand[j] = (struct hoist_cand){
                                .kind = HOIST_CAND_CONST,
                                .write = !m.load,
                                .bytes = bytes,
                                .val = (int64_t)addr,
                            };
                        }
                    }
                }
            }

            /* Apply writeback and load destination effects. */
            if (m.mode == M_PRE || m.mode == M_POST) {
                if (m.wb_reg) {
                    hoist_kill_reg(&st, m.rn);
                    if (m.rn == 31)
                        st.sp_align_ok = false;
                } else {
                    if ((st.valid >> m.rn) & 1) {
                        int64_t noff = st.off[m.rn] + m.imm;
                        if (noff > -GROUP_OFF_LIMIT && noff < GROUP_OFF_LIMIT)
                            st.off[m.rn] = noff;
                        else
                            st.valid &= ~(1u << m.rn);
                    }
                    if (m.rn == 31 && !hoist_sp_aligned(&st))
                        st.sp_align_ok = false;
                    if (m.rn < 31 && ((st.konst >> m.rn) & 1))
                        st.kval[m.rn] += (uint64_t)m.imm;
                }
            }
            if (m.load && !m.simd) {
                if (m.rt < 31)
                    hoist_kill_reg(&st, m.rt);
                if (m.pair && m.rt2 < 31)
                    hoist_kill_reg(&st, m.rt2);
            }
            continue;
        }

        if (dbt_is_msr_tpidr_el0(insn)) { /* MSR TPIDR_EL0 */
            tpidr_invariant = false;
            for (unsigned r = 0; r < 31; r++) {
                if (((st.valid >> r) & 1) && st.root[r] == HOIST_BASE_TPIDR)
                    st.valid &= ~(1u << r);
            }
            continue;
        }
        if (dbt_is_mrs_tpidr_el0(insn)) { /* MRS TPIDR_EL0 */
            unsigned rt = insn & 31;
            if (rt < 31) {
                st.konst &= ~(1u << rt);
                if (tpidr_invariant) {
                    st.root[rt] = HOIST_BASE_TPIDR;
                    st.off[rt] = 0;
                    st.valid |= 1u << rt;
                } else {
                    st.valid &= ~(1u << rt);
                }
            }
            continue;
        }
        if (dbt_is_nogpr_ctrl(insn) || (insn & 0xfff00000u) == 0xd5100000u ||
            insn == 0xd500401fu || insn == 0xd500403fu || insn == 0xd500405fu)
            continue;
        if ((insn & 0xffe00000u) == 0xd5200000u) { /* MRS */
            unsigned rt = insn & 31;
            if (rt < 31)
                hoist_kill_reg(&st, rt);
            continue;
        }
        tpidr_invariant = false;
        hoist_kill_all(&st);
    }

    uint64_t inv_mask = 0;
    for (unsigned r = 0; r < 32; r++) {
        if (((st.valid >> r) & 1) && st.root[r] == r && st.off[r] == 0 &&
            (r != 31 || st.sp_align_ok))
            inv_mask |= UINT64_C(1) << r;
    }
    if (tpidr_invariant)
        inv_mask |= UINT64_C(1) << HOIST_BASE_TPIDR;
    return inv_mask;
}

/*
 * Analyze a closed-loop trace for loop-invariant base addresses (live-in GPR/SP bases with
 * net-zero affine delta across the iteration, TLS TPIDR_EL0, loop-invariant M_REG bases, and
 * compile-time constant ADR/ADRP/M_LITERAL addresses), clustering multiple 2 KiB windows per base
 * and selecting up to TRACE_HOIST_MAX hoisted Soft-TLB groups into `hoist`.
 *
 * Pre-header validation stores each hoisted host base in cpu->dbt_groups[slot] and exits with
 * R_UNGROUP at head_pc before executing any guest instruction on failure, preserving exact
 * canonical Tier 1 ABI and zero-deopt side exits.
 */
static void trace_plan_hoist(const struct appine_dbt *d, const struct xlate *x,
                             const struct trace_buf *tb, struct trace_hoist *hoist,
                             uint32_t *da_extra_ok_out)
{
    hoist->ngroups = 0;
    hoist->slot_mask = 0;
    memset(hoist->step_slot, -1, tb->nsteps);
    if (da_extra_ok_out)
        *da_extra_ok_out = 0;
    if (!tb->is_loop || dbt_is_nogroup(d, tb->head_pc))
        return;

    struct hoist_cand cand[TRACE_MAX_INSNS];
    memset(cand, 0, tb->nsteps * sizeof(cand[0]));
    uint64_t inv_mask = trace_collect_hoist_cands(d, tb, cand);
    bool is_da = d->direct_arena_base != 0;

    struct hoist_plan_group plans[TRACE_HOIST_PLAN_MAX];
    unsigned nplans = 0;
    int8_t cand_plan[TRACE_MAX_INSNS];
    int32_t cand_off[TRACE_MAX_INSNS];
    memset(cand_plan, -1, tb->nsteps);
    unsigned nconst = 0;

    for (unsigned j = 0; j < tb->nsteps; j++) {
        if (cand[j].kind == HOIST_CAND_REG) {
            unsigned r = cand[j].base_reg;
            if (!((inv_mask >> r) & 1))
                continue;
            struct memop m;
            if (!trace_decode_step_memop(&tb->steps[j], &m))
                continue;
            int64_t start = cand[j].val;
            int64_t end = start + (int64_t)cand[j].bytes;
            int joined = -1;
            int32_t joined_off = 0;
            for (unsigned p = 0; p < nplans; p++) {
                if (plans[p].kind != TRACE_HOIST_REG || plans[p].rn != r)
                    continue;
                int64_t diff = start - plans[p].anchor;
                int64_t nlo = start < plans[p].lo ? start : plans[p].lo;
                int64_t nhi = end > plans[p].hi ? end : plans[p].hi;
                if (nhi - nlo <= GROUP_SPAN && nlo > -GROUP_OFF_LIMIT && nlo < GROUP_OFF_LIMIT &&
                    diff > -GROUP_OFF_LIMIT && diff < GROUP_OFF_LIMIT &&
                    dbt_member_fits(x, &m, diff)) {
                    plans[p].lo = nlo;
                    plans[p].hi = nhi;
                    plans[p].write |= cand[j].write != 0;
                    plans[p].count++;
                    joined = (int)p;
                    joined_off = (int32_t)diff;
                    break;
                }
            }
            if (joined >= 0) {
                cand_plan[j] = (int8_t)joined;
                cand_off[j] = joined_off;
            } else if (nplans < TRACE_HOIST_PLAN_MAX && end - start <= GROUP_SPAN &&
                       dbt_member_fits(x, &m, 0)) {
                int idx = (int)nplans;
                plans[nplans++] = (struct hoist_plan_group){
                    .kind = TRACE_HOIST_REG,
                    .rn = (uint8_t)r,
                    .write = cand[j].write != 0,
                    .count = 1,
                    .lo = start,
                    .hi = end,
                    .anchor = start,
                };
                cand_plan[j] = (int8_t)idx;
                cand_off[j] = 0;
            }
        } else if (cand[j].kind == HOIST_CAND_MREG) {
            unsigned r = cand[j].base_reg;
            unsigned rm = cand[j].idx_reg;
            if (!((inv_mask >> r) & 1) || !((inv_mask >> rm) & 1))
                continue;
            struct memop m;
            if (!trace_decode_step_memop(&tb->steps[j], &m))
                continue;
            int64_t start = cand[j].val;
            int64_t end = start + (int64_t)cand[j].bytes;
            int joined = -1;
            int32_t joined_off = 0;
            for (unsigned p = 0; p < nplans; p++) {
                if (plans[p].kind != TRACE_HOIST_MREG || plans[p].rn != r || plans[p].rm != rm ||
                    plans[p].option != cand[j].option || plans[p].shift != cand[j].shift)
                    continue;
                int64_t diff = start - plans[p].anchor;
                int64_t nlo = start < plans[p].lo ? start : plans[p].lo;
                int64_t nhi = end > plans[p].hi ? end : plans[p].hi;
                if (nhi - nlo <= GROUP_SPAN && nlo > -GROUP_OFF_LIMIT && nlo < GROUP_OFF_LIMIT &&
                    diff > -GROUP_OFF_LIMIT && diff < GROUP_OFF_LIMIT &&
                    dbt_member_fits(x, &m, diff)) {
                    plans[p].lo = nlo;
                    plans[p].hi = nhi;
                    plans[p].write |= cand[j].write != 0;
                    plans[p].count++;
                    joined = (int)p;
                    joined_off = (int32_t)diff;
                    break;
                }
            }
            if (joined >= 0) {
                cand_plan[j] = (int8_t)joined;
                cand_off[j] = joined_off;
            } else if (nplans < TRACE_HOIST_PLAN_MAX && end - start <= GROUP_SPAN &&
                       dbt_member_fits(x, &m, 0)) {
                int idx = (int)nplans;
                plans[nplans++] = (struct hoist_plan_group){
                    .kind = TRACE_HOIST_MREG,
                    .rn = (uint8_t)r,
                    .rm = (uint8_t)rm,
                    .option = cand[j].option,
                    .shift = cand[j].shift,
                    .write = cand[j].write != 0,
                    .count = 1,
                    .lo = start,
                    .hi = end,
                    .anchor = start,
                };
                cand_plan[j] = (int8_t)idx;
                cand_off[j] = 0;
            }
        } else if (cand[j].kind == HOIST_CAND_CONST) {
            struct memop m;
            if (!trace_decode_step_memop(&tb->steps[j], &m))
                continue;
            uint64_t addr = (uint64_t)cand[j].val;
            if (is_da && addr > APPINE_DIRECT_ARENA_SIZE - cand[j].bytes)
                continue;
            int joined = -1;
            int32_t joined_off = 0;
            for (unsigned p = 0; p < nplans; p++) {
                if (plans[p].kind != TRACE_HOIST_CONST)
                    continue;
                uint64_t base = plans[p].kval;
                if (addr >= base ? (addr - base) >= GROUP_SPAN : (base - addr) >= GROUP_SPAN)
                    continue;
                int64_t diff = (int64_t)(addr - base);
                int64_t end = diff + (int64_t)cand[j].bytes;
                int64_t nlo = diff < plans[p].lo ? diff : plans[p].lo;
                int64_t nhi = end > plans[p].hi ? end : plans[p].hi;
                bool da_range_ok = true;
                if (is_da) {
                    if (nlo < 0 && (uint64_t)(-nlo) > base)
                        da_range_ok = false;
                    else {
                        uint64_t lo_va = base + (uint64_t)nlo;
                        uint64_t span = (uint64_t)(nhi - nlo);
                        da_range_ok = base < APPINE_DIRECT_ARENA_SIZE &&
                                      lo_va <= APPINE_DIRECT_ARENA_SIZE - span;
                    }
                }
                if (da_range_ok && nhi - nlo <= GROUP_SPAN && nlo > -GROUP_OFF_LIMIT &&
                    nlo < GROUP_OFF_LIMIT && diff > -GROUP_OFF_LIMIT && diff < GROUP_OFF_LIMIT &&
                    dbt_member_fits(x, &m, diff)) {
                    plans[p].lo = nlo;
                    plans[p].hi = nhi;
                    plans[p].write |= cand[j].write != 0;
                    plans[p].count++;
                    joined = (int)p;
                    joined_off = (int32_t)diff;
                    break;
                }
            }
            if (joined >= 0) {
                cand_plan[j] = (int8_t)joined;
                cand_off[j] = joined_off;
            } else if (nplans < TRACE_HOIST_PLAN_MAX && nconst < TRACE_HOIST_CONST_CANDS &&
                       cand[j].bytes <= GROUP_SPAN && dbt_member_fits(x, &m, 0)) {
                int idx = (int)nplans;
                plans[nplans++] = (struct hoist_plan_group){
                    .kind = TRACE_HOIST_CONST,
                    .write = cand[j].write != 0,
                    .count = 1,
                    .lo = 0,
                    .hi = (int64_t)cand[j].bytes,
                    .kval = addr,
                };
                nconst++;
                cand_plan[j] = (int8_t)idx;
                cand_off[j] = 0;
            }
        }
    }

    if (!nplans) {
        if (da_extra_ok_out) {
            for (unsigned j = 0; j < tb->nsteps; j++) {
                if (cand[j].kind == HOIST_CAND_REG && cand[j].base_reg < 32 &&
                    ((inv_mask >> cand[j].base_reg) & 1u))
                    *da_extra_ok_out |= UINT32_C(1) << cand[j].base_reg;
            }
        }
        return;
    }

    /* Select up to TRACE_HOIST_MAX groups ranked by hoisted access count descending. */
    int8_t plan_to_slot[TRACE_HOIST_PLAN_MAX];
    memset(plan_to_slot, -1, nplans);
    for (unsigned slot = 0; slot < TRACE_HOIST_MAX && slot < nplans; slot++) {
        int best = -1;
        for (unsigned p = 0; p < nplans; p++) {
            if (plan_to_slot[p] >= 0)
                continue;
            if (best < 0 || plans[p].count > plans[best].count ||
                (plans[p].count == plans[best].count &&
                 plans[p].kind != TRACE_HOIST_CONST && plans[best].kind == TRACE_HOIST_CONST))
                best = (int)p;
        }
        if (best < 0)
            break;
        plan_to_slot[best] = (int8_t)slot;
        hoist->groups[slot] = (struct trace_hoist_group){
            .kind = plans[best].kind,
            .rn = plans[best].rn,
            .rm = plans[best].rm,
            .option = plans[best].option,
            .shift = plans[best].shift,
            .slot = (uint8_t)slot,
            .write = plans[best].write,
            .lo = (int32_t)plans[best].lo,
            .anchor = (int32_t)plans[best].anchor,
            .bytes = (uint32_t)(plans[best].hi - plans[best].lo),
            .kval = plans[best].kval,
        };
        hoist->slot_mask |= (uint8_t)(1u << slot);
        hoist->ngroups++;
    }

    for (unsigned j = 0; j < tb->nsteps; j++) {
        if (cand_plan[j] >= 0 && plan_to_slot[cand_plan[j]] >= 0) {
            hoist->step_slot[j] = plan_to_slot[cand_plan[j]];
            hoist->step_off[j] = cand_off[j];
        } else if (da_extra_ok_out && cand[j].kind == HOIST_CAND_REG && cand[j].base_reg < 32 &&
                   ((inv_mask >> cand[j].base_reg) & 1u)) {
            /* Direct Arena loop-invariant base not covered by a hoisted dbt_groups[] slot (e.g.,
             * > TRACE_HOIST_MAX bases or > GROUP_SPAN offset spread): validate once in pre-header
             * to seed x->arena_ok_mask across loop iterations. */
            *da_extra_ok_out |= UINT32_C(1) << cand[j].base_reg;
        }
    }
}

/* Emit NZCV-free Direct Arena pre-header checks for hoisted groups and loop-invariant bases:
 * validates `< 32 GiB` once per hoisted base, stores `base | H_BASE` into cpu->dbt_groups[slot],
 * and seeds `arena_ok_mask` / `sp_aligned` for loop-entry iterations. On failure exits R_UNGROUP
 * at head_pc before mutating any guest state. */
static void emit_trace_hoist_preheader_direct_arena(struct xlate *x,
                                                    const struct trace_hoist *hoist,
                                                    uint32_t da_extra_ok, uint64_t head_pc,
                                                    uint32_t *loop_arena_ok_out,
                                                    bool *loop_sp_aligned_out)
{
    bool sp_checked = false;
    uint32_t loop_arena_ok = 0;
    uint64_t h_base = x->d->direct_arena_base;
    unsigned imm_lsb = x->d->direct_arena_imm_lsb;
    unsigned imm_ones = x->d->direct_arena_imm_ones;

    for (unsigned h = 0; h < hoist->ngroups; h++) {
        const struct trace_hoist_group *g = &hoist->groups[h];
        if (g->kind == TRACE_HOIST_CONST) {
            emit_mov_const(x, T2, g->kval | h_base);
        } else {
            if (g->rn == 31 && !sp_checked) {
                emit(x, enc_and_low(T1, SP_HOST, 4));
                emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_UNGROUP, head_pc);
                sp_checked = true;
            }
            unsigned base;
            if (g->rn == HOIST_BASE_TPIDR) {
                emit(x, enc_ldr_x(T0, CTX, offsetof(struct appine_cpu, tpidr_el0)));
                base = T0;
            } else if (g->rn == 31) {
                base = SP_HOST;
            } else if (is_stolen(g->rn)) {
                emit_load_guest(x, T0, g->rn);
                base = T0;
            } else {
                base = g->rn;
            }
            if (g->kind == TRACE_HOIST_MREG) {
                unsigned idx = g->rm;
                if (idx != 31 && is_stolen(idx)) {
                    emit_load_guest(x, T1, idx);
                    idx = T1;
                }
                emit(x, enc_add_ext(T0, base, idx, g->option, g->shift));
                base = T0;
            }
            unsigned addr_reg = base;
            if (g->lo != 0) {
                emit_add_const(x, T0, base, g->lo);
                addr_reg = T0;
            }
            emit(x, enc_lsr_imm(T1, addr_reg, APPINE_DIRECT_ARENA_BITS));
            emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_UNGROUP, head_pc);
            emit(x, enc_orr_imm_run(T2, addr_reg, imm_lsb, imm_ones));
            if (g->anchor != g->lo)
                emit_add_const(x, T2, T2, (int64_t)g->anchor - (int64_t)g->lo);
            if (g->kind == TRACE_HOIST_REG && g->rn < 32 && g->lo == 0)
                loop_arena_ok |= UINT32_C(1) << g->rn;
        }
        emit(x, enc_str_x(T2, CTX, offsetof(struct appine_cpu, dbt_groups) + 8 * (size_t)g->slot));
    }

    for (uint32_t bits = da_extra_ok & ~loop_arena_ok; bits; bits &= bits - 1) {
        unsigned r = (unsigned)__builtin_ctz(bits);
        if (r == 31 && !sp_checked) {
            emit(x, enc_and_low(T1, SP_HOST, 4));
            emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_UNGROUP, head_pc);
            sp_checked = true;
        }
        unsigned base = r == 31 ? SP_HOST : r;
        if (r < 31 && is_stolen(r)) {
            emit_load_guest(x, T0, r);
            base = T0;
        }
        emit(x, enc_lsr_imm(T1, base, APPINE_DIRECT_ARENA_BITS));
        emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_UNGROUP, head_pc);
        loop_arena_ok |= UINT32_C(1) << r;
    }

    dbt_grp_reset(x);
    dbt_tmp_reset(x);
    dbt_fwd_reset(x);
    *loop_arena_ok_out = loop_arena_ok;
    *loop_sp_aligned_out = sp_checked;
}

/* Emit NZCV-free pre-header Soft-TLB checks for all hoisted groups, storing host bases in
 * cpu->dbt_groups[slot]. Any check failure exits R_UNGROUP at head_pc before mutating guest state. */
static void emit_trace_hoist_preheader(struct xlate *x, const struct trace_hoist *hoist,
                                       uint64_t head_pc)
{
    bool sp_checked = false;
    for (unsigned h = 0; h < hoist->ngroups; h++) {
        const struct trace_hoist_group *g = &hoist->groups[h];
        if (g->kind == TRACE_HOIST_CONST) {
            uint64_t addr = g->kval + (uint64_t)(int64_t)g->lo;
            emit_mov_const(x, T0, addr);
            if (((addr ^ (addr + g->bytes - 1)) >> APPINE_PAGE_SHIFT) == 0)
                dbt_emit_tlb_check_known(x, head_pc, addr, g->bytes, g->write, R_UNGROUP);
            else
                dbt_emit_tlb_check(x, head_pc, g->bytes, g->write, false, false, R_UNGROUP);
            emit(x, enc_add_lsl(T2, T2, T0, 0));
            emit_add_const(x, T2, T2, -(int64_t)g->lo);
        } else {
            if (g->rn == 31 && !sp_checked) {
                emit(x, enc_and_low(T1, SP_HOST, 4));
                emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_UNGROUP, head_pc);
                sp_checked = true;
                x->sp_aligned = true;
            }
            unsigned base;
            if (g->rn == HOIST_BASE_TPIDR) {
                emit(x, enc_ldr_x(T0, CTX, offsetof(struct appine_cpu, tpidr_el0)));
                base = T0;
            } else if (g->rn == 31) {
                base = SP_HOST;
            } else if (is_stolen(g->rn)) {
                emit_load_guest(x, T0, g->rn);
                base = T0;
            } else {
                base = g->rn;
            }
            bool in_granule = false;
            if (g->kind == TRACE_HOIST_MREG) {
                unsigned idx = g->rm;
                if (idx != 31 && is_stolen(idx)) {
                    emit_load_guest(x, T1, idx);
                    idx = T1;
                }
                emit(x, enc_add_ext(T0, base, idx, g->option, g->shift));
                base = T0;
            } else {
                in_granule = g->rn == 31 && (g->lo & 15) + g->bytes <= 16;
            }
            unsigned addr_reg = T0;
            bool last_ready =
                dbt_emit_address_imm_reg(x, base, g->lo, g->bytes, in_granule, &addr_reg);
            dbt_emit_tlb_check_reg(x, head_pc, addr_reg, g->bytes, g->write, in_granule, last_ready,
                                   R_UNGROUP);
            emit(x, enc_add_lsl(T2, T2, addr_reg, 0));
            emit_add_const(x, T2, T2, (int64_t)g->anchor - (int64_t)g->lo);
        }
        emit(x, enc_str_x(T2, CTX, offsetof(struct appine_cpu, dbt_groups) + 8 * (size_t)g->slot));
    }
    dbt_grp_reset(x);
    dbt_tmp_reset(x);
    dbt_fwd_reset(x);
}

static void emit_trace_set_lr(struct xlate *x, uint64_t ret_pc)
{
    emit_mov_const(x, 30, ret_pc);
    x->konst |= 1u << 30;
    x->kval[30] = ret_pc;
    dbt_affine_kill(x, 30);
    dbt_arena_kill_reg(x, 30);
}

/* Load a stolen source reg into T0 if needed, compare against `expected` into T1 (NZCV-free),
 * and return the host register holding the raw target value. */
static unsigned emit_trace_target_cmp(struct xlate *x, unsigned rn, uint64_t expected)
{
    unsigned reg = rn;
    if (is_stolen(reg)) {
        emit_load_guest_cached(x, T0, reg);
        reg = T0;
    }
    emit_mov_const(x, T1, expected);
    emit(x, enc_eor_lsr(T1, T1, reg, 0));
    return reg;
}

static inline void emit_trace_kick_check(struct xlate *x, uint64_t head_pc)
{
    emit(x, enc_ldr_x(T0, CTX, offsetof(struct appine_cpu, pending)));
    emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_KICK, head_pc);
    dbt_grp_reset(x);
    dbt_tmp_reset(x);
}

static bool trace_compile(struct appine_dbt_thread *t, struct appine_dbt *d,
                          struct trace_buf *tb, struct prep *p, bool worthwhile,
                          uint16_t *loop_off_out)
{
    *loop_off_out = 0;
    struct xlate *x = t->xlate;
    x->d = d;
    x->buf = t->scratch;
    x->wdelta = 0;
    x->st = &t->stats;
    x->probe = t->probe;
    x->defined = t->defined;
    x->n = 0;
    x->nstubs = 0;
    x->nfixups = 0;
    x->nrelocs = 0;
    x->nlinks = 0;
    x->pc = tb->head_pc;
    x->src = NULL;
    x->mmu = NULL;
    x->src1 = NULL;
    x->words = NULL;
    x->copied = 0;
    x->idx = 0;
    x->limit = tb->nsteps;
    x->last_mem_idx = tb->nsteps;
    x->last_const_gen = tb->nsteps;
    x->tried_src1 = true;
    x->trace = tb->steps;
    x->trace_len = tb->nsteps;
    x->hoist = NULL;
    x->shared = tb->shared;
    x->fp_entry = false;
    x->sp_aligned = false;
    dbt_arena_reset(x);
    x->nfaults = 0;
    x->nfast_fixups = 0;
    x->konst = 0;
    x->affine_valid = 0;
    x->active_groups = 0;
    memset(x->grouped_bits, 0, sizeof(x->grouped_bits));
    x->inline_start = 0;
    x->inline_len = 0;
    dbt_ro_reset(x, NULL, NULL);
    dbt_grp_reset(x);
    dbt_tmp_reset(x);
    dbt_fwd_reset(x);

    uint32_t da_extra_ok = 0;
    trace_plan_hoist(d, x, tb, &tb->hoist, d->direct_arena_base ? &da_extra_ok : NULL);
    if (!worthwhile && tb->hoist.ngroups == 0 && da_extra_ok == 0) {
        x->trace = NULL;
        return false;
    }

    /* Standard ENTRY_CHECK_WORDS kick check at code[0..1]. */
    emit_trace_kick_check(x, tb->head_pc);

    /* Lazy FP/SIMD activation if ANY instruction across the entire trace touches FP/SIMD. */
    bool uses_fp = false;
    for (unsigned i = 0; i < tb->nsteps; i++) {
        if (tb->steps[i].kind == TRACE_STEP_INSN && dbt_insn_uses_fp(tb->steps[i].insn)) {
            uses_fp = true;
            break;
        }
    }
    if (uses_fp) {
        emit(x, enc_ldr_w(T0, CTX, offsetof(struct appine_cpu, dbt_fp_loaded)));
        if (x->nstubs < MAX_STUBS)
            x->stubs[x->nstubs] = (struct stub){.reason = STUB_LOAD_FP, .resume = here(x) + 1};
        if (x->nfixups < MAX_FIXUPS)
            x->fixups[x->nfixups] = (struct fixup){here(x), FIX_IMM19, x->nstubs};
        x->nstubs++;
        x->nfixups++;
        emit(x, enc_cbz_x(T0));
        dbt_grp_reset(x);
        dbt_tmp_reset(x);
    }

    uint32_t *loop_entry = x->buf;
    uint16_t loop_off = 0;
    uint32_t da_loop_arena_ok = 0;
    bool da_loop_sp_aligned = false;
    bool need_preheader = tb->hoist.ngroups > 0 || da_extra_ok != 0 || (tb->is_loop && uses_fp);
    if (need_preheader) {
        if (tb->hoist.ngroups > 0 || da_extra_ok != 0) {
            if (d->direct_arena_base)
                emit_trace_hoist_preheader_direct_arena(x, &tb->hoist, da_extra_ok, tb->head_pc,
                                                        &da_loop_arena_ok, &da_loop_sp_aligned);
            else
                emit_trace_hoist_preheader(x, &tb->hoist, tb->head_pc);
        }
        if (x->n <= ENTRY_CHECK_WORDS || x->n >= MAX_BLOCK_WORDS) {
            x->trace = NULL;
            return false;
        }
        loop_entry = here(x);
        loop_off = (uint16_t)x->n;
        /* Internal back-edge kick check: skips pre-header and dbt_fp_loaded check while keeping
         * the loop kickable and retirement-visible (dbt_retire_flush patches code[loop_off]). */
        emit_trace_kick_check(x, tb->head_pc);
        if (d->direct_arena_base) {
            x->arena_ok_mask = da_loop_arena_ok;
            x->sp_aligned = da_loop_sp_aligned;
        }
        if (tb->hoist.ngroups > 0) {
            x->hoist = &tb->hoist;
            for (unsigned j = 0; j < tb->nsteps; j++) {
                if (tb->hoist.step_slot[j] >= 0)
                    x->grouped_bits[j >> 6] |= UINT64_C(1) << (j & 63);
            }
        }
    }

    bool emitted_closing_tail = false;
    for (unsigned i = 0; i < tb->nsteps; i++) {
        bool budget_full =
            x->n + (size_t)(x->nstubs + INSN_MAX_STUBS) * TRACE_MAX_STUB_WORDS + INSN_MAX_WORDS > MAX_BLOCK_WORDS ||
            x->nstubs + INSN_MAX_STUBS > MAX_STUBS ||
            x->nfixups + INSN_MAX_FIXUPS > MAX_FIXUPS ||
            x->nrelocs + x->nstubs + INSN_MAX_STUBS + 2 > MAX_RELOCS ||
            (d->direct_arena_base && x->nfaults + INSN_MAX_FAULTS > MAX_BLOCK_FAULTS);
        if (budget_full) {
            x->trace = NULL;
            x->hoist = NULL;
            return false;
        }
        const struct trace_step *s = &tb->steps[i];
        x->idx = i;
        switch (s->kind) {
        case TRACE_STEP_INSN:
            t->stats.insns++;
            if (!dbt_translate_insn(x, s->insn, s->pc)) {
                /* Unexpected terminator inside a recorded TRACE_STEP_INSN: bail safely. */
                x->trace = NULL;
                x->hoist = NULL;
                return false;
            }
            break;
        case TRACE_STEP_B:
        case TRACE_STEP_RET_LEAF:
            break;
        case TRACE_STEP_COND_NOT_TAKEN:
            emit_trace_cond(x, s->insn, false, tb->head_pc, s->off_pc);
            break;
        case TRACE_STEP_COND_TAKEN:
            if (tb->is_loop && i + 1 == tb->nsteps) {
                emit_trace_closing_cond(x, s->insn, loop_entry);
                emit_exit_stub(x, trace_chain_reason(tb->head_pc, s->off_pc), s->off_pc);
                emitted_closing_tail = true;
            } else {
                emit_trace_cond(x, s->insn, true, tb->head_pc, s->off_pc);
            }
            break;
        case TRACE_STEP_BL:
            emit_trace_set_lr(x, s->pc + 4);
            break;
        case TRACE_STEP_RET_GUARD:
            emit_mov_const(x, T1, s->off_pc);
            emit(x, enc_eor_lsr(T1, T1, 30, 0));
            emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, STUB_RET_MISS, 0);
            break;
        case TRACE_STEP_BR_GUARD: {
            unsigned reg = emit_trace_target_cmp(x, s->rn, s->off_pc);
            emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, STUB_BR_MISS, reg);
            break;
        }
        case TRACE_STEP_BLR_GUARD: {
            (void)emit_trace_target_cmp(x, s->rn, s->off_pc);
            /* On guard miss, exit before mutating X30 to the BLR instruction's own PC so normal
             * Tier 1 handles emit_call + indirect lookup (including BLR X30 and TBI0). */
            unsigned miss_reason = s->pc == tb->head_pc ? R_INTERP : trace_chain_reason(tb->head_pc, s->pc);
            emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, miss_reason, s->pc);
            emit_trace_set_lr(x, s->pc + 4);
            break;
        }
        }
    }

    if (!emitted_closing_tail) {
        if (x->n + (size_t)x->nstubs * TRACE_MAX_STUB_WORDS + MAX_STUB_WORDS > MAX_BLOCK_WORDS) {
            x->trace = NULL;
            x->hoist = NULL;
            return false;
        }
        if (tb->is_loop) {
            uint32_t *back = here(x);
            emit(x, enc_b(0));
            patch_local(x, back, loop_entry);
        } else {
            emit_exit_stub(x, trace_chain_reason(tb->head_pc, tb->tail_pc), tb->tail_pc);
        }
    }

    if (x->nstubs > MAX_STUBS || x->nfixups > MAX_FIXUPS ||
        x->n + (size_t)x->nstubs * TRACE_MAX_STUB_WORDS > MAX_BLOCK_WORDS) {
        x->trace = NULL;
        x->hoist = NULL;
        return false;
    }
    dbt_emit_stubs(x);
    x->trace = NULL;
    x->hoist = NULL;

    if (x->n > MAX_BLOCK_WORDS || x->nrelocs > MAX_RELOCS || x->nlinks > MAX_LINKS)
        return false;
    p->pc = tb->head_pc;
    p->tag = tb->tag;
    p->nguest = tb->total_words;
    p->host = x->buf;
    p->nhost = (uint32_t)x->n;
    p->ro_immutable = NULL;
    dbt_prep_ro_reset(p);
    memcpy(p->relocs, x->relocs, x->nrelocs * sizeof(x->relocs[0]));
    p->nrelocs = x->nrelocs;
    memcpy(p->links, x->links, x->nlinks * sizeof(x->links[0]));
    p->nlinks = x->nlinks;
    dbt_prep_copy_faults(p, x);
    *loop_off_out = loop_off;
    return true;
}

/* ---- Hot-header handler called from dbt_run ---- */

static void abort_prof_unlocked(struct appine_dbt_thread *t, uint32_t *tramp, unsigned slot,
                                uint64_t head_pc, unsigned tag, uint64_t generation,
                                uint32_t *orig_target, bool reject)
{
    struct appine_dbt *d = t->d;
    dbt_lock(d, &t->stats);
    if (d->generation == generation) {
        if (reject)
            trace_reject_add(d, tagged(head_pc, tag));
        uint32_t *cur = find_live_code_exact(d, head_pc, tag);
        disarm_tramp_locked(d, tramp, slot, cur ? cur : orig_target, true);
    }
    dbt_unlock(d);
}

/* Reject traces that would inline an already-compiled native strip-mined fast loop. */
static bool trace_has_inner_fast_loop_locked(const struct appine_dbt *d, const struct trace_buf *tb)
{
    for (unsigned i = 1; i < tb->nsteps; i++) {
        const struct block *b = find_live_block(d, tb->steps[i].pc, tb->tag);
        if (b && b->fast_loop)
            return true;
    }
    return false;
}

/* Validate segments, retire any prior block at head_pc, sync and publish the compiled trace.
 * Called with d->lock held; returns the target code pointer to redirect the profiling trampoline to. */
static uint32_t *trace_publish_locked(struct appine_dbt_thread *t, const struct appine_mmu *mmu,
                                      const struct trace_buf *tb, const struct prep *p,
                                      uint16_t loop_off, uint64_t inval_seq,
                                      const struct shared_ranges *snap_shared,
                                      uint32_t *orig_target)
{
    struct appine_dbt *d = t->d;
    struct block *existing = find_live_block(d, tb->head_pc, tb->tag);
    if (existing && existing->trace)
        return existing->code;
    if (trace_has_inner_fast_loop_locked(d, tb)) {
        trace_reject_add(d, tagged(tb->head_pc, tb->tag));
        return existing ? existing->code : orig_target;
    }

    bool valid = atomic_load_explicit(&d->inval_seq, memory_order_relaxed) == inval_seq &&
                 d->shared == snap_shared &&
                 (!tb->tag ? find_memop(d, tb->head_pc) == APPINE_MEMOP_NONE : true) &&
                 atomic_load_explicit(&d->trace_live, memory_order_relaxed) < TRACE_MAX &&
                 segs_match_mmu(mmu, tb->segs, tb->nsegs, tb->words);
    size_t trace_cold = (size_t)p->nlinks * COLD_STUB_WORDS;
    size_t nf_now = d->direct_arena_base
                        ? atomic_load_explicit(&d->arena_fault_count, memory_order_relaxed)
                        : 0;
    if (!valid || !dbt_cache_fits_need(d, d->used_words, p->nhost + 16, trace_cold) ||
        !dbt_make_table_room(d, tb->total_words) ||
        (d->direct_arena_base && nf_now + p->nfaults > ARENA_FAULT_MAX)) {
        existing = find_live_block(d, tb->head_pc, tb->tag);
        return existing ? existing->code : orig_target;
    }
    /* Re-lookup after dbt_make_table_room, which may compact d->blocks[]. */
    existing = find_live_block(d, tb->head_pc, tb->tag);
    if (!d->traces) {
        d->traces = dbt_zalloc(TRACE_MAX * sizeof(*d->traces));
        if (!d->traces)
            return existing ? existing->code : orig_target;
    }
    unsigned trace_idx = TRACE_MAX;
    for (unsigned i = 0; i < TRACE_MAX; i++) {
        if (!d->traces[i].block) {
            trace_idx = i;
            break;
        }
    }
    if (trace_idx == TRACE_MAX)
        return existing ? existing->code : orig_target;

    uint16_t plain_nguest = 0;
    uint64_t plain_hash = 0;
    if (existing) {
        if (!existing->trace && !existing->fast_loop) {
            plain_nguest = (uint16_t)existing->nguest;
            plain_hash = dbt_words_hash(d->words + existing->words, existing->nguest);
        }
        struct retire_batch rb = {.n = 0};
        if (!dbt_retire_add(d, &rb, existing, false))
            return existing->code;
        dbt_retire_flush(d, &rb);
    }

    if (!dbt_cache_fits_need(d, d->used_words, p->nhost, trace_cold)) {
        dbt_request_flush(d);
        return orig_target;
    }
    size_t cold_a_before = d->cold_a_words, cold_b_before = d->cold_b_words;
    uint32_t *code = d->cache + dbt_cache_alloc_words_need(d, p->nhost, trace_cold);
    memcpy(rw(d, code), p->host, (size_t)p->nhost * 4);
    for (unsigned i = 0; i < p->nrelocs; i++) {
        uint32_t *site = code + (p->relocs[i] >> 4);
        *rw(d, site) = enc_b((intptr_t)routine(d, p->relocs[i] & 15) - (intptr_t)site);
    }
    dbt_append_arena_faults_locked(d, code, p);
    d->cold_reserve = trace_cold;
    dbt_link_block(d, code, p->pc, p->tag, p->links, p->nlinks, NULL, 0, NULL, false, true, NULL);
    d->cold_reserve = 0;
    struct syncs sync = {.n = 0};
    dbt_sync_add(&sync, code, code + p->nhost);
    dbt_sync_cold_span(d, &sync, cold_a_before, cold_b_before);
    dbt_sync_all(d, &sync);

    dbt_perf_map(code, (size_t)p->nhost * 4, p->pc);
    struct block *b =
        dbt_table_insert(d, tb->head_pc, tb->tag, code, tb->words, tb->total_words, p->nhost);
    b->trace = 1;
    b->first = trace_idx;
    dbt_no_prof_bloom_add(d, tb->head_pc);

    struct trace_meta *m = &d->traces[trace_idx];
    m->block = b;
    m->head_pc = tb->head_pc;
    m->plain_hash = plain_hash;
    m->tag = (uint16_t)tb->tag;
    m->loop_off = loop_off;
    m->plain_nguest = plain_nguest;
    m->nsegs = (uint8_t)tb->nsegs;
    m->npages = (uint8_t)tb->npages;
    m->is_loop = tb->is_loop;
    memcpy(m->pages, tb->pages, tb->npages * sizeof(tb->pages[0]));
    memcpy(m->segs, tb->segs, tb->nsegs * sizeof(tb->segs[0]));
    unsigned live = atomic_load_explicit(&d->trace_live, memory_order_relaxed);
    atomic_store_explicit(&d->trace_live, live + 1, memory_order_relaxed);
    if (trace_idx + 1 > d->trace_high)
        d->trace_high = trace_idx + 1;
    t->stats.traces++;
    return code;
}

static inline bool tramp_site_in_arena(const struct appine_dbt *d, size_t start_w, size_t end_w,
                                       uintptr_t site_addr)
{
    if (end_w < start_w + TRACE_TRAMP_WORDS)
        return false;
    uintptr_t lo = (uintptr_t)(d->cache + start_w + TRACE_TRAMP_SITE_OFF);
    uintptr_t hi = (uintptr_t)(d->cache + end_w - (TRACE_TRAMP_WORDS - TRACE_TRAMP_SITE_OFF));
    return site_addr >= lo && site_addr <= hi;
}

enum appine_exit dbt_trace_handle_hot(struct appine_dbt_thread *t, struct appine_cpu *c,
                                      uint64_t reason)
{
    struct appine_dbt *d = t->d;
    uint64_t head_pc = c->pc, generation = 0, inval_seq = 0;
    const struct shared_ranges *snap_shared = NULL;
    uint32_t *orig_target = NULL;
    uintptr_t site_addr = (uintptr_t)c->dbt_site;
    unsigned tag = (reason & LINK_SHARED) ? 0 : t->tag;

    /* 1. Validate the self-contained trampoline and claim recording ownership under d->lock. */
    dbt_lock(d, &t->stats);
    if (dbt_flush_pending_relaxed(d) || d->poisoned || (head_pc & (3 | ~PC_MASK)) || head_pc == 0 ||
        (site_addr & 3) ||
        (!tramp_site_in_arena(d, ARENA_A_START_WORDS, dbt_cache_used_a(d), site_addr) &&
         !tramp_site_in_arena(d, ARENA_B_START_WORDS, d->used_words, site_addr))) {
        dbt_unlock(d);
        return APPINE_EXIT_NONE;
    }
    uint32_t *tramp = (uint32_t *)site_addr - TRACE_TRAMP_SITE_OFF;

    unsigned base = prof_set_base(head_pc, tag);
    unsigned unused_slot, done_slot;
    unsigned slot = prof_find_set_slot(d, base, head_pc, tag, &unused_slot, &done_slot);
    if (slot != TRACE_PROF_SLOTS &&
        (d->prof[slot].state == TRACE_PROF_RECORDING ||
         d->prof[slot].state == TRACE_PROF_STAGING)) {
        /* Another thread is already recording or staging this loop header. */
        dbt_unlock(d);
        return APPINE_EXIT_NONE;
    }

    struct block *live = find_live_block(d, head_pc, tag);
    if (!live) {
        dbt_unlock(d);
        return APPINE_EXIT_NONE;
    }
    orig_target = live->code;
    if (live->trace || live->fast_loop || c->nwatch != 0 || c->ivau_page != 0 ||
        atomic_load_explicit(&d->trace_live, memory_order_relaxed) >= TRACE_MAX ||
        (!tag && find_memop(d, head_pc) != APPINE_MEMOP_NONE) ||
        trace_is_rejected(d, tagged(head_pc, tag))) {
        disarm_tramp_locked(d, tramp, slot, orig_target, true);
        dbt_unlock(d);
        return APPINE_EXIT_NONE;
    }

    if (!d->prof) {
        d->prof = dbt_zalloc(TRACE_PROF_SLOTS * sizeof(*d->prof));
        if (d->prof)
            unused_slot = base;
    }
    if (d->prof) {
        if (slot == TRACE_PROF_SLOTS) {
            slot = prof_alloc_or_evict_slot(d, base, unused_slot, done_slot);
            if (slot == TRACE_PROF_SLOTS) {
                dbt_unlock(d);
                return APPINE_EXIT_NONE;
            }
            d->prof[slot] = (struct trace_prof){
                .head_pc = head_pc,
                .tramp = tramp,
                .orig_target = orig_target,
                .tag = (uint16_t)tag,
                .state = TRACE_PROF_RECORDING,
                .nsites = 0,
            };
        } else {
            d->prof[slot].state = TRACE_PROF_RECORDING;
        }
        prof_mark_used(d, slot);
    }
    generation = d->generation;
    inval_seq = atomic_load_explicit(&d->inval_seq, memory_order_acquire);
    snap_shared = __atomic_load_n(&d->shared, __ATOMIC_ACQUIRE);
    dbt_unlock(d);

    /* 2. Record hot path in Tier 0 and compile outside the lock. */
    if (!t->trace_buf) {
        t->trace_buf = dbt_zalloc(sizeof(*t->trace_buf));
        if (!t->trace_buf) {
            abort_prof_unlocked(t, tramp, slot, head_pc, tag, generation, orig_target, false);
            return APPINE_EXIT_NONE;
        }
    }
    struct trace_buf *tb = t->trace_buf;
    tb->head_pc = head_pc;
    tb->tag = tag;
    tb->shared = !tag;

    enum appine_exit rec_exit = APPINE_EXIT_NONE;
    bool recorded = trace_record(t, c, d, tb, &rec_exit);
    if (rec_exit == APPINE_EXIT_NONE && recorded && trace_needs_confirm(tb))
        recorded = trace_confirm_loop(t, c, tb, &rec_exit);
    if (rec_exit != APPINE_EXIT_NONE) {
        abort_prof_unlocked(t, tramp, slot, head_pc, tag, generation, orig_target, true);
        return rec_exit;
    }

    struct prep *p = &t->prep[0];
    bool worthwhile = trace_is_worthwhile(tb);
    uint16_t loop_off = 0;
    if (!recorded || !tb->is_loop || tb->nsteps < 2 || tb->nsegs == 0 ||
        !trace_compile(t, d, tb, p, worthwhile, &loop_off)) {
        abort_prof_unlocked(t, tramp, slot, head_pc, tag, generation, orig_target, true);
        return APPINE_EXIT_NONE;
    }

    /* 3. Validate and publish under d->lock, then redirect callers via CMODX B -> B. */
    dbt_lock(d, &t->stats);
    if (!dbt_flush_pending_relaxed(d) && !d->poisoned && d->generation == generation) {
        uint32_t *final_target =
            trace_publish_locked(t, c->mmu, tb, p, loop_off, inval_seq, snap_shared, orig_target);
        disarm_tramp_locked(d, tramp, slot, final_target, true);
        if (final_target && final_target != orig_target) {
            struct dbt_slot *js = &dbt_cpu_jc_ext(c)->slots[jc_index(head_pc)];
            if (js->pc == head_pc)
                js->code = final_target;
        }
    }
    dbt_unlock(d);
    return APPINE_EXIT_NONE;
}

#endif /* DBT_SUPPORTED */
