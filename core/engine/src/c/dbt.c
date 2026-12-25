/*
 * Tier 1: a same-ISA pass-through DBT (the engine/dbt map: `.agents/maps/engine/dbt.md`).
 *
 * Register convention while translated code runs (this is the default set; Go programs use
 * another set, see struct regs):
 *   - guest X0–X15, X19–X25, X29 and X30 live in the same-numbered host registers, and guest SP
 *     lives in host X26;
 *   - host X28 points to struct appine_cpu; host X16, X17 and X27 are temporaries;
 *   - host X18 is the platform register (on Android, the shadow call stack pointer bionic sets up
 *     for each thread), and translated code does not touch it: the host's signal handlers may use
 *     it at any time;
 *   - guest X16, X17, X18, X26, X27 and X28 are kept in the cpu struct ("stolen registers"), and
 *     instructions that reference them are rewritten before they run. SP appears in 17% of
 *     instructions (function prologues and epilogues), and X26 is the least used callee-saved
 *     register in compiler-generated code (less than a tenth of SP in gcc's cc1), so host X26 is
 *     given to SP. The host registers are a convention only among pieces of translated code and
 *     have nothing to do with the host calling convention: translated code calls no host
 *     functions, and the enter routine saves all callee-saved registers;
 *   - guest NZCV is host NZCV, so inserted code never changes the condition flags;
 *   - guest V0–V31, FPCR and FPSR are the host's V0–V31, FPCR and FPSR, and SIMD&FP
 *     data-processing instructions run verbatim.
 *
 * Memory-access instructions are rewritten into the inline TLB fast path; a TLB miss or a
 * cross-page access enters the refill routine, and a failed refill (unmapped, no permission and so
 * on) or a misaligned SP exits to the dispatcher, where Tier 0 executes this one instruction (at
 * that point the instruction has had no side effect at all). Direct branches jump directly through
 * block links; indirect branches first look up the jump cache. Function calls push the shadow
 * return stack, and RET looks at the top of the stack first (emit_call). Instructions Tier 0 does
 * not recognize are likewise handed to Tier 0, which keeps the two tiers' whitelists exactly the
 * same (the engine and engine/dbt maps).
 *
 * Translations never invalidate themselves; see appine_dbt_invalidate(). The code cache is
 * double-mapped W^X.
 */
#define _GNU_SOURCE /* needed for madvise, mremap and their flags under -std=c17 */
#include "dbt_internal.h"

#ifdef DBT_SUPPORTED

#define STOLEN_MASK(ctx, t0, t1, t2, sp) \
    ((UINT32_C(1) << 18) | (UINT32_C(1) << (ctx)) | (UINT32_C(1) << (t0)) | \
     (UINT32_C(1) << (t1)) | (UINT32_C(1) << (t2)) | (UINT32_C(1) << (sp)))
_Static_assert(((STOLEN_MASK(28, 16, 17, 27, 26) | STOLEN_MASK(25, 21, 22, 23, 24)) &
                (UINT32_C(1) << 31)) == 0,
               "bit 31 (XZR/SP) must never appear in stolen_mask");

const struct regs dbt_reg_sets[] = {
    [APPINE_DBT_REGS_DEFAULT] =
        {.ctx = 28,
         .t0 = 16,
         .t1 = 17,
         .t2 = 27,
         .sp = 26,
         .stolen_mask = STOLEN_MASK(28, 16, 17, 27, 26)},
    [APPINE_DBT_REGS_GO] =
        {.ctx = 25,
         .t0 = 21,
         .t1 = 22,
         .t2 = 23,
         .sp = 24,
         .stolen_mask = STOLEN_MASK(25, 21, 22, 23, 24)},
};



/*
 * Refill stub: moves the guest address into T0 when the inline check used a non-stolen base
 * directly, sets T1 to the info word and enters the refill routine; the info word is followed by
 * this instruction's guest pc. On success the routine sets T2 = addend and jumps back to the
 * access itself; on failure it exits with the pc and the reason in the info word, and Tier 0
 * executes this instruction.
 *
 *     [mov T0, base_reg]   adr T1, 8   b <refill routine>   .word info   .quad pc
 */
static void emit_refill_stub(struct xlate *x, const struct stub *s)
{
    if (s->bytes > 1u << REFILL_REASON_SHIFT || s->fail >> (REFILL_RESUME_SHIFT - REFILL_REASON_SHIFT))
        appine_guard_fail(); /* the info word cannot hold it: an engine bug */
    if (s->base_reg != T0)
        emit(x, enc_mov(T0, s->base_reg));
    emit(x, enc_adr(T1, 8));
    emit_to_routine(x, s->write ? TO_REFILL_WRITE : TO_REFILL_READ);
    intptr_t resume = s->resume - here(x);
    emit(x, (uint32_t)resume << REFILL_RESUME_SHIFT | s->fail << REFILL_REASON_SHIFT | (s->bytes - 1));
    emit(x, (uint32_t)s->pc);
    emit(x, (uint32_t)(s->pc >> 32));
}

/* Emit deduplicated immutable .rodata literal pool (largest widths first so 8B/4B literals can
 * share prefixes with 16B entries) and patch each LDR (literal) imm19. */
static void emit_ro_literal_pool(struct xlate *x)
{
    uint32_t *lit_addr[MAX_RO_LITS] = {0};
    static const uint8_t widths[3] = {4, 2, 1};
    for (unsigned w = 0; w < 3; w++) {
        uint8_t nw = widths[w];
        for (unsigned i = 0; i < x->nro_lits; i++) {
            struct ro_lit *lit = &x->ro_lits[i];
            if (lit->nwords != nw)
                continue;
            uint32_t *addr = NULL;
            for (unsigned j = 0; j < x->nro_lits; j++) {
                if (lit_addr[j] && x->ro_lits[j].nwords >= nw &&
                    memcmp(x->ro_lits[j].words, lit->words, (size_t)nw * 4) == 0) {
                    addr = lit_addr[j];
                    break;
                }
            }
            if (!addr) {
                addr = here(x);
                for (unsigned k = 0; k < nw; k++)
                    emit(x, lit->words[k]);
            }
            lit_addr[i] = addr;
            intptr_t off = (intptr_t)addr - (intptr_t)lit->site;
            *lit->site |= ((uint32_t)(off >> 2) & 0x7ffffu) << 5;
        }
    }
    x->nro_lits = 0;
    x->ro_lit_words = 0;
}

void dbt_emit_stubs(struct xlate *x)
{
    for (unsigned i = 0; i < x->nstubs; i++) {
        x->stubs[i].sites = 0;
        x->stubs[i].branch = NULL;
    }
    for (unsigned k = 0; k < x->nfixups; k++) {
        struct stub *s = &x->stubs[x->fixups[k].stub];
        if (x->fixups[k].kind != FIX_IMM26)
            s->branch = x->fixups[k].site;
        s->sites++;
    }
    for (unsigned i = 0; i < x->nstubs; i++) {
        struct stub *s = &x->stubs[i];
        s->addr = here(x);
        if (s->reason == STUB_REFILL) {
            emit_refill_stub(x, s);
            continue;
        }
        if (s->reason == STUB_LOAD_FP) {
            emit(x, enc_adr(T0, (intptr_t)s->resume - (intptr_t)here(x)));
            emit_to_routine(x, TO_LOAD_FP);
            continue;
        }
        if (s->reason == STUB_RET_MISS) {
            emit_to_routine(x, TO_RET_MISS);
            continue;
        }
        if (s->reason == STUB_BR_MISS) {
            unsigned reg = (unsigned)s->pc;
            emit_jc_probe(x, reg);
            uint32_t *miss = here(x);
            emit(x, enc_cbnz_x(T2));
            emit(x, enc_br(T1));
            patch_local(x, miss, here(x));
            if (reg != T0)
                emit(x, enc_mov(T0, reg));
            emit_to_routine(x, TO_LOOKUP);
            continue;
        }
        bool link = s->reason == R_CHAIN || s->reason == R_CHAIN_FWD;
        emit_link_stub(x, s->reason, s->pc, link && s->sites == 1 ? s->branch : NULL);
    }
    for (unsigned i = 0; i < x->nfixups; i++) {
        struct fixup *f = &x->fixups[i];
        intptr_t off = (intptr_t)x->stubs[f->stub].addr - (intptr_t)f->site;
        if (f->kind == FIX_IMM26)
            *f->site |= (uint32_t)(off >> 2) & 0x3ffffff;
        else if (f->kind == FIX_IMM19)
            *f->site |= ((uint32_t)(off >> 2) & 0x7ffff) << 5;
        else
            *f->site |= ((uint32_t)(off >> 2) & 0x3fff) << 5;
    }
    if (x->nro_lits)
        emit_ro_literal_pool(x);
    dbt_tmp_reset(x);
}

/* Return values of install_batch: the code cache or the translation table is full and a full flush
 * (flush_world) is needed first; the guest code was rewritten after translation and must be
 * retranslated */
#define NEED_FLUSH ((uint32_t *)(uintptr_t)1)
#define STALE ((uint32_t *)(uintptr_t)2)

enum fwd_kind { FWD_NONE = 0, FWD_COND = 1, FWD_UNCOND_B = 2, FWD_DEAD_TERM = 3 };

struct fwd_cand {
    uint16_t src;
    uint16_t dst;
    uint8_t kind;
};

/* Prune candidate forward branches / dead-fallthrough terminators to a consistent fixed point
 * within *block_len and populate x's forward-folding metadata and dominance bounds. */
static void resolve_fwd_branches(struct xlate *x, const struct fwd_cand *cands, unsigned nfwd,
                                 unsigned *block_len, bool *terminated)
{
    unsigned len = *block_len;
    bool any_active = false;
    for (unsigned k = 0; k < nfwd && cands[k].src < len; k++) {
        if (cands[k].kind != FWD_COND || cands[k].dst < len) {
            any_active = true;
            break;
        }
    }
    if (!any_active)
        return;

    uint8_t keep[MAX_BLOCK_INSNS];
    unsigned nkept = 0;
    bool changed;
    do {
        changed = false;
        memset(keep, FWD_NONE, nfwd * sizeof(keep[0]));
        uint64_t join_mask[BLOCK_BIT_WORDS];
        block_bits_clear(join_mask, len);
        unsigned njoins = 0;
        nkept = 0;
        for (unsigned k = 0; k < nfwd; k++) {
            unsigned s = cands[k].src, t = cands[k].dst;
            if (s >= len)
                break;
            uint8_t kind = cands[k].kind;
            bool next_live = s + 1 < len && block_bit_test(join_mask, s + 1);
            if (kind == FWD_DEAD_TERM) {
                if (next_live) {
                    keep[k] = FWD_DEAD_TERM;
                    continue;
                }
                *terminated = true;
                if (s + 1 < len) {
                    len = s + 1;
                    changed = true;
                }
                break;
            }
            bool need_join = t < len && !block_bit_test(join_mask, t);
            bool fits = t < len && nkept < MAX_FWD_BRANCHES &&
                        (!need_join || njoins < MAX_FWD_JOINS);
            if (kind == FWD_UNCOND_B) {
                if (!next_live) {
                    *terminated = true;
                    if (s + 1 < len) {
                        len = s + 1;
                        changed = true;
                    }
                    break;
                }
                if (!fits) {
                    /* Target is outside len (or cap hit), but s + 1 is live: treat B as a
                     * dead-fallthrough terminator and continue into s + 1. */
                    keep[k] = FWD_DEAD_TERM;
                    continue;
                }
            } else if (!fits) {
                continue;
            }
            keep[k] = kind;
            nkept++;
            if (need_join) {
                block_bit_set(join_mask, t);
                njoins++;
            }
        }
    } while (changed);
    *block_len = len;
    if (!nkept)
        return;

    memset(x->fwd_target, 0, len * sizeof(x->fwd_target[0]));
    block_bits_clear(x->is_join, len);
    block_bits_clear(x->is_dead_term, len);
    memset(x->join_slot, -1, len);
    for (unsigned l = 0; l < len; l++)
        x->dom_end[l] = (uint16_t)len;
    unsigned njoins = 0;
    for (unsigned k = 0; k < nfwd; k++) {
        if (!keep[k])
            continue;
        unsigned s = cands[k].src;
        if (keep[k] == FWD_DEAD_TERM) {
            block_bit_set(x->is_dead_term, s);
            continue;
        }
        unsigned t = cands[k].dst;
        if (x->join_slot[t] < 0)
            x->join_slot[t] = (int8_t)njoins++;
        x->fwd_target[s] = (uint16_t)t;
        block_bit_set(x->is_join, t);
        for (unsigned l = s + 1; l < t; l++) {
            if (t < x->dom_end[l])
                x->dom_end[l] = (uint16_t)t;
        }
    }
    x->has_fwd = njoins > 0;
}

/* Conservative check for whether a guest instruction inside an inlined leaf callee may modify X30.
 * Returning true emits a 3-instruction guard against inline_ret_pc at RET X30 (falling back to
 * d->ret_miss on mismatch), so false positives cost 3 instructions while false negatives are
 * impossible. */
static bool callee_writes_x30(uint32_t insn, uint64_t pc)
{
    unsigned top = FIELD(insn, 28, 25);
    switch (top) {
    case 0x8:
    case 0x9:
    case 0x5:
    case 0xd:
        return (insn & 31u) == 30u;
    case 0x7:
    case 0xf: {
        struct native_desc nd;
        if (!appine_simd_dp_decode(insn, &nd))
            return true;
        for (unsigned i = 0; i < nd.n; i++) {
            if (nd.gpr[i].store && ((insn >> nd.gpr[i].pos) & 31u) == 30u)
                return true;
        }
        return false;
    }
    case 0x4:
    case 0x6:
    case 0xc:
    case 0xe: {
        if (dbt_is_atomic(insn))
            return (insn & 31u) == 30u || FIELD(insn, 20, 16) == 30u;
        struct memop m;
        if (!dbt_decode_any_memop(insn, pc, &m))
            return true;
        if (m.prefetch)
            return false;
        if (m.load && !m.simd && (m.rt == 30u || (m.pair && m.rt2 == 30u)))
            return true;
        if ((m.mode == M_PRE || m.mode == M_POST) && m.rn == 30u)
            return true;
        return false;
    }
    case 0xa:
    case 0xb:
        if ((insn & 0xff000010u) == 0x54000000u || /* B.cond */
            (insn & 0x7e000000u) == 0x34000000u || /* CBZ / CBNZ */
            (insn & 0x7e000000u) == 0x36000000u || /* TBZ / TBNZ */
            (insn & 0xfffff01fu) == 0xd503201fu || /* HINT (NOP/YIELD) */
            (insn & 0xfffff01fu) == 0xd503301fu)   /* DMB/DSB/ISB/CLREX */
            return false;
        if ((insn & 0xffe00000u) == 0xd5200000u) /* MRS */
            return (insn & 31u) == 30u;
        return true;
    default:
        return true;
    }
}

/* Exact check whether any nogroup[] entry overlaps [start, start + bytes). Uses the lock-free
 * Bloom filter for O(1) rejection on the common miss path and scans nogroup[] only on Bloom hit,
 * avoiding false positives that would suppress hot leaf inlining. */
static bool callee_has_nogroup(const struct appine_dbt *d, uint64_t start, uint64_t bytes)
{
    uint64_t end = start + bytes;
    if (!dbt_nogroup_bloom_hit(d, start) &&
        ((start >> APPINE_PAGE_SHIFT) == ((end - 1) >> APPINE_PAGE_SHIFT) ||
         !dbt_nogroup_bloom_hit(d, end - 1)))
        return false;
    unsigned n = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
    for (unsigned i = 0; i < n; i++) {
        uint64_t q = atomic_load_explicit(&d->nogroup[i], memory_order_relaxed);
        if (q + NOGROUP_SPAN > start && q < end)
            return true;
    }
    return false;
}

/* Decode a conditional branch's signed instruction-word displacement (B.cond, CBZ/CBNZ, TBZ/TBNZ). */
static bool decode_cond_branch_disp(uint32_t insn, int64_t *disp)
{
    if ((insn & 0xff000010u) == 0x54000000u || /* B.cond */
        (insn & 0x7e000000u) == 0x34000000u) { /* CBZ / CBNZ */
        *disp = sext(FIELD(insn, 23, 5), 19);
        return true;
    }
    if ((insn & 0x7e000000u) == 0x36000000u) { /* TBZ / TBNZ */
        *disp = sext(FIELD(insn, 18, 5), 14);
        return true;
    }
    return false;
}

/* Leaf-inlining bloat budget: inline either tiny leaves or SIMD/FP compute kernels. */
#define LEAF_INLINE_TINY_INSNS 8
#define LEAF_INLINE_TINY_MEMOPS 1
#define LEAF_INLINE_DA_TINY_INSNS 16
#define LEAF_INLINE_DA_TINY_MEMOPS 4
#define LEAF_INLINE_MIN_FP_INSNS 16

/* Probe per-thread direct-mapped reject cache for immutable non-leaf/over-budget callees. Valid
 * only while space, inval_seq (even), and generation match; lazily cleared via 16-bit epoch bump.
 * Returns true on cached reject; otherwise sets *out_tag (non-zero iff caching is enabled). */
static inline bool leaf_reject_probe(struct appine_dbt_thread *t, const struct appine_dbt *d,
                                     uint64_t inval_seq, uint64_t target, unsigned *out_slot,
                                     uint64_t *out_tag)
{
    if (!t || !t->leaf_reject || (inval_seq & 1) || (target & ~PC_MASK) != 0) {
        *out_tag = 0;
        return false;
    }
    if (UNLIKELY(t->leaf_reject_d != d || t->leaf_reject_seq != inval_seq ||
                 t->leaf_reject_dbt_gen != t->generation)) {
        if (++t->leaf_reject_gen == 0) {
            memset(t->leaf_reject, 0, LEAF_REJECT_SLOTS * sizeof(*t->leaf_reject));
            t->leaf_reject_gen = 1;
        }
        t->leaf_reject_d = d;
        t->leaf_reject_seq = inval_seq;
        t->leaf_reject_dbt_gen = t->generation;
    }
    unsigned slot = (unsigned)(((target >> 2) * GOLDEN) >> (64 - LEAF_REJECT_BITS));
    uint64_t tag = ((uint64_t)t->leaf_reject_gen << 48) | target;
    *out_slot = slot;
    *out_tag = tag;
    return t->leaf_reject[slot] == tag;
}

/* Try to inline a same-file immutable single-block leaf callee targeted by trailing BL `bl_insn`.
 * The callee must lie inside `x->text_source` (verified in `x->ro_immutable` so mprotect/munmap
 * retires the caller via `retire_dropped_ro_locked` and `.dbt` disk images validate via
 * `HEADER_FLAG_RO_SELF`), contain no internal calls/loops/traps/unconditional B, terminate at
 * RET X30 within LEAF_INLINE_MAX_CALLEE instructions, and fit the code-cache bloat budget. */
static bool try_inline_leaf_bl(struct appine_dbt_thread *t, struct xlate *x, uint64_t inval_seq,
                               const struct exec_span_view *view, unsigned caller_len,
                               uint32_t bl_insn, struct fwd_cand *cands, unsigned *nfwd,
                               unsigned *block_len, unsigned *fp_idx, unsigned *last_mem)
{
    if (x->trace || !x->text_source || !x->ro_immutable || caller_len == 0 ||
        caller_len > LEAF_INLINE_MAX_CALLER)
        return false;
    const struct appine_dbt_source *ts = x->text_source;
    uint64_t bl_pc = x->pc + 4ull * (caller_len - 1);
    uint64_t target = bl_pc + (uint64_t)(sext(FIELD(bl_insn, 25, 0), 26) * 4);
    if ((target & 3) || target == x->pc || target < ts->start || target >= ts->start + ts->len)
        return false;
    if (find_memop(x->d, target) != APPINE_MEMOP_NONE)
        return false;

    unsigned reject_slot = 0;
    uint64_t reject_tag = 0;
    if (leaf_reject_probe(t, x->d, inval_seq, target, &reject_slot, &reject_tag))
        return false;

    uint64_t ts_end = ts->start + ts->len;
    unsigned max_callee = LEAF_INLINE_MAX_CALLEE;
    uint64_t avail_insns = (ts_end - target) / 4;
    if (avail_insns < max_callee)
        max_callee = (unsigned)avail_insns;
    if (max_callee == 0)
        return false;

    struct exec_span_view local_view = view ? *view : EXEC_SPAN_VIEW_INIT;
    const uint8_t *cur = NULL;
    size_t cur_avail = 0;
    unsigned callee_len = 0;
    unsigned mem_cnt = 0, fp_cnt = 0, callee_last_mem = 0;
    unsigned callee_fp = max_callee;
    for (unsigned k = 0; k < max_callee; k++) {
        if (UNLIKELY(cur_avail < 4)) {
            cur = dbt_exec_span_at(x->mmu, target + 4ull * k, &local_view, &cur_avail);
            if (!cur || cur_avail < 4)
                return false; /* unmapped/non-exec page may fault in later: do not cache reject */
        }
        uint32_t insn;
        memcpy(&insn, cur, 4);
        cur += 4;
        cur_avail -= 4;
        x->inline_words[k] = insn;
        if (UNLIKELY(dbt_insn_is_branch_or_sys(insn))) {
            if (insn == 0xd65f03c0u) { /* RET X30 */
                callee_len = k + 1;
                break;
            }
            if (dbt_insn_is_terminator(insn) || (insn & 0xff000000u) == 0xd4000000u ||
                (insn & 0xffd00000u) == 0xd5100000u || (insn & 0xfff80000u) == 0xd5080000u)
                goto reject;
            /* Reject backward/self conditional branches (internal loops); forward branches stay in
             * cands[] or become normal side exits. */
            int64_t disp = 0;
            if (decode_cond_branch_disp(insn, &disp) && disp <= 0)
                goto reject;
        } else {
            if (dbt_insn_is_load_store(insn)) {
                mem_cnt++;
                callee_last_mem = k;
            }
            if (dbt_insn_is_simd_fp(insn)) {
                fp_cnt++;
                if (callee_fp == max_callee)
                    callee_fp = k;
            }
        }
    }
    unsigned max_tiny_insns =
        x->d->direct_arena_base ? LEAF_INLINE_DA_TINY_INSNS : LEAF_INLINE_TINY_INSNS;
    unsigned max_tiny_memops =
        x->d->direct_arena_base ? LEAF_INLINE_DA_TINY_MEMOPS : LEAF_INLINE_TINY_MEMOPS;
    if (!callee_len ||
        !((callee_len <= max_tiny_insns && mem_cnt <= max_tiny_memops) ||
          fp_cnt >= LEAF_INLINE_MIN_FP_INSNS))
        goto reject;
    uint64_t callee_bytes = 4ull * callee_len;
    if (callee_has_nogroup(x->d, target, callee_bytes))
        return false;

    unsigned ro_idx = 0;
    const struct appine_dbt_source *ro_src =
        immutable_source_find_range_mode(x->ro_immutable, target, callee_bytes, false, &ro_idx);
    if (!ro_src || !immutable_source_covers_same_file(ro_src, ts->start, ts->len, ts->id))
        return false;

    /* Defer callee_writes_x30() until after leaf, bloat, nogroup, and ro_src checks pass. */
    bool writes_x30 = false;
    for (unsigned k = 0; k + 1 < callee_len; k++) {
        if (callee_writes_x30(x->inline_words[k], target + 4ull * k)) {
            writes_x30 = true;
            break;
        }
    }

    x->inline_start = caller_len;
    x->inline_len = callee_len;
    x->inline_pc = target;
    x->inline_ret_pc = bl_pc + 4;
    x->inline_writes_x30 = writes_x30;
    x->limit = caller_len + callee_len;
    *block_len = caller_len + callee_len;
    if (mem_cnt > 0)
        *last_mem = caller_len + callee_last_mem;
    if (callee_fp < callee_len && *fp_idx >= caller_len)
        *fp_idx = caller_len + callee_fp;

    x->ro_folded = true;
    x->ro_used_mask[ro_idx >> 6] |= UINT64_C(1) << (ro_idx & 63);
    dbt_ro_record_same_file_flag(x, ro_src, target, (unsigned)callee_bytes);

    for (unsigned k = 0; k + 1 < callee_len; k++) {
        uint32_t insn = x->inline_words[k];
        int64_t disp = 0;
        if (UNLIKELY(dbt_insn_is_branch_or_sys(insn)) &&
            decode_cond_branch_disp(insn, &disp) && disp > 0 &&
            k + (unsigned)disp < callee_len && *nfwd < MAX_BLOCK_INSNS)
            cands[(*nfwd)++] = (struct fwd_cand){(uint16_t)(caller_len + k),
                                                 (uint16_t)(caller_len + k + (unsigned)disp),
                                                 FWD_COND};
    }
    return true;

reject:
    if (reject_tag)
        t->leaf_reject[reject_slot] = reject_tag;
    return false;
}

/* Single-pass scan over up to MAX_BLOCK_INSNS instructions (crossing at most one 4 KiB page
 * boundary via dbt_extend_page1): detects FP/SIMD use (for the lazy dbt_fp_loaded check),
 * self-loop back-edges (so non-loop blocks skip dbt_try_fast_loop()), and strictly-forward
 * conditional / if-else B branches plus dead-fallthrough terminators that can be folded.
 * Returns the resolved block length (in guest instructions). */
static unsigned scan_block(struct appine_dbt_thread *t, struct xlate *x, uint64_t inval_seq,
                           const struct exec_span_view *view, bool force_fp, bool *uses_fp,
                           bool *has_self_back)
{
    unsigned fp_idx = force_fp ? 0 : MAX_BLOCK_INSNS;
    unsigned last_mem = 0;
    unsigned last_const_gen = 0;
    bool back = false;
    bool terminated = false;
    struct fwd_cand cands[MAX_BLOCK_INSNS];
    uint64_t targeted[BLOCK_BIT_WORDS];
    bool targeted_init = false;
    unsigned nfwd = 0;
    unsigned block_len = x->limit;

    for (unsigned i = 0;; i++) {
        if (UNLIKELY(i == x->limit)) {
            if (i < MAX_BLOCK_INSNS && dbt_extend_page1(x)) {
                block_len = x->limit;
            } else {
                block_len = i;
                break;
            }
        }
        uint32_t insn = fetch_guest(x, i);
        if (LIKELY(!dbt_insn_is_branch_or_sys(insn))) {
            if (fp_idx == MAX_BLOCK_INSNS && dbt_insn_is_simd_fp(insn))
                fp_idx = i;
            if (dbt_insn_is_load_store(insn)) {
                last_mem = i;
                if (UNLIKELY((insn & 0x3b000000u) == 0x18000000u)) /* LDR literal */
                    last_const_gen = i;
            } else if (UNLIKELY((insn & 0x1f000000u) == 0x10000000u)) { /* ADR / ADRP */
                last_const_gen = i;
            }
            continue;
        }
        if (is_uncond_b(insn)) {
            int64_t disp = sext(FIELD(insn, 25, 0), 26);
            if (i > 0 && disp == -(int64_t)i)
                back = true;
            if (targeted_init && i + 1 < MAX_BLOCK_INSNS && block_bit_test(targeted, i + 1)) {
                if (disp > 0 && disp < (int64_t)(MAX_BLOCK_INSNS - i)) {
                    unsigned dst = i + (unsigned)disp;
                    cands[nfwd++] = (struct fwd_cand){(uint16_t)i, (uint16_t)dst, FWD_UNCOND_B};
                    block_bit_set(targeted, dst);
                } else {
                    cands[nfwd++] = (struct fwd_cand){(uint16_t)i, 0, FWD_DEAD_TERM};
                }
                continue;
            }
            terminated = true;
            block_len = i + 1;
            break;
        }
        uint32_t rb = insn & 0xfffffc1fu;
        if (rb == 0xd65f0000u || rb == 0xd61f0000u) { /* RET / BR */
            if (targeted_init && i + 1 < MAX_BLOCK_INSNS && block_bit_test(targeted, i + 1)) {
                cands[nfwd++] = (struct fwd_cand){(uint16_t)i, 0, FWD_DEAD_TERM};
                continue;
            }
            terminated = true;
            block_len = i + 1;
            break;
        }
        if (dbt_insn_is_terminator(insn)) {
            terminated = true;
            block_len = i + 1;
            break;
        }
        int64_t disp = 0;
        if (decode_cond_branch_disp(insn, &disp)) {
            if (i > 0 && !back && disp == -(int64_t)i)
                back = true;
            else if (disp > 0 && disp < (int64_t)(MAX_BLOCK_INSNS - i)) {
                unsigned dst = i + (unsigned)disp;
                cands[nfwd++] = (struct fwd_cand){(uint16_t)i, (uint16_t)dst, FWD_COND};
                if (!targeted_init) {
                    memset(targeted, 0, sizeof(targeted));
                    targeted_init = true;
                }
                block_bit_set(targeted, dst);
            }
        } else if (fp_idx == MAX_BLOCK_INSNS && dbt_insn_is_fpsr_sys(insn)) {
            fp_idx = i;
        }
    }

    if (nfwd)
        resolve_fwd_branches(x, cands, nfwd, &block_len, &terminated);
    if (terminated && !back && block_len >= 1) {
        uint32_t last_insn = fetch_guest(x, block_len - 1);
        if ((last_insn & 0xfc000000u) == 0x94000000u) { /* BL */
            /* Filter out caller candidates targeting >= caller_len before appending callee words,
             * so caller branches jumping past the BL cannot falsely fold into the callee. */
            unsigned caller_len = block_len;
            unsigned kept = 0;
            for (unsigned k = 0; k < nfwd; k++) {
                if (cands[k].src >= caller_len)
                    break;
                if (cands[k].kind != FWD_DEAD_TERM && cands[k].dst >= caller_len)
                    continue;
                cands[kept++] = cands[k];
            }
            nfwd = kept;
            if (try_inline_leaf_bl(t, x, inval_seq, view, caller_len, last_insn, cands, &nfwd,
                                   &block_len, &fp_idx, &last_mem)) {
                last_const_gen = block_len;
                if (nfwd > 0)
                    resolve_fwd_branches(x, cands, nfwd, &block_len, &terminated);
            }
        }
    }
    if (last_mem >= block_len && block_len > 0)
        last_mem = block_len - 1;
    x->last_mem_idx = last_mem;
    x->last_const_gen = last_const_gen;
    *uses_fp = fp_idx < block_len;
    *has_self_back = back || (!terminated && x->limit < MAX_BLOCK_INSNS);
    return block_len;
}

/* Patch folded forward branches landing at idx and meet translator state at the join point. */
static void resolve_fwd_join(struct xlate *x, unsigned idx, bool prev_dead)
{
    for (unsigned i = 0; i < x->fwd_count; i++) {
        struct fwd_fixup *f = &x->fwd_fixups[i];
        if (!f->resolved && f->target_idx == idx) {
            patch_local(x, f->site, here(x));
            f->resolved = true;
            x->fwd_pending--;
        }
    }
    int js = x->join_slot[idx];
    bool has_edge = js >= 0 && block_bit_test(x->join_seen, (unsigned)js);
    bool br_aligned = has_edge && block_bit_test(x->join_sp_aligned, (unsigned)js);
    x->sp_aligned = prev_dead ? br_aligned : (x->sp_aligned && br_aligned);
    uint32_t br_arena_ok = has_edge ? x->join_arena_ok[js] : 0;
    x->arena_ok_mask = prev_dead ? br_arena_ok : (x->arena_ok_mask & br_arena_ok);
    int8_t br_t2_reg = has_edge ? x->join_t2_reg[js] : ARENA_T2_NONE;
    int32_t br_t2_off = br_t2_reg != ARENA_T2_NONE ? x->join_t2_off[js] : 0;
    uint64_t br_t2_const = br_t2_reg == ARENA_T2_CONST ? x->join_t2_const[js] : 0;
    if (prev_dead) {
        x->t2_base_reg = br_t2_reg;
        x->t2_base_off = br_t2_off;
        x->t2_const_gva = br_t2_const;
    } else if (x->t2_base_reg != ARENA_T2_NONE &&
               !dbt_arena_t2_equal(x->t2_base_reg, x->t2_base_off, x->t2_const_gva, br_t2_reg,
                                   br_t2_off, br_t2_const)) {
        dbt_arena_t2_kill(x);
    }
    uint8_t live_groups = x->active_groups | (x->hoist ? x->hoist->slot_mask : 0);
    for (unsigned k = 0; k < 3; k++) {
        int8_t edge_grp = has_edge ? x->join_grp_reg[js][k] : -1;
        if (prev_dead)
            x->grp_reg[k] = edge_grp;
        else if (x->grp_reg[k] != edge_grp)
            x->grp_reg[k] = -1;
        if (x->grp_reg[k] >= 0 && !((live_groups >> x->grp_reg[k]) & 1))
            x->grp_reg[k] = -1;
    }
    if (!has_edge) {
        x->konst = 0;
        x->affine_valid = 0;
    } else if (prev_dead) {
        dbt_ka_copy(&x->konst, x->kval, &x->affine_valid, x->affine_base, x->affine_off,
                    x->join_konst[js], x->join_kval[js], x->join_affine[js],
                    x->join_affine_base[js], x->join_affine_off[js]);
    } else {
        dbt_ka_meet(&x->konst, x->kval, &x->affine_valid, x->affine_base, x->affine_off,
                    x->join_konst[js], x->join_kval[js], x->join_affine[js],
                    x->join_affine_base[js], x->join_affine_off[js]);
    }
    x->tmp_guest[0] = -1;
    x->tmp_guest[1] = -1;
}

/* Convert any unresolved forward branches (after early block truncation) into R_CHAIN_FWD stubs. */
static void flush_pending_fwd_branches(struct xlate *x)
{
    for (unsigned i = 0; i < x->fwd_count; i++) {
        struct fwd_fixup *f = &x->fwd_fixups[i];
        if (f->resolved)
            continue;
        unsigned reason = f->target_pc > x->pc ? R_CHAIN_FWD : R_CHAIN;
        dbt_add_stub_fixup(x, f->site, (enum fixup_kind)f->kind, reason, f->target_pc);
        f->resolved = true;
    }
    x->fwd_pending = 0;
}

/* Emit the 2-word lazy FP/SIMD activation check (`ldr wT0, [CTX, #dbt_fp_loaded]; cbz -> load_fp`). */
static void emit_fp_loaded_check(struct xlate *x)
{
    emit(x, enc_ldr_w(T0, CTX, offsetof(struct appine_cpu, dbt_fp_loaded)));
    if (x->nstubs < MAX_STUBS)
        x->stubs[x->nstubs] = (struct stub){.reason = STUB_LOAD_FP, .resume = here(x) + 1};
    if (x->nfixups < MAX_FIXUPS)
        x->fixups[x->nfixups] = (struct fixup){here(x), FIX_IMM19, x->nstubs};
    x->nstubs++;
    x->nfixups++;
    emit(x, enc_cbz_x(T0));
}

static inline bool xlate_budget_full(const struct xlate *x, unsigned pend)
{
    return x->n + x->ro_lit_words + RO_LIT_MAX_WORDS +
                   (size_t)(x->nstubs + pend + INSN_MAX_STUBS) * MAX_STUB_WORDS + INSN_MAX_WORDS >
               MAX_BLOCK_WORDS ||
           x->nstubs + pend + INSN_MAX_STUBS > MAX_STUBS ||
           x->nfixups + pend + INSN_MAX_FIXUPS > MAX_FIXUPS ||
           x->nrelocs + x->nstubs + pend + INSN_MAX_STUBS + 2 > MAX_RELOCS ||
           x->nlinks + x->nstubs + pend + INSN_MAX_STUBS + 2 > MAX_LINKS ||
           x->nfaults + INSN_MAX_FAULTS > MAX_BLOCK_FAULTS;
}

/*
 * Without the lock: translate the block starting at pc into `scratch` (or copy a template of at
 * most `max_host` words), recording the result in `t->prep[index]`. When `template_only` is true,
 * only template hits succeed (no live translation). Returns false if the instructions cannot be
 * fetched or if `template_only` misses.
 */
static bool prepare_block(struct appine_dbt_thread *t, struct appine_cpu *c, uint64_t pc,
                          unsigned index, struct exec_span_view *view, uint32_t *scratch,
                          size_t max_host, bool template_only, bool *from_template)
{
    if (from_template)
        *from_template = false;
    struct appine_dbt *d = t->d;
    struct prep *p = &t->prep[index];
    p->inval_seq = atomic_load_explicit(&d->inval_seq, memory_order_acquire);
    p->shared = __atomic_load_n(&d->shared, __ATOMIC_ACQUIRE);
    p->immutable = __atomic_load_n(&d->immutable, __ATOMIC_ACQUIRE);
    p->ro_immutable = t->private_only ? NULL : __atomic_load_n(&d->ro_immutable, __ATOMIC_ACQUIRE);
    /* A block does not cross a page (it ends at a page boundary), and the whole page has the same
     * permissions */
    const uint32_t *guest = NULL;
    if (!(pc & 3))
        guest = (const uint32_t *)dbt_exec_span_at(c->mmu, pc, view, NULL);
    if (!guest)
        return false;
    bool writable = view->writable;
    unsigned limit = (unsigned)((APPINE_PAGE_SIZE - (pc & PAGE_MASK)) / 4);
    if (limit > MAX_BLOCK_INSNS)
        limit = MAX_BLOCK_INSNS;
    p->pc = pc;
    /* Blocks a group member translates outside the registered mappings (or while private_only
     * during pending GNU_RELRO relocation) are valid only for that member (TAG_SHIFT). */
    p->tag = t->tag && (t->private_only || !in_shared(d, pc)) ? t->tag : 0;
    p->guest = guest;
    /* Read the grouping records without the lock: reading stale ones only affects grouping, which
     * is undone again when a check fails (ungroup) */
    unsigned count = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
    uint64_t key = count && dbt_nogroup_bloom_hit(d, pc) ? dbt_nogroup_key(d, pc) : 0;
    /* Blocks at registered memop entry PCs emit a threshold check and bypass the process-global
     * template arena so they never pollute other address spaces or miss the check. In a code group,
     * only shared (tag 0) mappings carry group-admitted memops. */
    uint32_t memop_kind = p->tag ? APPINE_MEMOP_NONE : find_memop(d, pc);
    if (template_only && (memop_kind || d->direct_arena_base))
        return false;
    p->memop_kind = memop_kind;
    p->from_disk = false;
    p->verified_immutable = false;
    p->text_source = NULL;
    p->follow_kind = PREP_FOLLOW_UNKNOWN;
    p->nfaults = 0;
    p->nfast_fixups = 0;
    dbt_prep_ro_reset(p);
    /* Writable executable pages (e.g., rwxp V8 JIT CodeRanges) hold ephemeral per-isolate code
     * that is never persisted to `.dbt` and rarely matches across processes; bypass the global
     * anonymous template arena to avoid hundreds of MiB of anon RSS bloat and shard contention. */
    unsigned copied = 0;
    if (!memop_kind && !writable && !d->direct_arena_base &&
        dbt_template_fetch(pc, guest, p->words, &copied, limit, c->mmu, d, p->immutable,
                           p->ro_immutable, key, d->r, !p->tag, p, scratch, max_host, view,
                           &t->stats)) {
        t->stats.blocks++;
        if (from_template)
            *from_template = true;
        return true;
    }
    if (template_only)
        return false;
    t->stats.blocks++;
    unsigned init_copy = limit < 32 ? limit : 32;
    if (copied < init_copy) {
        memcpy(p->words + copied, guest + copied, (init_copy - copied) * 4);
        copied = init_copy;
    }

    const struct appine_dbt_source *text_source = immutable_source_find(p->immutable, pc);
    struct appine_dbt_stats before = t->stats;
    struct xlate *x = t->xlate;
    bool force_fp = false;
    bool force_nwatch = false;
retry_prepare:
    x->d = d;
    x->buf = scratch;
    x->wdelta = 0;
    x->st = &t->stats;
    x->probe = t->probe;
    x->defined = t->defined;
    x->n = 0;
    x->nstubs = 0;
    x->nfixups = 0;
    x->nrelocs = 0;
    x->nlinks = 0;
    x->pc = pc;
    x->src = guest;
    x->mmu = c->mmu;
    x->src1 = NULL;
    x->words = p->words;
    x->copied = copied;
    x->limit0 = limit;
    x->limit = limit;
    x->last_mem_idx = 0;
    x->last_const_gen = 0;
    x->tried_src1 = false;
    x->src1_writable = false;
    x->trace = NULL;
    x->trace_len = 0;
    x->hoist = NULL;
    x->shared = !p->tag;
    x->fp_entry = false;
    x->sp_aligned = false;
    dbt_arena_reset(x);
    x->nfaults = 0;
    x->nfast_fixups = 0;
    x->konst = 0;
    x->affine_valid = 0;
    x->active_groups = 0;
    x->inline_start = 0;
    x->inline_len = 0;
    dbt_ro_reset(x, p->ro_immutable, text_source);
    dbt_grp_reset(x);
    dbt_tmp_reset(x);
    dbt_fwd_reset(x);

    bool memop_uncond =
        memop_kind == APPINE_MEMOP_STRLEN || memop_kind == APPINE_MEMOP_STRCMP;
    bool uses_fp = false, has_self_back = false;
    unsigned block_len = 0;
    if (!memop_uncond) {
        block_len = scan_block(t, x, p->inval_seq, view, force_fp, &uses_fp, &has_self_back);
        block_bits_clear(x->grouped_bits, block_len);
    }

    /* Non-memop FP blocks place the 2-word dbt_fp_loaded check at code[0..1] before the 2-word
     * pending kick check at code[2..3], so FP-live callers can jump directly to code+2 (backward
     * edges) or code+4 (forward edges) and skip redundant dbt_fp_loaded checks. */
    _Static_assert(ENTRY_CHECK_WORDS == 2, "the length of the block entry check");
    if (uses_fp && !memop_kind) {
        x->fp_entry = true;
        emit_fp_loaded_check(x);
    }

    /* Check for a kick at the block entry, so that linked loops can be kicked too */
    emit(x, enc_ldr_x(T0, CTX, offsetof(struct appine_cpu, pending)));
    emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_KICK, pc);

    /* Blocks folding immutable .rodata loads (or inlining same-file leaf BLs) emit an nwatch check
     * after the entry checks so LINK_FWD entries still guard hardware watchpoints. */
    bool emitted_nwatch = force_nwatch || x->ro_folded;
    if (emitted_nwatch) {
        emit(x, enc_ldr_w(T0, CTX, offsetof(struct appine_cpu, nwatch)));
        emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_INTERP, pc);
    }

    if (memop_kind) {
        /* Try the in-cache fast path first (4 KiB TLB / 2 MiB STLB in soft-MMU, or hardware-MMU
         * bounds check + guard.c recovery in Direct Arena, avoiding exit/enter and V0-V31
         * spill/reload while preserving NZCV and all non-return guest registers); on miss, cap
         * overflow, or watchpoints, fall back to R_INTERP (exec_memop) or guest code. In Direct
         * Arena mode, embed `.quad pc` immediately after the branch (`adr T0, +16`) so guard.c
         * recovers exact guest entry PC on any demand-paging or CoW fault inside the helper. */
        bool da_memop = d->direct_arena_base != 0;
        switch (memop_kind) {
        case APPINE_MEMOP_MEMSET:
        case APPINE_MEMOP_MEMCPY:
        case APPINE_MEMOP_MEMMOVE: {
            emit(x, enc_ubfx(T1, 2, 5, 59)); /* n >= 32 */
            uint32_t *tiny = here(x);
            emit(x, enc_cbz_x(T1));
            emit(x, enc_adr(T0, da_memop ? 16 : 8));
            emit_to_routine(x, memop_kind == APPINE_MEMOP_MEMSET ? TO_MEMOP_MEMSET : TO_MEMOP_MEMMOVE);
            if (da_memop) {
                emit(x, (uint32_t)pc);
                emit(x, (uint32_t)(pc >> 32));
            }
            emit(x, enc_ubfx(T0, 2, 7, 57));
            emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_INTERP, pc);
            patch_local(x, tiny, here(x));
            break;
        }
        case APPINE_MEMOP_MEMCMP: {
            emit(x, enc_ubfx(T1, 2, 3, 61)); /* n >= 8 */
            uint32_t *tiny = here(x);
            emit(x, enc_cbz_x(T1));
            emit(x, enc_adr(T0, da_memop ? 16 : 8));
            emit_to_routine(x, TO_MEMOP_MEMCMP);
            if (da_memop) {
                emit(x, (uint32_t)pc);
                emit(x, (uint32_t)(pc >> 32));
            }
            emit(x, enc_ubfx(T0, 2, 7, 57));
            emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_INTERP, pc);
            patch_local(x, tiny, here(x));
            break;
        }
        case APPINE_MEMOP_MEMCHR:
        case APPINE_MEMOP_STRNCMP: {
            uint32_t *tiny = here(x);
            emit(x, enc_cbz_x(2)); /* n == 0 stays in guest code */
            emit(x, enc_adr(T0, da_memop ? 16 : 8));
            emit_to_routine(x, memop_kind == APPINE_MEMOP_MEMCHR ? TO_MEMOP_MEMCHR : TO_MEMOP_STRNCMP);
            if (da_memop) {
                emit(x, (uint32_t)pc);
                emit(x, (uint32_t)(pc >> 32));
            }
            emit(x, enc_ubfx(T0, 2, 7, 57));
            emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_INTERP, pc);
            patch_local(x, tiny, here(x));
            break;
        }
        case APPINE_MEMOP_STRLEN:
        case APPINE_MEMOP_STRCMP:
            emit(x, enc_adr(T0, da_memop ? 16 : 8));
            emit_to_routine(x, memop_kind == APPINE_MEMOP_STRLEN ? TO_MEMOP_STRLEN : TO_MEMOP_STRCMP);
            if (da_memop) {
                emit(x, (uint32_t)pc);
                emit(x, (uint32_t)(pc >> 32));
            }
            emit_exit_stub(x, R_INTERP, pc);
            break;
        }
    }

    /* Lazily activate host FP/SIMD state on the first FP/SIMD block entry of this run (memop
     * blocks keep the check after their integer-only memop gate; non-memop FP blocks emitted it
     * at code[0..1]). */
    if (uses_fp && memop_kind)
        emit_fp_loaded_check(x);

    uint32_t fl_nguest = 0;
    if (!memop_kind && has_self_back) {
        fl_nguest = dbt_try_fast_loop(x);
        if (!uses_fp && fl_nguest > 0) {
            for (unsigned i = 0; i < fl_nguest; i++) {
                if (dbt_insn_uses_fp(x->words[i])) {
                    force_fp = true;
                    t->stats = before;
                    goto retry_prepare;
                }
            }
        }
    }

    uint32_t nguest = 0;
    bool has_early_term = false;
    dbt_grp_reset(x);
    dbt_tmp_reset(x);
    if (memop_uncond) {
        /* Unconditional memop gate never falls through to guest code here; snapshot the entry word
         * so publication and content-based invalidation still track code changes at pc. */
        (void)fetch_guest(x, 0);
        nguest = 1;
    } else if (LIKELY(!x->has_fwd && !x->inline_len)) {
        /* Common straight-line block without folded branches or leaf inlining: scan_block()
         * already populated p->words[0..block_len-1], so avoid per-instruction xlate_pc/xlate_insn
         * dispatch, forward-join checks, and inline_st stack setup. */
        const uint32_t *words = p->words;
        unsigned limit_idx = block_len < x->limit ? block_len : x->limit;
        unsigned idx = 0;
        for (;; idx++) {
            uint64_t va = pc + 4ull * idx;
            if (UNLIKELY(idx == limit_idx || (idx > 0 && xlate_budget_full(x, 0)))) {
                emit_exit_stub(x, va > pc ? R_CHAIN_FWD : R_CHAIN, va);
                break;
            }
            x->idx = idx;
            x->st->insns++;
            if (!dbt_translate_insn(x, words[idx], va)) {
                idx++;
                break;
            }
        }
        nguest = idx;
    } else {
        struct appine_dbt_stats *saved_st = x->st;
        struct appine_dbt_stats inline_st;
        if (x->inline_len)
            memset(&inline_st, 0, sizeof(inline_st));
        bool prev_dead = false;
        unsigned idx = 0;
        for (;; idx++) {
            uint64_t va = xlate_pc(x, idx);
            if (idx == x->limit || (idx > 0 && xlate_budget_full(x, x->fwd_pending))) {
                if (!prev_dead)
                    emit_exit_stub(x, va > pc ? R_CHAIN_FWD : R_CHAIN, va);
                break;
            }
            if (x->has_fwd && is_join_idx(x, idx))
                resolve_fwd_join(x, idx, prev_dead);
            x->idx = idx;
            if (x->inline_len && idx == x->inline_start - 1) {
                /* Inlined leaf BL: materialize architectural X30 = call_pc + 4 and fall into the
                 * callee body with zero shadow-return-stack or landing-pad overhead. */
                x->st->insns++;
                x->st->insns_remapped++;
                emit_mov_const(x, 30, x->inline_ret_pc);
                x->konst &= ~(UINT32_C(1) << 30);
                x->affine_valid &= ~(UINT32_C(1) << 30);
                dbt_arena_kill_reg(x, 30);
                dbt_grp_reset(x);
                prev_dead = false;
                continue;
            }
            if (x->inline_len && idx == x->inline_start + x->inline_len - 1) {
                /* Inlined leaf RET X30: verify X30 when the callee could modify it, then chain
                 * straight to call_pc + 4. */
                if (x->inline_writes_x30) {
                    emit_mov_const(x, T0, x->inline_ret_pc);
                    emit(x, enc_eor_lsr(T0, T0, 30, 0));
                    dbt_tmp_kill(x, T0);
                    emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, STUB_RET_MISS, 0);
                }
                emit_exit_stub(x, R_CHAIN_FWD, x->inline_ret_pc);
                idx++;
                break;
            }
            if (x->inline_len && idx >= x->inline_start)
                x->st = &inline_st;
            else
                x->st->insns++;
            uint32_t insn = xlate_insn(x, idx);
            bool cont = dbt_translate_insn(x, insn, va);
            x->st = saved_st;
            if (!cont) {
                if (x->has_fwd && is_dead_term_idx(x, idx)) {
                    has_early_term = true;
                    prev_dead = true;
                    continue;
                }
                idx++;
                break;
            }
            prev_dead = is_folded_uncond_b(x, idx, insn);
        }
        nguest = (x->inline_len && idx > x->inline_start) ? x->inline_start : idx;
        if (x->fwd_pending)
            flush_pending_fwd_branches(x);
    }

    if (UNLIKELY(x->ro_taint_abort || x->adrp_elided != 0)) {
        t->stats = before;
        return false;
    }
    if (x->ro_folded && !emitted_nwatch) {
        force_nwatch = true;
        t->stats = before;
        goto retry_prepare;
    }

    /* A wrong upper-bound estimate is an engine bug: stop before writing out of bounds */
    if (x->nstubs > MAX_STUBS || x->nfixups > MAX_FIXUPS ||
        x->n + x->ro_lit_words + (size_t)x->nstubs * MAX_STUB_WORDS > MAX_BLOCK_WORDS)
        appine_guard_fail();
    unsigned inline_links = x->nlinks;
    dbt_emit_stubs(x);

    if (x->nrelocs > MAX_RELOCS || x->nlinks > MAX_LINKS)
        appine_guard_fail();
    uint32_t total_nguest = fl_nguest > nguest ? fl_nguest : nguest;
    /* A concurrent FIFO replacement must not put code under a different nogroup key. */
    atomic_thread_fence(memory_order_acquire);
    bool block_writable = writable || (total_nguest > x->limit0 && x->src1_writable);
    if (!memop_kind && !block_writable && !d->direct_arena_base && !(p->inval_seq & 1) &&
        p->inval_seq == atomic_load_explicit(&d->inval_seq, memory_order_relaxed) &&
        (!x->ro_folded || (x->ro_same_file && (x->ro_flags != 0 || x->relro_dep.len != 0))))
        dbt_template_store(pc, p->words, total_nguest, key, x, &before, x->links, x->nlinks);
    p->guest1 = total_nguest > x->limit0 ? x->src1 : NULL;
    p->nguest = total_nguest;
    p->host = x->buf;
    p->nhost = (uint32_t)x->n;
    memcpy(p->relocs, x->relocs, x->nrelocs * 4);
    p->nrelocs = x->nrelocs;
    memcpy(p->links, x->links, x->nlinks * sizeof(x->links[0]));
    p->nlinks = x->nlinks;
    dbt_prep_copy_faults(p, x);
    p->fast_loop = fl_nguest > 0;
    p->verified_immutable =
        !p->tag && text_source != NULL &&
        (uint64_t)total_nguest * 4 <= text_source->start + text_source->len - pc;
    p->text_source = p->verified_immutable ? text_source : NULL;
    /* Every external conditional branch or unresolved forward branch adds an R_CHAIN stub in
     * dbt_emit_stubs() (x->nlinks > inline_links). Without stub links or folded early terminators,
     * every execution path (including pure folded if/else diamonds) reaches inline links[0..1]. */
    p->follow_kind = (!memop_kind && !fl_nguest && !has_early_term && x->nlinks == inline_links &&
                      x->nlinks >= 1 && x->nlinks <= 2)
                         ? PREP_FOLLOW_UNCOND
                         : PREP_FOLLOW_NONE;
    p->ro_folded = x->ro_folded;
    p->ro_cross_file = x->ro_folded && !x->ro_same_file;
    memcpy(p->ro_used_mask, x->ro_used_mask, sizeof(p->ro_used_mask));
    return true;
}

/* Verify that page 0 (and page 1 for cross-page fast loops) remains executable in `mmu`. */
static inline bool exec_pages_valid(const struct appine_mmu *mmu, uint64_t pc, unsigned nguest,
                                    struct exec_span_view *view)
{
    if (!dbt_exec_span_at(mmu, pc, view, NULL))
        return false;
    unsigned n0 = (unsigned)((APPINE_PAGE_SIZE - (pc & PAGE_MASK)) / 4);
    return nguest <= n0 || dbt_exec_span_at(mmu, pc + n0 * 4, view, NULL) != NULL;
}

/* Validate under the instance lock before allocation and again after an unlocked sync. */
static bool valid_prep(const struct appine_dbt *d, const struct appine_mmu *mmu,
                       const struct prep *p, bool alone, struct exec_span_view *view)
{
    if (atomic_load_explicit(&d->inval_seq, memory_order_relaxed) != p->inval_seq ||
        d->shared != p->shared ||
        (p->ro_folded && d->ro_immutable != p->ro_immutable) ||
        (!p->tag && find_memop_in(d->memops, p->pc) != p->memop_kind))
        return false;
    if (p->verified_immutable) {
        if (d->immutable != p->immutable)
            return false;
        return alone || exec_pages_valid(mmu, p->pc, p->nguest, view);
    }
    unsigned n0 = (unsigned)((APPINE_PAGE_SIZE - (p->pc & PAGE_MASK)) / 4);
    if (n0 > p->nguest)
        n0 = p->nguest;
    /* A peer may have changed the executable mapping before this block reached the page buckets. */
    const uint32_t *guest =
        alone ? p->guest : (const uint32_t *)dbt_exec_span_at(mmu, p->pc, view, NULL);
    if (!guest || memcmp(guest, p->words, n0 * 4))
        return false;
    if (n0 == p->nguest)
        return true;
    const uint32_t *next =
        alone ? p->guest1 : (const uint32_t *)dbt_exec_span_at(mmu, p->pc + n0 * 4, view, NULL);
    return next && !memcmp(next, p->words + n0, (p->nguest - n0) * 4);
}

static bool table_fits(const struct appine_dbt *d, unsigned blocks, unsigned guest_words)
{
    return d->table_count + blocks <= TABLE_LIMIT && d->words_used + guest_words <= WORDS_LIMIT &&
           d->table_occupied + blocks <= ((size_t)3 << d->table->bits) / 4;
}

bool dbt_make_table_room(struct appine_dbt *d, unsigned nguest)
{
    /* When three quarters of the table are non-empty, rebuild it at the same size if tombstones
     * are at least half, otherwise double it; when blocks is full, remove the invalidated blocks'
     * records, or do a full flush if few are invalidated */
    if (d->table_count == TABLE_LIMIT &&
        (d->blocks_dead * 8 < d->table_count || !dbt_compact_blocks(d)))
        return false;
    if (d->words_used + nguest > WORDS_LIMIT &&
        (d->blocks_dead * 8 < d->table_count || !dbt_compact_blocks(d) ||
         d->words_used + nguest > WORDS_LIMIT))
        return false;
    unsigned bits = d->table->bits;
    if (d->table_occupied >= ((size_t)3 << bits) / 4) {
        bool purge = d->table_dead * 2 >= d->table_occupied || bits == TABLE_BITS;
        if (!dbt_table_resize(d, purge ? bits : bits + 1) ||
            d->table_occupied >= ((size_t)3 << d->table->bits) / 4)
            return false;
    }
    return true;
}

static void copy_and_reloc(const struct appine_dbt *d, uint32_t *code, const struct prep *p)
{
    memcpy(rw(d, code), p->host, p->nhost * 4);
    for (unsigned i = 0; i < p->nrelocs; i++) {
        uint32_t *site = code + (p->relocs[i] >> 4);
        *rw(d, site) = enc_b((intptr_t)routine(d, p->relocs[i] & 15) - (intptr_t)site);
    }
}


/*
 * Instances no longer in use (their address space is gone) go into a small pool for new address
 * spaces to reuse: short-lived processes then need not map the code cache and the tables anew
 * each time and then fault on the first write to every page. Instances with few translations are
 * kept, distinguished by program (a key the caller gives; the kernel layer uses the executable's
 * inode): when the same program runs again (busybox exec'd over and over by a shell script, go
 * build's compiles one after another, repeated `node -e`), it takes back the translations it
 * left and keeps using them after checking them (the register assignment must also be the same);
 * without one of the same key it takes an empty one or creates one, rather than clearing what
 * other programs left. When several processes run the same program at once each takes an
 * instance, so the pool must have room for them. The total code kept in the pool is capped, and
 * when the cap is exceeded the least recently used go first. An emptied instance marks the used
 * part of its code cache MADV_FREE, so the host can reclaim it directly under memory pressure (a
 * later write just faults again). The translation workspace and shadow return stack have a
 * separate thread pool.
 */
#define POOL_SIZE 16
#define POOL_KEEP_WORDS ((size_t)(64u << 20) / 4) /* at most 64 MB of code kept in the pool */
#define THREAD_POOL_SIZE 8

static struct {
    pthread_mutex_t lock;
    struct pooled {
        struct appine_dbt *d;
        uint64_t key;  /* which program's translations are kept; 0 if emptied */
        uint64_t when; /* order of arrival, to remove the least recently used */
    } free[POOL_SIZE];
    unsigned n;
    uint64_t clock;
    size_t kept_words; /* code kept in the pool */
    struct appine_dbt_thread *threads[THREAD_POOL_SIZE];
    unsigned nthreads;
    struct appine_dbt *all; /* all instances */
} pool = {.lock = PTHREAD_MUTEX_INITIALIZER};

/* Take entry i out of the pool. Pool lock held */
static struct appine_dbt *pool_take(unsigned i)
{
    struct appine_dbt *d = pool.free[i].d;
    if (pool.free[i].key)
        pool.kept_words -= dbt_cache_used_words(d);
    pool.free[i] = pool.free[--pool.n];
    return d;
}

/* Free the registered ranges (appine_dbt_share), the current list and every replaced one, and
 * clear d->shared; no thread is using this instance */
static void drop_shared(struct appine_dbt *d)
{
    d->flushed_shared = NULL;
    for (struct shared_ranges *s = d->shared, *older; s; s = older) {
        older = s->older;
        free(s);
    }
    d->shared = NULL;
}

/* Free the registered memop tables (appine_dbt_set_memops) and clear d->memops; no thread is using
 * this instance */
static void drop_memops(struct appine_dbt *d)
{
    for (struct memop_table *m = d->memops, *older; m; m = older) {
        older = m->older;
        free(m);
    }
    d->memops = NULL;
}

/* Free the registered immutable source tables (appine_dbt_set_immutable_sources) and clear
 * d->immutable; no thread is using this instance */
static void drop_immutable(struct appine_dbt *d)
{
    for (struct immutable_sources *imm = d->immutable, *older; imm; imm = older) {
        older = imm->older;
        free(imm);
    }
    d->immutable = NULL;
}

static void drop_ro_immutable(struct appine_dbt *d)
{
    for (struct immutable_sources *imm = d->ro_immutable, *older; imm; imm = older) {
        older = imm->older;
        free(imm);
    }
    d->ro_immutable = NULL;
}


static void release(struct appine_dbt *d)
{
    drop_shared(d);
    drop_memops(d);
    drop_immutable(d);
    drop_ro_immutable(d);
    pthread_mutex_lock(&pool.lock);
    if (d->prev_instance) {
        *d->prev_instance = d->next_instance;
        if (d->next_instance)
            d->next_instance->prev_instance = d->prev_instance;
    }
    pthread_mutex_unlock(&pool.lock);
    if (d->cache)
        appine_unmap_code(d->cache, CODE_CACHE_BYTES, d->rw_delta);
    dbt_zfree(d->veneer_map, VENEER_MAP_BYTES);
    dbt_zfree(d->written, sizeof(*d->written));
    if (d->table)
        dbt_zfree(d->table, TABLE_BYTES(d->table->bits));
    dbt_zfree(d->table_bloom, TABLE_BLOOM_BYTES);
    dbt_zfree(d->table_used, TABLE_LIMIT * sizeof(*d->table_used));
    dbt_zfree(d->blocks, TABLE_LIMIT * sizeof(*d->blocks));
    dbt_zfree(d->words, WORDS_LIMIT * sizeof(*d->words));
    dbt_zfree(d->page_head, sizeof(*d->page_head) << PAGE_BUCKET_BITS);
    dbt_zfree(d->page_parked, sizeof(*d->page_parked) << PAGE_BUCKET_BITS);
    dbt_zfree(d->arena_faults, ARENA_FAULT_BYTES);
    dbt_zfree(d->arena_fast_fixups, ARENA_FAST_FIXUP_BYTES);
    dbt_trace_free(d);
    dbt_flushed_free_locked(d);
    pthread_mutex_destroy(&d->lock);
    pthread_cond_destroy(&d->flushed);
    dbt_zfree(d, sizeof(*d));
}

/* Validate that `base` is either 0 (soft-MMU) or a 32 GiB-aligned single contiguous run of 1-bits
 * in bits [63:35] (encodable as a single-cycle ARM64 64-bit ORR logical immediate). */
static bool parse_arena_base_imm(uint64_t base, uint8_t *out_lsb, uint8_t *out_ones)
{
    if (base == 0) {
        *out_lsb = 0;
        *out_ones = 0;
        return true;
    }
    if ((base & (APPINE_DIRECT_ARENA_SIZE - 1)) != 0)
        return false;
    unsigned lsb = (unsigned)__builtin_ctzll(base);
    if (lsb < APPINE_DIRECT_ARENA_BITS || lsb >= 63)
        return false;
    uint64_t shifted = base >> lsb;
    if ((shifted & (shifted + 1)) != 0)
        return false;
    unsigned ones = (unsigned)__builtin_popcountll(shifted);
    if (ones == 0 || lsb + ones > 63)
        return false;
    *out_lsb = (uint8_t)lsb;
    *out_ones = (uint8_t)ones;
    return true;
}

/* Configure Direct Arena base/encoding on `d` and lazily allocate its fault and fixup tables. */
static bool init_direct_arena(struct appine_dbt *d, uint64_t arena_base, uint8_t lsb, uint8_t ones)
{
    d->direct_arena_base = arena_base;
    d->direct_arena_imm_lsb = lsb;
    d->direct_arena_imm_ones = ones;
    atomic_store_explicit(&d->arena_fault_count, 0, memory_order_relaxed);
    atomic_store_explicit(&d->arena_fast_fixup_count, 0, memory_order_relaxed);
    if (arena_base && !d->arena_faults) {
        d->arena_faults = dbt_zalloc(ARENA_FAULT_BYTES);
        if (!d->arena_faults)
            return false;
    }
    if (arena_base && !d->arena_fast_fixups) {
        d->arena_fast_fixups = dbt_zalloc(ARENA_FAST_FIXUP_BYTES);
        if (!d->arena_fast_fixups)
            return false;
    }
    return true;
}

static void dbt_refresh_arena_ctx(struct appine_dbt *d)
{
    if (!d->direct_arena_base) {
        memset(&d->arena_ctx, 0, sizeof(d->arena_ctx));
        return;
    }
    uint32_t min_w = UINT32_MAX, max_w = 0;
    for (unsigned i = 0; i < d->narena_memop_ranges; i++) {
        if (d->arena_memop_ranges[i].start_word < min_w)
            min_w = d->arena_memop_ranges[i].start_word;
        if (d->arena_memop_ranges[i].end_word > max_w)
            max_w = d->arena_memop_ranges[i].end_word;
    }
    d->arena_ctx = (struct appine_arena_guard_ctx){
        .arena_base = d->direct_arena_base,
        .arena_size = APPINE_DIRECT_ARENA_SIZE,
        .guard_bytes = APPINE_DIRECT_ARENA_GUARD,
        .cache_start = (uintptr_t)d->cache,
        .cache_end = (uintptr_t)d->cache + CODE_CACHE_BYTES,
        .faults = d->arena_faults,
        .fault_count = &d->arena_fault_count,
        .fast_fixups = d->arena_fast_fixups,
        .fast_fixup_count = &d->arena_fast_fixup_count,
        .memop_min_word = min_w,
        .memop_max_word = max_w,
        .stolen_mask = d->r->stolen_mask,
        .sp_host_reg = (uint8_t)d->r->sp,
        .nmemop_ranges = d->narena_memop_ranges,
    };
    if (d->narena_memop_ranges) {
        memcpy(d->arena_ctx.memop_ranges, d->arena_memop_ranges,
               (size_t)d->narena_memop_ranges * sizeof(d->arena_memop_ranges[0]));
    }
}

struct appine_dbt *appine_dbt_new_arena(uint64_t key, enum appine_dbt_regs regs,
                                        uint64_t arena_base)
{
    uint8_t imm_lsb = 0, imm_ones = 0;
    if (!parse_arena_base_imm(arena_base, &imm_lsb, &imm_ones))
        return NULL;
    const struct regs *r = &dbt_reg_sets[regs];
    pthread_mutex_lock(&pool.lock);
    int best = -1;
    for (unsigned i = 0; i < pool.n; i++) {
        bool same = key && pool.free[i].key == key && pool.free[i].d->r == r &&
                    pool.free[i].d->direct_arena_base == arena_base;
        bool empty = !pool.free[i].key;
        if ((same && (best < 0 || pool.free[best].key != key || pool.free[i].when > pool.free[best].when)) ||
            (empty && best < 0))
            best = (int)i;
    }
    struct appine_dbt *d = best >= 0 ? pool_take((unsigned)best) : NULL;
    pthread_mutex_unlock(&pool.lock);
    if (d) {
        bool need_routines = d->r != r;
        if (d->direct_arena_base != arena_base) {
            if (!init_direct_arena(d, arena_base, imm_lsb, imm_ones)) {
                release(d);
                return NULL;
            }
            need_routines = true;
        }
        if (need_routines) { /* empty instance: regenerate routines for reg set / arena base */
            d->r = r;
            dbt_emit_routines(d);
        }
        dbt_refresh_arena_ctx(d);
        d->startup_gen = d->generation;
        d->startup_shared_words = 0;
        atomic_store_explicit(&d->bg_cancel, false, memory_order_relaxed);
        atomic_store_explicit(&d->startup_sealed, false, memory_order_relaxed);
        return d;
    }

    d = dbt_zalloc(sizeof(*d));
    if (!d)
        return NULL;
    pthread_mutex_init(&d->lock, NULL);
    pthread_cond_init(&d->flushed, NULL);
    d->st = &d->spare_stats;
    if (!init_direct_arena(d, arena_base, imm_lsb, imm_ones)) {
        release(d);
        return NULL;
    }
    d->cache = appine_map_code(CODE_CACHE_BYTES, &d->rw_delta);
    if (d->cache && d->rw_delta)
        d->written = dbt_zalloc(sizeof(*d->written));
    d->table = dbt_table_new(TABLE_MIN_BITS);
    d->table_used = dbt_zalloc(TABLE_LIMIT * sizeof(*d->table_used));
    d->blocks = dbt_zalloc(TABLE_LIMIT * sizeof(*d->blocks));
    d->words = dbt_zalloc(WORDS_LIMIT * sizeof(*d->words));
    d->page_head = dbt_zalloc(sizeof(*d->page_head) << PAGE_BUCKET_BITS);
    d->page_parked = dbt_zalloc(sizeof(*d->page_parked) << PAGE_BUCKET_BITS);
    if (!d->cache || (d->rw_delta && !d->written) || !d->table || !d->table_used || !d->blocks ||
        !d->words || !d->page_head || !d->page_parked) {
        release(d);
        return NULL;
    }
    d->cache_words = ARENA_B_END_WORDS;
    d->r = r;
    d->next_tag = 1;
    dbt_emit_routines(d);
    dbt_refresh_arena_ctx(d);
    pthread_mutex_lock(&pool.lock);
    d->next_instance = pool.all;
    if (pool.all)
        pool.all->prev_instance = &d->next_instance;
    d->prev_instance = &pool.all;
    pool.all = d;
    pthread_mutex_unlock(&pool.lock);
    return d;
}

struct appine_dbt *appine_dbt_new(uint64_t key, enum appine_dbt_regs regs)
{
    return appine_dbt_new_arena(key, regs, 0);
}

uint64_t appine_dbt_arena_base(const struct appine_dbt *d)
{
    return d ? d->direct_arena_base : 0;
}

/*
 * When returning to the pool with translations kept, remove the members' private blocks, so tags
 * can be allocated from the start again. Only private blocks of the same member link to them
 * (shared blocks do not link to private blocks), and no threads are attached, so no forwarding
 * stubs are needed
 */
static void drop_private(struct appine_dbt *d)
{
    for (size_t i = 0; i < d->table_count; i++) {
        struct block *b = &d->blocks[i];
        if (!b->tag || !b->code)
            continue;
        if (b->parked) {
            dbt_kill_parked(d, b);
            continue;
        }
        if (b->trace)
            dbt_trace_on_retire(d, b);
        dbt_table_remove(d, block_key(b));
        b->code = NULL;
        d->blocks_dead++;
    }
}

/* Trim any prefaulted code-cache tail beyond `used` within [arena_start, arena_end]. */
static void trim_code_prefault_tail(const struct appine_dbt *d, size_t used, size_t arena_start,
                                    size_t arena_end, size_t page_words, _Atomic size_t *pf_slot)
{
    size_t end = (used + page_words - 1) & ~(page_words - 1);
    if (end > arena_end)
        end = arena_end;
    size_t pf = atomic_load_explicit(pf_slot, memory_order_relaxed);
    if (pf > end) {
        madvise(rw(d, d->cache + end), (pf - end) * 4, d->rw_delta ? MADV_REMOVE : MADV_FREE);
        atomic_store_explicit(pf_slot, end > arena_start ? end : 0, memory_order_relaxed);
    }
}

/* Reclaim touched pages of a sub-region [base_w, base_w + len_w) bounded by `max_len_w`. */
static void reclaim_code_region(const struct appine_dbt *d, size_t base_w, size_t len_w,
                                size_t max_len_w, size_t page, int advice)
{
    if (!len_w)
        return;
    size_t bytes = (len_w * 4 + page - 1) & ~(page - 1);
    if (bytes > max_len_w * 4)
        bytes = max_len_w * 4;
    madvise(rw(d, d->cache + base_w), bytes, advice);
}

/* Reclaim touched pages of a cold stub region [low_w, end_w) bounded below by `min_w`. */
static void reclaim_cold_region(const struct appine_dbt *d, size_t min_w, size_t low_w,
                                size_t end_w, size_t page, int advice)
{
    if (low_w >= end_w)
        return;
    size_t page_words = page / 4;
    size_t start_w = low_w & ~(page_words - 1);
    if (start_w < min_w)
        start_w = min_w;
    madvise(rw(d, d->cache + start_w), (end_w - start_w) * 4, advice);
}

/* Release any prefaulted pages strictly beyond `used_bytes` when keeping an instance in the pool. */
static void trim_prefault_tail(void *base, size_t used_bytes, size_t page, size_t *prefault)
{
    size_t used_end = (used_bytes + page - 1) & ~(page - 1);
    if (*prefault > used_end) {
        dbt_release_pages((uint8_t *)base + used_end, *prefault - used_end);
        *prefault = used_end;
    }
}

/* Release all used and prefaulted pages of a linear backing array when emptying an instance. */
static void release_prefaulted(void *base, size_t used_bytes, size_t *prefault)
{
    dbt_release_pages(base, *prefault > used_bytes ? *prefault : used_bytes);
    *prefault = 0;
}

/* Put back into the pool: no threads are attached, so it can be flushed directly */
void appine_dbt_free(struct appine_dbt *d, uint64_t key)
{
    if (!d)
        return;
    appine_guard_unbind_arena(&d->arena_ctx);
    if (d->poisoned) {
        release(d);
        return;
    }
    dbt_flushed_free_locked(d);
    d->st = &d->spare_stats;
    size_t words = dbt_cache_used_words(d);
    /* Keep the translations when there are not many blocks: checking them once before the next
     * user running the same program runs (recheck) is much cheaper than copying templates block by
     * block, relinking and syncing the instruction cache */
    bool keep = key && d->table_count <= POOL_KEEP_MAX_BLOCKS && words <= POOL_KEEP_WORDS &&
                !(dbt_flush_flags_relaxed(d) & DBT_FLUSH_WANTED);
    /* A large instance using more than half of the pool (one JVM run takes 40–50 MB) is kept only
     * if it does not push others out: otherwise one java run would push out all the translations
     * left by frequently used programs such as node and python */
    if (keep && words > POOL_KEEP_WORDS / 2) {
        pthread_mutex_lock(&pool.lock);
        keep = pool.kept_words + words <= POOL_KEEP_WORDS;
        pthread_mutex_unlock(&pool.lock);
    }
    drop_shared(d);
    /* Retire any memop-specialized blocks before returning the instance to the pool so the next
     * user never inherits memop checks from the previous address space. */
    if (keep && d->memops && d->memops->n) {
        struct retire_batch r = {.n = 0};
        for (unsigned i = 0; i < d->memops->n; i++) {
            if (!dbt_retire_pc(d, &r, d->memops->ops[i].pc)) {
                keep = false;
                break;
            }
        }
        if (keep) {
            dbt_retire_flush(d, &r);
            words = dbt_cache_used_words(d);
            if (words > POOL_KEEP_WORDS)
                keep = false;
        }
    }
    drop_memops(d);
    drop_immutable(d);
    /* Disarm any armed profiling trampolines before pooling while keeping valid tag-0 traces so
     * dbt_recheck can reuse matching traces across warm sessions without recompilation churn. */
    if (keep && d->prof)
        dbt_trace_prepare_pool(d);
    if (keep) {
        size_t page = dbt_host_page_size();
        size_t page_words = page / 4;
        trim_code_prefault_tail(d, dbt_cache_used_a(d), ARENA_A_START_WORDS,
                                d->cold_a_words & ~(page_words - 1), page_words,
                                &d->prefault_a_words);
        trim_code_prefault_tail(d, dbt_cache_used_b(d), ARENA_B_START_WORDS,
                                d->cold_b_words & ~(page_words - 1), page_words,
                                &d->prefault_b_words);
        trim_prefault_tail(d->blocks, d->table_count * sizeof(*d->blocks), page,
                           &d->blocks_prefault);
        trim_prefault_tail(d->words, d->words_used * sizeof(*d->words), page, &d->words_prefault);
        trim_prefault_tail(d->table_used, d->table_count * sizeof(*d->table_used), page,
                           &d->table_used_prefault);
        drop_private(d);
        d->stale = d->table_count > 0;
        d->ro_pool_stale = d->has_ro_folded;
    } else {
        drop_ro_immutable(d);
        key = 0;
        words = 0;
        size_t nblocks = d->table_count, nguest = d->words_used;
        dbt_flush_locked(d);
        d->nogroup_count = d->nogroup_next = 0;
        dbt_nogroup_bloom_clear(d);
        memset(d->strikes, 0, sizeof(d->strikes));
        d->strikes_next = 0;
        if (d->table->bits > TABLE_MIN_BITS) /* next user is most likely a short-lived process */
            dbt_table_resize(d, TABLE_MIN_BITS);
        /* Block records and instruction words are mapped in advance at their limits, and the used
         * parts keep occupying memory: return them too */
        release_prefaulted(d->blocks, nblocks * sizeof(*d->blocks), &d->blocks_prefault);
        release_prefaulted(d->table_used, nblocks * sizeof(*d->table_used),
                           &d->table_used_prefault);
        release_prefaulted(d->words, nguest * sizeof(*d->words), &d->words_prefault);
        if (d->arena_faults && d->arena_fault_high) {
            dbt_release_pages(d->arena_faults,
                              d->arena_fault_high * sizeof(struct appine_arena_fault_entry));
            d->arena_fault_high = 0;
        }
        if (d->arena_fast_fixups && d->arena_fast_fixup_high) {
            dbt_release_pages(d->arena_fast_fixups,
                              d->arena_fast_fixup_high * sizeof(struct appine_arena_fast_fixup));
            d->arena_fast_fixup_high = 0;
        }
        /*
         * Keep the center-island routine pages [ROUTINE_BASE_WORDS, VENEER_BASE_WORDS), and hand
         * back touched pages of Arena A, the veneer island, and Arena B to the host to reclaim.
         */
        size_t pfa = atomic_load_explicit(&d->prefault_a_words, memory_order_relaxed);
        if (pfa > d->high_a_words)
            d->high_a_words = pfa;
        size_t pfb = atomic_load_explicit(&d->prefault_b_words, memory_order_relaxed);
        if (pfb > d->high_b_words)
            d->high_b_words = pfb;
        size_t page = dbt_host_page_size();
        int advice = d->rw_delta ? MADV_REMOVE : MADV_FREE;
        reclaim_code_region(d, ARENA_A_START_WORDS, d->high_a_words, ARENA_A_END_WORDS, page,
                            advice);
        reclaim_cold_region(d, ARENA_A_START_WORDS, d->low_cold_a_words, ARENA_A_END_WORDS, page,
                            advice);
        reclaim_code_region(d, VENEER_BASE_WORDS, d->high_veneer_words, VENEER_MAX_WORDS, page,
                            advice);
        reclaim_code_region(d, ARENA_B_START_WORDS,
                            d->high_b_words > ARENA_B_START_WORDS
                                ? d->high_b_words - ARENA_B_START_WORDS
                                : 0,
                            ARENA_B_END_WORDS - ARENA_B_START_WORDS, page, advice);
        reclaim_cold_region(d, ARENA_B_START_WORDS, d->low_cold_b_words, ARENA_B_END_WORDS, page,
                            advice);
        d->high_a_words = d->high_b_words = d->high_veneer_words = 0;
        d->low_cold_a_words = ARENA_A_END_WORDS;
        d->low_cold_b_words = ARENA_B_END_WORDS;
        atomic_store_explicit(&d->prefault_a_words, 0, memory_order_relaxed);
        atomic_store_explicit(&d->prefault_b_words, 0, memory_order_relaxed);
        dbt_drop_written(d); /* the routines' pages, and the recorded page count */
    }
    d->next_tag = 1; /* all tagged blocks have been removed */
    /* Make room: the pool is full, or the kept code exceeds the limit. Remove empty ones first
     * (rebuilding them is cheap), then the least recently used */
    struct appine_dbt *evicted[POOL_SIZE];
    unsigned nevicted = 0;
    pthread_mutex_lock(&pool.lock);
    while (pool.n && (pool.n == POOL_SIZE || pool.kept_words + words > POOL_KEEP_WORDS)) {
        /* When making room for code, removing empty ones does not help */
        bool need_code = pool.kept_words + words > POOL_KEEP_WORDS;
        int victim = -1;
        for (unsigned i = 0; i < pool.n; i++) {
            bool empty = !pool.free[i].key;
            if (need_code && empty)
                continue;
            if (victim < 0) {
                victim = (int)i;
                continue;
            }
            bool victim_empty = !pool.free[victim].key;
            if (empty != victim_empty ? empty : pool.free[i].when < pool.free[victim].when)
                victim = (int)i;
        }
        if (victim < 0)
            break;
        evicted[nevicted++] = pool_take((unsigned)victim);
    }
    pool.free[pool.n++] = (struct pooled){d, key, ++pool.clock};
    pool.kept_words += words;
    pthread_mutex_unlock(&pool.lock);
    for (unsigned i = 0; i < nevicted; i++)
        release(evicted[i]);
}

/* Drop the pages written in the writable view of every instance's code cache (see the comment
 * before struct written) */
void appine_dbt_unmap_written(void)
{
    pthread_mutex_lock(&pool.lock);
    for (struct appine_dbt *d = pool.all; d; d = d->next_instance)
        dbt_drop_written(d);
    pthread_mutex_unlock(&pool.lock);
}

/* Total bytes of the pages written in the writable view and not dropped yet: they count twice in
 * the host's RSS */
uint64_t appine_dbt_written_bytes(void)
{
    uint64_t pages = 0;
    pthread_mutex_lock(&pool.lock);
    for (struct appine_dbt *d = pool.all; d; d = d->next_instance) {
        if (d->written) {
            int32_t p = __atomic_load_n(&d->written->pages, __ATOMIC_RELAXED);
            if (p > 0)
                pages += (uint64_t)p;
        }
    }
    pthread_mutex_unlock(&pool.lock);
    return pages * dbt_host_page_size();
}

static void release_thread(struct appine_dbt_thread *t)
{
    dbt_zfree(t->rs, APPINE_PAGE_SIZE);
    free(t->xlate);
    dbt_zfree(t->scratch, (1 + PRETRANS_MAX) * MAX_BLOCK_WORDS * sizeof(*t->scratch));
    dbt_zfree(t->batch_scratch, TEMPLATE_BATCH_MAX_HOST_WORDS * sizeof(*t->batch_scratch));
    dbt_zfree(t->probe, sizeof(*t->probe));
    dbt_zfree(t->defined, DEFINED_CACHE * sizeof(*t->defined));
    dbt_zfree(t->leaf_reject, LEAF_REJECT_SLOTS * sizeof(*t->leaf_reject));
    dbt_zfree(t->prep, TEMPLATE_BATCH_MAX * sizeof(*t->prep));
    dbt_zfree(t->trace_buf, sizeof(*t->trace_buf));
    dbt_zfree(t, sizeof(*t));
}

/* Detach both idle pools in one pass. Freeing and template trimming take their own locks. */
void appine_dbt_trim(void)
{
    struct appine_dbt *evicted[POOL_SIZE];
    struct appine_dbt_thread *evicted_threads[THREAD_POOL_SIZE];
    unsigned n = 0, nthreads = 0;
    pthread_mutex_lock(&pool.lock);
    while (pool.n)
        evicted[n++] = pool_take(pool.n - 1);
    while (pool.nthreads)
        evicted_threads[nthreads++] = pool.threads[--pool.nthreads];
    pthread_mutex_unlock(&pool.lock);
    for (unsigned i = 0; i < n; i++)
        release(evicted[i]);
    for (unsigned i = 0; i < nthreads; i++)
        release_thread(evicted_threads[i]);
    dbt_template_trim();
    dbt_trim_spare_cpus();
}

/* Take d's lock, recording whom this round's translations and invalidations are charged to. The
 * lock is always held only briefly (installing a block, invalidating a batch of blocks), so spin
 * for a while first rather than sleep and be woken again (tens of microseconds each time in a
 * virtual machine) */
static inline void lock_dbt(struct appine_dbt *d, struct appine_dbt_stats *st)
{
    dbt_lock(d, st);
}

static inline void unlock_dbt(struct appine_dbt *d)
{
    dbt_unlock(d);
}

unsigned appine_dbt_new_tag(struct appine_dbt *d)
{
    pthread_mutex_lock(&d->lock);
    unsigned tag = d->next_tag <= TAG_MAX ? d->next_tag++ : 0;
    pthread_mutex_unlock(&d->lock);
    return tag;
}

static int range_cmp(const void *a, const void *b)
{
    uint64_t x = ((const uint64_t *)a)[0], y = ((const uint64_t *)b)[0];
    return x < y ? -1 : x > y;
}

static struct shared_ranges *build_shared_ranges(const struct appine_dbt_source *s, size_t n)
{
    struct shared_ranges *r = malloc(sizeof(*r) + n * sizeof(r->r[0]));
    if (!r)
        return NULL;
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (!s[i].len || s[i].start + s[i].len < s[i].start)
            continue;
        r->r[k][0] = s[i].start;
        r->r[k][1] = s[i].start + s[i].len;
        k++;
    }
    if (k > 1)
        qsort(r->r, k, sizeof(r->r[0]), range_cmp);
    unsigned m = 0; /* merge overlapping and adjacent ones into one range */
    for (size_t i = 0; i < k; i++) {
        if (m && r->r[i][0] <= r->r[m - 1][1]) {
            if (r->r[i][1] > r->r[m - 1][1])
                r->r[m - 1][1] = r->r[i][1];
        } else {
            r->r[m][0] = r->r[i][0];
            r->r[m][1] = r->r[i][1];
            m++;
        }
    }
    r->n = m;
    return r;
}

void appine_dbt_share(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    struct shared_ranges *r = build_shared_ranges(s, n);
    if (!r) /* keep the old ranges: blocks outside them count as private, only less is shared */
        return;
    pthread_mutex_lock(&d->lock);
    r->older = d->shared;
    __atomic_store_n(&d->shared, r, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&d->lock);
}

/* Find the next attachment of this code-group member. Lock held. */
static struct appine_dbt_thread *find_tag(struct appine_dbt_thread *t, unsigned tag)
{
    while (t && t->tag != tag)
        t = t->next;
    return t;
}

/* A CPU can outlive both its attachment and its code cache (including reuse at the
 * same addresses). Rotate this opaque identity on attach and on every generation change. */
static uintptr_t new_jc_cookie(void)
{
    static uintptr_t next;
    uintptr_t cookie = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED);
    if (!cookie)
        abort();
    return cookie;
}

static struct appine_dbt_thread *attach_impl(struct appine_dbt *d, unsigned tag, bool private_only)
{
    if (private_only && !tag)
        return NULL;
    pthread_mutex_lock(&pool.lock);
    struct appine_dbt_thread *t = pool.nthreads ? pool.threads[--pool.nthreads] : NULL;
    pthread_mutex_unlock(&pool.lock);
    if (!t) {
        t = dbt_zalloc(sizeof(*t));
        if (!t)
            return NULL;
        t->rs = dbt_zalloc(APPINE_PAGE_SIZE); /* page-aligned, and so also 1 KB-aligned */
        t->xlate = malloc(sizeof(*t->xlate));
        t->scratch = dbt_zalloc((1 + PRETRANS_MAX) * MAX_BLOCK_WORDS * sizeof(*t->scratch));
        t->batch_scratch = dbt_zalloc(TEMPLATE_BATCH_MAX_HOST_WORDS * sizeof(*t->batch_scratch));
        t->probe = dbt_zalloc(sizeof(*t->probe)); /* TLB is over 100 KB; unused pages take no memory */
        t->defined = dbt_zalloc(DEFINED_CACHE * sizeof(*t->defined));
        t->leaf_reject = dbt_zalloc(LEAF_REJECT_SLOTS * sizeof(*t->leaf_reject));
        t->prep = dbt_zalloc(TEMPLATE_BATCH_MAX * sizeof(*t->prep));
        if (!t->rs || !t->xlate || !t->scratch || !t->batch_scratch || !t->probe || !t->defined ||
            !t->leaf_reject || !t->prep) {
            release_thread(t);
            return NULL;
        }
        /* t->probe is freshly dbt_zalloc'd (demand-zero with mmu == NULL and TLB_INVALID == 0),
         * so it already matches appine_cpu_init(t->probe, NULL) without faulting unused pages. */
    }
    t->d = d;
    t->tag = tag & TAG_MASK;
    t->private_only = private_only;
    t->cpu = NULL;
    t->parked = false;
    t->leaf_reject_d = NULL;
    t->stats = (struct appine_dbt_stats){0};
    t->jc_cookie = new_jc_cookie();
    lock_dbt(d, &t->stats);
    t->generation = d->generation;
    dbt_rs_reset(t);
    if (t->tag) {
        struct appine_dbt_thread *peer = find_tag(d->threads, t->tag);
        if (peer)
            __atomic_store_n(&peer->sole_tag, false, __ATOMIC_RELAXED);
        __atomic_store_n(&t->sole_tag, !peer, __ATOMIC_RELAXED);
    }
    d->had_peers = d->threads != NULL;
    t->next = d->threads;
    d->threads = t;
    __atomic_store_n(&d->nthreads, d->nthreads + 1, __ATOMIC_RELAXED);
    unlock_dbt(d);
    return t;
}

struct appine_dbt_thread *appine_dbt_attach(struct appine_dbt *d, unsigned tag)
{
    return attach_impl(d, tag, false);
}

struct appine_dbt_thread *appine_dbt_attach_private(struct appine_dbt *d, unsigned tag)
{
    return attach_impl(d, tag, true);
}

void appine_dbt_retire_tag(struct appine_dbt *d, unsigned tag)
{
    if (!d || !tag)
        return;
    tag &= TAG_MASK;
    lock_dbt(d, &d->spare_stats);
    if (!d->tagged_block_count) {
        unlock_dbt(d);
        return;
    }
    struct retire_batch batch = {.n = 0};
    bool overflow = false;
    size_t hi = d->tagged_block_hi < d->table_count ? d->tagged_block_hi : d->table_count;
    for (size_t i = d->tagged_block_lo; i < hi; i++) {
        struct block *b = &d->blocks[i];
        if (!b->code || b->tag != tag)
            continue;
        if (b->parked)
            dbt_kill_parked(d, b);
        else if (!dbt_retire_add(d, &batch, b, false))
            overflow = true;
    }
    dbt_retire_flush(d, &batch);
    if (overflow)
        dbt_request_flush(d);
    unlock_dbt(d);
}

size_t appine_dbt_relro_spans(struct appine_dbt *d, uint64_t *starts, uint64_t *lens, size_t cap)
{
    if (!d || !starts || !lens || !cap)
        return 0;
    lock_dbt(d, &d->spare_stats);
    size_t out = 0;
    const struct immutable_sources *ro = d->ro_immutable;
    if (ro) {
        for (unsigned i = 0; i < ro->n && out < cap; i++) {
            if (ro->s[i].id[2] == APPINE_DBT_RO_RELRO_FLAG) {
                starts[out] = ro->s[i].start;
                lens[out] = ro->s[i].len;
                out++;
            }
        }
    }
    unlock_dbt(d);
    return out;
}

void appine_dbt_detach(struct appine_dbt_thread *t)
{
    if (!t)
        return;
    struct appine_dbt *d = t->d;
    appine_guard_unbind_arena(&d->arena_ctx);
    lock_dbt(d, &d->spare_stats);
    for (struct appine_dbt_thread **p = &d->threads; *p; p = &(*p)->next) {
        if (*p == t) {
            *p = t->next;
            if (t->tag && !t->sole_tag) {
                struct appine_dbt_thread *peer = find_tag(d->threads, t->tag);
                if (peer && !find_tag(peer->next, t->tag))
                    __atomic_store_n(&peer->sole_tag, true, __ATOMIC_RELAXED);
            }
            t->npending_relinks = 0;
            /* The remaining thread may have saved guest pointers while this peer was active. */
            if (d->nthreads == 2)
                dbt_advance_inval_seq(d);
            __atomic_store_n(&d->nthreads, d->nthreads - 1, __ATOMIC_RELAXED);
            break;
        }
    }
    unlock_dbt(d);
    pthread_mutex_lock(&pool.lock);
    bool keep = pool.nthreads < THREAD_POOL_SIZE;
    if (keep)
        pool.threads[pool.nthreads++] = t;
    pthread_mutex_unlock(&pool.lock);
    if (!keep)
        release_thread(t);
}

void appine_dbt_flush(struct appine_dbt_thread *t)
{
    dbt_request_flush(t->d);
}

static inline void retire_tagged_block_locked(struct appine_dbt *d, struct retire_batch *batch,
                                              struct block *b, unsigned tag, uint64_t first,
                                              uint64_t last, bool *overflow)
{
    if (!b->code || b->tag != tag)
        return;
    uint64_t b_first = b->pc >> APPINE_PAGE_SHIFT;
    uint64_t b_last = (b->pc + 4ull * b->nguest - 1) >> APPINE_PAGE_SHIFT;
    if (b_last < first || b_first > last)
        return;
    if (b->parked)
        dbt_kill_parked(d, b);
    else if (!dbt_retire_add(d, batch, b, false))
        *overflow = true;
}

static void invalidate_private_only_locked(struct appine_dbt *d, unsigned tag, uint64_t start,
                                           uint64_t len)
{
    /* A private_only thread (relocating GNU_RELRO) only owns private `(pc, tag)` blocks: retire
     * overlapping blocks of its tag without tainting shared ro_immutable/immutable. */
    if (!len || !tag || !d->tagged_block_count)
        return;
    uint64_t end = start + len - 1;
    uint64_t first = start >> APPINE_PAGE_SHIFT;
    uint64_t last = end < start ? (UINT64_MAX >> APPINE_PAGE_SHIFT) : (end >> APPINE_PAGE_SHIFT);
    struct retire_batch batch = {.n = 0};
    bool overflow = false;
    if (end >= start && last - first < INVALIDATE_MAX_PAGES) {
        uint64_t scan_first = (first > 0 && d->cross_page_blocks > 0) ? first - 1 : first;
        for (uint64_t p = scan_first; p <= last; p++) {
            for (uint32_t idx = d->page_head[page_bucket(p)]; idx;) {
                struct block *b = &d->blocks[idx - 1];
                idx = b->next;
                retire_tagged_block_locked(d, &batch, b, tag, first, last, &overflow);
            }
        }
    } else {
        size_t hi = d->tagged_block_hi < d->table_count ? d->tagged_block_hi : d->table_count;
        for (size_t i = d->tagged_block_lo; i < hi; i++)
            retire_tagged_block_locked(d, &batch, &d->blocks[i], tag, first, last, &overflow);
    }
    dbt_retire_flush(d, &batch);
    if (overflow)
        dbt_request_flush(d);
}

void appine_dbt_invalidate(struct appine_dbt_thread *t, const struct appine_cpu *cpu, uint64_t start,
                           uint64_t len)
{
    struct appine_dbt *d = t->d;
    lock_dbt(d, &t->stats);
    if (UNLIKELY(t->private_only)) {
        invalidate_private_only_locked(d, t->tag, start, len);
        unlock_dbt(d);
        return;
    }
    dbt_invalidate_locked(d, cpu ? cpu->mmu : NULL, t->tag, start, len);
    unlock_dbt(d);
}

void appine_dbt_set_sources(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    pthread_mutex_lock(&d->lock);
    /* What does not fit is not recorded: blocks in unrecorded mappings are checked as usual */
    d->nsources = n < APPINE_DBT_SOURCES ? (unsigned)n : APPINE_DBT_SOURCES;
    memcpy(d->sources, s, d->nsources * sizeof(*s));
    pthread_mutex_unlock(&d->lock);
}

static int memop_cmp(const void *a, const void *b)
{
    uint64_t x = ((const struct appine_dbt_memop *)a)->pc;
    uint64_t y = ((const struct appine_dbt_memop *)b)->pc;
    return x < y ? -1 : x > y;
}

void appine_dbt_set_memops(struct appine_dbt *d, const struct appine_dbt_memop *ops, size_t n)
{
    if (!d)
        return;
    struct appine_dbt_memop sorted[APPINE_DBT_MEMOPS];
    unsigned count = 0;
    for (size_t i = 0; i < n && count < APPINE_DBT_MEMOPS; i++) {
        uint64_t pc = ops[i].pc;
        uint32_t kind = ops[i].kind;
        if (!kind || kind > APPINE_MEMOP_STRCMP || (pc & (3 | ~PC_MASK)))
            continue;
        sorted[count++] = (struct appine_dbt_memop){.pc = pc, .kind = kind, .reserved = 0};
    }
    if (count > 1) {
        qsort(sorted, count, sizeof(sorted[0]), memop_cmp);
        unsigned unique = 1;
        for (unsigned i = 1; i < count; i++) {
            if (sorted[i].pc != sorted[unique - 1].pc)
                sorted[unique++] = sorted[i];
        }
        count = unique;
    }
    struct memop_table *m = malloc(sizeof(*m) + count * sizeof(m->ops[0]));
    if (!m)
        return;
    m->n = count;
    if (count)
        memcpy(m->ops, sorted, count * sizeof(m->ops[0]));

    pthread_mutex_lock(&d->lock);
    struct memop_table *old = d->memops;
    unsigned old_n = old ? old->n : 0;
    if (old_n == count && (!count || memcmp(old->ops, m->ops, count * sizeof(m->ops[0])) == 0)) {
        pthread_mutex_unlock(&d->lock);
        free(m);
        return;
    }
    /* Publish the new table before retiring changed blocks so any thread retranslating a retired
     * block sees the updated registrations, and any in-flight R_INTERP at a removed PC sees NONE. */
    m->older = old;
    __atomic_store_n(&d->memops, m, __ATOMIC_RELEASE);
    d->st = &d->spare_stats;
    struct retire_batch r = {.n = 0};
    unsigned oi = 0, ni = 0;
    bool ok = true;
    while (ok && (oi < old_n || ni < count)) {
        uint64_t pc;
        if (oi < old_n && ni < count && old->ops[oi].pc == m->ops[ni].pc) {
            bool same = old->ops[oi].kind == m->ops[ni].kind;
            pc = m->ops[ni].pc;
            oi++;
            ni++;
            if (same)
                continue;
        } else if (ni >= count || (oi < old_n && old->ops[oi].pc < m->ops[ni].pc)) {
            pc = old->ops[oi++].pc;
        } else {
            pc = m->ops[ni++].pc;
        }
        ok = dbt_retire_pc(d, &r, pc);
        if (UNLIKELY(d->flushed_live))
            dbt_flushed_invalidate_pc_locked(d, pc);
    }
    if (!ok)
        dbt_request_flush(d);
    dbt_retire_flush(d, &r);
    pthread_mutex_unlock(&d->lock);
}

static int source_cmp(const void *a, const void *b)
{
    uint64_t x = ((const struct appine_dbt_source *)a)->start;
    uint64_t y = ((const struct appine_dbt_source *)b)->start;
    return x < y ? -1 : x > y;
}

static struct immutable_sources *build_immutable_sources(const struct appine_dbt_source *s,
                                                         size_t n)
{
    struct appine_dbt_source sorted[IMMUTABLE_MAX_SOURCES];
    unsigned count = 0;
    for (size_t i = 0; i < n && count < IMMUTABLE_MAX_SOURCES; i++) {
        uint64_t start = s[i].start, len = s[i].len;
        if (!start || !len || ((start | len) & PAGE_MASK) ||
            start >= (UINT64_C(1) << APPINE_VA_BITS) ||
            len > (UINT64_C(1) << APPINE_VA_BITS) - start)
            continue;
        sorted[count++] = s[i];
    }
    if (count > 1) {
        qsort(sorted, count, sizeof(sorted[0]), source_cmp);
        unsigned unique = 0;
        uint64_t prev_end = 0;
        for (unsigned i = 0; i < count; i++) {
            if (unique && sorted[i].start < prev_end)
                continue;
            sorted[unique++] = sorted[i];
            prev_end = sorted[i].start + sorted[i].len;
        }
        count = unique;
    }
    struct immutable_sources *imm = malloc(sizeof(*imm) + count * sizeof(imm->s[0]));
    if (!imm)
        return NULL;
    imm->older = NULL;
    imm->n = count;
    for (unsigned w = 0; w < IMMUTABLE_VALID_WORDS; w++) {
        uint64_t mask = 0;
        unsigned base = w * 64;
        if (base < count) {
            unsigned rem = count - base;
            mask = rem >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << rem) - 1);
        }
        atomic_init(&imm->valid[w], mask);
        atomic_init(&imm->used[w], 0);
    }
    if (count)
        memcpy(imm->s, sorted, count * sizeof(imm->s[0]));
    return imm;
}

/* Pre-size d->table when mapping large (> 16 MiB) immutable ELF text segments so cold startup
 * skips the initial table_rebuild() doublings and activates d->table_bloom from block #1 while
 * keeping early inserts L2-resident (capped at 2^16 slots = 1 MiB / 49,152 blocks; larger spaces
 * still double on demand without spraying 8 MiB of demand-zero faults across smaller children). */
#define ELF_RESERVE_MIN_BYTES (UINT64_C(16) << 20)
#define ELF_RESERVE_BYTES_PER_BLOCK 300u
#define ELF_RESERVE_MAX_BLOCKS ((size_t)3 << (16 - 2))

static void reserve_table_locked(struct appine_dbt *d, size_t min_blocks)
{
    if (min_blocks <= ((size_t)3 << TABLE_MIN_BITS) / 4)
        return;
    if (min_blocks > TABLE_LIMIT)
        min_blocks = TABLE_LIMIT;
    unsigned target = TABLE_MIN_BITS;
    while (target < TABLE_BITS && ((size_t)3 << target) / 4 < min_blocks)
        target++;
    if (!d->poisoned && !dbt_flush_pending_relaxed(d) && d->table->bits < target)
        dbt_table_resize(d, target);
}

void appine_dbt_set_immutable_sources(struct appine_dbt *d, const struct appine_dbt_source *s,
                                      size_t n)
{
    if (!d)
        return;
    struct immutable_sources *imm = build_immutable_sources(s, n);
    if (!imm)
        return;
    unsigned count = imm->n;
    uint64_t large_text = 0;
    for (unsigned i = 0; i < count; i++) {
        if (imm->s[i].len > ELF_RESERVE_MIN_BYTES)
            large_text += imm->s[i].len;
    }

    pthread_mutex_lock(&d->lock);
    struct immutable_sources *old = d->immutable;
    bool same = false;
    if (old && old->n == count &&
        (!count || memcmp(old->s, imm->s, count * sizeof(imm->s[0])) == 0)) {
        same = true;
        for (unsigned w = 0; w < IMMUTABLE_VALID_WORDS; w++) {
            if (atomic_load_explicit(&old->valid[w], memory_order_relaxed) !=
                atomic_load_explicit(&imm->valid[w], memory_order_relaxed)) {
                same = false;
                break;
            }
        }
    } else if (!old && count == 0) {
        same = true;
    }
    if (same) {
        pthread_mutex_unlock(&d->lock);
        free(imm);
        return;
    }
    imm->older = old;
    __atomic_store_n(&d->immutable, imm, __ATOMIC_RELEASE);
    dbt_advance_inval_seq(d);
    if (large_text) {
        size_t est = (size_t)(large_text / ELF_RESERVE_BYTES_PER_BLOCK);
        if (est > ELF_RESERVE_MAX_BLOCKS)
            est = ELF_RESERVE_MAX_BLOCKS;
        reserve_table_locked(d, est);
    }
    pthread_mutex_unlock(&d->lock);
}

static bool retire_dropped_ro_locked(struct appine_dbt *d, const struct immutable_sources *old,
                                     const uint64_t dropped[IMMUTABLE_VALID_WORDS])
{
    uint64_t ranges[IMMUTABLE_MAX_SOURCES][2];
    unsigned nranges = 0;
    bool retire_all = d->has_ro_cross_file || !old;
    if (!retire_all) {
        const uint64_t gap_pad =
            (uint64_t)(HEADER_FLAG_RO_GAP_MASK + 1u) << APPINE_PAGE_SHIFT;
        const struct immutable_sources *imm = d->immutable;
        for (unsigned i = 0; i < old->n; i++) {
            if (!((dropped[i >> 6] >> (i & 63)) & 1u))
                continue;
            if (old->s[i].id[2] == APPINE_DBT_RO_RELRO_FLAG) {
                /* GNU_RELRO sits after `.text`: retire all code ranges of the same `(dev, ino)`
                 * (falling back to `retire_all` if no matching immutable text range is found). */
                bool found_text = false;
                if (imm) {
                    for (unsigned k = 0; k < imm->n; k++) {
                        if (imm->s[k].id[0] != old->s[i].id[0] ||
                            imm->s[k].id[1] != old->s[i].id[1])
                            continue;
                        if (nranges >= IMMUTABLE_MAX_SOURCES) {
                            retire_all = true;
                            break;
                        }
                        ranges[nranges][0] = imm->s[k].start;
                        ranges[nranges][1] = imm->s[k].start + imm->s[k].len;
                        nranges++;
                        found_text = true;
                    }
                }
                if (!found_text || retire_all) {
                    retire_all = true;
                    break;
                }
                continue;
            }
            uint64_t start = old->s[i].start;
            uint64_t span = old->s[i].len;
            if (old->s[i].id[4] > span)
                span = old->s[i].id[4];
            if (span > UINT64_MAX - gap_pad || start > UINT64_MAX - (span + gap_pad) ||
                nranges >= IMMUTABLE_MAX_SOURCES) {
                retire_all = true;
                break;
            }
            ranges[nranges][0] = start;
            ranges[nranges][1] = start + span + gap_pad;
            nranges++;
        }
    }

    d->st = &d->spare_stats;
    struct retire_batch r = {.n = 0};
    bool ok = true;
    bool any_left = false;
    for (size_t i = 0; i < d->table_count; i++) {
        struct block *b = &d->blocks[i];
        if (!b->code || !b->ro_folded)
            continue;
        bool hit = retire_all;
        for (unsigned k = 0; !hit && k < nranges; k++) {
            if (b->pc >= ranges[k][0] && b->pc < ranges[k][1])
                hit = true;
        }
        if (!hit) {
            any_left = true;
            continue;
        }
        if (b->parked) {
            dbt_kill_parked(d, b);
        } else if (!dbt_retire_add(d, &r, b, false)) {
            ok = false;
            break;
        }
    }
    dbt_retire_flush(d, &r);
    if (UNLIKELY(d->flushed_live)) {
        if (retire_all) {
            dbt_flushed_invalidate_range_locked(d, 0, UINT64_MAX >> APPINE_PAGE_SHIFT);
        } else {
            for (unsigned k = 0; k < nranges; k++) {
                uint64_t first = ranges[k][0] >> APPINE_PAGE_SHIFT;
                uint64_t last = (ranges[k][1] - 1) >> APPINE_PAGE_SHIFT;
                dbt_flushed_invalidate_range_locked(d, first, last);
            }
        }
    }
    if (ok && !any_left) {
        d->has_ro_folded = false;
        d->has_ro_cross_file = false;
    }
    return ok;
}

int appine_dbt_set_ro_sources(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    if (!d)
        return 0;
    struct immutable_sources *next = build_immutable_sources(s, n);
    if (!next)
        return -1;
    unsigned count = next->n;

    pthread_mutex_lock(&d->lock);
    struct immutable_sources *old = d->ro_immutable;
    bool same = false;
    if (old && old->n == count &&
        (!count || memcmp(old->s, next->s, count * sizeof(next->s[0])) == 0)) {
        same = true;
        for (unsigned w = 0; w < IMMUTABLE_VALID_WORDS; w++) {
            if (atomic_load_explicit(&old->valid[w], memory_order_relaxed) !=
                atomic_load_explicit(&next->valid[w], memory_order_relaxed)) {
                same = false;
                break;
            }
        }
    } else if (!old && count == 0 && !d->has_ro_folded) {
        same = true;
    }
    if (same) {
        d->ro_pool_stale = false;
        pthread_mutex_unlock(&d->lock);
        free(next);
        return 0;
    }

    bool superset = true;
    uint64_t dropped[IMMUTABLE_VALID_WORDS] = {0};
    if (d->has_ro_folded) {
        if (!old) {
            superset = false;
        } else {
            for (unsigned i = 0; i < old->n; i++) {
                uint64_t bit = UINT64_C(1) << (i & 63);
                if (!(atomic_load_explicit(&old->used[i >> 6], memory_order_relaxed) & bit))
                    continue;
                if (!(atomic_load_explicit(&old->valid[i >> 6], memory_order_relaxed) & bit)) {
                    superset = false;
                    dropped[i >> 6] |= bit;
                    continue;
                }
                unsigned j = 0;
                const struct appine_dbt_source *e = immutable_source_find_range_mode(
                    next, old->s[i].start, old->s[i].len, true, &j);
                if (!e || !immutable_source_covers_same_file(e, old->s[i].start, old->s[i].len,
                                                             old->s[i].id)) {
                    superset = false;
                    dropped[i >> 6] |= bit;
                    continue;
                }
                atomic_fetch_or_explicit(&next->used[j >> 6], UINT64_C(1) << (j & 63),
                                         memory_order_relaxed);
            }
        }
    }

    next->older = old;
    __atomic_store_n(&d->ro_immutable, next, __ATOMIC_RELEASE);
    dbt_advance_inval_seq(d);
    int rc = 0;
    if (d->has_ro_folded && !superset) {
        if (d->ro_pool_stale || !retire_dropped_ro_locked(d, old, dropped)) {
            dbt_request_flush(d);
            rc = 1;
        }
    }
    d->ro_pool_stale = false;
    pthread_mutex_unlock(&d->lock);
    return rc;
}

void appine_dbt_reserve_table(struct appine_dbt *d, size_t min_blocks)
{
    if (!d || min_blocks <= ((size_t)3 << TABLE_MIN_BITS) / 4)
        return;
    pthread_mutex_lock(&d->lock);
    reserve_table_locked(d, min_blocks);
    pthread_mutex_unlock(&d->lock);
}

void appine_dbt_cancel_bg_prewarm(struct appine_dbt *d)
{
    if (!d)
        return;
    atomic_store_explicit(&d->bg_cancel, true, memory_order_release);
}

void appine_dbt_seal_startup(struct appine_dbt *d)
{
    if (!d)
        return;
    atomic_store_explicit(&d->startup_sealed, true, memory_order_release);
}

#define MEMOP_MAX_BYTES (UINT64_C(64) << 20)

struct memop_span {
    uint8_t *hp;
    uint64_t len;
    uintptr_t pte;
    bool is_super;
};

static bool memop_translate_span(const struct appine_mmu *mmu, uint64_t addr, uint32_t prot,
                                 struct memop_span *out)
{
    bool is_super = false;
    uintptr_t pte = appine_mmu_lookup_super(mmu, addr, &is_super);
    if (!(pte & PTE_PROT_MASK) || (pte & prot) != prot)
        return false;
    uintptr_t base = pte & ~(uintptr_t)PAGE_MASK;
    uint64_t off = is_super ? (addr & MMU_SUPER_MASK) : (addr & PAGE_MASK);
    out->hp = (uint8_t *)(base + off);
    out->len = (is_super ? MMU_SUPER_SIZE : APPINE_PAGE_SIZE) - off;
    out->pte = pte;
    out->is_super = is_super;
    return true;
}

static uint8_t *memop_translate_span_back(const struct appine_mmu *mmu, uint64_t end_addr,
                                          uint32_t prot, uint64_t *span_out)
{
    uint64_t last = end_addr - 1;
    bool is_super = false;
    uintptr_t pte = appine_mmu_lookup_super(mmu, last, &is_super);
    if (!(pte & PTE_PROT_MASK) || (pte & prot) != prot)
        return NULL;
    uintptr_t base = pte & ~(uintptr_t)PAGE_MASK;
    if (is_super) {
        uint64_t off = last & MMU_SUPER_MASK;
        *span_out = off + 1;
        return (uint8_t *)(base + off + 1);
    }
    uint64_t off = last & PAGE_MASK;
    *span_out = off + 1;
    return (uint8_t *)(base + off + 1);
}

static bool memop_check_range(const struct appine_mmu *mmu, uint64_t addr, uint64_t n, uint32_t prot)
{
    if (n == 0)
        return true;
    if (addr + n < addr)
        return false;
    uint64_t cur = addr, rem = n;
    while (rem > 0) {
        struct memop_span sp;
        if (!memop_translate_span(mmu, cur, prot, &sp))
            return false;
        if (sp.len >= rem)
            return true;
        cur += sp.len;
        rem -= sp.len;
    }
    return true;
}

static inline void memop_warm_tlb_pte(struct appine_cpu *c, uint64_t raw_va, uint32_t access,
                                      uintptr_t pte, bool is_super)
{
    /* Only warm untagged 48-bit VAs so the TLB tag matches inline checks (emit_refill stores
     * top-byte tags in the TLB tag and folds them into the addend). */
    if ((raw_va >> APPINE_VA_BITS) == 0 && pte)
        appine_tlb_fill_from_pte(c, raw_va, access, pte, is_super);
}

static bool exec_memop(struct appine_cpu *c, uint32_t kind)
{
    if (UNLIKELY(c->nwatch != 0))
        return false;
    const struct appine_mmu *mmu = c->mmu;
    switch (kind) {
    case APPINE_MEMOP_MEMSET: {
        uint64_t raw_dst = c->x[0], dst = untag(raw_dst), n = c->x[2];
        int val = (int)(c->x[1] & 0xff);
        if (n > MEMOP_MAX_BYTES)
            return false;
        if (n == 0)
            return true;
        if (dst + n < dst)
            return false;
        struct memop_span first;
        if (!memop_translate_span(mmu, dst, APPINE_PROT_WRITE, &first))
            return false;
        if (LIKELY(first.len >= n)) {
            memset(first.hp, val, n);
            memop_warm_tlb_pte(c, raw_dst, APPINE_ACCESS_WRITE, first.pte, first.is_super);
            return true;
        }
        if (!memop_check_range(mmu, dst + first.len, n - first.len, APPINE_PROT_WRITE))
            return false;
        memset(first.hp, val, first.len);
        uint64_t cur = dst + first.len, rem = n - first.len;
        while (rem > 0) {
            struct memop_span sp;
            if (UNLIKELY(!memop_translate_span(mmu, cur, APPINE_PROT_WRITE, &sp)))
                return false;
            uint64_t chunk = sp.len < rem ? sp.len : rem;
            memset(sp.hp, val, chunk);
            cur += chunk;
            rem -= chunk;
        }
        memop_warm_tlb_pte(c, raw_dst, APPINE_ACCESS_WRITE, first.pte, first.is_super);
        return true;
    }
    case APPINE_MEMOP_MEMCPY:
    case APPINE_MEMOP_MEMMOVE: {
        uint64_t raw_dst = c->x[0], raw_src = c->x[1];
        uint64_t dst = untag(raw_dst), src = untag(raw_src), n = c->x[2];
        if (n > MEMOP_MAX_BYTES)
            return false;
        if (n == 0)
            return true;
        if (dst + n < dst || src + n < src)
            return false;
        struct memop_span d0, s0;
        if (!memop_translate_span(mmu, dst, APPINE_PROT_WRITE, &d0) ||
            !memop_translate_span(mmu, src, APPINE_PROT_READ, &s0))
            return false;
        if (LIKELY(d0.len >= n && s0.len >= n)) {
            if (dst != src)
                memmove(d0.hp, s0.hp, n);
            memop_warm_tlb_pte(c, raw_dst, APPINE_ACCESS_WRITE, d0.pte, d0.is_super);
            if (dst != src)
                memop_warm_tlb_pte(c, raw_src, APPINE_ACCESS_READ, s0.pte, s0.is_super);
            return true;
        }
        if ((d0.len < n && !memop_check_range(mmu, dst + d0.len, n - d0.len, APPINE_PROT_WRITE)) ||
            (s0.len < n && !memop_check_range(mmu, src + s0.len, n - s0.len, APPINE_PROT_READ)))
            return false;
        if (dst == src) {
            memop_warm_tlb_pte(c, raw_dst, APPINE_ACCESS_WRITE, d0.pte, d0.is_super);
            return true;
        }
        if (dst > src && dst < src + n) {
            uint64_t rem = n;
            while (rem > 0) {
                uint64_t d_span = 0, s_span = 0;
                uint8_t *dh_end = memop_translate_span_back(mmu, dst + rem, APPINE_PROT_WRITE, &d_span);
                uint8_t *sh_end = memop_translate_span_back(mmu, src + rem, APPINE_PROT_READ, &s_span);
                if (UNLIKELY(!dh_end || !sh_end))
                    return false;
                uint64_t chunk = d_span < s_span ? d_span : s_span;
                if (chunk > rem)
                    chunk = rem;
                memmove(dh_end - chunk, sh_end - chunk, chunk);
                rem -= chunk;
            }
        } else {
            uint64_t chunk0 = d0.len < s0.len ? d0.len : s0.len;
            if (chunk0 > n)
                chunk0 = n;
            memmove(d0.hp, s0.hp, chunk0);
            uint64_t d_cur = dst + chunk0, s_cur = src + chunk0, rem = n - chunk0;
            uint8_t *dh = d0.hp + chunk0, *sh = s0.hp + chunk0;
            uint64_t d_rem = d0.len - chunk0, s_rem = s0.len - chunk0;
            while (rem > 0) {
                if (d_rem == 0) {
                    struct memop_span ds;
                    if (UNLIKELY(!memop_translate_span(mmu, d_cur, APPINE_PROT_WRITE, &ds)))
                        return false;
                    dh = ds.hp;
                    d_rem = ds.len;
                }
                if (s_rem == 0) {
                    struct memop_span ss;
                    if (UNLIKELY(!memop_translate_span(mmu, s_cur, APPINE_PROT_READ, &ss)))
                        return false;
                    sh = ss.hp;
                    s_rem = ss.len;
                }
                uint64_t chunk = d_rem < s_rem ? d_rem : s_rem;
                if (chunk > rem)
                    chunk = rem;
                memmove(dh, sh, chunk);
                dh += chunk;
                sh += chunk;
                d_rem -= chunk;
                s_rem -= chunk;
                d_cur += chunk;
                s_cur += chunk;
                rem -= chunk;
            }
        }
        memop_warm_tlb_pte(c, raw_dst, APPINE_ACCESS_WRITE, d0.pte, d0.is_super);
        memop_warm_tlb_pte(c, raw_src, APPINE_ACCESS_READ, s0.pte, s0.is_super);
        return true;
    }
    case APPINE_MEMOP_MEMCMP: {
        uint64_t raw_a = c->x[0], raw_b = c->x[1];
        uint64_t a_cur = untag(raw_a), b_cur = untag(raw_b), rem = c->x[2];
        if (rem > MEMOP_MAX_BYTES)
            return false;
        uintptr_t a0_pte = 0, b0_pte = 0;
        bool a0_super = false, b0_super = false;
        uint8_t *ah = NULL, *bh = NULL;
        uint64_t a_rem = 0, b_rem = 0;
        while (rem > 0) {
            if (a_rem == 0) {
                struct memop_span as;
                if (UNLIKELY(!memop_translate_span(mmu, a_cur, APPINE_PROT_READ, &as)))
                    return false;
                if (!a0_pte) {
                    a0_pte = as.pte;
                    a0_super = as.is_super;
                }
                ah = as.hp;
                a_rem = as.len;
            }
            if (b_rem == 0) {
                struct memop_span bs;
                if (UNLIKELY(!memop_translate_span(mmu, b_cur, APPINE_PROT_READ, &bs)))
                    return false;
                if (!b0_pte) {
                    b0_pte = bs.pte;
                    b0_super = bs.is_super;
                }
                bh = bs.hp;
                b_rem = bs.len;
            }
            uint64_t chunk = a_rem < b_rem ? a_rem : b_rem;
            if (chunk > rem)
                chunk = rem;
            int r = memcmp(ah, bh, chunk);
            if (r != 0) {
                memop_warm_tlb_pte(c, raw_a, APPINE_ACCESS_READ, a0_pte, a0_super);
                memop_warm_tlb_pte(c, raw_b, APPINE_ACCESS_READ, b0_pte, b0_super);
                c->x[0] = (uint64_t)(int64_t)r;
                return true;
            }
            ah += chunk;
            bh += chunk;
            a_rem -= chunk;
            b_rem -= chunk;
            a_cur += chunk;
            b_cur += chunk;
            rem -= chunk;
        }
        memop_warm_tlb_pte(c, raw_a, APPINE_ACCESS_READ, a0_pte, a0_super);
        memop_warm_tlb_pte(c, raw_b, APPINE_ACCESS_READ, b0_pte, b0_super);
        c->x[0] = 0;
        return true;
    }
    case APPINE_MEMOP_MEMCHR: {
        uint64_t base = c->x[0], start = untag(base), cur = start, total = c->x[2];
        int ch = (int)(c->x[1] & 0xff);
        /* Scan up to MEMOP_MAX_BYTES even when callers pass SIZE_MAX (e.g., musl strnlen); only
         * fall back to guest code if the budget is exhausted without finding a match. */
        uint64_t rem = total > MEMOP_MAX_BYTES ? MEMOP_MAX_BYTES : total;
        uintptr_t pte0 = 0;
        bool super0 = false;
        while (rem > 0) {
            struct memop_span sp;
            if (UNLIKELY(!memop_translate_span(mmu, cur, APPINE_PROT_READ, &sp)))
                return false;
            if (!pte0) {
                pte0 = sp.pte;
                super0 = sp.is_super;
            }
            uint64_t chunk = sp.len < rem ? sp.len : rem;
            uint8_t *f = (uint8_t *)memchr(sp.hp, ch, chunk);
            if (f) {
                memop_warm_tlb_pte(c, base, APPINE_ACCESS_READ, pte0, super0);
                c->x[0] = base + (cur - start) + (uint64_t)(f - sp.hp);
                return true;
            }
            cur += chunk;
            rem -= chunk;
        }
        if (total > MEMOP_MAX_BYTES)
            return false;
        memop_warm_tlb_pte(c, base, APPINE_ACCESS_READ, pte0, super0);
        c->x[0] = 0;
        return true;
    }
    case APPINE_MEMOP_STRLEN: {
        uint64_t raw_s = c->x[0], start = untag(raw_s), cur = start, rem = MEMOP_MAX_BYTES;
        uintptr_t pte0 = 0;
        bool super0 = false;
        while (rem > 0) {
            struct memop_span sp;
            if (UNLIKELY(!memop_translate_span(mmu, cur, APPINE_PROT_READ, &sp)))
                return false;
            if (!pte0) {
                pte0 = sp.pte;
                super0 = sp.is_super;
            }
            uint64_t chunk = sp.len < rem ? sp.len : rem;
            uint8_t *f = (uint8_t *)memchr(sp.hp, 0, chunk);
            if (f) {
                memop_warm_tlb_pte(c, raw_s, APPINE_ACCESS_READ, pte0, super0);
                c->x[0] = (cur - start) + (uint64_t)(f - sp.hp);
                return true;
            }
            cur += chunk;
            rem -= chunk;
        }
        return false;
    }
    case APPINE_MEMOP_STRNCMP:
    case APPINE_MEMOP_STRCMP: {
        bool bounded = kind == APPINE_MEMOP_STRNCMP;
        uint64_t raw_a = c->x[0], raw_b = c->x[1];
        uint64_t a_cur = untag(raw_a), b_cur = untag(raw_b);
        uint64_t total = bounded ? c->x[2] : MEMOP_MAX_BYTES;
        uint64_t rem = total > MEMOP_MAX_BYTES ? MEMOP_MAX_BYTES : total;
        uintptr_t a0_pte = 0, b0_pte = 0;
        bool a0_super = false, b0_super = false;
        uint8_t *ah = NULL, *bh = NULL;
        uint64_t a_rem = 0, b_rem = 0;
        while (rem > 0) {
            if (a_rem == 0) {
                struct memop_span as;
                if (UNLIKELY(!memop_translate_span(mmu, a_cur, APPINE_PROT_READ, &as)))
                    return false;
                if (!a0_pte) {
                    a0_pte = as.pte;
                    a0_super = as.is_super;
                }
                ah = as.hp;
                a_rem = as.len;
            }
            if (b_rem == 0) {
                struct memop_span bs;
                if (UNLIKELY(!memop_translate_span(mmu, b_cur, APPINE_PROT_READ, &bs)))
                    return false;
                if (!b0_pte) {
                    b0_pte = bs.pte;
                    b0_super = bs.is_super;
                }
                bh = bs.hp;
                b_rem = bs.len;
            }
            uint64_t chunk = a_rem < b_rem ? a_rem : b_rem;
            if (chunk > rem)
                chunk = rem;
            uint8_t *za = (uint8_t *)memchr(ah, 0, chunk);
            uint64_t span = za ? (uint64_t)(za - ah) + 1 : chunk;
            int r = memcmp(ah, bh, span);
            if (r != 0 || za) {
                memop_warm_tlb_pte(c, raw_a, APPINE_ACCESS_READ, a0_pte, a0_super);
                memop_warm_tlb_pte(c, raw_b, APPINE_ACCESS_READ, b0_pte, b0_super);
                c->x[0] = r != 0 ? (uint64_t)(int64_t)r : 0;
                return true;
            }
            ah += chunk;
            bh += chunk;
            a_rem -= chunk;
            b_rem -= chunk;
            a_cur += chunk;
            b_cur += chunk;
            rem -= chunk;
        }
        if (!bounded || total > MEMOP_MAX_BYTES)
            return false;
        memop_warm_tlb_pte(c, raw_a, APPINE_ACCESS_READ, a0_pte, a0_super);
        memop_warm_tlb_pte(c, raw_b, APPINE_ACCESS_READ, b0_pte, b0_super);
        c->x[0] = 0;
        return true;
    }
    default:
        return false;
    }
}

void appine_dbt_trust(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    pthread_mutex_lock(&d->lock);
    d->ntrusted = 0;
    for (size_t i = 0; d->stale && i < n; i++) {
        for (unsigned j = 0; j < d->nsources; j++) {
            if (!memcmp(&s[i], &d->sources[j], sizeof(*s)) && d->ntrusted < APPINE_DBT_SOURCES) {
                d->trusted[d->ntrusted][0] = s[i].start;
                d->trusted[d->ntrusted][1] = s[i].start + s[i].len;
                d->ntrusted++;
                break;
            }
        }
    }
    /* What was recorded is used only once: it is recorded again when this address space stops
     * being used. All of it is recorded as parkable ranges (recheck) */
    for (unsigned j = 0; j < d->nsources; j++) {
        d->parkable[j][0] = d->sources[j].start;
        d->parkable[j][1] = d->sources[j].start + d->sources[j].len;
    }
    d->nparkable = d->stale ? d->nsources : 0;
    d->nsources = 0;
    pthread_mutex_unlock(&d->lock);
}

/* Retire every tag-0 block and trace outside either sorted `ranges` (when non-NULL) or `s[0..n)`.
 * Returns false if stub space ran out and a full flush was requested. Lock held. */
static bool retire_outside_locked(struct appine_dbt *d, const struct shared_ranges *ranges,
                                  const struct appine_dbt_source *s, size_t n)
{
    dbt_advance_inval_seq(d);
    d->st = &d->spare_stats; /* the previous thread holding the lock may have detached already */
    struct retire_batch rb = {.n = 0};
    bool ok = true;
    for (size_t i = 0; i < d->table_count; i++) {
        struct block *b = &d->blocks[i];
        if (!b->code || b->tag || b->trace) /* private blocks are found only by their member */
            continue;
        uint64_t end = b->pc + (uint64_t)b->nguest * 4;
        bool inside = false;
        if (ranges) {
            inside = shared_ranges_contains(ranges, b->pc, end);
        } else {
            for (size_t j = 0; j < n && !inside; j++)
                inside = b->pc >= s[j].start && end <= s[j].start + s[j].len;
        }
        if (inside)
            continue;
        if (b->parked) {
            dbt_kill_parked(d, b);
        } else if (!dbt_retire_add(d, &rb, b, false)) {
            ok = false;
            break;
        }
    }
    if (ok) {
        ok = ranges ? dbt_trace_retire_outside_ranges(d, ranges, &rb)
                    : dbt_trace_retire_outside(d, s, n, &rb);
    }
    if (UNLIKELY(d->flushed_live))
        dbt_flushed_retire_outside_locked(d, ranges, s, n);
    if (!ok)
        dbt_request_flush(d);
    dbt_retire_flush(d, &rb);
    return ok;
}

void appine_dbt_retire_outside(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    pthread_mutex_lock(&d->lock);
    retire_outside_locked(d, NULL, s, n);
    pthread_mutex_unlock(&d->lock);
}

int appine_dbt_unshare(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    struct shared_ranges *r = build_shared_ranges(s, n);
    if (!r)
        return -1;
    pthread_mutex_lock(&d->lock);
    r->older = d->shared;
    __atomic_store_n(&d->shared, r, __ATOMIC_RELEASE);
    bool ok = retire_outside_locked(d, r, NULL, 0);
    pthread_mutex_unlock(&d->lock);
    return ok ? 0 : 1;
}

/* Stop and wait for another thread to finish a full flush. Lock held, released while waiting */
static void park(struct appine_dbt *d, struct appine_dbt_thread *self)
{
    self->parked = true;
    while (dbt_is_flushing_acquire(d) && !d->poisoned)
        pthread_cond_wait(&d->flushed, &d->lock);
    self->parked = false;
}

/* Whether a thread other than self is in dbt_run and not stopped in park. Lock held */
static bool others_running(const struct appine_dbt *d, const struct appine_dbt_thread *self)
{
    if (d->bg_prewarm_active)
        return true;
    for (const struct appine_dbt_thread *t = d->threads; t; t = t->next)
        if (t != self && !t->parked && __atomic_load_n(&t->cpu, __ATOMIC_SEQ_CST))
            return true;
    return false;
}

/*
 * Full flush: kick the other threads in dbt_run, wait until they have all stopped (park) or left
 * dbt_run, then flush. Entered and returned with the lock held; the lock is released while
 * waiting so that other threads can reach park. If a thread is already doing it, stop along with
 * the others and wait for it.
 *
 * flushing is set before looking at each thread's cpu, and a thread registers its cpu before
 * looking at flushing: either this side kicks it, or it sees flushing and stops by itself. While
 * waiting, each thread's cpu and parked are checked with the lock held: parked only changes under
 * the lock, and a stopped thread does not leave before the flush ends.
 *
 * Previously two shared counters (threads in dbt_run, stopped threads) were changed atomically on
 * every entry into and exit from dbt_run: when several threads of one address space entered and
 * left often (every system call is one), that cache line bounced between cores, and with 8
 * threads reading the clock at the same time each read went from 94 ns to 844 ns. Now entry and
 * exit only write the thread's own cpu.
 */
static void flush_world(struct appine_dbt *d, struct appine_dbt_thread *self)
{
    if (dbt_flush_flags_relaxed(d) & DBT_FLUSHING) {
        park(d, self);
        return;
    }
    dbt_set_flushing(d);
    for (struct appine_dbt_thread *t = d->threads; t; t = t->next) {
        struct appine_cpu *c = __atomic_load_n(&t->cpu, __ATOMIC_SEQ_CST);
        if (t != self && c)
            appine_cpu_kick(c);
    }
    while (others_running(d, self)) {
        unlock_dbt(d);
        sched_yield();
        lock_dbt(d, &self->stats);
    }
    if (dbt_flush_flags_relaxed(d) & DBT_FLUSH_WANTED)
        dbt_flushed_free_locked(d);
    else
        dbt_flushed_save_locked(d);
    dbt_flush_locked(d);
    dbt_clear_flushing(d);
    pthread_cond_broadcast(&d->flushed);
}

/* The guest changed code in the page containing `addr` (ic ivau): invalidate the blocks in it
 * whose instruction words changed */
void dbt_code_changed(struct appine_dbt_thread *t, const struct appine_cpu *c, uint64_t addr)
{
    lock_dbt(t->d, &t->stats);
    dbt_invalidate_locked(t->d, c->mmu, t->tag, addr & ~(uint64_t)PAGE_MASK, APPINE_PAGE_SIZE);
    unlock_dbt(t->d);
}

static inline void code_changed(struct appine_dbt_thread *t, const struct appine_cpu *c, uint64_t addr)
{
    dbt_code_changed(t, c, addr);
}

/*
 * Whether modifying a conditional branch (B.cond, CBZ/CBNZ, TBZ/TBNZ) is safe under aarch64 CMODX:
 * conditional branches are not among the instructions CMODX allows to be modified concurrently
 * with execution.
 * - Shared blocks (tag == 0, LINK_SHARED) can be executed by every thread attached to d (including
 *   threads of other code-group members), so relinking requires being the sole attached thread on
 *   the entire instance.
 * - Private blocks (tag != 0, !LINK_SHARED) are only visible in d->table and linkable by threads
 *   with the same tag, so relinking only requires being the sole attached thread of t->tag.
 * A lock-free check is a hint to queue a relink. Recheck under d->lock and complete icache
 * sync before unlocking, while the set of attachments is stable.
 */
static bool can_relink_branch(const struct appine_dbt *d, const struct appine_dbt_thread *t,
                              bool shared)
{
    if (shared || !t->tag)
        return __atomic_load_n(&d->nthreads, __ATOMIC_RELAXED) == 1;
    return __atomic_load_n(&t->sole_tag, __ATOMIC_RELAXED);
}

/* Retirement also patches code[ENTRY_CHECK_WORDS]. At that site the CAS replaces only
 * the original unlinked B, preserving any forwarding branch installed by retirement. */
static inline void patch_stub(const struct appine_dbt *d, uint32_t *site, uint32_t b, bool at_entry)
{
    dbt_patch_stub(d, site, b, at_entry);
}

/* Only B -> B is published lazily. If this thread still executed an already-patched stub,
 * complete cache maintenance so the old instruction cannot keep causing dispatcher exits. */
static void patch_existing_link(const struct appine_dbt *d, uint32_t *site, const uint32_t *target,
                                bool at_entry)
{
    uint32_t b = enc_b((intptr_t)target - (intptr_t)site);
    if (__atomic_load_n(site, __ATOMIC_RELAXED) == b) {
        dbt_sync_range(d, site, site + 1);
    } else {
        patch_stub(d, site, b, at_entry);
        dbt_publish_link(d, site);
    }
}

/* Lock held. The caller syncs every rewritten instruction before unlocking. */
static void drain_relinks(struct appine_dbt_thread *t, struct syncs *sync)
{
    struct appine_dbt *d = t->d;
    if (t->generation == d->generation && t->pending_retire_gen == d->retire_gen) {
        for (unsigned i = 0; i < t->npending_relinks; i++) {
            const struct pending_relink *r = &t->pending_relinks[i];
            if (can_relink_branch(d, t, r->shared) && dbt_relink_word(d, r->branch, r->target))
                dbt_sync_add(sync, r->branch, r->branch + 1);
        }
    }
    t->npending_relinks = 0;
}

/* The stub already reaches target. Keep conditional shortcuts across syscalls until an install
 * can sync them with new code, or bound the wait and storage by syncing one full batch. */
static void queue_relink(struct appine_dbt_thread *t, uint32_t *branch, const uint32_t *target,
                         bool shared, uint64_t retire_gen)
{
    if (t->pending_retire_gen != retire_gen) {
        t->npending_relinks = 0;
        t->pending_retire_gen = retire_gen;
    }
    t->pending_relinks[t->npending_relinks++] = (struct pending_relink){branch, target, shared};
    if (t->npending_relinks == PENDING_RELINK_CAP) {
        struct syncs sync;
        sync.n = 0;
        lock_dbt(t->d, &t->stats);
        drain_relinks(t, &sync);
        dbt_sync_all(t->d, &sync);
        unlock_dbt(t->d);
    }
}

#define PRETRANS_MAX_HOST 512
#define PRETRANS_MAX_RELOCS 128
#define PRETRANS_MAX_LINKS 32
/* Cap speculative multithreaded pre-translation to small/medium code footprints so large binaries
 * (e.g. Firefox's libxul.so) do not fill the code cache with untaken cold branch targets. */
#define PRETRANS_MAX_CACHE_WORDS ((size_t)(4u << 20) / 4)
#define PRETRANS_MAX_BLOCKS 8192
#define PRETRANS_DA_MAX_CACHE_WORDS ((size_t)(8u << 20) / 4)
#define PRETRANS_DA_MAX_BLOCKS 16384

/*
 * When post-publication conditional-branch relinking is disallowed (nthreads > 1 under CMODX),
 * pre-translate up to PRETRANS_MAX same-page conditional branch targets before installing the
 * main block so dbt_link_block can relink its conditional branches directly while
 * still invisible to other threads. Each result has its own thread-owned scratch slice.
 */
static unsigned pretranslate_cond_targets(struct appine_dbt_thread *t, struct appine_cpu *c)
{
    struct appine_dbt *d = t->d;
    struct prep *p = t->prep;
    if (p->nhost > PRETRANS_MAX_HOST || p->nrelocs > PRETRANS_MAX_RELOCS ||
        p->nlinks > PRETRANS_MAX_LINKS)
        return 0;
    size_t max_words = d->direct_arena_base ? PRETRANS_DA_MAX_CACHE_WORDS : PRETRANS_MAX_CACHE_WORDS;
    size_t max_blocks = d->direct_arena_base ? PRETRANS_DA_MAX_BLOCKS : PRETRANS_MAX_BLOCKS;
    if (__atomic_load_n(&d->used_words, __ATOMIC_RELAXED) > max_words ||
        __atomic_load_n(&d->table_count, __ATOMIC_RELAXED) > max_blocks)
        return 0;
    uint64_t page = p->pc >> APPINE_PAGE_SHIFT;
    if (__atomic_load_n(&d->page_parked[page_bucket(page)], __ATOMIC_RELAXED))
        return 0;

    uint64_t targets[PRETRANS_MAX];
    unsigned ntargets = 0;
    for (unsigned i = 0; i < p->nlinks && ntargets < PRETRANS_MAX; i++) {
        const struct link *l = &p->links[i];
        if (l->branch == NO_BRANCH || l->pc == p->pc || (l->pc >> APPINE_PAGE_SHIFT) != page)
            continue;
        bool dup = false;
        for (unsigned k = 0; k < ntargets; k++)
            if (targets[k] == l->pc)
                dup = true;
        if (dup)
            continue;
        unsigned tmp_found;
        if (dbt_table_lookup(d, c, l->pc, &tmp_found))
            continue;
        targets[ntargets++] = l->pc;
    }

    unsigned prepared = 0;
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    for (unsigned k = 0; k < ntargets; k++) {
        unsigned slot = 1 + prepared;
        if (prepare_block(t, c, targets[k], slot, &view, t->scratch + slot * MAX_BLOCK_WORDS,
                          MAX_BLOCK_WORDS, false, NULL))
            prepared++;
    }
    return prepared;
}

static inline bool batch_pcs_has(const uint64_t *pcs, unsigned n, uint64_t pc)
{
    for (unsigned j = 0; j < n; j++) {
        if (pcs[j] == pc)
            return true;
    }
    return false;
}

static inline unsigned prep_uncond_links(const struct prep *p, uint64_t out[2])
{
    if (p->nlinks == 1) {
        out[0] = p->links[0].pc;
        return 1;
    }
    out[0] = p->links[1].pc;
    out[1] = p->links[0].pc;
    return 2;
}

/*
 * Extract up to 2 safe direct-branch successor PCs for template/live batching:
 * - For live blocks, `follow_kind` is precomputed in `prepare_block()` with zero instruction
 *   re-scanning and covers both straight-line and pure folded if/else diamonds ending in `B`/`BL`.
 * - For template hits (`PREP_FOLLOW_UNKNOWN`), classify via `dbt_block_has_cond_branch()`,
 *   matching `dbt_mapped_stage_locked`.
 */
static unsigned prep_follow_targets(const struct prep *p, bool allow_fallthrough, uint64_t out[2])
{
    if (!p->nlinks)
        return 0;
    if (!allow_fallthrough && p->follow_kind != PREP_FOLLOW_UNKNOWN)
        return p->follow_kind == PREP_FOLLOW_UNCOND ? prep_uncond_links(p, out) : 0;
    bool has_cond = dbt_block_has_cond_branch(p->words, p->nguest);
    if (!has_cond && p->nlinks <= 2) {
        for (unsigned i = 0; i < p->nlinks; i++) {
            if (p->links[i].branch != NO_BRANCH)
                return 0;
        }
        return prep_uncond_links(p, out);
    }
    if (allow_fallthrough && has_cond) {
        uint64_t fall_pc = p->pc + (uint64_t)p->nguest * 4;
        if ((fall_pc >> APPINE_PAGE_SHIFT) == (p->pc >> APPINE_PAGE_SHIFT)) {
            for (unsigned i = 0; i < p->nlinks; i++) {
                if (p->links[i].branch == NO_BRANCH && p->links[i].pc == fall_pc) {
                    out[0] = fall_pc;
                    return 1;
                }
            }
        }
    }
    return 0;
}

struct batch_filter_ctx {
    const struct shared_ranges *shared; /* non-NULL only when t->tag != 0 */
    const struct immutable_sources *imm; /* non-NULL for live batching */
    const struct memop_table *memops;    /* hoisted when imm != NULL */
    const uint64_t *bloom;               /* hoisted d->table_bloom */
    uint64_t hint_lo;                    /* [hint_lo, hint_hi): validated immutable text_source */
    uint64_t hint_hi;
    bool has_parked;
};

/* Filter up to 2 successor PCs against shared/parked/duplicate/immutable/memop gates and d->table
 * (Bloom-filtered with cold-miss write prefetch). */
static unsigned filter_batch_candidates(struct appine_dbt_thread *t, struct appine_cpu *c,
                                        const struct batch_filter_ctx *fctx,
                                        const uint64_t *batch_pcs, const uint64_t f[2],
                                        unsigned nf, uint64_t cur_pc, unsigned nbatch,
                                        unsigned max_batch, uint64_t cand[2])
{
    struct appine_dbt *d = t->d;
    unsigned max_cand = max_batch - nbatch;
    uint64_t pre[2];
    unsigned npre = 0;
    for (unsigned i = 0; i < nf; i++) {
        uint64_t pc = f[i];
        if (!pc || pc == cur_pc || (pc & (3 | ~PC_MASK)))
            continue;
        if (fctx->shared && !shared_ranges_contains(fctx->shared, pc, pc + 1))
            continue;
        if (UNLIKELY(fctx->has_parked) &&
            __atomic_load_n(&d->page_parked[page_bucket(pc >> APPINE_PAGE_SHIFT)],
                            __ATOMIC_RELAXED))
            continue;
        if (fctx->imm) {
            if (!(pc >= fctx->hint_lo && pc < fctx->hint_hi) &&
                !immutable_source_contains(fctx->imm, pc))
                continue;
            if (UNLIKELY(find_memop_in(fctx->memops, pc) != APPINE_MEMOP_NONE))
                continue;
        }
        if (batch_pcs_has(batch_pcs, nbatch, pc) || (npre && pre[0] == pc))
            continue;
        pre[npre++] = pc;
    }
    if (!npre)
        return 0;

    unsigned ncand = 0;
    const uint64_t *bloom = fctx->bloom;
    /* Bracket only the short table-filter loop so table_publish never waits on translation/locks. */
    __atomic_store_n(&c->dbt_lookup_seq, c->dbt_lookup_seq + 1, __ATOMIC_SEQ_CST);
    const struct table *table = __atomic_load_n(&d->table, __ATOMIC_SEQ_CST);
    for (unsigned i = 0; i < npre && ncand < max_cand; i++) {
        uint64_t pc = pre[i];
        if (bloom && !dbt_table_bloom_might_contain(bloom, pc)) {
            __builtin_prefetch(&table->slots[table_index(table, pc)], 1, 1);
            cand[ncand++] = pc;
            continue;
        }
        unsigned tmp_found;
        if (dbt_table_find_for(table, pc, c->dbt_tag, &tmp_found))
            continue;
        cand[ncand++] = pc;
    }
    __atomic_store_n(&c->dbt_lookup_seq, c->dbt_lookup_seq + 1, __ATOMIC_RELEASE);
    return ncand;
}

static bool prepare_batch_peer(struct appine_dbt_thread *t, struct appine_cpu *c, uint64_t pc,
                               unsigned slot, struct exec_span_view *view, bool template_only,
                               size_t *host_used, bool *scratch_tail_used)
{
    if (template_only) {
        if (!prepare_block(t, c, pc, slot, view, t->batch_scratch + *host_used,
                           TEMPLATE_BATCH_MAX_HOST_WORDS - *host_used, true, NULL))
            return false;
        *host_used += t->prep[slot].nhost;
        return true;
    }
    /* Live prepare_block requires a full MAX_BLOCK_WORDS buffer. Write peer 1 straight into
     * t->batch_scratch (size MAX_BLOCK_WORDS = 4096) with zero copy; write later peers into
     * unused t->scratch slice 1 and pack into t->batch_scratch when they fit (otherwise keep
     * the oversized final peer in slice 1 and stop expanding). */
    uint32_t *dst = slot == 1 ? t->batch_scratch : t->scratch + MAX_BLOCK_WORDS;
    if (!prepare_block(t, c, pc, slot, view, dst, MAX_BLOCK_WORDS, false, NULL))
        return false;
    struct prep *peer = &t->prep[slot];
    if (slot == 1) {
        *host_used = peer->nhost;
    } else if (*host_used + peer->nhost <= TEMPLATE_BATCH_MAX_HOST_WORDS) {
        memcpy(t->batch_scratch + *host_used, dst, peer->nhost * 4);
        peer->host = t->batch_scratch + *host_used;
        *host_used += peer->nhost;
    } else {
        *scratch_tail_used = true;
    }
    return true;
}

/*
 * Collect up to TEMPLATE_BATCH_MAX - 1 peer blocks starting from `t->prep[0]` into `t->prep[1..]`
 * so `install_batch()` stages, cross-links, and icache-syncs the batch in one shot:
 * - `template_only == true`: fetch existing templates along unconditional chains and same-page
 *   conditional fallthroughs (`TEMPLATE_BATCH_HEADROOM_WORDS`).
 * - `template_only == false`: live-translate verified immutable unconditional chains (including
 *   pure folded `if/else` diamonds) with `LIVE_BATCH_HEADROOM_WORDS`.
 */
static unsigned collect_prep_batch(struct appine_dbt_thread *t, struct appine_cpu *c,
                                   struct exec_span_view *view, bool template_only)
{
    struct appine_dbt *d = t->d;
    const struct prep *main = &t->prep[0];
    uint64_t follow0[2] = {0, 0};
    unsigned nfollow0 = 0;
    if (template_only) {
        if (main->tag || !(nfollow0 = prep_follow_targets(main, true, follow0)))
            return 0;
    } else {
        if (main->tag || !main->verified_immutable || main->memop_kind != APPINE_MEMOP_NONE ||
            main->follow_kind != PREP_FOLLOW_UNCOND)
            return 0;
        nfollow0 = prep_uncond_links(main, follow0);
    }

    size_t headroom = template_only ? TEMPLATE_BATCH_HEADROOM_WORDS : LIVE_BATCH_HEADROOM_WORDS;
    if (dbt_cache_avail_words(d) < headroom ||
        __atomic_load_n(&d->table_count, __ATOMIC_RELAXED) + TEMPLATE_BATCH_MAX > TABLE_LIMIT ||
        (!template_only &&
         __atomic_load_n(&d->words_used, __ATOMIC_RELAXED) +
                 (size_t)TEMPLATE_BATCH_MAX * MAX_BLOCK_INSNS >
             WORDS_LIMIT))
        return 0;

    uint64_t hint_lo = !template_only && main->text_source ? main->text_source->start : 0;
    uint64_t hint_hi = !template_only && main->text_source ? hint_lo + main->text_source->len : 0;
    struct batch_filter_ctx fctx = {
        .shared = t->tag ? main->shared : NULL,
        .imm = template_only ? NULL : main->immutable,
        .memops = template_only ? NULL : __atomic_load_n(&d->memops, __ATOMIC_ACQUIRE),
        .bloom = __atomic_load_n(&d->table_bloom, __ATOMIC_ACQUIRE),
        .hint_lo = hint_lo,
        .hint_hi = hint_hi,
        .has_parked = __atomic_load_n(&d->nparked, __ATOMIC_RELAXED) != 0,
    };
    uint64_t batch_pcs[TEMPLATE_BATCH_MAX];
    batch_pcs[0] = main->pc;

    unsigned nbatch = 1;
    unsigned head = 0;
    size_t host_used = 0;
    bool scratch_tail_used = false;
    while (head < nbatch && nbatch < TEMPLATE_BATCH_MAX && !scratch_tail_used &&
           host_used < TEMPLATE_BATCH_MAX_HOST_WORDS) {
        const struct prep *cur = &t->prep[head];
        uint64_t f[2];
        unsigned nf;
        if (head == 0) {
            f[0] = follow0[0];
            f[1] = follow0[1];
            nf = nfollow0;
        } else if (!template_only && !cur->verified_immutable) {
            head++;
            continue;
        } else {
            nf = prep_follow_targets(cur, template_only, f);
        }
        head++;
        if (!nf)
            continue;
        uint64_t cand[2];
        unsigned ncand = filter_batch_candidates(t, c, &fctx, batch_pcs, f, nf, cur->pc, nbatch,
                                                 TEMPLATE_BATCH_MAX, cand);
        for (unsigned k = 0; k < ncand && nbatch < TEMPLATE_BATCH_MAX && !scratch_tail_used &&
                             host_used < TEMPLATE_BATCH_MAX_HOST_WORDS;
             k++) {
            if (!template_only &&
                UNLIKELY(dbt_flush_pending_relaxed(d) ||
                         atomic_load_explicit(&d->inval_seq, memory_order_relaxed) !=
                             main->inval_seq))
                return nbatch - 1;
            if (prepare_batch_peer(t, c, cand[k], nbatch, view, template_only, &host_used,
                                   &scratch_tail_used)) {
                batch_pcs[nbatch] = cand[k];
                nbatch++;
            }
        }
    }
    return nbatch - 1;
}

static inline uint32_t *abort_staged_and_return(struct appine_dbt *d,
                                                struct staged_profs *staged_profs, uint32_t *ret)
{
    dbt_trace_abort_staged_locked(d, staged_profs);
    return ret;
}

static void record_direct_stats(struct appine_dbt_stats *st, const struct dbt_disk_record *e)
{
    st->blocks++;
    st->blocks_shared++;
    st->insns += e->nguest;
    st->insns_copied += e->copied;
    st->insns_remapped += e->remapped;
    st->insns_memory += e->memory;
    st->insns_fallback += e->fallback;
    st->insns_grouped += e->grouped;
    if (e->flags & RECORD_FLAG_FAST_LOOP)
        st->fast_loops++;
}

static void publish(struct appine_dbt *d, const struct prep *p, uint32_t *code)
{
    dbt_perf_map(code, p->nhost * 4, p->pc);
    struct block *b = dbt_table_insert(d, p->pc, p->tag, code, p->words, p->nguest, p->nhost);
    if (p->fast_loop) {
        b->fast_loop = 1;
        dbt_no_prof_bloom_add(d, p->pc);
    }
    if (p->from_disk)
        b->from_disk = 1;
    if (p->ro_folded) {
        b->ro_folded = 1;
        d->has_ro_folded = true;
        if (p->ro_cross_file)
            d->has_ro_cross_file = true;
        ro_immutable_mark_used_locked(d->ro_immutable, p->ro_used_mask);
    }
}

/*
 * Fast path for verified immutable mapped `.dbt` hits: enters and returns holding `d->lock`.
 * Stages `main` (and up to TEMPLATE_BATCH_MAX - 1 unconditional or same-page fallthrough peers)
 * straight from the mapped `.dbt` image into `d->cache` with a single host-code copy, zero
 * `t->scratch`/`p->relocs` bounce, and zero `memcmp`. Returns NULL to fall back to prepare_block()
 * on a mapped-template miss, NEED_FLUSH/STALE on flush or race, or the installed code pointer.
 */
static uint32_t *install_mapped_direct(struct appine_dbt_thread *t, struct appine_cpu *c,
                                       bool alone, struct syncs *sync, unsigned *found,
                                       struct fresh *staged_out, unsigned *nstaged_out)
{
    struct appine_dbt *d = t->d;
    const struct immutable_sources *imm = d->immutable;
    const struct immutable_sources *ro_imm = d->ro_immutable;
    if (!imm || !imm->n || (t->tag && !in_shared(d, c->pc)) ||
        find_memop(d, c->pc) != APPINE_MEMOP_NONE || dbt_nogroup_bloom_hit(d, c->pc))
        return NULL;
    if ((d->table_count == TABLE_LIMIT || d->words_used + MAX_BLOCK_INSNS > WORDS_LIMIT ||
         d->table_occupied >= ((size_t)3 << d->table->bits) / 4) &&
        !dbt_make_table_room(d, MAX_BLOCK_INSNS))
        return NEED_FLUSH;

    uint64_t inval_seq = atomic_load_explicit(&d->inval_seq, memory_order_relaxed);
    const struct shared_ranges *shared = d->shared;
    const struct memop_table *memops = d->memops;
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    size_t cursor = d->used_words;
    size_t cold_a_before = d->cold_a_words, cold_b_before = d->cold_b_words;

    struct mapped_stage_out outs[TEMPLATE_BATCH_MAX];
    struct fresh staged[TEMPLATE_BATCH_MAX];
    struct staged_profs staged_profs = {.n = 0};
    struct staged_profs *prof_list = alone ? NULL : &staged_profs;
    const struct mapped_template_image *hint_m = NULL;
    /* Hold one template shard lock across the entire batch: templates.mapped[] is only mutated
     * under dbt_template_lock_all() (all 64 shards), so one shard lock keeps it immutable while
     * avoiding per-peer lock/guard overhead and repeating immutable_source_matches(). */
    pthread_mutex_t *shard_lock = dbt_template_lock_shard(c->pc);
    if (!dbt_mapped_stage_locked(d, t, c->mmu, imm, ro_imm, c->pc, &view, &cursor, true,
                                 d->cache_words, 0, WORDS_LIMIT - d->words_used, alone, prof_list,
                                 &hint_m, &t->prep[0], &outs[0])) {
        dbt_template_unlock_shard(shard_lock);
        return outs[0].need_flush ? NEED_FLUSH : NULL;
    }

    size_t start_w = (size_t)(outs[0].code - d->cache);
    size_t arena_end = dbt_cache_arena_end(d, start_w);
    staged[0] = (struct fresh){&t->prep[0], outs[0].code};
    uint64_t batch_pcs[TEMPLATE_BATCH_MAX];
    batch_pcs[0] = t->prep[0].pc;
    unsigned nbatch = 1;
    unsigned total_guest = t->prep[0].nguest;
    size_t total_cold = (size_t)t->prep[0].nlinks * COLD_STUB_WORDS;

    if (outs[0].nfollow > 0 && dbt_cache_avail_words(d) >= TEMPLATE_BATCH_HEADROOM_WORDS &&
        d->table_count + TEMPLATE_BATCH_MAX <= TABLE_LIMIT) {
        size_t max_words = cursor + TEMPLATE_BATCH_MAX_HOST_WORDS;
        if (max_words > arena_end)
            max_words = arena_end;
        unsigned head = 0;
        while (head < nbatch && nbatch < TEMPLATE_BATCH_MAX && cursor < max_words) {
            const struct mapped_stage_out *cur_out = &outs[head];
            uint64_t cur_pc = batch_pcs[head];
            head++;
            for (unsigned i = 0;
                 i < cur_out->nfollow && nbatch < TEMPLATE_BATCH_MAX && cursor < max_words; i++) {
                uint64_t lpc = cur_out->follow[i];
                if (!lpc || lpc == cur_pc || (lpc & (3 | ~PC_MASK)))
                    continue;
                if (t->tag && !in_shared(d, lpc))
                    continue;
                if ((d->nparked && d->page_parked[page_bucket(lpc >> APPINE_PAGE_SHIFT)]) ||
                    find_memop_in(memops, lpc) != APPINE_MEMOP_NONE ||
                    dbt_nogroup_bloom_hit(d, lpc))
                    continue;
                if (batch_pcs_has(batch_pcs, nbatch, lpc))
                    continue;
                unsigned tmp_found;
                if (dbt_table_find_locked(d, lpc, c->dbt_tag, &tmp_found))
                    continue;
                if (!table_fits(d, nbatch + 1, total_guest + 1))
                    break;
                size_t rem_guest = WORDS_LIMIT - d->words_used - total_guest;
                size_t peer_lim = arena_end > total_cold ? arena_end - total_cold : 0;
                if (dbt_mapped_stage_locked(d, t, c->mmu, imm, ro_imm, lpc, &view, &cursor, false,
                                            max_words, peer_lim, rem_guest, alone, prof_list,
                                            &hint_m, &t->prep[nbatch], &outs[nbatch])) {
                    staged[nbatch] = (struct fresh){&t->prep[nbatch], outs[nbatch].code};
                    batch_pcs[nbatch] = lpc;
                    total_guest += t->prep[nbatch].nguest;
                    total_cold += (size_t)t->prep[nbatch].nlinks * COLD_STUB_WORDS;
                    nbatch++;
                }
            }
        }
    }
    dbt_template_unlock_shard(shard_lock);

    if (!outs[0].linked) {
        __atomic_store_n(&d->used_words, cursor, __ATOMIC_RELAXED);
        d->cold_reserve = total_cold;
        for (unsigned i = 0; i < nbatch; i++) {
            const struct prep *p = staged[i].prep;
            dbt_link_block(d, staged[i].code, p->pc, 0, p->links, p->nlinks, staged, nbatch, t,
                           alone && i == 0 && !p->fast_loop, true, prof_list);
        }
        d->cold_reserve = 0;
    }

    *found = 0;
    /* In !alone mode, any newly created profiling trampolines are marked TRACE_PROF_STAGING so
     * peers ignore them until we relock after this single unlocked icache sync. */
    dbt_sync_cache_span(d, sync, start_w, d->used_words);
    dbt_sync_cold_span(d, sync, cold_a_before, cold_b_before);
    if (alone) {
        for (unsigned i = 0; i < nbatch; i++)
            record_direct_stats(&t->stats, &outs[i].rec);
        memcpy(staged_out, staged, nbatch * sizeof(*staged_out));
        *nstaged_out = nbatch;
        return staged[0].code;
    }

    uint64_t generation = d->generation;
    unlock_dbt(d);
    dbt_sync_all(d, sync);
    lock_dbt(d, &t->stats);
    if (t->npending_relinks) {
        drain_relinks(t, sync);
        dbt_sync_all(d, sync);
    }
    if (dbt_flush_pending_relaxed(d) || d->generation != generation)
        return d->generation == generation ? abort_staged_and_return(d, &staged_profs, STALE)
                                           : STALE;
    uint32_t *winner = dbt_table_find_locked(d, c->pc, t->tag, found);
    if (winner)
        return abort_staged_and_return(d, &staged_profs, winner);
    if (atomic_load_explicit(&d->inval_seq, memory_order_relaxed) != inval_seq ||
        d->shared != shared || d->immutable != imm || d->ro_immutable != ro_imm ||
        d->memops != memops)
        return abort_staged_and_return(d, &staged_profs, STALE);
    if (!dbt_make_table_room(d, staged[0].prep->nguest))
        return abort_staged_and_return(d, &staged_profs, NEED_FLUSH);

    struct exec_span_view check_view = EXEC_SPAN_VIEW_INIT;
    if (!table_fits(d, nbatch, total_guest))
        return abort_staged_and_return(d, &staged_profs, STALE);
    for (unsigned i = 0; i < nbatch; i++) {
        const struct prep *p = staged[i].prep;
        unsigned tmp_found;
        if ((i > 0 && dbt_table_find_locked(d, p->pc, 0, &tmp_found)) ||
            !exec_pages_valid(c->mmu, p->pc, p->nguest, &check_view))
            return abort_staged_and_return(d, &staged_profs, STALE);
    }

    dbt_trace_commit_staged_locked(d, &staged_profs);
    for (unsigned i = 1; i < nbatch; i++) {
        record_direct_stats(&t->stats, &outs[i].rec);
        publish(d, staged[i].prep, staged[i].code);
    }
    record_direct_stats(&t->stats, &outs[0].rec);
    *found = 0;
    publish(d, staged[0].prep, staged[0].code);
    return staged[0].code;
}

/* A speculative peer is useful only if its key is still absent and its snapshot is current. */
static inline bool can_publish_peer(const struct appine_dbt *d, const struct appine_mmu *mmu,
                                    const struct prep *p, bool alone, struct exec_span_view *view)
{
    unsigned tag;
    return !dbt_table_find_locked(d, p->pc, p->tag, &tag) &&
           valid_prep(d, mmu, p, alone, view);
}

/* Enter and return holding d->lock. Stages `main` and up to `nspec` peers contiguously, links
 * them mutually against both the batch and the live table, and syncs the batch in one shot. */
static uint32_t *install_batch(struct appine_dbt_thread *t, const struct appine_mmu *mmu,
                               unsigned nspec, bool alone, struct syncs *sync, unsigned *found,
                               struct fresh *staged_out, unsigned *nstaged_out)
{
    struct appine_dbt *d = t->d;
    const struct prep *main = t->prep;
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    if (!valid_prep(d, mmu, main, alone, &view))
        return STALE;
    size_t main_cold = (size_t)main->nlinks * COLD_STUB_WORDS;
    size_t nf_now = d->direct_arena_base
                        ? atomic_load_explicit(&d->arena_fault_count, memory_order_relaxed)
                        : 0;
    size_t nfx_now = d->direct_arena_base
                         ? atomic_load_explicit(&d->arena_fast_fixup_count, memory_order_relaxed)
                         : 0;
    if (!dbt_cache_fits_need(d, d->used_words, main->nhost, main_cold) ||
        !dbt_make_table_room(d, main->nguest) ||
        (d->direct_arena_base &&
         (nf_now + main->nfaults > ARENA_FAULT_MAX ||
          nfx_now + main->nfast_fixups > ARENA_FAST_FIXUP_MAX)))
        return NEED_FLUSH;

    size_t start_w = dbt_cache_next_cursor_need(d, d->used_words, main->nhost, main_cold);
    size_t arena_end = dbt_cache_arena_end(d, start_w);
    struct fresh staged[TEMPLATE_BATCH_MAX];
    staged[0] = (struct fresh){main, NULL};
    unsigned total_blocks = 1;
    size_t total_host = main->nhost;
    size_t total_cold = main_cold;
    unsigned total_guest = main->nguest;
    size_t total_faults = main->nfaults;
    size_t total_fixups = main->nfast_fixups;
    for (unsigned k = 1; k <= nspec && total_blocks < TEMPLATE_BATCH_MAX; k++) {
        const struct prep *p = &t->prep[k];
        size_t p_cold = (size_t)p->nlinks * COLD_STUB_WORDS;
        if (!can_publish_peer(d, mmu, p, alone, &view) ||
            total_host + p->nhost + total_cold + p_cold > arena_end - start_w ||
            !table_fits(d, total_blocks + 1, total_guest + p->nguest) ||
            (d->direct_arena_base &&
             (nf_now + total_faults + p->nfaults > ARENA_FAULT_MAX ||
              nfx_now + total_fixups + p->nfast_fixups > ARENA_FAST_FIXUP_MAX)))
            continue;
        staged[total_blocks++] = (struct fresh){p, NULL};
        total_host += p->nhost;
        total_cold += p_cold;
        total_guest += p->nguest;
        total_faults += p->nfaults;
        total_fixups += p->nfast_fixups;
    }

    size_t cursor = dbt_cache_alloc_words_need(d, total_host, total_cold);
    start_w = cursor;
    size_t cold_a_before = d->cold_a_words, cold_b_before = d->cold_b_words;
    for (unsigned i = 0; i < total_blocks; i++) {
        uint32_t *code = d->cache + cursor;
        staged[i].code = code;
        cursor += staged[i].prep->nhost;
        copy_and_reloc(d, code, staged[i].prep);
    }
    /* Append Direct Arena fault-recovery entries immediately after monotonic block allocation
     * under d->lock so `d->arena_faults[0..arena_fault_count]` stays strictly sorted by
     * `host_word_off` even across concurrent multithreaded unlocked syncs. */
    if (d->direct_arena_base && total_faults) {
        for (unsigned i = 0; i < total_blocks; i++)
            dbt_append_arena_faults_locked(d, staged[i].code, staged[i].prep);
    }

    struct staged_profs staged_profs = {.n = 0};
    struct staged_profs *prof_list = (alone || t->private_only) ? NULL : &staged_profs;
    unsigned link_priv = t->private_only ? TAG_PRIVATE_BIT : 0u;
    d->cold_reserve = total_cold;
    for (unsigned i = 0; i < total_blocks; i++) {
        const struct prep *p = staged[i].prep;
        dbt_link_block(d, staged[i].code, p->pc, p->tag | link_priv, p->links, p->nlinks, staged,
                       total_blocks, t->private_only ? NULL : t,
                       alone && i == 0 && !p->fast_loop && !t->private_only, true, prof_list);
    }
    d->cold_reserve = 0;

    *found = main->tag;
    dbt_sync_cache_span(d, sync, start_w, d->used_words);
    dbt_sync_cold_span(d, sync, cold_a_before, cold_b_before);
    if (alone) {
        memcpy(staged_out, staged, total_blocks * sizeof(*staged_out));
        *nstaged_out = total_blocks;
        return staged[0].code; /* caller includes live patches in the sync, then publishes all */
    }

    uint64_t generation = d->generation;
    for (;;) {
        unlock_dbt(d);
        /* Our registered cpu is active and unparked. flush_world cannot recycle these addresses
         * until we reach park or leave dbt_run. The ranges in sync are still unpublished. */
        dbt_sync_all(d, sync);
        lock_dbt(d, &t->stats);
        if (t->npending_relinks) {
            drain_relinks(t, sync);
            dbt_sync_all(d, sync);
        }
        if (dbt_flush_pending_relaxed(d) || d->generation != generation)
            return d->generation == generation ? abort_staged_and_return(d, &staged_profs, STALE)
                                               : STALE;

        uint32_t *winner = dbt_table_find_locked(d, main->pc, dbt_thread_lookup_tag(t), found);
        if (winner)
            return abort_staged_and_return(d, &staged_profs, winner);
        struct exec_span_view check_view = EXEC_SPAN_VIEW_INIT;
        if (!valid_prep(d, mmu, main, false, &check_view))
            return abort_staged_and_return(d, &staged_profs, STALE);
        if (!dbt_make_table_room(d, main->nguest))
            return abort_staged_and_return(d, &staged_profs, NEED_FLUSH);

        bool all_ok = table_fits(d, total_blocks, total_guest);
        for (unsigned i = 1; all_ok && i < total_blocks; i++)
            all_ok = can_publish_peer(d, mmu, staged[i].prep, false, &check_view);
        if (all_ok) {
            dbt_trace_commit_staged_locked(d, &staged_profs);
            for (unsigned i = 1; i < total_blocks; i++)
                publish(d, staged[i].prep, staged[i].code);
            *found = main->tag;
            publish(d, main, staged[0].code);
            return staged[0].code;
        }

        /* A direct edge to a discarded peer would bypass future retirement. Discard all peers,
         * abort any peer-referencing staged trampolines, rebuild main's exits against the live
         * table alone, and re-sync once (final retry). */
        dbt_trace_abort_staged_locked(d, &staged_profs);
        if (!dbt_cold_fits_arena_locked(d, staged[0].code, main_cold))
            return NEED_FLUSH;
        total_blocks = 1;
        total_guest = main->nguest;
        copy_and_reloc(d, staged[0].code, main);
        size_t tb = d->used_words;
        size_t r_cold_a = d->cold_a_words, r_cold_b = d->cold_b_words;
        d->cold_reserve = main_cold;
        dbt_link_block(d, staged[0].code, main->pc, main->tag | link_priv, main->links,
                       main->nlinks, NULL, 0, t->private_only ? NULL : t, false, true,
                       t->private_only ? NULL : &staged_profs);
        d->cold_reserve = 0;
        dbt_sync_add(sync, staged[0].code, staged[0].code + main->nhost);
        if (d->used_words > tb)
            dbt_sync_cache_span(d, sync, tb, d->used_words);
        dbt_sync_cold_span(d, sync, r_cold_a, r_cold_b);
    }
}

static void bind_jump_cache(struct appine_dbt_thread *t, struct appine_cpu *c)
{
    if (!dbt_cpu_has_clean_tail(c))
        dbt_clear_jump_cache(c);
    /* Zero hashes only to slot 0. Its sentinel 5 hashes to slot 1, so even raw
     * misaligned or tagged targets cannot hit an empty entry. */
    struct appine_cpu_jc_ext *ext = dbt_cpu_jc_ext(c);
    dbt_jc_mark_used(ext, 0);
    ext->slots[0].pc = 5;
    ext->cookie = t->jc_cookie;
    c->dbt_jump_cache = DBT_JC_DIRTY(c);
}

static void service_flush(struct appine_dbt_thread *t)
{
    struct appine_dbt *d = t->d;
    lock_dbt(d, &t->stats);
    uint32_t flags = dbt_flush_flags_relaxed(d);
    if (flags & DBT_FLUSHING)
        park(d, t);
    else if (flags & DBT_FLUSH_WANTED)
        flush_world(d, t);
    unlock_dbt(d);
}

static bool catch_up_generation(struct appine_dbt_thread *t)
{
    uint64_t generation = __atomic_load_n(&t->d->generation, __ATOMIC_ACQUIRE);
    if (LIKELY(t->generation == generation))
        return false;
    t->generation = generation;
    t->npending_relinks = 0;
    dbt_rs_reset(t);
    t->jc_cookie = new_jc_cookie();
    return true;
}

/* A caller-owned ABI prefix participates in flushes and ic ivau through Tier 0. */
static enum appine_exit dbt_run_abi_fallback(struct appine_dbt_thread *t, struct appine_cpu *c)
{
    for (;;) {
        if (UNLIKELY(dbt_flush_pending(t->d)))
            service_flush(t);
        catch_up_generation(t);
        enum appine_exit r = appine_cpu_run_unguarded(c);
        if (r == APPINE_EXIT_CODE) {
            code_changed(t, c, c->fault_addr);
            continue;
        }
        if (r == APPINE_EXIT_KICK && dbt_flush_pending(t->d))
            continue;
        return r;
    }
}

static enum appine_exit dbt_run(void *ctx, struct appine_cpu *c)
{
    struct appine_dbt_thread *t = ctx;
    struct appine_dbt *d = t->d;
    if (UNLIKELY(!dbt_cpu_has_tail(c)))
        return dbt_run_abi_fallback(t, c);
    uint64_t (*enter)(struct appine_cpu *, uint32_t *) =
        (uint64_t(*)(struct appine_cpu *, uint32_t *))(uintptr_t)d->enter;
    uint32_t *patch_site = NULL, *patch_branch_site = NULL;
    uint64_t patch_generation = 0, patch_retire_gen = 0;
    bool patch_forward = false, patch_shared = false, patch_at_entry = false,
         patch_no_prof = false, patch_fp_live = false;
    bool fill_jump_cache = false;

    /* Model ERET -> BranchAddr(ELR_EL1) on entry to guest code (TBI0). */
    c->pc = untag_pc(c->pc);
    if (UNLIKELY(d->stale)) {
        lock_dbt(d, &t->stats);
        if (d->stale)
            dbt_recheck(d, c);
        unlock_dbt(d);
    }
    struct appine_cpu_jc_ext *ext = dbt_cpu_jc_ext(c);
    struct dbt_slot *jc = ext->slots;
    if (UNLIKELY(!dbt_cpu_has_dirty_tail(c) || ext->cookie != t->jc_cookie))
        bind_jump_cache(t, c);
    c->dbt_tag = dbt_thread_lookup_tag(t);
    if (((uintptr_t)c->dbt_rs & ~(uintptr_t)((1u << RS_SHIFT) - 1)) != (uintptr_t)t->rs)
        c->dbt_rs = t->rs;
    for (;;) {
        /* Someone wants a full flush: stop along with the others, or do it ourselves */
        if (UNLIKELY(dbt_flush_pending(d))) {
            service_flush(t);
            patch_site = NULL;
        }
        if (UNLIKELY(catch_up_generation(t)))
            bind_jump_cache(t, c);
        if (UNLIKELY(__atomic_load_n(&c->pending, __ATOMIC_RELAXED)) &&
            __atomic_exchange_n(&c->pending, 0, __ATOMIC_ACQUIRE)) {
            clear_exclusive(c);
            return APPINE_EXIT_KICK;
        }
        if (UNLIKELY(c->nwatch != 0 && d->direct_arena_base)) {
            /* Hardware watchpoints active: step via Tier 0 soft-MMU so watchpoints never miss
             * without translating or installing new blocks on each step. */
            patch_site = NULL;
            appine_sync_dit(c);
            enum appine_exit r = appine_interp_step(c);
            if (r == APPINE_EXIT_CODE)
                code_changed(t, c, c->fault_addr);
            else if (r != APPINE_EXIT_NONE)
                return r;
            continue;
        }

        /* Sample before lookup and execution: a block may be retired while still running,
         * before its old conditional side exit reaches the dispatcher. */
        uint64_t retire_gen = __atomic_load_n(&d->retire_gen, __ATOMIC_ACQUIRE);
        unsigned found = 0; /* shared blocks cannot link to private blocks (LINK_SHARED) */
        uint32_t *code = NULL;
        bool jc_hit = false;
        if (!patch_site) {
            /* On syscall re-entry, probe the CPU jump cache before
             * dbt_table_lookup, skipping SEQ_CST dbt_lookup_seq and shared d->table probe on hits.
             * Full flushes rotate the cookie. Retired blocks exit via their forwarding stubs. */
            const struct dbt_slot *js = &jc[jc_index(c->pc)];
            if (LIKELY(js->pc == c->pc && js->code != NULL)) {
                code = js->code;
                jc_hit = true;
            } else {
                fill_jump_cache = true;
            }
        }
        if (!code)
            code = dbt_table_lookup(d, c, c->pc, &found);
        if (!code && !t->private_only &&
            __atomic_load_n(&d->page_parked[page_bucket(c->pc >> APPINE_PAGE_SHIFT)],
                            __ATOMIC_RELAXED)) {
            lock_dbt(d, &t->stats);
            if (!dbt_flush_pending_relaxed(d)) {
                code = dbt_table_find_for(d->table, c->pc, dbt_thread_lookup_tag(t), &found);
                if (!code) {
                    dbt_revive(d, c, c->pc);
                    code = dbt_table_find_for(d->table, c->pc, dbt_thread_lookup_tag(t), &found);
                }
            }
            unlock_dbt(d);
        }
        if (!code) {
            struct syncs sync;
            sync.n = 0;
            struct fresh staged[TEMPLATE_BATCH_MAX];
            unsigned nstaged = 0;
            bool publish_alone = false;
            bool alone = false;
            bool need_retry = false;

            /* Fast path: stage verified immutable mapped `.dbt` templates straight into d->cache
             * under d->lock -> single shard lock, avoiding t->scratch/p->relocs double-copies. */
            const struct immutable_sources *imm = __atomic_load_n(&d->immutable, __ATOMIC_ACQUIRE);
            if (!d->direct_arena_base && !(c->pc & (3 | ~PC_MASK)) && !t->private_only &&
                dbt_mapped_might_contain(c->pc) && (!t->tag || in_shared(d, c->pc)) &&
                immutable_source_contains(imm, c->pc) &&
                find_memop(d, c->pc) == APPINE_MEMOP_NONE && !dbt_nogroup_bloom_hit(d, c->pc)) {
                lock_dbt(d, &t->stats);
                if (dbt_flush_pending_relaxed(d)) {
                    unlock_dbt(d);
                    continue;
                }
                alone = d->threads == t && !t->next;
                if (d->had_peers)
                    code = dbt_table_find_locked(d, c->pc, t->tag, &found);
                if (!code) {
                    code = install_mapped_direct(t, c, alone, &sync, &found, staged, &nstaged);
                    if (code == NEED_FLUSH) {
                        flush_world(d, t);
                        unlock_dbt(d);
                        patch_site = NULL;
                        continue;
                    }
                    if (code == STALE) {
                        unlock_dbt(d);
                        continue;
                    }
                    if (code)
                        publish_alone = alone;
                }
                if (!code) {
                    unlock_dbt(d);
                    need_retry = true;
                }
            } else {
                need_retry = true;
            }

            if (need_retry) {
                /* Translate without the lock, install with it */
                struct exec_span_view prep_view = EXEC_SPAN_VIEW_INIT;
                bool from_template = false;
                bool fetched = prepare_block(t, c, c->pc, 0, &prep_view, t->scratch,
                                             MAX_BLOCK_WORDS, false, &from_template);
                unsigned nspec = 0;
                if (fetched && t->prep->nlinks) {
                    if (from_template && !t->prep->tag) {
                        nspec = collect_prep_batch(t, c, &prep_view, true);
                    } else if (!from_template) {
                        if (t->prep->follow_kind == PREP_FOLLOW_UNCOND &&
                            t->prep->verified_immutable)
                            nspec = collect_prep_batch(t, c, &prep_view, false);
                        else if (!can_relink_branch(d, t, !t->prep->tag))
                            nspec = pretranslate_cond_targets(t, c);
                    }
                }
                if (fetched)
                    dbt_prefault_cache_unlocked(d);
                lock_dbt(d, &t->stats);
                if (dbt_flush_pending_relaxed(d)) {
                    unlock_dbt(d);
                    continue;
                }
                /* When this is the only thread, sync the new block(s) and the link point together
                 * once; otherwise sync the new block(s) first and put them in the table, only
                 * after which other threads can jump there */
                alone = d->threads == t && !t->next;
                /* Another attachment or a disk prewarm could have published after our table miss. */
                if (d->had_peers)
                    code = dbt_table_find_locked(d, c->pc, dbt_thread_lookup_tag(t), &found);
                if (!code && fetched) {
                    code = install_batch(t, c->mmu, nspec, alone, &sync, &found, staged, &nstaged);
                    if (code == NEED_FLUSH) {
                        flush_world(d, t);
                        unlock_dbt(d);
                        patch_site = NULL;
                        continue;
                    }
                    if (code == STALE) {
                        unlock_dbt(d);
                        continue;
                    }
                    publish_alone = alone;
                }
            }
            if (alone && t->npending_relinks)
                drain_relinks(t, &sync);
            /* While the lock is held the table has only live blocks: the patch target is never an
             * invalidated block (whose entry jumps to itself) */
            uint32_t *target =
                code ? dbt_link_entry_target(d, code, patch_forward, patch_fp_live) : NULL;
            if (alone && code && patch_site && patch_generation == d->generation && target != patch_site &&
                !(patch_shared && found)) {
                uint32_t *link_target = target;
                size_t tramp_before = d->used_words;
                if (!patch_forward && !patch_no_prof && (!publish_alone || !t->prep->fast_loop)) {
                    uint32_t *tramp = dbt_trace_trampoline_locked(
                        d, t, c->pc, code, patch_site,
                        patch_retire_gen == d->retire_gen ? patch_branch_site : NULL, found,
                        publish_alone, true, true, NULL);
                    if (tramp != code)
                        link_target = tramp;
                }
                if (d->used_words > tramp_before)
                    dbt_sync_cache_span(d, &sync, tramp_before, d->used_words);
                uint32_t *branch_target = dbt_branch_target_locked(d, patch_site, link_target);
                if (branch_target) {
                    patch_stub(d, patch_site,
                               enc_b((intptr_t)branch_target - (intptr_t)patch_site),
                               patch_at_entry);
                    /* Conditional branches are not among the instructions CMODX allows to be
                     * modified concurrently: only relink when no other thread can execute this
                     * block, and finish icache sync before unlocking so no newly attached thread
                     * can fetch it concurrently */
                    bool branch = patch_branch_site &&
                                  patch_retire_gen == d->retire_gen &&
                                  can_relink_branch(d, t, patch_shared) &&
                                  dbt_relink_word(d, patch_branch_site, link_target);
                    if (sync.n || branch) {
                        dbt_sync_add(&sync, patch_site, patch_site + 1);
                        if (branch)
                            dbt_sync_add(&sync, patch_branch_site, patch_branch_site + 1);
                    } else {
                        dbt_publish_link(d, patch_site);
                    }
                }
            }
            dbt_sync_all(d, &sync);
            if (publish_alone) {
                for (unsigned i = 1; i < nstaged; i++)
                    publish(d, staged[i].prep, staged[i].code);
                publish(d, staged[0].prep, staged[0].code);
            }
            unlock_dbt(d);
            if (alone || !code)
                patch_site = NULL;
        }
        if (code && patch_site) {
            /*
             * The target is already translated: patch the link without the lock. Changing a b
             * into a b may be done concurrently; a full flush waits for this thread to stop, so
             * it cannot happen at the same time. The lock-free lookup may have found a block that
             * was just invalidated. Linking to it is harmless, since its entry jumps to its
             * forwarding stub, which still exits to here; the case to avoid is the block whose
             * old entry is the patch site itself (its forwarding stub's exit brought us here),
             * where the patch would make the entry branch to itself (hence target != patch_site)
             */
            uint32_t *target = dbt_link_entry_target(d, code, patch_forward, patch_fp_live);
            if (patch_generation == t->generation && target != patch_site && !(patch_shared && found)) {
                uint32_t *link_target = target;
                if (!patch_forward && !patch_no_prof) {
                    uint32_t *tramp = dbt_trace_maybe_trampoline(
                        t, c->pc, code, patch_site,
                        patch_retire_gen == retire_gen ? patch_branch_site : NULL, found);
                    if (tramp != code)
                        link_target = tramp;
                }
                if (LIKELY(dbt_in_b_range(patch_site, link_target))) {
                    patch_existing_link(d, patch_site, link_target, patch_at_entry);
                } else {
                    lock_dbt(d, &t->stats);
                    if (patch_generation == d->generation) {
                        uint32_t *branch_target =
                            dbt_branch_target_locked(d, patch_site, link_target);
                        if (branch_target)
                            patch_existing_link(d, patch_site, branch_target, patch_at_entry);
                    }
                    unlock_dbt(d);
                }
                if (link_target == target && patch_branch_site && patch_retire_gen == retire_gen &&
                    can_relink_branch(d, t, patch_shared))
                    queue_relink(t, patch_branch_site, target, patch_shared, retire_gen);
            }
            patch_site = NULL;
        }
        if (!code) { /* cannot fetch: let Tier 0 report the precise fault */
            fill_jump_cache = false;
            appine_sync_dit(c);
            enum appine_exit r = appine_interp_step(c);
            if (r != APPINE_EXIT_NONE)
                return r;
            continue;
        }
        if (!jc_hit) {
            unsigned ji = jc_index(c->pc);
            if (fill_jump_cache) {
                dbt_jc_mark_used(ext, ji);
                jc[ji] = (struct dbt_slot){c->pc, code};
                fill_jump_cache = false;
            } else if (UNLIKELY(jc[ji].pc == c->pc && jc[ji].code != code)) {
                jc[ji].code = code;
            }
        }

        if (!t->rs_prof_dirty && atomic_load_explicit(&d->prof_tramps, memory_order_relaxed) != 0)
            t->rs_prof_dirty = true;
        uint64_t reason = enter(c, code);
        switch (reason & REASON_MASK) {
        case R_CHAIN:
        case R_CHAIN_FWD: {
            t->stats.exits_chain++;
            patch_fp_live = (c->pc & 1) != 0;
            c->pc &= ~UINT64_C(1);
            patch_site = (uint32_t *)(uintptr_t)c->dbt_site;
            unsigned delta = (reason >> REASON_BITS) & BRANCH_MASK;
            patch_at_entry = delta == LINK_AT_ENTRY;
            patch_no_prof = delta == LINK_NO_PROF_DELTA;
            patch_branch_site =
                delta && !patch_at_entry && !patch_no_prof ? patch_site - delta : NULL;
            patch_shared = reason & LINK_SHARED;
            patch_generation = t->generation;
            patch_retire_gen = retire_gen;
            patch_forward = (reason & REASON_MASK) == R_CHAIN_FWD;
            break;
        }
        case R_LOOKUP:
            t->stats.exits_lookup++;
            fill_jump_cache = true;
            break;
        case R_UNGROUP:
            /* With watchpoints the refill always fails (emit_refill), which does not mean this
             * group of accesses cannot share a check */
            if (!c->nwatch) {
                lock_dbt(d, &t->stats);
                dbt_ungroup(d, c->pc, (const uint32_t *)(uintptr_t)c->dbt_site);
                unlock_dbt(d);
            }
            /* fallthrough */
        case R_INTERP: {
            if ((reason & REASON_MASK) == R_INTERP && !t->private_only &&
                (!t->tag || in_shared(d, c->pc))) {
                uint32_t kind = find_memop(d, c->pc);
                if (kind && exec_memop(c, kind)) {
                    /* Pop the caller's predicted return if it matches X30 (TBI0-untagged),
                     * keeping the shadow return stack aligned after bypassing the guest RET. */
                    uint64_t ret_pc = untag_pc(c->x[30]);
                    uint64_t *top = (uint64_t *)c->dbt_rs;
                    if (top && top[0] == ret_pc) {
                        uintptr_t p = (uintptr_t)top;
                        uintptr_t mask = (1u << RS_SHIFT) - 1;
                        c->dbt_rs = (void *)((p & ~mask) | ((p - 16) & mask));
                    }
                    c->pc = ret_pc;
                    break;
                }
            }
            t->stats.exits_interp++;
            appine_sync_dit(c);
            enum appine_exit r = appine_interp_step(c);
            /*
             * When Tier 0 executes ic ivau on a second page, invalidate both pages. The
             * translations are shared, so invalidating once in place by content is enough, without
             * exiting to the caller. The invalidated blocks' entries jump to the forwarding
             * stubs, and other threads see that the next time they enter them (on hardware they
             * may likewise still execute old instructions before a context synchronization).
             * HotSpot does an ic ivau and a dsb for every code change, 80,000 times per Maven
             * build, and exiting for each one would take the BKL and log the change before coming
             * back to invalidate
             */
            if (r == APPINE_EXIT_CODE)
                code_changed(t, c, c->fault_addr);
            else if (r != APPINE_EXIT_NONE)
                return r;
            if (LIKELY(!c->ivau_page))
                break;
        }
        /* fallthrough */
        case R_CODE:
            code_changed(t, c, c->ivau_page);
            c->ivau_page = 0;
            break;
        case R_SVC:
            t->stats.exits_svc++;
            c->exit_info = 0;
            clear_exclusive(c);
            return APPINE_EXIT_SVC;
        default: {
            unsigned delta = (reason >> REASON_BITS) & BRANCH_MASK;
            if (delta == TRACE_HOT_DELTA) {
                enum appine_exit r = dbt_trace_handle_hot(t, c, reason);
                if (r != APPINE_EXIT_NONE)
                    return r;
                break;
            }
            t->stats.exits_kick++;
            break;
        }
        }
    }
}

static enum appine_exit dbt_arena_tier0_step(void *ctx, struct appine_cpu *c)
{
    struct appine_dbt_thread *t = ctx;
    enum appine_exit r = appine_interp_step(c);
    if (r == APPINE_EXIT_CODE) {
        code_changed(t, c, c->fault_addr);
        return APPINE_EXIT_NONE;
    }
    return r;
}

enum appine_exit appine_dbt_run(struct appine_dbt_thread *t, struct appine_cpu *c)
{
    struct appine_dbt *d = t->d;
    /* A host fault poisoned this instance: the remaining threads run in Tier 0 until the process
     * is killed */
    if (UNLIKELY(d->poisoned))
        return appine_cpu_run(c);
    appine_sync_dit(c);
    /* Register the cpu first, then look at flushing (see flush_world) */
    __atomic_store_n(&t->cpu, c, __ATOMIC_SEQ_CST);
    const struct appine_arena_guard_ctx *arena_ptr = d->direct_arena_base ? &d->arena_ctx : NULL;
    enum appine_exit r;
    for (;;) {
        enum appine_arena_recover arena_status = APPINE_ARENA_RECOVER_NONE;
        r = appine_guard_run_arena(dbt_run, t, c, arena_ptr, &arena_status);
        if (UNLIKELY(r == APPINE_EXIT_FAULT && arena_status == APPINE_ARENA_RECOVER_STEP_TIER0)) {
            /* Direct Arena guard-band underflow/overflow or SIGBUS recovery: step one
             * instruction via Tier 0 inside the host fault guard to produce the exact 64-bit
             * architectural fault or result without crashing on a repeated SIGBUS. */
            appine_sync_dit(c);
            r = appine_guard_run(dbt_arena_tier0_step, t, c);
            if (r == APPINE_EXIT_NONE)
                continue;
            break;
        }
        break;
    }
    /* Keep cpu.c's thread-local host_dit cache synchronized after inline MSR DIT in Tier 1. */
    appine_sync_dit(c);
    if (UNLIKELY(r == APPINE_EXIT_HOST_FAULT)) {
        /* The guard has already released the locks held. Threads stopped waiting for a flush
         * must not wait forever */
        pthread_mutex_lock(&d->lock);
        d->poisoned = true;
        dbt_clear_flushing(d);
        pthread_cond_broadcast(&d->flushed);
        pthread_mutex_unlock(&d->lock);
        dbt_template_clear(false);
    }
    __atomic_store_n(&t->cpu, NULL, __ATOMIC_RELEASE);
    return r;
}

void appine_dbt_get_stats(const struct appine_dbt_thread *t, struct appine_dbt_stats *out)
{
    *out = t->stats;
}

bool appine_dbt_tier0_base_defined(uint32_t insn)
{
    return dbt_tier0_base_defined(insn);
}


void appine_dbt_force_capacity_flush_for_test(struct appine_dbt *d)
{
    if (!d)
        return;
    pthread_mutex_lock(&d->lock);
    if (d->used_words <= ARENA_A_END_WORDS)
        d->arena_a_used = d->used_words;
    d->used_words = d->cold_b_words;
    pthread_mutex_unlock(&d->lock);
}

void appine_dbt_advance_to_arena_b_for_test(struct appine_dbt *d)
{
    if (!d)
        return;
    pthread_mutex_lock(&d->lock);
    if (d->used_words < ARENA_B_START_WORDS) {
        d->arena_a_used = d->used_words;
        __atomic_store_n(&d->used_words, ARENA_B_START_WORDS, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&d->lock);
}

size_t appine_dbt_veneer_count_for_test(const struct appine_dbt *d)
{
    if (!d)
        return 0;
    return d->veneer_words / VENEER_WORDS;
}

size_t appine_dbt_cold_stub_count_for_test(const struct appine_dbt *d)
{
    if (!d)
        return 0;
    size_t a = ARENA_A_END_WORDS - __atomic_load_n(&d->cold_a_words, __ATOMIC_RELAXED);
    size_t b = ARENA_B_END_WORDS - __atomic_load_n(&d->cold_b_words, __ATOMIC_RELAXED);
    return (a + b) / COLD_STUB_WORDS;
}

size_t appine_dbt_code_words_for_test(const struct appine_dbt *d)
{
    if (!d)
        return 0;
    return dbt_cache_used_words(d);
}

#else /* !DBT_SUPPORTED */

struct appine_dbt *appine_dbt_new(uint64_t key, enum appine_dbt_regs regs)
{
    (void)key;
    (void)regs;
    return NULL;
}

struct appine_dbt *appine_dbt_new_arena(uint64_t key, enum appine_dbt_regs regs,
                                        uint64_t arena_base)
{
    (void)key;
    (void)regs;
    (void)arena_base;
    return NULL;
}

uint64_t appine_dbt_arena_base(const struct appine_dbt *d)
{
    (void)d;
    return 0;
}

void appine_dbt_free(struct appine_dbt *d, uint64_t key)
{
    (void)d;
    (void)key;
}

void appine_dbt_trim(void)
{
}

void appine_dbt_trim_anon_templates(void)
{
}

void appine_dbt_template_stats(size_t *out_anon_bytes, uint64_t *out_stores)
{
    if (out_anon_bytes)
        *out_anon_bytes = 0;
    if (out_stores)
        *out_stores = 0;
}

uint64_t appine_dbt_template_generation(void)
{
    return 0;
}

void appine_dbt_unmap_written(void)
{
}

uint64_t appine_dbt_written_bytes(void)
{
    return 0;
}

void appine_dbt_set_sources(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    (void)d;
    (void)s;
    (void)n;
}

void appine_dbt_set_memops(struct appine_dbt *d, const struct appine_dbt_memop *ops, size_t n)
{
    (void)d;
    (void)ops;
    (void)n;
}

void appine_dbt_set_immutable_sources(struct appine_dbt *d, const struct appine_dbt_source *s,
                                      size_t n)
{
    (void)d;
    (void)s;
    (void)n;
}

int appine_dbt_set_ro_sources(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    (void)d;
    (void)s;
    (void)n;
    return 0;
}

void appine_dbt_reserve_table(struct appine_dbt *d, size_t min_blocks)
{
    (void)d;
    (void)min_blocks;
}

void appine_dbt_cancel_bg_prewarm(struct appine_dbt *d)
{
    (void)d;
}

void appine_dbt_seal_startup(struct appine_dbt *d)
{
    (void)d;
}

void appine_dbt_trust(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    (void)d;
    (void)s;
    (void)n;
}

void appine_dbt_retire_outside(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    (void)d;
    (void)s;
    (void)n;
}

unsigned appine_dbt_new_tag(struct appine_dbt *d)
{
    (void)d;
    return 0;
}

void appine_dbt_share(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    (void)d;
    (void)s;
    (void)n;
}

int appine_dbt_unshare(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n)
{
    (void)d;
    (void)s;
    (void)n;
    return 0;
}

struct appine_dbt_thread *appine_dbt_attach(struct appine_dbt *d, unsigned tag)
{
    (void)d;
    (void)tag;
    return NULL;
}

struct appine_dbt_thread *appine_dbt_attach_private(struct appine_dbt *d, unsigned tag)
{
    (void)d;
    (void)tag;
    return NULL;
}

void appine_dbt_retire_tag(struct appine_dbt *d, unsigned tag)
{
    (void)d;
    (void)tag;
}

size_t appine_dbt_relro_spans(struct appine_dbt *d, uint64_t *starts, uint64_t *lens, size_t cap)
{
    (void)d;
    (void)starts;
    (void)lens;
    (void)cap;
    return 0;
}

void appine_dbt_detach(struct appine_dbt_thread *t)
{
    (void)t;
}

void appine_dbt_flush(struct appine_dbt_thread *t)
{
    (void)t;
}

void appine_dbt_invalidate(struct appine_dbt_thread *t, const struct appine_cpu *cpu, uint64_t start,
                           uint64_t len)
{
    (void)t;
    (void)cpu;
    (void)start;
    (void)len;
}

enum appine_exit appine_dbt_run(struct appine_dbt_thread *t, struct appine_cpu *c)
{
    (void)t;
    return appine_cpu_run(c);
}

void appine_dbt_get_stats(const struct appine_dbt_thread *t, struct appine_dbt_stats *out)
{
    (void)t;
    memset(out, 0, sizeof(*out));
}

bool appine_dbt_tier0_base_defined(uint32_t insn)
{
    (void)insn;
    return false;
}

void appine_dbt_force_capacity_flush_for_test(struct appine_dbt *d)
{
    (void)d;
}

void appine_dbt_advance_to_arena_b_for_test(struct appine_dbt *d)
{
    (void)d;
}

size_t appine_dbt_veneer_count_for_test(const struct appine_dbt *d)
{
    (void)d;
    return 0;
}

size_t appine_dbt_cold_stub_count_for_test(const struct appine_dbt *d)
{
    (void)d;
    return 0;
}

size_t appine_dbt_code_words_for_test(const struct appine_dbt *d)
{
    (void)d;
    return 0;
}

#endif
