/*
 * Tier 1 instruction translator: data processing, inline soft-TLB memory accesses, exclusives and
 * atomics, branches, system instructions, and block-local constant/affine tracking.
 */
#define _GNU_SOURCE
#include "dbt_internal.h"

#ifdef DBT_SUPPORTED

/* The instruction at pc jumps directly to target */
static unsigned chain_reason(const struct xlate *x, uint64_t pc, uint64_t target)
{
    return target > x->pc && target > pc ? R_CHAIN_FWD : R_CHAIN;
}

/* Branch to the refill stub on a TLB miss: one per memory-access instruction, not merged with
 * other stubs. After a successful refill, execution continues at the next instruction (the access
 * itself) */
static void emit_to_refill(struct xlate *x, uint64_t pc, unsigned addr_reg, unsigned bytes,
                           bool write, unsigned fail)
{
    if (x->nstubs < MAX_STUBS)
        x->stubs[x->nstubs] = (struct stub){.reason = STUB_REFILL,
                                            .pc = pc,
                                            .resume = here(x) + 1,
                                            .bytes = bytes,
                                            .write = write,
                                            .fail = fail,
                                            .base_reg = (uint8_t)addr_reg};
    if (x->nfixups < MAX_FIXUPS)
        x->fixups[x->nfixups] = (struct fixup){here(x), FIX_IMM19, x->nstubs};
    x->nstubs++;
    x->nfixups++; /* overflow is checked by prepare() */
    emit(x, enc_cbnz_x(T1));
}

static bool fallback(struct xlate *x, uint64_t pc)
{
    x->st->insns_fallback++;
    emit_exit_stub(x, R_INTERP, pc);
    return false;
}

/* ---- Data processing: copy verbatim or rewrite stolen registers ---- */

/* Replace stolen guest registers with temporaries: reuse cached T0/T1 values on read, skip
 * loading a write-only Rd, and always write Rd back through to the cpu struct after execution. */
static __attribute__((noinline)) bool emit_operands_slow(struct xlate *x, uint32_t insn,
                                                         const struct operands *o)
{
    const unsigned pool[3] = {T0, T1, T2};
    unsigned guest[3], nmap = 0;
    bool need_load[3] = {false, false, false};
    bool is_rd[3] = {false, false, false};
    unsigned op_map[4] = {3, 3, 3, 3};
    uint32_t out = insn;
    bool renamed = false;
    for (unsigned i = 0; i < o->n; i++) {
        unsigned r = (insn >> o->pos[i]) & 31;
        if (r == 31 && o->sp[i]) { /* SP is already in a host register; just change the number */
            out = (out & ~(31u << o->pos[i])) | SP_HOST << o->pos[i];
            renamed = true;
            continue;
        }
        if (!is_stolen(r))
            continue;
        unsigned k;
        for (k = 0; k < nmap && guest[k] != r; k++)
            ;
        if (k == nmap) {
            if (nmap == 3)
                return false;
            guest[nmap++] = r;
        }
        op_map[i] = k;
        if (o->pos[i] == 0 && o->writes_rd) {
            is_rd[k] = true;
            if (o->reads_rd)
                need_load[k] = true;
        } else {
            need_load[k] = true;
        }
    }
    if (nmap == 0 && !renamed) {
        emit(x, insn);
        x->st->insns_copied++;
        return true;
    }
    unsigned slot_of[3] = {3, 3, 3};
    bool hit[3] = {false, false, false};
    uint8_t used_slots = 0;
    for (unsigned k = 0; k < nmap; k++) {
        if (!need_load[k])
            continue;
        for (unsigned s = 0; s < 2; s++) {
            if (!(used_slots & (1u << s)) && x->tmp_guest[s] == (int8_t)guest[k]) {
                slot_of[k] = s;
                used_slots |= (uint8_t)(1u << s);
                hit[k] = true;
                break;
            }
        }
    }
    for (unsigned k = 0; k < nmap; k++) {
        if (slot_of[k] < 3)
            continue;
        unsigned pick = 3;
        if (is_rd[k]) {
            for (unsigned s = 0; s < 2; s++) {
                if (!(used_slots & (1u << s)) && x->tmp_guest[s] == (int8_t)guest[k]) {
                    pick = s;
                    break;
                }
            }
        }
        if (pick == 3) {
            for (unsigned s = 0; s < 2; s++) {
                if (!(used_slots & (1u << s)) && x->tmp_guest[s] < 0 && x->grp_reg[2 - s] < 0) {
                    pick = s;
                    break;
                }
            }
        }
        if (pick == 3) {
            for (unsigned s = 0; s < 2; s++) {
                if (!(used_slots & (1u << s)) && x->tmp_guest[s] < 0) {
                    pick = s;
                    break;
                }
            }
        }
        if (pick == 3) {
            for (unsigned s = 0; s < 3; s++) {
                if (!(used_slots & (1u << s))) {
                    pick = s;
                    break;
                }
            }
        }
        slot_of[k] = pick;
        used_slots |= (uint8_t)(1u << pick);
    }
    for (unsigned i = 0; i < o->n; i++) {
        if (op_map[i] < 3)
            out = (out & ~(31u << o->pos[i])) | pool[slot_of[op_map[i]]] << o->pos[i];
    }
    for (unsigned k = 0; k < nmap; k++)
        dbt_grp_kill_reg(x, pool[slot_of[k]]);
    for (unsigned k = 0; k < nmap; k++) {
        if (need_load[k] && !hit[k])
            emit_load_guest(x, pool[slot_of[k]], guest[k]);
    }
    emit(x, out);
    for (unsigned k = 0; k < nmap; k++) {
        if (is_rd[k]) {
            emit_store_guest(x, pool[slot_of[k]], guest[k]);
            break;
        }
    }
    for (unsigned k = 0; k < nmap; k++) {
        if (slot_of[k] < 2)
            x->tmp_guest[slot_of[k]] = (int8_t)guest[k];
    }
    x->st->insns_remapped++;
    return true;
}

/* Inline fast path for the ~75% of data-processing instructions referencing neither a stolen
 * register nor SP: skips stack-frame setup and operand remapping completely. */
static inline bool emit_operands(struct xlate *x, uint32_t insn, const struct operands *o)
{
    uint32_t rmask = 0;
    bool sp_hit = false;
    for (unsigned i = 0; i < o->n; i++) {
        unsigned r = (insn >> o->pos[i]) & 31;
        rmask |= 1u << r;
        if (o->sp[i] && r == 31)
            sp_hit = true;
    }
    if (LIKELY((rmask & x->d->r->stolen_mask) == 0 && !sp_hit)) {
        emit(x, insn);
        x->st->insns_copied++;
        return true;
    }
    return emit_operands_slow(x, insn, o);
}

/* Forward declaration for dead ADRP elision lookahead. */
static bool ro_classify_load(const struct memop *m, bool *use_mov, unsigned *lit_opc,
                             unsigned *raw_opc);

#define ADRP_DEAD_LOOKAHEAD 16

/* True when ADRP `rd = page_val` is strictly dead before an unconditional overwrite in a
 * straight-line non-faulting prefix: every read of `rd` before overwrite is a single-register
 * non-writeback load that try_fold_rodata() will fold without reading host register `rd`.
 * Guarantees exact architectural register state on any fault, branch, or side exit. */
static bool adrp_is_dead_rodata(struct xlate *x, unsigned rd, uint64_t page_val)
{
    if (x->trace || !x->ro_immutable || rd >= 31)
        return false;
    unsigned scan_end = x->has_fwd ? x->dom_end[x->idx] : x->limit;
    if (scan_end > x->idx + 1 + ADRP_DEAD_LOOKAHEAD)
        scan_end = x->idx + 1 + ADRP_DEAD_LOOKAHEAD;
    unsigned pend = x->fwd_pending;
    if (x->nstubs + pend + INSN_MAX_STUBS > MAX_STUBS ||
        x->nfixups + pend + INSN_MAX_FIXUPS > MAX_FIXUPS ||
        x->nrelocs + x->nstubs + pend + INSN_MAX_STUBS + 2 > MAX_RELOCS ||
        x->nlinks + x->nstubs + pend + INSN_MAX_STUBS + 2 > MAX_LINKS)
        return false;
    unsigned folded = 0, lit_slots = 0, lit_words = 0;
    for (unsigned j = x->idx + 1; j < scan_end; j++) {
        if (x->has_fwd && is_join_idx(x, j))
            return false;
        if (x->n + x->ro_lit_words + RO_LIT_MAX_WORDS + lit_words +
                (size_t)(x->nstubs + pend + INSN_MAX_STUBS) * MAX_STUB_WORDS +
                (size_t)(j - x->idx + 1) * INSN_MAX_WORDS >
            MAX_BLOCK_WORDS)
            return false;
        uint32_t insn = xlate_insn(x, j);
        uint64_t jpc = xlate_pc(x, j);
        unsigned top = FIELD(insn, 28, 25);
        if ((top & 7) == 7) {
            struct native_desc nd;
            if (!appine_has(APPINE_HWCAP_FP | APPINE_HWCAP_ASIMD) || !appine_native_available() ||
                !appine_simd_dp_decode(insn, &nd))
                return false;
            bool overwrites = false;
            for (unsigned i = 0; i < nd.n; i++) {
                unsigned r = (insn >> nd.gpr[i].pos) & 31;
                if (r != rd)
                    continue;
                if (!nd.gpr[i].store)
                    return false;
                overwrites = true;
            }
            if (overwrites)
                return folded > 0;
            continue;
        }
        if (!dbt_tier0_defined(x->probe, x->defined, insn, jpc))
            return false;
        if (top == 0x8 || top == 0x9 || top == 0x5 || top == 0xd) {
            if ((top == 0x8 || top == 0x9) && FIELD(insn, 28, 24) == 0x10) { /* ADR/ADRP */
                if ((insn & 31) == rd)
                    return folded > 0;
                continue;
            }
            struct operands o;
            if (!dbt_dp_operands(insn, &o))
                return false;
            for (unsigned i = 0; i < o.n; i++) {
                if (i == 0 && o.writes_rd && !o.reads_rd)
                    continue;
                unsigned r = (insn >> o.pos[i]) & 31;
                if (!(r == 31 && o.sp[i]) && r == rd)
                    return false;
            }
            if (o.writes_rd && !o.reads_rd && (insn & 31) == rd)
                return folded > 0;
            continue;
        }
        if (top == 0x4 || top == 0x6 || top == 0xc || top == 0xe) {
            if (dbt_is_atomic(insn) || block_bit_test(x->grouped_bits, j))
                return false;
            struct memop m;
            if (!dbt_decode_any_memop(insn, jpc, &m))
                return false;
            bool use_mov = false;
            unsigned lit_opc = 0, raw_opc = 0;
            if (!m.load || m.pair || m.structure || m.prefetch || m.mode != M_OFFSET ||
                m.rn != rd || !ro_classify_load(&m, &use_mov, &lit_opc, &raw_opc))
                return false;
            unsigned bytes = memop_bytes(&m);
            uint64_t addr = page_val + (uint64_t)m.imm;
            if (((addr ^ (addr + bytes - 1)) >> APPINE_PAGE_SHIFT) != 0)
                return false;
            unsigned ro_idx = 0;
            if (!immutable_source_find_range_mode(x->ro_immutable, addr, bytes, false, &ro_idx) ||
                !appine_mmu_translate(x->mmu, addr, APPINE_PROT_READ))
                return false;
            bool discard = !m.simd && m.rt == 31;
            unsigned nwords = (!use_mov && !discard) ? (bytes / 4) : 0;
            if (nwords) {
                lit_slots++;
                lit_words += nwords;
                if (x->nro_lits + lit_slots > MAX_RO_LITS)
                    return false;
            }
            folded++;
            if (!m.simd && m.rt == rd)
                return true;
            continue;
        }
        return false;
    }
    return false;
}

/* ADR/ADRP: the result is a compile-time constant */
static void emit_pcrel_val(struct xlate *x, uint32_t insn, unsigned rd, uint64_t v)
{
    x->st->insns_remapped++;
    if (rd == 31)
        return;
    if (BIT(insn, 31) && adrp_is_dead_rodata(x, rd, v)) {
        x->adrp_elided |= 1u << rd;
        return;
    }
    x->adrp_elided &= ~(1u << rd);
    if (is_stolen(rd)) {
        unsigned dst = dbt_tmp_pick_write(x, rd);
        emit_mov_const(x, dst, v);
        emit_store_guest_cached(x, dst, rd);
    } else {
        emit_mov_const(x, rd, v);
    }
}

/* ---- Memory access: the inline TLB fast path ---- */

/*
 * Look up the TLB with T0 = guest address; on a hit T2 = addend. Take the entry of the page of
 * the last byte and compare it with the page of the first byte: the TLB is direct-mapped, so for
 * a cross-page access the first page's page number cannot appear in the next page's entry, and
 * this one comparison also rules out cross-page accesses. A miss or a cross-page access enters the
 * refill routine, and a failed refill exits with `fail`. `in_granule` means the access lies within
 * one aligned 16 bytes and cannot cross a page, so the first byte's page can be used directly.
 * `last_ready` means the caller has already computed the last byte's address into T1
 * ([`emit_address_imm`]).
 */
void dbt_emit_tlb_check_reg(struct xlate *x, uint64_t pc, unsigned addr_reg, unsigned bytes,
                            bool write, bool in_granule, bool last_ready, unsigned fail)
{
    dbt_grp_kill_reg(x, T2);
    unsigned last = addr_reg;
    if (last_ready) {
        last = T1;
    } else if (bytes > 1 && !in_granule) {
        emit(x, enc_add_imm(T1, addr_reg, bytes - 1, 0));
        last = T1;
    }
    emit(x, enc_ubfx(T1, last, APPINE_PAGE_SHIFT, TLB_BITS));
    emit(x, enc_add_lsl(T1, CTX, T1, 5));
    emit(x, enc_ldp_x(T1, T2, T1, (int)TLB_OFF + (write ? 16 : 0)));
    emit(x, enc_eon_lsr(T1, T1, addr_reg, APPINE_PAGE_SHIFT)); /* tag is the inverted page number */
    emit_to_refill(x, pc, addr_reg, bytes, write, fail);
    dbt_tmp_kill(x, T1);
    if (addr_reg != T0)
        dbt_tmp_kill(x, T0); /* refill stub moves addr_reg into T0 on miss */
}

void dbt_emit_tlb_check(struct xlate *x, uint64_t pc, unsigned bytes, bool write, bool in_granule,
                        bool last_ready, unsigned fail)
{
    dbt_emit_tlb_check_reg(x, pc, T0, bytes, write, in_granule, last_ready, fail);
}

/*
 * The access's guest address is known at translation time (`addr`, also in `addr_reg`, and the
 * access does not cross a page): the entry's position is a constant, so loading the entry need
 * not wait for the address to be computed (global variables: for an access after ADRP, the
 * address waits for the few movks ADRP was turned into).
 */
void dbt_emit_tlb_check_known_reg(struct xlate *x, uint64_t pc, unsigned addr_reg, uint64_t addr,
                                  unsigned bytes, bool write, unsigned fail)
{
    dbt_grp_kill_reg(x, T2);
    uint64_t off = TLB_OFF + ((addr >> APPINE_PAGE_SHIFT) & (APPINE_TLB_ENTRIES - 1)) * 32 + (write ? 16 : 0);
    int64_t lo = (int64_t)(off & 0xfff);
    uint64_t hi = off - (uint64_t)lo;
    if (lo > 504 && lo >= 4096 - 512) { /* ldp offsets are -512..504 */
        hi += 4096;
        lo -= 4096;
    }
    unsigned b = CTX;
    if (hi) {
        emit(x, enc_add_imm(T1, CTX, (uint32_t)(hi >> 12), 1));
        b = T1;
    }
    if (lo > 504) {
        emit(x, enc_add_imm(T1, b, (uint32_t)lo, 0));
        b = T1;
        lo = 0;
    }
    emit(x, enc_ldp_x(T1, T2, b, (int)lo));
    emit(x, enc_eon_lsr(T1, T1, addr_reg, APPINE_PAGE_SHIFT)); /* tag is the inverted page number */
    emit_to_refill(x, pc, addr_reg, bytes, write, fail);
    dbt_tmp_kill(x, T1);
    if (addr_reg != T0)
        dbt_tmp_kill(x, T0);
}

void dbt_emit_tlb_check_known(struct xlate *x, uint64_t pc, uint64_t addr, unsigned bytes, bool write,
                              unsigned fail)
{
    dbt_emit_tlb_check_known_reg(x, pc, T0, addr, bytes, write, fail);
}

/* The guest address of a `bytes`-byte access at offset `imm` from register `rn`, whose value is
 * known; returns false if the register's value is not known or the access crosses a page */
bool dbt_known_address(const struct xlate *x, unsigned rn, int64_t imm, unsigned bytes, uint64_t *addr)
{
    if (rn > 30 || !(x->konst >> rn & 1))
        return false;
    *addr = x->kval[rn] + (uint64_t)imm;
    return ((*addr ^ (*addr + bytes - 1)) >> APPINE_PAGE_SHIFT) == 0;
}

/*
 * Compute guest address `*addr_reg = base + imm`, eliding `mov T0, base` when imm == 0 and base
 * is a non-stolen register (the cold refill stub copies base into T0 on miss). When the last
 * byte's page is needed, T1 = base + imm + bytes - 1 is computed straight from `base` in parallel.
 * Returns whether T1 has been computed.
 */
bool dbt_emit_address_imm_reg(struct xlate *x, unsigned base, int64_t imm, unsigned bytes,
                              bool in_granule, unsigned *addr_reg)
{
    int64_t last = imm + (int64_t)bytes - 1;
    bool fold = bytes > 1 && !in_granule && last > -4096 && last < 4096;
    if (fold) {
        emit(x, last >= 0 ? enc_add_imm(T1, base, (uint32_t)last, 0)
                          : enc_sub_imm(T1, base, (uint32_t)-last, 0));
        dbt_tmp_kill(x, T1);
    }
    if (imm == 0 && base != T0) {
        *addr_reg = base;
        return fold;
    }
    emit_add_const(x, T0, base, imm);
    *addr_reg = T0;
    return fold;
}

/* Check SP's alignment before an SP-based access; not needed if it was already checked in this
 * block and SP has since changed only by multiples of 16 */
void dbt_emit_sp_check(struct xlate *x, uint64_t pc)
{
    if (x->sp_aligned)
        return;
    emit(x, enc_and_low(T1, SP_HOST, 4));
    dbt_tmp_kill(x, T1);
    emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_INTERP, pc);
    x->sp_aligned = true;
}

/* Whether SP is still aligned after it changes by `delta` */
void dbt_sp_moved(struct xlate *x, int64_t delta)
{
    if (delta & 15)
        x->sp_aligned = false;
    dbt_arena_add_inplace(x, ARENA_T2_SP, delta);
}

static inline void kill_gpr_state(struct xlate *x, unsigned r)
{
    if (r < 31) {
        x->konst &= ~(1u << r);
        x->adrp_elided &= ~(1u << r);
        dbt_arena_kill_reg(x, r);
        if (x->affine_valid)
            dbt_affine_kill(x, r);
    }
}

static inline void kill_rd_state(struct xlate *x, unsigned rd, bool writes_sp)
{
    if (rd < 31) {
        x->konst &= ~(1u << rd);
        x->adrp_elided &= ~(1u << rd);
        dbt_arena_kill_reg(x, rd);
        if (x->affine_valid)
            dbt_affine_kill(x, rd);
    } else if (writes_sp) {
        x->sp_aligned = false;
        dbt_arena_kill_reg(x, ARENA_T2_SP);
        if (x->affine_valid)
            dbt_affine_kill(x, 31);
    }
}

/* Emit Direct Arena bounds check + single-cycle ORR transform: T2 = addr_reg | H_BASE.
 * Any address >= 32 GiB, kernel-half VA, or TBI0-tagged pointer branches cleanly to R_INTERP. */
static void emit_arena_addr(struct xlate *x, unsigned addr_reg, uint64_t pc, bool skip_check)
{
    dbt_grp_kill_reg(x, T2);
    if (!skip_check) {
        emit(x, enc_lsr_imm(T1, addr_reg, APPINE_DIRECT_ARENA_BITS));
        dbt_tmp_kill(x, T1);
        emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_INTERP, pc);
    }
    emit(x, enc_orr_imm_run(T2, addr_reg, x->d->direct_arena_imm_lsb, x->d->direct_arena_imm_ones));
}

/* Emit pre-/post-index base writeback (runs strictly after the access for exact fault precision). */
static void emit_memop_writeback(struct xlate *x, const struct memop *m, unsigned rn)
{
    if (m->mode != M_PRE && m->mode != M_POST)
        return;
    unsigned inc = m->rm, dst = rn == REG_SP ? SP_HOST : is_stolen(rn) ? T0 : rn;
    if (m->wb_reg && is_stolen(inc)) {
        emit_load_guest_cached(x, T1, inc);
        inc = T1;
    }
    if (dst == T0)
        emit_load_guest_cached(x, T0, rn);
    if (m->wb_reg) {
        emit(x, enc_add_lsl(dst, dst, inc, 0));
        if (dst == T0)
            dbt_tmp_kill(x, T0);
    } else {
        emit_add_const(x, dst, dst, m->imm);
    }
    if (dst == T0)
        emit_store_guest_cached(x, T0, rn);
    unsigned rn_idx = rn == REG_SP ? ARENA_T2_SP : rn;
    if (m->wb_reg) {
        if (rn == REG_SP)
            x->sp_aligned = false;
        dbt_arena_kill_reg(x, rn_idx);
    } else {
        if (rn == REG_SP && (m->imm & 15))
            x->sp_aligned = false;
        dbt_arena_add_inplace(x, rn_idx, m->imm);
    }
}

/* Convert a decoded single-register memop (`m->final` in register-offset form) into an
 * unsigned-offset (`is_unscaled == false`) or unscaled-offset (`is_unscaled == true`) load/store
 * off host base `T2`. */
static inline uint32_t enc_arena_ldst_single(const struct xlate *x, const struct memop *m,
                                             unsigned rt, int64_t imm, bool is_unscaled)
{
    uint32_t op = m->final & 0xc4c00000u; /* size[31:30] | V[26] | opc[23:22] */
    if (is_unscaled)
        return op | 0x38000000u | (((uint32_t)imm & 0x1ffu) << 12) | (T2 << 5) | rt;
    uint32_t uimm12 = (uint32_t)((uint64_t)imm >> m->size);
    return op | 0x39000000u | (uimm12 << 10) | (T2 << 5) | rt;
}

/* True iff signed byte offset `off` stays strictly inside the Direct Arena guard-band margin
 * (`|off| <= ARENA_INLINE_IMM_MAX`) AND fits natively in `m`'s hardware load/store encoding off T2. */
static inline bool arena_imm_fits(const struct memop *m, int64_t off, bool *is_unscaled)
{
    *is_unscaled = false;
    if (off < -ARENA_INLINE_IMM_MAX || off > ARENA_INLINE_IMM_MAX)
        return false;
    if (m->structure)
        return off == 0;
    int64_t stride = INT64_C(1) << m->size;
    if (!m->pair) {
        if (off >= 0 && (off & (stride - 1)) == 0 && (off >> m->size) < 4096)
            return true;
        if (off >= -256 && off <= 255) {
            *is_unscaled = true;
            return true;
        }
        return false;
    }
    return (off & (stride - 1)) == 0 && off >= -64 * stride && off <= 63 * stride;
}

/* Direct Arena lowering for single/pair/SIMD-structure loads & stores:
 * - Reuses cached host base T2 = base | H_BASE (with ±16 KiB drift t2_base_off) to emit a single
 *   native load/store without touching T1 (preserving stolen-reg cache tmp_guest[1]).
 * - Skips lsr+cbnz when base is already in arena_ok_mask (proven < 32 GiB).
 * - Folds compile-time M_LITERAL < 32 GiB directly into T2 (reusing T2 across nearby literals).
 * - Keeps SP validated across M_PRE prologues (stp [sp, #-N]!) and bounded add/sub sp drift. */
static void emit_memop_direct_arena(struct xlate *x, const struct memop *m, uint64_t pc)
{
    unsigned rn_idx = m->rn; /* 0..30 = X0..X30, 31 = SP */
    bool is_sp = rn_idx == 31;
    bool is_unscaled = false;
    int64_t access_imm = 0;
    bool t2_hit = false;
    bool pre_validated_new = false;
    bool pre_t0_live = false;

    /* 1. Resolve host base in T2 and hardware access offset `access_imm`. */
    if (m->mode == M_LITERAL) {
        uint64_t addr = (uint64_t)m->imm;
        unsigned bytes = memop_bytes(m);
        if (addr <= APPINE_DIRECT_ARENA_SIZE - bytes) {
            bool hit_const = false;
            if (x->t2_base_reg == ARENA_T2_CONST) {
                int64_t diff = (int64_t)(addr - x->t2_const_gva);
                if (arena_imm_fits(m, diff, &is_unscaled)) {
                    access_imm = diff;
                    hit_const = true;
                }
            }
            if (!hit_const) {
                emit_mov_const(x, T2, addr | x->d->direct_arena_base);
                x->t2_base_reg = ARENA_T2_CONST;
                x->t2_base_off = 0;
                x->t2_const_gva = addr;
            }
        } else {
            emit_mov_const(x, T0, addr);
            emit_arena_addr(x, T0, pc, false);
        }
    } else {
        if (is_sp)
            dbt_emit_sp_check(x, pc);

        /* Fast path: T2 already holds H_BASE + V_orig for rn_idx with bounded drift. */
        if (m->mode != M_REG && x->t2_base_reg == (int8_t)rn_idx) {
            int64_t eff_off = (int64_t)x->t2_base_off + (m->mode == M_POST ? 0 : m->imm);
            if (arena_imm_fits(m, eff_off, &is_unscaled)) {
                access_imm = eff_off;
                t2_hit = true;
            }
        }

        if (!t2_hit) {
            unsigned base = is_sp ? SP_HOST : rn_idx;
            if (!is_sp && is_stolen(rn_idx)) {
                emit_load_guest_cached(x, T0, rn_idx);
                base = T0;
            }
            bool base_ok = ((x->arena_ok_mask >> rn_idx) & 1u) != 0;

            if (m->mode == M_OFFSET && arena_imm_fits(m, m->imm, &is_unscaled)) {
                emit_arena_addr(x, base, pc, base_ok);
                x->arena_ok_mask |= UINT32_C(1) << rn_idx;
                x->t2_base_reg = (int8_t)rn_idx;
                x->t2_base_off = 0;
                access_imm = m->imm;
            } else if (m->mode == M_POST) {
                emit_arena_addr(x, base, pc, base_ok);
                x->arena_ok_mask |= UINT32_C(1) << rn_idx;
                x->t2_base_reg = (int8_t)rn_idx;
                x->t2_base_off = 0;
                access_imm = 0;
            } else if (m->mode == M_PRE && base_ok && arena_imm_fits(m, m->imm, &is_unscaled)) {
                emit_arena_addr(x, base, pc, true);
                x->t2_base_reg = (int8_t)rn_idx;
                x->t2_base_off = 0;
                access_imm = m->imm;
            } else if (m->mode == M_PRE) {
                unsigned addr_reg = base;
                if (m->imm != 0) {
                    emit_add_const(x, T0, base, m->imm);
                    addr_reg = T0;
                    pre_t0_live = true;
                }
                emit_arena_addr(x, addr_reg, pc, m->imm == 0 && base_ok);
                pre_validated_new = true;
                access_imm = 0;
            } else {
                unsigned addr_reg = T0;
                bool addr_is_base = false;
                if (m->mode == M_REG) {
                    unsigned idx = m->rm;
                    if (is_stolen(idx)) {
                        emit_load_guest_cached(x, T1, idx);
                        idx = T1;
                    }
                    emit(x, enc_add_ext(T0, base, idx, m->option, m->shift));
                    dbt_tmp_kill(x, T0);
                } else if (m->imm == 0) {
                    addr_reg = base;
                    addr_is_base = true;
                } else {
                    emit_add_const(x, T0, base, m->imm);
                }
                /* Track addr_is_base explicitly: for stolen rn_idx, base == T0 aliases addr_reg
                 * even after M_REG or out-of-range M_OFFSET overwrote T0 with base + disp. */
                emit_arena_addr(x, addr_reg, pc, addr_is_base && base_ok);
                if (addr_is_base) {
                    x->arena_ok_mask |= UINT32_C(1) << rn_idx;
                    x->t2_base_reg = (int8_t)rn_idx;
                    x->t2_base_off = 0;
                }
            }
        }
    }

    /* 2. Native hardware-MMU memory access on host address [T2, #access_imm]. */
    if (m->structure) {
        dbt_record_arena_fault(x, pc, !m->load, 0);
        emit(x, m->final | T2 << 5);
    } else if (!m->pair) {
        if (m->simd || !is_stolen(m->rt)) {
            dbt_record_arena_fault(x, pc, !m->load, 0);
            emit(x, enc_arena_ldst_single(x, m, m->rt, access_imm, is_unscaled));
        } else if (m->load) {
            dbt_record_arena_fault(x, pc, false, 0);
            emit(x, enc_arena_ldst_single(x, m, T1, access_imm, is_unscaled));
            emit_store_guest_cached(x, T1, m->rt);
        } else {
            unsigned src = T1;
            if (!pre_t0_live && x->tmp_guest[0] == (int8_t)m->rt)
                src = T0;
            else
                emit_load_guest_cached(x, T1, m->rt);
            dbt_record_arena_fault(x, pc, true, 0);
            emit(x, enc_arena_ldst_single(x, m, src, access_imm, is_unscaled));
        }
    } else {
        bool s1 = !m->simd && is_stolen(m->rt), s2 = !m->simd && is_stolen(m->rt2);
        /* Because the host base is renamed to T2, hardware will not protect a non-stolen Rn
         * overwritten by one half of a page-crossing LDP that faults on the other half. Stage
         * Rt/Rt2 == Rn through T0/T1 and commit only after LDP succeeds. */
        bool r1 = m->load && !m->simd && m->rn != 31 && !s1 && m->rt == m->rn;
        bool r2 = m->load && !m->simd && m->rn != 31 && !s2 && m->rt2 == m->rn;
        unsigned h1 = (s1 || r1) ? T0 : m->rt, h2 = (s2 || r2) ? T1 : m->rt2;
        if (s1 || r1)
            pre_t0_live = false;
        if (!m->load) {
            if (s1)
                emit_load_guest_cached(x, T0, m->rt);
            if (s2)
                emit_load_guest_cached(x, T1, m->rt2);
        }
        uint32_t imm7 = ((uint32_t)(access_imm >> m->size) & 0x7fu) << 15;
        dbt_record_arena_fault(x, pc, !m->load, 0);
        emit(x, m->final | imm7 | h2 << 10 | T2 << 5 | h1);
        if (m->load) {
            if (s1) {
                emit_store_guest_cached(x, T0, m->rt);
            } else if (r1) {
                emit(x, enc_mov(m->rt, T0));
                dbt_tmp_kill(x, T0);
            }
            if (s2) {
                emit_store_guest_cached(x, T1, m->rt2);
            } else if (r2) {
                emit(x, enc_mov(m->rt2, T1));
                dbt_tmp_kill(x, T1);
            }
        }
    }

    /* 3. Base writeback (runs strictly after the faulting load/store for exact fault precision). */
    if (m->mode == M_PRE || m->mode == M_POST) {
        if (pre_validated_new) {
            unsigned dst = is_sp ? SP_HOST : is_stolen(rn_idx) ? T0 : rn_idx;
            if (m->imm != 0) {
                if (pre_t0_live) {
                    if (dst == T0)
                        emit_store_guest_cached(x, T0, rn_idx);
                    else
                        emit(x, enc_mov(dst, T0));
                } else {
                    if (dst == T0)
                        emit_load_guest_cached(x, T0, rn_idx);
                    emit_add_const(x, dst, dst, m->imm);
                    if (dst == T0)
                        emit_store_guest_cached(x, T0, rn_idx);
                }
            }
            if (is_sp && (m->imm & 15))
                x->sp_aligned = false;
            x->arena_ok_mask |= UINT32_C(1) << rn_idx;
            x->t2_base_reg = (int8_t)rn_idx;
            x->t2_base_off = 0;
        } else {
            emit_memop_writeback(x, m, is_sp ? REG_SP : rn_idx);
        }
    }
    x->st->insns_memory++;
}

/* Classify a single-register load eligible for `.rodata` folding: SIMD S/D/Q or GPR W/X/SW use
 * a PC-relative literal pool (`*use_mov = false`, `*lit_opc = 0..2`), while B/H/SB/SH emit a
 * constant move (`*use_mov = true`, `*raw_opc = 1..3`). */
static bool ro_classify_load(const struct memop *m, bool *use_mov, unsigned *lit_opc,
                             unsigned *raw_opc)
{
    *use_mov = false;
    *lit_opc = 0;
    *raw_opc = 0;
    if (m->simd) {
        if (m->size < 2 || m->size > 4)
            return false;
        *lit_opc = m->size - 2; /* S=0, D=1, Q=2 */
        return true;
    }
    unsigned opc = FIELD(m->final, 23, 22);
    *raw_opc = opc;
    if (m->size == 2 && opc == 1)
        *lit_opc = 0; /* LDR Wt */
    else if (m->size == 3 && opc == 1)
        *lit_opc = 1; /* LDR Xt */
    else if (m->size == 2 && opc == 2)
        *lit_opc = 2; /* LDRSW Xt */
    else if (m->size <= 1 && (opc == 1 || opc == 2 || opc == 3))
        *use_mov = true; /* LDRB / LDRH / LDRSB / LDRSH */
    else
        return false;
    return true;
}

static inline void ro_clear_same_file(struct xlate *x)
{
    x->ro_same_file = false;
    x->ro_flags = 0;
    x->relro_dep = (struct relro_dep){0};
}

/* Compute and merge the same-file `.dbt` dependency flag (`HEADER_FLAG_RO_*` or `relro_dep`) for a
 * folded load from `ro_src` at `[addr, addr + bytes)`. Clears `x->ro_same_file` if cross-file or
 * incompatible. */
void dbt_ro_record_same_file_flag(struct xlate *x, const struct appine_dbt_source *ro_src,
                                  uint64_t addr, unsigned bytes)
{
    if (!x->ro_same_file)
        return;
    const struct appine_dbt_source *ts = x->text_source;
    if (ts && ro_src->id[2] == APPINE_DBT_RO_RELRO_FLAG) {
        if (ro_src->id[0] == ts->id[0] && ro_src->id[1] == ts->id[1] &&
            ro_src->id[4] == ro_src->len) {
            struct relro_dep rd = {
                .start = ro_src->start,
                .len = ro_src->len,
                .hash = ro_src->id[3],
            };
            if (dbt_relro_dep_valid(&rd) && dbt_relro_dep_merge(&x->relro_dep, &rd))
                return;
        }
        ro_clear_same_file(x);
        return;
    }
    uint32_t this_flag = 0;
    if (ts) {
        if (immutable_source_covers_same_file(ro_src, ts->start, ts->len, ts->id)) {
            this_flag = HEADER_FLAG_RO_SELF;
        } else if (ro_src->id[0] == ts->id[0] && ro_src->id[1] == ts->id[1] &&
                   ro_src->id[2] == 0 && ro_src->id[3] == ts->id[3] &&
                   ro_src->id[4] == ts->id[4] && ts->id[2] > 0 && ro_src->start < ts->start) {
            uint64_t dist = ts->start - ro_src->start;
            if (dist >= ts->id[2]) {
                uint64_t gap_bytes = dist - ts->id[2];
                uint64_t end_off = (addr + bytes) - ro_src->start;
                uint64_t req_pages = (end_off + APPINE_PAGE_SIZE - 1) >> APPINE_PAGE_SHIFT;
                if (!(gap_bytes & PAGE_MASK) &&
                    (gap_bytes >> APPINE_PAGE_SHIFT) <= HEADER_FLAG_RO_GAP_MASK &&
                    req_pages > 0 && req_pages <= HEADER_FLAG_RO_PAGES_MASK &&
                    (req_pages << APPINE_PAGE_SHIFT) <= dist) {
                    this_flag =
                        ((uint32_t)(gap_bytes >> APPINE_PAGE_SHIFT) << HEADER_FLAG_RO_GAP_SHIFT) |
                        (uint32_t)req_pages;
                }
            }
        }
    }
    if (!this_flag || !dbt_ro_flags_merge(&x->ro_flags, this_flag))
        ro_clear_same_file(x);
}

/*
 * Fold a single-register non-writeback load whose compile-time known guest VA lies inside a
 * verified immutable read-only or GNU_RELRO private file mapping (`x->ro_immutable`) and is
 * currently mapped `PROT_READ` in `x->mmu`. Emits a PC-relative literal load (`LDR Rt/Vt, #lit`,
 * resolved to the block's trailing literal pool in `dbt_emit_stubs`) or `MOVZ`/`MOVN` for
 * byte/halfword loads, completely eliminating the inline TLB check and refill stub while keeping
 * `nwatch` guarded at block entry (`force_nwatch`). For non-discarded integer loads, writes the
 * exact loaded value into `*out_konst`/`*out_val` so subsequent dependent loads/branches see a
 * compile-time constant (`dbt_emit_tlb_check_known_reg`, constant `BR`/`BLR`, chained folding).
 */
static bool try_fold_rodata(struct xlate *x, const struct memop *m, bool *out_konst,
                            uint64_t *out_val)
{
    if (out_konst)
        *out_konst = false;
    if (x->trace || !x->ro_immutable || block_bit_test(x->grouped_bits, x->idx) || !m->load ||
        m->pair || m->structure || m->prefetch || (m->mode != M_OFFSET && m->mode != M_LITERAL))
        return false;

    bool use_mov = false;
    unsigned lit_opc = 0, raw_opc = 0;
    if (!ro_classify_load(m, &use_mov, &lit_opc, &raw_opc))
        return false;

    unsigned bytes = memop_bytes(m);
    uint64_t addr = 0;
    if (m->mode == M_LITERAL) {
        addr = (uint64_t)m->imm;
        if (((addr ^ (addr + bytes - 1)) >> APPINE_PAGE_SHIFT) != 0)
            return false;
    } else if (!dbt_known_address(x, m->rn, m->imm, bytes, &addr)) {
        return false;
    }

    unsigned ro_idx = 0;
    const struct appine_dbt_source *ro_src =
        immutable_source_find_range_mode(x->ro_immutable, addr, bytes, false, &ro_idx);
    if (!ro_src)
        return false;
    const uint8_t *hp = appine_mmu_translate(x->mmu, addr, APPINE_PROT_READ);
    if (!hp)
        return false;

    bool discard = !m->simd && m->rt == 31;
    unsigned nwords = (!use_mov && !discard) ? (bytes / 4) : 0;
    if (nwords) {
        if (x->nro_lits >= MAX_RO_LITS)
            return false;
        if (x->n + x->ro_lit_words + nwords +
                (size_t)(x->nstubs + x->fwd_pending + INSN_MAX_STUBS) * MAX_STUB_WORDS +
                INSN_MAX_WORDS >
            MAX_BLOCK_WORDS)
            return false;
    }

    uint32_t lit_words[4] = {0};
    memcpy(lit_words, hp, bytes);

    x->ro_folded = true;
    x->ro_used_mask[ro_idx >> 6] |= UINT64_C(1) << (ro_idx & 63);
    dbt_ro_record_same_file_flag(x, ro_src, addr, bytes);
    if (!m->simd && m->rt < 31)
        x->adrp_elided &= ~(1u << m->rt);

    if (discard) {
        x->st->insns_memory++;
        return true;
    }

    if (use_mov) {
        uint64_t v = 0;
        if (m->size == 0) {
            uint8_t b = ((const uint8_t *)lit_words)[0];
            v = raw_opc == 1 ? (uint64_t)b
              : raw_opc == 2 ? (uint64_t)(int64_t)(int8_t)b
                             : (uint64_t)(uint32_t)(int32_t)(int8_t)b;
        } else {
            uint16_t h;
            memcpy(&h, lit_words, sizeof(h));
            v = raw_opc == 1 ? (uint64_t)h
              : raw_opc == 2 ? (uint64_t)(int64_t)(int16_t)h
                             : (uint64_t)(uint32_t)(int32_t)(int16_t)h;
        }
        if (is_stolen(m->rt)) {
            unsigned dst = dbt_tmp_pick_write(x, m->rt);
            emit_mov_const(x, dst, v);
            emit_store_guest_cached(x, dst, m->rt);
        } else {
            emit_mov_const(x, m->rt, v);
        }
        if (out_konst && out_val) {
            *out_konst = true;
            *out_val = v;
        }
        x->st->insns_memory++;
        return true;
    }

    unsigned dst = m->simd ? m->rt : is_stolen(m->rt) ? dbt_tmp_pick_write(x, m->rt) : m->rt;
    if (!m->simd && is_stolen(m->rt))
        dbt_tmp_kill(x, dst);
    struct ro_lit *lit = &x->ro_lits[x->nro_lits++];
    lit->site = here(x);
    memcpy(lit->words, lit_words, sizeof(lit_words));
    lit->nwords = (uint8_t)nwords;
    x->ro_lit_words += nwords;
    emit(x, enc_ldr_lit(lit_opc, m->simd, dst, 0));
    if (!m->simd && is_stolen(m->rt))
        emit_store_guest_cached(x, dst, m->rt);
    if (!m->simd && out_konst && out_val) {
        *out_konst = true;
        if (lit_opc == 0)
            *out_val = (uint64_t)lit_words[0];
        else if (lit_opc == 1)
            *out_val = (uint64_t)lit_words[0] | ((uint64_t)lit_words[1] << 32);
        else
            *out_val = (uint64_t)(int64_t)(int32_t)lit_words[0];
    }
    x->st->insns_memory++;
    return true;
}

static void emit_const_to_xreg(struct xlate *x, unsigned dst, uint64_t val);

static bool emit_memop(struct xlate *x, const struct memop *m, uint64_t pc, uint64_t *folded_val)
{
    bool folded_konst = false;
    if (try_fold_rodata(x, m, &folded_konst, folded_val))
        return folded_konst;
    if (UNLIKELY(m->mode == M_OFFSET && m->rn < 31 && ((x->adrp_elided >> m->rn) & 1u))) {
        /* A concurrent ro_immutable taint or mprotect invalidated the fold after
         * adrp_is_dead_rodata() elided ADRP m->rn: materialize the page constant and abort
         * publication so an elided ADRP can never reach templates or d->cache. */
        x->adrp_elided &= ~(1u << m->rn);
        x->ro_taint_abort = true;
        emit_const_to_xreg(x, m->rn, x->kval[m->rn]);
    }
    if (m->load && !m->simd) {
        if (m->rt < 31)
            x->adrp_elided &= ~(1u << m->rt);
        if (m->pair && m->rt2 < 31)
            x->adrp_elided &= ~(1u << m->rt2);
    }
    if (x->d->direct_arena_base) {
        emit_memop_direct_arena(x, m, pc);
        return false;
    }
    unsigned rn = m->rn == 31 ? REG_SP : m->rn;
    int slot = x->idx < x->last_mem_idx ? dbt_plan_group(x, m) : -1;
    if (slot >= 0) {
        dbt_emit_group(x, m, pc, slot);
        return false;
    }

    /* 1. guest address → addr_reg (base directly when imm == 0 && non-stolen, else T0) */
    bool in_granule = false, last_ready = false, known = false;
    uint64_t addr = 0;
    unsigned addr_reg = T0;
    unsigned bytes = memop_bytes(m);
    if (m->mode == M_LITERAL) {
        emit_mov_const(x, T0, (uint64_t)m->imm);
        addr = (uint64_t)m->imm;
        known = ((addr ^ (addr + bytes - 1)) >> APPINE_PAGE_SHIFT) == 0;
    } else {
        unsigned base = rn == REG_SP ? SP_HOST : rn;
        if (rn == REG_SP) { /* SP must be 16-byte aligned */
            dbt_emit_sp_check(x, pc);
            int64_t off = m->mode == M_POST ? 0 : m->imm;
            in_granule = m->mode != M_REG && (off & 15) + bytes <= 16;
        } else if (is_stolen(rn)) {
            emit_load_guest_cached(x, T0, rn);
            base = T0;
        }
        switch (m->mode) {
        case M_REG: {
            unsigned idx = m->rm;
            if (is_stolen(idx)) {
                emit_load_guest_cached(x, T1, idx);
                idx = T1;
            }
            emit(x, enc_add_ext(T0, base, idx, m->option, m->shift));
            dbt_tmp_kill(x, T0);
            break;
        }
        case M_POST:
            last_ready = dbt_emit_address_imm_reg(x, base, 0, bytes, in_granule, &addr_reg);
            break;
        default:
            known = m->mode == M_OFFSET && dbt_known_address(x, m->rn, m->imm, bytes, &addr);
            if (known) {
                if (m->imm == 0 && base != T0)
                    addr_reg = base;
                else
                    emit_add_const(x, T0, base, m->imm);
            } else {
                last_ready = dbt_emit_address_imm_reg(x, base, m->imm, bytes, in_granule, &addr_reg);
            }
            break;
        }
    }

    /* 2. TLB */
    if (known)
        dbt_emit_tlb_check_known_reg(x, pc, addr_reg, addr, bytes, !m->load, R_INTERP);
    else
        dbt_emit_tlb_check_reg(x, pc, addr_reg, bytes, !m->load, in_granule, last_ready, R_INTERP);

    /* 3. Access host memory */
    if (m->structure) {
        emit(x, enc_add_lsl(T2, T2, addr_reg, 0));
        emit(x, m->final | T2 << 5);
    } else if (!m->pair) {
        if (m->simd || !is_stolen(m->rt)) {
            emit(x, m->final | addr_reg << 16 | T2 << 5 | m->rt);
        } else if (m->load) {
            emit(x, m->final | addr_reg << 16 | T2 << 5 | T1);
            emit_store_guest_cached(x, T1, m->rt);
        } else {
            unsigned src = T1;
            if (x->tmp_guest[0] == (int8_t)m->rt)
                src = T0;
            else
                emit_load_guest_cached(x, T1, m->rt);
            emit(x, m->final | addr_reg << 16 | T2 << 5 | src);
        }
    } else {
        emit(x, enc_add_lsl(T2, T2, addr_reg, 0));
        bool s1 = !m->simd && is_stolen(m->rt), s2 = !m->simd && is_stolen(m->rt2);
        unsigned h1 = s1 ? T0 : m->rt, h2 = s2 ? T1 : m->rt2;
        if (!m->load) {
            if (s1)
                emit_load_guest_cached(x, T0, m->rt);
            if (s2)
                emit_load_guest_cached(x, T1, m->rt2);
        }
        emit(x, m->final | h2 << 10 | T2 << 5 | h1);
        if (m->load) {
            if (s1)
                emit_store_guest_cached(x, T0, m->rt);
            if (s2)
                emit_store_guest_cached(x, T1, m->rt2);
        }
    }

    /* 4. Base writeback */
    emit_memop_writeback(x, m, rn);
    x->st->insns_memory++;
    return false;
}

/* ---- Exclusive accesses, acquire/release, LSE atomics (the engine/dbt map) ---- */

/*
 * Address of an atomic access, the same as Tier 0's atomic_target: natural alignment is required
 * (so it never crosses a page), and with SP as the base SP must be 16-byte aligned; otherwise
 * Tier 0 is left to report the alignment fault. When `untag` is true (exclusives), clears TBI bits
 * into T0 so LDXR/STXR monitor addresses match across tags; non-exclusive atomics rely on
 * emit_refill's native TBI handling. Afterwards T2 = host address (and T0 = untagged guest address
 * when `untag` is true).
 */
static void emit_atomic_address_off(struct xlate *x, unsigned rn, int64_t off, unsigned bytes,
                                    bool write, bool untag, uint64_t pc)
{
    unsigned base = rn == 31 ? SP_HOST : rn;
    if (rn == 31)
        dbt_emit_sp_check(x, pc);
    else if (is_stolen(rn)) {
        emit_load_guest_cached(x, T0, rn);
        base = T0;
    }
    if (off) {
        emit_add_const(x, T0, base, off);
        base = T0;
    }
    unsigned addr_reg = base;
    if (untag) {
        /* Match Tier 0's exclusive monitor even if LDXR and STXR use different tags. */
        emit(x, enc_and_low(T0, base, DATA_TAG_SHIFT));
        addr_reg = T0;
    }
    if (bytes == 2) {
        emit_to_stub(x, enc_tbnz(addr_reg, 0), FIX_IMM14, R_INTERP, pc);
    } else if (bytes > 2) {
        emit(x, enc_and_low(T1, addr_reg, (unsigned)__builtin_ctz(bytes)));
        emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_INTERP, pc);
    }
    if (x->d->direct_arena_base) {
        emit_arena_addr(x, addr_reg, pc, false);
        dbt_tmp_reset(x);
        x->st->insns_memory++;
        return;
    }
    dbt_emit_tlb_check_reg(x, pc, addr_reg, bytes, write, true, false, R_INTERP);
    emit(x, enc_add_lsl(T2, T2, addr_reg, 0));
    dbt_tmp_reset(x);
    x->st->insns_memory++;
}

static void emit_atomic_address(struct xlate *x, unsigned rn, unsigned bytes, bool write,
                                bool untag, uint64_t pc)
{
    emit_atomic_address_off(x, rn, 0, bytes, write, untag, pc);
}

struct atomic_operand {
    unsigned pos;
    bool in, out;
};

/* Execute verbatim on host address T2: stolen register operands are replaced by T0 and T1 */
static void emit_on_host_address(struct xlate *x, uint32_t insn, const struct atomic_operand *ops,
                                 unsigned n, uint64_t pc, bool is_write)
{
    const unsigned pool[2] = {T0, T1};
    uint32_t out = (insn & ~(31u << 5)) | T2 << 5;
    for (unsigned i = 0; i < n; i++) {
        unsigned r = (insn >> ops[i].pos) & 31;
        if (!is_stolen(r))
            continue;
        out = (out & ~(31u << ops[i].pos)) | pool[i] << ops[i].pos;
        if (ops[i].in)
            emit_load_guest(x, pool[i], r);
    }
    dbt_record_arena_fault(x, pc, is_write, 0);
    emit(x, out);
    for (unsigned i = 0; i < n; i++) {
        unsigned r = (insn >> ops[i].pos) & 31;
        if (is_stolen(r) && ops[i].out)
            emit_store_guest(x, pool[i], r);
    }
}

/* Write host register `src` into guest GPR `dst` (31 = XZR, ignored). */
static void emit_put_xreg(struct xlate *x, unsigned dst, unsigned src)
{
    if (dst == 31)
        return;
    if (is_stolen(dst))
        emit_store_guest(x, src, dst);
    else
        emit(x, enc_mov(dst, src));
}

/* Write immediate constant `val` into guest GPR `dst` (31 = XZR, ignored). */
static void emit_const_to_xreg(struct xlate *x, unsigned dst, uint64_t val)
{
    if (dst == 31)
        return;
    unsigned h = is_stolen(dst) ? T0 : dst;
    emit_mov_const(x, h, val);
    if (h == T0)
        emit_store_guest_cached(x, T0, dst);
}

/* Write STXR's status: 0 for success, 1 for failure */
static void emit_status(struct xlate *x, unsigned rs, unsigned v)
{
    if (rs == 31)
        return;
    unsigned h = is_stolen(rs) ? T0 : rs;
    emit(x, enc_movz(h, v, 0));
    if (h == T0)
        emit_store_guest(x, T0, rs);
}

/* Verify that cpu->excl_addr == T0 and cpu->excl_size == bytes; branches to mismatch[0..1] on miss. */
static void emit_excl_monitor_check(struct xlate *x, unsigned bytes, uint32_t *mismatch[2])
{
    emit(x, enc_ldr_x(T1, CTX, offsetof(struct appine_cpu, excl_addr)));
    emit(x, enc_eor_lsr(T1, T1, T0, 0));
    mismatch[0] = here(x);
    emit(x, enc_cbnz_x(T1));
    emit(x, enc_ldr_w(T1, CTX, offsetof(struct appine_cpu, excl_size)));
    emit(x, enc_sub_imm(T1, T1, bytes, 0));
    mismatch[1] = here(x);
    emit(x, enc_cbnz_x(T1));
}

/* Pick an unused non-stolen host GPR (x0..x15 are never stolen in Default or Go register sets). */
static unsigned pick_borrow(uint32_t used_mask)
{
    unsigned r = 0;
    while (used_mask & (1u << r))
        r++;
    return r;
}

static unsigned alloc_borrow(uint32_t *used_mask, unsigned *saved, unsigned *nsaved)
{
    unsigned r = pick_borrow(*used_mask);
    *used_mask |= 1u << r;
    saved[(*nsaved)++] = r;
    return r;
}

/*
 * LDXR/STXR are rewritten into a compare-and-swap (the same as Tier 0): LDXR records the address,
 * the size and the value it read; STXR first confirms that the exclusive marker is for the same
 * address and the same size, then does a CAS on the host address with ldaxr/stlxr. Between the two
 * instructions there is only register arithmetic, so the host's exclusive monitor is not cleared
 * by our own memory accesses.
 */
static bool translate_exclusive(struct xlate *x, uint32_t insn, uint64_t pc)
{
    unsigned size = FIELD(insn, 31, 30), bytes = 1u << size;
    unsigned rs = FIELD(insn, 20, 16), rn = FIELD(insn, 9, 5), rt = insn & 31;
    size_t addr = offsetof(struct appine_cpu, excl_addr), value = offsetof(struct appine_cpu, excl_value),
           len = offsetof(struct appine_cpu, excl_size);

    if (BIT(insn, 22)) { /* LDXR/LDAXR */
        unsigned h = (rt == 31 || is_stolen(rt)) ? T1 : rt;
        emit_atomic_address(x, rn, bytes, false, true, pc);
        dbt_record_arena_fault(x, pc, false, 0);
        emit(x, BIT(insn, 15) ? enc_ldar(size, h, T2) : enc_ldr_size(size, h, T2));
        emit(x, enc_str_x(T0, CTX, addr));
        emit(x, enc_str_x(h, CTX, value));
        emit(x, enc_movz(T0, bytes, 0));
        emit(x, enc_str_w(T0, CTX, len));
        if (h == T1 && rt != 31)
            emit_store_guest(x, T1, rt);
        return true;
    }

    emit_atomic_address(x, rn, bytes, true, true, pc);
    if (appine_has(APPINE_HWCAP_ATOMICS)) {
        uint32_t *mismatch[2], *differ, *done;
        emit_excl_monitor_check(x, bytes, mismatch);
        emit(x, enc_ldr_x(T0, CTX, value));
        unsigned v = rt;
        if (is_stolen(rt)) {
            emit_load_guest(x, T1, rt);
            v = T1;
        } else {
            emit(x, enc_mov(T1, T0));
        }
        dbt_record_arena_fault(x, pc, true, 0);
        emit(x, enc_casal(size, T0, v, T2));
        if (v == T1)
            emit(x, enc_ldr_x(T1, CTX, value));
        emit(x, enc_eor_lsr(T0, T0, T1, 0));
        differ = here(x);
        emit(x, enc_cbnz_x(T0));
        emit_status(x, rs, 0);
        done = here(x);
        emit(x, enc_b(0));
        patch_local(x, differ, here(x));
        patch_local(x, mismatch[0], here(x));
        patch_local(x, mismatch[1], here(x));
        emit_status(x, rs, 1);
        patch_local(x, done, here(x));
        emit(x, enc_str_w(31, CTX, len));
        return true;
    }
    /*
     * Non-LSE fallback: the value to store is in a stolen register (libgcc's outline atomics all
     * write it this way: on Alpine they do not recognize LSE and always take the LL/SC loop): T0,
     * T1 and T2 are all in use in the CAS loop, so a guest register this instruction does not use
     * is borrowed to hold it. The borrowed register is first saved into its own slot in the cpu
     * struct (unused while translated code runs) and restored afterwards; nothing exits in
     * between, and a host fault does not restore guest state from the ucontext either (guard.c),
     * so nobody can see that it was borrowed. Previously the whole instruction went to Tier 0,
     * exiting more than ten thousand times on every node startup.
     */
    unsigned v = rt, borrow = 0;
    if (is_stolen(rt)) {
        borrow = pick_borrow((rn < 31 ? 1u << rn : 0) | (rs < 31 ? 1u << rs : 0));
        emit_store_guest(x, borrow, borrow);
        emit_load_guest(x, borrow, rt);
        v = borrow;
    }
    uint32_t *mismatch[2], *differ, *done;
    emit_excl_monitor_check(x, bytes, mismatch);
    uint16_t bmask = v != rt ? (uint16_t)(1u << borrow) : 0u;
    uint32_t *loop = here(x);
    emit(x, enc_ldr_x(T1, CTX, value));
    dbt_record_arena_fault(x, pc, true, bmask);
    emit(x, enc_ldaxr(size, T0, T2));
    emit(x, enc_eor_lsr(T0, T0, T1, 0));
    differ = here(x);
    emit(x, enc_cbnz_x(T0));
    dbt_record_arena_fault(x, pc, true, bmask);
    emit(x, enc_stlxr(size, T1, v, T2));
    uint32_t *again = here(x);
    emit(x, enc_cbnz_x(T1));
    patch_local(x, again, loop);
    emit_status(x, rs, 0);
    done = here(x);
    emit(x, enc_b(0));
    patch_local(x, differ, here(x));
    emit(x, enc_clrex());
    patch_local(x, mismatch[0], here(x));
    patch_local(x, mismatch[1], here(x));
    emit_status(x, rs, 1);
    patch_local(x, done, here(x));
    if (v != rt)
        emit_load_guest(x, borrow, borrow);
    emit(x, enc_str_w(31, CTX, len));
    return true;
}

/*
 * Pair exclusives (LDXP/LDAXP/STXP/STLXP) for 8-byte (size = 2) and 16-byte (size = 3) pairs,
 * mirroring Tier 0's atomic.c (value compare-and-swap via ldaxr/stlxr or ldaxp/stlxp).
 */
static bool translate_exclusive_pair(struct xlate *x, uint32_t insn, uint64_t pc)
{
    unsigned size = FIELD(insn, 31, 30), bytes = size == 3 ? 16u : 8u;
    unsigned rs = FIELD(insn, 20, 16), rt2 = FIELD(insn, 14, 10);
    unsigned rn = FIELD(insn, 9, 5), rt = insn & 31;
    size_t addr = offsetof(struct appine_cpu, excl_addr),
           value = offsetof(struct appine_cpu, excl_value),
           len = offsetof(struct appine_cpu, excl_size);

    if (BIT(insn, 22)) { /* LDXP / LDAXP */
        emit_atomic_address(x, rn, bytes, false, true, pc);
        if (size == 2) {
            dbt_record_arena_fault(x, pc, false, 0);
            emit(x, BIT(insn, 15) ? enc_ldar(3, T1, T2) : enc_ldr_size(3, T1, T2));
            emit(x, enc_str_x(T0, CTX, addr));
            emit(x, enc_str_x(T1, CTX, value));
            emit(x, enc_str_x(31, CTX, value + 8));
            emit(x, enc_movz(T0, 8, 0));
            emit(x, enc_str_w(T0, CTX, len));
            if (rt != 31) {
                unsigned h = is_stolen(rt) ? T0 : rt;
                emit(x, enc_ubfx(h, T1, 0, 32));
                if (h == T0)
                    emit_store_guest(x, T0, rt);
            }
            if (rt2 != 31) {
                unsigned h = is_stolen(rt2) ? T0 : rt2;
                emit(x, enc_ubfx(h, T1, 32, 32));
                if (h == T0)
                    emit_store_guest(x, T0, rt2);
            }
            return true;
        }
        /* 16-byte pair: ldaxp + clrex matches atomic.c's single-copy atomic load */
        emit(x, enc_str_x(T0, CTX, addr));
        dbt_record_arena_fault(x, pc, false, 0);
        emit(x, enc_ldaxp_x(T0, T1, T2));
        emit(x, enc_clrex());
        emit(x, enc_stp_x(T0, T1, CTX, (int)value));
        emit(x, enc_movz(T2, 16, 0));
        emit(x, enc_str_w(T2, CTX, len));
        emit_put_xreg(x, rt, T0);
        emit_put_xreg(x, rt2, T1);
        return true;
    }

    /* STXP / STLXP */
    emit_atomic_address(x, rn, bytes, true, true, pc);
    uint32_t *mismatch[2], *differ, *restore, *done, *lse_differ = NULL;
    emit_excl_monitor_check(x, bytes, mismatch);

    uint32_t used = (rn < 31 ? 1u << rn : 0) | (rs < 31 ? 1u << rs : 0) |
                    (rt < 31 ? 1u << rt : 0) | (rt2 < 31 ? 1u << rt2 : 0);
    if (size == 2) {
        if (appine_has(APPINE_HWCAP_ATOMICS)) {
            if (rt == 31) {
                emit(x, enc_movz(T1, 0, 0));
            } else {
                unsigned s1 = is_stolen(rt) ? T0 : rt;
                if (s1 == T0)
                    emit_load_guest(x, T0, rt);
                emit(x, enc_ubfx(T1, s1, 0, 32));
            }
            if (rt2 != 31) {
                unsigned s2 = is_stolen(rt2) ? T0 : rt2;
                if (s2 == T0)
                    emit_load_guest(x, T0, rt2);
                emit(x, enc_orr_lsl(T1, T1, s2, 32));
            }
            emit(x, enc_ldr_x(T0, CTX, value));
            dbt_record_arena_fault(x, pc, true, 0);
            emit(x, enc_casal(3, T0, T1, T2));
            emit(x, enc_ldr_x(T1, CTX, value));
            emit(x, enc_eor_lsr(T0, T0, T1, 0));
            lse_differ = here(x);
            emit(x, enc_cbnz_x(T0));
            /* T0 is 0 here on success (from the EOR/CBNZ check above). */
        } else {
            unsigned b0 = pick_borrow(used);
            emit_store_guest(x, b0, b0);
            if (rt == 31) {
                emit(x, enc_movz(b0, 0, 0));
            } else {
                unsigned s1 = is_stolen(rt) ? T0 : rt;
                if (s1 == T0)
                    emit_load_guest(x, T0, rt);
                emit(x, enc_ubfx(b0, s1, 0, 32));
            }
            if (rt2 != 31) {
                unsigned s2 = is_stolen(rt2) ? T0 : rt2;
                if (s2 == T0)
                    emit_load_guest(x, T0, rt2);
                emit(x, enc_orr_lsl(b0, b0, s2, 32));
            }
            uint16_t bmask = (uint16_t)(1u << b0);
            uint32_t *loop = here(x);
            emit(x, enc_ldr_x(T1, CTX, value));
            dbt_record_arena_fault(x, pc, true, bmask);
            emit(x, enc_ldaxr(3, T0, T2));
            emit(x, enc_eor_lsr(T0, T0, T1, 0));
            differ = here(x);
            emit(x, enc_cbnz_x(T0));
            dbt_record_arena_fault(x, pc, true, bmask);
            emit(x, enc_stlxr(3, T1, b0, T2));
            uint32_t *again = here(x);
            emit(x, enc_cbnz_x(T1));
            patch_local(x, again, loop);
            /* T0 is 0 here on success (from the EOR/CBNZ check above). */
            restore = here(x);
            emit(x, enc_b(0));
            patch_local(x, differ, here(x));
            emit(x, enc_clrex());
            emit(x, enc_movz(T0, 1, 0));
            patch_local(x, restore, here(x));
            emit_load_guest(x, b0, b0);
        }
    } else {
        unsigned b[4], nb = 0;
        unsigned exp0 = alloc_borrow(&used, b, &nb);
        unsigned exp1 = alloc_borrow(&used, b, &nb);
        unsigned v0 = (rt < 31 && is_stolen(rt)) ? alloc_borrow(&used, b, &nb) : rt;
        unsigned v1 = (rt2 < 31 && is_stolen(rt2))
                          ? (rt2 == rt ? v0 : alloc_borrow(&used, b, &nb))
                          : rt2;
        uint16_t bmask = 0;
        for (unsigned i = 0; i < nb; i++) {
            emit_store_guest(x, b[i], b[i]);
            bmask |= (uint16_t)(1u << b[i]);
        }
        emit(x, enc_ldp_x(exp0, exp1, CTX, (int)value));
        if (v0 != rt)
            emit_load_guest(x, v0, rt);
        if (v1 != rt2 && rt2 != rt)
            emit_load_guest(x, v1, rt2);
        uint32_t *loop = here(x);
        dbt_record_arena_fault(x, pc, true, bmask);
        emit(x, enc_ldaxp_x(T0, T1, T2));
        emit(x, enc_eor_lsr(T0, T0, exp0, 0));
        emit(x, enc_eor_lsr(T1, T1, exp1, 0));
        emit(x, enc_orr_reg(T0, T0, T1));
        differ = here(x);
        emit(x, enc_cbnz_x(T0));
        dbt_record_arena_fault(x, pc, true, bmask);
        emit(x, enc_stlxp_x(T1, v0, v1, T2));
        uint32_t *again = here(x);
        emit(x, enc_cbnz_x(T1));
        patch_local(x, again, loop);
        /* T0 is 0 here on success (from the EOR/ORR/CBNZ check above). */
        restore = here(x);
        emit(x, enc_b(0));
        patch_local(x, differ, here(x));
        emit(x, enc_clrex());
        emit(x, enc_movz(T0, 1, 0));
        patch_local(x, restore, here(x));
        for (unsigned i = 0; i < nb; i++)
            emit_load_guest(x, b[i], b[i]);
    }
    done = here(x);
    emit(x, enc_b(0));
    if (lse_differ)
        patch_local(x, lse_differ, here(x));
    patch_local(x, mismatch[0], here(x));
    patch_local(x, mismatch[1], here(x));
    emit(x, enc_movz(T0, 1, 0));
    patch_local(x, done, here(x));
    emit_put_xreg(x, rs, T0);
    emit(x, enc_str_w(31, CTX, len));
    return true;
}

/* The encoding has been confirmed valid by tier0_defined; when false is returned, no instruction
 * has been emitted yet */
static bool translate_atomic(struct xlate *x, uint32_t insn, uint64_t pc)
{
    unsigned size = FIELD(insn, 31, 30), rn = FIELD(insn, 9, 5);
    /* LRCPC2's LDAPUR* and STLUR*: check base plus offset, and execute verbatim on the host
     * address with the offset removed */
    if ((insn & 0x3f200c00) == 0x19000000) {
        bool load = FIELD(insn, 23, 22) != 0;
        int64_t off = (int64_t)((uint64_t)FIELD(insn, 20, 12) << 55) >> 55;
        struct atomic_operand rt = {0, !load, load};
        emit_atomic_address_off(x, rn, off, 1u << size, !load, false, pc);
        emit_on_host_address(x, insn & ~(0x1ffu << 12), &rt, 1, pc, !load);
        return true;
    }
    if ((insn & 0x3f000000) == 0x08000000) {
        unsigned o2 = BIT(insn, 23), o1 = BIT(insn, 21);
        if (!o2 && !o1)
            return translate_exclusive(x, insn, pc);
        if (!o2) {
            if (size >= 2)
                return translate_exclusive_pair(x, insn, pc);
            /* Neither CASP register pair may be stolen */
            unsigned rs = FIELD(insn, 20, 16), rt = insn & 31;
            if (is_stolen(rs) || is_stolen(rs + 1) || is_stolen(rt) || is_stolen(rt + 1))
                return false;
            emit_atomic_address(x, rn, 8u << size, true, false, pc);
            dbt_record_arena_fault(x, pc, true, 0);
            emit(x, (insn & ~(31u << 5)) | T2 << 5);
            return true;
        }
        if (!o1) { /* LDAR/STLR */
            bool load = BIT(insn, 22);
            struct atomic_operand rt = {0, !load, load};
            emit_atomic_address(x, rn, 1u << size, !load, false, pc);
            emit_on_host_address(x, insn, &rt, 1, pc, !load);
            return true;
        }
        /* CAS: Rs is the compare value and also receives the old value */
        struct atomic_operand ops[2] = {{16, true, true}, {0, true, false}};
        emit_atomic_address(x, rn, 1u << size, true, false, pc);
        emit_on_host_address(x, insn, ops, 2, pc, true);
        return true;
    }
    /* LDAPR (LRCPC; Tier 0 has confirmed the host has it): executed verbatim on the host address
     * like LDAR; Rs is not an operand */
    if (dbt_is_ldapr(insn)) {
        struct atomic_operand rt = {0, false, true};
        emit_atomic_address(x, rn, 1u << size, false, false, pc);
        emit_on_host_address(x, insn, &rt, 1, pc, false);
        return true;
    }
    /* LD<op>, SWP */
    struct atomic_operand ops[2] = {{16, true, false}, {0, false, true}};
    emit_atomic_address(x, rn, 1u << size, true, false, pc);
    emit_on_host_address(x, insn, ops, 2, pc, true);
    return true;
}

/* ---- Branches and system instructions ---- */

/*
 * Function calls (BL, BLR): a host bl skips the "landing pad" right after it, so the host's
 * return address stack records the landing pad; the landing pad is a link stub linked to the
 * block at the guest return address. The bl's target pushes (guest return address, landing pad)
 * onto the shadow return stack and sets guest x30 to the return address. The caller then emits
 * the code that jumps to the callee (T0 unchanged).
 *
 * When RET sees that the guest address at the top of the stack equals x30, it pops and jumps
 * back to the landing pad with a host ret, predicted by the host's return address stack; when
 * they differ (longjmp, signal handlers, coroutine switches) it looks up the jump cache as usual.
 * Every entry in the stack jumps to code that continues at the guest address it records (empty
 * entries jump to rs_miss), so whatever the guest sets x30 to, it never jumps to the wrong
 * place.
 */
static void emit_call(struct xlate *x, uint64_t pc)
{
    size_t rs = offsetof(struct appine_cpu, dbt_rs);
    uint32_t *site = here(x);
    emit(x, enc_bl(0));
    /* pc + 4 is strictly forward, so every cycle still passes a backward/indirect kick check. */
    emit_exit_stub_call_pad(x, pc + 4); /* landing pad */
    patch_local(x, site, here(x));
    emit(x, enc_ldr_x(T1, CTX, rs));
    emit(x, enc_add_imm(T2, T1, 16, 0));
    emit(x, enc_bfxil_low(T1, T2, RS_SHIFT));
    emit(x, enc_str_x(T1, CTX, rs));
    /* Build pc + 4 as immediate ALU ops instead of loading from executable code cache. */
    emit_mov_const(x, T2, pc + 4);
    emit(x, enc_stp_x(T2, 30, T1, 0));
    emit(x, enc_mov(30, T2));
}

/* RET X30: when the top of the shadow return stack matches, pop and return via the host's return
 * address stack; otherwise branch to the shared out-of-line d->ret_miss jump-cache probe. */
static void emit_predicted_return(struct xlate *x)
{
    size_t rs = offsetof(struct appine_cpu, dbt_rs);
    emit(x, enc_ldr_x(T1, CTX, rs));
    emit(x, enc_ldp_x(T0, T2, T1, 0));
    emit(x, enc_eor_lsr(T0, T0, 30, 0));
    uint32_t *miss = here(x);
    emit(x, enc_cbnz_x(T0));
    emit(x, enc_sub_imm(T0, T1, 16, 0));
    emit(x, enc_bfxil_low(T1, T0, RS_SHIFT));
    emit(x, enc_str_x(T1, CTX, rs));
    emit(x, enc_ret_reg(T2));
    patch_local(x, miss, here(x));
    emit_to_routine(x, TO_RET_MISS);
}

/* Replace a conditional branch's register operand with a directly readable host register */
uint32_t dbt_branch_operand(struct xlate *x, uint32_t insn)
{
    unsigned rt = insn & 31;
    if (!is_stolen(rt))
        return insn;
    unsigned h = dbt_tmp_find(x, rt);
    if (h != 31)
        return (insn & ~31u) | h;
    unsigned dst = (x->tmp_guest[0] < 0 && x->grp_reg[2] < 0)   ? T0
                   : (x->tmp_guest[1] < 0 && x->grp_reg[1] < 0) ? T1
                   : x->tmp_guest[0] < 0                        ? T0
                   : x->tmp_guest[1] < 0                        ? T1
                                                                : T0;
    emit_load_guest_cached(x, dst, rt);
    return (insn & ~31u) | dst;
}

/* Copy an X register operand to T0. Register 31 denotes XZR here. */
static void emit_xreg_to_t0(struct xlate *x, unsigned reg)
{
    if (reg == 31) {
        emit(x, enc_movz(T0, 0, 0));
        dbt_tmp_kill(x, T0);
    } else if (is_stolen(reg)) {
        emit_load_guest_cached(x, T0, reg);
    } else {
        emit(x, enc_mov(T0, reg));
        dbt_tmp_kill(x, T0);
    }
}

/* A changed FPCR needs Tier 0 to set the guest mode for the next entry. */
static void emit_fpcr_write_check(struct xlate *x, unsigned src, uint64_t pc)
{
    emit_mov_const(x, T1, fpcr_write_mask());
    emit(x, enc_and_reg(T1, src, T1));
    emit(x, enc_ldr_x(T0, CTX, offsetof(struct appine_cpu, fpcr)));
    emit(x, enc_eor_lsr(T1, T1, T0, 0));
    dbt_tmp_reset(x);
    emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_INTERP, pc);
}

/* Store 32-bit host register `reg` (31 = WZR) into cpu->dit (clobbers T1). */
static void emit_store_dit_w(struct xlate *x, unsigned reg)
{
    size_t dit = offsetof(struct appine_cpu, dit);
    emit_add_const(x, T1, CTX, (int64_t)(dit & ~(size_t)0xfff));
    emit(x, enc_str_w(reg, T1, dit & 0xfff));
    dbt_tmp_kill(x, T1);
}

static inline uint32_t enc_msr_dit_imm(unsigned val)
{
    return 0xd503405fu | (val & 1u) << 8;
}

static void emit_fwd_branch(struct xlate *x, uint32_t insn, enum fixup_kind kind,
                            uint16_t target_idx, uint64_t target_pc)
{
    uint32_t *site = here(x);
    emit(x, insn);
    x->fwd_fixups[x->fwd_count++] = (struct fwd_fixup){
        .site = site,
        .target_pc = target_pc,
        .target_idx = target_idx,
        .kind = (uint8_t)kind,
        .resolved = false,
    };
    x->fwd_pending++;
    int js = x->join_slot[target_idx];
    if (js >= 0) {
        unsigned jsu = (unsigned)js;
        if (!block_bit_test(x->join_seen, jsu)) {
            block_bit_set(x->join_seen, jsu);
            if (x->sp_aligned)
                block_bit_set(x->join_sp_aligned, jsu);
            else
                block_bit_clear(x->join_sp_aligned, jsu);
            x->join_arena_ok[js] = x->arena_ok_mask;
            x->join_t2_reg[js] = x->t2_base_reg;
            x->join_t2_off[js] = x->t2_base_off;
            x->join_t2_const[js] = x->t2_const_gva;
            for (unsigned k = 0; k < 3; k++)
                x->join_grp_reg[js][k] = x->grp_reg[k];
            dbt_ka_copy(&x->join_konst[js], x->join_kval[js], &x->join_affine[js],
                        x->join_affine_base[js], x->join_affine_off[js], x->konst, x->kval,
                        x->affine_valid, x->affine_base, x->affine_off);
        } else {
            if (!x->sp_aligned)
                block_bit_clear(x->join_sp_aligned, jsu);
            x->join_arena_ok[js] &= x->arena_ok_mask;
            if (x->join_t2_reg[js] != ARENA_T2_NONE &&
                (x->join_t2_reg[js] != x->t2_base_reg ||
                 (x->join_t2_reg[js] == ARENA_T2_CONST
                      ? x->join_t2_const[js] != x->t2_const_gva
                      : x->join_t2_off[js] != x->t2_base_off)))
                x->join_t2_reg[js] = ARENA_T2_NONE;
            for (unsigned k = 0; k < 3; k++) {
                if (x->join_grp_reg[js][k] != x->grp_reg[k])
                    x->join_grp_reg[js][k] = -1;
            }
            dbt_ka_meet(&x->join_konst[js], x->join_kval[js], &x->join_affine[js],
                        x->join_affine_base[js], x->join_affine_off[js], x->konst, x->kval,
                        x->affine_valid, x->affine_base, x->affine_off);
        }
    }
}

static bool translate_branch_sys(struct xlate *x, uint32_t insn, uint64_t pc)
{
    /* Unconditionally-defined ARMv8.0 branches/HINT/SVC first (matching dbt_tier0_base_defined):
     * no Tier 0 probe needed. Only returning true requires updating x->konst / x->affine_valid;
     * returning false ends the block or enters a join that meets both. */
    if ((insn & 0x7c000000u) == 0x14000000u) { /* B / BL */
        uint64_t target = pc + (uint64_t)(sext(FIELD(insn, 25, 0), 26) * 4);
        bool is_call = BIT(insn, 31) != 0;
        if (!is_call && x->has_fwd && x->fwd_target[x->idx]) {
            emit_fwd_branch(x, enc_b(0), FIX_IMM26, x->fwd_target[x->idx], target);
            x->konst = 0;
            x->affine_valid = 0;
            dbt_arena_reset(x);
            return true;
        }
        if (is_call)
            emit_call(x, pc);
        /* Skip trace profiling on BL (function entries) and far backward B (tail calls), while
         * keeping short backward B that closes real loops (e.g. CPython while loops). */
        bool no_prof = is_call || (target <= pc && pc - target > TRACE_MAX_BACK_DIST);
        emit_exit_stub_flags(x, chain_reason(x, pc, target), target, no_prof);
        return false;
    }
    if ((insn & 0xff000010u) == 0x54000000u || (insn & 0x7e000000u) == 0x34000000u) { /* B.cond/CBZ/CBNZ */
        uint64_t target = pc + (uint64_t)(sext(FIELD(insn, 23, 5), 19) * 4);
        /* Bits 4:0 of B.cond are the condition code, kept as is; CBZ/CBNZ's are a register */
        uint32_t base = BIT(insn, 30) ? insn : dbt_branch_operand(x, insn);
        if (x->has_fwd && x->fwd_target[x->idx]) {
            emit_fwd_branch(x, base & ~(0x7ffffu << 5), FIX_IMM19, x->fwd_target[x->idx], target);
            return true;
        }
        emit_to_stub(x, base & ~(0x7ffffu << 5), FIX_IMM19, chain_reason(x, pc, target), target);
        return true; /* the not-taken side is translated next; the taken side is a side exit */
    }
    if ((insn & 0x7e000000u) == 0x36000000u) { /* TBZ/TBNZ */
        uint64_t target = pc + (uint64_t)(sext(FIELD(insn, 18, 5), 14) * 4);
        uint32_t base = dbt_branch_operand(x, insn) & ~(0x3fffu << 5);
        if (x->has_fwd && x->fwd_target[x->idx]) {
            emit_fwd_branch(x, base, FIX_IMM14, x->fwd_target[x->idx], target);
            return true;
        }
        emit_to_stub(x, base, FIX_IMM14, chain_reason(x, pc, target), target);
        return true;
    }
    uint32_t reg_branch = insn & 0xfffffc1fu;
    if (reg_branch == 0xd65f0000u || reg_branch == 0xd61f0000u || reg_branch == 0xd63f0000u) {
        /* Capture the raw target before BLR writes X30. Tagged targets miss the jump cache. */
        unsigned rn = FIELD(insn, 9, 5);
        if (reg_branch == 0xd65f0000u && rn == 30) {
            emit_predicted_return(x);
            return false;
        }
        if (reg_branch != 0xd65f0000u && rn < 31 && ((x->konst >> rn) & 1)) {
            uint64_t target = untag_pc(x->kval[rn]);
            if (target != 0 && (target & (3 | ~PC_MASK)) == 0) {
                bool is_call = reg_branch == 0xd63f0000u;
                if (is_call)
                    emit_call(x, pc);
                bool no_prof = is_call || (target <= pc && pc - target > TRACE_MAX_BACK_DIST);
                emit_exit_stub_flags(x, chain_reason(x, pc, target), target, no_prof);
                return false;
            }
        }
        bool capture = rn == 31 || is_stolen(rn) || (reg_branch == 0xd63f0000u && rn == 30);
        if (capture)
            emit_xreg_to_t0(x, rn);
        if (reg_branch == 0xd63f0000u)
            emit_call(x, pc);
        unsigned target = capture ? T0 : rn;
        emit_jc_probe(x, target);
        emit_to_stub(x, enc_cbnz_x(T2), FIX_IMM19, R_LOOKUP, target);
        emit(x, enc_br(T1));
        return false;
    }
    if (insn == 0xd4000001u) { /* SVC #0 */
        emit_exit_stub(x, R_SVC, pc + 4);
        return false;
    }
    if ((insn & 0xfffff01fu) == 0xd503201fu) { /* HINT: NOP, except YIELD which runs verbatim */
        if (insn == 0xd503203fu) {
            emit(x, insn);
            x->st->insns_copied++;
        }
        return true;
    }
    /* Remaining system/exception encodings go through Tier 0's cached whitelist probe. */
    if (!dbt_tier0_probe(x->probe, x->defined, insn, pc))
        return fallback(x, pc);
    /* CFINV, XAFLAG, AXFLAG (FlagM/FlagM2): change only NZCV, whitelist confirmed above. */
    if (insn == 0xd500401fu || insn == 0xd500403fu || insn == 0xd500405fu) {
        emit(x, insn);
        x->st->insns_copied++;
        return true;
    }
    /* Barriers (including SB): the whitelist has already been confirmed by Tier 0 */
    if ((insn & 0xfffff01fu) == 0xd503301fu) {
        unsigned op2 = FIELD(insn, 7, 5);
        if (op2 == 2) { /* CLREX: clear the guest's exclusive marker */
            emit(x, enc_str_w(31, CTX, offsetof(struct appine_cpu, excl_size)));
            x->st->insns_remapped++;
            return true;
        }
        /* Complete the barrier before resuming at pc + 4 with any changed blocks retired. */
        emit(x, insn);
        if (op2 == 4 || op2 == 6) {
            emit(x, enc_ldr_x(T0, CTX, offsetof(struct appine_cpu, ivau_page)));
            dbt_tmp_kill(x, T0);
            emit_to_stub(x, enc_cbnz_x(T0), FIX_IMM19, R_CODE, pc + 4);
        }
        x->st->insns_copied++;
        return true;
    }
    /* MSR DIT, #imm: feature already verified by Tier 0 probe; update cpu->dit and host DIT.
     * appine_dbt_run syncs cpu.c's host_dit cache on exit and before Tier 0 steps. */
    if ((insn & 0xfffff0ffu) == 0xd503405fu) {
        unsigned val = BIT(insn, 8);
        if (val) {
            emit(x, enc_movz(T0, 1, 0));
            dbt_tmp_kill(x, T0);
            emit_store_dit_w(x, T0);
        } else {
            emit_store_dit_w(x, 31);
        }
        emit(x, enc_msr_dit_imm(val));
        x->st->insns_remapped++;
        x->konst = 0;
        x->affine_valid = 0;
        return true;
    }
    if ((insn & 0xffd00000u) == 0xd5100000u) { /* MRS/MSR */
        bool read = BIT(insn, 21);
        unsigned rt = insn & 31;
        unsigned sysreg = FIELD(insn, 20, 5);
        bool ok = false;
        switch (sysreg) {
        case SYSREG_FPSR:
            if (!read) {
                /* Lazy FP activation ensures host FPSR is live. Mask cumulative bits and skip the
                 * serializing msr fpsr when unchanged. */
                if (rt == 31) {
                    emit(x, enc_movz(T0, 0, 0));
                } else {
                    unsigned src = is_stolen(rt) ? T0 : rt;
                    if (src == T0)
                        emit_load_guest_cached(x, T0, rt);
                    emit_mov_const(x, T1, FPSR_MASK);
                    emit(x, enc_and_reg(T0, src, T1));
                }
                emit(x, enc_mrs_fpsr(T1));
                emit_msr_if_changed(x, T1, T0, enc_msr_fpsr(T0));
                dbt_tmp_reset(x);
                x->st->insns_remapped++;
                ok = true;
                break;
            }
            /* fallthrough */
        case SYSREG_NZCV:
        /* tier0_probe rejects writes to the timers. */
        case SYSREG_CNTFRQ_EL0:
        case SYSREG_CNTVCT_EL0:
        case SYSREG_CNTVCTSS_EL0: {
            struct operands o = {.n = 1, .pos = {0}, .sp = {false}, .writes_rd = read};
            ok = emit_operands(x, insn, &o);
            break;
        }
        case SYSREG_DIT: {
            /* Feature already verified by Tier 0 probe. */
            if (read) {
                struct operands o = {.n = 1, .pos = {0}, .sp = {false}, .writes_rd = true};
                ok = emit_operands(x, insn, &o);
                break;
            }
            if (rt == 31) {
                emit_store_dit_w(x, 31);
                emit(x, enc_msr_dit_imm(0));
            } else {
                unsigned h = is_stolen(rt) ? T0 : rt;
                if (h == T0)
                    emit_load_guest_cached(x, T0, rt);
                emit(x, enc_ubfx(T2, h, 24, 1));
                emit_store_dit_w(x, T2);
                emit(x, (insn & ~31u) | h); /* msr dit, <h> */
                dbt_grp_kill_reg(x, T2);
            }
            x->st->insns_remapped++;
            ok = true;
            break;
        }
        case SYSREG_FPCR:
        case SYSREG_TPIDR_EL0: {
            bool fpcr = sysreg == SYSREG_FPCR;
            size_t off = fpcr ? offsetof(struct appine_cpu, fpcr) : offsetof(struct appine_cpu, tpidr_el0);
            if (!read) {
                unsigned h = rt;
                if (is_stolen(rt)) {
                    h = dbt_tmp_find(x, rt);
                    if (h == 31 || (fpcr && h == T1)) {
                        emit_load_guest_cached(x, T0, rt);
                        h = T0;
                    }
                }
                if (fpcr)
                    emit_fpcr_write_check(x, h, pc);
                else
                    emit(x, enc_str_x(h, CTX, off));
            } else if (rt != 31) {
                if (is_stolen(rt)) {
                    unsigned h = dbt_tmp_pick_write(x, rt);
                    emit(x, enc_ldr_x(h, CTX, off));
                    emit_store_guest_cached(x, h, rt);
                } else {
                    emit(x, enc_ldr_x(rt, CTX, off));
                }
            }
            x->st->insns_remapped++;
            ok = true;
            break;
        }
        case SYSREG_DCZID_EL0:
        case SYSREG_CTR_EL0:
        case SYSREG_TPIDRRO_EL0: { /* read-only, writes already rejected by Tier 0 probe */
            uint64_t val = sysreg == SYSREG_CTR_EL0      ? CTR_VALUE
                           : sysreg == SYSREG_DCZID_EL0  ? DCZID_VALUE
                                                         : 0;
            emit_const_to_xreg(x, rt, val);
            x->st->insns_remapped++;
            ok = true;
            break;
        }
        default: {
            uint64_t id;
            if (read && appine_has(APPINE_HWCAP_CPUID) && appine_id_register(sysreg, &id)) {
                emit_const_to_xreg(x, rt, id);
                x->st->insns_remapped++;
                ok = true;
            }
            break;
        }
        }
        if (!ok)
            return fallback(x, pc);
        if (read) {
            kill_gpr_state(x, rt);
        } else {
            x->konst = 0;
            x->affine_valid = 0;
        }
        return true;
    }
    /* DC ZVA: zero the whole block containing the address; a block is always within one page */
    if ((insn & 0xffffffe0u) == 0xd50b7420u) {
        emit_xreg_to_t0(x, insn & 31);
        emit(x, enc_and_clear_low(T0, T0, 6));
        _Static_assert(DCZ_BLOCK == 64, "the block size of DC ZVA");
        if (x->d->direct_arena_base) {
            emit_arena_addr(x, T0, pc, false);
        } else {
            dbt_emit_tlb_check(x, pc, DCZ_BLOCK, true, true, false, R_INTERP);
            emit(x, enc_add_lsl(T2, T2, T0, 0));
        }
        for (int off = 0; off < DCZ_BLOCK; off += 16) {
            dbt_record_arena_fault(x, pc, true, 0);
            emit(x, enc_stp_x(31, 31, T2, off));
        }
        dbt_tmp_reset(x);
        x->st->insns_memory++;
        x->konst = 0;
        x->affine_valid = 0;
        return true;
    }
    /*
     * DC CVAC, DC CVAU, DC CIVAC, DC CVAP, DC CVADP, IC IVAU: as in Tier 0, the address is only
     * checked for read access (the DC CVAP and CVADP features have been confirmed by Tier 0).
     * ic ivau does not exit on every instruction: it records its page (a JIT flushing its cache
     * executes dozens of them per page), and the next dsb or isb exits so that dbt_run
     * invalidates the page's translations in place, in one go; when another page is already
     * recorded, Tier 0 executes this one, and dbt_run invalidates both pages right after it.
     */
    uint32_t cmo = insn & 0xffffffe0u;
    if (cmo == 0xd50b7a20u || cmo == 0xd50b7b20u || cmo == 0xd50b7e20u || cmo == 0xd50b7520u ||
        cmo == 0xd50b7c20u || cmo == 0xd50b7d20u) {
        emit_xreg_to_t0(x, insn & 31);
        if (x->d->direct_arena_base) {
            emit_arena_addr(x, T0, pc, false);
            dbt_record_arena_fault(x, pc, false, 0);
            emit(x, enc_ldr_size(0, T1, T2));
        } else {
            dbt_emit_tlb_check(x, pc, 1, false, true, false, R_INTERP);
        }
        if (cmo == 0xd50b7520u) {
            emit(x, enc_and_ror(T0, T0, DATA_TAG_SHIFT - APPINE_PAGE_SHIFT, 64 - APPINE_PAGE_SHIFT));
            /* Zero means no pending page. Tier 0 returns this address explicitly. */
            emit_to_stub(x, enc_cbz_x(T0), FIX_IMM19, R_INTERP, pc);
            emit(x, enc_ldr_x(T1, CTX, offsetof(struct appine_cpu, ivau_page)));
            emit(x, enc_eor_lsr(T2, T1, T0, 0));
            uint32_t *same_page = here(x);
            emit(x, enc_cbz_x(T2));
            emit_to_stub(x, enc_cbnz_x(T1), FIX_IMM19, R_INTERP, pc);
            emit(x, enc_str_x(T0, CTX, offsetof(struct appine_cpu, ivau_page)));
            patch_local(x, same_page, here(x));
        }
        dbt_tmp_reset(x);
        x->st->insns_memory++;
        x->konst = 0;
        x->affine_valid = 0;
        return true;
    }
    return fallback(x, pc);
}

/* On a cache miss, run the instruction on the probe CPU so both tiers agree on its validity.
 * Running the probe for every translated instruction cost two percentage points at Java startup. */
bool dbt_tier0_defined_slow(struct appine_cpu *probe, uint64_t *entry, uint32_t insn, uint64_t pc)
{
    probe->pc = pc;
    probe->sp = 0;
    bool ok = appine_interp_exec(probe, insn) != APPINE_EXIT_UNDEF;
    *entry = (uint64_t)1 << 40 | (uint64_t)insn << 1 | ok;
    return ok;
}

void dbt_affine_kill(struct xlate *x, unsigned r)
{
    x->affine_valid &= ~(1u << r);
    for (uint32_t bits = x->affine_valid; bits; bits &= bits - 1) {
        unsigned k = (unsigned)__builtin_ctz(bits);
        if (x->affine_base[k] == r)
            x->affine_valid &= ~(1u << k);
    }
}

static void affine_add_inplace(struct xlate *x, unsigned r, int64_t imm)
{
    if ((x->affine_valid >> r) & 1) {
        x->affine_off[r] += imm;
        return;
    }
    for (uint32_t bits = x->affine_valid; bits; bits &= bits - 1) {
        unsigned k = (unsigned)__builtin_ctz(bits);
        if (x->affine_base[k] == r)
            x->affine_off[k] -= imm;
    }
}

static void affine_set(struct xlate *x, unsigned rd, unsigned rn, int64_t imm)
{
    unsigned base = ((x->affine_valid >> rn) & 1) ? x->affine_base[rn] : rn;
    int64_t off = ((x->affine_valid >> rn) & 1) ? x->affine_off[rn] + imm : imm;
    if (base == rd) {
        affine_add_inplace(x, rd, off);
        return;
    }
    dbt_affine_kill(x, rd);
    x->affine_base[rd] = (uint8_t)base;
    x->affine_off[rd] = off;
    x->affine_valid |= 1u << rd;
}

/* Emit a decoded memory operation (hoisted, active group member, or standalone) and update
 * block-local konst/affine state using the already-decoded `struct memop`. */
static inline void emit_decoded_memop(struct xlate *x, const struct memop *m, uint64_t pc)
{
    if (m->prefetch)
        return;
    bool folded_konst = false;
    uint64_t folded_val = 0;
    if (x->hoist && x->hoist->step_slot[x->idx] >= 0) {
        int slot = x->hoist->step_slot[x->idx];
        int64_t off = x->hoist->step_off[x->idx];
        unsigned base_reg = dbt_grp_acquire(x, slot, m, off, true);
        dbt_emit_member(x, m, off, base_reg);
        x->st->insns_grouped++;
    } else if (x->active_groups && is_grouped_idx(x, x->idx)) {
        bool matched = false;
        for (unsigned mask = x->active_groups; mask; mask &= mask - 1) {
            int i = __builtin_ctz(mask);
            struct group *g = &x->groups[i];
            if (x->idx != g->idx[g->next])
                continue;
            int64_t off = g->off[g->next++];
            unsigned base_reg = dbt_grp_acquire(x, i, m, off, g->spill);
            dbt_emit_member(x, m, off, base_reg);
            if (g->next >= g->n) {
                x->active_groups &= (uint8_t)~(1u << i);
                dbt_grp_kill_slot(x, i);
            }
            x->st->insns_grouped++;
            matched = true;
            break;
        }
        if (!matched)
            folded_konst = emit_memop(x, m, pc, &folded_val);
    } else {
        folded_konst = emit_memop(x, m, pc, &folded_val);
    }
    if (folded_konst && m->rt < 31) {
        x->konst |= 1u << m->rt;
        x->kval[m->rt] = folded_val;
        dbt_arena_kill_reg(x, m->rt);
        if (folded_val < APPINE_DIRECT_ARENA_SIZE)
            x->arena_ok_mask |= UINT32_C(1) << m->rt;
        if (x->last_const_gen < x->limit)
            x->last_const_gen = x->limit;
    } else {
        if (m->load && !m->simd) {
            if (m->rt < 31)
                dbt_arena_kill_reg(x, m->rt);
            if (m->pair && m->rt2 < 31)
                dbt_arena_kill_reg(x, m->rt2);
        }
        if (x->konst) {
            if (m->mode == M_PRE || m->mode == M_POST) {
                if (m->wb_reg)
                    x->konst &= ~(1u << m->rn);
                else if (m->rn < 31 && ((x->konst >> m->rn) & 1))
                    x->kval[m->rn] += (uint64_t)m->imm;
            }
            if (m->load && !m->simd) {
                if (m->rt < 31)
                    x->konst &= ~(1u << m->rt);
                if (m->pair && m->rt2 < 31)
                    x->konst &= ~(1u << m->rt2);
            }
        }
    }
    if (x->affine_valid) {
        if (m->load && !m->simd) {
            if (m->rt < 31)
                dbt_affine_kill(x, m->rt);
            if (m->pair && m->rt2 < 31)
                dbt_affine_kill(x, m->rt2);
        }
        if (m->mode == M_PRE || m->mode == M_POST) {
            if (m->wb_reg)
                dbt_affine_kill(x, m->rn);
            else
                affine_add_inplace(x, m->rn, m->imm);
        }
    }
    if (x->adrp_elided) {
        if (m->load && !m->simd) {
            if (m->rt < 31)
                x->adrp_elided &= ~(1u << m->rt);
            if (m->pair && m->rt2 < 31)
                x->adrp_elided &= ~(1u << m->rt2);
        }
        if ((m->mode == M_PRE || m->mode == M_POST) && m->rn < 31)
            x->adrp_elided &= ~(1u << m->rn);
    }
}

/* Update block-local konst/affine/arena state after an inline-translated exclusive/atomic insn. */
static void update_atomic_state(struct xlate *x, uint32_t insn)
{
    if (!x->konst && !x->affine_valid && !x->adrp_elided && !x->arena_ok_mask &&
        x->t2_base_reg < 0)
        return;
    unsigned rd = insn & 31;
    if (dbt_is_ldar_stlr(insn)) {
        if (BIT(insn, 22))
            kill_gpr_state(x, rd);
        return;
    }
    if (dbt_is_ldapr(insn)) {
        kill_gpr_state(x, rd);
        return;
    }
    unsigned rs = FIELD(insn, 20, 16);
    unsigned rt2 = FIELD(insn, 14, 10);
    if (x->konst || x->adrp_elided || x->arena_ok_mask || x->t2_base_reg >= 0) {
        uint32_t kill = 3u << rd | 3u << rs;
        if (rt2 < 31)
            kill |= 1u << rt2;
        kill &= UINT32_C(0x7fffffff); /* atomics never write SP (bit 31) */
        x->konst &= ~kill;
        x->adrp_elided &= ~kill;
        x->arena_ok_mask &= ~kill;
        if (x->t2_base_reg >= 0 && x->t2_base_reg < 31 && ((kill >> x->t2_base_reg) & 1u))
            dbt_arena_t2_kill(x);
    }
    if (x->affine_valid) {
        if (rd < 31)
            dbt_affine_kill(x, rd);
        if (rd + 1 < 31)
            dbt_affine_kill(x, rd + 1);
        if (rt2 < 31)
            dbt_affine_kill(x, rt2);
        if (rs < 31)
            dbt_affine_kill(x, rs);
        if (rs + 1 < 31)
            dbt_affine_kill(x, rs + 1);
    }
}

static __attribute__((noinline)) bool translate_dp_reg_d(struct xlate *x, uint32_t insn,
                                                         uint64_t pc)
{
    unsigned op2 = FIELD(insn, 24, 21);
    bool valid = false;
    struct operands o = {.n = 0, .writes_rd = true, .reads_rd = false};
    if (op2 & 8) { /* 3-source */
        if (!FIELD(insn, 30, 29)) {
            unsigned op31 = op2 & 7;
            if (op31 == 0)
                valid = true;
            else if (op31 == 1 || op31 == 5)
                valid = BIT(insn, 31) != 0;
            else if (op31 == 2 || op31 == 6)
                valid = BIT(insn, 31) && !BIT(insn, 15);
        }
        if (UNLIKELY(!valid && !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
            return fallback(x, pc);
        add_operand(&o, 0, false);
        add_operand(&o, 5, false);
        add_operand(&o, 16, false);
        add_operand(&o, 10, false);
    } else {
        switch (op2) {
        case 4: /* CSEL, CSINC, CSINV, CSNEG */
            valid = !BIT(insn, 29) && !BIT(insn, 11);
            if (UNLIKELY(!valid && !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            add_operand(&o, 0, false);
            add_operand(&o, 5, false);
            add_operand(&o, 16, false);
            break;
        case 2: /* CCMN, CCMP (register and immediate) */
            valid = BIT(insn, 29) && !BIT(insn, 10) && !BIT(insn, 4);
            if (UNLIKELY(!valid && !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            o.writes_rd = false;
            add_operand(&o, 5, false);
            if (!BIT(insn, 11))
                add_operand(&o, 16, false);
            break;
        case 6: {
            if (!BIT(insn, 29)) {
                unsigned opc = FIELD(insn, 15, 10);
                if (!BIT(insn, 30)) /* 2-source: UDIV, SDIV, LSLV, LSRV, ASRV, RORV */
                    valid = opc == 2 || opc == 3 || (opc >= 8 && opc <= 11);
                else /* 1-source: RBIT, REV16, REV32/REV(32), REV(64), CLZ, CLS */
                    valid = FIELD(insn, 20, 16) == 0 && opc <= 5 && (opc != 3 || BIT(insn, 31));
            }
            if (UNLIKELY(!valid && !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            add_operand(&o, 0, false);
            add_operand(&o, 5, false);
            if (!BIT(insn, 30))
                add_operand(&o, 16, false);
            break;
        }
        case 0: /* ADC/SBC + FlagM RMIF/SETF8/SETF16 */
            valid = FIELD(insn, 15, 10) == 0;
            if (UNLIKELY(!valid && !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            if (valid) {
                add_operand(&o, 0, false);
                add_operand(&o, 5, false);
                add_operand(&o, 16, false);
            } else {
                o.writes_rd = false;
                add_operand(&o, 5, false);
            }
            break;
        default:
            return fallback(x, pc);
        }
    }
    if (!emit_operands(x, insn, &o))
        return fallback(x, pc);
    if (o.writes_rd)
        kill_gpr_state(x, insn & 31);
    return true;
}

static __attribute__((noinline)) bool translate_simd_memop(struct xlate *x, uint32_t insn,
                                                           uint64_t pc)
{
    if (!dbt_tier0_probe(x->probe, x->defined, insn, pc))
        return fallback(x, pc);
    struct memop m;
    if (!dbt_decode_simd_memop(insn, pc, &m))
        return fallback(x, pc);
    emit_decoded_memop(x, &m, pc);
    return true;
}

static __attribute__((noinline)) bool translate_simd_dp(struct xlate *x, uint32_t insn, uint64_t pc)
{
    struct native_desc nd;
    if (!appine_has(APPINE_HWCAP_FP | APPINE_HWCAP_ASIMD) || !appine_native_available() ||
        !appine_simd_dp_decode(insn, &nd))
        return fallback(x, pc);
    if (LIKELY(nd.n == 0)) {
        emit(x, insn);
        x->st->insns_copied++;
        return true;
    }
    struct operands o;
    simd_dp_operands(&nd, &o);
    if (!emit_operands(x, insn, &o))
        return fallback(x, pc);
    if (x->konst || x->affine_valid || x->adrp_elided || x->arena_ok_mask || x->t2_base_reg >= 0) {
        for (unsigned i = 0; i < nd.n; i++) {
            if (nd.gpr[i].store)
                kill_gpr_state(x, (insn >> nd.gpr[i].pos) & 31);
        }
    }
    return true;
}

/* Translate one instruction in a single fused decode/whitelist/emit/state-update pass; returning
 * false means the block ends here (or hits a dead terminator followed by a join reset). */
bool dbt_translate_insn(struct xlate *x, uint32_t insn, uint64_t pc)
{
    unsigned top = FIELD(insn, 28, 25);
    if ((top & 0x5u) == 0x4u) { /* 0x4/0x6/0xc/0xe: loads, stores, atomics */
        if (UNLIKELY(BIT(insn, 26)))
            return translate_simd_memop(x, insn, pc);
        unsigned size = FIELD(insn, 31, 30), opc = FIELD(insn, 23, 22);
        struct memop m = {.rt = insn & 31, .rn = FIELD(insn, 9, 5), .size = size};
        if (LIKELY((insn & 0x3b000000u) == 0x39000000u)) { /* LDR/STR (unsigned imm) */
            if (UNLIKELY(!(opc < 3 || size < 2) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            m.load = opc != 0;
            m.prefetch = size == 3 && opc == 2;
            m.final = enc_ldst_regoff(size, opc, 0, 0, 0);
            m.mode = M_OFFSET;
            m.imm = (int64_t)FIELD(insn, 21, 10) << size;
        } else if ((insn & 0x3a000000u) == 0x28000000u) { /* LDP/STP/LDNP/STNP/LDPSW */
            unsigned idx = FIELD(insn, 24, 23);
            if (UNLIKELY(!(size != 3 && !(size == 1 && (!BIT(insn, 22) || idx == 0))) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            m.pair = true;
            m.load = BIT(insn, 22);
            m.rt2 = FIELD(insn, 14, 10);
            m.size = size == 2 ? 3 : 2;
            m.imm = ((int64_t)((uint64_t)FIELD(insn, 21, 15) << 57) >> 57) * (1 << m.size);
            m.mode = idx == 1 ? M_POST : idx == 3 ? M_PRE : M_OFFSET;
            m.final = (insn & 0xc0400000u) | 0x29000000u;
        } else if ((insn & 0x3b200000u) == 0x38000000u) { /* LDUR/STUR, pre/post-index, PRFUM */
            unsigned op = FIELD(insn, 11, 10);
            if (UNLIKELY(!((opc < 3 || size < 2) && !(size == 3 && opc == 2 && op != 0)) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            m.load = opc != 0;
            m.prefetch = size == 3 && opc == 2;
            m.final = enc_ldst_regoff(size, opc, 0, 0, 0);
            m.imm = (int64_t)((uint64_t)FIELD(insn, 20, 12) << 55) >> 55;
            m.mode = op == 1 ? M_POST : op == 3 ? M_PRE : M_OFFSET;
        } else if ((insn & 0x3b200c00u) == 0x38200800u) { /* LDR/STR (register offset) */
            unsigned opt = FIELD(insn, 15, 13);
            if (UNLIKELY(!((opc < 3 || size < 2) && (opt & 2)) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            m.load = opc != 0;
            m.prefetch = size == 3 && opc == 2;
            m.final = enc_ldst_regoff(size, opc, 0, 0, 0);
            m.mode = M_REG;
            m.rm = FIELD(insn, 20, 16);
            m.option = opt;
            m.shift = BIT(insn, 12) ? size : 0;
        } else if ((insn & 0x3b000000u) == 0x18000000u) { /* LDR/PRFM (literal): always defined */
            static const unsigned sizes[3] = {2, 3, 2}, opcs[3] = {1, 1, 2};
            m.mode = M_LITERAL;
            m.imm = (int64_t)(pc + (uint64_t)(((int64_t)((uint64_t)FIELD(insn, 23, 5) << 45) >> 45) * 4));
            if (size == 3)
                return true; /* PRFM literal: no-op */
            m.load = true;
            m.size = sizes[size];
            m.final = enc_ldst_regoff(sizes[size], opcs[size], 0, 0, 0);
        } else {
            if (!dbt_tier0_probe(x->probe, x->defined, insn, pc))
                return fallback(x, pc);
            if (dbt_is_atomic(insn)) {
                if (!translate_atomic(x, insn, pc))
                    return fallback(x, pc);
                update_atomic_state(x, insn);
                return true;
            }
            return fallback(x, pc);
        }
        emit_decoded_memop(x, &m, pc);
        return true;
    }
    if ((top & 0xeu) == 0x8u) { /* 0x8/0x9: Data processing — immediate */
        unsigned g = FIELD(insn, 25, 23);
        unsigned rd = insn & 31;
        if (g <= 1) { /* ADR/ADRP: unconditionally defined in ARMv8.0 */
            uint64_t v = dbt_decode_adr(insn, pc);
            emit_pcrel_val(x, insn, rd, v);
            if (rd < 31) {
                x->konst |= 1u << rd;
                x->kval[rd] = v;
                dbt_arena_kill_reg(x, rd);
                if (v < APPINE_DIRECT_ARENA_SIZE)
                    x->arena_ok_mask |= UINT32_C(1) << rd;
                if (x->affine_valid)
                    dbt_affine_kill(x, rd);
            }
            return true;
        }
        if (g == 2) { /* ADD/ADDS/SUB/SUBS (immediate): unconditionally defined in ARMv8.0 */
            bool writes_sp = !BIT(insn, 29);
            struct operands o = {.n = 2,
                                 .pos = {0, 5},
                                 .sp = {writes_sp, true},
                                 .writes_rd = true,
                                 .reads_rd = false};
            if (!emit_operands(x, insn, &o))
                return fallback(x, pc);
            if (BIT(insn, 31)) { /* 64-bit */
                int64_t delta = dbt_affine_addsub_delta(insn);
                unsigned rn = FIELD(insn, 9, 5);
                if (writes_sp && rd == 31) {
                    if (rn == 31)
                        dbt_sp_moved(x, delta);
                    else {
                        x->sp_aligned = false;
                        if (delta == 0)
                            dbt_arena_copy_reg(x, ARENA_T2_SP, rn);
                        else
                            dbt_arena_kill_reg(x, ARENA_T2_SP);
                    }
                }
                if (rd < 31) {
                    x->adrp_elided &= ~(1u << rd);
                    if (rd == rn)
                        dbt_arena_add_inplace(x, rd, delta);
                    else if (delta == 0)
                        dbt_arena_copy_reg(x, rd, rn);
                    else
                        dbt_arena_kill_reg(x, rd);
                }
                if (x->konst && rd < 31) {
                    if (rn < 31 && ((x->konst >> rn) & 1)) {
                        uint64_t v = x->kval[rn] + (uint64_t)delta;
                        x->kval[rd] = v;
                        x->konst |= 1u << rd;
                        if (v < APPINE_DIRECT_ARENA_SIZE)
                            x->arena_ok_mask |= UINT32_C(1) << rd;
                    } else {
                        x->konst &= ~(1u << rd);
                    }
                }
                if (rd < 31 || writes_sp) {
                    if (rd == rn) {
                        if (x->affine_valid)
                            affine_add_inplace(x, rd, delta);
                    } else {
                        affine_set(x, rd, rn, delta);
                    }
                }
            } else { /* 32-bit */
                kill_rd_state(x, rd, writes_sp);
            }
            return true;
        }
        struct operands o = {.n = 0, .writes_rd = true, .reads_rd = false};
        if (g == 5) { /* MOVN/MOVZ/MOVK */
            if (UNLIKELY(!(FIELD(insn, 30, 29) != 1 &&
                           (BIT(insn, 31) || FIELD(insn, 22, 21) < 2)) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            o.reads_rd = FIELD(insn, 30, 29) == 3;
            add_operand(&o, 0, false);
        } else if (g == 4) { /* AND/ORR/EOR/ANDS (imm) */
            unsigned n = BIT(insn, 22);
            unsigned c = (n << 6) | (~FIELD(insn, 15, 10) & 0x3fu);
            if (UNLIKELY(!((BIT(insn, 31) || !n) && (c & (c - 1)) != 0) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            add_operand(&o, 0, FIELD(insn, 30, 29) != 3);
            add_operand(&o, 5, false);
        } else if (g == 6) { /* SBFM/BFM/UBFM */
            if (UNLIKELY(!(FIELD(insn, 30, 29) != 3 && BIT(insn, 22) == BIT(insn, 31) &&
                           (BIT(insn, 31) ||
                            !((FIELD(insn, 21, 16) | FIELD(insn, 15, 10)) & 0x20))) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            o.reads_rd = FIELD(insn, 30, 29) == 1;
            add_operand(&o, 0, false);
            add_operand(&o, 5, false);
        } else if (g == 7) { /* EXTR */
            if (UNLIKELY(!(FIELD(insn, 30, 29) == 0 && !BIT(insn, 21) &&
                           BIT(insn, 22) == BIT(insn, 31) &&
                           (BIT(insn, 31) || FIELD(insn, 15, 10) < 32)) &&
                         !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
                return fallback(x, pc);
            add_operand(&o, 0, false);
            add_operand(&o, 5, false);
            add_operand(&o, 16, false);
        } else {
            return fallback(x, pc);
        }
        if (!emit_operands(x, insn, &o))
            return fallback(x, pc);
        kill_rd_state(x, rd, o.sp[0]);
        return true;
    }
    if ((top & 0xeu) == 0xau) /* 0xa/0xb: Branches and system instructions */
        return translate_branch_sys(x, insn, pc);
    if (top == 0x5) { /* Data processing — register (logical / ADD / SUB) */
        bool valid, extended = false;
        if (!BIT(insn, 24)) { /* logical (shifted reg) */
            valid = BIT(insn, 31) || FIELD(insn, 15, 10) < 32;
        } else if (!BIT(insn, 21)) { /* ADD/SUB (shifted reg) */
            valid = FIELD(insn, 23, 22) != 3 && (BIT(insn, 31) || FIELD(insn, 15, 10) < 32);
        } else { /* ADD/SUB (extended reg) */
            valid = FIELD(insn, 23, 22) == 0 && FIELD(insn, 12, 10) <= 4;
            extended = true;
        }
        if (UNLIKELY(!valid && !dbt_tier0_probe(x->probe, x->defined, insn, pc)))
            return fallback(x, pc);
        bool writes_sp = extended && !BIT(insn, 29);
        struct operands o = {.n = 3,
                             .pos = {0, 5, 16},
                             .sp = {writes_sp, extended, false},
                             .writes_rd = true,
                             .reads_rd = false};
        if (!emit_operands(x, insn, &o))
            return fallback(x, pc);
        unsigned rd = insn & 31;
        if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) { /* MOV Xd, Xm (ORR Xd, XZR, Xm) */
            if (rd < 31) {
                x->adrp_elided &= ~(1u << rd);
                unsigned rm = FIELD(insn, 20, 16);
                if (x->konst) {
                    if (rm < 31 && ((x->konst >> rm) & 1)) {
                        x->kval[rd] = x->kval[rm];
                        x->konst |= 1u << rd;
                    } else {
                        x->konst &= ~(1u << rd);
                    }
                }
                if (rm < 31) {
                    dbt_arena_copy_reg(x, rd, rm);
                    if (rd != rm)
                        affine_set(x, rd, rm, 0);
                } else {
                    dbt_arena_kill_reg(x, rd);
                    if (x->affine_valid)
                        dbt_affine_kill(x, rd);
                }
            }
            return true;
        }
        kill_rd_state(x, rd, writes_sp);
        return true;
    }
    if (top == 0xd)
        return translate_dp_reg_d(x, insn, pc);
    if ((top & 7u) == 7u)
        return translate_simd_dp(x, insn, pc);
    return fallback(x, pc);
}

#endif /* DBT_SUPPORTED */
