/*
 * Tier 1 grouped soft-TLB checks: coalesce multiple memory accesses sharing a base or affine
 * alias into one range check with up to GROUP_SLOTS interleaved active groups.
 */
#define _GNU_SOURCE
#include "dbt_internal.h"

#ifdef DBT_SUPPORTED

/* ---- A group of accesses sharing one TLB check ---- */

/*
 * Several accesses in the same block based on the same register (function prologues and
 * epilogues, several fields of a struct) share one check: the leader checks the range the whole
 * group covers, after which T2 = the host address for the base's value before the leader
 * executes, and members access [T2, #offset] directly. Between members there may only be
 * instructions that do not write the base (except adding or subtracting a constant, whose
 * accumulated offset is recorded) and conditional branches, and SP may only change by multiples
 * of 16 (the leader's alignment check then also holds for the members).
 *
 * Other accesses (of other groups, or ungrouped) and instructions that use T2 may sit between
 * members: the leader stores the host base in the cpu's dbt_groups[slot], and the members after
 * them reload it first. The slot's address is a constant and can be loaded early, so members'
 * accesses need not wait for a TLB lookup: in python's interpreter loop, accesses on the stack
 * frame and code object bases interleave, and previously not one of a dozen or so checks in a
 * block could be saved. Mappings do not change while a block executes (the TLB is only refilled),
 * so the host base stays valid until the base changes. At most GROUP_SLOTS groups at once.
 *
 * Across pages the refill routine handles both pages, and the check fails if the host addresses
 * are not contiguous. Members after a conditional branch do not necessarily execute, and the
 * covered range may also include pages they cannot access, so a failed check exits with
 * R_UNGROUP and Tier 0 executes the leader; the second failure of the same leader invalidates this
 * block, and on retranslation it is no longer grouped (ungroup).
 */

/* A member's access instruction: host address = Rn + off, with the Rn and Rt fields 0. Returns
 * false if the immediate does not fit */
static bool member_insn(const struct memop *m, int64_t off, uint32_t *out)
{
    unsigned sz = m->size;
    if (m->structure) { /* LD1–LD4/ST1–ST4 have no offset */
        *out = m->final;
        return off == 0;
    }
    if (m->pair) {
        if (off & ((1 << sz) - 1) || off < -64 * (1 << sz) || off > 63 * (1 << sz))
            return false;
        *out = m->final | ((uint32_t)(off >> sz) & 0x7f) << 15;
        return true;
    }
    uint32_t common = m->final & 0xc4c00000; /* size, V, opc */
    if (off >= 0 && !(off & ((1 << sz) - 1)) && off >> sz < 4096) { /* unsigned offset */
        *out = common | 0x39000000 | (uint32_t)(off >> sz) << 10;
        return true;
    }
    if (off >= -256 && off < 256) { /* LDUR/STUR */
        *out = common | 0x38000000 | ((uint32_t)off & 0x1ff) << 12;
        return true;
    }
    return false;
}

/* In Direct Arena mode, a page-crossing LDP whose non-stolen destination aliases Rn must stage
 * through T0/T1 because the host base is renamed from Rn to `addr`. */
static inline bool member_stage_rt(const struct xlate *x, const struct memop *m)
{
    return x->d->direct_arena_base != 0 && m->pair && m->load && !m->simd && m->rn != 31 &&
           !is_stolen(m->rt) && m->rt == m->rn;
}

static inline bool member_stage_rt2(const struct xlate *x, const struct memop *m)
{
    return x->d->direct_arena_base != 0 && m->pair && m->load && !m->simd && m->rn != 31 &&
           !is_stolen(m->rt2) && m->rt2 == m->rn;
}

/* The register borrowed for the host address when the immediate does not fit: a stolen Rt uses T1
 * (T0 and T1 for a pair), and Direct Arena LDP Rt == Rn also stages through T0. */
static unsigned member_scratch(const struct xlate *x, const struct memop *m)
{
    return m->pair && !m->simd && (is_stolen(m->rt) || member_stage_rt(x, m)) ? T1 : T0;
}

bool dbt_member_fits(const struct xlate *x, const struct memop *m, int64_t off)
{
    bool need_t0 = m->pair && !m->simd && (is_stolen(m->rt) || member_stage_rt(x, m));
    bool need_t1 = m->pair && !m->simd && (is_stolen(m->rt2) || member_stage_rt2(x, m));
    if (LIKELY(!(need_t0 && need_t1)))
        return true;
    uint32_t insn = 0;
    return member_insn(m, off, &insn);
}

/* Stolen registers are replaced by T0, T1, T2 in turn (emit_operands): three distinct stolen
 * operands use T2. Bit 31 (SP/XZR) is never set in stolen_mask, so masking naturally skips it. */
static inline bool uses_t2(const struct xlate *x, uint32_t insn, const struct operands *o)
{
    if (o->n < 3)
        return false;
    uint32_t seen = (1u << ((insn >> o->pos[0]) & 31)) | (1u << ((insn >> o->pos[1]) & 31)) |
                    (1u << ((insn >> o->pos[2]) & 31));
    if (o->n > 3)
        seen |= 1u << ((insn >> o->pos[3]) & 31);
    seen &= x->d->r->stolen_mask;
    seen &= seen - 1;
    seen &= seen - 1;
    return seen != 0;
}

static inline bool simd_uses_t2(const struct xlate *x, uint32_t insn, const struct native_desc *nd)
{
    if (nd->n < 3)
        return false;
    uint32_t seen = (1u << ((insn >> nd->gpr[0].pos) & 31)) |
                    (1u << ((insn >> nd->gpr[1].pos) & 31)) |
                    (1u << ((insn >> nd->gpr[2].pos) & 31));
    seen &= x->d->r->stolen_mask;
    seen &= seen - 1;
    seen &= seen - 1;
    return seen != 0;
}

static __attribute__((noinline)) int keeps_group_step_simd(const struct xlate *x, uint32_t insn,
                                                           uint32_t *alias_mask, bool need_t2)
{
    struct native_desc nd;
    if (!appine_simd_dp_decode(insn, &nd))
        return 0;
    for (unsigned i = 0; i < nd.n; i++) {
        if (nd.gpr[i].store) {
            unsigned r = (insn >> nd.gpr[i].pos) & 31;
            if (r < 31)
                *alias_mask &= ~(1u << r);
        }
    }
    return *alias_mask ? ((need_t2 && simd_uses_t2(x, insn, &nd)) ? 2 : 1) : 0;
}

/*
 * Advance affine alias tracking (bit r set in *alias_mask => register r equals leader's base +
 * alias_off[r], with bit 31 = SP) across a non-memory instruction. Returns 0 if the instruction
 * ends the group or leaves no live aliases, 1 if allowed without touching T2, or 2 if it uses T2
 * (when `need_t2` is true). Forced inline so the hot affine scan keeps alias_mask in a register
 * with zero per-instruction call overhead.
 */
static inline __attribute__((always_inline)) int keeps_group_step_insn(const struct xlate *x,
                                                                       uint32_t insn,
                                                                       uint32_t *alias_mask,
                                                                       int64_t alias_off[32],
                                                                       bool need_t2)
{
    unsigned top = FIELD(insn, 28, 25);
    if (LIKELY((top & 0xeu) == 0x8u)) { /* 0x8/0x9: DP immediate (common forms <= 2 operands) */
        unsigned g = FIELD(insn, 25, 23);
        unsigned rd = insn & 31;
        if (g == 2) { /* ADD/ADDS/SUB/SUBS (imm) */
            uint32_t op = insn & 0xff800000u;
            if (dbt_affine_addsub_imm(op, rd)) {
                unsigned src = FIELD(insn, 9, 5);
                if ((*alias_mask >> src) & 1) {
                    alias_off[rd] = alias_off[src] + dbt_affine_addsub_delta(insn);
                    *alias_mask |= 1u << rd;
                } else {
                    *alias_mask &= ~(1u << rd);
                }
            } else if (rd < 31 || !BIT(insn, 29)) {
                *alias_mask &= ~(1u << rd);
            }
            return *alias_mask != 0;
        }
        if (g <= 1 || g == 5 || g == 6) { /* ADR/ADRP, MOVN/Z/K, SBFM/BFM/UBFM */
            if (rd < 31)
                *alias_mask &= ~(1u << rd);
            return *alias_mask != 0;
        }
        if (g == 4) { /* AND/ORR/EOR/ANDS (imm) */
            if (rd < 31 || FIELD(insn, 30, 29) != 3)
                *alias_mask &= ~(1u << rd);
            return *alias_mask != 0;
        }
        if (g != 7) /* reserved */
            return 0;
        if (rd < 31)
            *alias_mask &= ~(1u << rd);
        if (!*alias_mask)
            return 0;
        if (!need_t2)
            return 1;
        struct operands o = {.n = 3, .pos = {0, 5, 16}};
        return uses_t2(x, insn, &o) ? 2 : 1;
    }
    if (top == 0x5 || top == 0xd) {
        unsigned rd = insn & 31;
        if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) { /* MOV Xd, Xm (ORR Xd, XZR, Xm; <= 2 stolen) */
            if (rd < 31) {
                unsigned rm = FIELD(insn, 20, 16);
                if (rm < 31 && ((*alias_mask >> rm) & 1)) {
                    alias_off[rd] = alias_off[rm];
                    *alias_mask |= 1u << rd;
                } else {
                    *alias_mask &= ~(1u << rd);
                }
            }
            return *alias_mask != 0;
        }
        struct operands o;
        if (!dbt_dp_operands(insn, &o))
            return 0;
        if (o.writes_rd && (rd < 31 || o.sp[0]))
            *alias_mask &= ~(1u << rd);
        return *alias_mask ? ((need_t2 && uses_t2(x, insn, &o)) ? 2 : 1) : 0;
    }
    if (dbt_is_nogpr_ctrl(insn))
        return 1;
    if ((top & 7) == 7)
        return keeps_group_step_simd(x, insn, alias_mask, need_t2);
    if (dbt_is_mrs_tpidr_el0(insn)) { /* MRS Xt, TPIDR_EL0 */
        unsigned rt = insn & 31;
        if (rt < 31)
            *alias_mask &= ~(1u << rt);
        return *alias_mask != 0; /* uses at most T0 for stolen Rt, never T2 */
    }
    return 0;
}

static int keeps_group_step(const struct xlate *x, unsigned j, uint32_t insn, uint32_t *alias_mask,
                            int64_t alias_off[32], bool need_t2)
{
    if (x->trace) {
        switch (x->trace[j].kind) {
        case TRACE_STEP_INSN:
            break;
        case TRACE_STEP_BL:
        case TRACE_STEP_BLR_GUARD:
            *alias_mask &= ~(1u << 30);
            return *alias_mask != 0;
        default:
            return 1;
        }
    }
    return keeps_group_step_insn(x, insn, alias_mask, alias_off, need_t2);
}

/* Same as keeps_group_step, for register-offset (M_REG) groups with fixed (rn, rm, option, shift) */
static int keeps_group_reg(const struct xlate *x, unsigned j, uint32_t insn, unsigned rn,
                           unsigned rm, unsigned option, unsigned shift, int64_t *delta,
                           bool need_t2)
{
    if (x->trace) {
        switch (x->trace[j].kind) {
        case TRACE_STEP_INSN:
            break;
        case TRACE_STEP_BL:
        case TRACE_STEP_BLR_GUARD:
            return (rn != 30 && rm != 30) ? 1 : 0;
        default:
            return 1;
        }
    }
    unsigned top = FIELD(insn, 28, 25);
    if ((top & 7) == 7) {
        struct native_desc nd;
        if (!appine_simd_dp_decode(insn, &nd))
            return 0;
        for (unsigned i = 0; i < nd.n; i++) {
            if (nd.gpr[i].store) {
                unsigned r = (insn >> nd.gpr[i].pos) & 31;
                if (r < 31 && (r == rn || r == rm))
                    return 0;
            }
        }
        return (need_t2 && simd_uses_t2(x, insn, &nd)) ? 2 : 1;
    }
    if (top == 0x8 || top == 0x9 || top == 0x5 || top == 0xd) {
        if (FIELD(insn, 28, 24) == 0x10) {
            unsigned rd = insn & 31;
            return (rd == 31 || (rd != rn && rd != rm)) ? 1 : 0;
        }
        struct operands o;
        if (!dbt_dp_operands(insn, &o))
            return 0;
        uint32_t op = insn & 0xff800000;
        unsigned rd = insn & 31;
        if (dbt_affine_addsub_imm(op, rd) && FIELD(insn, 9, 5) == rd) {
            int64_t imm = dbt_affine_addsub_delta(insn);
            if (rd == rn && rn != rm) {
                if (rn == 31 && (imm & 15))
                    return 0;
                *delta += imm;
                return (need_t2 && uses_t2(x, insn, &o)) ? 2 : 1;
            }
            if (rd == rm && rm != 31 && rn != rm && (option == 3 || option == 7)) {
                *delta += (int64_t)((uint64_t)imm << shift);
                return (need_t2 && uses_t2(x, insn, &o)) ? 2 : 1;
            }
        }
        if (o.writes_rd) {
            if (rn == 31 ? (rd == 31 && o.sp[0]) : rd == rn)
                return 0;
            if (rm < 31 && rd == rm)
                return 0;
        }
        return (need_t2 && uses_t2(x, insn, &o)) ? 2 : 1;
    }
    if (dbt_is_mrs_tpidr_el0(insn)) { /* MRS Xt, TPIDR_EL0 */
        unsigned rt = insn & 31;
        return (rt == 31 || (rt != rn && rt != rm)) ? 1 : 0;
    }
    return dbt_is_nogpr_ctrl(insn);
}

/* Advance compile-time constant tracking across a non-memory instruction for same-page
 * constant-address grouping. Returns 0 if the instruction ends the group, 1 if allowed without
 * touching T2, or 2 if it uses T2 (when `need_t2` is true). */
static int keeps_group_const(const struct xlate *x, unsigned j, uint32_t insn, uint64_t pc,
                             uint32_t *konst, uint64_t kval[31], bool need_t2)
{
    if (x->trace) {
        switch (x->trace[j].kind) {
        case TRACE_STEP_INSN:
            break;
        case TRACE_STEP_BL:
        case TRACE_STEP_BLR_GUARD:
            *konst &= ~(1u << 30);
            return 1;
        default:
            return 1;
        }
    }
    unsigned top = FIELD(insn, 28, 25);
    if ((top & 7) == 7) {
        struct native_desc nd;
        if (!appine_simd_dp_decode(insn, &nd))
            return 0;
        for (unsigned i = 0; i < nd.n; i++) {
            if (nd.gpr[i].store) {
                unsigned r = (insn >> nd.gpr[i].pos) & 31;
                if (r < 31)
                    *konst &= ~(1u << r);
            }
        }
        return (need_t2 && simd_uses_t2(x, insn, &nd)) ? 2 : 1;
    }
    if (top == 0x8 || top == 0x9 || top == 0x5 || top == 0xd) {
        if (FIELD(insn, 28, 24) == 0x10) { /* ADR/ADRP */
            unsigned rd = insn & 31;
            if (rd < 31) {
                kval[rd] = dbt_decode_adr(insn, pc);
                *konst |= 1u << rd;
            }
            return 1;
        }
        struct operands o;
        if (!dbt_dp_operands(insn, &o))
            return 0;
        uint32_t op = insn & 0xff800000u;
        unsigned rd = insn & 31;
        if (dbt_is_addsub_imm64(op)) {
            if (rd < 31) {
                unsigned rn = FIELD(insn, 9, 5);
                if (rn < 31 && ((*konst >> rn) & 1)) {
                    kval[rd] = kval[rn] + (uint64_t)dbt_affine_addsub_delta(insn);
                    *konst |= 1u << rd;
                } else {
                    *konst &= ~(1u << rd);
                }
            }
        } else if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) { /* MOV Xd, Xm */
            unsigned rm = FIELD(insn, 20, 16);
            if (rd < 31) {
                if (rm < 31 && ((*konst >> rm) & 1)) {
                    kval[rd] = kval[rm];
                    *konst |= 1u << rd;
                } else {
                    *konst &= ~(1u << rd);
                }
            }
        } else if (o.writes_rd && rd < 31) {
            *konst &= ~(1u << rd);
        }
        return (need_t2 && uses_t2(x, insn, &o)) ? 2 : 1;
    }
    if (dbt_is_mrs_tpidr_el0(insn)) {
        unsigned rt = insn & 31;
        if (rt < 31)
            *konst &= ~(1u << rt);
        return 1;
    }
    return dbt_is_nogpr_ctrl(insn);
}

/* Single-page compile-time constant guest address of `m`, or false if unknown or cross-page. */
static bool const_memop_addr(const struct memop *m, uint32_t konst, const uint64_t kval[31],
                             uint64_t *addr_out)
{
    uint64_t addr;
    if (m->mode == M_LITERAL) {
        addr = (uint64_t)m->imm;
    } else if (m->mode != M_REG && m->rn < 31 && ((konst >> m->rn) & 1)) {
        addr = kval[m->rn] + (uint64_t)dbt_member_start(m, 0);
    } else {
        return false;
    }
    unsigned bytes = memop_bytes(m);
    if (((addr ^ (addr + bytes - 1)) >> APPINE_PAGE_SHIFT) != 0)
        return false;
    *addr_out = addr;
    return true;
}

static inline uint32_t memop_kill_konst(const struct memop *m, uint32_t konst)
{
    if ((m->mode == M_PRE || m->mode == M_POST) && m->wb_reg && m->rn < 31)
        konst &= ~(1u << m->rn);
    if (m->load && !m->simd) {
        if (m->rt < 31)
            konst &= ~(1u << m->rt);
        if (m->pair && m->rt2 < 31)
            konst &= ~(1u << m->rt2);
    }
    return konst;
}

static void update_memop_konst(const struct memop *m, uint32_t *konst, uint64_t kval[31])
{
    if ((m->mode == M_PRE || m->mode == M_POST) && !m->wb_reg && m->rn < 31 &&
        ((*konst >> m->rn) & 1))
        kval[m->rn] += (uint64_t)m->imm;
    *konst = memop_kill_konst(m, *konst);
}

/* Whether insn is an inline-translated LDAR, STLR or feature-gated LDAPR (clobbers T2 via its
 * own TLB check, writes only Rt when *is_load is true, and never modifies Rn). */
static bool is_group_safe_atomic(uint32_t insn, bool *is_load)
{
    if (dbt_is_ldar_stlr(insn)) {
        *is_load = BIT(insn, 22) != 0;
        return true;
    }
    if (dbt_is_ldapr(insn) && appine_has(APPINE_HWCAP_LRCPC)) {
        *is_load = true;
        return true;
    }
    return false;
}

/* Update affine aliases across a memory access (joined or skipped). */
static inline __attribute__((always_inline)) void
update_memop_aliases(const struct memop *m, uint32_t *alias_mask, int64_t alias_off[32])
{
    if (m->mode == M_PRE || m->mode == M_POST) {
        if (m->wb_reg)
            *alias_mask &= ~(1u << m->rn);
        else if ((*alias_mask >> m->rn) & 1)
            alias_off[m->rn] += m->imm;
    }
    if (m->load && !m->simd) {
        if (m->rt < 31)
            *alias_mask &= ~(1u << m->rt);
        if (m->pair && m->rt2 < 31)
            *alias_mask &= ~(1u << m->rt2);
    }
}

/* Whether adding member `m` at `start` keeps the group within GROUP_SPAN and emit_add_const range. */
static bool span_fits(const struct xlate *x, const struct memop *m, int64_t start, int64_t nlo,
                      int64_t nhi)
{
    return nhi - nlo <= GROUP_SPAN && start > -GROUP_OFF_LIMIT && start < GROUP_OFF_LIMIT &&
           nlo > -GROUP_OFF_LIMIT && nlo < GROUP_OFF_LIMIT && dbt_member_fits(x, m, start);
}

struct reg_join_state {
    uint64_t seen[FWD_JOIN_WORDS];
    uint64_t bad[FWD_JOIN_WORDS];
    uint64_t clob[FWD_JOIN_WORDS];
    int64_t delta[MAX_FWD_JOINS];
};

static void reg_join_record(const struct xlate *x, unsigned target, unsigned scan_limit,
                            int64_t delta, bool clob, struct reg_join_state *st)
{
    if (!target || target >= scan_limit)
        return;
    int js = x->join_slot[target];
    if (js < 0)
        return;
    unsigned jsu = (unsigned)js;
    if (!block_bit_test(st->seen, jsu)) {
        block_bit_set(st->seen, jsu);
        st->delta[js] = delta;
        if (clob)
            block_bit_set(st->clob, jsu);
        else
            block_bit_clear(st->clob, jsu);
    } else {
        if (st->delta[js] != delta)
            block_bit_set(st->bad, jsu);
        if (clob)
            block_bit_set(st->clob, jsu);
    }
}

static bool reg_join_meet(const struct xlate *x, unsigned idx, bool *dead, int64_t *delta,
                          bool *clob, const struct reg_join_state *st)
{
    int js = x->join_slot[idx];
    bool has_edge = js >= 0 && block_bit_test(st->seen, (unsigned)js);
    bool edge_bad = has_edge && block_bit_test(st->bad, (unsigned)js);
    bool edge_clob = has_edge && block_bit_test(st->clob, (unsigned)js);
    if (*dead) {
        if (!has_edge || edge_bad)
            return false;
        *delta = st->delta[js];
        *clob = edge_clob;
        *dead = false;
    } else if (has_edge) {
        if (edge_bad || st->delta[js] != *delta)
            return false;
        *clob = *clob || edge_clob;
    }
    return true;
}

static uint32_t intersect_aliases(uint32_t mask_a, const int64_t off_a[32], uint32_t mask_b,
                                  const int64_t off_b[32])
{
    uint32_t common = mask_a & mask_b;
    for (uint32_t bits = common; bits; bits &= bits - 1) {
        unsigned r = (unsigned)__builtin_ctz(bits);
        if (off_a[r] != off_b[r])
            common &= ~(1u << r);
    }
    return common;
}

static void alias_join_record(const struct xlate *x, unsigned target, unsigned scan_limit,
                              uint32_t alias_mask, const int64_t alias_off[32], bool clob,
                              struct alias_join_state *st)
{
    if (!target || target >= scan_limit)
        return;
    int js = x->join_slot[target];
    if (js < 0)
        return;
    unsigned jsu = (unsigned)js;
    if (!block_bit_test(st->seen, jsu)) {
        block_bit_set(st->seen, jsu);
        st->mask[js] = alias_mask;
        if (clob)
            block_bit_set(st->clob, jsu);
        else
            block_bit_clear(st->clob, jsu);
        for (uint32_t bits = alias_mask; bits; bits &= bits - 1) {
            unsigned r = (unsigned)__builtin_ctz(bits);
            st->off[js][r] = alias_off[r];
        }
    } else {
        st->mask[js] = intersect_aliases(st->mask[js], st->off[js], alias_mask, alias_off);
        if (clob)
            block_bit_set(st->clob, jsu);
    }
}

static bool alias_join_meet(const struct xlate *x, unsigned idx, bool *dead, uint32_t *alias_mask,
                            int64_t alias_off[32], bool *clob, const struct alias_join_state *st)
{
    int js = x->join_slot[idx];
    bool has_edge = js >= 0 && block_bit_test(st->seen, (unsigned)js);
    bool edge_clob = has_edge && block_bit_test(st->clob, (unsigned)js);
    if (*dead) {
        if (!has_edge || !st->mask[js])
            return false;
        *alias_mask = st->mask[js];
        for (uint32_t bits = *alias_mask; bits; bits &= bits - 1) {
            unsigned r = (unsigned)__builtin_ctz(bits);
            alias_off[r] = st->off[js][r];
        }
        *clob = edge_clob;
        *dead = false;
    } else if (has_edge) {
        *alias_mask = intersect_aliases(*alias_mask, alias_off, st->mask[js], st->off[js]);
        if (!*alias_mask)
            return false;
        *clob = *clob || edge_clob;
    }
    return true;
}

/* When g->lo is non-zero and 16-byte aligned, anchoring the group's host base at host(base + g->lo)
 * is free at the leader (addr_reg already holds base + g->lo) and keeps mod-16 alignment intact.
 * Anchor when it reduces out-of-range member immediates (e.g. LDP offsets > 504 B) or eliminates
 * the leader's -g->lo subtraction for known-address groups without regressing member encoding. */
static void maybe_anchor_group(struct xlate *x, struct group *g)
{
    if (g->lo == 0 || (g->lo & 15) != 0)
        return;
    unsigned miss0 = 0, miss_lo = 0;
    for (unsigned k = 0; k < g->n; k++) {
        uint32_t insn = xlate_insn(x, g->idx[k]);
        uint64_t pc = xlate_pc(x, g->idx[k]);
        struct memop m;
        if (!dbt_decode_any_memop(insn, pc, &m))
            return;
        int64_t off0 = g->off[k];
        int64_t off1 = off0 - (int64_t)g->lo;
        if (!dbt_member_fits(x, &m, off1))
            return;
        uint32_t dummy = 0;
        if (!member_insn(&m, off0, &dummy))
            miss0++;
        if (!member_insn(&m, off1, &dummy))
            miss_lo++;
    }
    if (miss_lo < miss0 || (g->known && miss_lo <= miss0)) {
        g->anchor = g->lo;
        for (unsigned k = 0; k < g->n; k++)
            g->off[k] -= g->anchor;
    }
}

static void finish_group(struct xlate *x, struct group *g, int64_t lo, int64_t hi, bool write)
{
    g->next = g->n; /* starts only after the leader's check is emitted */
    g->lo = (int32_t)lo;
    g->bytes = (unsigned)(hi - lo);
    g->write = write;
    maybe_anchor_group(x, g);
    for (unsigned k = 1; k < g->n; k++)
        x->grouped_bits[g->idx[k] >> 6] |= UINT64_C(1) << (g->idx[k] & 63);
}

/* Fast path for integer unsigned-immediate LDR/STR inside dbt_plan_group's affine loop: avoids
 * zeroing/decoding struct memop, skips non-matching bases directly, and handles joining inline.
 * Returns false iff alias_mask became empty (caller should break). */
static inline __attribute__((always_inline)) bool
plan_affine_uimm_step(struct xlate *x, struct group *g, unsigned j, uint32_t insn, unsigned rn,
                      uint32_t *alias_mask, const int64_t alias_off[32], int64_t *lo, int64_t *hi,
                      bool *write, bool *clobbered)
{
    unsigned sz = FIELD(insn, 31, 30), opc = FIELD(insn, 23, 22);
    if (sz == 3 && opc == 2) /* PRFM */
        return true;
    unsigned rn_j = FIELD(insn, 9, 5);
    bool can_join = ((*alias_mask >> rn_j) & 1) != 0 && !is_grouped_idx(x, j) &&
                    (rn_j != 31 || (rn == 31 && (alias_off[31] & 15) == 0));
    int64_t start = 0, nlo = 0, nhi = 0;
    if (can_join) {
        start = alias_off[rn_j] + ((int64_t)FIELD(insn, 21, 10) << sz);
        int64_t end = start + (int64_t)(1u << sz);
        nlo = start < *lo ? start : *lo;
        nhi = end > *hi ? end : *hi;
        can_join = nhi - nlo <= GROUP_SPAN && start > -GROUP_OFF_LIMIT && start < GROUP_OFF_LIMIT &&
                   nlo > -GROUP_OFF_LIMIT && nlo < GROUP_OFF_LIMIT;
    }
    if (can_join) {
        *lo = nlo;
        *hi = nhi;
        *write |= opc == 0;
        g->idx[g->n] = j;
        g->off[g->n] = (int32_t)start;
        g->spill |= *clobbered;
        *clobbered = false;
        g->n++;
    } else {
        *clobbered = true;
    }
    if (opc != 0) {
        unsigned rt = insn & 31;
        if (rt < 31)
            *alias_mask &= ~(1u << rt);
    }
    return can_join || *alias_mask != 0;
}

/* Non-uimm memory/atomic step shared by both affine scan loops in dbt_plan_group(). Returns false
 * when the instruction ends the group or empties alias_mask. */
static inline __attribute__((always_inline)) bool
plan_affine_other_memop(struct xlate *x, struct group *g, unsigned j, uint32_t insn, uint64_t pc,
                        unsigned rn, uint32_t *alias_mask, int64_t alias_off[32], int64_t *lo,
                        int64_t *hi, bool *write, bool *clobbered)
{
    struct memop m;
    if (UNLIKELY(!dbt_decode_any_memop(insn, pc, &m))) {
        bool is_load;
        if (!dbt_is_atomic(insn) || !is_group_safe_atomic(insn, &is_load))
            return false;
        unsigned rt = insn & 31;
        if (is_load && rt < 31)
            *alias_mask &= ~(1u << rt);
        if (!*alias_mask)
            return false;
        *clobbered = true;
        return true;
    }
    if (m.prefetch) /* generates no code */
        return true;
    bool can_join = !is_grouped_idx(x, j) && m.mode != M_LITERAL && m.mode != M_REG &&
                    ((*alias_mask >> m.rn) & 1) &&
                    (m.rn != 31 || (rn == 31 && (alias_off[31] & 15) == 0));
    int64_t start = 0, nlo = 0, nhi = 0;
    if (can_join) {
        start = dbt_member_start(&m, alias_off[m.rn]);
        int64_t end = start + memop_bytes(&m);
        nlo = start < *lo ? start : *lo;
        nhi = end > *hi ? end : *hi;
        can_join = span_fits(x, &m, start, nlo, nhi);
    }
    if (can_join) {
        *lo = nlo;
        *hi = nhi;
        *write |= !m.load;
        g->idx[g->n] = j;
        g->off[g->n] = (int32_t)start;
        g->spill |= *clobbered;
        *clobbered = false;
        g->n++;
        update_memop_aliases(&m, alias_mask, alias_off);
        return true;
    }
    update_memop_aliases(&m, alias_mask, alias_off);
    if (!*alias_mask)
        return false;
    *clobbered = true;
    return true;
}

/* Cold helper for same-page compile-time constant address grouping (kept out-of-line so kval[31]
 * does not inflate dbt_plan_group's affine stack frame). */
static __attribute__((noinline)) bool
plan_const_group(struct xlate *x, const struct memop *lead, struct group *g, uint64_t lead_addr,
                 unsigned scan_limit, bool has_fwd, bool fast_stream)
{
    const uint32_t *words = x->words;
    const uint64_t base_pc = x->pc;
    uint64_t lead_page = lead_addr >> APPINE_PAGE_SHIFT;
    int64_t clo = 0, chi = (int64_t)memop_bytes(lead);
    bool cwrite = !lead->load;
    bool cclob = false;
    uint32_t konst = x->konst;
    uint64_t kval[31];
    for (uint32_t bits = konst; bits; bits &= bits - 1) {
        unsigned r = (unsigned)__builtin_ctz(bits);
        kval[r] = x->kval[r];
    }
    g->idx[0] = x->idx;
    g->off[0] = 0;
    g->n = 1;
    update_memop_konst(lead, &konst, kval);
    bool cdead = false;
    for (unsigned j = x->idx + 1; j < scan_limit && g->n < GROUP_MAX; j++) {
        if (has_fwd && is_join_idx(x, j)) {
            konst = 0;
            cclob = true;
            cdead = false;
        } else if (cdead) {
            break;
        }
        uint32_t insn = fast_stream ? words[j] : xlate_insn(x, j);
        if (has_fwd && (is_dead_term_idx(x, j) || is_folded_uncond_b(x, j, insn))) {
            cdead = true;
            continue;
        }
        uint64_t pc = fast_stream ? base_pc + 4ull * j : xlate_pc(x, j);
        if (!dbt_insn_is_load_store(insn)) {
            int keep = keeps_group_const(x, j, insn, pc, &konst, kval, !cclob);
            if (!keep)
                break;
            cclob |= keep == 2;
            continue;
        }
        struct memop m;
        if (UNLIKELY(!dbt_decode_any_memop(insn, pc, &m))) {
            bool is_load;
            if (!dbt_is_atomic(insn) || !is_group_safe_atomic(insn, &is_load))
                break;
            unsigned rt = insn & 31;
            if (is_load && rt < 31)
                konst &= ~(1u << rt);
            cclob = true;
            continue;
        }
        if (m.prefetch)
            continue;
        uint64_t addr = 0;
        bool can_join = !is_grouped_idx(x, j) && const_memop_addr(&m, konst, kval, &addr) &&
                        (addr >> APPINE_PAGE_SHIFT) == lead_page;
        int64_t start = 0, nlo = 0, nhi = 0;
        if (can_join) {
            start = (int64_t)(addr - lead_addr);
            int64_t end = start + (int64_t)memop_bytes(&m);
            nlo = start < clo ? start : clo;
            nhi = end > chi ? end : chi;
            can_join = span_fits(x, &m, start, nlo, nhi);
        }
        if (!can_join) {
            update_memop_konst(&m, &konst, kval);
            cclob = true;
            continue;
        }
        clo = nlo;
        chi = nhi;
        cwrite |= !m.load;
        g->idx[g->n] = j;
        g->off[g->n] = (int32_t)start;
        g->spill |= cclob;
        cclob = false;
        g->n++;
        update_memop_konst(&m, &konst, kval);
    }
    if (g->n >= 2) {
        g->known = true;
        g->kval = lead_addr;
        finish_group(x, g, clo, chi, cwrite);
        return true;
    }
    g->n = 0;
    g->anchor = 0;
    g->spill = false;
    return false;
}

/* Cold helper for M_REG (rn, rm, option, shift) grouping (kept out-of-line so reg_join_state's
 * 1 KiB array does not inflate dbt_plan_group's affine stack frame). */
static __attribute__((noinline)) bool
plan_reg_group(struct xlate *x, const struct memop *lead, struct group *g, unsigned scan_limit,
               bool has_fwd, bool fast_stream, int64_t *lo, int64_t *hi, bool *write)
{
    const uint32_t *words = x->words;
    const uint64_t base_pc = x->pc;
    unsigned rn = lead->rn, rm = lead->rm, opt = lead->option, sh = lead->shift;
    bool overwritten = lead->load && !lead->simd &&
                       ((rn < 31 && lead->rt == rn) || (rm < 31 && lead->rt == rm));
    if (overwritten)
        return false;
    struct reg_join_state jst;
    if (has_fwd) {
        memset(jst.seen, 0, sizeof(jst.seen));
        memset(jst.bad, 0, sizeof(jst.bad));
        memset(jst.clob, 0, sizeof(jst.clob));
    }
    int64_t delta = 0;
    bool clobbered = false;
    bool mdead = false;
    for (unsigned j = x->idx + 1; !overwritten && j < scan_limit && g->n < GROUP_MAX; j++) {
        if (has_fwd && is_join_idx(x, j)) {
            if (!reg_join_meet(x, j, &mdead, &delta, &clobbered, &jst))
                break;
        } else if (mdead) {
            break;
        }
        uint32_t insn = fast_stream ? words[j] : xlate_insn(x, j);
        if (has_fwd && is_dead_term_idx(x, j)) {
            mdead = true;
            continue;
        }
        if (has_fwd && is_folded_uncond_b(x, j, insn)) {
            reg_join_record(x, x->fwd_target[j], scan_limit, delta, clobbered, &jst);
            mdead = true;
            continue;
        }
        if (!dbt_insn_is_load_store(insn)) {
            int keep = keeps_group_reg(x, j, insn, rn, rm, opt, sh, &delta, !clobbered);
            if (!keep)
                break;
            clobbered |= keep == 2;
            if (has_fwd)
                reg_join_record(x, x->fwd_target[j], scan_limit, delta, clobbered, &jst);
            continue;
        }
        struct memop m;
        uint64_t pc = fast_stream ? base_pc + 4ull * j : xlate_pc(x, j);
        if (UNLIKELY(!dbt_decode_any_memop(insn, pc, &m))) {
            bool is_load;
            if (!dbt_is_atomic(insn) || !is_group_safe_atomic(insn, &is_load))
                break;
            unsigned rt = insn & 31;
            if (is_load && rt < 31 && (rt == rn || rt == rm))
                break;
            clobbered = true;
            continue;
        }
        if (m.prefetch)
            continue;
        if (is_grouped_idx(x, j) || m.mode != M_REG || m.rn != rn || m.rm != rm || m.option != opt ||
            m.shift != sh) {
            if (m.load && !m.simd &&
                ((rn < 31 && (m.rt == rn || (m.pair && m.rt2 == rn))) ||
                 (rm < 31 && (m.rt == rm || (m.pair && m.rt2 == rm)))))
                break;
            if ((m.mode == M_PRE || m.mode == M_POST) && (m.rn == rn || (rm < 31 && m.rn == rm)))
                break;
            clobbered = true;
            continue;
        }
        int64_t start = delta, end = start + memop_bytes(&m);
        int64_t nlo = start < *lo ? start : *lo, nhi = end > *hi ? end : *hi;
        if (!span_fits(x, &m, start, nlo, nhi)) {
            if (m.load && !m.simd && ((rn < 31 && m.rt == rn) || (rm < 31 && m.rt == rm)))
                break;
            clobbered = true;
            continue;
        }
        *lo = nlo;
        *hi = nhi;
        *write |= !m.load;
        g->idx[g->n] = j;
        g->off[g->n] = (int32_t)start;
        g->spill |= clobbered;
        clobbered = false;
        g->n++;
        overwritten = m.load && !m.simd && ((rn < 31 && m.rt == rn) || (rm < 31 && m.rt == rm));
    }
    return g->n >= 2;
}

/* Starting from access `lead` (instruction x->idx of the block), look ahead for members with the
 * same (or affine-aliased) base, or matching M_REG (rn, rm, option, shift); if there is at least
 * one member, fill in this group in a free slot and return the slot's index, otherwise return -1 */
int dbt_plan_group(struct xlate *x, const struct memop *lead)
{
    if (x->idx >= x->last_mem_idx)
        return -1;
    const bool has_fwd = x->has_fwd;
    unsigned scan_limit = has_fwd ? x->dom_end[x->idx] : x->limit;
    if (x->last_mem_idx + 1 < scan_limit)
        scan_limit = x->last_mem_idx + 1;
    if (x->idx + 1 >= scan_limit)
        return -1;
    const bool fast_stream = !x->trace && !x->inline_len;
    const uint32_t *words = x->words;
    const uint64_t base_pc = x->pc;
    if (!x->trace) {
        uint32_t next_insn = fast_stream ? words[x->idx + 1] : xlate_insn(x, x->idx + 1);
        if (UNLIKELY(dbt_insn_is_branch_or_sys(next_insn)) && dbt_insn_is_terminator(next_insn) &&
            !(has_fwd && (x->fwd_target[x->idx + 1] || is_dead_term_idx(x, x->idx + 1))))
            return -1;
    }
    uint8_t used_slots = x->active_groups | (x->hoist ? x->hoist->slot_mask : 0);
    uint8_t free_slots = (uint8_t)~used_slots;
    if (!free_slots)
        return -1;
    uint64_t pc0 = fast_stream ? base_pc + 4ull * x->idx : xlate_pc(x, x->idx);
    if (UNLIKELY(dbt_is_nogroup(x->d, pc0)))
        return -1;
    int slot = __builtin_ctz(free_slots);
    struct group *g = &x->groups[slot];
    unsigned rn = lead->rn;
    g->n = g->next = 0;
    g->anchor = 0;
    g->spill = false;
    g->known = false;
    g->kval = 0;

    uint64_t lead_addr = 0;
    if (UNLIKELY(const_memop_addr(lead, x->konst, x->kval, &lead_addr) &&
                 dbt_member_fits(x, lead, 0))) {
        if ((memop_kill_konst(lead, x->konst) || x->idx < x->last_const_gen) &&
            plan_const_group(x, lead, g, lead_addr, scan_limit, has_fwd, fast_stream))
            return slot;
    }
    if (lead->mode == M_LITERAL)
        return -1;
    int64_t lo = dbt_member_start(lead, 0), hi = lo + memop_bytes(lead);
    bool write = !lead->load;
    if (!dbt_member_fits(x, lead, lo))
        return -1;
    g->idx[0] = x->idx;
    g->off[0] = (int32_t)lo;
    g->n = 1;

    if (UNLIKELY(lead->mode == M_REG)) {
        if (!plan_reg_group(x, lead, g, scan_limit, has_fwd, fast_stream, &lo, &hi, &write)) {
            g->n = 0;
            return -1;
        }
        finish_group(x, g, lo, hi, write);
        return slot;
    }

    uint32_t alias_mask = 1u << rn;
    int64_t alias_off[32];
    alias_off[rn] = 0;
    /* Seed with any block-local affine aliases already established before the leader */
    if (x->affine_valid) {
        unsigned root = ((x->affine_valid >> rn) & 1) ? x->affine_base[rn] : rn;
        int64_t lead_off = ((x->affine_valid >> rn) & 1) ? x->affine_off[rn] : 0;
        if (root != rn) {
            alias_mask |= 1u << root;
            alias_off[root] = -lead_off;
        }
        for (uint32_t bits = x->affine_valid; bits; bits &= bits - 1) {
            unsigned r = (unsigned)__builtin_ctz(bits);
            if (r != rn && x->affine_base[r] == root) {
                alias_mask |= 1u << r;
                alias_off[r] = x->affine_off[r] - lead_off;
            }
        }
    }
    update_memop_aliases(lead, &alias_mask, alias_off);
    if (!alias_mask) {
        g->n = 0;
        return -1;
    }

    bool clobbered = false; /* an instruction used T2 after the previous member */
    bool range_has_join = has_fwd && block_bits_any_in_range(x->is_join, x->idx + 1, scan_limit);
    if (LIKELY(fast_stream && !range_has_join)) {
        /* Straight-line or join-free non-trace, non-inline affine scan (~90% of all plan_group
         * calls): skips forward-join bookkeeping and short-circuits unsigned-imm LDR/STR directly. */
        for (unsigned j = x->idx + 1; alias_mask && j < scan_limit && g->n < GROUP_MAX; j++) {
            uint32_t insn = words[j];
            if (!dbt_insn_is_load_store(insn)) {
                int keep = keeps_group_step_insn(x, insn, &alias_mask, alias_off, !clobbered);
                if (!keep)
                    break;
                clobbered |= keep == 2;
                continue;
            }
            if (LIKELY((insn & 0x3f000000u) == 0x39000000u)) { /* integer LDR/STR uimm */
                if (!plan_affine_uimm_step(x, g, j, insn, rn, &alias_mask, alias_off, &lo, &hi,
                                           &write, &clobbered))
                    break;
                continue;
            }
            if (!plan_affine_other_memop(x, g, j, insn, base_pc + 4ull * j, rn, &alias_mask,
                                         alias_off, &lo, &hi, &write, &clobbered))
                break;
        }
    } else {
        struct alias_join_state *jst = &x->alias_jst;
        if (has_fwd) {
            memset(jst->seen, 0, sizeof(jst->seen));
            memset(jst->clob, 0, sizeof(jst->clob));
        }
        bool adead = false;
        for (unsigned j = x->idx + 1; alias_mask && j < scan_limit && g->n < GROUP_MAX; j++) {
            if (has_fwd && is_join_idx(x, j)) {
                if (!alias_join_meet(x, j, &adead, &alias_mask, alias_off, &clobbered, jst))
                    break;
            } else if (adead) {
                break;
            }
            uint32_t insn = fast_stream ? words[j] : xlate_insn(x, j);
            if (has_fwd && is_dead_term_idx(x, j)) {
                adead = true;
                continue;
            }
            if (has_fwd && is_folded_uncond_b(x, j, insn)) {
                alias_join_record(x, x->fwd_target[j], scan_limit, alias_mask, alias_off,
                                  clobbered, jst);
                adead = true;
                continue;
            }
            if (!dbt_insn_is_load_store(insn)) {
                int keep = keeps_group_step(x, j, insn, &alias_mask, alias_off, !clobbered);
                if (!keep)
                    break;
                clobbered |= keep == 2;
                if (has_fwd)
                    alias_join_record(x, x->fwd_target[j], scan_limit, alias_mask, alias_off,
                                      clobbered, jst);
                continue;
            }
            if (LIKELY((insn & 0x3f000000u) == 0x39000000u)) { /* integer LDR/STR uimm */
                if (!plan_affine_uimm_step(x, g, j, insn, rn, &alias_mask, alias_off, &lo, &hi,
                                           &write, &clobbered))
                    break;
                continue;
            }
            uint64_t pc = fast_stream ? base_pc + 4ull * j : xlate_pc(x, j);
            if (!plan_affine_other_memop(x, g, j, insn, pc, rn, &alias_mask, alias_off, &lo, &hi,
                                         &write, &clobbered))
                break;
        }
    }
    if (g->n < 2) {
        g->n = 0;
        return -1;
    }
    finish_group(x, g, lo, hi, write);
    return slot;
}

/* Whether emitting `m` at `off` needs T0 or T1 as scratch/stolen-operand temporaries, in which
 * case the group's host base must reside in T2 rather than T1 or T0. */
static bool member_uses_t0_t1(const struct xlate *x, const struct memop *m, int64_t off)
{
    uint32_t insn = 0;
    if (!member_insn(m, off, &insn))
        return true;
    if (!m->simd && !m->structure) {
        if (is_stolen(m->rt) || member_stage_rt(x, m))
            return true;
        if (m->pair && (is_stolen(m->rt2) || member_stage_rt2(x, m)))
            return true;
    }
    if (m->mode == M_PRE || m->mode == M_POST) {
        if (m->rn != 31 && is_stolen(m->rn))
            return true;
        if (m->wb_reg && m->rm != 31 && is_stolen(m->rm))
            return true;
    }
    return false;
}

/* Acquire a host register ({T2, T1, T0}) holding dbt_groups[slot] for emitting `m` at `off`.
 * Reuses a live grp_reg[] hit without reloading; promotes T1/T0 to T2 via MOV if `m` needs T0/T1;
 * otherwise reloads from cpu->dbt_groups[slot] into a free or LRU temp. */
unsigned dbt_grp_acquire(struct xlate *x, int slot, const struct memop *m, int64_t off,
                         bool can_reload)
{
    bool need_t2 = member_uses_t0_t1(x, m, off);
    int hit = dbt_grp_find(x, slot);
    if (hit >= 0) {
        if (hit == 0 || !need_t2) {
            x->grp_used[hit] = ++x->grp_tick;
            return dbt_grp_host_reg(x, (unsigned)hit);
        }
        emit(x, enc_mov(T2, dbt_grp_host_reg(x, (unsigned)hit)));
        dbt_grp_set(x, 0, slot);
        return T2;
    }
    if (!can_reload)
        appine_guard_fail(); /* plan_group ensures nothing clobbered T2 when spill is false */
    unsigned pick = 0;
    if (!need_t2) {
        bool found = false;
        for (unsigned k = 0; k < 3; k++) {
            if (x->grp_reg[k] >= 0)
                continue;
            bool has_tmp = (k == 1 && x->tmp_guest[1] >= 0) || (k == 2 && x->tmp_guest[0] >= 0);
            if (!has_tmp) {
                pick = k;
                found = true;
                break;
            }
        }
        if (!found) {
            for (unsigned k = 0; k < 3; k++) {
                if (x->grp_reg[k] < 0) {
                    pick = k;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            pick = 0;
            for (unsigned k = 1; k < 3; k++) {
                if ((int16_t)(x->grp_used[k] - x->grp_used[pick]) < 0)
                    pick = k;
            }
        }
    }
    unsigned dst = dbt_grp_host_reg(x, pick);
    size_t goff = offsetof(struct appine_cpu, dbt_groups) + 8 * (size_t)slot;
    emit(x, enc_ldr_x(dst, CTX, goff));
    dbt_grp_set(x, pick, slot);
    return dst;
}

/* A member's (including the leader's) access: host address = base_reg + off, then base writeback */
void dbt_emit_member(struct xlate *x, const struct memop *m, int64_t off, unsigned base_reg,
                     uint64_t pc)
{
    unsigned rn = m->rn == 31 ? REG_SP : m->rn, addr = base_reg;
    bool s1 = !m->simd && is_stolen(m->rt), s2 = m->pair && !m->simd && is_stolen(m->rt2);
    uint32_t insn = 0;
    if (!member_insn(m, off, &insn)) {
        addr = member_scratch(x, m);
        emit_add_const(x, addr, base_reg, off);
        member_insn(m, 0, &insn);
    }
    if (m->structure) {
        dbt_record_arena_fault(x, pc, !m->load, 0);
        emit(x, insn | addr << 5);
    } else if (!m->pair) {
        unsigned rt = s1 ? T1 : m->rt;
        if (s1 && !m->load) {
            if (addr != T0 && x->tmp_guest[0] == (int8_t)m->rt)
                rt = T0;
            else
                emit_load_guest_cached(x, T1, m->rt);
        }
        dbt_record_arena_fault(x, pc, !m->load, 0);
        emit(x, insn | addr << 5 | rt);
        if (s1 && m->load)
            emit_store_guest_cached(x, T1, m->rt);
    } else {
        bool r1 = member_stage_rt(x, m), r2 = member_stage_rt2(x, m);
        unsigned h1 = (s1 || r1) ? T0 : m->rt, h2 = (s2 || r2) ? T1 : m->rt2;
        if (!m->load) {
            if (s1)
                emit_load_guest_cached(x, T0, m->rt);
            if (s2)
                emit_load_guest_cached(x, T1, m->rt2);
        }
        dbt_record_arena_fault(x, pc, !m->load, 0);
        emit(x, insn | h2 << 10 | addr << 5 | h1);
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
    if (m->mode == M_PRE || m->mode == M_POST) {
        unsigned dst = rn == REG_SP ? SP_HOST : is_stolen(rn) ? T0 : rn;
        if (m->wb_reg) {
            unsigned inc = m->rm;
            if (is_stolen(inc)) {
                emit_load_guest_cached(x, T1, inc);
                inc = T1;
            }
            if (dst == T0)
                emit_load_guest_cached(x, T0, rn);
            emit(x, enc_add_lsl(dst, dst, inc, 0));
            if (dst == T0)
                dbt_tmp_kill(x, T0);
        } else {
            if (dst == T0)
                emit_load_guest_cached(x, T0, rn);
            emit_add_const(x, dst, dst, m->imm);
        }
        if (dst == T0)
            emit_store_guest_cached(x, T0, rn);
        if (rn == REG_SP)
            dbt_sp_moved(x, m->wb_reg ? 1 : m->imm);
        else if (m->wb_reg)
            dbt_arena_kill_reg(x, m->rn);
        else
            dbt_arena_add_inplace(x, m->rn, m->imm);
    }
    x->st->insns_memory++;
}

/* The leader: check the range the whole group covers, T2 = the base's host address (stored in
 * the slot when some member reloads it), then do the leader's own access */
void dbt_emit_group(struct xlate *x, const struct memop *lead, uint64_t pc, int slot)
{
    struct group *g = &x->groups[slot];
    if (g->known) {
        uint64_t addr = g->kval + (uint64_t)(int64_t)g->lo;
        unsigned addr_reg = T0;
        if (lead->mode != M_LITERAL && lead->rn < 31 && !is_stolen(lead->rn)) {
            int64_t delta = dbt_member_start(lead, 0) + (int64_t)g->lo;
            if (delta == 0)
                addr_reg = lead->rn;
            else if (delta > -GROUP_OFF_LIMIT && delta < GROUP_OFF_LIMIT)
                emit_add_const(x, T0, lead->rn, delta);
            else
                emit_mov_const(x, T0, addr);
        } else {
            emit_mov_const(x, T0, addr);
        }
        dbt_emit_tlb_check_known_reg(x, pc, addr_reg, addr, g->bytes, g->write, R_UNGROUP);
        emit(x, enc_add_lsl(T2, T2, addr_reg, 0));
        emit_add_const(x, T2, T2, (int64_t)g->anchor - (int64_t)g->lo);
    } else {
        unsigned rn = lead->rn == 31 ? REG_SP : lead->rn;
        if (rn == REG_SP)
            dbt_emit_sp_check(x, pc);
        bool base_in_t0 = false;
        unsigned base = rn == REG_SP ? SP_HOST : rn;
        if (rn != REG_SP && is_stolen(rn)) {
            emit_load_guest_cached(x, T0, rn);
            base = T0;
            base_in_t0 = true;
        }
        if (lead->mode == M_REG) {
            unsigned idx = lead->rm;
            if (idx != 31 && is_stolen(idx)) {
                emit_load_guest_cached(x, T1, idx);
                idx = T1;
            }
            emit(x, enc_add_ext(T0, base, idx, lead->option, lead->shift));
            dbt_tmp_kill(x, T0);
            base = T0;
            base_in_t0 = true;
        }
        bool in_granule = rn == REG_SP && lead->mode != M_REG && (g->lo & 15) + g->bytes <= 16;
        uint64_t addr;
        unsigned addr_reg = T0;
        if (lead->mode != M_REG && dbt_known_address(x, rn, g->lo, g->bytes, &addr)) {
            if (g->lo == 0 && !base_in_t0)
                addr_reg = base;
            else
                emit_add_const(x, T0, base, g->lo);
            dbt_emit_tlb_check_known_reg(x, pc, addr_reg, addr, g->bytes, g->write, R_UNGROUP);
        } else {
            bool last_ready =
                dbt_emit_address_imm_reg(x, base, g->lo, g->bytes, in_granule, &addr_reg);
            dbt_emit_tlb_check_reg(x, pc, addr_reg, g->bytes, g->write, in_granule, last_ready,
                                   R_UNGROUP);
        }
        if (g->anchor != 0) {
            /* g->anchor == g->lo != 0, so addr_reg is T0 = base + g->lo (preserved across refill). */
            emit(x, enc_add_lsl(T2, T2, addr_reg, 0));
        } else if (base_in_t0) {
            /* T0 now holds base + g->lo (preserved across refill), so subtract g->lo to recover
             * host(base) for members. */
            emit(x, enc_add_lsl(T2, T2, T0, 0));
            emit_add_const(x, T2, T2, -g->lo);
        } else {
            emit(x, enc_add_lsl(T2, T2, base, 0));
        }
    }
    if (g->spill)
        emit(x, enc_str_x(T2, CTX, offsetof(struct appine_cpu, dbt_groups) + 8 * (size_t)slot));
    dbt_grp_set(x, 0, slot);
    x->active_groups |= (uint8_t)(1u << slot);
    g->next = 1;
    dbt_emit_member(x, lead, g->off[0], T2, pc);
}


#endif /* DBT_SUPPORTED */
