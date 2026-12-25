/*
 * Internal definitions shared across Tier 1 DBT translation units (`dbt*.c`).
 * See `.agents/maps/engine/dbt.md` and `.agents/maps/engine/dbt-opt.md` for the architecture and
 * invariants.
 */
#ifndef APPINE_ENGINE_DBT_INTERNAL_H
#define APPINE_ENGINE_DBT_INTERNAL_H

#include <stddef.h>
#include <stdlib.h>

#include "emit.h"
#include "internal.h"

#ifdef DBT_SUPPORTED

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#define BIT(x, n) ((unsigned)(((x) >> (n)) & 1u))
#define FIELD(x, hi, lo) ((unsigned)(((x) >> (lo)) & ((1u << ((hi) - (lo) + 1)) - 1)))

/*
 * Shared by all threads of an address space: 256 MiB demand-paged W^X virtual code cache with a
 * center-anchored routine + veneer island at [126 MiB, 128 MiB):
 *
 *   [0, 126 MiB)         Arena A (hot block allocations start here; <= 126 MiB workloads never
 *                        touch Arena B or emit any veneers)
 *   [126 MiB, 126M+16K)  Shared routines (dbt_emit_routines, < 16 KiB)
 *   [126M+16K, 128 MiB)  Center veneer island (3-word NZCV-free `adrp + add + br` trampolines for
 *                        cross-half branches; up to 173,397 deduplicated targets)
 *   [128 MiB, 254 MiB)   Arena B (overflow block allocations; 252 MiB total block capacity)
 *   [254 MiB, 256 MiB)   Unused virtual guard tail (keeps every Arena B word within -128 MiB of
 *                        the start of the center island at 126 MiB)
 *
 * Every byte in Arena A and Arena B reaches every routine and every center veneer in one signed
 * ARM64 `B imm26` ([-128 MiB, +128 MiB - 4]). Intra-arena branches are direct 1-word `B`; rare
 * cross-half branches jump through a deduplicated center veneer so every live patch site remains
 * a single CMODX-safe `B -> B` word.
 */
#define CODE_CACHE_BYTES (UINT64_C(256) << 20)
#define MAX_BLOCK_INSNS 1023
#define BLOCK_BIT_WORDS ((MAX_BLOCK_INSNS + 63) / 64)
/* Host code buffer is fixed at 4096 words so conditional-branch stub distances fit in BRANCH_MASK
 * and TBZ/TBNZ imm14; prepare() stops adding guest instructions before the worst-case margin would
 * exceed MAX_BLOCK_WORDS, MAX_STUBS, MAX_FIXUPS or MAX_RELOCS. */
#define MAX_BLOCK_WORDS 4096
#define CENTER_ISLAND_BYTES (UINT64_C(2) << 20)
#define ROUTINE_BASE_WORDS ((size_t)(((UINT64_C(128) << 20) - CENTER_ISLAND_BYTES) / 4))
#define ROUTINE_MAX_WORDS ((size_t)MAX_BLOCK_WORDS)
#define VENEER_WORDS 3u
/* Cold R_CHAIN / R_CHAIN_FWD stub (5 words, allocated top-down inside the block's arena):
 *   [0] adr T1, .
 *   [1] b   d->exit_cold
 *   [2] .word (int32_t)(patch_site - cold_stub)
 *   [3..4] .quad (code << 48) | stub_pc */
#define COLD_STUB_WORDS 5u
#define VENEER_BASE_WORDS (ROUTINE_BASE_WORDS + ROUTINE_MAX_WORDS)
#define VENEER_END_WORDS ((size_t)((UINT64_C(128) << 20) / 4))
#define VENEER_MAX_WORDS (VENEER_END_WORDS - VENEER_BASE_WORDS)
#define ARENA_A_START_WORDS ((size_t)0)
#define ARENA_A_END_WORDS ROUTINE_BASE_WORDS
#define ARENA_B_START_WORDS VENEER_END_WORDS
#define ARENA_B_END_WORDS ((size_t)((CODE_CACHE_BYTES - CENTER_ISLAND_BYTES) / 4))
#define B_IMM26_MIN_BYTES (-(intptr_t)(INT64_C(1) << 27))
#define B_IMM26_MAX_BYTES ((intptr_t)(INT64_C(1) << 27) - 4)
/* Lazily allocated open-addressed deduplication table for center-island veneers (max 173,397
 * veneers in 262,144 slots = <= 66% load factor, 4 MiB virtual, 0 B until Arena B is entered). */
#define VENEER_MAP_BITS 18
#define VENEER_MAP_SIZE (1u << VENEER_MAP_BITS)
#define VENEER_MAP_BYTES ((size_t)VENEER_MAP_SIZE * sizeof(struct veneer_slot))
_Static_assert((VENEER_END_WORDS - 1 - ARENA_A_START_WORDS) * 4 <= (size_t)B_IMM26_MAX_BYTES,
               "Arena A start must reach the top of the center island with one B imm26");
_Static_assert((ARENA_B_END_WORDS - 1 - ROUTINE_BASE_WORDS) * 4 <= (size_t)B_IMM26_MAX_BYTES,
               "Arena B end must reach the bottom of the center island with one B imm26");
_Static_assert((ARENA_A_END_WORDS * 4) % 16384 == 0 && (VENEER_BASE_WORDS * 4) % 16384 == 0 &&
                   (ARENA_B_START_WORDS * 4) % 16384 == 0 && (ARENA_B_END_WORDS * 4) % 16384 == 0,
               "arena and center-island boundaries must be 4 KiB and 16 KiB host-page aligned");
_Static_assert((VENEER_MAX_WORDS / VENEER_WORDS) * 3 < VENEER_MAP_SIZE * 2,
               "veneer_map must stay below 2/3 load even if the entire veneer island fills");
#define MAX_STUBS 256
#define MAX_FIXUPS 512
#define INSN_MAX_WORDS 64
#define INSN_MAX_STUBS 2
#define INSN_MAX_FIXUPS 4
#define INSN_MAX_FAULTS 4u
/* The translation table starts at 2^12 entries, doubles when three quarters full, and has at most
 * 2^20 entries (TABLE_LIMIT = 786,432): the table is spread by hash, so if a short-lived process's
 * few hundred blocks were put in the largest table, every block would touch a new page of memory.
 * All threads of an address space share one table, and large binaries (Firefox's libxul.so, JVM)
 * routinely hold >400k live blocks within the 128 MiB code cache. */
#define TABLE_MIN_BITS 12
#define TABLE_BITS 20
#define TABLE_SIZE (1u << TABLE_BITS)
#define TABLE_LIMIT (TABLE_SIZE / 4 * 3)
/* Key of a tombstone in the translation table: misaligned, and lookups exclude misaligned pcs
 * first (table_find_for, emit_lookup), so it is never found. The CPU jump cache uses index-mismatched
 * keys for empty entries */
#define JC_EMPTY UINT64_C(1)
/* Stack frame of the enter routine: x19–x30, host FPCR, d8–d15 */
#define FRAME_BYTES 176

/*
 * Host registers: CTX points to struct appine_cpu, T0, T1 and T2 are temporaries, and SP_HOST
 * holds the guest SP. Which set an instance uses is chosen at creation (appine_dbt_new), and
 * routines, translations and templates are all generated for it, so these names can only be used
 * where there is an `x` (struct xlate *). The same-numbered guest registers and X18 are the stolen
 * registers (is_stolen).
 *
 * The Go compiler uses X28 as the current goroutine (g), X27 as the assembler's temporary and X26
 * as the closure context, and the stack check in function prologues uses X16: in a native
 * `go build`, compile spends 15.5% of its execution time on instructions that use the default
 * set's stolen registers (5.2% for gcc's cc1), while X19–X25 together account for less than 1.5%
 * (register allocation starts from the low numbers). So Go programs steal X21–X25 instead (the
 * engine map).
 */
struct regs {
    unsigned ctx, t0, t1, t2, sp;
    uint32_t stolen_mask; /* bit r set iff guest Xr is stolen (never sets bit 31) */
};

#define CTX (x->d->r->ctx)
#define T0 (x->d->r->t0)
#define T1 (x->d->r->t1)
#define T2 (x->d->r->t2)
#define SP_HOST (x->d->r->sp)
#define REG_SP 32 /* pseudo register number: guest SP */

/* Exit reasons (returning from translated code to the dispatcher). R_CHAIN_FWD is a forward
 * direct branch, which when linked skips the kick check at the target block's entry: block start
 * addresses strictly increase along forward edges, so every loop has at least one edge that passes
 * a check. R_UNGROUP is a group of accesses sharing one check that failed it (see plan_group);
 * as with R_INTERP, Tier 0 executes this one instruction */
enum { R_CODE, R_CHAIN, R_CHAIN_FWD, R_LOOKUP, R_INTERP, R_SVC, R_KICK, R_UNGROUP };

/* The other kinds of stub besides exit stubs: STUB_REFILL enters the refill routine on a TLB miss
 * and exits only if the refill fails; STUB_LOAD_FP lazily activates host FP/SIMD state on the
 * first FP/SIMD block entry of a run; STUB_RET_MISS branches to shared d->ret_miss */
#define STUB_REFILL (R_UNGROUP + 1)
#define STUB_LOAD_FP (STUB_REFILL + 1)
#define STUB_RET_MISS (STUB_LOAD_FP + 1)
#define STUB_BR_MISS (STUB_RET_MISS + 1)
#define TRACE_MAX_STUB_WORDS 9

/* The most words one stub takes: a link stub takes 5 words (6 when the pc does not fit in 48
 * bits), an exit stub 4 (5), a refill stub 5 */
#define MAX_STUB_WORDS 6

/* In an exit stub's data word the pc takes the low 48 bits, and the high 16 bits are the exit
 * reason (emit_link_stub) */
#define PACKED_PC_BITS 48

/* The info word in a refill stub (emit_refill_stub): the low 12 bits are the byte count minus one
 * (a group of accesses sharing a check covers at most GROUP_SPAN plus one more access), the next
 * 3 bits are the exit reason if the refill fails, and the high 17 bits are the distance in words
 * of the access itself from the info word (signed) */
#define REFILL_REASON_SHIFT 12
#define REFILL_RESUME_SHIFT 15
_Static_assert(MAX_BLOCK_WORDS < 1u << (31 - REFILL_RESUME_SHIFT), "the access's distance in words from the info word must fit in it");

/* Words taken by the kick check at a block's entry */
#define ENTRY_CHECK_WORDS 2

/* The low 3 bits of an exit reason are R_*; a link stub carries in the high bits the distance in
 * words from the conditional branch that jumps to it to the stub (0 means none), and link stubs of
 * shared blocks (TAG_SHIFT) also carry LINK_SHARED: they can only link to shared blocks */
#define REASON_BITS 3
#define REASON_MASK ((1u << REASON_BITS) - 1)
#define BRANCH_MASK (MAX_BLOCK_WORDS - 1)
/* The kick check and the stub itself leave every branch-to-stub distance below BRANCH_MASK - 1.
 * Reserve BRANCH_MASK for a B stub at code[ENTRY_CHECK_WORDS] (retirement CAS), and
 * BRANCH_MASK - 1 for non-loop backward edges (BL calls and far tail-call B) that skip trace
 * profiling on runtime R_CHAIN exits. */
#define LINK_AT_ENTRY BRANCH_MASK
#define LINK_NO_PROF_DELTA (LINK_AT_ENTRY - 1)
#define LINK_SHARED (1u << 15)
_Static_assert(R_UNGROUP <= REASON_MASK, "the exit reason goes in the low 3 bits");
_Static_assert((MAX_BLOCK_WORDS & BRANCH_MASK) == 0 && MAX_BLOCK_WORDS << REASON_BITS <= LINK_SHARED,
               "the conditional branch's distance to the stub and LINK_SHARED must fit in a movz immediate");
_Static_assert(MAX_BLOCK_WORDS - ENTRY_CHECK_WORDS - 5 < LINK_NO_PROF_DELTA,
               "LINK_NO_PROF_DELTA must stay above every real conditional branch-to-stub delta");

#define SYSREG_NZCV 0xda10
#define SYSREG_DIT 0xda15
#define SYSREG_FPCR 0xda20
#define SYSREG_FPSR 0xda21
#define SYSREG_TPIDR_EL0 0xde82
#define SYSREG_TPIDRRO_EL0 0xde83
#define SYSREG_CTR_EL0 0xd801
#define SYSREG_DCZID_EL0 0xd807
#define SYSREG_CNTFRQ_EL0 0xdf00
#define SYSREG_CNTVCT_EL0 0xdf02
#define SYSREG_CNTVCTSS_EL0 0xdf06

/* Block size of DC ZVA, CTR_EL0 (DIC = IDC = 0), and FPSR cumulative exception mask (matching interp.c) */
#define DCZ_BLOCK 64
#define DCZID_VALUE 4
#define CTR_VALUE UINT64_C(0x8444c004)
#define FPSR_MASK UINT64_C(0x0800009f)

/* 128-bit pair exclusives (not in emit.h): LDAXP Xt1, Xt2, [Xn] and STLXP Ws, Xt1, Xt2, [Xn] */
static inline uint32_t enc_ldaxp_x(unsigned rt, unsigned rt2, unsigned rn)
{
    return 0xc87f8000u | rt2 << 10 | rn << 5 | rt;
}

static inline uint32_t enc_stlxp_x(unsigned rs, unsigned rt, unsigned rt2, unsigned rn)
{
    return 0xc8208000u | rs << 16 | rt2 << 10 | rn << 5 | rt;
}

#define TLB_BITS 12
#define TLB_OFF offsetof(struct appine_cpu, tlb)
#define STLB_BITS 10
#define STLB_OFF offsetof(struct appine_cpu, stlb)
_Static_assert(APPINE_TLB_ENTRIES == 1u << TLB_BITS, "the TLB index is fixed at 12 bits in generated code");
_Static_assert(APPINE_STLB_ENTRIES == 1u << STLB_BITS, "the STLB index is fixed at 10 bits in generated code");
_Static_assert(sizeof(struct appine_tlb_entry) == 32, "generated code addresses TLB entries as 32 bytes each");
_Static_assert(TLB_OFF % 16 == 0 && TLB_OFF + 16 <= 504, "the TLB must be addressable by ldp's 7-bit scaled immediate");
_Static_assert((STLB_OFF & 0xfff) == 0 && (STLB_OFF >> 12) <= 0xfff,
               "STLB must be 4 KB-aligned within one shifted add immediate");
_Static_assert(offsetof(struct appine_cpu, dbt_rs) < TLB_OFF, "dbt_rs is also read and written directly with ldr/str");
_Static_assert(offsetof(struct appine_cpu, dbt_fp_loaded) < TLB_OFF,
               "dbt_fp_loaded is read and written directly with ldr/str");
_Static_assert(offsetof(struct appine_cpu, nwatch) < TLB_OFF,
               "nwatch is read directly with ldr in refill and fast-loop prologues");

static inline unsigned jc_index(uint64_t pc)
{
    return (unsigned)((pc >> 2) & (JC_SIZE - 1));
}

/*
 * Translation table: guest pc → translation, open addressing. The dispatcher looks it up without
 * the lock (table_lookup), so: insertion only uses empty slots (pc written first, then code), and
 * invalidation only changes the pc into a tombstone — a thread that read the old code enters the
 * invalidated block's entry, which jumps to the forwarding stub and exits with the original pc;
 * tombstones are not reused and are removed when the table grows or is rebuilt at the same size.
 * After the table is replaced, the old one is freed only once the threads looking it up have
 * finished (table_publish).
 */
struct table {
    unsigned bits;
    unsigned shift; /* 64 - bits: the index is the pc's hash shifted right by this many bits */
    uint64_t mask;  /* 2^bits - 1 */
    struct dbt_slot slots[];
};
#define GOLDEN UINT64_C(0x9e3779b97f4a7c15)

/*
 * Shadow return stack: each entry is (guest return address, host landing pad); the 64-entry ring
 * buffer is aligned to its own size, so push and pop change only the low RS_SHIFT bits of the top
 * pointer (bfxil, which does not touch the condition flags).
 */
#define RS_SHIFT 10
#define RS_ENTRIES ((1u << RS_SHIFT) / 16)

/*
 * When several address spaces of the same program share one instance (the kernel layer's
 * CodeGroup), blocks in the trusted file mappings registered with the group (appine_dbt_share) are
 * valid for every member and go into the translation table by pc; blocks elsewhere (JIT-generated
 * or written code) are valid only for the member that translated them, and their key in the table
 * is pc | the member's tag << TAG_SHIFT. A guest pc has only 48 bits and there are no blocks above
 * that (excluded before the lookup), so the two kinds of key never coincide. Both kinds are hashed
 * by pc, and one linear probe finds both the shared blocks and this member's private ones: with
 * two separate probes, JIT code would take one more cache miss on every jump-cache miss. Shared
 * blocks do not link to private blocks (LINK_SHARED). Tags are allocated by the instance
 * (appine_dbt_new_tag); when the instance returns to the pool its private blocks are removed
 * (drop_private) and tags are allocated from the start again. Tag 0 means not in a group, and all
 * blocks are keyed by pc.
 */
#define TAG_SHIFT APPINE_VA_BITS
#define TAG_MAX 0xffffu
#define PC_MASK ((UINT64_C(1) << TAG_SHIFT) - 1)

/* ---- Trace optimizer constants and records (dbt_trace.c) ---- */
#define TRACE_MAX_INSNS 256
#define TRACE_MAX_SEGS 16
#define TRACE_MAX_PAGES 8
#define TRACE_MAX_CALL_DEPTH 2
#define TRACE_MAX 1024
#define TRACE_PROF_SLOTS 1024
#define TRACE_PROF_ASSOC 4
#define TRACE_PROF_OFF (1u << RS_SHIFT)
#define TRACE_PREWARM_OFF (TRACE_PROF_OFF + TRACE_PROF_SLOTS * sizeof(uint16_t))
#define TRACE_PREWARM_SLOTS 512
#define TRACE_PREWARM_UNHINTED_SLOTS 256
#define TRACE_PREWARM_HINT_BASE TRACE_PREWARM_UNHINTED_SLOTS
#define TRACE_PREWARM_HINT_SLOTS (TRACE_PREWARM_SLOTS - TRACE_PREWARM_HINT_BASE)
#define TRACE_HOT_SHIFT 12
#define TRACE_HOT_THRESH (1u << TRACE_HOT_SHIFT)
#define TRACE_PREWARM_HOT_SHIFT 14
#define TRACE_HOT_DELTA 1u
#define TRACE_REJECT_CAP 1024
#define TRACE_MAX_BACK_DIST (UINT64_C(8) << 10)
#define TRACE_TRAMP_WORDS 16
#define TRACE_TRAMP_ORIG_IDX 7
#define TRACE_TRAMP_SITE_OFF 8
#define TRACE_TRAMP_MAX 32768
#define TRACE_PROF_SITES 8
/* Reserve at least 2 of the 8 dbt_groups[] slots for non-invariant in-body groups. */
#define TRACE_HOIST_MAX 6

_Static_assert(TRACE_MAX_INSNS <= MAX_BLOCK_INSNS, "trace fits in grouped_bits");
_Static_assert((TRACE_PROF_SLOTS & (TRACE_PROF_SLOTS - 1)) == 0 &&
                   TRACE_PROF_SLOTS >= TRACE_PROF_ASSOC && TRACE_PROF_SLOTS % 64 == 0,
               "trace profiling table size must be a power of two >= associativity and multiple of 64");
_Static_assert((TRACE_PREWARM_SLOTS & (TRACE_PREWARM_SLOTS - 1)) == 0,
               "prewarm trace counter count must be a power of two");
_Static_assert(TRACE_PREWARM_UNHINTED_SLOTS > 0 && TRACE_PREWARM_HINT_SLOTS > 0 &&
                   TRACE_PREWARM_HINT_BASE + TRACE_PREWARM_HINT_SLOTS == TRACE_PREWARM_SLOTS,
               "prewarm hinted and unhinted counter banks must partition TRACE_PREWARM_SLOTS");
_Static_assert(TRACE_PREWARM_OFF + TRACE_PREWARM_SLOTS * sizeof(uint16_t) <= APPINE_PAGE_SIZE,
               "per-thread halfword trace counters fit in t->rs page tail");
_Static_assert((TRACE_PREWARM_OFF + TRACE_PREWARM_SLOTS * sizeof(uint16_t)) / 2 <= 4096,
               "per-thread halfword trace counters fit in LDRH/STRH imm12");
_Static_assert(TRACE_HOT_DELTA < LINK_NO_PROF_DELTA, "trace hot delta fits in R_KICK delta");
_Static_assert(TRACE_HOT_THRESH <= 32768 && TRACE_PREWARM_HOT_SHIFT < 16,
               "trace hot thresholds fit halfword counter bit tests");
_Static_assert((TRACE_REJECT_CAP & (TRACE_REJECT_CAP - 1)) == 0 && TRACE_REJECT_CAP >= 2,
               "trace reject cache size must be a power of two");
_Static_assert((TRACE_TRAMP_WORDS & 3) == 0,
               "profiling trampolines preserve 16-byte code-cache alignment");

enum trace_step_kind {
    TRACE_STEP_INSN,
    TRACE_STEP_B,
    TRACE_STEP_COND_NOT_TAKEN,
    TRACE_STEP_COND_TAKEN,
    TRACE_STEP_BL,
    TRACE_STEP_RET_LEAF,
    TRACE_STEP_RET_GUARD,
    TRACE_STEP_BR_GUARD,
    TRACE_STEP_BLR_GUARD,
};

struct trace_step {
    uint64_t pc;
    uint64_t off_pc; /* side-exit target PC (or expected target for guards) */
    uint32_t insn;
    uint8_t kind; /* enum trace_step_kind */
    uint8_t rn;   /* source register for BR/BLR guards */
};

struct trace_seg {
    uint64_t pc;
    uint16_t nguest;
    uint16_t word_off; /* word offset relative to block->words */
};

struct trace_meta {
    struct block *block; /* NULL when slot is free */
    uint64_t head_pc;
    uint64_t plain_hash; /* dbt_words_hash of the retired plain block at head_pc */
    uint16_t tag;
    uint16_t loop_off;     /* internal kick-check word offset after pre-header, or 0 */
    uint16_t plain_nguest; /* guest word count of the retired plain block, or 0 */
    uint8_t nsegs;
    uint8_t npages;
    bool is_loop;
    uint64_t pages[TRACE_MAX_PAGES];
    struct trace_seg segs[TRACE_MAX_SEGS];
};

enum trace_prof_state {
    TRACE_PROF_UNUSED = 0,
    TRACE_PROF_ARMED = 1,
    TRACE_PROF_RECORDING = 2,
    TRACE_PROF_DONE = 3,
    TRACE_PROF_STAGING = 4, /* trampoline emitted in !alone batch; awaits unlocked dbt_sync_all */
};

#define STAGED_PROF_MAX 16
struct staged_profs {
    uint16_t slots[STAGED_PROF_MAX];
    unsigned n;
};

/* Bloom filter of published fast-loop / trace PCs (2 KiB, 16,384 bits) so dbt_trace_trampoline_locked
 * can skip find_live_block() page-bucket walks when orig_target came from a locked d->table lookup. */
#define NO_PROF_BLOOM_SHIFT 14u
#define NO_PROF_BLOOM_BITS (1u << NO_PROF_BLOOM_SHIFT)
#define NO_PROF_BLOOM_WORDS (NO_PROF_BLOOM_BITS / 64u)

struct trace_prof {
    uint64_t head_pc;
    uint32_t *tramp;
    uint32_t *orig_target;
    uint32_t *sites[TRACE_PROF_SITES];    /* B stubs linked to tramp, repatched directly on disarm */
    uint32_t *branches[TRACE_PROF_SITES]; /* optional conditional branch targeting sites[i] */
    uint16_t tag;
    uint8_t state; /* enum trace_prof_state */
    uint8_t nsites;
};

#define HOIST_BASE_TPIDR 32u

enum trace_hoist_kind {
    TRACE_HOIST_REG = 0,   /* rn = 0..30 (GPR), 31 (SP), 32 (HOIST_BASE_TPIDR) */
    TRACE_HOIST_CONST = 1, /* compile-time constant guest VA in kval */
    TRACE_HOIST_MREG = 2,  /* base(rn) + ext(rm, option, shift) */
};

struct trace_hoist_group {
    uint8_t kind;   /* enum trace_hoist_kind */
    uint8_t rn;     /* 0..30 = X0..X30, 31 = SP, 32 = HOIST_BASE_TPIDR */
    uint8_t rm;     /* M_REG index register (0..30) */
    uint8_t option; /* M_REG extend option */
    uint8_t shift;  /* M_REG shift (0..4) */
    uint8_t slot;   /* dbt_groups[] slot (0..TRACE_HOIST_MAX-1) */
    bool write;     /* true if any hoisted member writes memory */
    int32_t lo;     /* min offset relative to base (or kval for CONST) */
    int32_t anchor; /* host base stored in dbt_groups[slot] is host(base + anchor) */
    uint32_t bytes;
    uint64_t kval; /* constant base address when kind == TRACE_HOIST_CONST */
};

struct trace_hoist {
    unsigned ngroups;
    uint8_t slot_mask; /* bitmask of dbt_groups[] slots owned by hoisted groups */
    struct trace_hoist_group groups[TRACE_HOIST_MAX];
    int8_t step_slot[TRACE_MAX_INSNS]; /* dbt_groups[] slot for step i, or -1 */
    int32_t step_off[TRACE_MAX_INSNS]; /* byte offset from hoisted host base for step i */
};

struct trace_buf {
    uint64_t head_pc;
    unsigned tag;
    bool shared;
    bool is_loop;
    unsigned nsteps;
    unsigned nsegs;
    unsigned npages;
    unsigned total_words;
    uint64_t tail_pc;
    struct trace_step steps[TRACE_MAX_INSNS];
    struct trace_seg segs[TRACE_MAX_SEGS];
    uint64_t pages[TRACE_MAX_PAGES];
    uint32_t words[TRACE_MAX_INSNS];
    struct trace_hoist hoist;
};

/* When invalidating translations, find the blocks that start in a guest page by that page
 * (appine_dbt_invalidate) */
#define PAGE_BUCKET_BITS 14
#define INVALIDATE_MAX_PAGES 256 /* beyond this many pages, look at every block in turn */

struct block {
    uint64_t pc;
    uint32_t *code;  /* NULL once invalidated */
    uint32_t next;   /* previous block in the same bucket (index plus 1), 0 if none */
    uint32_t words;  /* where the guest words at translation time sit in words (for recheck) */
    uint32_t nguest : 10; /* number of guest instructions (1..1023) */
    uint32_t startup : 1; /* 1 => installed before first flush (startup working set) */
    /* Parked (revive): the entry jumps to the forwarding stub like an invalidated block's, and the
     * code is still there */
    uint32_t parked : 1;
    uint32_t trace : 1;     /* 1 => multi-segment trace managed by d->traces[first] */
    uint32_t fast_loop : 1; /* 1 => already matched dbt_try_fast_loop */
    uint32_t from_disk : 1; /* 1 => materialized from a disk-imported template or prewarm */
    uint32_t ro_folded : 1; /* 1 => contains folded immutable .rodata constants */
    uint32_t tag : 16; /* tag of the member owning a private block; 0 for shared ones (TAG_SHIFT) */
    uint32_t first;    /* parked: saved code[ENTRY_CHECK_WORDS]; trace: index into d->traces */
};
_Static_assert(MAX_BLOCK_INSNS <= 1023, "nguest of struct block");
_Static_assert(sizeof(struct block) == 32, "struct block layout");

/* A block's key in the translation table */
static inline uint64_t tagged(uint64_t pc, unsigned tag)
{
    return pc | (uint64_t)tag << TAG_SHIFT;
}

static inline uint64_t block_key(const struct block *b)
{
    return tagged(b->pc, b->tag);
}

/* After a group of accesses fails the shared check a second time, the leader's pc is recorded
 * here, and on retranslation neither it nor the accesses after it in the same block lead a group
 * any more; when full, the oldest entries are overwritten first. A first failure is recorded in
 * the 64-entry strikes ring (searched linearly on the cold R_UNGROUP path, reusing cleared slots
 * before overwriting FIFO so alternating leaders never collide). */
#define NOGROUP_MAX 64
#define NOGROUP_SPAN 256 /* bytes after a failed leader where grouping stays disabled */
#define STRIKES 64

/* Capacity of d->words (guest words kept for recheck/invalidation); kept fixed at 96 MiB so
 * larger TABLE_LIMIT / longer blocks do not bloat VA reservations, and checked in install() before
 * appending. */
#define WORDS_LIMIT ((size_t)(96u << 20) / 4)
/* Maximum entries stored in a single `.dbt` disk image (sized for multi-process unions of large
 * monolithic binaries like Chromium's 223 MiB `.text` while staying bounded for disk merges). */
#define KEEP_MAX_BLOCKS 1048576
/* Compact tag-0 block keys preserved across pure capacity flushes (without DBT_FLUSH_WANTED) so
 * dbt_disk.c can still count and export blocks whose templates remain in the global arena. */
#define FLUSHED_SLOT_BITS 21
#define FLUSHED_SLOTS (1u << FLUSHED_SLOT_BITS)
#define FLUSHED_BLOOM_SHIFT 18 /* 262,144 bits = 32 KiB; ~1.2% FPR at 15k flushed pages */
#define FLUSHED_BLOOM_BITS (1u << FLUSHED_BLOOM_SHIFT)
#define FLUSHED_BLOOM_WORDS (FLUSHED_BLOOM_BITS / 64u)
#define FLUSHED_NGUEST_SHIFT 48
#define FLUSHED_NGUEST_MASK ((UINT64_C(1) << 11) - 1)
#define FLUSHED_FLAG_FAST_LOOP (UINT64_C(1) << 59)
#define FLUSHED_FLAG_TRACE_HEAD (UINT64_C(1) << 60)
#define FLUSHED_FLAG_FROM_DISK (UINT64_C(1) << 61)
#define FLUSHED_FLAG_DEAD (UINT64_C(1) << 62)
#define FLUSHED_FLAG_STARTUP (UINT64_C(1) << 63)

struct flushed_block {
    uint64_t meta;       /* pc[47:0] | nguest[58:48] | FLUSHED_FLAG_* */
    uint64_t words_hash; /* dbt_words_hash of the flushed block's plain guest words */
};
_Static_assert(sizeof(struct flushed_block) == 16, "compact flushed_block record");
_Static_assert(TAG_SHIFT == FLUSHED_NGUEST_SHIFT && KEEP_MAX_BLOCKS * 2 <= FLUSHED_SLOTS,
               "flushed_block packing and hash load factor");
_Static_assert(4u * MAX_BLOCK_INSNS <= APPINE_PAGE_SIZE,
               "flushed blocks span at most two 4 KiB guest pages");
_Static_assert(2 * FLUSHED_BLOOM_SHIFT <= 64, "two disjoint bloom hashes fit in 64 bits");
/* Maximum blocks kept in a warm-pool instance (POOL_KEEP_WORDS governs total pool memory). */
#define POOL_KEEP_MAX_BLOCKS 262144
/* Page Bloom filter words for lock-free fast rejection of dbt_is_nogroup / dbt_nogroup_key. */
#define NOGROUP_BLOOM_WORDS 4

/* Bitflags in struct appine_dbt::flush_flags so the hot dispatcher checks both with one SEQ_CST load. */
#define DBT_FLUSHING (1u << 0)     /* a thread waits for peers to stop for a full flush */
#define DBT_FLUSH_WANTED (1u << 1) /* caller requested a flush, or a forwarding stub did not fit */

/*
 * The translations of one address space (code cache, translation table, various records), shared
 * by all threads in that address space (appine_dbt_attach): multi-threaded programs (the Go
 * compiler, the JVM) used to translate the same code once per thread, doing translation, template
 * copying, linking and instruction-cache syncing several times over, each with its own code cache.
 *
 * Apart from the dispatcher's table lookups, all reads and writes hold lock. A full flush must wait
 * for all threads to leave translated code: the initiating thread kicks the other threads and waits
 * until each has stopped in the dispatcher (parked) or left dbt_run; see flush_world.
 *
 * Fields are grouped by access pattern on 64-byte cache-line boundaries so hot lock-free dispatcher
 * and lookup reads never false-share with lock acquisitions, bump allocations, or table counters.
 */
/* Direct Arena fault-table capacities: 2M entries = 32 MiB virtual (0 B until touched, only
 * allocated when direct_arena_base != 0); at most 1024 faulting insns per block. */
#define ARENA_FAULT_MAX (UINT32_C(1) << 21)
#define ARENA_FAULT_BYTES ((size_t)ARENA_FAULT_MAX * sizeof(struct appine_arena_fault_entry))
#define MAX_BLOCK_FAULTS 1024u
/* Direct Arena fast-loop fixup table: 64K entries = 1.5 MiB virtual (0 B until touched). */
#define ARENA_FAST_FIXUP_MAX (UINT32_C(1) << 16)
_Static_assert(ARENA_FAST_FIXUP_MAX <= (UINT32_C(1) << 16),
               "ARENA_FAST_FIXUP_MAX must fit in appine_arena_fault_entry::borrow_mask (uint16_t)");
#define ARENA_FAST_FIXUP_BYTES                                                                     \
    ((size_t)ARENA_FAST_FIXUP_MAX * sizeof(struct appine_arena_fast_fixup))
#define MAX_BLOCK_FAST_FIXUPS 64u
_Static_assert(MAX_BLOCK_FAST_FIXUPS <= 255u,
               "MAX_BLOCK_FAST_FIXUPS must fit in uint8_t da_fixup_idx");

struct xlate_fault {
    uint16_t word_off;
    uint16_t borrow_mask;
    uint8_t flags;
    uint8_t pad[3];
    uint64_t guest_pc;
};

struct veneer_slot {
    const uint32_t *target;
    uint32_t *veneer;
};

struct appine_dbt {
    /* ---- Cache line 0: read-mostly hot dispatcher and lock-free lookup state ---- */
    /* Host register assignment (one set in reg_sets); routines and translations are all generated
     * for it */
    _Alignas(64) const struct regs *r;
    uint32_t *enter;
    struct table *table; /* read with __atomic_load_n when not holding the lock */
    /* Incremented on every flush: invalidates links not yet patched, and threads use it to clear
     * their own jump cache and shadow return stack */
    uint64_t generation;
    uint64_t retire_gen; /* invalidates pending conditional relinks on retirement or flush */
    _Atomic uint32_t flush_flags; /* DBT_FLUSHING | DBT_FLUSH_WANTED */
    _Atomic unsigned prof_tramps; /* total trampolines emitted since last flush */
    /* A host fault occurred while running (APPINE_EXIT_HOST_FAULT): the tables may be only half
     * updated, so they are no longer used */
    bool poisoned;
    /* Address space changed (taken from the pool after exec or fork); check before the next run */
    bool stale;
    uint32_t *page_parked; /* hash of a guest page → parked count, read lock-free on lookup miss */

    /* ---- Read-mostly / init-time routine pointers, backing tables and immutable snapshots ---- */
    /* The group's registered mappings (appine_dbt_share), sorted by start and non-overlapping;
     * read without the lock. A replaced old array hangs off the new one's older and is freed when
     * the instance returns to the pool */
    _Alignas(64) struct shared_ranges *shared;
    /* Registered libc memop entry PCs (appine_dbt_set_memops), sorted by pc; read without the lock
     * and retired onto older like shared */
    struct memop_table *memops;
    /* Verified read-only private file mappings (appine_dbt_set_immutable_sources), sorted by
     * start; read without the lock and retired onto older like shared */
    struct immutable_sources *immutable;
    /* Verified immutable read-only (non-writable, never-written private file) mappings eligible
     * for compile-time .rodata constant folding (appine_dbt_set_ro_sources). */
    struct immutable_sources *ro_immutable;
    /* 32 GiB Direct Arena configuration (0 = soft-MMU; non-zero = 32 GiB H_BASE). */
    uint64_t direct_arena_base;
    uint8_t direct_arena_imm_lsb;
    uint8_t direct_arena_imm_ones;
    /* Lazily mapped sorted fault-recovery table (ARENA_FAULT_MAX entries) for Direct Arena mode. */
    struct appine_arena_fault_entry *arena_faults;
    _Atomic size_t arena_fault_count;
    size_t arena_fault_high; /* high-water mark for page reclaim on !keep */
    struct appine_arena_fast_fixup *arena_fast_fixups;
    _Atomic size_t arena_fast_fixup_count;
    size_t arena_fast_fixup_high;
    /* Prebuilt immutable guard.c Direct Arena context (constant for an active space). */
    struct appine_arena_memop_range arena_memop_ranges[ARENA_MEMOP_MAX_RANGES];
    uint8_t narena_memop_ranges;
    struct appine_arena_guard_ctx arena_ctx;
    uint32_t *cache;    /* address for execution; every code pointer points here */
    intptr_t rw_delta;  /* writable alias minus execution address; 0 when mapped directly as RWX */
    struct written *written; /* pages written in the writable alias (note_written); NULL for RWX */
    size_t cache_words;
    size_t routine_words;
    uint32_t *load_fp;   /* lazily saves host d8–d15/FPCR and loads guest V0–V31/FPCR/FPSR */
    uint32_t *exit;
    uint32_t *exit_stub; /* entry exit stubs jump to (emit_link_stub), followed directly by exit */
    uint32_t *exit_full; /* same, for pcs that do not fit in 48 bits */
    uint32_t *exit_cold; /* entry for separated cold R_CHAIN stubs (TO_EXIT_COLD) */
    uint32_t *refill[2]; /* TLB refill routines: read, write */
    uint32_t *lookup;    /* routine that looks up the table on a jump-cache miss (emit_lookup) */
    uint32_t *rs_miss;   /* landing pad of empty shadow return stack entries: looks up guest x30 */
    uint32_t *ret_miss;  /* shared RET X30 jump-cache probe on shadow-stack miss */
    uint32_t *memop_ret; /* shared predicted return tail for in-cache memop helpers */
    uint32_t *memop_memset;
    uint32_t *memop_memmove;
    uint32_t *memop_memcmp;
    uint32_t *memop_memchr;
    uint32_t *memop_strlen;
    uint32_t *memop_strcmp;
    uint32_t *memop_strncmp;
    uint32_t *routines[16]; /* indexed by TO_* relocation tag (4-bit) for branchless lookup */
    uint64_t *table_bloom;  /* 256 KiB 2-hash PC Bloom filter for d->table (lazy, cleared on flush) */
    uint32_t *table_used; /* slots used, in insertion order, at most TABLE_LIMIT of them */
    struct block *blocks; /* one-to-one with table_used, recorded in translation order */
    uint32_t *words;      /* blocks' guest instruction words at translation, mapped on demand */
    uint32_t *page_head;  /* hash of a guest page → list head in blocks (index plus 1) */
    /* The list pool.all linking all instances (live and pooled), walked by
     * appine_dbt_unmap_written. Read and written while holding pool.lock; prev_instance is NULL
     * when not in the list */
    struct appine_dbt *next_instance, **prev_instance;

    /* ---- Write-heavy lock, allocation cursors, table counters and mutable metadata ---- */
    _Alignas(64) pthread_mutex_t lock;
    pthread_cond_t flushed; /* a full flush has finished (or the instance was poisoned) */
    size_t used_words;      /* current hot allocation cursor: in [0, cold_a] or [ARENA_B_START, cold_b] */
    size_t arena_a_used;    /* hot words used in Arena A before jumping to Arena B (0 while in Arena A) */
    size_t cold_a_words;    /* Arena A cold stub cursor, growing downward from ARENA_A_END_WORDS */
    size_t cold_b_words;    /* Arena B cold stub cursor, growing downward from ARENA_B_END_WORDS */
    size_t cold_reserve;    /* worst-case cold words reserved for an in-progress batch under d->lock */
    size_t high_a_words;    /* high-water mark of Arena A hot code words */
    size_t high_b_words;    /* high-water mark of Arena B hot code words (0 or >= ARENA_B_START) */
    size_t low_cold_a_words; /* low-water mark of Arena A cold stubs (for reclaim on !keep) */
    size_t low_cold_b_words; /* low-water mark of Arena B cold stubs (for reclaim on !keep) */
    _Atomic size_t prefault_a_words; /* furthest Arena A word prefaulted via MADV_POPULATE_* */
    _Atomic size_t prefault_b_words; /* furthest Arena B word prefaulted (0 or >= ARENA_B_START) */
    size_t veneer_words;             /* words allocated in [VENEER_BASE_WORDS, VENEER_END_WORDS) */
    size_t high_veneer_words;        /* high-water mark of center-island veneer words */
    struct veneer_slot *veneer_map;  /* lazily allocated target -> center veneer dedup table */
    size_t table_count;
    size_t table_occupied; /* non-empty slots in the table: live blocks and tombstones */
    size_t table_dead;     /* the tombstones among them */
    size_t blocks_dead;    /* those already invalidated */
    size_t nparked;        /* those parked (revive) */
    size_t words_used;
    size_t blocks_prefault;     /* furthest byte of d->blocks prefaulted via MADV_POPULATE_WRITE */
    size_t words_prefault;      /* furthest byte of d->words prefaulted via MADV_POPULATE_WRITE */
    size_t table_used_prefault; /* furthest byte of d->table_used prefaulted */
    size_t cross_page_blocks; /* live blocks whose fast-loop words cross into the next guest page */
    size_t tagged_block_lo;   /* lowest d->blocks index with b->tag != 0 (valid when count > 0) */
    size_t tagged_block_hi;   /* exclusive upper d->blocks index with b->tag != 0 */
    size_t tagged_block_count; /* live/parked blocks with b->tag != 0 */
    _Atomic uint64_t inval_seq; /* odd while changing the grouping records used by templates */
    struct appine_dbt_thread *threads; /* attached threads */
    unsigned nthreads;                 /* their number (read atomically) */
    bool had_peers;    /* another publisher since the thread list was last empty; lock held */
    unsigned next_tag; /* next tag that can be allocated (appine_dbt_new_tag) */
    /* Statistics of the lock holder: translations and invalidations are charged to it; spare_stats
     * is this instance's own sink when no thread owns the lock */
    struct appine_dbt_stats *st;
    struct appine_dbt_stats spare_stats;
    _Atomic uint64_t nogroup[NOGROUP_MAX];
    _Atomic uint64_t nogroup_bloom[NOGROUP_BLOOM_WORDS]; /* monotonic page filter, cleared on reset */
    _Atomic unsigned nogroup_count; /* bounded so lock-free scans never run past the FIFO */
    unsigned nogroup_next;
    uint64_t strikes[STRIKES];
    unsigned strikes_next;
    /* The mappings the translations are in, recorded before returning to the pool
     * (appine_dbt_set_sources) */
    struct appine_dbt_source sources[APPINE_DBT_SOURCES];
    unsigned nsources;
    /* Ranges [start, end) the next check need not look at (appine_dbt_trust) */
    uint64_t trusted[APPINE_DBT_SOURCES][2];
    unsigned ntrusted;
    /* The previous user's file mappings [start, end): blocks in them that are not mapped yet are
     * parked during the check (recheck) */
    uint64_t parkable[APPINE_DBT_SOURCES][2];
    unsigned nparkable;
    /* Trace optimizer side tables (lazily allocated via dbt_zalloc) */
    struct trace_meta *traces;
    _Atomic unsigned trace_live;
    unsigned trace_high; /* high-water mark of used d->traces[] indices */
    struct trace_prof *prof;
    unsigned prof_evict;                        /* round-robin eviction selector within 4-way prof sets */
    uint64_t prof_used[TRACE_PROF_SLOTS / 64];  /* bitmap of touched d->prof[] slots */
    bool reject_dirty;                          /* any d->trace_reject slot touched since last clear */
    bool has_ro_folded;                         /* at least one live/parked block folded .rodata */
    bool has_ro_cross_file;                     /* a folded block read outside same-file .rodata */
    bool ro_pool_stale;                         /* pooled with ro_folded; must verify ro_sources */
    uint16_t prewarm_next_slot; /* unhinted prewarm slot allocator (0..TRACE_PREWARM_UNHINTED_SLOTS) */
    uint16_t prewarm_hint_slot; /* hinted prewarm slot allocator (0..TRACE_PREWARM_HINT_SLOTS) */
    uint64_t trace_reject[TRACE_REJECT_CAP];
    unsigned trace_reject_next;
    uint64_t no_prof_bloom[NO_PROF_BLOOM_WORDS]; /* fast-loop / trace PC filter; cleared on flush */
    /* Lazily allocated across pure capacity flushes for dbt_disk.c export (freed on pool return). */
    struct flushed_block *flushed_items;
    uint32_t *flushed_slots;
    uint32_t *flushed_page_head;  /* page_bucket(bf) -> 1-based head in flushed_items */
    uint32_t *flushed_page_next;  /* 1-based next link per flushed_items[i] (never unlinked) */
    uint64_t *flushed_page_bloom; /* 2-hash 32 KiB Bloom filter over flushed block start pages */
    const struct shared_ranges *flushed_shared; /* non-NULL iff all live flushed entries lie in it */
    uint64_t flushed_min_page;    /* min start page across flushed_items (UINT64_MAX when empty) */
    uint64_t flushed_max_page;    /* max end page across flushed_items */
    size_t flushed_count;
    size_t flushed_live;
    bool flushed_has_cross_page;  /* true iff any saved flushed entry crossed a 4 KiB boundary */
    uint64_t startup_gen;         /* d->generation captured at appine_dbt_new(); tags startup blocks */
    size_t startup_shared_words;  /* tag-0 host words tagged startup in startup_gen; lock held */
    unsigned bg_prewarm_active;   /* unlocked background prewarmers pinning d->cache; lock held */
    size_t bg_prewarm_words;      /* cumulative host words reserved by appine_dbt_prewarm_mapped() since flush */
    _Atomic bool bg_cancel;       /* set by appine_dbt_cancel_bg_prewarm() to abort bg prewarm */
    _Atomic bool startup_sealed;  /* set by appine_dbt_seal_startup() after startup quiesces */
};

/* Cap RECORD_FLAG_STARTUP tagging to the first 96 MiB of shared (tag-0) host words (80 MiB
 * prewarm budget + 16 MiB shared-library headroom, excluding private JIT code) so post-startup
 * browsing/interactive blocks in a 256 MiB non-flushing cache do not dilute the startup prefix. */
#define STARTUP_TAG_MAX_WORDS ((size_t)(96u << 20) / 4)
_Static_assert(STARTUP_TAG_MAX_WORDS < ARENA_A_END_WORDS, "startup tag cap must lie in Arena A");

_Static_assert(offsetof(struct appine_dbt, shared) == 64,
               "hot dispatcher fields must fit within cache line 0");
_Static_assert(offsetof(struct appine_dbt, table) / 64 != offsetof(struct appine_dbt, lock) / 64 &&
                   offsetof(struct appine_dbt, table) / 64 !=
                       offsetof(struct appine_dbt, used_words) / 64 &&
                   offsetof(struct appine_dbt, table) / 64 !=
                       offsetof(struct appine_dbt, table_count) / 64,
               "d->table must not share a 64-byte cache line with write-heavy fields");
_Static_assert(offsetof(struct appine_dbt, flush_flags) / 64 !=
                       offsetof(struct appine_dbt, lock) / 64 &&
                   offsetof(struct appine_dbt, flush_flags) / 64 !=
                       offsetof(struct appine_dbt, used_words) / 64 &&
                   offsetof(struct appine_dbt, flush_flags) / 64 !=
                       offsetof(struct appine_dbt, table_count) / 64,
               "d->flush_flags must not share a 64-byte cache line with write-heavy fields");

/* Flush coordination helpers over d->flush_flags (preserving Dekker SEQ_CST with t->cpu). */
static inline bool dbt_flush_pending(const struct appine_dbt *d)
{
    return atomic_load_explicit(&d->flush_flags, memory_order_seq_cst) != 0;
}

static inline bool dbt_flush_pending_relaxed(const struct appine_dbt *d)
{
    return atomic_load_explicit(&d->flush_flags, memory_order_relaxed) != 0;
}

static inline uint32_t dbt_flush_flags_relaxed(const struct appine_dbt *d)
{
    return atomic_load_explicit(&d->flush_flags, memory_order_relaxed);
}

static inline bool dbt_is_flushing_acquire(const struct appine_dbt *d)
{
    return (atomic_load_explicit(&d->flush_flags, memory_order_acquire) & DBT_FLUSHING) != 0;
}

static inline void dbt_request_flush(struct appine_dbt *d)
{
    atomic_fetch_or_explicit(&d->flush_flags, DBT_FLUSH_WANTED, memory_order_seq_cst);
}

static inline void dbt_clear_flush_wanted(struct appine_dbt *d)
{
    atomic_fetch_and_explicit(&d->flush_flags, ~DBT_FLUSH_WANTED, memory_order_seq_cst);
}

static inline void dbt_set_flushing(struct appine_dbt *d)
{
    atomic_fetch_or_explicit(&d->flush_flags, DBT_FLUSHING, memory_order_seq_cst);
}

static inline void dbt_clear_flushing(struct appine_dbt *d)
{
    atomic_fetch_and_explicit(&d->flush_flags, ~DBT_FLUSHING, memory_order_seq_cst);
}

/* Registered mappings: [r[i][0], r[i][1]), sorted by start and non-overlapping */
struct shared_ranges {
    struct shared_ranges *older;
    unsigned n;
    uint64_t r[][2];
};

/* Registered memop entry PCs, sorted by pc */
struct memop_table {
    struct memop_table *older;
    unsigned n;
    struct appine_dbt_memop ops[];
};

#define IMMUTABLE_MAX_SOURCES APPINE_DBT_RO_SOURCES
#define IMMUTABLE_VALID_WORDS ((IMMUTABLE_MAX_SOURCES + 63) / 64)

/* Verified read-only, never-written private file mappings whose exact DiskSource identity
 * matches a trusted mapped `.dbt` image. `valid[]` bits are cleared atomically on overlapping
 * `dbt_invalidate_locked` calls without allocating inside appine_guard_run(). */
struct immutable_sources {
    struct immutable_sources *older;
    unsigned n;
    _Atomic uint64_t valid[IMMUTABLE_VALID_WORDS];
    _Atomic uint64_t used[IMMUTABLE_VALID_WORDS];
    struct appine_dbt_source s[];
};

static inline bool dbt_source_same_file_base(const struct appine_dbt_source *a,
                                             const struct appine_dbt_source *b)
{
    return a && b && a->id[0] == b->id[0] && a->id[1] == b->id[1] && a->id[3] == b->id[3] &&
           a->id[4] == b->id[4] && (a->start - a->id[2]) == (b->start - b->id[2]);
}

/* File-base identity hash for `.rodata` folding templates and exports, independent of sub-range
 * VMA `start`/`len`/`offset` splits (e.g. V8 `mremap(MREMAP_DONTUNMAP)` or dynamic-linker carving). */
static inline uint64_t dbt_source_id_hash(const struct appine_dbt_source *s)
{
    uint64_t h = UINT64_C(14695981039346656037);
    const uint64_t base = s->start - s->id[2];
    const uint64_t fields[5] = {
        base, s->id[0], s->id[1], s->id[3], s->id[4],
    };
    for (unsigned i = 0; i < 5; i++) {
        h ^= fields[i];
        h *= UINT64_C(1099511628211);
    }
    return h ? h : 1;
}

/* Disk header flags encoding immutable .rodata dependencies for RECORD_FLAG_RO_FOLDED blocks:
 *   bit 31:     HEADER_FLAG_RO_SELF — at least one folded load read inside h.source itself (R E).
 *   bits 30:23: ro_gap_pages = ((text.start - ro.start) - text.id[2]) >> 12 (0..255 pages).
 *   bits 22:0:  ro_req_pages = pages required from offset-0 R segment at ro.start (0 = none). */
#define HEADER_FLAG_RO_SELF (UINT32_C(1) << 31)
#define HEADER_FLAG_RO_GAP_SHIFT 23u
#define HEADER_FLAG_RO_GAP_MASK 0xffu
#define HEADER_FLAG_RO_PAGES_MASK ((UINT32_C(1) << 23) - 1u)

static inline bool dbt_ro_flags_valid(uint32_t flags, const struct appine_dbt_source *text)
{
    if (!flags)
        return true;
    uint32_t pages = flags & HEADER_FLAG_RO_PAGES_MASK;
    uint32_t gap = (flags >> HEADER_FLAG_RO_GAP_SHIFT) & HEADER_FLAG_RO_GAP_MASK;
    if (!pages)
        return gap == 0 && (flags & HEADER_FLAG_RO_SELF) != 0;
    if (!text)
        return false;
    uint64_t gap_bytes = (uint64_t)gap << APPINE_PAGE_SHIFT;
    if (gap_bytes > UINT64_MAX - text->id[2])
        return false;
    uint64_t dist = text->id[2] + gap_bytes;
    uint64_t req_bytes = (uint64_t)pages << APPINE_PAGE_SHIFT;
    if (dist > text->start)
        return false;
    uint64_t ro_start = text->start - dist;
    if (text->id[2])
        return req_bytes <= dist;
    return req_bytes <= (UINT64_C(1) << 48) - ro_start;
}

static inline bool dbt_ro_flags_merge(uint32_t *dst, uint32_t src)
{
    if (!src)
        return true;
    if (!*dst) {
        *dst = src;
        return true;
    }
    uint32_t dp = *dst & HEADER_FLAG_RO_PAGES_MASK;
    uint32_t sp = src & HEADER_FLAG_RO_PAGES_MASK;
    uint32_t dg = (*dst >> HEADER_FLAG_RO_GAP_SHIFT) & HEADER_FLAG_RO_GAP_MASK;
    uint32_t sg = (src >> HEADER_FLAG_RO_GAP_SHIFT) & HEADER_FLAG_RO_GAP_MASK;
    if (dp && sp && dg != sg)
        return false;
    uint32_t pages = dp > sp ? dp : sp;
    uint32_t gap = dp ? dg : sg;
    *dst = ((*dst | src) & HEADER_FLAG_RO_SELF) | (gap << HEADER_FLAG_RO_GAP_SHIFT) | pages;
    return true;
}

/* Content-hashed relocated read-only (GNU_RELRO) dependency for RECORD_FLAG_RELRO_FOLDED blocks.
 * When len == 0, start and hash must also be 0 (no RELRO dependency). */
struct relro_dep {
    uint64_t start;
    uint64_t len;
    uint64_t hash;
};

static inline bool dbt_relro_dep_valid(const struct relro_dep *rd)
{
    if (!rd)
        return false;
    if (!rd->len)
        return rd->start == 0 && rd->hash == 0;
    return (rd->start & PAGE_MASK) == 0 && (rd->len & PAGE_MASK) == 0 &&
           rd->len <= (UINT64_C(1) << 32) && rd->start <= (UINT64_C(1) << 48) - rd->len;
}

static inline bool dbt_relro_dep_eq(const struct relro_dep *a, const struct relro_dep *b)
{
    return a->start == b->start && a->len == b->len && a->hash == b->hash;
}

static inline bool dbt_relro_dep_merge(struct relro_dep *dst, const struct relro_dep *src)
{
    if (!src->len)
        return true;
    if (!dst->len) {
        *dst = *src;
        return true;
    }
    return dbt_relro_dep_eq(dst, src);
}

/* Return the untainted entry in `imm` covering [addr, addr + bytes), or NULL. */
static inline const struct appine_dbt_source *immutable_source_find_range_mode(
    const struct immutable_sources *imm, uint64_t addr, uint64_t bytes, bool locked,
    unsigned *out_idx)
{
    if (!imm || !imm->n || !bytes || bytes > UINT64_MAX - addr)
        return NULL;
    uint64_t end = addr + bytes;
    unsigned lo = 0, hi = imm->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        uint64_t start = imm->s[mid].start;
        if (addr < start)
            hi = mid;
        else if (addr >= start + imm->s[mid].len)
            lo = mid + 1;
        else {
            if (end > start + imm->s[mid].len)
                return NULL;
            uint64_t bits = atomic_load_explicit(
                &imm->valid[mid >> 6], locked ? memory_order_relaxed : memory_order_acquire);
            if (((bits >> (mid & 63)) & 1u) == 0)
                return NULL;
            if (out_idx)
                *out_idx = mid;
            return &imm->s[mid];
        }
    }
    return NULL;
}

static inline const struct appine_dbt_source *immutable_source_find(
    const struct immutable_sources *imm, uint64_t pc)
{
    return immutable_source_find_range_mode(imm, pc, 1, false, NULL);
}

static inline bool immutable_source_covers_same_file(const struct appine_dbt_source *outer,
                                                     uint64_t start, uint64_t len,
                                                     const uint64_t id[5])
{
    if (!len || len > UINT64_MAX - start || start < outer->start ||
        start + len > outer->start + outer->len)
        return false;
    if (outer->id[0] != id[0] || outer->id[1] != id[1] || outer->id[3] != id[3] ||
        outer->id[4] != id[4])
        return false;
    return (start - outer->start) == (id[2] - outer->id[2]) && id[2] >= outer->id[2];
}

/* Verify that untainted entries in `imm` contiguously cover [start, start + len) from the same
 * file version at the same load base (tolerating split adjacent VMAs from e.g. V8 mremap). */
static inline bool immutable_source_covers_span_mode(const struct immutable_sources *imm,
                                                     uint64_t start, uint64_t len,
                                                     const uint64_t id[5], bool locked,
                                                     uint64_t out_used[IMMUTABLE_VALID_WORDS])
{
    if (!imm || !imm->n || !len || len > UINT64_MAX - start)
        return false;
    uint64_t end = start + len;
    unsigned lo = 0, hi = imm->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (start < imm->s[mid].start)
            hi = mid;
        else if (start >= imm->s[mid].start + imm->s[mid].len)
            lo = mid + 1;
        else {
            lo = mid;
            break;
        }
    }
    if (lo >= imm->n || start < imm->s[lo].start || start >= imm->s[lo].start + imm->s[lo].len)
        return false;
    uint64_t cur = start;
    uint64_t base = start - id[2];
    for (unsigned idx = lo; idx < imm->n && cur < end; idx++) {
        const struct appine_dbt_source *e = &imm->s[idx];
        if (idx > lo && e->start != cur)
            return false;
        uint64_t bits = atomic_load_explicit(
            &imm->valid[idx >> 6], locked ? memory_order_relaxed : memory_order_acquire);
        if (((bits >> (idx & 63)) & 1u) == 0)
            return false;
        if (e->id[0] != id[0] || e->id[1] != id[1] || e->id[3] != id[3] || e->id[4] != id[4] ||
            (e->start - e->id[2]) != base)
            return false;
        if (out_used)
            out_used[idx >> 6] |= UINT64_C(1) << (idx & 63);
        cur = e->start + e->len;
    }
    return cur >= end;
}

/* Verify that `ro_imm` satisfies all .rodata dependencies encoded in `(text, ro_flags)`. When
 * `out_used` is non-NULL, sets the bit(s) of the matched `ro_imm` entries. */
static inline bool ro_immutable_satisfies_mode(const struct immutable_sources *ro_imm,
                                               const struct appine_dbt_source *text,
                                               uint32_t ro_flags, bool locked,
                                               uint64_t out_used[IMMUTABLE_VALID_WORDS])
{
    if (!ro_flags)
        return true;
    if (!ro_imm || !ro_imm->n || !text || !dbt_ro_flags_valid(ro_flags, text))
        return false;
    if (ro_flags & HEADER_FLAG_RO_SELF) {
        if (!immutable_source_covers_span_mode(ro_imm, text->start, text->len, text->id, locked,
                                               out_used))
            return false;
    }
    uint32_t pages = ro_flags & HEADER_FLAG_RO_PAGES_MASK;
    if (pages) {
        uint32_t gap = (ro_flags >> HEADER_FLAG_RO_GAP_SHIFT) & HEADER_FLAG_RO_GAP_MASK;
        uint64_t ro_start = text->start - text->id[2] - ((uint64_t)gap << APPINE_PAGE_SHIFT);
        uint64_t req_bytes = (uint64_t)pages << APPINE_PAGE_SHIFT;
        uint64_t want_id[5] = {text->id[0], text->id[1], 0, text->id[3], text->id[4]};
        if (!immutable_source_covers_span_mode(ro_imm, ro_start, req_bytes, want_id, locked,
                                               out_used))
            return false;
    }
    return true;
}

/* Verify that `ro_imm` satisfies a content-hashed GNU_RELRO dependency for `text`. When
 * `out_used` is non-NULL, sets the bit of the matched `ro_imm` entry. */
static inline bool relro_immutable_satisfies_mode(const struct immutable_sources *ro_imm,
                                                  const struct appine_dbt_source *text,
                                                  const struct relro_dep *rd, bool locked,
                                                  uint64_t out_used[IMMUTABLE_VALID_WORDS])
{
    if (!rd || !rd->len)
        return true;
    if (!ro_imm || !ro_imm->n || !text || !dbt_relro_dep_valid(rd))
        return false;
    unsigned idx = 0;
    const struct appine_dbt_source *e =
        immutable_source_find_range_mode(ro_imm, rd->start, rd->len, locked, &idx);
    if (!e || e->start != rd->start || e->len != rd->len)
        return false;
    if (e->id[0] != text->id[0] || e->id[1] != text->id[1] ||
        e->id[2] != APPINE_DBT_RO_RELRO_FLAG || e->id[3] != rd->hash || e->id[4] != rd->len)
        return false;
    if (out_used)
        out_used[idx >> 6] |= UINT64_C(1) << (idx & 63);
    return true;
}

/* Whether `ro_imm` currently contains any untainted GNU_RELRO entry for `text`'s `(dev, ino)`
 * (regardless of hash). Used by `appine_dbt_prewarm_mapped` to distinguish pre-`mprotect` dynamic
 * linking (no RELRO registered yet -> defer to avoid splitting non-RELRO and RELRO batches) from
 * an actual hash mismatch (RELRO already registered with a different hash -> prewarm non-RELRO). */
static inline bool ro_immutable_has_relro_for_file_locked(const struct immutable_sources *ro_imm,
                                                          const struct appine_dbt_source *text)
{
    if (!ro_imm || !ro_imm->n || !text)
        return false;
    for (unsigned i = 0; i < ro_imm->n; i++) {
        if (!(atomic_load_explicit(&ro_imm->valid[i >> 6], memory_order_relaxed) &
              (UINT64_C(1) << (i & 63))))
            continue;
        const struct appine_dbt_source *e = &ro_imm->s[i];
        if (e->id[0] == text->id[0] && e->id[1] == text->id[1] &&
            e->id[2] == APPINE_DBT_RO_RELRO_FLAG)
            return true;
    }
    return false;
}

static inline void dbt_note_tagged_insert(struct appine_dbt *d, size_t idx)
{
    if (d->tagged_block_count == 0) {
        d->tagged_block_lo = idx;
        d->tagged_block_hi = idx + 1;
    } else {
        if (idx < d->tagged_block_lo)
            d->tagged_block_lo = idx;
        if (idx + 1 > d->tagged_block_hi)
            d->tagged_block_hi = idx + 1;
    }
    d->tagged_block_count++;
}

static inline void dbt_note_tagged_remove(struct appine_dbt *d)
{
    if (d->tagged_block_count > 0 && --d->tagged_block_count == 0) {
        d->tagged_block_lo = 0;
        d->tagged_block_hi = 0;
    }
}

static inline void ro_immutable_mark_used_locked(struct immutable_sources *ro_imm,
                                                 const uint64_t mask[IMMUTABLE_VALID_WORDS])
{
    if (!ro_imm)
        return;
    for (unsigned w = 0; w < IMMUTABLE_VALID_WORDS; w++) {
        if (mask[w])
            atomic_fetch_or_explicit(&ro_imm->used[w], mask[w], memory_order_relaxed);
    }
}

/* Whether `[pc, pc + bytes)` lies inside untainted entries in `imm` sharing the same file
 * version and load base as `s` (matching sub-range, super-range, and adjacent split VMAs).
 * Callers holding `d->lock` may pass `locked = true` to avoid `LDAR`. */
static inline bool immutable_source_matches_pc_mode(const struct immutable_sources *imm,
                                                    const struct appine_dbt_source *s, uint64_t pc,
                                                    uint64_t bytes, bool locked)
{
    const struct appine_dbt_source *e =
        immutable_source_find_range_mode(imm, pc, bytes, locked, NULL);
    if (LIKELY(e != NULL))
        return dbt_source_same_file_base(e, s);
    uint64_t id[5] = {s->id[0], s->id[1], pc - (s->start - s->id[2]), s->id[3], s->id[4]};
    return immutable_source_covers_span_mode(imm, pc, bytes, id, locked, NULL);
}

/* Whether `pc` falls inside any untainted entry in `imm` (lock-free pre-filter). */
static inline bool immutable_source_contains(const struct immutable_sources *imm, uint64_t pc)
{
    if (!imm || !imm->n)
        return false;
    unsigned lo = 0, hi = imm->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        uint64_t start = imm->s[mid].start;
        if (pc < start)
            hi = mid;
        else if (pc >= start + imm->s[mid].len)
            lo = mid + 1;
        else {
            uint64_t bits = atomic_load_explicit(&imm->valid[mid >> 6], memory_order_acquire);
            return ((bits >> (mid & 63)) & 1u) != 0;
        }
    }
    return false;
}

/* Whether an AArch64 guest instruction is a direct conditional branch (B.cond, CBZ/CBNZ, TBZ/TBNZ). */
static inline bool is_cond_branch_insn(uint32_t insn)
{
    return (insn & 0xff000010u) == 0x54000000u || (insn & 0x7e000000u) == 0x34000000u ||
           (insn & 0x7e000000u) == 0x36000000u;
}

static inline bool dbt_block_has_cond_branch(const uint32_t *words, unsigned nguest)
{
    for (unsigned i = 0; i < nguest; i++) {
        if (is_cond_branch_insn(words[i]))
            return true;
    }
    return false;
}

/* Registered memop kind for pc in a loaded memop_table, or APPINE_MEMOP_NONE. */
static inline uint32_t find_memop_in(const struct memop_table *m, uint64_t pc)
{
    if (!m || !m->n || pc < m->ops[0].pc || pc > m->ops[m->n - 1].pc)
        return APPINE_MEMOP_NONE;
    unsigned lo = 0, hi = m->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (pc < m->ops[mid].pc)
            hi = mid;
        else if (pc > m->ops[mid].pc)
            lo = mid + 1;
        else
            return m->ops[mid].kind;
    }
    return APPINE_MEMOP_NONE;
}

/* Registered memop kind for pc, or APPINE_MEMOP_NONE (without the lock) */
static inline uint32_t find_memop(const struct appine_dbt *d, uint64_t pc)
{
    return find_memop_in(__atomic_load_n(&d->memops, __ATOMIC_ACQUIRE), pc);
}

/* Whether [start, end) lies wholly inside sorted, merged `s` */
static inline bool shared_ranges_contains(const struct shared_ranges *s, uint64_t start,
                                          uint64_t end)
{
    if (!s || end <= start)
        return false;
    unsigned lo = 0, hi = s->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (start < s->r[mid][0])
            hi = mid;
        else if (start >= s->r[mid][1])
            lo = mid + 1;
        else
            return end <= s->r[mid][1];
    }
    return false;
}

/* Whether any range in sorted, merged `s` overlaps 4 KiB pages [first_page, last_page]. */
static inline bool shared_ranges_overlaps_pages(const struct shared_ranges *s, uint64_t first_page,
                                                uint64_t last_page)
{
    if (!s || !s->n || first_page > last_page)
        return false;
    unsigned lo = 0, hi = s->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        uint64_t r_end = s->r[mid][1];
        if (r_end <= s->r[mid][0] || ((r_end - 1) >> APPINE_PAGE_SHIFT) < first_page)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < s->n && s->r[lo][1] > s->r[lo][0] &&
           (s->r[lo][0] >> APPINE_PAGE_SHIFT) <= last_page;
}

/* Whether [start, start + bytes) lies wholly inside a registered shared mapping (without lock) */
static inline bool in_shared_range(const struct appine_dbt *d, uint64_t start, size_t bytes)
{
    const struct shared_ranges *s = __atomic_load_n(&d->shared, __ATOMIC_ACQUIRE);
    uint64_t end = start + bytes;
    return bytes != 0 && end > start && shared_ranges_contains(s, start, end);
}

/* Whether pc is in a registered mapping (without the lock) */
static inline bool in_shared(const struct appine_dbt *d, uint64_t pc)
{
    return in_shared_range(d, pc, 1);
}


#define PRETRANS_MAX 2
/* Mini-batch template materialization along unconditional direct-branch chains and same-page
 * conditional fallthroughs (total blocks incl. main). Leave 2 MiB code-cache headroom so batching
 * never tips a nearly full cache into a flush. */
#define TEMPLATE_BATCH_MAX 8
#define TEMPLATE_BATCH_MAX_HOST_WORDS 4096
#define TEMPLATE_BATCH_HEADROOM_WORDS ((size_t)(2u << 20) / 4)
/* Live cold-translation batching shares TEMPLATE_BATCH_MAX / TEMPLATE_BATCH_MAX_HOST_WORDS along
 * immutable unconditional direct-branch chains (including pure folded diamonds), keeping 16 MiB
 * code-cache headroom so batch peers never tip a large binary into a mid-startup 128 MiB flush. */
#define LIVE_BATCH_HEADROOM_WORDS ((size_t)(16u << 20) / 4)
_Static_assert(TEMPLATE_BATCH_MAX >= 1 + PRETRANS_MAX,
               "prep slots must fit both pretranslate_cond_targets and template batches");
_Static_assert(TEMPLATE_BATCH_MAX_HOST_WORDS == MAX_BLOCK_WORDS,
               "live batch peer 1 translates directly into t->batch_scratch");
_Static_assert(PRETRANS_MAX >= 1,
               "live batch peers >= 2 translate into t->scratch slice 1");

#define PENDING_RELINK_CAP 29

struct pending_relink {
    uint32_t *branch;
    const uint32_t *target;
    bool shared;
};

/* The part a thread uses to run in an address space: translation workspace, shadow return stack and
 * statistics */
struct appine_dbt_thread {
    struct appine_dbt *d;
    unsigned tag; /* the group tag of the thread's address space, 0 if not in a group (TAG_SHIFT) */
    bool private_only; /* skip shared tag-0 blocks and ro_immutable (e.g. pending GNU_RELRO) */
    struct appine_dbt_thread *next; /* d->threads list, read and written holding d->lock */
    struct appine_cpu *cpu; /* cpu running in dbt_run or NULL (atomic): a full flush kicks it */
    bool sole_tag;          /* sole attachment for this nonzero tag (atomic, written under d->lock) */
    bool parked;            /* stopped in park for a full flush (accessed holding d->lock) */
    uint64_t generation;    /* the d->generation that jc_cookie and rs correspond to */
    uintptr_t jc_cookie;    /* unique to this attachment and its current generation */
    uint64_t (*rs)[2]; /* shadow return stack */
    bool rs_prof_dirty; /* trace counter tail of rs may contain non-zero counts */
    struct appine_dbt_stats stats;
    /* Workspace for translating without the lock (prepare): the translation in progress, the
     * generated code and the result */
    struct xlate *xlate;
    uint32_t *scratch;
    uint32_t *batch_scratch; /* packed host buffer for template-batched peers (1..TEMPLATE_BATCH_MAX-1) */
    struct appine_cpu *probe;
    uint64_t *defined; /* results of tier0_defined, per instruction word (DEFINED_CACHE entries) */
    uint64_t *leaf_reject; /* direct-mapped non-leaf BL reject cache (LEAF_REJECT_SLOTS entries) */
    const struct appine_dbt *leaf_reject_d;
    uint64_t leaf_reject_seq;
    uint64_t leaf_reject_dbt_gen;
    uint16_t leaf_reject_gen;
    struct prep *prep;
    /* Owned by this thread, including across syscalls. A full flush discards pending entries. */
    uint64_t pending_retire_gen;
    unsigned npending_relinks;
    struct pending_relink pending_relinks[PENDING_RELINK_CAP];
    struct trace_buf *trace_buf; /* lazily allocated on first hot trace recording */
};

/* ---- Emitter ---- */

enum fixup_kind { FIX_IMM19, FIX_IMM14, FIX_IMM26 };

struct stub {
    unsigned reason; /* R_* or STUB_REFILL; for R_LOOKUP, pc names the raw target register */
    uint64_t pc;
    uint32_t *addr;
    /* Refill stubs: where execution continues after a successful refill (the access after the TLB
     * check), the byte count and direction of the access, the exit reason on failure, and the host
     * register holding the guest address (T0 unless elided to a non-stolen base register) */
    uint32_t *resume;
    unsigned bytes;
    bool write;
    unsigned fail;
    uint8_t base_reg;
    /* The number of branches jumping to this stub and the position of one of them (filled in when
     * emitting stubs) */
    unsigned sites;
    const uint32_t *branch;
};

struct fixup {
    uint32_t *site;
    enum fixup_kind kind;
    unsigned stub;
};

/*
 * One direct-branch exit of a block (a link stub): the stub's offset in words from the block
 * start, the offset in words from the block start of the only conditional branch that jumps to it
 * (NO_BRANCH if none), and the target pc. If the target is already translated when the block is
 * built, it is linked right away (link_block), saving the exit to the dispatcher the first time
 * execution gets here and a separate instruction-cache sync (the dsb after ic ivau waits for the
 * invalidation broadcast to complete, about 0.1 microseconds each time)
 */
struct link {
    uint32_t stub; /* LINK_FWD, LINK_NO_PROF, LINK_FP_LIVE */
    uint32_t branch;
    uint64_t pc;
};
#define LINK_FWD (UINT32_C(1) << 31)
#define LINK_NO_PROF (UINT32_C(1) << 30)
#define LINK_FP_LIVE (UINT32_C(1) << 29)
#define LINK_PROF_SKIP (LINK_FWD | LINK_NO_PROF)
#define LINK_FLAGS (LINK_FWD | LINK_NO_PROF | LINK_FP_LIVE)
#define NO_BRANCH UINT32_MAX

/* A b to a routine: its offset must be recomputed for the new position when a translation
 * template is copied */
enum {
    TO_EXIT,
    TO_REFILL_READ,
    TO_REFILL_WRITE,
    TO_LOOKUP,
    TO_EXIT_FULL,
    TO_MEMOP_MEMSET,
    TO_MEMOP_MEMMOVE,
    TO_MEMOP_MEMCMP,
    TO_MEMOP_MEMCHR,
    TO_LOAD_FP,
    TO_RET_MISS,
    TO_MEMOP_STRLEN,
    TO_MEMOP_STRCMP,
    TO_MEMOP_STRNCMP,
    TO_EXIT_COLD,
    TO_COUNT,
};
_Static_assert(TO_COUNT <= 16, "TO_* routine relocation tags must fit in 4 bits");

/* The most bytes and the most accesses one group of accesses sharing a check may cover, and the
 * most groups at once (plan_group). GROUP_SPAN <= 4096 fits in the 12-bit refill byte count. */
#define GROUP_SPAN 2048
#define GROUP_MAX 256
#define GROUP_SLOTS 8
#define GROUP_OFF_LIMIT (1 << 23) /* ±8 MiB signed offset limit for emit_add_const */
_Static_assert(TRACE_HOIST_MAX <= GROUP_SLOTS, "hoisted groups fit in dbt_groups");
_Static_assert(GROUP_SPAN <= (1u << REFILL_REASON_SHIFT), "GROUP_SPAN must fit in refill stub info");
_Static_assert(sizeof(((struct appine_cpu *)0)->dbt_groups) == GROUP_SLOTS * 8, "one slot per group");
#define MAX_RELOCS (MAX_STUBS * 2 + 4)
#define MAX_LINKS (MAX_STUBS + 4)
#define MAX_FWD_BRANCHES 256
#define MAX_FWD_JOINS 128
#define FWD_JOIN_WORDS ((MAX_FWD_JOINS + 63) / 64)
#define MAX_RO_LITS 16
#define RO_LIT_MAX_WORDS 4

struct alias_join_state {
    uint64_t seen[FWD_JOIN_WORDS];
    uint64_t clob[FWD_JOIN_WORDS];
    uint32_t mask[MAX_FWD_JOINS];
    int64_t off[MAX_FWD_JOINS][32];
};

struct ro_lit {
    uint32_t *site;
    uint32_t words[4];
    uint8_t nwords; /* 1 (4 B), 2 (8 B), or 4 (16 B) */
};

struct fwd_fixup {
    uint32_t *site;
    uint64_t target_pc;
    uint16_t target_idx;
    uint8_t kind;
    bool resolved;
};

/* Same-file immutable leaf BL inlining caps (single-block translation only). */
#define LEAF_INLINE_MAX_CALLER 128
#define LEAF_INLINE_MAX_CALLEE 224
_Static_assert(LEAF_INLINE_MAX_CALLER + LEAF_INLINE_MAX_CALLEE <= MAX_BLOCK_INSNS,
               "inlined leaf fits in MAX_BLOCK_INSNS");
#define LEAF_REJECT_BITS 10u
#define LEAF_REJECT_SLOTS (1u << LEAF_REJECT_BITS)

/* Direct Arena intra-block base-register caching:
 * - arena_ok_mask: bit r (0..30 = X0..X30, 31 = SP) set iff guest reg r is proven in
 *   [0, APPINE_DIRECT_ARENA_SIZE) at this point in the block.
 * - t2_base_reg:
 *     ARENA_T2_NONE  (-1): T2 does not hold a cached Direct Arena host base
 *     0..30              : T2 == H_BASE + V_orig for Xr (0 <= V_orig < 32 GiB), and
 *                          current Xr == (V_orig + t2_base_off) mod 2^64, |t2_base_off| <= 16 KiB
 *     ARENA_T2_SP    (31): same for guest SP
 *     ARENA_T2_CONST (32): T2 == H_BASE + t2_const_gva (compile-time M_LITERAL < 32 GiB)
 */
#define ARENA_T2_NONE (-1)
#define ARENA_T2_SP 31
#define ARENA_T2_CONST 32
#define ARENA_T2_DRIFT_MAX 16384
#define ARENA_INLINE_IMM_MAX 32768
_Static_assert(ARENA_INLINE_IMM_MAX + 64 < APPINE_DIRECT_ARENA_GUARD,
               "Direct Arena inline offset + max access size must stay inside guard bands");
_Static_assert(ARENA_T2_DRIFT_MAX < ARENA_INLINE_IMM_MAX,
               "Direct Arena T2 drift cap must stay inside inline offset limit");

struct xlate {
    struct appine_dbt *d;
    uint32_t *buf;
    /* Write address minus buf: 0 when translating into the thread's scratch area, rw_delta when
     * writing the code cache directly */
    intptr_t wdelta;
    struct appine_dbt_stats *st; /* whom the translation statistics are charged to */
    struct appine_cpu *probe;    /* used to ask Tier 0 whether it recognizes an instruction */
    uint64_t *defined;           /* its answers, cached per instruction word */
    size_t n;
    struct stub stubs[MAX_STUBS];
    unsigned nstubs;
    struct fixup fixups[MAX_FIXUPS];
    unsigned nfixups;
    uint32_t relocs[MAX_RELOCS]; /* index << 4 | TO_* */
    unsigned nrelocs;
    struct link links[MAX_LINKS]; /* inline and deferred direct-branch link stubs */
    unsigned nlinks;
    /* The block being translated: start pc, guest instruction source (in mapped guest page),
     * lazily snapshotted words in prep->words (first `copied` words valid), index of the current
     * instruction, and the most instructions the block may have in the first page */
    uint64_t pc;
    const uint32_t *src;
    const struct appine_mmu *mmu; /* for lazy next-page fetch in cross-page blocks */
    const uint32_t *src1;         /* second guest page (pc & ~PAGE_MASK) + 4096, or NULL */
    uint32_t *words;
    unsigned copied, idx, limit0, limit, last_mem_idx, last_const_gen;
    bool tried_src1;
    bool src1_writable;
    /* Optional trace instruction stream (NULL for ordinary single-block translation) */
    const struct trace_step *trace;
    unsigned trace_len;
    const struct trace_hoist *hoist;
    /* This block goes into the translation table by pc (TAG_SHIFT), and its link stubs carry
     * LINK_SHARED */
    bool shared;
    /* Block starts with [dbt_fp_loaded check (2w), pending kick check (2w)], so non-landing-pad
     * exits are guaranteed to have dbt_fp_loaded == 1. */
    bool fp_entry;
    /* SP's alignment was already checked in this block, and SP has since changed only by
     * multiples of 16 */
    bool sp_aligned;
    /* Direct Arena intra-block base-register cache (see ARENA_T2_* above). */
    uint32_t arena_ok_mask;
    int8_t t2_base_reg;
    int32_t t2_base_off;
    uint64_t t2_const_gva;
    /* Direct Arena faulting-instruction records for this block (copied to prep -> d->arena_faults). */
    struct xlate_fault faults[MAX_BLOCK_FAULTS];
    unsigned nfaults;
    struct appine_arena_fast_fixup fast_fixups[MAX_BLOCK_FAST_FIXUPS];
    unsigned nfast_fixups;
    /* General registers in this block whose values are known at translation time (set by
     * ADR/ADRP, plus immediates added to them); bit r stands for Xr, and the values are in kval
     * (konst_update) */
    uint32_t konst;
    uint64_t kval[31];
    /* Block-local affine relations: when bit r of affine_valid is set (0..30 = X0..X30, 31 = SP),
     * register r equals root register affine_base[r] + affine_off[r] (depth-1 tree; affine_update).
     * Used by plan_group so derived pointers created before a leader still share its TLB check. */
    uint32_t affine_valid;
    uint8_t affine_base[32];
    int64_t affine_off[32];
    /* Groups of accesses sharing a check (plan_group): the members not translated yet. A group's
     * host base is cached in {T2, T1, T0} (grp_reg[]) or spilled to the cpu's dbt_groups[slot] */
    struct group {
        unsigned n, next;
        unsigned idx[GROUP_MAX];
        int32_t off[GROUP_MAX]; /* relative to host(base + anchor) */
        int32_t lo;             /* range the whole group covers, relative to base before leader */
        int32_t anchor;         /* host base stored in T2 / dbt_groups[slot] is host(base + anchor) */
        unsigned bytes;
        bool write;
        bool spill; /* some member may need to reload: leader stores host base in dbt_groups[slot] */
        bool known; /* same-page constant-address group: base is guest VA `kval` */
        uint64_t kval;
    } groups[GROUP_SLOTS];
    uint8_t active_groups;                /* bit i set => groups[i] still has untranslated members */
    uint64_t grouped_bits[BLOCK_BIT_WORDS]; /* bit j set => guest instruction j belongs to an active group */
    int8_t grp_reg[3];                    /* group slot cached in {T2, T1, T0}, or -1 if none */
    uint16_t grp_tick;
    uint16_t grp_used[3]; /* last-used tick per grp_reg[] entry for LRU victim selection */
    int8_t tmp_guest[2];  /* stolen guest GPR mirrored in T0/T1 (write-through), or -1 if invalid */
    /* In-block forward branch folding (single-block translation only) */
    bool has_fwd;
    uint16_t fwd_count;
    uint16_t fwd_pending;
    uint64_t join_seen[FWD_JOIN_WORDS];
    uint64_t join_sp_aligned[FWD_JOIN_WORDS];
    uint32_t join_arena_ok[MAX_FWD_JOINS];
    int8_t join_t2_reg[MAX_FWD_JOINS];
    int32_t join_t2_off[MAX_FWD_JOINS];
    uint64_t join_t2_const[MAX_FWD_JOINS];
    int8_t join_grp_reg[MAX_FWD_JOINS][3];
    uint32_t join_konst[MAX_FWD_JOINS];
    uint64_t join_kval[MAX_FWD_JOINS][31];
    uint32_t join_affine[MAX_FWD_JOINS];
    uint8_t join_affine_base[MAX_FWD_JOINS][32];
    int64_t join_affine_off[MAX_FWD_JOINS][32];
    uint64_t is_join[BLOCK_BIT_WORDS];
    uint64_t is_dead_term[BLOCK_BIT_WORDS]; /* non-fallthrough terminators (RET/B/BR) continued past into join */
    struct fwd_fixup fwd_fixups[MAX_FWD_BRANCHES];
    uint16_t fwd_target[MAX_BLOCK_INSNS];
    uint16_t dom_end[MAX_BLOCK_INSNS];
    int8_t join_slot[MAX_BLOCK_INSNS];
    struct alias_join_state alias_jst; /* scratch for dbt_plan_group() to avoid large stack frames */
    /* Immutable .rodata and GNU_RELRO constant folding state (single-block translation only) */
    const struct immutable_sources *ro_immutable;
    const struct appine_dbt_source *text_source;
    struct ro_lit ro_lits[MAX_RO_LITS];
    unsigned nro_lits;
    unsigned ro_lit_words;
    bool ro_folded;
    bool ro_same_file;
    bool ro_taint_abort; /* concurrent ro_immutable/mmu change invalidated an elided ADRP */
    uint32_t adrp_elided; /* guest X registers whose ADRP was elided pending a folded consumer */
    uint32_t ro_flags;
    struct relro_dep relro_dep;
    uint64_t ro_used_mask[IMMUTABLE_VALID_WORDS];
    /* Same-file immutable leaf BL inlining state (single-block translation only):
     * caller words sit at 0..inline_start-1 (with BL at inline_start-1); callee words sit in
     * inline_words[0..inline_len-1] at indices inline_start..inline_start+inline_len-1. */
    unsigned inline_start;
    unsigned inline_len;
    uint64_t inline_pc;
    uint64_t inline_ret_pc;
    bool inline_writes_x30;
    uint32_t inline_words[LEAF_INLINE_MAX_CALLEE];
};
_Static_assert(GROUP_SLOTS <= 8, "active_groups bitmask");
_Static_assert(MAX_BLOCK_INSNS <= BLOCK_BIT_WORDS * 64, "grouped_bits bitmask");
_Static_assert(MAX_FWD_JOINS <= 128 && MAX_FWD_JOINS <= FWD_JOIN_WORDS * 64,
               "join_slot fits in int8_t and join bitmasks cover MAX_FWD_JOINS");

static inline bool block_bit_test(const uint64_t *bits, unsigned i)
{
    return ((bits[i >> 6] >> (i & 63)) & 1) != 0;
}

static inline void block_bit_set(uint64_t *bits, unsigned i)
{
    bits[i >> 6] |= UINT64_C(1) << (i & 63);
}

static inline void block_bit_clear(uint64_t *bits, unsigned i)
{
    bits[i >> 6] &= ~(UINT64_C(1) << (i & 63));
}

static inline void block_bits_clear(uint64_t *bits, unsigned len)
{
    unsigned words = (len + 63) / 64;
    if (words)
        memset(bits, 0, words * sizeof(bits[0]));
}

static inline bool block_bits_any_in_range(const uint64_t *bits, unsigned lo, unsigned hi)
{
    if (lo >= hi)
        return false;
    unsigned w0 = lo >> 6, w1 = (hi - 1) >> 6;
    uint64_t m0 = ~UINT64_C(0) << (lo & 63);
    uint64_t m1 = ~UINT64_C(0) >> (63 - ((hi - 1) & 63));
    if (w0 == w1)
        return (bits[w0] & m0 & m1) != 0;
    if (bits[w0] & m0)
        return true;
    for (unsigned w = w0 + 1; w < w1; w++) {
        if (bits[w])
            return true;
    }
    return (bits[w1] & m1) != 0;
}

static inline void dbt_fwd_reset(struct xlate *x)
{
    x->has_fwd = false;
    x->fwd_count = 0;
    x->fwd_pending = 0;
    memset(x->join_seen, 0, sizeof(x->join_seen));
    memset(x->join_sp_aligned, 0, sizeof(x->join_sp_aligned));
}

/* Record a faulting native memory instruction at `x->n` for Direct Arena SIGSEGV recovery. */
static inline void dbt_record_arena_fault(struct xlate *x, uint64_t guest_pc, bool is_write,
                                          uint16_t borrow_mask)
{
    if (!x->d->direct_arena_base)
        return;
    if (x->nfaults >= MAX_BLOCK_FAULTS)
        appine_guard_fail();
    x->faults[x->nfaults++] = (struct xlate_fault){
        .word_off = (uint16_t)x->n,
        .borrow_mask = borrow_mask,
        .flags = (uint8_t)(is_write ? ARENA_FAULT_WRITE : 0u),
        .guest_pc = guest_pc,
    };
}

/* Deduplicate and append a fast-loop register-unshifting fixup descriptor for this block. */
static inline int dbt_add_arena_fast_fixup(struct xlate *x,
                                           const struct appine_arena_fast_fixup *fx)
{
    for (unsigned i = 0; i < x->nfast_fixups; i++) {
        if (memcmp(&x->fast_fixups[i], fx, sizeof(*fx)) == 0)
            return (int)i;
    }
    if (x->nfast_fixups >= MAX_BLOCK_FAST_FIXUPS)
        return -1;
    unsigned idx = x->nfast_fixups++;
    x->fast_fixups[idx] = *fx;
    return (int)idx;
}

/* Record a faulting native memory instruction inside a Direct Arena fast_loop body. */
static inline void dbt_record_arena_fault_fast(struct xlate *x, uint64_t guest_pc, bool is_write,
                                               uint16_t local_fixup_idx)
{
    if (!x->d->direct_arena_base)
        return;
    if (x->nfaults >= MAX_BLOCK_FAULTS)
        appine_guard_fail();
    x->faults[x->nfaults++] = (struct xlate_fault){
        .word_off = (uint16_t)x->n,
        .borrow_mask = local_fixup_idx,
        .flags = (uint8_t)((is_write ? ARENA_FAULT_WRITE : 0u) | ARENA_FAULT_FAST_LOOP),
        .guest_pc = guest_pc,
    };
}

/* Copy sparse block-local konst and affine state between translator state and a forward-join slot. */
static inline void dbt_ka_copy(uint32_t *dst_k, uint64_t dst_kv[31], uint32_t *dst_a,
                               uint8_t dst_ab[32], int64_t dst_ao[32], uint32_t src_k,
                               const uint64_t src_kv[31], uint32_t src_a, const uint8_t src_ab[32],
                               const int64_t src_ao[32])
{
    *dst_k = src_k;
    for (uint32_t km = src_k; km; km &= km - 1) {
        unsigned r = (unsigned)__builtin_ctz(km);
        dst_kv[r] = src_kv[r];
    }
    *dst_a = src_a;
    for (uint32_t am = src_a; am; am &= am - 1) {
        unsigned r = (unsigned)__builtin_ctz(am);
        dst_ab[r] = src_ab[r];
        dst_ao[r] = src_ao[r];
    }
}

/* Exact meet of sparse block-local konst and affine state in place against an incoming edge. */
static inline void dbt_ka_meet(uint32_t *dst_k, const uint64_t dst_kv[31], uint32_t *dst_a,
                               const uint8_t dst_ab[32], const int64_t dst_ao[32], uint32_t src_k,
                               const uint64_t src_kv[31], uint32_t src_a, const uint8_t src_ab[32],
                               const int64_t src_ao[32])
{
    uint32_t km = *dst_k & src_k;
    for (uint32_t bits = km; bits; bits &= bits - 1) {
        unsigned r = (unsigned)__builtin_ctz(bits);
        if (dst_kv[r] != src_kv[r])
            km &= ~(1u << r);
    }
    *dst_k = km;
    uint32_t am = *dst_a & src_a;
    for (uint32_t bits = am; bits; bits &= bits - 1) {
        unsigned r = (unsigned)__builtin_ctz(bits);
        if (dst_ab[r] != src_ab[r] || dst_ao[r] != src_ao[r])
            am &= ~(1u << r);
    }
    *dst_a = am;
}

static inline void dbt_ro_reset(struct xlate *x, const struct immutable_sources *ro_imm,
                                const struct appine_dbt_source *text_source)
{
    x->ro_immutable = ro_imm;
    x->text_source = text_source;
    x->nro_lits = 0;
    x->ro_lit_words = 0;
    x->ro_folded = false;
    x->ro_same_file = text_source != NULL;
    x->ro_taint_abort = false;
    x->adrp_elided = 0;
    x->ro_flags = 0;
    x->relro_dep = (struct relro_dep){0};
    memset(x->ro_used_mask, 0, sizeof(x->ro_used_mask));
}

/* Cached executable page or 2 MiB superpage span from appine_mmu_lookup_super(). */
struct exec_span_view {
    uint64_t base;       /* guest start of cached span (4 KiB or 2 MiB aligned); 1 = invalid */
    uint64_t end;        /* guest exclusive end of cached span */
    const uint8_t *host; /* host base corresponding to `base`, or NULL if unmapped/non-exec */
    bool writable;       /* true if cached executable span also grants APPINE_PROT_WRITE */
};

#define EXEC_SPAN_VIEW_INIT                                                                        \
    ((struct exec_span_view){.base = 1, .end = 0, .host = NULL, .writable = false})

static inline const uint8_t *dbt_exec_span_at(const struct appine_mmu *mmu, uint64_t pc,
                                              struct exec_span_view *view, size_t *avail)
{
    if (UNLIKELY(pc < view->base || pc >= view->end)) {
        bool is_super = false;
        uintptr_t pte = appine_mmu_lookup_super(mmu, pc, &is_super);
        if (is_super) {
            view->base = pc & ~(uint64_t)MMU_SUPER_MASK;
            view->end = view->base + MMU_SUPER_SIZE;
        } else {
            view->base = pc & ~(uint64_t)PAGE_MASK;
            view->end = view->base + APPINE_PAGE_SIZE;
        }
        view->host =
            (pte & APPINE_PROT_EXEC) ? (const uint8_t *)(pte & ~(uintptr_t)PAGE_MASK) : NULL;
        view->writable = view->host != NULL && (pte & APPINE_PROT_WRITE) != 0;
    }
    if (!view->host) {
        if (avail)
            *avail = 0;
        return NULL;
    }
    if (avail)
        *avail = (size_t)(view->end - pc);
    return view->host + (pc - view->base);
}

/* Lazily extend translation into the next 4 KiB guest page when it is mapped executable, in the
 * same shared/private code-group domain, and not a registered libc memop entry point. */
static inline bool dbt_extend_page1(struct xlate *x)
{
    if (x->tried_src1)
        return x->src1 != NULL;
    x->tried_src1 = true;
    uint64_t next_page = (x->pc & ~PAGE_MASK) + APPINE_PAGE_SIZE;
    if (next_page <= x->pc || next_page >= (UINT64_C(1) << APPINE_VA_BITS))
        return false;
    struct shared_ranges *sh = __atomic_load_n(&x->d->shared, __ATOMIC_ACQUIRE);
    if (sh && in_shared(x->d, next_page) != x->shared)
        return false;
    if (x->shared && find_memop(x->d, next_page) != APPINE_MEMOP_NONE)
        return false;
    struct exec_span_view v1 = EXEC_SPAN_VIEW_INIT;
    x->src1 = (const uint32_t *)dbt_exec_span_at(x->mmu, next_page, &v1, NULL);
    if (!x->src1)
        return false;
    x->src1_writable = v1.writable;
    x->limit = MAX_BLOCK_INSNS;
    return true;
}

/* Return guest instruction `idx` of the block, lazily extending the snapshot in x->words in
 * 64-word chunks (across at most one 4 KiB page boundary when x->src1 is active). */
static inline uint32_t fetch_guest(struct xlate *x, unsigned idx)
{
    while (UNLIKELY(idx >= x->copied)) {
        bool in_p0 = x->copied < x->limit0;
        unsigned cap = in_p0 ? x->limit0 : x->limit;
        unsigned want = x->copied + 64;
        if (want > cap)
            want = cap;
        const uint32_t *from = in_p0 ? x->src + x->copied : x->src1 + (x->copied - x->limit0);
        memcpy(x->words + x->copied, from, (want - x->copied) * 4);
        x->copied = want;
    }
    return x->words[idx];
}

static inline uint32_t xlate_insn(struct xlate *x, unsigned idx)
{
    if (x->trace)
        return x->trace[idx].insn;
    if (x->inline_len && idx >= x->inline_start)
        return x->inline_words[idx - x->inline_start];
    return fetch_guest(x, idx);
}

static inline uint64_t xlate_pc(const struct xlate *x, unsigned idx)
{
    if (x->trace)
        return x->trace[idx].pc;
    if (x->inline_len && idx >= x->inline_start)
        return x->inline_pc + 4ull * (idx - x->inline_start);
    return x->pc + 4ull * idx;
}

/* Fast single-mask A64 top-level encoding predicates (op0 bits[28:25]). */
static inline bool dbt_insn_is_branch_or_sys(uint32_t insn)
{
    return (insn & 0x1c000000u) == 0x14000000u; /* op0 bits[28:26] == 101 */
}

static inline bool dbt_insn_is_load_store(uint32_t insn)
{
    return (insn & 0x0a000000u) == 0x08000000u; /* top in {4, 6, c, e} */
}

static inline bool dbt_insn_is_simd_fp(uint32_t insn)
{
    return (insn & 0x0c000000u) == 0x0c000000u; /* top in {6, 7, e, f} */
}

static inline bool dbt_insn_is_fpsr_sys(uint32_t insn)
{
    return (insn & 0xffdfffe0u) == (0xd5100000u | ((uint32_t)SYSREG_FPSR << 5)); /* MRS/MSR FPSR */
}

/* Whether insn may touch host V0–V31, FPCR or FPSR when executed inline by Tier 1 */
static inline bool dbt_insn_uses_fp(uint32_t insn)
{
    return dbt_insn_is_simd_fp(insn) || dbt_insn_is_fpsr_sys(insn);
}

/* Write address of code (the writable alias of the W^X double mapping) */
static inline uint32_t *rw(const struct appine_dbt *d, const uint32_t *p)
{
    return (uint32_t *)((uintptr_t)p + (uintptr_t)d->rw_delta);
}

/*
 * The host's RSS counts pages per mapping: a code-cache page touched through both the write and
 * the execute view counts twice, so the code cache is counted double in RssShmem, in the RSS the
 * LMK looks at and in the usage the memory limit measures. So the pages written in the writable
 * view are recorded, and the kernel layer's timer thread drops their page-table entries once a
 * second (appine_dbt_unmap_written): MADV_DONTNEED on shared memory only removes the mapping and
 * keeps the content, and the next write faults once more. Dropping is by time, not by amount: JIT
 * workloads patch links and invalidate blocks in thousands of different pages per second, and
 * when dropping by amount (once every 256 KB accumulated) those pages faulted again and again and
 * Maven was 3% slower. Threads patching links without the lock also write, so the bitmap and the
 * count are atomic; recording one page too many or too few only affects when dropping happens.
 */
struct written {
    int32_t pages; /* number of pages set in bits (atomic; signed to tolerate transient reorder) */
    bool dropping; /* a thread is dropping them (atomic) */
    /* Host pages written in the writable view and not dropped yet */
    uint64_t bits[CODE_CACHE_BYTES / 4096 / 64];
};

/* Pieces of code collected to be synced together (sync_code_ranges) */
struct syncs {
    /* A new block (possibly split across Arena A/B), its cold stubs (A/B), incoming stub,
     * conditional branch, optional trampoline (possibly split), and one pending relink batch. */
    void *start[PENDING_RELINK_CAP + 10], *end[PENDING_RELINK_CAP + 10];
    unsigned n;
};

static inline bool dbt_in_b_range(const uint32_t *site, const uint32_t *target)
{
    intptr_t off = (intptr_t)target - (intptr_t)site;
    return off >= B_IMM26_MIN_BYTES && off <= B_IMM26_MAX_BYTES;
}

static inline size_t dbt_cache_arena_end(const struct appine_dbt *d, size_t cursor)
{
    return cursor < ARENA_A_END_WORDS ? __atomic_load_n(&d->cold_a_words, __ATOMIC_RELAXED)
                                      : __atomic_load_n(&d->cold_b_words, __ATOMIC_RELAXED);
}

/* Return the contiguous arena start word for an allocation of `hot_n` hot words plus `cold_n`
 * worst-case cold stub words from `cursor`, jumping over the center island
 * [ARENA_A_END_WORDS, ARENA_B_START_WORDS) when Arena A cannot fit `hot_n + cold_n`. */
static inline size_t dbt_cache_next_cursor_need(const struct appine_dbt *d, size_t cursor,
                                                size_t hot_n, size_t cold_n)
{
    size_t need = hot_n + cold_n;
    if (cursor < ARENA_A_END_WORDS) {
        size_t cold_a = __atomic_load_n(&d->cold_a_words, __ATOMIC_RELAXED);
        if (cursor > cold_a || need > cold_a - cursor)
            return ARENA_B_START_WORDS;
    }
    return cursor;
}

static inline size_t dbt_cache_next_cursor(const struct appine_dbt *d, size_t cursor, size_t n)
{
    return dbt_cache_next_cursor_need(d, cursor, n, 0);
}

static inline bool dbt_cache_fits_need(const struct appine_dbt *d, size_t cursor, size_t hot_n,
                                       size_t cold_n)
{
    size_t start = dbt_cache_next_cursor_need(d, cursor, hot_n, cold_n);
    size_t lim = dbt_cache_arena_end(d, start);
    size_t need = hot_n + cold_n;
    return start <= lim && need <= lim - start;
}

static inline bool dbt_cache_fits(const struct appine_dbt *d, size_t cursor, size_t n)
{
    return dbt_cache_fits_need(d, cursor, n, 0);
}

static inline size_t dbt_cache_used_a(const struct appine_dbt *d)
{
    size_t cur = __atomic_load_n(&d->used_words, __ATOMIC_RELAXED);
    return cur <= ARENA_A_END_WORDS ? cur : d->arena_a_used;
}

static inline size_t dbt_cache_used_b(const struct appine_dbt *d)
{
    size_t cur = __atomic_load_n(&d->used_words, __ATOMIC_RELAXED);
    return cur >= ARENA_B_START_WORDS ? cur : ARENA_B_START_WORDS;
}

static inline size_t dbt_cache_used_words(const struct appine_dbt *d)
{
    size_t cur = __atomic_load_n(&d->used_words, __ATOMIC_RELAXED);
    size_t cold_a = __atomic_load_n(&d->cold_a_words, __ATOMIC_RELAXED);
    size_t cold_b = __atomic_load_n(&d->cold_b_words, __ATOMIC_RELAXED);
    size_t hot = cur <= ARENA_A_END_WORDS ? cur : d->arena_a_used + (cur - ARENA_B_START_WORDS);
    return hot + (ARENA_A_END_WORDS - cold_a) + (ARENA_B_END_WORDS - cold_b);
}

static inline void dbt_cache_note_end_locked(struct appine_dbt *d, size_t end_w)
{
    if (end_w <= ARENA_A_END_WORDS) {
        if (end_w > d->high_a_words)
            d->high_a_words = end_w;
    } else if (end_w > d->high_b_words) {
        d->high_b_words = end_w;
    }
}

static inline void dbt_cold_note_start_locked(struct appine_dbt *d, size_t start_w)
{
    if (start_w < ARENA_A_END_WORDS) {
        if (start_w < d->low_cold_a_words)
            d->low_cold_a_words = start_w;
    } else if (start_w >= ARENA_B_START_WORDS && start_w < ARENA_B_END_WORDS) {
        if (start_w < d->low_cold_b_words)
            d->low_cold_b_words = start_w;
    }
}

static inline size_t dbt_cache_avail_words(const struct appine_dbt *d)
{
    size_t cur = __atomic_load_n(&d->used_words, __ATOMIC_RELAXED);
    size_t cold_a = __atomic_load_n(&d->cold_a_words, __ATOMIC_RELAXED);
    size_t cold_b = __atomic_load_n(&d->cold_b_words, __ATOMIC_RELAXED);
    size_t b_avail = cold_b > ARENA_B_START_WORDS ? cold_b - ARENA_B_START_WORDS : 0;
    if (cur <= ARENA_A_END_WORDS)
        return (cur < cold_a ? cold_a - cur : 0) + b_avail;
    return cur < cold_b ? cold_b - cur : 0;
}

/* Advance `d->used_words` by `hot_n` words (jumping cleanly from Arena A to Arena B if Arena A
 * cannot fit `hot_n + cold_n`) and return the allocated slice's starting word index. Caller holds
 * `d->lock` and has verified `dbt_cache_fits_need(d, d->used_words, hot_n, cold_n)`. */
static inline size_t dbt_cache_alloc_words_need(struct appine_dbt *d, size_t hot_n, size_t cold_n)
{
    size_t cur = d->used_words;
    size_t start = dbt_cache_next_cursor_need(d, cur, hot_n, cold_n);
    if (start != cur)
        d->arena_a_used = cur;
    __atomic_store_n(&d->used_words, start + hot_n, __ATOMIC_RELAXED);
    return start;
}

static inline size_t dbt_cache_alloc_words(struct appine_dbt *d, size_t n)
{
    return dbt_cache_alloc_words_need(d, n, 0);
}

static inline bool dbt_cold_fits_arena_locked(const struct appine_dbt *d, const uint32_t *code,
                                              size_t cold_n)
{
    bool in_a = code < d->cache + ARENA_A_END_WORDS;
    size_t hot = in_a ? dbt_cache_used_a(d) : dbt_cache_used_b(d);
    size_t cold = in_a ? d->cold_a_words : d->cold_b_words;
    return cold >= hot && cold_n <= cold - hot;
}

static inline uint32_t *dbt_cold_alloc_for_locked(struct appine_dbt *d, const uint32_t *code,
                                                  size_t n)
{
    bool in_a = code < d->cache + ARENA_A_END_WORDS;
    size_t hot = in_a ? dbt_cache_used_a(d) : dbt_cache_used_b(d);
    size_t *cold_slot = in_a ? &d->cold_a_words : &d->cold_b_words;
    if (*cold_slot < hot || n > *cold_slot - hot)
        return NULL;
    size_t start = *cold_slot - n;
    __atomic_store_n(cold_slot, start, __ATOMIC_RELEASE);
    dbt_cold_note_start_locked(d, start);
    return d->cache + start;
}

static inline void dbt_emit_cold_stub_at(const struct appine_dbt *d, uint32_t *cold, bool fp_entry,
                                         const uint32_t *site, uint32_t stub, uint32_t branch_off,
                                         uint64_t target_pc, unsigned tag)
{
    uint32_t site_off = stub & ~LINK_FLAGS;
    unsigned reason = (stub & LINK_FWD) ? R_CHAIN_FWD : R_CHAIN;
    unsigned delta = 0;
    if (!fp_entry && site_off == ENTRY_CHECK_WORDS)
        delta = LINK_AT_ENTRY;
    else if (branch_off != NO_BRANCH)
        delta = site_off - branch_off;
    else if ((stub & LINK_NO_PROF) && !(stub & LINK_FWD))
        delta = LINK_NO_PROF_DELTA;
    uint64_t meta = (uint64_t)(reason | (delta << REASON_BITS) | (tag == 0 ? LINK_SHARED : 0));
    uint64_t stub_pc = target_pc | ((stub & LINK_FP_LIVE) ? UINT64_C(1) : 0);
    uint64_t packed = (meta << PACKED_PC_BITS) | stub_pc;
    int32_t rel = (int32_t)((intptr_t)site - (intptr_t)cold);
    uint32_t *w = rw(d, cold);
    w[0] = enc_adr_self(d->r->t1);
    w[1] = enc_b((intptr_t)d->exit_cold - (intptr_t)(cold + 1));
    w[2] = (uint32_t)rel;
    w[3] = (uint32_t)packed;
    w[4] = (uint32_t)(packed >> 32);
}

/* Finalize one R_CHAIN link site under d->lock: if unresolved, allocate and emit its 5-word cold
 * stub in the block's arena and patch `site` to branch there; always release one slot of
 * `d->cold_reserve`. */
static inline void dbt_link_finish_cold_locked(struct appine_dbt *d, const uint32_t *code,
                                               bool fp_entry, uint32_t *site, uint32_t stub,
                                               uint32_t branch_off, uint64_t target_pc,
                                               unsigned tag, bool linked)
{
    if (!linked) {
        uint32_t *cold = dbt_cold_alloc_for_locked(d, code, COLD_STUB_WORDS);
        if (UNLIKELY(!cold))
            appine_guard_fail(); /* caller guaranteed worst-case cold_n room before staging */
        dbt_emit_cold_stub_at(d, cold, fp_entry, site, stub, branch_off, target_pc, tag);
        *rw(d, site) = enc_b((intptr_t)cold - (intptr_t)site);
    }
    if (d->cold_reserve >= COLD_STUB_WORDS)
        d->cold_reserve -= COLD_STUB_WORDS;
}

static inline bool dbt_in_cold_stub_zone(const struct appine_dbt *d, const uint32_t *target)
{
    if (!target || target < d->cache || target >= d->cache + ARENA_B_END_WORDS)
        return false;
    size_t off = (size_t)(target - d->cache);
    size_t cold_a = __atomic_load_n(&d->cold_a_words, __ATOMIC_ACQUIRE);
    size_t cold_b = __atomic_load_n(&d->cold_b_words, __ATOMIC_ACQUIRE);
    return (off >= cold_a && off < ARENA_A_END_WORDS) ||
           (off >= cold_b && off < ARENA_B_END_WORDS);
}

static inline bool dbt_cache_contains_code(const struct appine_dbt *d, const uint32_t *ptr)
{
    if (!ptr || ptr < d->cache || ptr >= d->cache + ARENA_B_END_WORDS)
        return false;
    size_t off = (size_t)(ptr - d->cache);
    return off < dbt_cache_used_a(d) || (off >= ARENA_B_START_WORDS && off < d->used_words);
}

static inline void dbt_sync_add(struct syncs *s, const uint32_t *start, const uint32_t *end)
{
    if (UNLIKELY(s->n >= sizeof(s->start) / sizeof(s->start[0])))
        appine_guard_fail();
    s->start[s->n] = (void *)start;
    s->end[s->n] = (void *)end;
    s->n++;
}

/* Record code written between word indices [start_w, end_w), automatically skipping the center
 * island [ARENA_A_END_WORDS, ARENA_B_START_WORDS) if allocations spilled from Arena A to Arena B. */
static inline void dbt_sync_cache_span(const struct appine_dbt *d, struct syncs *s, size_t start_w,
                                       size_t end_w)
{
    if (end_w <= start_w)
        return;
    if (start_w < ARENA_A_END_WORDS && end_w > ARENA_B_START_WORDS) {
        if (d->arena_a_used > start_w)
            dbt_sync_add(s, d->cache + start_w, d->cache + d->arena_a_used);
        dbt_sync_add(s, d->cache + ARENA_B_START_WORDS, d->cache + end_w);
    } else {
        dbt_sync_add(s, d->cache + start_w, d->cache + end_w);
    }
}

static inline void dbt_sync_cold_span(const struct appine_dbt *d, struct syncs *s,
                                      size_t cold_a_before, size_t cold_b_before)
{
    if (d->cold_a_words < cold_a_before)
        dbt_sync_add(s, d->cache + d->cold_a_words, d->cache + cold_a_before);
    if (d->cold_b_words < cold_b_before)
        dbt_sync_add(s, d->cache + d->cold_b_words, d->cache + cold_b_before);
}

static inline void dbt_patch_stub(const struct appine_dbt *d, uint32_t *site, uint32_t b,
                                  bool at_entry)
{
    if (at_entry) {
        /* Read via RX alias to avoid fault-around on the writable alias. Only replace an unlinked
         * branch targeting the cold stub zone so a concurrent retirement `b -8` or peer link is
         * never overwritten. */
        uint32_t cur = __atomic_load_n(site, __ATOMIC_RELAXED);
        if ((cur >> 26) != 5)
            return;
        int32_t imm26 = (int32_t)(cur << 6) >> 6;
        if (!dbt_in_cold_stub_zone(d, site + imm26))
            return;
        __atomic_compare_exchange_n(rw(d, site), &cur, b, false,
                                    __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    } else {
        __atomic_store_n(rw(d, site), b, __ATOMIC_RELAXED);
    }
}

static inline void dbt_lock(struct appine_dbt *d, struct appine_dbt_stats *st)
{
    unsigned spin = 0;
    while (pthread_mutex_trylock(&d->lock) != 0) {
        if (++spin == 200) {
            pthread_mutex_lock(&d->lock);
            break;
        }
        __asm__ volatile("yield");
    }
    appine_guard_hold(&d->lock, false);
    d->st = st;
}

static inline void dbt_unlock(struct appine_dbt *d)
{
    appine_guard_drop();
    pthread_mutex_unlock(&d->lock);
}

static inline void emit(struct xlate *x, uint32_t insn)
{
    if (x->n < MAX_BLOCK_WORDS)
        *(uint32_t *)((uintptr_t)&x->buf[x->n] + (uintptr_t)x->wdelta) = insn;
    x->n++;
}

static inline uint32_t *here(struct xlate *x)
{
    return &x->buf[x->n];
}

static inline uint32_t *routine(const struct appine_dbt *d, unsigned to)
{
    return d->routines[to];
}

/* A b to a routine: TO_EXIT is the exit entry used by stubs (exit_stub, see emit_link_stub) */
static inline void emit_to_routine(struct xlate *x, unsigned to)
{
    if (x->nrelocs < MAX_RELOCS)
        x->relocs[x->nrelocs] = (uint32_t)x->n << 4 | to;
    x->nrelocs++; /* overflow is checked by prepare() */
    emit(x, enc_b((intptr_t)routine(x->d, to) - (intptr_t)here(x)));
}

/* Direct Arena intra-block base-register cache helpers. Every T2 clobber routes through
 * dbt_grp_reset / dbt_grp_kill_reg / dbt_tmp_kill, which all call dbt_arena_t2_kill. */
static inline void dbt_arena_t2_kill(struct xlate *x)
{
    x->t2_base_reg = ARENA_T2_NONE;
    x->t2_base_off = 0;
    x->t2_const_gva = 0;
}

static inline void dbt_arena_t2_set_reg(struct xlate *x, unsigned r)
{
    x->t2_base_reg = (int8_t)r;
    x->t2_base_off = 0;
    x->t2_const_gva = 0;
}

static inline void dbt_arena_t2_set_const(struct xlate *x, uint64_t gva)
{
    x->t2_base_reg = ARENA_T2_CONST;
    x->t2_base_off = 0;
    x->t2_const_gva = gva;
}

static inline bool dbt_arena_t2_equal(int8_t reg_a, int32_t off_a, uint64_t const_a, int8_t reg_b,
                                      int32_t off_b, uint64_t const_b)
{
    if (reg_a != reg_b)
        return false;
    if (reg_a == ARENA_T2_NONE)
        return true;
    return reg_a == ARENA_T2_CONST ? const_a == const_b : off_a == off_b;
}

static inline void dbt_arena_reset(struct xlate *x)
{
    x->arena_ok_mask = 0;
    dbt_arena_t2_kill(x);
}

static inline void dbt_arena_kill_reg(struct xlate *x, unsigned r)
{
    if (r < 32) {
        x->arena_ok_mask &= ~(UINT32_C(1) << r);
        if (x->t2_base_reg == (int8_t)r)
            dbt_arena_t2_kill(x);
    }
}

/* Update cache after `reg = reg + delta` (64-bit add/sub imm or pre/post writeback). Clears
 * arena_ok_mask[r] (since reg could wrap below 0 or cross 32 GiB), while preserving T2 via
 * t2_base_off as long as cumulative drift stays inside ±ARENA_T2_DRIFT_MAX. */
static inline void dbt_arena_add_inplace(struct xlate *x, unsigned r, int64_t delta)
{
    if (r >= 32 || delta == 0)
        return;
    x->arena_ok_mask &= ~(UINT32_C(1) << r);
    if (x->t2_base_reg == (int8_t)r) {
        int64_t next_off = (int64_t)x->t2_base_off + delta;
        if (next_off >= -ARENA_T2_DRIFT_MAX && next_off <= ARENA_T2_DRIFT_MAX)
            x->t2_base_off = (int32_t)next_off;
        else
            dbt_arena_t2_kill(x);
    }
}

static inline void dbt_arena_copy_reg(struct xlate *x, unsigned rd, unsigned rn)
{
    if (rd >= 32 || rd == rn)
        return;
    if (x->t2_base_reg == (int8_t)rd)
        dbt_arena_t2_kill(x);
    if (rn < 32 && ((x->arena_ok_mask >> rn) & 1u))
        x->arena_ok_mask |= UINT32_C(1) << rd;
    else
        x->arena_ok_mask &= ~(UINT32_C(1) << rd);
}

/* Multi-register group-base cache across {T2, T1, T0} (indices 0, 1, 2). Entries for T0 and T1
 * are mutually exclusive with tmp_guest[0..1]. */
static inline unsigned dbt_grp_host_reg(const struct xlate *x, unsigned idx)
{
    return idx == 0 ? T2 : idx == 1 ? T1 : T0;
}

static inline void dbt_grp_reset(struct xlate *x)
{
    x->grp_reg[0] = -1;
    x->grp_reg[1] = -1;
    x->grp_reg[2] = -1;
    x->grp_used[0] = 0;
    x->grp_used[1] = 0;
    x->grp_used[2] = 0;
    x->grp_tick = 0;
    dbt_arena_t2_kill(x);
}

static inline void dbt_grp_kill_reg(struct xlate *x, unsigned host_reg)
{
    if (host_reg == T2) {
        x->grp_reg[0] = -1;
        dbt_arena_t2_kill(x);
    } else if (host_reg == T1) {
        x->grp_reg[1] = -1;
    } else if (host_reg == T0) {
        x->grp_reg[2] = -1;
    }
}

static inline void dbt_grp_kill_slot(struct xlate *x, int slot)
{
    for (unsigned k = 0; k < 3; k++) {
        if (x->grp_reg[k] == (int8_t)slot)
            x->grp_reg[k] = -1;
    }
}

static inline int dbt_grp_find(const struct xlate *x, int slot)
{
    for (unsigned k = 0; k < 3; k++) {
        if (x->grp_reg[k] == (int8_t)slot)
            return (int)k;
    }
    return -1;
}

static inline void dbt_grp_set(struct xlate *x, unsigned idx, int slot)
{
    dbt_grp_kill_slot(x, slot);
    x->grp_reg[idx] = (int8_t)slot;
    x->grp_used[idx] = ++x->grp_tick;
    if (idx == 0)
        dbt_arena_t2_kill(x);
    else if (idx == 1)
        x->tmp_guest[1] = -1;
    else if (idx == 2)
        x->tmp_guest[0] = -1;
}

/* Intra-block write-through cache of stolen guest GPR values currently held in host T0/T1.
 * Killing T0/T1 also invalidates any group base cached in those registers. */
static inline void dbt_tmp_reset(struct xlate *x)
{
    x->tmp_guest[0] = -1;
    x->tmp_guest[1] = -1;
    x->grp_reg[1] = -1;
    x->grp_reg[2] = -1;
}

static inline void dbt_tmp_kill(struct xlate *x, unsigned host_reg)
{
    if (host_reg == T0) {
        x->tmp_guest[0] = -1;
        x->grp_reg[2] = -1;
    } else if (host_reg == T1) {
        x->tmp_guest[1] = -1;
        x->grp_reg[1] = -1;
    } else if (host_reg == T2) {
        x->grp_reg[0] = -1;
        dbt_arena_t2_kill(x);
    }
}

static inline void dbt_tmp_kill_guest(struct xlate *x, unsigned guest)
{
    if (x->tmp_guest[0] == (int8_t)guest)
        x->tmp_guest[0] = -1;
    if (x->tmp_guest[1] == (int8_t)guest)
        x->tmp_guest[1] = -1;
}

static inline unsigned dbt_tmp_find(const struct xlate *x, unsigned guest)
{
    if (x->tmp_guest[0] == (int8_t)guest)
        return T0;
    if (x->tmp_guest[1] == (int8_t)guest)
        return T1;
    return 31;
}

/* Pick a T0/T1 slot for materializing or overwriting `guest` (reusing its existing slot, then a
 * slot unoccupied by both tmp_guest and grp_reg, then a tmp_guest-free slot before evicting T0). */
static inline unsigned dbt_tmp_pick_write(const struct xlate *x, unsigned guest)
{
    if (x->tmp_guest[0] == (int8_t)guest)
        return T0;
    if (x->tmp_guest[1] == (int8_t)guest)
        return T1;
    if (x->tmp_guest[0] < 0 && x->grp_reg[2] < 0)
        return T0;
    if (x->tmp_guest[1] < 0 && x->grp_reg[1] < 0)
        return T1;
    return x->tmp_guest[0] < 0 ? T0 : x->tmp_guest[1] < 0 ? T1 : T0;
}

/* Encode a 64-bit ARM64 logical bitmask immediate (N, immr, imms), or return false if not encodable. */
static inline bool dbt_encode_bitmask64(uint64_t v, unsigned *out_n, unsigned *out_immr,
                                        unsigned *out_imms)
{
    if (v == 0 || v == ~UINT64_C(0))
        return false;
    unsigned size = 64;
    for (unsigned s = 32; s >= 2; s >>= 1) {
        if (v != ((v >> s) | (v << (64 - s))))
            break;
        size = s;
    }
    uint64_t mask = size == 64 ? ~UINT64_C(0) : (UINT64_C(1) << size) - 1;
    uint64_t elem = v & mask;
    unsigned ones, rot;
    if ((elem & 1) && (elem & (UINT64_C(1) << (size - 1)))) {
        uint64_t inv = (~elem) & mask;
        unsigned tz = (unsigned)__builtin_ctzll(inv);
        uint64_t shifted = inv >> tz;
        if ((shifted & (shifted + 1)) != 0)
            return false;
        unsigned zeros = (unsigned)__builtin_popcountll(inv);
        ones = size - zeros;
        rot = (size - ((tz + zeros) & (size - 1))) & (size - 1);
    } else {
        unsigned tz = (unsigned)__builtin_ctzll(elem);
        uint64_t shifted = elem >> tz;
        if ((shifted & (shifted + 1)) != 0)
            return false;
        ones = (unsigned)__builtin_popcountll(elem);
        rot = (size - tz) & (size - 1);
    }
    if (size == 64) {
        *out_n = 1;
        *out_imms = ones - 1;
    } else {
        *out_n = 0;
        *out_imms = ((~(size * 2 - 1)) & 0x3fu) | (ones - 1);
    }
    *out_immr = rot;
    return true;
}

static inline void emit_mov_const(struct xlate *x, unsigned rd, uint64_t v)
{
    dbt_tmp_kill(x, rd);
    if (v == 0) {
        emit(x, enc_movz(rd, 0, 0));
        return;
    }
    for (unsigned hw = 0; hw < 4; hw++) {
        if ((v & ~(UINT64_C(0xffff) << (16 * hw))) == 0) {
            emit(x, enc_movz(rd, (uint32_t)(v >> (16 * hw)), hw));
            return;
        }
    }
    uint64_t inv = ~v;
    if (inv == 0) {
        emit(x, enc_movn(rd, 0, 0));
        return;
    }
    for (unsigned hw = 0; hw < 4; hw++) {
        if ((inv & ~(UINT64_C(0xffff) << (16 * hw))) == 0) {
            emit(x, enc_movn(rd, (uint32_t)(inv >> (16 * hw)), hw));
            return;
        }
    }
    unsigned n, immr, imms;
    if (rd < 31 && dbt_encode_bitmask64(v, &n, &immr, &imms)) {
        emit(x, enc_orr_imm_xzr(rd, n, immr, imms));
        return;
    }
    bool first = true;
    for (unsigned hw = 0; hw < 4; hw++) {
        uint32_t part = (uint32_t)(v >> (16 * hw)) & 0xffff;
        if (!part)
            continue;
        emit(x, first ? enc_movz(rd, part, hw) : enc_movk(rd, part, hw));
        first = false;
    }
}

/* rd = rn + imm, without changing the condition flags; requires |imm| < 2^24; rn cannot be 31 */
static inline void emit_add_const(struct xlate *x, unsigned rd, unsigned rn, int64_t imm)
{
    if (imm == 0) {
        if (rd != rn) {
            emit(x, enc_mov(rd, rn));
            dbt_tmp_kill(x, rd);
        }
        return;
    }
    dbt_tmp_kill(x, rd);
    bool sub = imm < 0;
    uint64_t a = sub ? (uint64_t)-imm : (uint64_t)imm;
    uint32_t hi = (uint32_t)(a >> 12), lo = (uint32_t)(a & 0xfff);
    unsigned src = rn;
    if (hi) {
        emit(x, sub ? enc_sub_imm(rd, src, hi, 1) : enc_add_imm(rd, src, hi, 1));
        src = rd;
    }
    if (lo)
        emit(x, sub ? enc_sub_imm(rd, src, lo, 0) : enc_add_imm(rd, src, lo, 0));
}

/* Whether guest Xr is a stolen register */
static inline bool stolen_in(const struct regs *regs, unsigned r)
{
    return r < 32 && ((regs->stolen_mask >> r) & 1u) != 0;
}
#define is_stolen(g) stolen_in(x->d->r, g)

static inline size_t guest_off(unsigned r)
{
    return r == REG_SP ? offsetof(struct appine_cpu, sp) : offsetof(struct appine_cpu, x) + 8 * r;
}

static inline void emit_load_guest(struct xlate *x, unsigned host, unsigned guest)
{
    emit(x, enc_ldr_x(host, CTX, guest_off(guest)));
    dbt_tmp_kill(x, host);
}

static inline void emit_store_guest(struct xlate *x, unsigned host, unsigned guest)
{
    emit(x, enc_str_x(host, CTX, guest_off(guest)));
    dbt_tmp_kill_guest(x, guest);
}

/* Load stolen guest GPR into `host`, eliding the memory load when already cached in T0/T1. */
static inline void emit_load_guest_cached(struct xlate *x, unsigned host, unsigned guest)
{
    if (host == T0) {
        if (x->tmp_guest[0] == (int8_t)guest)
            return;
        x->grp_reg[2] = -1;
        if (x->tmp_guest[1] == (int8_t)guest) {
            emit(x, enc_mov(T0, T1));
            x->tmp_guest[0] = (int8_t)guest;
            return;
        }
        emit(x, enc_ldr_x(T0, CTX, guest_off(guest)));
        x->tmp_guest[0] = (int8_t)guest;
        return;
    }
    if (host == T1) {
        if (x->tmp_guest[1] == (int8_t)guest)
            return;
        x->grp_reg[1] = -1;
        if (x->tmp_guest[0] == (int8_t)guest) {
            emit(x, enc_mov(T1, T0));
            x->tmp_guest[1] = (int8_t)guest;
            return;
        }
        emit(x, enc_ldr_x(T1, CTX, guest_off(guest)));
        x->tmp_guest[1] = (int8_t)guest;
        return;
    }
    emit(x, enc_ldr_x(host, CTX, guest_off(guest)));
    dbt_grp_kill_reg(x, host);
}

/* Write-through store of stolen guest GPR from `host`, updating the T0/T1 mirror. */
static inline void emit_store_guest_cached(struct xlate *x, unsigned host, unsigned guest)
{
    emit(x, enc_str_x(host, CTX, guest_off(guest)));
    dbt_tmp_kill_guest(x, guest);
    if (host == T0) {
        x->tmp_guest[0] = (int8_t)guest;
        x->grp_reg[2] = -1;
    } else if (host == T1) {
        x->tmp_guest[1] = (int8_t)guest;
        x->grp_reg[1] = -1;
    }
}

/* ---- Exit stubs ---- */

/*
 * Exit stubs hand the exit routine T0 = guest pc, T1 = patch site, T2 = exit reason
 * (emit_routines). The guest pc is a 48-bit address that would take three or four movs to build
 * as an immediate, so it is kept together with the exit reason in the two data words at the end
 * of the stub (the reason in the high 16 bits), and read by the routine's stub entry (exit_stub):
 *
 *     [b 4]   adr T1, 0   b exit_stub   .quad reason << 48 | pc
 *
 * The first instruction of a link stub is a `b` patched in place into a `b` straight to the target
 * block: other threads may be executing it, and changing a `b` into a `b` is a concurrent
 * modification the architecture allows (the CMODX rules of the ARM ARM). For 48-bit R_CHAIN /
 * R_CHAIN_FWD links, hot block code holds only the 1-word `b` patch site (`enc_b(0)` in templates);
 * unresolved links allocate their 5-word cold tail top-down inside the block's arena and branch to
 * `exit_cold`, which reconstructs `T1 = cold_stub + (int32_t)rel` (the patch site) before joining
 * `exit`. For inline stubs (`R_KICK`, `R_EXIT`, >48-bit `R_CHAIN`), `exit_stub`/`exit_full` hand
 * `T1 - 4` to the dispatcher. `branch` is the only conditional branch that jumps to this stub, and
 * when linking, if the target is within its offset range it is made to jump there directly (only
 * when there are no other threads, see dbt_run). When the computed branch target is beyond 48 bits
 * (the guest jumping there can only fault), the reason is passed separately with a movz to
 * exit_full. */
/* Blocks with FP/SIMD instructions (and no memop gate) place the 2-word dbt_fp_loaded check
 * at code[0..1] before the 2-word pending kick check at code[2..3]. code[1] is immutable across
 * retirement/parking and uniquely distinguishes cbz xT0 (0xb4, FP entry) from cbnz xT0 (0xb5). */
static inline bool dbt_insn_is_fp_entry_cbz(const struct regs *r, uint32_t insn)
{
    return (insn & 0xff00001fu) == (0xb4000000u | r->t0);
}

static inline bool dbt_code_has_fp_entry(const struct appine_dbt *d, const uint32_t *code)
{
    return dbt_insn_is_fp_entry_cbz(d->r, __atomic_load_n(code + 1, __ATOMIC_RELAXED));
}

/* Compute the entry target when linking to `code`: FP-live callers skip the redundant
 * dbt_fp_loaded check on FP callees (landing at code+2 on backward edges for the kick check, or
 * code+4 on forward edges to skip both). Non-FP callers and call return landing pads enter at
 * code+0 so dbt_fp_loaded is checked first. */
static inline uint32_t *dbt_link_entry_target_known(uint32_t *code, bool dst_fp, bool fwd,
                                                    bool fp_live)
{
    if (dst_fp) {
        if (!fp_live)
            return code;
        return code + (fwd ? 2 * ENTRY_CHECK_WORDS : ENTRY_CHECK_WORDS);
    }
    return fwd ? code + ENTRY_CHECK_WORDS : code;
}

static inline uint32_t *dbt_link_entry_target(const struct appine_dbt *d, uint32_t *code,
                                              bool fwd, bool fp_live)
{
    if (!fwd && !fp_live)
        return code;
    return dbt_link_entry_target_known(code, dbt_code_has_fp_entry(d, code), fwd, fp_live);
}

static inline void emit_link_stub_flags(struct xlate *x, unsigned reason, uint64_t pc,
                                        const uint32_t *branch, bool no_prof, bool fp_live)
{
    unsigned delta = branch ? (unsigned)(here(x) - branch) : 0;
    if (reason == R_LOOKUP) {
        if (pc != T0)
            emit(x, enc_mov(T0, (unsigned)pc));
        emit_to_routine(x, TO_LOOKUP);
        return;
    }
    bool chain = reason == R_CHAIN || reason == R_CHAIN_FWD;
    uint64_t stub_pc = pc;
    if (chain && (stub_pc >> PACKED_PC_BITS) == 0) {
        /* Emit only the 1-word patch site in hot block code; unresolved links allocate their
         * 5-word cold tail in the arena's cold stub zone at link time (0 cold bytes when resolved
         * immediately, 0 TO_EXIT relocs in templates and .dbt images). */
        bool skip_prof = no_prof && reason == R_CHAIN;
        bool fpl = fp_live && !(pc & 3);
        if (x->nlinks < MAX_LINKS)
            x->links[x->nlinks] = (struct link){
                (uint32_t)x->n | (reason == R_CHAIN_FWD ? LINK_FWD : 0) |
                    (skip_prof ? LINK_NO_PROF : 0) | (fpl ? LINK_FP_LIVE : 0),
                branch ? (uint32_t)(branch - x->buf) : NO_BRANCH,
                pc,
            };
        x->nlinks++; /* overflow is checked by prepare() */
        emit(x, enc_b(0));
        return;
    }
    if (chain)
        emit(x, enc_b(4));
    emit(x, enc_adr_self(T1));
    uint64_t code = reason | delta << REASON_BITS;
    if (chain && x->shared)
        code |= LINK_SHARED;
    if (stub_pc >> PACKED_PC_BITS == 0) {
        emit_to_routine(x, TO_EXIT);
        stub_pc |= code << PACKED_PC_BITS;
    } else {
        emit(x, enc_movz(T2, (unsigned)code, 0));
        emit_to_routine(x, TO_EXIT_FULL);
    }
    emit(x, (uint32_t)stub_pc);
    emit(x, (uint32_t)(stub_pc >> 32));
}

static inline void emit_link_stub(struct xlate *x, unsigned reason, uint64_t pc, const uint32_t *branch)
{
    emit_link_stub_flags(x, reason, pc, branch, false, x->fp_entry);
}

static inline void emit_exit_stub_flags(struct xlate *x, unsigned reason, uint64_t pc, bool no_prof)
{
    emit_link_stub_flags(x, reason, pc, NULL, no_prof, x->fp_entry);
}

static inline void emit_exit_stub(struct xlate *x, unsigned reason, uint64_t pc)
{
    emit_link_stub_flags(x, reason, pc, NULL, false, x->fp_entry);
}

/* Call return landing pad: reached via RET from an arbitrary callee that may have exited Tier 1
 * (clearing dbt_fp_loaded), so it must not skip the target's dbt_fp_loaded check. */
static inline void emit_exit_stub_call_pad(struct xlate *x, uint64_t pc)
{
    emit_link_stub_flags(x, R_CHAIN_FWD, pc, NULL, false, false);
}

/* Attach an already-emitted branch site to an exit stub (deduplicated by reason and pc) */
static inline void dbt_add_stub_fixup(struct xlate *x, uint32_t *site, enum fixup_kind kind,
                                      unsigned reason, uint64_t pc)
{
    unsigned i;
    for (i = 0; i < x->nstubs; i++) {
        if (x->stubs[i].reason == reason && x->stubs[i].pc == pc)
            break;
    }
    if (i == x->nstubs) {
        if (x->nstubs < MAX_STUBS)
            x->stubs[i] = (struct stub){.reason = reason, .pc = pc};
        x->nstubs++; /* overflow is checked by prepare() */
    }
    if (x->nfixups < MAX_FIXUPS)
        x->fixups[x->nfixups++] = (struct fixup){site, kind, i};
    else
        x->nfixups++; /* record the overflow; prepare() checks it */
}

/* Emit a conditional branch (offset patched later) whose target is an exit stub */
static inline void emit_to_stub(struct xlate *x, uint32_t insn, enum fixup_kind kind, unsigned reason, uint64_t pc)
{
    if (reason == R_KICK || reason == STUB_REFILL || reason == STUB_LOAD_FP) {
        dbt_tmp_reset(x);
        dbt_grp_reset(x);
    }
    dbt_add_stub_fixup(x, here(x), kind, reason, pc);
    emit(x, insn);
}

/* Patch the offset of a b/cbz/cbnz/tbz/tbnz */
static inline void patch_branch(intptr_t wdelta, uint32_t *site, const uint32_t *target)
{
    uint32_t off = (uint32_t)(target - site), *w = (uint32_t *)((uintptr_t)site + (uintptr_t)wdelta);
    if ((*w & 0x7c000000) == 0x14000000)
        *w |= off & 0x3ffffff;
    else if ((*w & 0x7e000000) == 0x36000000)
        *w |= (off & 0x3fff) << 5;
    else
        *w |= (off & 0x7ffff) << 5;
}

/* A local branch within the block; an overflowed block is never used (prepare() checks), it just
 * must not write out of bounds */
static inline void patch_local(struct xlate *x, uint32_t *site, const uint32_t *target)
{
    if (site < x->buf + MAX_BLOCK_WORDS)
        patch_branch(x->wdelta, site, target);
}

/* Execute msr_insn only when target differs from cur (clobbers cur, leaves NZCV untouched). */
static inline void emit_msr_if_changed(struct xlate *x, unsigned cur, unsigned target,
                                       uint32_t msr_insn)
{
    emit(x, enc_eor_lsr(cur, cur, target, 0));
    uint32_t *same = here(x);
    emit(x, enc_cbz_x(cur));
    emit(x, msr_insn);
    patch_local(x, same, here(x));
}

/* Probe the thread-local jump cache for raw target PC in target; leaves mismatch in T2 and candidate
 * code pointer in T1 (NZCV-free). */
static inline void emit_jc_probe(struct xlate *x, unsigned target)
{
    emit(x, enc_add_imm(T1, CTX, JC_OFF >> 12, 1));
    emit(x, enc_ubfx(T2, target, 2, JC_BITS));
    emit(x, enc_add_lsl(T1, T1, T2, 4));
    emit(x, enc_ldp_x(T2, T1, T1, 0));
    emit(x, enc_eor_lsr(T2, T2, target, 0));
}

/* ---- Shared instruction-decoder and cache data structures ---- */

struct operands {
    unsigned n;
    unsigned pos[4]; /* start bit of the field */
    bool sp[4];      /* whether 31 means SP */
    bool writes_rd;  /* the Rd field at pos[0] == 0 is written */
    bool reads_rd;   /* the written Rd field at pos == 0 is also read (MOVK, BFM, RMW SIMD) */
};

static inline void add_operand(struct operands *o, unsigned pos, bool sp)
{
    o->pos[o->n] = pos;
    o->sp[o->n] = sp;
    o->n++;
}

static inline void simd_dp_operands(const struct native_desc *nd, struct operands *o)
{
    *o = (struct operands){0};
    for (unsigned i = 0; i < nd->n; i++) {
        add_operand(o, nd->gpr[i].pos, false);
        if (nd->gpr[i].pos == 0 && nd->gpr[i].store) {
            o->writes_rd = true;
            if (nd->gpr[i].load)
                o->reads_rd = true;
        }
    }
}

enum mem_mode { M_OFFSET, M_PRE, M_POST, M_REG, M_LITERAL };

struct memop {
    int64_t imm;    /* the absolute address for M_LITERAL */
    uint32_t final; /* template of the final access instruction, with register fields 0 */
    uint8_t mode;   /* enum mem_mode */
    uint8_t size;   /* log2 of one element's byte count */
    uint8_t bytes;  /* total bytes accessed, for structure */
    uint8_t rt, rt2, rn, rm, option, shift;
    bool load, pair, prefetch;
    bool simd;      /* Rt/Rt2 are SIMD&FP registers */
    bool structure; /* LD1–LD4/ST1–ST4: final lacks only Rn */
    bool wb_reg;    /* writeback adds Xm instead of imm */
};
_Static_assert(sizeof(struct memop) <= 32, "compact struct memop");

/* Byte count of an access */
static inline unsigned memop_bytes(const struct memop *m)
{
    return m->structure ? m->bytes : (m->pair ? 2u : 1u) << m->size;
}

/* Whether instruction j is already claimed by an active or hoisted group */
static inline bool is_grouped_idx(const struct xlate *x, unsigned j)
{
    return block_bit_test(x->grouped_bits, j);
}

/* Whether instruction j is the target of an in-block folded forward branch */
static inline bool is_join_idx(const struct xlate *x, unsigned j)
{
    return block_bit_test(x->is_join, j);
}

/* Whether instruction j is a dead-fallthrough terminator (RET/B/BR) continued past into j + 1 */
static inline bool is_dead_term_idx(const struct xlate *x, unsigned j)
{
    return block_bit_test(x->is_dead_term, j);
}

static inline bool is_uncond_b(uint32_t insn)
{
    return (insn & 0xfc000000u) == 0x14000000u;
}

static inline bool is_folded_uncond_b(const struct xlate *x, unsigned j, uint32_t insn)
{
    return x->has_fwd && x->fwd_target[j] && is_uncond_b(insn);
}

/* Whether an instruction always terminates a translated block. */
static inline bool dbt_insn_is_terminator(uint32_t insn)
{
    if ((insn & 0x7c000000u) == 0x14000000u) /* B / BL */
        return true;
    uint32_t rb = insn & 0xfffffc1fu;
    if (rb == 0xd61f0000u || rb == 0xd63f0000u || rb == 0xd65f0000u) /* BR / BLR / RET */
        return true;
    return (insn & 0xffe0001fu) == 0xd4000001u || (insn & 0xffe0001fu) == 0xd4200000u; /* SVC / BRK */
}

static inline unsigned page_bucket(uint64_t page)
{
    return (unsigned)((page * UINT64_C(0x9e3779b97f4a7c15)) >> (64 - PAGE_BUCKET_BITS));
}

static inline unsigned nogroup_bloom_word(unsigned bucket)
{
    return (bucket >> 6) & (NOGROUP_BLOOM_WORDS - 1);
}

static inline uint64_t nogroup_bloom_bit(unsigned bucket)
{
    return UINT64_C(1) << (bucket & 63);
}

static inline void nogroup_bloom_mark(struct appine_dbt *d, uint64_t page)
{
    unsigned h = page_bucket(page);
    atomic_fetch_or_explicit(&d->nogroup_bloom[nogroup_bloom_word(h)], nogroup_bloom_bit(h),
                             memory_order_relaxed);
}

/* Fast-path page Bloom filter for nogroup[]. Monotonically OR'd before updating nogroup[] and
 * cleared only when nogroup_count is reset to 0, so a 0 bit guarantees no nogroup entry overlaps
 * any block starting in pc's page (marking leader's page, the prior page when a cross-page block
 * can reach leader, and the next page). */
static inline void dbt_nogroup_bloom_add(struct appine_dbt *d, uint64_t pc)
{
    uint64_t p0 = pc >> APPINE_PAGE_SHIFT;
    nogroup_bloom_mark(d, p0);
    uint64_t p_prev = pc >= 4ull * MAX_BLOCK_INSNS - 4
                          ? (pc - (4ull * MAX_BLOCK_INSNS - 4)) >> APPINE_PAGE_SHIFT
                          : p0;
    if (p_prev != p0)
        nogroup_bloom_mark(d, p_prev);
    uint64_t p_next = (pc + NOGROUP_SPAN - 1) >> APPINE_PAGE_SHIFT;
    if (p_next != p0)
        nogroup_bloom_mark(d, p_next);
}

static inline void dbt_nogroup_bloom_clear(struct appine_dbt *d)
{
    for (unsigned i = 0; i < NOGROUP_BLOOM_WORDS; i++)
        atomic_store_explicit(&d->nogroup_bloom[i], 0, memory_order_relaxed);
}

static inline bool dbt_nogroup_bloom_hit(const struct appine_dbt *d, uint64_t pc)
{
    unsigned h = page_bucket(pc >> APPINE_PAGE_SHIFT);
    uint64_t bits =
        atomic_load_explicit(&d->nogroup_bloom[nogroup_bloom_word(h)], memory_order_relaxed);
    return (bits & nogroup_bloom_bit(h)) != 0;
}

/* Whether grouping/hoisting is disabled at pc due to repeated prior R_UNGROUP failures. */
static inline bool dbt_is_nogroup(const struct appine_dbt *d, uint64_t pc)
{
    if (LIKELY(!dbt_nogroup_bloom_hit(d, pc)))
        return false;
    unsigned n = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
    if (n > NOGROUP_MAX)
        n = NOGROUP_MAX;
    for (unsigned i = 0; i < n; i++) {
        uint64_t base = atomic_load_explicit(&d->nogroup[i], memory_order_relaxed);
        if (pc - base < NOGROUP_SPAN)
            return true;
    }
    return false;
}

/* For flag-setting forms, Rd == 31 discards the result and leaves guest SP intact. */
/* 64-bit ADD/SUB/ADDS/SUBS immediate (`op = insn & 0xff800000u`). */
static inline bool dbt_is_addsub_imm64(uint32_t op)
{
    return op == 0x91000000u || op == 0xd1000000u || op == 0xb1000000u || op == 0xf1000000u;
}

static inline bool dbt_affine_addsub_imm(uint32_t op, unsigned rd)
{
    return op == 0x91000000u || op == 0xd1000000u ||
           (rd < 31 && (op == 0xb1000000u || op == 0xf1000000u));
}

static inline int64_t dbt_affine_addsub_delta(uint32_t insn)
{
    int64_t imm = (int64_t)FIELD(insn, 21, 10) << (BIT(insn, 22) ? 12 : 0);
    return BIT(insn, 30) ? -imm : imm;
}

/* Decode the PC-relative target address of an ADR/ADRP instruction. */
static inline uint64_t dbt_decode_adr(uint32_t insn, uint64_t pc)
{
    uint64_t imm = ((uint64_t)FIELD(insn, 23, 5) << 2) | FIELD(insn, 30, 29);
    int64_t off = (int64_t)(imm << 43) >> 43;
    return BIT(insn, 31) ? (pc & ~UINT64_C(0xfff)) + ((uint64_t)off << 12) : pc + (uint64_t)off;
}

static inline bool dbt_is_mrs_tpidr_el0(uint32_t insn)
{
    return (insn & 0xffffffe0u) == (0xd5200000u | (SYSREG_TPIDR_EL0 << 5));
}

static inline bool dbt_is_msr_tpidr_el0(uint32_t insn)
{
    return (insn & 0xffffffe0u) == (0xd5000000u | (SYSREG_TPIDR_EL0 << 5));
}

/* Access start offset relative to the base before `m` executes when the base is at `delta`. */
static inline int64_t dbt_member_start(const struct memop *m, int64_t delta)
{
    return delta + (m->mode == M_POST || m->mode == M_REG ? 0 : m->imm);
}

static inline int64_t sext(uint64_t v, unsigned bits)
{
    return (int64_t)(v << (64 - bits)) >> (64 - bits);
}

#define DEFINED_CACHE 4096
#define TABLE_BYTES(bits) (sizeof(struct table) + (sizeof(struct dbt_slot) << (bits)))

/* 256 KiB 1-word blocked 2-hash PC Bloom filter for d->table (32,768 uint64_t words, ~6.2% FPR
 * at 300k blocks; both hash bits live in one uint64_t word so every insert and query touches at
 * most one cache line; lazily allocated once d->table grows to >= 2^TABLE_BLOOM_MIN_BITS slots,
 * cleared via MADV_DONTNEED on flush). */
#define TABLE_BLOOM_WORD_BITS 15u
#define TABLE_BLOOM_WORDS (1u << TABLE_BLOOM_WORD_BITS)
#define TABLE_BLOOM_BYTES (TABLE_BLOOM_WORDS * sizeof(uint64_t))
#define TABLE_BLOOM_MIN_BITS 14u
_Static_assert(TABLE_BLOOM_WORD_BITS + 12u <= 64u, "blocked table-bloom word + 2x6-bit hashes fit");

static inline void dbt_table_bloom_loc(uint64_t pc, unsigned *word, uint64_t *mask)
{
    uint64_t h = (pc >> 2) * GOLDEN;
    *word = (unsigned)(h >> (64u - TABLE_BLOOM_WORD_BITS));
    unsigned b0 = (unsigned)((h >> (64u - TABLE_BLOOM_WORD_BITS - 6u)) & 63u);
    unsigned b1 = (unsigned)((h >> (64u - TABLE_BLOOM_WORD_BITS - 12u)) & 63u);
    *mask = (UINT64_C(1) << b0) | (UINT64_C(1) << b1);
}

/* Single-writer (d->lock held) bit insertion safe with lock-free atomic readers. */
static inline void dbt_table_bloom_add(uint64_t *bloom, uint64_t pc)
{
    unsigned word;
    uint64_t mask;
    dbt_table_bloom_loc(pc, &word, &mask);
    uint64_t *wp = &bloom[word];
    uint64_t v = __atomic_load_n(wp, __ATOMIC_RELAXED);
    if ((v & mask) != mask)
        __atomic_store_n(wp, v | mask, __ATOMIC_RELAXED);
}

static inline bool dbt_table_bloom_might_contain(const uint64_t *bloom, uint64_t pc)
{
    unsigned word;
    uint64_t mask;
    dbt_table_bloom_loc(pc, &word, &mask);
    return (__atomic_load_n(&bloom[word], __ATOMIC_RELAXED) & mask) == mask;
}

/* Special value in table_used: this block is invalidated and was not put in when the table was
 * rebuilt */
#define SLOT_NONE UINT32_MAX

#define RETIRE_BATCH 32

struct retire_batch {
    unsigned n;
    struct block *blocks[RETIRE_BATCH];
    uint32_t *targets[RETIRE_BATCH]; /* forwarding stub directly, or a center veneer to it */
    bool park[RETIRE_BATCH];
    uint32_t *fwd_start;
    uint32_t *veneer_start;
    uint32_t *veneer_end;
};

/*
 * A block that is prepared but not yet installed in the code cache (prepare translates without
 * the lock, install puts it in with the lock held): the generated host instructions are in the
 * thread's scratch area, the positions of the b instructions to routines are in relocs, and the
 * exits are in links.
 */
enum prep_follow_kind {
    PREP_FOLLOW_UNKNOWN = 0, /* fetched from template: classify via dbt_block_has_cond_branch */
    PREP_FOLLOW_UNCOND = 1,  /* live block: all paths exit through links[0..nlinks-1] (<= 2) */
    PREP_FOLLOW_NONE = 2,    /* live block: conditional exit, early term, fast loop, or no links */
};

struct prep {
    uint64_t inval_seq;
    const struct shared_ranges *shared;
    const struct immutable_sources *immutable;
    const struct immutable_sources *ro_immutable;
    const struct appine_dbt_source *text_source; /* validated entry in immutable (live blocks) */
    uint64_t pc;
    unsigned tag; /* private block: tag of the member it belongs to (TAG_SHIFT) */
    uint32_t memop_kind; /* registration observed while translating */
    uint32_t nguest;
    const uint32_t *guest;
    const uint32_t *guest1; /* second executable page of a cross-page block */
    uint32_t words[MAX_BLOCK_INSNS]; /* guest instruction words read at translation */
    const uint32_t *host;
    uint32_t nhost;
    uint32_t relocs[MAX_RELOCS];
    unsigned nrelocs;
    struct link links[MAX_LINKS];
    unsigned nlinks;
    bool fast_loop;
    bool from_disk;
    bool verified_immutable; /* guest bytes verified against an active immutable_sources entry */
    uint8_t follow_kind; /* enum prep_follow_kind */
    bool ro_folded;
    bool ro_cross_file;
    uint64_t ro_used_mask[IMMUTABLE_VALID_WORDS];
    struct xlate_fault faults[MAX_BLOCK_FAULTS];
    unsigned nfaults;
    struct appine_arena_fast_fixup fast_fixups[MAX_BLOCK_FAST_FIXUPS];
    unsigned nfast_fixups;
};

static inline void dbt_prep_ro_reset(struct prep *p)
{
    p->ro_folded = false;
    p->ro_cross_file = false;
    memset(p->ro_used_mask, 0, sizeof(p->ro_used_mask));
}

static inline void dbt_prep_copy_faults(struct prep *p, const struct xlate *x)
{
    if (x->nfaults)
        memcpy(p->faults, x->faults, x->nfaults * sizeof(x->faults[0]));
    p->nfaults = x->nfaults;
    if (x->nfast_fixups)
        memcpy(p->fast_fixups, x->fast_fixups, x->nfast_fixups * sizeof(x->fast_fixups[0]));
    p->nfast_fixups = x->nfast_fixups;
}

/* Append Direct Arena fault-recovery entries for `p` placed at `code` under `d->lock`.
 * Monotonic cache allocation guarantees strict ascending order of `host_word_off`. */
static inline void dbt_append_arena_faults_locked(struct appine_dbt *d, const uint32_t *code,
                                                  const struct prep *p)
{
    if (!d->direct_arena_base || !p->nfaults)
        return;
    size_t fx_base = 0;
    if (p->nfast_fixups) {
        fx_base = atomic_load_explicit(&d->arena_fast_fixup_count, memory_order_relaxed);
        if (fx_base + p->nfast_fixups > ARENA_FAST_FIXUP_MAX)
            appine_guard_fail();
        memcpy(&d->arena_fast_fixups[fx_base], p->fast_fixups,
               p->nfast_fixups * sizeof(p->fast_fixups[0]));
        atomic_store_explicit(&d->arena_fast_fixup_count, fx_base + p->nfast_fixups,
                              memory_order_release);
    }
    size_t out = atomic_load_explicit(&d->arena_fault_count, memory_order_relaxed);
    if (out + p->nfaults > ARENA_FAULT_MAX)
        appine_guard_fail();
    uint32_t base_off = (uint32_t)(code - d->cache);
    if (out > 0 && base_off + p->faults[0].word_off <= d->arena_faults[out - 1].host_word_off)
        appine_guard_fail();
    for (unsigned j = 0; j < p->nfaults; j++) {
        uint16_t bm = p->faults[j].borrow_mask;
        if (p->faults[j].flags & ARENA_FAULT_FAST_LOOP)
            bm = (uint16_t)(fx_base + bm);
        d->arena_faults[out++] = (struct appine_arena_fault_entry){
            .host_word_off = base_off + p->faults[j].word_off,
            .borrow_mask = bm,
            .flags = p->faults[j].flags,
            .pad = 0,
            .guest_pc = p->faults[j].guest_pc,
        };
    }
    atomic_store_explicit(&d->arena_fault_count, out, memory_order_release);
}

struct fresh {
    const struct prep *prep;
    uint32_t *code;
};

/* Index of a key: a tagged key is hashed by its pc, in the same probe sequence as the shared block
 * of the same pc (TAG_SHIFT) */
static inline size_t table_index(const struct table *t, uint64_t key)
{
    return (size_t)((((key & PC_MASK) >> 2) * GOLDEN) >> t->shift);
}

static inline size_t table_mask(const struct table *t)
{
    return (size_t)t->mask;
}

/*
 * Find in t the block executed at pc by the member with tag `tag` (0 when not in a group): a
 * shared one or one private to it (TAG_SHIFT), with `*found` set to the found block's tag; when
 * both exist (private blocks translated before the registered range grew), either is correct.
 * Called directly while holding the lock; without the lock, through table_lookup. Misaligned pcs
 * and pcs beyond 48 bits have no blocks (Tier 0 reports the fault), and must not be compared with
 * the tombstones' JC_EMPTY or other members' keys either
 */
#define TAG_PRIVATE_BIT (1u << 16)
#define TAG_MASK 0xffffu

static inline unsigned dbt_thread_lookup_tag(const struct appine_dbt_thread *t)
{
    return t->tag | (t->private_only ? TAG_PRIVATE_BIT : 0u);
}

static inline uint32_t *dbt_table_find_for(const struct table *t, uint64_t pc, unsigned tag,
                                           unsigned *found)
{
    *found = 0;
    if (pc & (3 | ~PC_MASK))
        return NULL;
    unsigned raw_tag = tag & TAG_MASK;
    uint64_t mine = tagged(pc, raw_tag);
    uint64_t shared = (tag & TAG_PRIVATE_BIT) ? mine : pc;
    for (size_t i = table_index(t, pc);; i = (i + 1) & table_mask(t)) {
        /* Insertion writes the key before code: once code reads non-NULL, the key is the matching
         * one */
        uint32_t *code = __atomic_load_n(&t->slots[i].code, __ATOMIC_ACQUIRE);
        if (!code)
            return NULL;
        uint64_t key = __atomic_load_n(&t->slots[i].pc, __ATOMIC_RELAXED);
        if (key == shared || key == mine) {
            *found = key == pc ? 0 : raw_tag;
            return code;
        }
    }
}

/* Same as dbt_table_find_for, for callers that already hold d->lock: pre-filtered by
 * d->table_bloom when active to reject cold lookup misses in L2 without touching d->table DRAM
 * lines, and uses non-atomic slot reads (no concurrent writer can mutate d->table->slots). */
static inline uint32_t *dbt_table_find_locked(const struct appine_dbt *d, uint64_t pc, unsigned tag,
                                              unsigned *found)
{
    *found = 0;
    if (pc & (3 | ~PC_MASK))
        return NULL;
    const uint64_t *bloom = d->table_bloom;
    if (bloom && !dbt_table_bloom_might_contain(bloom, pc))
        return NULL;
    const struct table *t = d->table;
    unsigned raw_tag = tag & TAG_MASK;
    uint64_t mine = tagged(pc, raw_tag);
    uint64_t shared = (tag & TAG_PRIVATE_BIT) ? mine : pc;
    for (size_t i = table_index(t, pc);; i = (i + 1) & table_mask(t)) {
        uint32_t *code = t->slots[i].code;
        if (!code)
            return NULL;
        uint64_t key = t->slots[i].pc;
        if (key == shared || key == mine) {
            *found = key == pc ? 0 : raw_tag;
            return code;
        }
    }
}

/*
 * The dispatcher and the lookup routine (emit_lookup) look up the table without the lock: while
 * the cpu's dbt_lookup_seq is odd, a replaced old table is not freed (table_publish)
 */
static inline uint32_t *dbt_table_lookup(struct appine_dbt *d, struct appine_cpu *c, uint64_t pc,
                                         unsigned *found)
{
    *found = 0;
    if (pc & (3 | ~PC_MASK))
        return NULL;
    const uint64_t *bloom = __atomic_load_n(&d->table_bloom, __ATOMIC_ACQUIRE);
    bool bloom_miss = bloom && !dbt_table_bloom_might_contain(bloom, pc);
    __atomic_store_n(&c->dbt_lookup_seq, c->dbt_lookup_seq + 1, __ATOMIC_SEQ_CST);
    struct table *table = __atomic_load_n(&d->table, __ATOMIC_SEQ_CST);
    uint32_t *code = NULL;
    if (bloom_miss) {
        /* Cold miss: avoid stalling on d->table here, but issue a non-blocking write prefetch so
         * prepare_block() overlaps the DRAM fetch before dbt_table_insert() writes this slot. */
        __builtin_prefetch(&table->slots[table_index(table, pc)], 1, 1);
    } else {
        code = dbt_table_find_for(table, pc, c->dbt_tag, found);
    }
    __atomic_store_n(&c->dbt_lookup_seq, c->dbt_lookup_seq + 1, __ATOMIC_RELEASE);
    return code;
}

static inline bool dbt_is_atomic(uint32_t insn)
{
    return (insn & 0x3f000000) == 0x08000000 ||
           ((insn & 0x3f200c00) == 0x38200000 && !BIT(insn, 26)) ||
           (insn & 0x3f200c00) == 0x19000000;
}

static inline bool dbt_is_ldar_stlr(uint32_t insn)
{
    return (insn & 0x3fa08000u) == 0x08808000u; /* o2=1, o1=0, o0=1 */
}

static inline bool dbt_is_ldapr(uint32_t insn)
{
    return (insn & 0x3ffffc00u) == 0x38bfc000u;
}

/* Conditional branches, HINTs, and barriers/CLREX write no general-purpose registers. */
static inline bool dbt_is_nogpr_ctrl(uint32_t insn)
{
    return (insn & 0xff000010) == 0x54000000 || /* B.cond */
           (insn & 0x7e000000) == 0x34000000 || /* CBZ/CBNZ */
           (insn & 0x7e000000) == 0x36000000 || /* TBZ/TBNZ */
           (insn & 0xfffff01f) == 0xd503201f || /* HINT */
           (insn & 0xfffff01f) == 0xd503301f;   /* barriers, CLREX */
}

bool dbt_tier0_defined_slow(struct appine_cpu *probe, uint64_t *entry, uint32_t insn, uint64_t pc);

/* Fast path for unconditionally-defined base ARMv8.0 encodings whose validity depends on no
 * optional CPU feature and has exact parity with Tier 0 (interp.c). Returns true only when
 * guaranteed defined; everything else falls through to the direct-mapped probe cache. */
static inline bool dbt_tier0_base_defined(uint32_t insn)
{
    switch (FIELD(insn, 28, 25)) {
    case 0x8:
    case 0x9: {
        unsigned g = FIELD(insn, 25, 23);
        if (g <= 2)
            return true; /* ADR, ADRP, ADD/ADDS/SUB/SUBS (imm) */
        if (g == 4) {    /* AND, ORR, EOR, ANDS (imm) */
            unsigned n = BIT(insn, 22);
            if (!BIT(insn, 31) && n)
                return false;
            unsigned c = (n << 6) | (~FIELD(insn, 15, 10) & 0x3fu);
            return (c & (c - 1)) != 0;
        }
        if (g == 5) /* MOVN, MOVZ, MOVK */
            return FIELD(insn, 30, 29) != 1 && (BIT(insn, 31) || FIELD(insn, 22, 21) < 2);
        if (g == 6) /* SBFM, BFM, UBFM */
            return FIELD(insn, 30, 29) != 3 && BIT(insn, 22) == BIT(insn, 31) &&
                   (BIT(insn, 31) || !((FIELD(insn, 21, 16) | FIELD(insn, 15, 10)) & 0x20));
        if (g == 7) /* EXTR */
            return FIELD(insn, 30, 29) == 0 && !BIT(insn, 21) && BIT(insn, 22) == BIT(insn, 31) &&
                   (BIT(insn, 31) || FIELD(insn, 15, 10) < 32);
        return false;
    }
    case 0xa:
    case 0xb: {
        if ((insn & 0x7c000000) == 0x14000000 || /* B, BL */
            (insn & 0x7e000000) == 0x34000000 || /* CBZ, CBNZ */
            (insn & 0x7e000000) == 0x36000000 || /* TBZ, TBNZ */
            (insn & 0xff000010) == 0x54000000 || /* B.cond */
            (insn & 0xfffff01f) == 0xd503201f || /* HINT */
            (insn & 0xffe0001f) == 0xd4000001)   /* SVC */
            return true;
        uint32_t rb = insn & 0xfffffc1f;
        return rb == 0xd61f0000 || rb == 0xd63f0000 || rb == 0xd65f0000; /* BR, BLR, RET */
    }
    case 0x5:
        if (!BIT(insn, 24)) /* logical (shifted reg) */
            return BIT(insn, 31) || FIELD(insn, 15, 10) < 32;
        if (!BIT(insn, 21)) /* ADD/SUB (shifted reg) */
            return FIELD(insn, 23, 22) != 3 && (BIT(insn, 31) || FIELD(insn, 15, 10) < 32);
        return FIELD(insn, 23, 22) == 0 && FIELD(insn, 12, 10) <= 4; /* ADD/SUB (extended reg) */
    case 0xd: {
        unsigned op2 = FIELD(insn, 24, 21);
        if (op2 & 8) { /* 3-source: MADD, MSUB, SMADDL, SMSUBL, SMULH, UMADDL, UMSUBL, UMULH */
            if (FIELD(insn, 30, 29))
                return false;
            unsigned op31 = op2 & 7;
            if (op31 == 0)
                return true;
            if (op31 == 1 || op31 == 5)
                return BIT(insn, 31);
            if (op31 == 2 || op31 == 6)
                return BIT(insn, 31) && !BIT(insn, 15);
            return false;
        }
        switch (op2) {
        case 0: /* ADC, ADCS, SBC, SBCS (exclude FlagM RMIF/SETF8/SETF16 where bits 15:10 != 0) */
            return FIELD(insn, 15, 10) == 0;
        case 2: /* CCMN, CCMP (register and immediate) */
            return BIT(insn, 29) && !BIT(insn, 10) && !BIT(insn, 4);
        case 4: /* CSEL, CSINC, CSINV, CSNEG */
            return !BIT(insn, 29) && !BIT(insn, 11);
        case 6: {
            if (BIT(insn, 29))
                return false;
            unsigned opc = FIELD(insn, 15, 10);
            if (!BIT(insn, 30)) /* 2-source: UDIV, SDIV, LSLV, LSRV, ASRV, RORV (exclude CRC32) */
                return opc == 2 || opc == 3 || (opc >= 8 && opc <= 11);
            /* 1-source: RBIT, REV16, REV32/REV(32), REV(64), CLZ, CLS */
            return FIELD(insn, 20, 16) == 0 && opc <= 5 && (opc != 3 || BIT(insn, 31));
        }
        default:
            return false;
        }
    }
    case 0x4:
    case 0xc: { /* Integer loads/stores (bit 26 == 0) */
        if ((insn & 0x3b000000) == 0x39000000) /* LDR/STR (unsigned imm) */
            return FIELD(insn, 23, 22) < 3 || FIELD(insn, 31, 30) < 2;
        if ((insn & 0x3b200000) == 0x38000000) { /* LDUR/STUR, pre/post-index, PRFUM */
            unsigned sz = FIELD(insn, 31, 30), opc = FIELD(insn, 23, 22);
            return (opc < 3 || sz < 2) && !(sz == 3 && opc == 2 && FIELD(insn, 11, 10) != 0);
        }
        if ((insn & 0x3b200c00) == 0x38200800) /* LDR/STR (register offset) */
            return (FIELD(insn, 23, 22) < 3 || FIELD(insn, 31, 30) < 2) && (FIELD(insn, 15, 13) & 2);
        if ((insn & 0x3b000000) == 0x18000000)
            return true; /* LDR/PRFM (literal) */
        if ((insn & 0x3a000000) == 0x28000000) { /* LDP/STP/LDNP/STNP/LDPSW */
            unsigned opc = FIELD(insn, 31, 30);
            return opc != 3 && !(opc == 1 && (!BIT(insn, 22) || FIELD(insn, 24, 23) == 0));
        }
        return false;
    }
    default:
        return false;
    }
}

/* Each direct-mapped entry holds a valid bit at bit 40, the instruction in bits 32:1,
 * and the Tier 0 result in bit 0. */
static inline bool dbt_tier0_probe(struct appine_cpu *probe, uint64_t *cache, uint32_t insn,
                                   uint64_t pc)
{
    uint64_t *entry = &cache[(insn * UINT32_C(0x9e3779b1)) >> 20];
    if (LIKELY((*entry >> 1) == ((uint64_t)1 << 39 | insn)))
        return *entry & 1;
    return dbt_tier0_defined_slow(probe, entry, insn, pc);
}

static inline bool dbt_tier0_defined(struct appine_cpu *probe, uint64_t *cache, uint32_t insn,
                                     uint64_t pc)
{
    if (LIKELY(dbt_tier0_base_defined(insn)))
        return true;
    return dbt_tier0_probe(probe, cache, insn, pc);
}

/* List the register fields of a data-processing instruction; Tier 0 has already confirmed that the
 * encoding is valid */
static inline bool dbt_dp_operands(uint32_t insn, struct operands *o)
{
    o->n = 0;
    o->writes_rd = true;
    o->reads_rd = false;
    if (FIELD(insn, 28, 26) == 4) { /* immediate */
        switch (FIELD(insn, 25, 23)) {
        case 2: /* ADD/SUB (immediate) */
            add_operand(o, 0, !BIT(insn, 29));
            add_operand(o, 5, true);
            return true;
        case 4: /* logical (immediate) */
            add_operand(o, 0, FIELD(insn, 30, 29) != 3);
            add_operand(o, 5, false);
            return true;
        case 5: /* MOVN/MOVZ/MOVK */
            o->reads_rd = FIELD(insn, 30, 29) == 3;
            add_operand(o, 0, false);
            return true;
        case 6: /* bitfield: BFM (BFI/BFXIL) reads old Rd; SBFM/UBFM overwrite it */
            o->reads_rd = FIELD(insn, 30, 29) == 1;
            add_operand(o, 0, false);
            add_operand(o, 5, false);
            return true;
        case 7: /* EXTR */
            add_operand(o, 0, false);
            add_operand(o, 5, false);
            add_operand(o, 16, false);
            return true;
        default:
            return false;
        }
    }
    unsigned op2 = FIELD(insn, 24, 21);
    if (!BIT(insn, 28)) {
        bool extended = (op2 & 9) == 9;
        add_operand(o, 0, extended && !BIT(insn, 29));
        add_operand(o, 5, extended);
        add_operand(o, 16, false);
        return true;
    }
    switch (op2) {
    case 0: /* ADC/SBC */
        if (FIELD(insn, 15, 10)) { /* RMIF, SETF8, SETF16 (FlagM): only read Rn, only write flags */
            o->writes_rd = false;
            add_operand(o, 5, false);
            return true;
        }
        /* fallthrough */
    case 4: /* the CSEL family */
        add_operand(o, 0, false);
        add_operand(o, 5, false);
        add_operand(o, 16, false);
        return true;
    case 2: /* CCMP/CCMN: no Rd, bits 4:0 are nzcv */
        o->writes_rd = false;
        add_operand(o, 5, false);
        if (!BIT(insn, 11))
            add_operand(o, 16, false);
        return true;
    case 6:
        add_operand(o, 0, false);
        add_operand(o, 5, false);
        if (!BIT(insn, 30))
            add_operand(o, 16, false);
        return true;
    default:
        if (!(op2 & 8))
            return false;
        add_operand(o, 0, false);
        add_operand(o, 5, false);
        add_operand(o, 16, false);
        add_operand(o, 10, false);
        return true;
    }
}

static inline bool dbt_decode_memop(uint32_t insn, uint64_t pc, struct memop *m)
{
    unsigned size = FIELD(insn, 31, 30), opc = FIELD(insn, 23, 22);
    *m = (struct memop){.rt = insn & 31, .rn = FIELD(insn, 9, 5), .size = size};
    if (LIKELY((insn & 0x3f000000u) == 0x39000000u)) { /* LDR/STR (unsigned imm) */
        m->load = opc != 0;
        m->prefetch = size == 3 && opc == 2;
        m->final = enc_ldst_regoff(size, opc, 0, 0, 0);
        m->mode = M_OFFSET;
        m->imm = (int64_t)FIELD(insn, 21, 10) << size;
        return true;
    }
    if ((insn & 0x3e000000u) == 0x28000000u) { /* LDP/STP/LDPSW */
        unsigned idx = FIELD(insn, 24, 23);
        m->pair = true;
        m->load = BIT(insn, 22);
        m->rt2 = FIELD(insn, 14, 10);
        m->size = size == 2 ? 3 : 2;
        m->imm = ((int64_t)((uint64_t)FIELD(insn, 21, 15) << 57) >> 57) * (1 << m->size);
        m->mode = idx == 1 ? M_POST : idx == 3 ? M_PRE : M_OFFSET;
        m->final = (insn & 0xc0400000) | 0x29000000; /* signed-offset form, offset 0 */
        return true;
    }
    if ((insn & 0x3f200000u) == 0x38000000u) { /* LDUR/STUR/pre/post */
        unsigned op = FIELD(insn, 11, 10);
        m->load = opc != 0;
        m->prefetch = size == 3 && opc == 2;
        m->final = enc_ldst_regoff(size, opc, 0, 0, 0);
        m->imm = (int64_t)((uint64_t)FIELD(insn, 20, 12) << 55) >> 55;
        m->mode = op == 1 ? M_POST : op == 3 ? M_PRE : M_OFFSET;
        return true;
    }
    if ((insn & 0x3f200c00u) == 0x38200800u) { /* LDR/STR (register offset) */
        m->load = opc != 0;
        m->prefetch = size == 3 && opc == 2;
        m->final = enc_ldst_regoff(size, opc, 0, 0, 0);
        m->mode = M_REG;
        m->rm = FIELD(insn, 20, 16);
        m->option = FIELD(insn, 15, 13);
        m->shift = BIT(insn, 12) ? size : 0;
        return true;
    }
    if ((insn & 0x3f000000u) == 0x18000000u) { /* LDR (literal), bits 31:30 are opc */
        static const unsigned sizes[3] = {2, 3, 2}, opcs[3] = {1, 1, 2};
        m->mode = M_LITERAL;
        m->imm = (int64_t)(pc + (uint64_t)(((int64_t)((uint64_t)FIELD(insn, 23, 5) << 45) >> 45) * 4));
        if (size == 3) {
            m->prefetch = true;
            return true;
        }
        m->load = true;
        m->size = sizes[size];
        m->final = enc_ldst_regoff(sizes[size], opcs[size], 0, 0, 0);
        return true;
    }
    return false;
}

/* Total bytes accessed by LD1–LD4/ST1–ST4; Tier 0 has already confirmed that the encoding is
 * valid */
static inline unsigned dbt_structure_bytes(uint32_t insn)
{
    unsigned q = BIT(insn, 30), opcode = FIELD(insn, 15, 12), size = FIELD(insn, 11, 10);
    if (!BIT(insn, 24)) { /* multiple structures: opcode maps to rpt × selem registers */
        static const uint8_t regs[16] = {[0x0] = 4, [0x2] = 4, [0x4] = 3, [0x6] = 3,
                                         [0x7] = 1, [0x8] = 2, [0xa] = 2};
        return regs[opcode] * (q ? 16u : 8u);
    }
    unsigned selem = ((opcode >> 1 & 1) << 1 | BIT(insn, 21)) + 1, scale = opcode >> 2;
    if (scale == 3) /* LD1R–LD4R */
        scale = size;
    else if (scale == 2 && (size & 1))
        scale = 3;
    return selem << scale;
}

/* SIMD&FP memory access (bit 26 set): decoded the same way as Tier 0's appine_simd_ldst */
static inline bool dbt_decode_simd_memop(uint32_t insn, uint64_t pc, struct memop *m)
{
    unsigned size = FIELD(insn, 31, 30), opc = FIELD(insn, 23, 22);
    *m = (struct memop){.simd = true, .rt = insn & 31, .rn = FIELD(insn, 9, 5)};
    if (LIKELY((insn & 0x3f000000u) == 0x3d000000u)) { /* single-reg unsigned imm */
        m->load = opc & 1;
        m->size = (size == 0 && (opc & 2)) ? 4 : size;
        m->final = enc_ldst_regoff(size, opc, 0, 0, 0) | 1u << 26;
        m->mode = M_OFFSET;
        m->imm = (int64_t)FIELD(insn, 21, 10) << m->size;
        return true;
    }
    if ((insn & 0x3e000000u) == 0x2c000000u) { /* LDP/STP/LDNP/STNP */
        unsigned idx = FIELD(insn, 24, 23);
        m->pair = true;
        m->load = BIT(insn, 22);
        m->rt2 = FIELD(insn, 14, 10);
        m->size = 2 + size;
        m->imm = ((int64_t)((uint64_t)FIELD(insn, 21, 15) << 57) >> 57) * (1 << m->size);
        m->mode = idx == 1 ? M_POST : idx == 3 ? M_PRE : M_OFFSET;
        m->final = (insn & 0xc0400000) | 0x2d000000; /* signed-offset form, offset 0 */
        return true;
    }
    if ((insn & 0x3f200000u) == 0x3c000000u) { /* LDUR/STUR/pre/post */
        unsigned op = FIELD(insn, 11, 10);
        m->load = opc & 1;
        m->size = (size == 0 && (opc & 2)) ? 4 : size;
        m->final = enc_ldst_regoff(size, opc, 0, 0, 0) | 1u << 26;
        m->imm = (int64_t)((uint64_t)FIELD(insn, 20, 12) << 55) >> 55;
        m->mode = op == 1 ? M_POST : op == 3 ? M_PRE : M_OFFSET;
        return true;
    }
    if ((insn & 0xbe000000u) == 0x0c000000u) { /* LD1–LD4/ST1–ST4 */
        m->structure = true;
        m->load = BIT(insn, 22);
        m->bytes = dbt_structure_bytes(insn);
        m->rm = FIELD(insn, 20, 16);
        m->mode = BIT(insn, 23) ? M_POST : M_OFFSET;
        if (m->mode == M_POST) {
            m->wb_reg = m->rm != 31;
            m->imm = m->bytes;
        }
        /* Change to the form without writeback, with Rn replaced by the host address */
        m->final = insn & ~(1u << 23 | 31u << 16 | 31u << 5);
        return true;
    }
    if ((insn & 0x3f000000u) == 0x1c000000u) { /* LDR (literal): bits 31:30 are opc */
        m->mode = M_LITERAL;
        m->imm = (int64_t)(pc + (uint64_t)(((int64_t)((uint64_t)FIELD(insn, 23, 5) << 45) >> 45) * 4));
        m->load = true;
        m->size = 2 + size;
        m->final = size == 2 ? enc_ldst_regoff(0, 3, 0, 0, 0) : enc_ldst_regoff(2 + size, 1, 0, 0, 0);
        m->final |= 1u << 26;
        return true;
    }
    if ((insn & 0x3f200c00u) == 0x3c200800u) { /* single-reg register offset */
        m->load = opc & 1;
        m->size = (size == 0 && (opc & 2)) ? 4 : size;
        m->final = enc_ldst_regoff(size, opc, 0, 0, 0) | 1u << 26;
        m->mode = M_REG;
        m->rm = FIELD(insn, 20, 16);
        m->option = FIELD(insn, 15, 13);
        m->shift = BIT(insn, 12) ? m->size : 0;
        return true;
    }
    return false;
}

static inline bool dbt_decode_any_memop(uint32_t insn, uint64_t pc, struct memop *m)
{
    return BIT(insn, 26) ? dbt_decode_simd_memop(insn, pc, m) : dbt_decode_memop(insn, pc, m);
}

/* ---- Cross-unit internal entry points ---- */

/* dbt_translate.c */
void dbt_emit_tlb_check(struct xlate *x, uint64_t pc, unsigned bytes, bool write, bool in_granule,
                        bool last_ready, unsigned fail);
void dbt_emit_tlb_check_reg(struct xlate *x, uint64_t pc, unsigned addr_reg, unsigned bytes,
                            bool write, bool in_granule, bool last_ready, unsigned fail);
void dbt_emit_tlb_check_known(struct xlate *x, uint64_t pc, uint64_t addr, unsigned bytes, bool write,
                              unsigned fail);
void dbt_emit_tlb_check_known_reg(struct xlate *x, uint64_t pc, unsigned addr_reg, uint64_t addr,
                                  unsigned bytes, bool write, unsigned fail);
bool dbt_known_address(const struct xlate *x, unsigned rn, int64_t imm, unsigned bytes, uint64_t *addr);
bool dbt_emit_address_imm_reg(struct xlate *x, unsigned base, int64_t imm, unsigned bytes,
                              bool in_granule, unsigned *addr_reg);
void dbt_emit_sp_check(struct xlate *x, uint64_t pc);
void dbt_sp_moved(struct xlate *x, int64_t delta);
uint32_t dbt_branch_operand(struct xlate *x, uint32_t insn);
void dbt_affine_kill(struct xlate *x, unsigned r);
bool dbt_translate_insn(struct xlate *x, uint32_t insn, uint64_t pc);
void dbt_ro_record_same_file_flag(struct xlate *x, const struct appine_dbt_source *ro_src,
                                  uint64_t addr, unsigned bytes);

/* dbt.c helpers shared with dbt_trace.c */
void dbt_emit_stubs(struct xlate *x);
bool dbt_make_table_room(struct appine_dbt *d, unsigned nguest);
void dbt_code_changed(struct appine_dbt_thread *t, const struct appine_cpu *c, uint64_t addr);

/* dbt_trace.c */
bool dbt_trace_enabled(void);
bool dbt_trace_is_rejected_locked(const struct appine_dbt *d, uint64_t head_pc);
bool dbt_trace_block_eligible_locked(const struct appine_dbt *d, uint64_t pc, unsigned tag,
                                     const uint32_t *code);
uint32_t *dbt_trace_emit_prewarm_trampoline(struct appine_dbt *d, uint32_t **cursor,
                                            uint64_t head_pc, uint32_t *orig_target,
                                            uint16_t *next_slot, bool hinted);
uint32_t *dbt_trace_emit_bg_prewarm_trampoline(struct appine_dbt *d, uint32_t **cursor,
                                               uint32_t *limit, uint64_t head_pc,
                                               uint32_t *orig_target, uint16_t *next_slot,
                                               uint16_t slot_limit, bool hinted);
void dbt_trace_free(struct appine_dbt *d);
void dbt_trace_flush_locked(struct appine_dbt *d);
void dbt_trace_prepare_pool(struct appine_dbt *d);
void dbt_trace_on_retire(struct appine_dbt *d, const struct block *b);
void dbt_trace_on_move(struct appine_dbt *d, const struct block *b, struct block *dst);
bool dbt_trace_matches(const struct appine_dbt *d, const struct appine_mmu *mmu,
                       const struct trace_meta *m);
bool dbt_trace_invalidate_locked(struct appine_dbt *d, const struct appine_mmu *mmu,
                                 unsigned caller_tag, uint64_t first_page, uint64_t last_page,
                                 struct retire_batch *r);
bool dbt_trace_retire_outside(struct appine_dbt *d, const struct appine_dbt_source *s, size_t n,
                              struct retire_batch *r);
bool dbt_trace_retire_outside_ranges(struct appine_dbt *d, const struct shared_ranges *s,
                                     struct retire_batch *r);
bool dbt_trace_ungroup(struct appine_dbt *d, uint64_t pc, struct retire_batch *r);
static inline unsigned no_prof_bloom_bit(uint64_t pc)
{
    return (unsigned)(((pc >> 2) * GOLDEN) >> (64 - NO_PROF_BLOOM_SHIFT));
}

static inline void dbt_no_prof_bloom_add(struct appine_dbt *d, uint64_t pc)
{
    unsigned bit = no_prof_bloom_bit(pc);
    d->no_prof_bloom[bit >> 6] |= UINT64_C(1) << (bit & 63);
}

static inline bool dbt_no_prof_bloom_hit(const struct appine_dbt *d, uint64_t pc)
{
    unsigned bit = no_prof_bloom_bit(pc);
    return (d->no_prof_bloom[bit >> 6] & (UINT64_C(1) << (bit & 63))) != 0;
}

uint32_t *dbt_trace_trampoline_locked(struct appine_dbt *d, struct appine_dbt_thread *t,
                                      uint64_t head_pc, uint32_t *orig_target, uint32_t *site,
                                      uint32_t *branch, unsigned found_tag, bool fresh,
                                      bool verified_live, bool defer_sync,
                                      struct staged_profs *staged_profs);
void dbt_trace_commit_staged_locked(struct appine_dbt *d, struct staged_profs *staged_profs);
void dbt_trace_abort_staged_locked(struct appine_dbt *d, struct staged_profs *staged_profs);
uint32_t *dbt_trace_maybe_trampoline(struct appine_dbt_thread *t, uint64_t head_pc,
                                     uint32_t *orig_target, uint32_t *site, uint32_t *branch,
                                     unsigned found_tag);
enum appine_exit dbt_trace_handle_hot(struct appine_dbt_thread *t, struct appine_cpu *c,
                                      uint64_t reason);

/* dbt_group.c */
bool dbt_member_fits(const struct xlate *x, const struct memop *m, int64_t off);
int dbt_plan_group(struct xlate *x, const struct memop *lead);
unsigned dbt_grp_acquire(struct xlate *x, int slot, const struct memop *m, int64_t off,
                         bool can_reload);
void dbt_emit_member(struct xlate *x, const struct memop *m, int64_t off, unsigned base_reg,
                     uint64_t pc);
void dbt_emit_group(struct xlate *x, const struct memop *lead, uint64_t pc, int slot);

/* dbt_loop.c: returns the matched loop length in guest words, or zero */
uint32_t dbt_try_fast_loop(struct xlate *x);

/* dbt_routines.c */
void dbt_emit_routines(struct appine_dbt *d);

/* dbt_cache.c */
/* Invalidate outstanding preparations. All sequence writers hold d->lock. */
static inline void dbt_advance_inval_seq(struct appine_dbt *d)
{
    uint64_t seq = atomic_load_explicit(&d->inval_seq, memory_order_relaxed);
    atomic_store_explicit(&d->inval_seq, seq + 2, memory_order_release);
}

void dbt_drop_written(const struct appine_dbt *d);
void dbt_prefault_cache_unlocked(struct appine_dbt *d);
bool dbt_prefault_slice_unlocked(struct appine_dbt *d, size_t start_words, size_t end_words);
void dbt_sync_range(const struct appine_dbt *d, const uint32_t *start, const uint32_t *end);
void dbt_publish_link(const struct appine_dbt *d, uint32_t *site);
void dbt_sync_all(const struct appine_dbt *d, struct syncs *s);
uint32_t *dbt_veneer_lookup_locked(const struct appine_dbt *d, const uint32_t *target);
uint32_t *dbt_veneer_for_locked(struct appine_dbt *d, const uint32_t *target);
uint32_t *dbt_branch_target_locked(struct appine_dbt *d, const uint32_t *site, uint32_t *target);
bool dbt_relink_word(const struct appine_dbt *d, uint32_t *site, const uint32_t *target);
void *dbt_zalloc(size_t bytes);
void dbt_release_pages(void *p, size_t bytes);
void dbt_zfree(void *p, size_t bytes);
struct table *dbt_table_new(unsigned bits);
bool dbt_table_resize(struct appine_dbt *d, unsigned bits);
struct block *dbt_table_insert(struct appine_dbt *d, uint64_t pc, unsigned tag, uint32_t *code,
                               const void *guest, uint32_t nguest, uint32_t nhost);
void dbt_table_remove(struct appine_dbt *d, uint64_t key);
void dbt_link_block(struct appine_dbt *d, uint32_t *code, uint64_t pc, unsigned tag,
                    const struct link *links, unsigned n, const struct fresh *peers,
                    unsigned npeers, struct appine_dbt_thread *prof_t, bool self_prof,
                    bool defer_sync, struct staged_profs *staged_profs);
void dbt_link_block_raw(struct appine_dbt *d, uint32_t *code, uint64_t pc, unsigned tag,
                        const uint8_t *links_raw, unsigned n, struct appine_dbt_thread *prof_t,
                        bool self_prof, bool defer_sync, struct staged_profs *staged_profs);
void dbt_rs_reset(struct appine_dbt_thread *t);
bool dbt_compact_blocks(struct appine_dbt *d);
void dbt_flush_locked(struct appine_dbt *d);
void dbt_retire_flush(struct appine_dbt *d, struct retire_batch *r);
void dbt_kill_parked(struct appine_dbt *d, struct block *b);
bool dbt_retire_add(struct appine_dbt *d, struct retire_batch *r, struct block *b, bool park);
bool dbt_retire_pc(struct appine_dbt *d, struct retire_batch *r, uint64_t pc);
/* Whether a block or trace with `entry_tag` is affected by an invalidation from `caller_tag`
 * (0 means solo space / all tags; non-zero CodeGroup members affect only shared tag-0 entries and
 * their own private entries). */
static inline bool dbt_tag_matches_caller(unsigned entry_tag, unsigned caller_tag)
{
    return !caller_tag || !entry_tag || entry_tag == caller_tag;
}

void dbt_invalidate_locked(struct appine_dbt *d, const struct appine_mmu *mmu, unsigned caller_tag,
                           uint64_t start, uint64_t len);
void dbt_ungroup(struct appine_dbt *d, uint64_t pc, const uint32_t *site);
void dbt_recheck(struct appine_dbt *d, const struct appine_cpu *c);
void dbt_revive(struct appine_dbt *d, const struct appine_cpu *c, uint64_t pc);
uint64_t dbt_nogroup_key(const struct appine_dbt *d, uint64_t pc);
bool dbt_mapped_might_contain(uint64_t pc);
bool dbt_mapped_trace_hint_allows(const struct appine_dbt *d, uint64_t pc);
bool dbt_template_fetch(uint64_t pc, const uint32_t *src, uint32_t *words, unsigned *copied,
                        unsigned limit0, const struct appine_mmu *mmu, const struct appine_dbt *d,
                        const struct immutable_sources *imm, const struct immutable_sources *ro_imm,
                        uint64_t key, const struct regs *r, bool shared, struct prep *p,
                        uint32_t *scratch, size_t max_host, struct exec_span_view *view,
                        struct appine_dbt_stats *st);
void dbt_template_clear(bool if_full);
struct template {
    struct template *next;
    uint64_t pc;
    uint64_t key; /* grouping records used during translation (nogroup_key) */
    const struct regs *r;
    uint64_t ro_key;   /* dbt_source_id_hash of text source when ro_flags/relro != 0, else 0 */
    uint32_t ro_flags; /* HEADER_FLAG_RO_* dependencies, 0 when not .rodata-folded */
    uint16_t nguest, nhost, nrelocs, nlinks;
    uint16_t copied, remapped, memory, fallback, grouped; /* statistics, added up when copied */
    uint8_t fast_loops;
    bool shared; /* a shared block (its link stubs carry LINK_SHARED) */
    bool from_disk; /* true when imported from a persisted `.dbt` image */
    struct relro_dep relro; /* content-hashed GNU_RELRO dependency, len == 0 when absent */
    /* Guest instruction words, host instruction words, relocations, links (4 words each, see
     * struct link) */
    uint32_t words[];
};
_Static_assert(sizeof(struct template) == 96, "compact struct template header");

static inline uint64_t dbt_words_hash(const void *words, uint32_t nguest)
{
    const uint8_t *p = (const uint8_t *)words;
    uint64_t h = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < nguest; i++) {
        uint32_t w;
        memcpy(&w, p + 4 * (size_t)i, sizeof(w));
        h = (h ^ w) * UINT64_C(1099511628211);
    }
    return h;
}

/* cpu.c: populate TLB/STLB directly from an already-validated PTE without walking the radix tree. */
void *appine_tlb_fill_from_pte(struct appine_cpu *cpu, uint64_t va, uint32_t access,
                               uintptr_t pte, bool is_super);

#define RECORD_FLAG_FAST_LOOP (1u << 0)
#define RECORD_FLAG_TRACE_HEAD (1u << 1)
#define RECORD_FLAG_RO_FOLDED (1u << 2)
#define RECORD_FLAG_STARTUP (1u << 3)
#define RECORD_FLAG_RELRO_FOLDED (1u << 4)
#define RECORD_FLAG_ANY_RO (RECORD_FLAG_RO_FOLDED | RECORD_FLAG_RELRO_FOLDED)
#define RECORD_FLAGS_MASK                                                                   \
    (RECORD_FLAG_FAST_LOOP | RECORD_FLAG_TRACE_HEAD | RECORD_FLAG_RO_FOLDED |               \
     RECORD_FLAG_STARTUP | RECORD_FLAG_RELRO_FOLDED)

struct dbt_disk_record {
    uint64_t pc;
    uint32_t nguest, nhost, nrelocs, nlinks;
    uint32_t copied, remapped, memory, fallback, grouped, flags;
};
_Static_assert(sizeof(struct dbt_disk_record) == 48, "disk record layout");

/* Output of one dbt_mapped_stage_direct() call (in-place staging from a verified mapped `.dbt`
 * image straight into d->cache). */
struct mapped_stage_out {
    struct dbt_disk_record rec;
    uint32_t *code;
    uint64_t follow[2];
    unsigned nfollow;
    bool linked;
    bool need_flush;
};

struct mapped_template_image;

bool dbt_mapped_stage_locked(struct appine_dbt *d, struct appine_dbt_thread *t,
                             const struct appine_mmu *mmu, const struct immutable_sources *imm,
                             const struct immutable_sources *ro_imm, uint64_t pc,
                             struct exec_span_view *view, size_t *cursor, bool is_main,
                             size_t max_words, size_t arena_limit, size_t max_guest, bool alone,
                             struct staged_profs *staged_profs,
                             const struct mapped_template_image **hint_m, struct prep *out_prep,
                             struct mapped_stage_out *out);

#define MAX_MAPPED_TEMPLATE_IMAGES 32

/* Pack a 5-bit hash tag alongside the 4-byte-aligned record offset (27 bits, up to 512 MiB)
 * inside each uint32_t slot so open-addressed collisions reject 96.9% of non-matching probes in
 * L1/L2 without touching the mmap'd `.dbt` file. Since valid offsets start at >= 128, packed
 * entries are always non-zero (0 remains the empty sentinel). */
#define MAPPED_SLOT_OFF_BITS 27u
#define MAPPED_SLOT_TAG_BITS (32u - MAPPED_SLOT_OFF_BITS)
#define MAPPED_SLOT_OFF_MASK ((1u << MAPPED_SLOT_OFF_BITS) - 1u)
#define MAPPED_SLOT_TAG_MASK (~MAPPED_SLOT_OFF_MASK)
_Static_assert(APPINE_DBT_DISK_MAX_BYTES <= (UINT64_C(1) << (MAPPED_SLOT_OFF_BITS + 2)),
               "mapped slot 27-bit word offset must cover APPINE_DBT_DISK_MAX_BYTES");

/* 2-hash 1024-bit Bloom filter of RECORD_FLAG_TRACE_HEAD PCs in a mapped `.dbt` image (128 B).
 * Mirrors dbt_disk.c prewarm's hinted-trace-head policy (engine/dbt-opt D2): when a mapped `.dbt`
 * image carries trace-head hints, cold backward edges outside the filter skip trampoline creation,
 * preventing 25k+ cold startup trampolines from thrashing d->prof and burning code-cache space. */
#define MAPPED_HINT_BLOOM_SHIFT 10u
#define MAPPED_HINT_BLOOM_BITS (1u << MAPPED_HINT_BLOOM_SHIFT)
#define MAPPED_HINT_BLOOM_WORDS (MAPPED_HINT_BLOOM_BITS / 64u)

static inline void dbt_mapped_hint_bits(uint64_t pc, unsigned *b0, unsigned *b1)
{
    uint64_t h = (pc >> 2) * GOLDEN;
    *b0 = (unsigned)(h >> (64 - MAPPED_HINT_BLOOM_SHIFT));
    *b1 = (unsigned)((h >> (64 - 2 * MAPPED_HINT_BLOOM_SHIFT)) & (MAPPED_HINT_BLOOM_BITS - 1u));
}

static inline void dbt_mapped_hint_add(uint64_t bloom[MAPPED_HINT_BLOOM_WORDS], uint64_t pc)
{
    unsigned b0, b1;
    dbt_mapped_hint_bits(pc, &b0, &b1);
    bloom[b0 >> 6] |= UINT64_C(1) << (b0 & 63);
    bloom[b1 >> 6] |= UINT64_C(1) << (b1 & 63);
}

struct mapped_template_image {
    _Atomic uint32_t refs; /* 1 for templates.mapped[] slot + 1 per retained bg prewarmer */
    const uint8_t *base;
    size_t len;
    size_t map_len;
    bool owns_mmap;
    bool has_trace_hints;
    struct appine_dbt_source source;
    const struct regs *r;
    uint32_t *slots;
    size_t slot_mask;
    size_t slots_bytes;
    unsigned slot_shift;
    unsigned entries;
    unsigned startup_entries;
    uint32_t ro_flags;
    struct relro_dep relro;
    uint64_t source_start;
    uint64_t source_end;
    uint64_t trace_hint_bloom[MAPPED_HINT_BLOOM_WORDS];
};

static inline uint64_t dbt_mapped_pc_hash(uint64_t pc)
{
    return (pc >> 2) * GOLDEN;
}

static inline size_t dbt_mapped_slot_index(uint64_t hash, unsigned slot_shift)
{
    return (size_t)(hash >> slot_shift);
}

static inline uint32_t dbt_mapped_slot_tag(uint64_t hash)
{
    return (uint32_t)(hash & ((1u << MAPPED_SLOT_TAG_BITS) - 1u)) << MAPPED_SLOT_OFF_BITS;
}

static inline bool dbt_mapped_slot_has_tag(uint32_t entry, uint32_t tag)
{
    return (entry & MAPPED_SLOT_TAG_MASK) == tag;
}

static inline uint32_t dbt_mapped_slot_pack(size_t rec_off, uint32_t tag)
{
    return tag | (uint32_t)(rec_off >> 2);
}

static inline size_t dbt_mapped_slot_off(uint32_t entry)
{
    return (size_t)(entry & MAPPED_SLOT_OFF_MASK) << 2;
}

extern const struct regs dbt_reg_sets[];
bool dbt_templates_empty(void);
size_t dbt_templates_used(void);
bool dbt_template_bucket_nonempty(uint64_t pc);
bool dbt_template_has_candidate(uint64_t pc);
pthread_mutex_t *dbt_template_lock_shard(uint64_t pc);
void dbt_template_unlock_shard(pthread_mutex_t *lock);
void dbt_template_lock_all(void);
void dbt_template_unlock_all(void);
bool dbt_disk_find_template(uint64_t pc, const uint32_t *guest, uint32_t nguest,
                            const struct regs *r, uint64_t ro_key, struct dbt_disk_record *out_rec,
                            const uint8_t **out_words, uint32_t *out_ro_flags,
                            struct relro_dep *out_relro);
bool dbt_disk_find_template_by_hash(uint64_t pc, uint32_t nguest, uint64_t words_hash,
                                    const struct regs *r, uint64_t ro_key, bool want_fast_loop,
                                    struct dbt_disk_record *out_rec, const uint8_t **out_words,
                                    uint32_t *out_ro_flags, struct relro_dep *out_relro);
int dbt_template_publish_mapped(struct mapped_template_image *img, uint64_t expected_gen,
                                uint64_t *out_gen);
struct mapped_template_image *dbt_mapped_retain(const struct appine_dbt_source *source,
                                                const struct regs *r);
void dbt_mapped_release(struct mapped_template_image *m);
bool dbt_mapped_lookup_record(const struct mapped_template_image *m, uint64_t pc,
                              struct dbt_disk_record *out_rec, const uint8_t **out_words);
bool dbt_template_mark_from_disk(uint64_t pc, const void *guest, uint32_t nguest,
                                 const struct regs *r, bool want_fast_loop, uint64_t ro_key,
                                 uint32_t ro_flags, const struct relro_dep *relro);
bool dbt_template_has_exact(uint64_t pc, const void *guest, uint32_t nguest,
                            const struct regs *r, bool want_fast_loop, uint64_t ro_key,
                            uint32_t ro_flags, const struct relro_dep *relro);
void *dbt_disk_reserve_templates(size_t bytes);
bool dbt_disk_templates_fit(size_t bytes);
void dbt_publish_template(struct template *t);
void dbt_template_trim(void);
void dbt_template_trim_anon(void);
void dbt_template_store(uint64_t pc, const uint32_t *guest, uint32_t nguest, uint64_t key,
                        const struct xlate *x, const struct appine_dbt_stats *before,
                        const struct link *links, unsigned nlinks);
void dbt_perf_map(const void *code, size_t bytes, uint64_t pc);
void dbt_flushed_save_locked(struct appine_dbt *d);
void dbt_flushed_free_locked(struct appine_dbt *d);
void dbt_flushed_invalidate_range_locked(struct appine_dbt *d, uint64_t first_page,
                                         uint64_t last_page);
void dbt_flushed_invalidate_pc_locked(struct appine_dbt *d, uint64_t pc);
void dbt_flushed_retire_outside_locked(struct appine_dbt *d, const struct shared_ranges *ranges,
                                       const struct appine_dbt_source *s, size_t n);

#endif /* DBT_SUPPORTED */

/* Test hooks linked by engine unit tests (core/engine/tests/dbt.rs and dbt/disk.rs). */
bool appine_dbt_tier0_base_defined(uint32_t insn);
uint64_t appine_dbt_disk_checksum_for_test(const uint8_t *buf, size_t len);
void appine_dbt_force_capacity_flush_for_test(struct appine_dbt *dbt);

#endif /* APPINE_ENGINE_DBT_INTERNAL_H */
