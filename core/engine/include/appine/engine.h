/*
 * The Appine engine's public interface (design doc §13.1, the engine and engine/mmu maps).
 *
 * The engine only executes guest instructions and the soft-MMU fast path. On svc, a memory access
 * failure, an undefined instruction or brk, appine_cpu_run() returns an exit reason; the kernel
 * layer (Rust) handles it and calls appine_cpu_run() again to continue.
 *
 * Threading model: a struct appine_cpu can be run by only one thread; apart from
 * appine_cpu_kick(), no function is thread-safe. Several cpus can share one mmu and run at the
 * same time: the page table may be modified while it is being walked, but the caller must
 * serialize the modifications themselves. After unmapping or lowering permissions, the caller
 * must make every cpu using that mmu call appine_cpu_tlb_flush(), and must not free the unmapped
 * host memory before they all have.
 */
#ifndef APPINE_ENGINE_H
#define APPINE_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define APPINE_PAGE_SHIFT 12
#define APPINE_PAGE_SIZE (UINT64_C(1) << APPINE_PAGE_SHIFT)
#define APPINE_VA_BITS 48
#define APPINE_TLB_ENTRIES 4096 /* data TLB, direct-mapped */
#define APPINE_ITLB_ENTRIES 512 /* instruction-fetch TLB, used only by Tier 0 */
#define APPINE_STLB_ENTRIES 1024 /* 2 MiB superpage data TLB, direct-mapped (2 GiB) */

/* Page permissions, with the same values as Linux's PROT_* */
enum {
    APPINE_PROT_READ = 1u << 0,
    APPINE_PROT_WRITE = 1u << 1,
    APPINE_PROT_EXEC = 1u << 2,
};

/* Memory access type, for fault reporting */
enum appine_access {
    APPINE_ACCESS_READ = 1,
    APPINE_ACCESS_WRITE = 2,
    APPINE_ACCESS_EXEC = 3,
};

enum appine_fault_kind {
    APPINE_FAULT_PAGE = 1,     /* unmapped or wrong permissions; corresponds to SIGSEGV */
    /* the PC, or a data access that requires alignment, is misaligned; corresponds to SIGBUS */
    APPINE_FAULT_ALIGN = 2,
    /* SP misaligned when used as the base (fault_addr = SP); corresponds to SIGBUS */
    APPINE_FAULT_SP_ALIGN = 3,
    /* the access hit a hardware watchpoint (fault_addr = start of the access); corresponds to
     * SIGTRAP */
    APPINE_FAULT_WATCH = 4,
    /* the pc hit a hardware breakpoint (fault_addr = pc); corresponds to SIGTRAP */
    APPINE_FAULT_BREAK = 5,
};

/* Guest exceptions and interrupts (SVC, UNDEF, BRK, FAULT, KICK) clear the local exclusive
 * monitor before returning to the caller. */
enum appine_exit {
    /* used only by appine_cpu_exec_insn() and appine_cpu_step(): the instruction completed
     * normally */
    APPINE_EXIT_NONE = 0,
    APPINE_EXIT_SVC = 1,   /* pc already points at the next instruction, exit_info = imm16 */
    APPINE_EXIT_UNDEF = 2, /* pc points at the instruction, exit_info = instruction encoding */
    APPINE_EXIT_BRK = 3,   /* pc points at the instruction, exit_info = imm16 */
    /* pc points at the faulting instruction, the fault_* fields are valid, and the instruction
     * had no side effects */
    APPINE_EXIT_FAULT = 4,
    APPINE_EXIT_KICK = 5,  /* interrupted by appine_cpu_kick(); pending already cleared */
    /* ic ivau: pc already points at the next instruction, fault_addr = its address (tag
     * removed) */
    APPINE_EXIT_CODE = 6,
    /* A bug in the engine itself made the host receive SIGSEGV, SIGBUS or SIGILL (only after
     * appine_fault_guard_install()): guest state cannot be trusted and the caller should end this
     * guest process. Details from appine_host_fault_last(); the Tier 1 instance is already
     * poisoned, and appine_dbt_free() releases it directly */
    APPINE_EXIT_HOST_FAULT = 7,
};

/*
 * Data TLB entry: host address = guest address + addend. tag and addend are stored next to each
 * other, and Tier 1's generated code loads both with one ldp. tag holds the inverted guest page
 * number, and 0 means invalid: zeroed memory is an empty TLB that need not be written entry by
 * entry (so untouched pages take no memory either).
 */
struct appine_tlb_entry {
    uint64_t tag_read; /* ~guest page number; 0 means invalid */
    uint64_t addend_read;
    uint64_t tag_write;
    uint64_t addend_write;
};

/*
 * Hardware watchpoint (ptrace's NT_ARM_HW_WATCH): hits when any byte in [lo, hi) is accessed with
 * a kind in type (APPINE_WATCH_*); the instruction is not executed.
 */
#define APPINE_WATCH_LOAD 1u
#define APPINE_WATCH_STORE 2u
#define APPINE_HW_SLOTS 16
struct appine_watch {
    uint64_t lo, hi;
    uint32_t type;
    uint32_t reserved;
};

/* Instruction-fetch TLB entry, used only by Tier 0's instruction fetch (Tier 1's translation
 * reads guest code through the page table) */
struct appine_itlb_entry {
    uint64_t tag;
    uint64_t addend;
};

struct appine_mmu;

/*
 * Guest CPU state. The Rust side mirrors the layout field by field (core/engine/src/lib.rs);
 * changes must be made in both, and are checked by appine_cpu_layout_check().
 */
struct appine_cpu {
    /* Tier 1's generated code reads and writes the fields before tlb directly with ldr/str
     * immediate offsets */
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t nzcv; /* only bits 31..28 are used */
    uint64_t fpcr;
    uint64_t fpsr;
    uint64_t tpidr_el0;
    /* x0 restored when a syscall restarts (the kernel/signal map), maintained by the kernel
     * layer */
    uint64_t orig_x0;
    uint64_t fault_addr;
    uint32_t fault_access; /* enum appine_access */
    uint32_t fault_kind;   /* enum appine_fault_kind */
    uint32_t exit_info;
    /* Tier 1: odd means a lock-free lookup of the translation table is in progress (dbt.c's
     * table_lookup) */
    uint32_t dbt_lookup_seq;
    /* accessed only atomically; 64 bits so that Tier 1 can read it with one ldr */
    uint64_t pending;
    struct appine_mmu *mmu;
    /* Exclusive monitor (LDXR/STXR): the recorded address, size and loaded value */
    uint64_t excl_addr;
    uint64_t excl_value[2];
    uint32_t excl_size; /* 0 means no exclusive mark */
    /* Tier 1: the tag of the thread's address space in the group sharing translations (dbt.c's
     * TAG_SHIFT) */
    uint32_t dbt_tag;
    /* The following fields are used internally by Tier 1 */
    uint32_t dbt_fp_loaded; /* non-zero while host V0–V31/FPCR/FPSR hold guest state */
    /* Active hardware watchpoint count (kept before tlb for 1-instruction Tier 1 checks);
     * watchpoints themselves are in watch[] below */
    uint32_t nwatch;
    uint64_t dbt_site;
    void *dbt_jump_cache; /* private CPU allocation and jump-cache ownership marker */
    void *dbt_rs; /* top of the shadow return stack (a 1 KB-aligned ring in the Tier 1 instance) */
    /* The page recorded by Tier 1's ic ivau whose translations are not invalidated yet (0 means
     * none): appine_dbt_run() invalidates it in place at the next dsb or isb, and the caller
     * collects it at other exits; also aligns tlb to 16 bytes */
    uint64_t ivau_page;
    /* Host base addresses of several access groups, kept by Tier 1 while a block runs (dbt.c's
     * plan_group) */
    uint64_t dbt_groups[8];
    /* Tier 1 addresses entries as "ldp [cpu + index * 32 + offset]", so the offset of tlb must
     * not exceed the range of ldp's immediate */
    struct appine_tlb_entry tlb[APPINE_TLB_ENTRIES];
    struct appine_itlb_entry itlb[APPINE_ITLB_ENTRIES];
    uint64_t v[32][2]; /* V0–V31, low 64 bits first */
    /* tlb entries that were filled; flushing only handles these */
    uint64_t tlb_used[APPINE_TLB_ENTRIES / 64];
    /* Hardware breakpoints and watchpoints (ptrace's NT_ARM_HW_BREAK, NT_ARM_HW_WATCH): the first
     * nbrk, nwatch entries of brk and watch are valid. Only Tier 0 checks them: a thread with
     * breakpoints runs only in Tier 0; with watchpoints, watched pages stay out of tlb
     * (appine_tlb_fill), and Tier 1 falls back to Tier 0 when accessing them. tlb must be flushed
     * after the watchpoints change */
    uint32_t nbrk;
    /* PSTATE.DIT (0 or 1): read and written by MSR and MRS DIT; bit 24 of pstate in signal frames
     * and ptrace. When entering guest code the host thread's DIT follows it (appine_sync_dit) */
    uint32_t dit;
    uint64_t brk[APPINE_HW_SLOTS];
    struct appine_watch watch[APPINE_HW_SLOTS];
    /* 2 MiB superpage data TLB, populated from L2 superpage entries when nwatch == 0 and flushed
     * via stlb_used alongside tlb; 4 KB-aligned so generated code addresses it in one add */
    uint64_t stlb_used[APPINE_STLB_ENTRIES / 64];
    /* itlb entries that were filled; flushing only handles these (fits in existing alignment
     * padding before stlb without changing stlb's offset or sizeof(struct appine_cpu)) */
    uint64_t itlb_used[APPINE_ITLB_ENTRIES / 64];
    _Alignas(4096) struct appine_tlb_entry stlb[APPINE_STLB_ENTRIES];
};

/* ---- Guest-visible CPU features (the engine map), with the same values as Linux's HWCAP_* ---- */

#define APPINE_HWCAP_FP (UINT64_C(1) << 0)
#define APPINE_HWCAP_ASIMD (UINT64_C(1) << 1)
#define APPINE_HWCAP_AES (UINT64_C(1) << 3)
#define APPINE_HWCAP_PMULL (UINT64_C(1) << 4)
#define APPINE_HWCAP_SHA1 (UINT64_C(1) << 5)
#define APPINE_HWCAP_SHA2 (UINT64_C(1) << 6)
#define APPINE_HWCAP_CRC32 (UINT64_C(1) << 7)
#define APPINE_HWCAP_ATOMICS (UINT64_C(1) << 8)
#define APPINE_HWCAP_FPHP (UINT64_C(1) << 9)
#define APPINE_HWCAP_ASIMDHP (UINT64_C(1) << 10)
#define APPINE_HWCAP_CPUID (UINT64_C(1) << 11)
#define APPINE_HWCAP_ASIMDRDM (UINT64_C(1) << 12)
#define APPINE_HWCAP_JSCVT (UINT64_C(1) << 13)
#define APPINE_HWCAP_FCMA (UINT64_C(1) << 14)
#define APPINE_HWCAP_LRCPC (UINT64_C(1) << 15)
#define APPINE_HWCAP_DCPOP (UINT64_C(1) << 16)
#define APPINE_HWCAP_SHA3 (UINT64_C(1) << 17)
#define APPINE_HWCAP_ASIMDDP (UINT64_C(1) << 20)
#define APPINE_HWCAP_SHA512 (UINT64_C(1) << 21)
#define APPINE_HWCAP_ASIMDFHM (UINT64_C(1) << 23)
#define APPINE_HWCAP_DIT (UINT64_C(1) << 24)
#define APPINE_HWCAP_ILRCPC (UINT64_C(1) << 26)
#define APPINE_HWCAP_FLAGM (UINT64_C(1) << 27)
#define APPINE_HWCAP_SB (UINT64_C(1) << 29)

/* AT_HWCAP2 bits, with the same values as Linux's HWCAP2_* */
#define APPINE_HWCAP2_DCPODP (UINT64_C(1) << 0)
#define APPINE_HWCAP2_FLAGM2 (UINT64_C(1) << 7)
#define APPINE_HWCAP2_FRINT (UINT64_C(1) << 8)
#define APPINE_HWCAP2_I8MM (UINT64_C(1) << 13)
#define APPINE_HWCAP2_BF16 (UINT64_C(1) << 14)
#define APPINE_HWCAP2_ECV (UINT64_C(1) << 19)

/* The AT_HWCAP advertised to the guest: host support ∩ implemented by Tier 0 ∩ the whitelist */
uint64_t appine_guest_hwcap(void);

/* The AT_HWCAP2 advertised to the guest, by the same rule */
uint64_t appine_guest_hwcap2(void);

/* The synthetic generic ARMv8 MIDR_EL1 the guest reads (never the host's microarchitecture ID) */
uint64_t appine_guest_midr(void);

/* FPCR bits writable by the guest (AHP, DN, FZ, RMode and, with FP16, FZ16) */
uint64_t appine_fpcr_write_mask(void);

/* ---- soft-MMU page table (the engine/mmu map) ---- */

enum {
    APPINE_OK = 0,
    /* argument not 4K-aligned, beyond the 48-bit address space, or invalid permission bits */
    APPINE_EINVAL = -1,
    APPINE_ENOMEM = -2, /* page table allocation failed; pages already done keep the new mapping */
};

struct appine_mmu *appine_mmu_new(void);
void appine_mmu_free(struct appine_mmu *mmu);
/* Total bytes of allocated page tables (root, intermediate, active and retired L3 tables) */
uint64_t appine_mmu_table_bytes(const struct appine_mmu *mmu);

/*
 * Maps guest [gva, gva + len) to host [host, host + len), replacing existing mappings. gva, host
 * and len must all be 4K-aligned. The caller owns the host memory, which must stay valid while the
 * mapping exists.
 */
int appine_mmu_map(struct appine_mmu *mmu, uint64_t gva, void *host, uint64_t len, uint32_t prot);
/* Same as appine_mmu_map, but pages with existing entries (including ones with permission 0) stay
 * unchanged: on-demand filling */
int appine_mmu_fill(struct appine_mmu *mmu, uint64_t gva, void *host, uint64_t len, uint32_t prot);
/* Demote partially covered superpages without changing any translations. */
int appine_mmu_prepare_unmap(struct appine_mmu *mmu, uint64_t gva, uint64_t len);
int appine_mmu_unmap(struct appine_mmu *mmu, uint64_t gva, uint64_t len);
/*
 * Unmaps [gva, gva + len) without allocating page tables: partially covered 2 MiB superpages are
 * cleared whole instead of demoted. If non-NULL, out_start/out_end receive the range actually
 * cleared (widened only where a superpage was cleared whole). Never returns APPINE_ENOMEM.
 */
int appine_mmu_unmap_noalloc(struct appine_mmu *mmu, uint64_t gva, uint64_t len,
                             uint64_t *out_start, uint64_t *out_end);
/* Changes only the permissions of existing entries (possibly to 0: the host page is kept but
 * cannot be accessed); pages without entries stay unchanged */
int appine_mmu_protect(struct appine_mmu *mmu, uint64_t gva, uint64_t len, uint32_t prot);
/* Moves the existing entries in [from, from + len) unchanged to the same positions starting at to,
 * clearing the originals; the two ranges must not overlap */
int appine_mmu_move(struct appine_mmu *mmu, uint64_t from, uint64_t to, uint64_t len);
/* The first page in [gva, end) with an entry (including ones with permission 0); end if none */
uint64_t appine_mmu_next_present(const struct appine_mmu *mmu, uint64_t gva, uint64_t end);

/*
 * Looks up the host pointer for a guest address (including the offset in the page). Every
 * permission in required_prot must be present, otherwise NULL is returned; 0 means only an
 * accessible entry is required (ones with permission 0 do not count).
 */
void *appine_mmu_translate(const struct appine_mmu *mmu, uint64_t gva, uint32_t required_prot);

/* ---- CPU ---- */

/*
 * Allocates and initializes a cpu (NULL on failure); release it with appine_cpu_free(). The TLB in
 * the struct is over a hundred KB, so it is allocated with mmap and unused pages take no memory.
 */
struct appine_cpu *appine_cpu_new(struct appine_mmu *mmu);
void appine_cpu_free(struct appine_cpu *cpu);

/* Clears all state and binds mmu (may be NULL, in which case every memory access fails) */
void appine_cpu_init(struct appine_cpu *cpu, struct appine_mmu *mmu);
void appine_cpu_tlb_flush(struct appine_cpu *cpu);

/* Executes from cpu->pc until the kernel layer is needed */
enum appine_exit appine_cpu_run(struct appine_cpu *cpu);

/* Executes the given instruction at cpu->pc (without fetching), for the lockstep tests */
enum appine_exit appine_cpu_exec_insn(struct appine_cpu *cpu, uint32_t insn);

/* Executes the instruction at cpu->pc under the interpreter (ptrace single-step), ignoring
 * pending */
enum appine_exit appine_cpu_step(struct appine_cpu *cpu);

/* May be called from any thread: makes appine_cpu_run() return APPINE_EXIT_KICK at the next
 * instruction boundary */
void appine_cpu_kick(struct appine_cpu *cpu);

/* ---- Host-side fault guard (the engine map, design doc §12 item 5) ---- */

/* A fault signal received by the host (APPINE_EXIT_HOST_FAULT) */
struct appine_host_fault {
    int32_t signo;
    int32_t code;  /* si_code */
    uint64_t addr; /* si_addr: a host address */
    uint64_t pc;   /* the faulting host instruction */
};

/*
 * Installs the host's SIGSEGV, SIGBUS and SIGILL handlers; may be called repeatedly. Afterwards
 * these faults during appine_cpu_run() or appine_dbt_run() become APPINE_EXIT_HOST_FAULT; other
 * faults first write a one-line report to stderr and are then passed to the original handling (on
 * Android, debuggerd produces a tombstone from it).
 */
void appine_fault_guard_install(void);

/* Details of the current thread's latest APPINE_EXIT_HOST_FAULT */
void appine_host_fault_last(struct appine_host_fault *out);

/* Checks the struct layout mirrored on the Rust side; returns 1 when it matches */
int appine_cpu_layout_check(size_t size, size_t off_x, size_t off_pc, size_t off_tpidr,
                            size_t off_pending, size_t off_mmu, size_t off_jump_cache,
                            size_t off_tlb, size_t off_v, size_t off_stlb);

/* ---- Tier 1: a same-ISA pass-through DBT (the engine/dbt and engine/dbt-cache maps) ---- */

struct appine_dbt;

/* Translation and run statistics */
struct appine_dbt_stats {
    uint64_t blocks;         /* blocks translated */
    uint64_t insns;          /* guest instructions translated */
    uint64_t insns_copied;   /* copied verbatim */
    uint64_t insns_remapped; /* involve a stolen register or SP, rewritten before execution */
    uint64_t insns_memory;   /* memory access instructions rewritten into the TLB fast path */
    uint64_t insns_fallback; /* instructions handed to Tier 0 (static count) */
    uint64_t exits_chain;    /* exits to the dispatcher at run time, by reason */
    uint64_t exits_lookup;
    uint64_t exits_interp;
    uint64_t exits_svc;
    uint64_t exits_kick;
    uint64_t flushes;
    uint64_t invalidated;   /* blocks invalidated by appine_dbt_invalidate() */
    uint64_t blocks_shared; /* blocks among blocks obtained by copying a translation template */
    uint64_t insns_grouped; /* of insns_memory, those sharing one TLB check with an earlier one */
    uint64_t ungrouped;     /* times a shared check failed and it was retranslated ungrouped */
    uint64_t fast_loops;    /* blocks compiled with a strip-mined in-page fast loop */
    uint64_t traces;        /* hot multi-block traces compiled */
};

/*
 * The Tier 1 translations of one address space (code cache, translation table): shared by all
 * threads in that address space; each thread attaches with appine_dbt_attach() to get its own part
 * (shadow return stack, translation workspace, statistics) and runs with it. Returns NULL when the host is not
 * aarch64 Linux. appine_dbt_free() is called after every thread has detached; the instance goes
 * back to the pool, and when there are not many translations they are kept and checked block by
 * block before the next user runs. `key` distinguishes programs (0 means no distinction):
 * appine_dbt_new() first takes back translations left under the same key. `regs` selects which
 * host registers the translated code takes for itself (enum appine_dbt_regs); it only affects
 * speed.
 *
 * appine_dbt_run() handles ic ivau in place: it invalidates the page recorded in ivau_page at the
 * next dsb or isb, and the page of an ic ivau it hands to Tier 0 as soon as Tier 0 runs it.
 * Otherwise translations never invalidate themselves: after APPINE_EXIT_CODE, after an exit that
 * leaves ivau_page set, or after an executable mapping is torn down or changes permissions, the
 * caller must call appine_dbt_invalidate() or appine_dbt_flush() (once per address space, through
 * any one attached thread).
 */
enum appine_dbt_regs {
    APPINE_DBT_REGS_DEFAULT, /* x16, x17, x26–x28: rarely used in compiler-generated code */
    /* x21–x25: Go programs use x16 and x26–x28 heavily and these hardly at all */
    APPINE_DBT_REGS_GO,
};
struct appine_dbt *appine_dbt_new(uint64_t key, enum appine_dbt_regs regs);
/*
 * Creates a Direct-Arena-enabled instance whose Tier 1 loads and stores lower directly against
 * `[arena_base, arena_base + 32 GiB)` (passing `arena_base == 0` is identical to appine_dbt_new()).
 *
 * Safety contract: when `arena_base != 0`, the caller MUST reserve 64 KiB `PROT_NONE` guard bands
 * at `[arena_base - 64 KiB, arena_base)` and `[arena_base + 32 GiB, arena_base + 32 GiB + 64 KiB)`
 * and keep the entire `[arena_base - 64 KiB, arena_base + 32 GiB + 64 KiB)` virtual address span
 * reserved for the lifetime of Tier 1 execution against the instance.
 */
struct appine_dbt *appine_dbt_new_arena(uint64_t key, enum appine_dbt_regs regs,
                                        uint64_t arena_base);
uint64_t appine_dbt_arena_base(const struct appine_dbt *dbt);
void appine_dbt_free(struct appine_dbt *dbt, uint64_t key);
/* Releases pooled instances, spare thread workspaces and resident translation-template pages */
void appine_dbt_trim(void);
/* Releases only the anonymous translation-template arena and bucket/tag index via MADV_DONTNEED,
 * keeping zero-copy mapped `.dbt` images and `appine_dbt_template_generation()` intact. */
void appine_dbt_trim_anon_templates(void);
/* Reports current anonymous template arena bytes (`*out_anon_bytes`) and the monotonic count of
 * newly published anonymous templates (`*out_stores`, either pointer may be NULL). */
void appine_dbt_template_stats(size_t *out_anon_bytes, uint64_t *out_stores);
uint64_t appine_dbt_template_generation(void);
/*
 * Unmaps the pages of every instance's code cache written through the writable view (the one used
 * for writing in the W^X double mapping), keeping the content: the host counts RSS per mapping,
 * and pages touched through both views count twice. The caller calls it periodically (the kernel
 * layer's timer thread, once a second); any thread may call it
 */
void appine_dbt_unmap_written(void);
/* How many bytes in total were written through the writable view and not yet unmapped (they count
 * twice in the host's RSS) */
uint64_t appine_dbt_written_bytes(void);

/*
 * A mapping that translations come from: a guest address range, and an identity given by the
 * caller (the file and its version) from which identical content can be concluded. Two mappings
 * with the same identity always have the same content; the caller guarantees it.
 */
struct appine_dbt_source {
    uint64_t start, len;
    uint64_t id[5];
};

/* Version 1 disk images contain executable host instructions. Import, prewarm, merge, and any
 * non-NULL `base` passed to export require immutable images from a trusted engine cache. Format
 * validation checks integrity and compatibility. */
#define APPINE_DBT_DISK_MAX_BYTES (512u << 20)
void appine_dbt_cache_fingerprint(enum appine_dbt_regs regs, uint64_t out[4]);
size_t appine_dbt_image_entries(const uint8_t *buf, size_t len);
size_t appine_dbt_block_count(const struct appine_dbt *dbt);
bool appine_dbt_has_blocks(const struct appine_dbt *dbt);
size_t appine_dbt_source_block_count(struct appine_dbt *dbt, const struct appine_dbt_source *source);
void appine_dbt_source_block_counts(struct appine_dbt *dbt, const struct appine_dbt_source *sources,
                                    size_t *counts, size_t count);
void appine_dbt_source_persist_counts(struct appine_dbt *dbt,
                                      const struct appine_dbt_source *sources,
                                      size_t *total_counts, size_t *new_counts, size_t count);
/* Marks live and capacity-flushed tag-0 blocks in `source` whose exact `(pc, guest words)` appear
 * in the currently mapped `.dbt` template image as `from_disk = 1`. Returns the number marked. */
size_t appine_dbt_mark_source_from_disk(struct appine_dbt *dbt,
                                        const struct appine_dbt_source *source);
bool appine_dbt_source_has_blocks(struct appine_dbt *dbt, const struct appine_dbt_source *source);
int appine_dbt_export_source(struct appine_dbt *dbt, const struct appine_dbt_source *source,
                             const uint8_t *base, size_t base_len, size_t min_blocks,
                             size_t min_host_bytes, uint8_t **out_buf, size_t *out_len);
int appine_dbt_export_new_source(struct appine_dbt *dbt, const struct appine_dbt_source *source,
                                 size_t min_blocks, size_t min_host_bytes, uint8_t **out_buf,
                                 size_t *out_len);
int appine_dbt_merge_images(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
                            const struct appine_dbt_source *source, enum appine_dbt_regs regs,
                            uint8_t **out_buf, size_t *out_len);
int appine_dbt_import_templates(const uint8_t *buf, size_t len, const struct appine_dbt_source *source,
                                enum appine_dbt_regs regs, size_t *out_loaded);
/*
 * Validates an immutable `.dbt` image in a single pass (streaming XXH64 + record validation +
 * open-addressed PC offset index) outside all template locks, then publishes it zero-copy into the
 * process-global mapped template store.
 *
 * Returns 0 (APPINE_OK) on success, 1 when `expected_gen != UINT64_MAX` and the template
 * generation changed during validation (e.g. concurrent OOM trim), APPINE_EINVAL (-1) on
 * validation failure, or APPINE_ENOMEM (-2) on index allocation failure.
 *
 * On APPINE_OK with `*out_loaded > 0` and `owns_mmap == true`, ownership of `(buf, map_len)`
 * transfers to the engine (released via munmap on replacement, fault clear, or trim). On any
 * non-OK return or `*out_loaded == 0`, the caller retains ownership.
 */
int appine_dbt_import_mapped_templates(const uint8_t *buf, size_t len, size_t map_len,
                                       bool owns_mmap, const struct appine_dbt_source *source,
                                       enum appine_dbt_regs regs, uint64_t expected_gen,
                                       size_t *out_loaded, uint64_t *out_gen);
int appine_dbt_mmap_ro(int fd, size_t len, uint8_t **out_buf, size_t *out_map_len);
void appine_dbt_munmap_ro(void *buf, size_t map_len);
int appine_dbt_validate_image(const uint8_t *buf, size_t len,
                              const struct appine_dbt_source *source, enum appine_dbt_regs regs);
int appine_dbt_prewarm_source(struct appine_dbt *dbt, const struct appine_mmu *mmu,
                              const uint8_t *buf, size_t len, const struct appine_dbt_source *source,
                              size_t *out_installed);
int appine_dbt_prewarm_validated(struct appine_dbt *dbt, const struct appine_mmu *mmu,
                                 const uint8_t *buf, size_t len,
                                 const struct appine_dbt_source *source, size_t *out_installed);
/*
 * Background-prewarms startup-tagged blocks from an already-imported mapped `.dbt` template image
 * matching `source` into `dbt`, up to a cumulative per-`dbt` ceiling of `max_host_bytes` of host
 * code since the last flush. Requires `source` to be registered and untainted in `dbt`'s immutable
 * sources (no `mmu` pointer or BKL needed). Stages, intra-links, and icache-syncs outside
 * `dbt->lock` while pinning against `flush_world`.
 */
int appine_dbt_prewarm_mapped(struct appine_dbt *dbt, const struct appine_dbt_source *source,
                              size_t max_host_bytes, size_t *out_installed);
/* Requests any in-flight appine_dbt_prewarm_mapped() on `dbt` to abort promptly. */
void appine_dbt_cancel_bg_prewarm(struct appine_dbt *dbt);
/* Closes the startup-tagging window on `dbt` so newly translated blocks are not tagged
 * RECORD_FLAG_STARTUP (reset on pool reuse in appine_dbt_new). */
void appine_dbt_seal_startup(struct appine_dbt *dbt);
void appine_dbt_buf_free(void *buf, size_t len);

/* Before the address space goes out of use (the translations go back to the pool): records the
 * mappings the translations come from, at most APPINE_DBT_SOURCES ranges */
#define APPINE_DBT_SOURCES 256
#define APPINE_DBT_RO_SOURCES 512
/* Bit 0 of DbtSource::id[2] marks a relocated read-only (GNU_RELRO) mapping in set_ro_sources():
 * id = [dev, ino, 1, content_hash, len]. File-immutable mappings have page-aligned id[2] (bit 0 == 0). */
#define APPINE_DBT_RO_RELRO_FLAG UINT64_C(1)
void appine_dbt_set_sources(struct appine_dbt *dbt, const struct appine_dbt_source *s, size_t n);

/*
 * Known libc memory and string primitives accelerated by Tier 1: calls inside a single 4 KiB
 * page or 2 MiB superpage (up to 4 KiB for memset/memcpy/memmove, up to 64 KiB for
 * memcmp/memchr/strncmp/strlen/strcmp) use in-cache helpers with inline TLB/STLB checks
 * (n >= 32 B for memset/memcpy/memmove, n >= 8 B for memcmp, n >= 1 B for memchr/strncmp, all
 * lengths for strlen/strcmp), while cold-TLB, cross-superpage, or over-cap calls fall back to a
 * page-validated host libc call (when n >= 128 B for length-bounded ops, or unconditionally for
 * strlen/strcmp). Tiny bounded operations stay inline in translated guest code, and any
 * watchpoint or missing page permission falls back to guest execution with precise faults.
 */
enum appine_memop_kind {
    APPINE_MEMOP_NONE = 0,
    APPINE_MEMOP_MEMCPY = 1,
    APPINE_MEMOP_MEMSET = 2,
    APPINE_MEMOP_MEMMOVE = 3,
    APPINE_MEMOP_MEMCMP = 4,
    APPINE_MEMOP_MEMCHR = 5,
    APPINE_MEMOP_STRNCMP = 6,
    APPINE_MEMOP_STRLEN = 7,
    APPINE_MEMOP_STRCMP = 8,
};

#define APPINE_DBT_MEMOPS 32
struct appine_dbt_memop {
    uint64_t pc;
    uint32_t kind;
    uint32_t reserved;
};
/* Replaces the registered memop entry PCs on this instance (at most APPINE_DBT_MEMOPS) and retires
 * any existing translation at a PC whose registration changed. Other threads may be running. */
void appine_dbt_set_memops(struct appine_dbt *dbt, const struct appine_dbt_memop *ops, size_t n);
/*
 * Replaces the verified immutable read-only file mappings (at most APPINE_DBT_RO_SOURCES) currently
 * live in this instance's address space(s). Mapped `.dbt` template images whose `source` matches
 * an active entry identically can skip per-block guest-word `memcmp` on fetch/validation while
 * preserving soft-MMU exec checks and `ic ivau` invalidation revocation.
 */
void appine_dbt_set_immutable_sources(struct appine_dbt *dbt, const struct appine_dbt_source *s,
                                      size_t n);
/*
 * Replaces the verified immutable read-only (non-writable, never-written private file) mappings
 * (at most APPINE_DBT_RO_SOURCES) eligible for compile-time `.rodata` constant folding. When a
 * previously used range is removed or altered, affected folded blocks are retired in place and 0
 * is returned; returns 1 only when a full flush was requested (pooled stale state, cross-file
 * folding, or retirement stub exhaustion — the caller must shoot down running threads), or -1 on
 * host allocation failure.
 */
int appine_dbt_set_ro_sources(struct appine_dbt *dbt, const struct appine_dbt_source *s, size_t n);
/* Retires all live blocks belonging to private member `tag` (nonzero) without touching shared
 * tag-0 blocks or other members' private blocks. */
void appine_dbt_retire_tag(struct appine_dbt *dbt, unsigned tag);
/* Copies up to `cap` active GNU_RELRO `(start, len)` spans from `dbt->ro_immutable`, returning
 * the number copied. */
size_t appine_dbt_relro_spans(struct appine_dbt *dbt, uint64_t *starts, uint64_t *lens, size_t cap);
/* Pre-sizes the translation table to hold at least `min_blocks` live blocks without intermediate
 * doublings (clamped to TABLE_LIMIT, no-op if already large enough). */
void appine_dbt_reserve_table(struct appine_dbt *dbt, size_t min_blocks);
/*
 * Before an instance taken from the pool first runs in a new address space: blocks in mappings of
 * the new address space that are exactly the same as the recorded ones need not be checked block
 * by block (on execve, the code segments of the program and the dynamic linker; checking them
 * would read every page)
 */
void appine_dbt_trust(struct appine_dbt *dbt, const struct appine_dbt_source *s, size_t n);
/*
 * Retires blocks whose guest pc is not in these mappings (parked ones included): before the
 * instance is shared by several address spaces, drops the translations valid only for the
 * original address space (for example, ones left by the previous user from the pool). Other
 * threads may be running
 */
void appine_dbt_retire_outside(struct appine_dbt *dbt, const struct appine_dbt_source *s, size_t n);
/*
 * When several address spaces share one instance: the trusted file mappings they all map
 * identically (the same version of the same file at the same addresses), all of them given every
 * time, only growing. Blocks in these mappings are shared by all members, and blocks elsewhere
 * (JIT-generated code) are only for the member that translated them, told apart by the tag given
 * when attaching (appine_dbt_attach)
 */
void appine_dbt_share(struct appine_dbt *dbt, const struct appine_dbt_source *s, size_t n);
/*
 * Replaces the shared mappings (shrinking when a conflicting range is demoted to per-member
 * private translations) and atomically retires every tag-0 block and trace outside the new ranges
 * under d->lock. Returns 0 when all outside tag-0 blocks were retired, 1 when new ranges were
 * published but stub space ran out and a full flush was requested (the caller must shoot down its
 * threads before they can execute conflicting code), or -1 on host allocation failure (leaving
 * the previous shared ranges unchanged).
 */
int appine_dbt_unshare(struct appine_dbt *dbt, const struct appine_dbt_source *s, size_t n);
/* Allocates a tag for one address space sharing this instance (1–65535, not repeated until the
 * instance goes back to the pool); returns 0 when they run out */
unsigned appine_dbt_new_tag(struct appine_dbt *dbt);

struct appine_dbt_thread;
/* `tag` is the tag of the thread's address space (appine_dbt_new_tag), 0 when not shared */
struct appine_dbt_thread *appine_dbt_attach(struct appine_dbt *dbt, unsigned tag);
/* Like appine_dbt_attach(), but isolates this thread to private `(pc, tag)` blocks (skipping
 * tag-0 shared blocks and rodata/RELRO folding) while `tag != 0` is relocating GNU_RELRO. */
struct appine_dbt_thread *appine_dbt_attach_private(struct appine_dbt *dbt, unsigned tag);
void appine_dbt_detach(struct appine_dbt_thread *t);

/* Discards all translations: this has to wait until every thread has left translated code, so it
 * is only a request, completed by the next thread to enter appine_dbt_run() */
void appine_dbt_flush(struct appine_dbt_thread *t);

/* Invalidates the blocks starting in the pages covered by [start, start + len); when `cpu` is
 * given, only those whose guest instruction words differ from the current ones in its address
 * space. When there is no room it is the same as appine_dbt_flush() */
void appine_dbt_invalidate(struct appine_dbt_thread *t, const struct appine_cpu *cpu, uint64_t start,
                           uint64_t len);

/* CPUs from appine_cpu_new() have the private jump-cache tail used by translated code.
 * A caller-provided ABI-sized CPU executes through the interpreter. */
enum appine_exit appine_dbt_run(struct appine_dbt_thread *t, struct appine_cpu *cpu);
/* This thread's statistics: how many times it exited, and the translations and invalidations it
 * did */
void appine_dbt_get_stats(const struct appine_dbt_thread *t, struct appine_dbt_stats *out);

#endif /* APPINE_ENGINE_H */
