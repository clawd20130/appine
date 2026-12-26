#ifndef APPINE_NATIVE_GUEST_PROTOCOL_H
#define APPINE_NATIVE_GUEST_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#define NATIVE_SHM_MAGIC        0x41504E56u /* "APNV" */
#define NATIVE_SHM_VERSION      3u
#define NATIVE_MAX_SLOTS        128u

/* Guest virtual address window: [64 KiB, 256 GiB).
 * Helper code/stack/shm live at >= 0x40_0000_0000 (on Android 17, >= 0x55_0000_0000).
 * A 6-instruction seccomp-bpf checks arch == AUDIT_ARCH_AARCH64 and (ip >> 32) >= 0x40
 * before allowing syscalls; all guest syscalls trap with SECCOMP_RET_TRAP. */
#define NATIVE_GUEST_VA_MIN     0x0000010000ULL
#define NATIVE_GUEST_VA_LIMIT   0x4000000000ULL
#define NATIVE_GUEST_VA_HI32    0x40u

#define NATIVE_ET_DYN_BASE      0x0400000000ULL /* 16 GiB */
#define NATIVE_MMAP_TOP         0x3700000000ULL /* 220 GiB */
#define NATIVE_MMAP_FLOOR       0x1000000000ULL /* 64 GiB */
#define NATIVE_INTERP_BASE      0x3800000000ULL /* 224 GiB */
#define NATIVE_STACK_TOP        0x3ff0000000ULL /* ~255.75 GiB */
#define NATIVE_STACK_SIZE       0x0000800000ULL /* 8 MiB */
#define NATIVE_SIGRET_STUB_VA   0x3ff8000000ULL /* 1 host page RX: mov x8,#139; svc #0 */

/* Per-thread sigaltstack size & alignment (256 KiB; ThreadCtx lives at sp & ~(ALTSTACK_SIZE-1)). */
#define NATIVE_ALTSTACK_SIZE    0x40000ULL
#define NATIVE_ALTSTACK_MASK    (~(NATIVE_ALTSTACK_SIZE - 1ULL))

/* Inherited file descriptors passed to helper on execve. */
#define NATIVE_FD_SHM           3
#define NATIVE_FD_CTRL          4

/* Slot states */
#define SLOT_FREE               0u
#define SLOT_IDLE               1u
#define SLOT_REQ_READY          2u
#define SLOT_RESP_READY         3u

/* Guest -> Host RPC operations */
#define RPC_SYSCALL             1u
#define RPC_KICK                2u
#define RPC_FAULT               3u
#define RPC_FORK_DONE           4u
#define RPC_VFORK_WAIT          5u
#define RPC_MAP_DONE            7u
#define RPC_UNMAP_NOTIFY        8u
#define RPC_RELEASE_HOLD        9u

/* Host -> Guest actions */
#define ACT_RESUME              1u
#define ACT_EXIT_THREAD         2u
#define ACT_EXIT_GROUP          3u
#define ACT_MAP_FD              4u
#define ACT_MAP_ANON            5u
#define ACT_CLONE_THREAD        6u
#define ACT_FORK_PROC           7u
#define ACT_DELIVER_SIG         8u
#define ACT_SIGRETURN           9u

/* ACT_MAP_FD flag bits encoded in aux_u32 high bits (low 3 bits = prot) */
#define MAP_FD_FLAG_PINNED      (1u << 8)
#define MAP_FD_FLAG_ACK_VA      (1u << 9)
#define MAP_FD_FLAG_NO_REWRITE  (1u << 10)
#define MAP_FD_FLAG_EXEC_MEMFD  (1u << 11)

/* BOOT_CMD_GO / BOOT_CMD_MAP_SEG flag bits */
#define BOOT_GO_FLAG_FAST_SVC   (1u << 0)

/* Bootstrap commands over ctrl_sock (before seccomp is armed) */
#define BOOT_CMD_MAP_SEG        1u
#define BOOT_CMD_MAP_STACK      2u
#define BOOT_CMD_GO             3u

/* Pre-forked Zygote spawner protocol (`libappine_native_guest.so --zygote`) */
#define ZYGOTE_MAGIC            0x41505A47u /* "APZG" */
#define ZYGOTE_CMD_SPAWN        1u

struct ZygoteReq {
    uint32_t magic;
    uint32_t cmd;
};

struct ZygoteResp {
    int32_t  child_pid;
    int32_t  err;
};

struct BootHello {
    uint32_t magic;
    uint32_t version;
    int32_t  host_pid;
    int32_t  host_tid;
    uint64_t hwcap;
    uint64_t hwcap2;
    uint64_t host_vdso;
    uint64_t helper_base;
};

struct BootMsg {
    uint32_t cmd;
    uint32_t prot;
    uint64_t vaddr;
    uint64_t memsz;
    uint64_t file_off;
    uint64_t filesz;
    uint64_t aux0;
    uint64_t aux1;
};

/* Shared header (64 bytes): includes process-global immutable ID cache
 * (invalidated/updated atomically by core/kernel on execve/fork/vfork/set*id/reparent). */
struct NativeShmHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t max_slots;
    uint32_t id_valid;       /* offset 12: 1 when ids[0..5] are valid */
    uint32_t ids[6];         /* offset 16..40: [pid, ppid, uid, euid, gid, egid] */
    uint32_t ctrl_rx_seq;    /* offset 40..44: incremented after each runtime recv_ctrl */
    uint32_t ctrl_rx_wait;   /* offset 44..48: 1 while host waits on ctrl_rx_seq */
    uint32_t memfd_exec_blocked; /* offset 48..52: 1 if host SELinux denied memfd PROT_EXEC */
    uint32_t _pad_hdr;       /* offset 52..56 */
    uint32_t unmap_tx_seq;   /* offset 56..60: incremented under g_mem_lock per tracked unmap RPC */
    uint32_t _pad_hdr2;      /* offset 60..64 */
};

/* Inline short-path & 4-slice inline I/O staging buffer constants in NativeSlot */
#define NATIVE_INLINE_PATH_MAX   256u
#define NATIVE_INLINE_IN_MAX     4096u
#define NATIVE_INLINE_OUT_MAX    4096u
#define NATIVE_INLINE_MAX_SLICES 4u
#define INLINE_FLAG_PATH_VALID   (1u << 0)
#define INLINE_FLAG_OUT_VALID    (1u << 1)

struct NativeInlineSlice {
    uint64_t va;
    uint16_t off;
    uint16_t len;
    uint32_t _pad;
};

/* Exactly 9728 bytes (152 * 64B), 64-byte aligned per thread slot. */
struct NativeSlot {
    /* Cache line 0 (0..64): hot synchronization & opcode */
    uint32_t state;
    uint32_t host_wait;
    uint32_t guest_wait;
    uint32_t op;
    uint32_t action;
    uint32_t aux_u32;
    int32_t  host_tid;
    int32_t  guest_tid;
    uint64_t nr;
    uint64_t ret;
    uint64_t _pad0[2];

    /* Cache line 1 (64..128): syscall args & primary reply payload */
    uint64_t args[6];
    uint64_t aux0;
    uint64_t aux1;

    /* Cache line 2 (128..192): extended params & core guest registers */
    uint64_t aux2;
    uint64_t aux3;
    uint64_t aux4;
    uint64_t aux5;
    uint64_t pc;
    uint64_t sp;
    uint64_t tpidr;
    uint64_t pstate;

    /* Cold register snapshot (192..1024): used for clone, signal delivery, sigreturn */
    uint64_t x[31];          /* 192..440 (248 B) */
    uint32_t fpcr;           /* 440..444 */
    uint32_t fpsr;           /* 444..448 */
    uint32_t regs_valid;     /* 448..452 */
    uint32_t _pad1;          /* 452..456 */
    uint64_t _align_v;       /* 456..464 */
    uint64_t v[64];          /* 464..976 (32 x 128-bit NEON regs) */
    uint64_t last_map_seq;   /* 976..984: piggybacked VA ack seq (release) */
    uint64_t last_map_va;    /* 984..992: piggybacked VA result */
    uint64_t last_map_len;   /* 992..1000: piggybacked aligned len */
    uint64_t last_map_commit_seq; /* 1000..1008: global helper commit order under g_mem_lock */
    uint64_t _pad2[2];       /* 1008..1024 */

    /* Inline path & 4-slice I/O staging header + slice tables (1024..1280) */
    uint8_t  inline_in_cnt;                              /* 1024 */
    uint8_t  inline_out_cap_cnt;                         /* 1025 */
    uint8_t  inline_out_cnt;                             /* 1026 */
    uint8_t  _pad_inline0;                               /* 1027 */
    uint32_t inline_flags;                               /* 1028..1032: INLINE_FLAG_* */
    uint16_t inline_path_len;                            /* 1032..1034: 0..=255 bytes excl. NUL */
    uint8_t  _pad_inline1[6];                            /* 1034..1040 (align slices to 8B) */
    struct NativeInlineSlice inline_in_slices[NATIVE_INLINE_MAX_SLICES];  /* 1040..1104 */
    struct NativeInlineSlice inline_out_caps[NATIVE_INLINE_MAX_SLICES];   /* 1104..1168 */
    struct NativeInlineSlice inline_out_slices[NATIVE_INLINE_MAX_SLICES]; /* 1168..1232 */
    uint8_t  _pad_inline2[48];                           /* 1232..1280 (align buffers to 64B) */

    /* Cache-line-aligned inline path & I/O staging buffers (1280..9728) */
    uint8_t  inline_path[NATIVE_INLINE_PATH_MAX];        /* 1280..1536 */
    uint8_t  inline_in[NATIVE_INLINE_IN_MAX];            /* 1536..5632 */
    uint8_t  inline_out[NATIVE_INLINE_OUT_MAX];          /* 5632..9728 */
};

struct NativeShm {
    struct NativeShmHeader hdr;
    struct NativeSlot slots[NATIVE_MAX_SLOTS];
};

_Static_assert(sizeof(struct NativeShmHeader) == 64, "NativeShmHeader must be 64B");
_Static_assert(sizeof(struct NativeInlineSlice) == 16, "NativeInlineSlice must be 16B");
_Static_assert(offsetof(struct NativeSlot, inline_in_cnt) == 1024, "inline_in_cnt offset");
_Static_assert(offsetof(struct NativeSlot, inline_flags) == 1028, "inline_flags offset");
_Static_assert(offsetof(struct NativeSlot, inline_path_len) == 1032, "inline_path_len offset");
_Static_assert(offsetof(struct NativeSlot, inline_in_slices) == 1040, "inline_in_slices offset");
_Static_assert(offsetof(struct NativeSlot, inline_out_caps) == 1104, "inline_out_caps offset");
_Static_assert(offsetof(struct NativeSlot, inline_out_slices) == 1168, "inline_out_slices offset");
_Static_assert(offsetof(struct NativeSlot, inline_path) == 1280, "inline_path offset");
_Static_assert(offsetof(struct NativeSlot, inline_in) == 1536, "inline_in offset");
_Static_assert(offsetof(struct NativeSlot, inline_out) == 5632, "inline_out offset");
_Static_assert(sizeof(struct NativeSlot) == 9728, "NativeSlot must be 9728B");
_Static_assert(sizeof(struct BootHello) == 48, "BootHello must be 48B");
_Static_assert(sizeof(struct BootMsg) == 56, "BootMsg must be 56B");
_Static_assert(sizeof(struct ZygoteReq) == 8, "ZygoteReq must be 8B");
_Static_assert(sizeof(struct ZygoteResp) == 8, "ZygoteResp must be 8B");

#endif /* APPINE_NATIVE_GUEST_PROTOCOL_H */
