/* Freestanding AArch64 assembly entry, restorer, and guest-jump helpers.
 * Zero relocations, zero Bionic dependencies. */

.text
.balign 4

/* _start: Linux kernel enters here with sp pointing to [argc, argv..., NULL, envp..., NULL, auxv...].
 * Pass initial sp in x0 to guest_helper_main. */
.global _start
.hidden _start
.type _start, %function
_start:
    mov x29, #0
    mov x30, #0
    mov x0, sp
    /* Ensure 16-byte stack alignment */
    and sp, x0, #~15
    bl guest_helper_main
    mov x8, #94 /* SYS_exit_group */
    mov x0, #126
    svc #0
    brk #0
.size _start, . - _start

/* host_rt_sigreturn: SA_RESTORER trampoline inside helper (>= 0x40_0000_0000). */
.global host_rt_sigreturn
.hidden host_rt_sigreturn
.type host_rt_sigreturn, %function
host_rt_sigreturn:
    mov x8, #139 /* SYS_rt_sigreturn */
    svc #0
.size host_rt_sigreturn, . - host_rt_sigreturn

/* guest_sigret_stub_start..end: copied into guest VA NATIVE_SIGRET_STUB_VA (< 0x40_0000_0000).
 * Traps into SIGSYS with nr=139 (SYS_rt_sigreturn) when a guest signal handler returns. */
.global guest_sigret_stub_start
.hidden guest_sigret_stub_start
.global guest_sigret_stub_end
.hidden guest_sigret_stub_end
guest_sigret_stub_start:
    mov x8, #139
    svc #0
guest_sigret_stub_end:

/* enter_guest_initial(uint64_t entry, uint64_t guest_sp):
 * Zeroes all guest GPRs and TPIDR_EL0, sets sp = guest_sp, and branches to guest entry. */
.global enter_guest_initial
.hidden enter_guest_initial
.type enter_guest_initial, %function
enter_guest_initial:
    mov x16, x0
    mov sp, x1
    msr tpidr_el0, xzr
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x6, #0
    mov x7, #0
    mov x8, #0
    mov x9, #0
    mov x10, #0
    mov x11, #0
    mov x12, #0
    mov x13, #0
    mov x14, #0
    mov x15, #0
    mov x17, #0
    mov x18, #0
    mov x19, #0
    mov x20, #0
    mov x21, #0
    mov x22, #0
    mov x23, #0
    mov x24, #0
    mov x25, #0
    mov x26, #0
    mov x27, #0
    mov x28, #0
    mov x29, #0
    mov x30, #0
    br x16
.size enter_guest_initial, . - enter_guest_initial

/* host_clone_thread(uint64_t flags, void *child_stack_top, void (*fn)(void *), void *arg)
 * Spawns a real host thread via SYS_clone(220) running fn(arg) on child_stack_top.
 * Returns child host tid in parent (or -errno). */
.global host_clone_thread
.hidden host_clone_thread
.type host_clone_thread, %function
host_clone_thread:
    and x1, x1, #~15
    sub x1, x1, #16
    stp x2, x3, [x1]
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220 /* SYS_clone */
    svc #0
    cbnz x0, 1f
    /* Child thread */
    mov x29, #0
    mov x30, #0
    ldp x9, x0, [sp], #16
    br x9
1:
    ret
.size host_clone_thread, . - host_clone_thread

/* host_sigreturn_frame(const void *rt_sigframe, uint64_t tpidr):
 * Restores TPIDR_EL0, points SP at a 16-byte-aligned Linux AArch64 rt_sigframe on the host
 * altstack, and executes SYS_rt_sigreturn(139) so the host kernel atomically restores ALL 31
 * GPRs (including x16 and x17), SP, PC, PSTATE, FPCR/FPSR, and NEON v0..v31. */
.global host_sigreturn_frame
.hidden host_sigreturn_frame
.type host_sigreturn_frame, %function
host_sigreturn_frame:
    msr  tpidr_el0, x1
    mov  sp, x0
    mov  x8, #139 /* SYS_rt_sigreturn */
    svc  #0
    brk  #0
.size host_sigreturn_frame, . - host_sigreturn_frame

/* safe_copy_from_guest(struct ThreadCtx *tctx, void *dst, const void *src, size_t len):
 * Copies `len` bytes from guest `src` to `dst` with per-thread fault recovery registered at
 * tctx->fault_recover_pc (offset 24). Returns 0 on success or -EFAULT (-14) on SIGSEGV/SIGBUS. */
.global safe_copy_from_guest
.hidden safe_copy_from_guest
.type safe_copy_from_guest, %function
safe_copy_from_guest:
    adr  x4, .Lsafe_copy_fault
    str  x4, [x0, #24]
    cbz  x3, .Lsafe_copy_done
1:
    cmp  x3, #8
    b.lo 2f
    ldr  x5, [x2], #8
    str  x5, [x1], #8
    sub  x3, x3, #8
    cbnz x3, 1b
    b    .Lsafe_copy_done
2:
    ldrb w5, [x2], #1
    strb w5, [x1], #1
    subs x3, x3, #1
    b.ne 2b
.Lsafe_copy_done:
    str  xzr, [x0, #24]
    mov  x0, #0
    ret
.Lsafe_copy_fault:
    str  xzr, [x0, #24]
    mov  x0, #-14 /* -EFAULT */
    ret
.size safe_copy_from_guest, . - safe_copy_from_guest

/* safe_copy_to_guest(struct ThreadCtx *tctx, void *dst, const void *src, size_t len):
 * Copies `len` bytes from `src` into guest `dst` with per-thread fault recovery registered at
 * tctx->fault_recover_pc (offset 24). Returns 0 on success or -EFAULT (-14) on SIGSEGV/SIGBUS. */
.global safe_copy_to_guest
.hidden safe_copy_to_guest
.type safe_copy_to_guest, %function
safe_copy_to_guest:
    adr  x4, .Lsafe_copy_to_fault
    str  x4, [x0, #24]
    cbz  x3, .Lsafe_copy_to_done
1:
    cmp  x3, #8
    b.lo 2f
    ldr  x5, [x2], #8
    str  x5, [x1], #8
    sub  x3, x3, #8
    cbnz x3, 1b
    b    .Lsafe_copy_to_done
2:
    ldrb w5, [x2], #1
    strb w5, [x1], #1
    subs x3, x3, #1
    b.ne 2b
.Lsafe_copy_to_done:
    str  xzr, [x0, #24]
    mov  x0, #0
    ret
.Lsafe_copy_to_fault:
    str  xzr, [x0, #24]
    mov  x0, #-14 /* -EFAULT */
    ret
.size safe_copy_to_guest, . - safe_copy_to_guest

/* safe_probe_writable(struct ThreadCtx *tctx, void *addr, size_t len, uint64_t page_mask):
 * Probes that [addr, addr + len) (1 <= len <= 4096) is writable using non-destructive LL/SC byte
 * probes on the first byte and (only when crossing a host page boundary per `page_mask`) the last
 * byte, protected by tctx->fault_recover_pc (offset 24). Since host page size is >= 4 KiB, any
 * range <= 4096 B spans at most two host pages. Caller excludes MAP_SHARED ranges so this never
 * dirties shared file mappings. Returns 0 if writable, -EFAULT (-14) on fault, or -1 if rejected. */
.global safe_probe_writable
.hidden safe_probe_writable
.type safe_probe_writable, %function
safe_probe_writable:
    cbz  x2, .Lsafe_probe_reject
    cmp  x2, #4096
    b.hi .Lsafe_probe_reject
    adr  x4, .Lsafe_probe_fault
    str  x4, [x0, #24]
    add  x4, x1, x2
    sub  x4, x4, #1
    mov  x7, #4
.Lsafe_probe_first:
    ldxrb w5, [x1]
    stxrb w6, w5, [x1]
    cbz  w6, .Lsafe_probe_second_check
    subs x7, x7, #1
    b.ne .Lsafe_probe_first
    b    .Lsafe_probe_fail
.Lsafe_probe_second_check:
    eor  x5, x1, x4
    and  x5, x5, x3
    cbz  x5, .Lsafe_probe_ok
    mov  x7, #4
.Lsafe_probe_second:
    ldxrb w5, [x4]
    stxrb w6, w5, [x4]
    cbz  w6, .Lsafe_probe_ok
    subs x7, x7, #1
    b.ne .Lsafe_probe_second
.Lsafe_probe_fail:
    str  xzr, [x0, #24]
.Lsafe_probe_reject:
    mov  x0, #-1
    ret
.Lsafe_probe_ok:
    str  xzr, [x0, #24]
    mov  x0, #0
    ret
.Lsafe_probe_fault:
    str  xzr, [x0, #24]
    mov  x0, #-14 /* -EFAULT */
    ret
.size safe_probe_writable, . - safe_probe_writable

/* safe_store_u32_guest(struct ThreadCtx *tctx, uint32_t *addr, uint32_t val):
 * Atomically stores `val` (release) to guest `addr` with per-thread fault recovery at
 * tctx->fault_recover_pc (offset 24). Returns 0 on success or -EFAULT (-14) on SIGSEGV/SIGBUS. */
.global safe_store_u32_guest
.hidden safe_store_u32_guest
.type safe_store_u32_guest, %function
safe_store_u32_guest:
    adr  x3, .Lsafe_store_fault
    str  x3, [x0, #24]
    stlr w2, [x1]
    str  xzr, [x0, #24]
    mov  x0, #0
    ret
.Lsafe_store_fault:
    str  xzr, [x0, #24]
    mov  x0, #-14 /* -EFAULT */
    ret
.size safe_store_u32_guest, . - safe_store_u32_guest

/* safe_copy_cstr_from_guest(struct ThreadCtx *tctx, uint8_t *dst, uint64_t src_va, size_t max_len):
 * Copies a NUL-terminated string from guest `src_va` into `dst` (strictly < max_len bytes excl. NUL)
 * with per-thread fault recovery registered at tctx->fault_recover_pc (offset 24).
 * Returns length (>= 0) on success, or -1 on fault or if no NUL appears within max_len bytes. */
.global safe_copy_cstr_from_guest
.hidden safe_copy_cstr_from_guest
.type safe_copy_cstr_from_guest, %function
safe_copy_cstr_from_guest:
    adr  x4, .Lsafe_cstr_fault
    str  x4, [x0, #24]
    mov  x4, #0
1:
    cmp  x4, x3
    b.hs .Lsafe_cstr_fail
    ldrb w5, [x2, x4]
    strb w5, [x1, x4]
    cbz  w5, .Lsafe_cstr_ok
    add  x4, x4, #1
    b    1b
.Lsafe_cstr_ok:
    str  xzr, [x0, #24]
    mov  x0, x4
    ret
.Lsafe_cstr_fail:
.Lsafe_cstr_fault:
    str  xzr, [x0, #24]
    mov  x0, #-1
    ret
.size safe_copy_cstr_from_guest, . - safe_copy_cstr_from_guest

/* ============================================================================
 * Phase 2 Fast-SVC Userspace Trampoline (Zero-SIGSYS syscall path)
 *
 * Island layout at page-aligned `island_va` (within +/-128 MiB of patched ELF):
 *   +0x00: uint64_t fast_svc_entry  (&native_fast_svc_entry in helper >= 0x40_0000_0000)
 *   +0x08: uint64_t stub_base       (island_va + 0x80)
 *   +0x10: uint64_t ret_pc_table    (island_va + 0x80 + count * 32)
 *   +0x18: uint64_t count
 *   +0x40: island_dispatch          (copied from fast_svc_island_dispatch_start..end)
 *   +0x80: stub[0..count-1]         (32 bytes each, from fast_svc_stub_template_start..end)
 * ============================================================================ */

/* Dummy 64-byte anchor so PC-relative offsets to -64 assemble cleanly. */
.balign 64
.Lfast_island_anchor:
    .space 64

.global fast_svc_island_dispatch_start
.hidden fast_svc_island_dispatch_start
.global fast_svc_island_dispatch_end
.hidden fast_svc_island_dispatch_end
fast_svc_island_dispatch_start:
    adr  x16, .Lfast_island_anchor   /* x16 = island_va (header at -0x40) */
    ldr  x17, [x16, #8]              /* x17 = stub_base */
    sub  x17, x30, x17               /* x17 = i * 32 + 16 */
    lsr  x17, x17, #5                /* x17 = i */
    ldr  x16, [x16, #16]             /* x16 = ret_pc_table */
    ldr  x17, [x16, x17, lsl #3]     /* x17 = ret_pc_table[i] = S + 4 */
    str  x17, [sp, #24]              /* [sp + 24] = ret_pc */
    ldr  x16, .Lfast_island_anchor   /* x16 = fast_svc_entry */
    br   x16                         /* enter native_fast_svc_entry with x30 = stub_i + 16 */
fast_svc_island_dispatch_end:

/* 32-byte per-site stub template (bl at +12 and b at +28 are patched per site). */
.balign 4
.global fast_svc_stub_template_start
.hidden fast_svc_stub_template_start
.global fast_svc_stub_template_end
.hidden fast_svc_stub_template_end
fast_svc_stub_template_start:
    sub  sp, sp, #32                 /* +0:  guest_sp - 32 (16B aligned) */
    stp  x16, x30, [sp]              /* +4:  save guest x16, x30 */
    str  x17, [sp, #16]              /* +8:  save guest x17 */
    nop                              /* +12: patched -> bl island_dispatch */
    ldr  x17, [sp, #16]              /* +16: restore guest x17 (return target of ret) */
    ldp  x16, x30, [sp]              /* +20: restore guest x16, x30 */
    add  sp, sp, #32                 /* +24: restore guest sp */
    nop                              /* +28: patched -> b (S + 4) */
fast_svc_stub_template_end:

/* native_fast_svc_entry:
 * Entered from island_dispatch with:
 *   x0..x15, x18..x29, nzcv, v0..v31, fpcr, fpsr, tpidr_el0 = original guest values
 *   sp = guest_sp - 32  ([sp+0]=gx16, [sp+8]=gx30, [sp+16]=gx17, [sp+24]=ret_pc)
 *   x30 = stub_i + 16   (return address into stub epilogue)
 *   x16, x17 = free scratch registers */
.balign 16
.global native_fast_svc_entry
.hidden native_fast_svc_entry
.type native_fast_svc_entry, %function
native_fast_svc_entry:
    /* Ultra-fast immutable ID cache check (getpid=172..gettid=178), ZERO NZCV modification! */
    sub  x16, x8, #172
    lsr  x17, x16, #3
    cbnz x17, .Lfast_slow
    sub  x17, x16, #7
    cbz  x17, .Lfast_slow            /* 179 = SYS_sysinfo -> slow path */

    adrp x17, g_shm
    ldr  x17, [x17, :lo12:g_shm]
    cbz  x17, .Lfast_slow
    add  x16, x17, #12               /* &g_shm->hdr.id_valid */
    ldar w16, [x16]
    cbz  w16, .Lfast_slow

    sub  x16, x8, #178               /* 0 iff SYS_gettid */
    cbz  x16, .Lfast_gettid

    /* 172..177: pid, ppid, uid, euid, gid, egid (x17 still holds g_shm) */
    sub  x16, x8, #172               /* 0..5 */
    add  x17, x17, #16               /* &g_shm->hdr.ids[0] */
    ldr  w0, [x17, x16, lsl #2]
    ret

.Lfast_gettid:
    /* Monotonic single-threaded fast path: tid == pid iff no thread was ever cloned */
    adrp x16, g_ever_multithreaded
    add  x16, x16, :lo12:g_ever_multithreaded
    ldar w16, [x16]
    cbnz w16, .Lfast_slow
    ldr  w0, [x17, #16]
    ret

/* Full Fast-SVC path: locate ThreadCtx, switch to host altstack, save full guest state,
 * dispatch in C (`fast_svc_dispatch`), and either return to stub epilogue or jump_guest_regs. */
.Lfast_slow:
    /* Locate ThreadCtx into x16 without clobbering guest x0..x15, x18..x29, nzcv */
    adrp x16, g_ever_multithreaded
    add  x16, x16, :lo12:g_ever_multithreaded
    ldar w17, [x16]
    cbnz w17, .Lfind_tctx_mt
    adrp x16, g_altstacks
    ldr  x16, [x16, :lo12:g_altstacks]
    cbz  x16, .Lfind_tctx_mt
    b    .Lhave_tctx

.Lfind_tctx_mt:
    /* Spill x0..x3 on guest stack (sp stays 16B aligned) and save NZCV in x3 */
    sub  sp, sp, #32
    stp  x0, x1, [sp]
    stp  x2, x3, [sp, #16]
    mrs  x3, nzcv

    /* Host SYS_gettid (allowed by seccomp since pc >= 0x40_0000_0000; unforgeable by guest). */
    mov  x2, x8
    mov  x8, #178                    /* SYS_gettid */
    svc  #0
    mov  x8, x2

    /* O(1) lock-free hint lookup in g_tid_hint[tid & 255], verified by ctx->alive_tid == tid. */
    and  x1, x0, #255
    adrp x16, g_tid_hint
    add  x16, x16, :lo12:g_tid_hint
    add  x16, x16, x1, lsl #3
    ldar x17, [x16]
    cbz  x17, .Ltid_scan_start
    add  x2, x17, #8
    ldar w2, [x2]                    /* ctx->alive_tid (offset 8 in ThreadCtx) */
    cmp  w2, w0
    b.eq .Ltid_hit

.Ltid_scan_start:
    adrp x16, g_altstacks
    add  x16, x16, :lo12:g_altstacks
    mov  x1, #0
.Ltid_scan:
    add  x17, x16, x1, lsl #3
    ldar x17, [x17]
    cbz  x17, .Ltid_next
    add  x2, x17, #8
    ldar w2, [x2]                    /* ctx->alive_tid */
    cmp  w2, w0
    b.eq .Ltid_hit
.Ltid_next:
    add  x1, x1, #1
    cmp  x1, #128                    /* NATIVE_MAX_SLOTS */
    b.lo .Ltid_scan
    /* Unreachable: every live thread sets alive_tid before entering guest code */
    brk  #0
.Ltid_hit:
    mov  x16, x17

    msr  nzcv, x3
    ldp  x2, x3, [sp, #16]
    ldp  x0, x1, [sp]
    add  sp, sp, #32

.Lhave_tctx:
    /* x16 = ThreadCtx*, sp = guest_sp - 32, x30 = stub_i + 16 */
    /* FastSvcFrame lives at tctx + 1024 (outside [tctx+4096, tctx+256KiB) sigaltstack!),
     * so a host SIGUSR2 delivered on sigaltstack can NEVER overwrite fast_frame during restore. */
    add  x17, x16, #1024             /* x17 = &tctx->fast_frame (16B aligned) */

    /* Save GPRs x0..x15, x18..x29 */
    stp  x0,  x1,  [x17, #0]
    stp  x2,  x3,  [x17, #16]
    stp  x4,  x5,  [x17, #32]
    stp  x6,  x7,  [x17, #48]
    stp  x8,  x9,  [x17, #64]
    stp  x10, x11, [x17, #80]
    stp  x12, x13, [x17, #96]
    stp  x14, x15, [x17, #112]
    stp  x18, x19, [x17, #144]
    stp  x20, x21, [x17, #160]
    stp  x22, x23, [x17, #176]
    stp  x24, x25, [x17, #192]
    stp  x26, x27, [x17, #208]
    stp  x28, x29, [x17, #224]

    /* Copy saved x16, x30, x17, ret_pc from guest stub frame [sp+0..31] */
    ldp  x0,  x1,  [sp, #0]          /* x0 = gx16, x1 = gx30 */
    ldp  x2,  x3,  [sp, #16]         /* x2 = gx17, x3 = ret_pc */
    stp  x0,  x2,  [x17, #128]       /* frame->regs.x[16..17] */
    str  x1,  [x17, #240]            /* frame->regs.x[30] */
    str  x3,  [x17, #256]            /* frame->regs.pc = ret_pc */

    /* Save original guest_sp = sp + 32 and stub_ret_lr = x30 */
    add  x4,  sp,  #32
    str  x4,  [x17, #248]            /* frame->regs.sp */
    str  x30, [x17, #800]            /* frame->stub_ret_lr */

    /* Save NZCV, TPIDR_EL0, FPCR, FPSR */
    mrs  x0, nzcv
    str  x0, [x17, #264]             /* frame->regs.pstate */
    mrs  x0, tpidr_el0
    str  x0, [x17, #272]             /* frame->regs.tpidr */
    mrs  x0, fpcr
    str  w0, [x17, #280]
    mrs  x0, fpsr
    str  w0, [x17, #284]

    /* Switch SP to top of host altstack (tctx + 256 KiB - 16) */
    add  x4,  x16, #0x40, lsl #12
    sub  sp,  x4,  #16

    /* SME1 Linux syscall ABI safety: if host has SME and SVCR.SM == 1, exit streaming mode */
    adrp x0, g_has_sme
    add  x0, x0, :lo12:g_has_sme
    ldr  w0, [x0]
    cbz  w0, .Lfast_save_neon
    .inst 0xd53b4240                 /* mrs x0, svcr */
    tbz  x0, #0, .Lfast_save_neon
    .inst 0xd503427f                 /* smstop sm (preserves ZA, clears SM per Linux ABI) */

.Lfast_save_neon:
    add  x2, x17, #288
    stp  q0,  q1,  [x2, #0]
    stp  q2,  q3,  [x2, #32]
    stp  q4,  q5,  [x2, #64]
    stp  q6,  q7,  [x2, #96]
    stp  q8,  q9,  [x2, #128]
    stp  q10, q11, [x2, #160]
    stp  q12, q13, [x2, #192]
    stp  q14, q15, [x2, #224]
    stp  q16, q17, [x2, #256]
    stp  q18, q19, [x2, #288]
    stp  q20, q21, [x2, #320]
    stp  q22, q23, [x2, #352]
    stp  q24, q25, [x2, #384]
    stp  q26, q27, [x2, #416]
    stp  q28, q29, [x2, #448]
    stp  q30, q31, [x2, #480]

    /* Save x17 (&tctx->fast_frame) in callee-saved x19 across C call */
    mov  x19, x17
    mov  x0, x16
    mov  x1, x17
    mov  x29, #0
    bl   fast_svc_dispatch

    /* If non-zero (ACT_DELIVER_SIG / ACT_SIGRETURN / vfork parent / stack-unmapping munmap),
     * jump_guest_regs(&frame->regs) */
    cbz  x0, .Lfast_ret_normal
    mov  x0, x19
    bl   jump_guest_regs

.Lfast_ret_normal:
    /* Restore NEON, FPCR, FPSR, TPIDR_EL0, NZCV from frame (x19 -> x17) */
    mov  x17, x19
    add  x2, x17, #288
    ldp  q0,  q1,  [x2, #0]
    ldp  q2,  q3,  [x2, #32]
    ldp  q4,  q5,  [x2, #64]
    ldp  q6,  q7,  [x2, #96]
    ldp  q8,  q9,  [x2, #128]
    ldp  q10, q11, [x2, #160]
    ldp  q12, q13, [x2, #192]
    ldp  q14, q15, [x2, #224]
    ldp  q16, q17, [x2, #256]
    ldp  q18, q19, [x2, #288]
    ldp  q20, q21, [x2, #320]
    ldp  q22, q23, [x2, #352]
    ldp  q24, q25, [x2, #384]
    ldp  q26, q27, [x2, #416]
    ldp  q28, q29, [x2, #448]
    ldp  q30, q31, [x2, #480]

    ldr  x1, [x17, #272]
    msr  tpidr_el0, x1
    ldr  w1, [x17, #280]
    msr  fpcr, x1
    ldr  w1, [x17, #284]
    msr  fpsr, x1
    ldr  x1, [x17, #264]
    and  x1, x1, #0xf0000000
    msr  nzcv, x1

    /* Switch SP back to guest stub frame (frame->regs.sp - 32) and refresh gx16/gx30/gx17 */
    ldr  x16, [x17, #248]
    sub  sp,  x16, #32
    ldp  x0,  x1,  [x17, #128]       /* gx16, gx17 */
    ldr  x2,  [x17, #240]            /* gx30 */
    stp  x0,  x2,  [sp, #0]
    str  x1,  [sp, #16]

    /* Load stub epilogue return address into x30 */
    ldr  x30, [x17, #800]

    /* Restore guest GPRs x0..x15, x18..x29 (x0 has syscall return value) */
    ldp  x0,  x1,  [x17, #0]
    ldp  x2,  x3,  [x17, #16]
    ldp  x4,  x5,  [x17, #32]
    ldp  x6,  x7,  [x17, #48]
    ldp  x8,  x9,  [x17, #64]
    ldp  x10, x11, [x17, #80]
    ldp  x12, x13, [x17, #96]
    ldp  x14, x15, [x17, #112]
    ldp  x18, x19, [x17, #144]
    ldp  x20, x21, [x17, #160]
    ldp  x22, x23, [x17, #176]
    ldp  x24, x25, [x17, #192]
    ldp  x26, x27, [x17, #208]
    ldp  x28, x29, [x17, #224]
    ret                              /* jumps to stub_i + 16 -> restores x17, x16, x30, sp -> b S+4 */
.size native_fast_svc_entry, . - native_fast_svc_entry
