//! Tier 1 keeping translations after the address space changes and checking guest instruction
//! words block by block (instances taken from the pool), function return prediction (the shadow
//! return stack), cross-page accesses, and hardware watchpoints. When the host is not aarch64
//! Linux there is no Tier 1 and the tests pass trivially.

use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard};

use appine_engine::{
    Access, Cpu, Dbt, DbtMemop, DbtRegs, DbtSource, DbtSpace, Exit, FaultKind, MEMOP_MEMCHR,
    MEMOP_MEMCMP, MEMOP_MEMCPY, MEMOP_MEMMOVE, MEMOP_MEMSET, MEMOP_STRCMP, MEMOP_STRLEN,
    MEMOP_STRNCMP, Mmu, PAGE_SIZE, WATCH_LOAD, WATCH_STORE, prot,
};

/// Serializes tests that rely on keyed [`DbtSpace`] instances staying in the process-wide pool
/// across `drop` / `DbtSpace::new`, expect template hits, or trim or churn the pool.
static POOL_LOCK: Mutex<()> = Mutex::new(());

fn lock_pool() -> MutexGuard<'static, ()> {
    POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Re-runs `test_name` in an isolated subprocess when `APPINE_TEST_WRITTEN_CODE_CHILD` is unset,
/// returning `true` in the parent after the child succeeds. Tests that assert on process-wide
/// `written_code_bytes()` cannot rely on `lock_pool()` alone because unlocked sibling tests in the
/// same binary write to their own `DbtSpace` caches concurrently.
fn run_isolated_in_subprocess(test_name: &str) -> bool {
    const ENV: &str = "APPINE_TEST_WRITTEN_CODE_CHILD";
    if std::env::var_os(ENV).is_some() {
        return false;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name])
        .env(ENV, "1")
        .status()
        .unwrap();
    assert!(
        status.success(),
        "isolated subprocess for {test_name} failed"
    );
    true
}

fn keyed_dbt(key: u64) -> Option<Dbt> {
    Dbt::attach(&DbtSpace::new(key, DbtRegs::Default)?, 0)
}

#[path = "dbt/guest.rs"]
mod guest;
use guest::{CODE, DATA, DATA_HOST_PAGES, Guest, Page, STACK, SVC, branch_offset, imm19};

const RET: u32 = 0xd65f_03c0;
const STP_FP_LR_PRE: u32 = 0xa9bf_7bfd; // stp x29, x30, [sp, #-16]!
const LDP_FP_LR_POST: u32 = 0xa8c1_7bfd; // ldp x29, x30, [sp], #16
const SUB_X0_1: u32 = 0xd100_0400; // sub x0, x0, #1
const ADD_X1_1: u32 = 0x9100_0421; // add x1, x1, #1
const LDR_X0_X2: u32 = 0xf940_0040; // ldr x0, [x2]
const STR_X3_X4: u32 = 0xf900_0083; // str x3, [x4]
const LDP_X5_X6_X7: u32 = 0xa940_18e5; // ldp x5, x6, [x7]

impl Guest {
    fn new() -> Self {
        Self::with_pages(3)
    }

    /// Data page i starts with byte i * 16 and repeats every 16 bytes.
    fn with_data() -> Self {
        Self::with_data_pattern(|i, j| (i * 16 + j % 16) as u8)
    }

    /// Runs from `CODE` to an svc and returns x0.
    fn run(&mut self, dbt: &mut Dbt) -> u64 {
        self.run_at(dbt, CODE)
    }

    /// Runs from `pc` to an svc and returns x0.
    fn run_at(&mut self, dbt: &mut Dbt, pc: u64) -> u64 {
        self.cpu.state_mut().pc = pc;
        assert!(matches!(dbt.run(&mut self.cpu), Exit::Svc { imm: 0 }));
        self.cpu.state().x[0]
    }

    /// The 8 bytes at offset `off` of data page `page` (not crossing pages).
    fn data(&self, page: usize, off: usize) -> u64 {
        let host = DATA_HOST_PAGES[page];
        u64::from_le_bytes(self.pages[host].0[off..off + 8].try_into().unwrap())
    }
}

#[test]
fn recheck_after_exec_runs_the_new_code() {
    let _pool = lock_pool();
    const KEY: u64 = 0x5eed_0002;
    let Some(mut dbt) = keyed_dbt(KEY) else {
        return;
    };
    let mut g = Guest::new();
    g.code(CODE, &[movz_x0(1), SVC]);
    assert_eq!(g.run(&mut dbt), 1);
    drop(dbt);
    // The same address now holds another program (exec); after pool recheck, the new code runs
    g.code(CODE, &[movz_x0(2), SVC]);
    let mut dbt = keyed_dbt(KEY).unwrap();
    assert_eq!(g.run(&mut dbt), 2);
    drop(dbt);
    // When the code has not changed it is still usable after the check, without retranslation
    let mut dbt = keyed_dbt(KEY).unwrap();
    assert_eq!(g.run(&mut dbt), 2);
    assert_eq!(dbt.stats().blocks, 0);
}

#[test]
fn pooled_instances_are_checked_before_use() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::new();
    g.code(CODE, &[movz_x0(3), SVC]);
    assert_eq!(g.run(&mut dbt), 3);
    // The instance goes back to the pool; when the next thread takes it, this holds different
    // code
    drop(dbt);
    g.code(CODE, &[movz_x0(4), SVC]);
    let mut dbt = Dbt::new().unwrap();
    assert_eq!(g.run(&mut dbt), 4);
}

#[test]
fn pooled_instances_keep_translations_of_the_same_program() {
    let _pool = lock_pool();
    // No other test uses this key; a pooled instance with the same key is only given back to it
    const KEY: u64 = 0x5eed_0001;
    let Some(mut dbt) = keyed_dbt(KEY) else {
        return;
    };
    let mut g = Guest::new();
    g.code(CODE, &[movz_x0(7), SVC]);
    assert_eq!(g.run(&mut dbt), 7);
    drop(dbt);
    // The same program runs again: it takes back the translations left behind and, after the
    // check, uses them directly without translating again
    let mut dbt = keyed_dbt(KEY).unwrap();
    assert_eq!(g.run(&mut dbt), 7);
    assert_eq!(dbt.stats().blocks, 0);
    drop(dbt);
    // The code changed in the meantime: invalidated by the check and translated again
    g.code(CODE, &[movz_x0(8), SVC]);
    let mut dbt = keyed_dbt(KEY).unwrap();
    assert_eq!(g.run(&mut dbt), 8);
    assert_eq!(dbt.stats().blocks, 1);
    drop(dbt);
    // Memory pressure evicts both the keyed instance and its translation templates.
    appine_engine::trim_dbt_pool();
    let mut dbt = keyed_dbt(KEY).unwrap();
    assert_eq!(g.run(&mut dbt), 8);
    assert_eq!(dbt.stats().blocks, 1);
    assert_eq!(dbt.stats().blocks_shared, 0);
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[test]
fn trim_reclaims_template_high_water_after_arena_rollover() {
    // RssAnon and the template arena belong to the whole process. Keep other tests' allocations
    // out of both samples, including tests which never take the pool lock.
    if std::env::var_os("APPINE_TEST_TEMPLATE_RSS").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "trim_reclaims_template_high_water_after_arena_rollover",
            ])
            .env("APPINE_TEST_TEMPLATE_RSS", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let _pool = lock_pool();
    let rss_anon_kb = || -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        status
            .lines()
            .find_map(|line| line.strip_prefix("RssAnon:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let mut dbt = Dbt::new().unwrap();
    let mut g = Guest::new();
    let mut words = [0x9100_0400; 256]; // add x0, x0, #1
    words[255] = SVC;
    g.code(CODE, &words);
    let page = NonNull::from(&mut g.pages[0]).cast();
    // Each distinct PC needs over 2 KiB for guest and host words. Cross the 32 MiB arena
    // boundary, leaving the bump cursor near the start while the first generation stays resident.
    for i in 0..16384 {
        let pc = 0x1_0000_0000 + i * PAGE_SIZE;
        // SAFETY: the guest owns this executable page for the lifetime of its MMU.
        unsafe {
            g.mmu
                .map(pc, page, PAGE_SIZE, prot::READ | prot::EXEC)
                .unwrap();
        }
        g.cpu.state_mut().x[0] = i;
        assert_eq!(g.run_at(&mut dbt, pc), i + 255);
    }
    let before = rss_anon_kb();
    appine_engine::trim_dbt_pool();
    let after = rss_anon_kb();
    assert!(
        before >= after + 24 * 1024,
        "RssAnon {before} -> {after} KiB"
    );
    // The live instance and its thread stayed attached throughout the measurement.
    g.cpu.state_mut().x[0] = 10;
    assert_eq!(g.run_at(&mut dbt, 0x1_0000_0000), 265);
}

#[test]
fn trim_discards_templates_and_new_translations_are_shareable() {
    let _pool = lock_pool();
    let Some(mut first) = Dbt::new() else { return };
    let mut g = Guest::new();
    let blocks = [(CODE + 0x648, 0x3a00), (CODE + 0x12d8, 0x3a01)];
    for (pc, value) in blocks {
        g.code(pc, &[movz_x0(value), SVC]);
    }
    let mut run = |dbt: &mut Dbt| {
        for (pc, value) in blocks {
            assert_eq!(g.run_at(dbt, pc), u64::from(value));
        }
        assert_eq!(dbt.stats().blocks, 2);
    };
    run(&mut first);
    let mut second = Dbt::new().unwrap();
    run(&mut second);
    assert_eq!(second.stats().blocks_shared, 2);
    appine_engine::trim_dbt_pool();
    let mut cold = Dbt::new().unwrap();
    run(&mut cold);
    assert_eq!(cold.stats().blocks_shared, 0);
    let mut warm = Dbt::new().unwrap();
    run(&mut warm);
    assert_eq!(warm.stats().blocks_shared, 2);
}

// BL pushes a shadow return, BR goes through the jump cache, and the subroutine round-trips
// the input through the inline store/load paths before returning to the caller's SVC.
fn exercise_attachment(g: &mut Guest, dbt: &mut Dbt, pc: u64, input: u64) {
    g.code(
        pc,
        &[bl(pc, pc + 8), SVC, 0xd61f_00a0, STR_X3_X4, LDR_X0_X2, RET],
    );
    let x = &mut g.cpu.state_mut().x;
    x[2] = STACK - 8;
    x[3] = input;
    x[4] = STACK - 8;
    x[5] = pc + 12;
    assert_eq!(g.run_at(dbt, pc), input);
    assert_eq!(g.cpu.state().x[30], pc + 4);
    assert_eq!(dbt.stats().exits_interp, 0);
}

#[test]
fn attachments_run_on_live_and_new_spaces_after_trim() {
    let _pool = lock_pool();
    let Some(live) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let mut g = Guest::new();
    let mut threads: Vec<_> = (0..8).map(|_| Dbt::attach(&live, 0).unwrap()).collect();
    for (i, dbt) in threads.iter_mut().enumerate() {
        exercise_attachment(&mut g, dbt, CODE, 100 + i as u64);
    }
    drop(threads);
    appine_engine::trim_dbt_pool();
    for space in [
        live,
        DbtSpace::new(0, DbtRegs::Default).unwrap(),
        DbtSpace::new(0, DbtRegs::Go).unwrap(),
    ] {
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        exercise_attachment(&mut g, &mut dbt, CODE, 200);
        exercise_attachment(&mut g, &mut dbt, CODE, 201);
    }
}

#[test]
fn concurrent_trim_preserves_running_translations() {
    let _pool = lock_pool();
    let Some(live) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let start = std::sync::Barrier::new(5);
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for worker in 0..4 {
            let (live, start) = (&live, &start);
            workers.push(scope.spawn(move || {
                let mut g = Guest::new();
                start.wait();
                for round in 0..64 {
                    let pc = CODE + 32 * round;
                    let mut shared = Dbt::attach(live, 0).unwrap();
                    exercise_attachment(&mut g, &mut shared, pc, worker + round);
                    let mut private = Dbt::with_regs(DbtRegs::Go).unwrap();
                    exercise_attachment(&mut g, &mut private, pc, worker * 100 + round);
                }
            }));
        }
        start.wait();
        loop {
            appine_engine::trim_dbt_pool();
            appine_engine::unmap_written_code();
            if workers.iter().all(|worker| worker.is_finished()) {
                break;
            }
            std::thread::yield_now();
        }
    });
}

#[test]
fn fpcr_reads_use_the_guest_state_inside_translated_code() {
    let mut g = Guest::new();
    g.code(CODE, &[0xd53b_4410, 0xd53b_4415, 0xd53b_441f, SVC]); // mrs x16/x21/xzr, fpcr
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        // Translated `mrs fpcr` reads `CpuState::fpcr` directly, even for bits host FPCR ignores.
        let fpcr = 0x0040_8000;
        let s = g.cpu.state_mut();
        s.fpcr = fpcr;
        s.x[16] = 0;
        s.x[21] = 0;
        g.run(&mut dbt);
        assert_eq!((g.cpu.state().x[16], g.cpu.state().x[21]), (fpcr, fpcr));
        assert_eq!(dbt.stats().exits_interp, 0);
    }
}

#[test]
fn unchanged_fpcr_writes_stay_in_the_block() {
    let mut g = Guest::new();
    let fz16 = if appine_engine::guest_hwcap() & appine_engine::hwcap::FPHP != 0 {
        1 << 19
    } else {
        0
    };
    let mode = (1 << 22) | fz16;
    g.code(
        CODE,
        &[
            0xd51b_4410, // msr fpcr, x16
            0xd51b_4415, // msr fpcr, x21
            0xd53b_4400, // mrs x0, fpcr
            0xd51b_441f, // msr fpcr, xzr
            SVC,
        ],
    );
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        for (initial, exits) in [(mode, 1), (mode | 1, 2)] {
            let s = g.cpu.state_mut();
            s.fpcr = initial;
            s.nzcv = 0xa000_0000;
            s.x[16] = mode | 1 | (1 << 19);
            s.x[21] = mode;
            let before = dbt.stats().exits_interp;
            assert_eq!(g.run(&mut dbt), mode);
            assert_eq!(g.cpu.state().fpcr, 0);
            assert_eq!(g.cpu.state().nzcv, 0xa000_0000);
            assert_eq!(dbt.stats().exits_interp - before, exits);
        }
    }
}

#[test]
fn fpsr_reads_observe_exceptions_raised_inside_translated_code() {
    const IOC: u64 = 1 << 0; // Invalid operation
    const IXC: u64 = 1 << 4; // Inexact result
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::new();
        g.cpu.state_mut().fpsr = IXC;
        g.code(
            CODE,
            &[
                0x1e60_1800, // fdiv d0, d0, d0: 0 / 0 sets IOC
                0xd53b_4430, // mrs x16, fpsr (stolen in the default set)
                0xd53b_4435, // mrs x21, fpsr (stolen in the Go set)
                0xd53b_443f, // mrs xzr, fpsr
                SVC,
            ],
        );
        g.run(&mut dbt);
        let s = g.cpu.state();
        assert_eq!([s.x[16], s.x[21], s.fpsr], [IXC | IOC; 3]);
        assert_eq!(dbt.stats().exits_interp, 0);
    }
}

#[test]
fn both_register_sets_run_the_same_code() {
    if Dbt::new().is_none() {
        return;
    }
    let mut g = Guest::new();
    // x0 = x1 + … + x30, then change two registers each set takes, and copy x25 to x26 through
    // the stack
    let mut code: Vec<u32> = (1..=30).map(|n| 0x8b00_0000 | n << 16).collect(); // add x0, x0, xn
    code.extend([
        0x9100_0610, // add x16, x16, #1
        0x9100_06b5, // add x21, x21, #1
        0xf81f_0ff9, // str x25, [sp, #-16]!
        0xf841_07fa, // ldr x26, [sp], #16
        SVC,
    ]);
    g.code(CODE, &code);
    let sum: u64 = (1..=30).map(|n| n * 0x101).sum();
    // The two sets alternate: translation templates for the same pc are told apart by register
    // assignment, and an empty pooled instance regenerates its routines when the set changes
    for regs in [DbtRegs::Default, DbtRegs::Go, DbtRegs::Default, DbtRegs::Go] {
        let mut dbt = Dbt::with_regs(regs).unwrap();
        let s = g.cpu.state_mut();
        s.x[0] = 0;
        for n in 1..=30 {
            s.x[n] = n as u64 * 0x101;
        }
        assert_eq!(g.run(&mut dbt), sum, "{regs:?}");
        let s = g.cpu.state();
        assert_eq!(
            (s.x[16], s.x[21], s.x[26]),
            (16 * 0x101 + 1, 21 * 0x101 + 1, 25 * 0x101),
            "{regs:?}"
        );
        assert_eq!(s.sp, STACK);
    }
    // x16 and x26–x28, which Go programs use heavily, need no rewriting with the Go set, while
    // x21–x25 do
    let other = CODE + 0x200;
    g.code(
        other,
        &[
            0x8b10_0000, // add x0, x0, x16
            0x8b1a_0000, // add x0, x0, x26
            0x8b1b_0000, // add x0, x0, x27
            0x8b1c_0000, // add x0, x0, x28
            0x8b15_0000, // add x0, x0, x21
            SVC,
        ],
    );
    for (regs, remapped) in [(DbtRegs::Default, 4), (DbtRegs::Go, 1)] {
        let mut dbt = Dbt::with_regs(regs).unwrap();
        g.run_at(&mut dbt, other);
        let st = dbt.stats();
        assert_eq!(
            (st.insns_remapped, st.insns_copied),
            (remapped, 5 - remapped),
            "{regs:?}"
        );
    }
}

#[test]
fn branches_to_unaligned_addresses_fault() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    // Page 0 holds a block that, once invalidated, leaves a tombstone in the translation table
    // (its pc field is the unaligned 1), placed exactly where a lookup of 1 starts searching;
    // page 1 holds the three kinds of indirect branch
    let mut pages: Box<[Page]> = (0..2).map(|_| Page([0; 4096])).collect();
    let mut mmu = Mmu::new();
    let base = NonNull::new(pages.as_mut_ptr().cast::<u8>()).unwrap();
    unsafe { mmu.map(0, base, 2 * PAGE_SIZE, prot::READ | prot::EXEC) }.unwrap();
    let mut cpu = unsafe { Cpu::new(&mmu) };
    let code = |page: &mut Page, off: usize, insns: &[u32]| {
        for (i, w) in insns.iter().enumerate() {
            page.0[off + 4 * i..off + 4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
    };
    code(&mut pages[0], 0, &[movz_x0(7), SVC]);
    code(&mut pages[1], 0, &[0xd61f_0020, 0xd63f_0020, RET]); // br x1, blr x1, ret
    cpu.state_mut().pc = 0;
    assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
    code(&mut pages[0], 0, &[movz_x0(8)]);
    dbt.invalidate(&cpu, 0, PAGE_SIZE);
    for target in [1, 2, 3, 5, PAGE_SIZE + 1] {
        for at in [PAGE_SIZE, PAGE_SIZE + 4, PAGE_SIZE + 8] {
            let s = cpu.state_mut();
            s.x[1] = target;
            s.x[30] = target;
            s.pc = at;
            // As on Linux, the alignment fault is reported after the branch, at instruction
            // fetch, with pc being the target; previously a branch to 1 entered the jump cache's
            // empty entry (code is NULL) or the invalidated block of that tombstone
            let fault = Exit::Fault {
                addr: target,
                access: Access::Exec,
                kind: FaultKind::Alignment,
            };
            assert_eq!(dbt.run(&mut cpu), fault, "{at:#x} → {target:#x}");
            assert_eq!(cpu.state().pc, target);
        }
    }
    drop((dbt, cpu, mmu));
}

#[test]
fn jump_cache_cpu_attachment_and_generation_switches() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let mut first = Dbt::attach(&space, space.new_tag().unwrap()).unwrap();
        let mut second = Dbt::attach(&space, space.new_tag().unwrap()).unwrap();
        let mut other = Dbt::with_regs(regs).unwrap();
        let mut g = Guest::new();
        let src = CODE + 64;
        let dst = CODE + 128;
        g.code(src, &[0xd61f_0020]); // br x1
        let run = |cpu: &mut Cpu, dbt: &mut Dbt, pc, value| {
            cpu.state_mut().pc = pc;
            cpu.state_mut().x[1] = dst;
            run_to_svc(dbt, cpu);
            assert_eq!(cpu.state().x[0], value);
        };
        let mut spare = unsafe { Cpu::new(&g.mmu) };
        for (dbt, value) in [(&mut first, 11), (&mut second, 22), (&mut other, 33)] {
            g.code(dst, &[movz_x0(value), SVC]);
            run(&mut g.cpu, dbt, dst, u64::from(value));
            run(&mut g.cpu, dbt, src, u64::from(value));
        }
        // Switch back without resetting the CPU. Each tag and instance has its own cached body.
        run(&mut g.cpu, &mut second, dst, 22);
        run(&mut g.cpu, &mut first, src, 11);
        run(&mut spare, &mut first, dst, 11);
        run(&mut spare, &mut first, src, 11);
        g.code(dst, &[movz_x0(44), SVC]);
        first.flush();
        run(&mut spare, &mut first, src, 44);
        // This CPU missed the flush, but the attachment already caught up on spare.
        run(&mut g.cpu, &mut first, dst, 44);
        unsafe { g.cpu.reset(&g.mmu) };
        // The reset cleared the owner. First bind must see empty slots even at a warm PC.
        run(&mut g.cpu, &mut other, dst, 33);
        run(&mut g.cpu, &mut first, src, 44);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[test]
fn copied_abi_cpu_runs_and_invalidates_code_before_and_after_init() {
    use appine_engine::{CpuState, DbtStats};
    use libc::{c_int, c_void};

    // Exercise the public C entry points with caller-owned storage.
    unsafe extern "C" {
        fn appine_mmu_new() -> *mut c_void;
        fn appine_mmu_map(m: *mut c_void, va: u64, p: *mut c_void, len: u64, prot: u32) -> c_int;
        fn appine_mmu_free(m: *mut c_void);
        fn appine_cpu_init(c: *mut CpuState, m: *mut c_void);
        fn appine_dbt_new(key: u64, regs: DbtRegs) -> *mut c_void;
        fn appine_dbt_free(d: *mut c_void, key: u64);
        fn appine_dbt_attach(d: *mut c_void, tag: u32) -> *mut c_void;
        fn appine_dbt_detach(t: *mut c_void);
        fn appine_dbt_run(t: *mut c_void, c: *mut CpuState) -> c_int;
        fn appine_dbt_flush(t: *mut c_void);
        fn appine_dbt_get_stats(t: *const c_void, stats: *mut DbtStats);
    }
    const EXIT_SVC: c_int = 1;
    let mut g = Guest::new();
    let clean = unsafe { Cpu::new(&g.mmu) };
    let target = CODE + 16;
    g.code(CODE, &[0xd50b_7521, SVC]); // ic ivau, x1
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let size = size_of::<CpuState>();
        let prefix = size.next_multiple_of(page);
        let map = libc::mmap(
            std::ptr::null_mut(),
            prefix + page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(map, libc::MAP_FAILED);
        let guard = map.byte_add(prefix);
        assert_eq!(libc::mprotect(guard, page, libc::PROT_NONE), 0);
        let copy = guard.byte_sub(size).cast::<CpuState>();

        let mmu = appine_mmu_new();
        assert!(!mmu.is_null());
        assert_eq!(
            appine_mmu_map(
                mmu,
                CODE,
                g.pages.as_mut_ptr().cast(),
                PAGE_SIZE,
                prot::READ | prot::EXEC
            ),
            0
        );
        let space = appine_dbt_new(0, DbtRegs::Default);
        assert!(!space.is_null());
        let thread = appine_dbt_attach(space, 0);
        assert!(!thread.is_null());
        let stats = || {
            let mut s = DbtStats::default();
            appine_dbt_get_stats(thread, &mut s);
            s
        };
        g.code(target, &[movz_x0(0), SVC]);
        let mut value = 0;
        for dirty in [false, true] {
            for init in [false, true] {
                g.cpu.state_mut().pc = target;
                assert_eq!(appine_dbt_run(thread, g.cpu.state_mut()), EXIT_SVC);
                assert_eq!(g.cpu.state().x[0], u64::from(value));
                std::ptr::copy_nonoverlapping(
                    if dirty { g.cpu.state() } else { clean.state() },
                    copy,
                    1,
                );
                if init {
                    appine_cpu_init(copy, mmu);
                }
                value += 1;
                g.code(target, &[movz_x0(value), SVC]);
                (*copy).x[1] = target;
                (*copy).pc = CODE;
                let before = stats();
                assert_eq!(appine_dbt_run(thread, copy), EXIT_SVC);
                assert_eq!((*copy).pc, CODE + 8);
                assert_eq!(stats().invalidated, before.invalidated + 1);
                assert_eq!(stats().blocks, before.blocks);
                // Tier 1 must observe the change recorded by the interpreted ic ivau.
                g.cpu.state_mut().pc = target;
                assert_eq!(appine_dbt_run(thread, g.cpu.state_mut()), EXIT_SVC);
                assert_eq!(g.cpu.state().x[0], u64::from(value));

                appine_dbt_flush(thread);
                (*copy).pc = target;
                assert_eq!(appine_dbt_run(thread, copy), EXIT_SVC);
                assert_eq!((*copy).x[0], u64::from(value));
                assert_eq!(stats().flushes, before.flushes + 1);
            }
        }
        appine_dbt_detach(thread);
        appine_dbt_free(space, 0);
        appine_mmu_free(mmu);
        assert_eq!(libc::munmap(map, prefix + page), 0);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[test]
fn swapped_cpu_states_use_their_guest_code_and_reuse_clean_tails() {
    use appine_engine::CpuState;

    // The spare CPU pool is process-wide. Isolate it so we can require both addresses back.
    if std::env::var_os("APPINE_TEST_CPU_SPARES").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "swapped_cpu_states_use_their_guest_code_and_reuse_clean_tails",
            ])
            .env("APPINE_TEST_CPU_SPARES", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let resident = |cpu: &Cpu| {
        let tail = cpu.state() as *const CpuState as usize + size_of::<CpuState>();
        // Exclude any shared host page at the end of the ABI prefix.
        let start = tail.next_multiple_of(page);
        let end = tail + 4096 * 16 + 64 * size_of::<u64>() + size_of::<usize>();
        let mut pages = vec![0u8; (end - start).div_ceil(page)];
        assert_eq!(
            unsafe { libc::mincore(start as *mut _, end - start, pages.as_mut_ptr()) },
            0
        );
        pages.iter().filter(|p| *p & 1 != 0).count()
    };

    let mut a = Guest::new();
    let mut b = Guest::new();
    let mut first = Dbt::new().unwrap();
    let mut second = Dbt::new().unwrap();
    let target = CODE + PAGE_SIZE;
    for (g, dbt, value) in [(&mut a, &mut first, 11), (&mut b, &mut second, 22)] {
        g.code(target, &[movz_x0(value), SVC]);
        assert_eq!(resident(&g.cpu), 0);
        g.cpu.state_mut().pc = target;
        assert_eq!(g.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(resident(&g.cpu), 0);
        assert_eq!(g.run_at(dbt, target), u64::from(value));
        let n = resident(&g.cpu);
        if page == 4096 {
            assert_eq!(n, 3); // slot 0, target slot, used bitmap + cookie
        } else {
            assert!((1..=3).contains(&n));
        }
        unsafe { g.cpu.reset(&g.mmu) };
        // Bitmap reset clears only touched slots without faulting untouched jump-cache pages.
        assert_eq!(resident(&g.cpu), n);
        assert_eq!(g.run_at(dbt, target), u64::from(value));
    }
    std::mem::swap(a.cpu.state_mut(), b.cpu.state_mut());
    // The MMU moved with each prefix. Try both attachment pairings at the same warm PC.
    assert_eq!(a.run_at(&mut second, target), 22);
    assert_eq!(b.run_at(&mut first, target), 11);
    assert_eq!(a.run_at(&mut first, target), 22);
    assert_eq!(b.run_at(&mut second, target), 11);

    let a_addr = std::ptr::from_ref(a.cpu.state());
    let b_addr = std::ptr::from_ref(b.cpu.state());
    // Pass 1: hot spare reuse clears touched slots without MADV_DONTNEED or faulting untouched
    // tail pages. Pass 2: memory-pressure trim discards idle spare tails back to demand-zero pages.
    for trim_spares in [false, true] {
        drop(a.cpu);
        drop(b.cpu);
        if trim_spares {
            appine_engine::trim_dbt_pool();
        }
        b.cpu = unsafe { Cpu::new(&b.mmu) };
        a.cpu = unsafe { Cpu::new(&a.mmu) };
        for (g, addr, dbt, value) in [
            (&mut b, b_addr, &mut second, 22),
            (&mut a, a_addr, &mut first, 11),
        ] {
            assert_eq!(std::ptr::from_ref(g.cpu.state()), addr);
            if trim_spares {
                assert_eq!(resident(&g.cpu), 0);
            } else {
                assert!(resident(&g.cpu) <= 3);
            }
            let before = dbt.stats().exits_svc;
            assert_eq!(g.run_at(dbt, target), value);
            assert_eq!(dbt.stats().exits_svc, before + 1);
        }
    }
}

#[test]
fn indirect_branches_into_empty_jump_cache_slots() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_pages(4);
        let page = &mut g.pages[3].0;
        page[0..4].copy_from_slice(&SVC.to_le_bytes());
        page[4..8].copy_from_slice(&SVC.to_le_bytes());
        unsafe {
            g.mmu
                .map(
                    0,
                    NonNull::new(page.as_mut_ptr()).unwrap(),
                    PAGE_SIZE,
                    prot::READ | prot::EXEC,
                )
                .unwrap();
        }
        for (i, op) in [0xd61f_0020, 0xd63f_03c0, 0xd65f_0020, RET]
            .into_iter()
            .enumerate()
        {
            let src = CODE + (i as u64 + 1) * 16;
            g.code(src, &[op]);
            for raw in [0, 1, 4, 5, 0xab00_0000_0000_0004, 0xcd00_0000_0000_0005] {
                unsafe { g.cpu.reset(&g.mmu) };
                let s = g.cpu.state_mut();
                s.pc = src;
                s.x[1] = raw;
                s.x[30] = raw;
                let target = raw & 0xff;
                if target & 3 == 0 {
                    assert_eq!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 });
                    assert_eq!(g.cpu.state().pc, target + 4);
                } else {
                    assert_eq!(
                        dbt.run(&mut g.cpu),
                        Exit::Fault {
                            addr: target,
                            access: Access::Exec,
                            kind: FaultKind::Alignment,
                        }
                    );
                }
                if i == 1 {
                    assert_eq!(g.cpu.state().x[30], src + 4);
                }
            }
        }
    }
}

#[test]
fn members_share_file_code_and_keep_jit_code_apart() {
    // Two address spaces share one instance: the first page is a registered file (shared), and
    // the second page is each one's own JIT code. A shared block calls the second page directly:
    // after the first member links it, the second member must still reach its own code
    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let file = DbtSource {
        start: CODE,
        len: PAGE_SIZE,
        id: [1, 2, 0, 3, 4],
    };
    space.share(&[file]);
    let jit = CODE + PAGE_SIZE;
    let tags = [space.new_tag().unwrap(), space.new_tag().unwrap()];
    let mut members: Vec<(Guest, Dbt)> = (0..2)
        .map(|i| {
            let mut g = Guest::new();
            g.code(CODE, &[bl(CODE, jit), SVC]);
            g.code(jit, &[movz_x0(i as u16 + 1), RET]);
            (g, Dbt::attach(&space, tags[i]).unwrap())
        })
        .collect();
    for round in 0..3 {
        for (n, (g, dbt)) in members.iter_mut().enumerate() {
            assert_eq!(g.run(dbt), n as u64 + 1, "round {round}");
        }
    }
    // The second member translated only its own JIT code; the two blocks of the first page are
    // the ones the first member translated
    assert_eq!(members[1].1.stats().blocks, 1);
    // A pc beyond 48 bits never finds a tagged block: the second member branches to "the first
    // member's tag | the JIT code's address"
    let (g, dbt) = &mut members[1];
    let forged = jit | u64::from(tags[0]) << 48;
    g.code(CODE + 8, &[0xd61f_0020]); // br x1
    g.cpu.state_mut().x[1] = forged;
    g.cpu.state_mut().pc = CODE + 8;
    assert!(
        matches!(dbt.run(&mut g.cpu), Exit::Fault { addr, access: Access::Exec, .. } if addr == forged)
    );
}

#[test]
fn unshare_demotes_conflicting_range_while_keeping_other_ranges_shared() {
    use appine_engine::UnshareResult;

    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let page0 = DbtSource {
        start: CODE,
        len: PAGE_SIZE,
        id: [1, 10, 0, 3, 4],
    };
    let page1_addr = CODE + PAGE_SIZE;
    let page1 = DbtSource {
        start: page1_addr,
        len: PAGE_SIZE,
        id: [1, 11, 0, 3, 4],
    };
    space.share(&[page0, page1]);
    let tags = [space.new_tag().unwrap(), space.new_tag().unwrap()];
    let mut g1 = Guest::new();
    let mut g2 = Guest::new();
    for g in [&mut g1, &mut g2] {
        g.code(CODE, &[bl(CODE, page1_addr), SVC]);
        g.code(page1_addr, &[movz_x0(11), RET]);
    }
    let mut d1 = Dbt::attach(&space, tags[0]).unwrap();
    let mut d2 = Dbt::attach(&space, tags[1]).unwrap();

    // Both members share page0 and page1, and page0 directly chains to page1.
    assert_eq!(g1.run(&mut d1), 11);
    assert_eq!(g1.run(&mut d1), 11);
    assert_eq!(g2.run(&mut d2), 11);
    assert_eq!(d2.stats().blocks, 0);

    // Member 2 maps different code at page1; demote page1 while keeping page0 shared.
    g2.code(page1_addr, &[movz_x0(22), RET]);
    assert_eq!(space.unshare(&[page0]), UnshareResult::Ok);

    let d1_blocks_before = d1.stats().blocks;
    for round in 0..3 {
        assert_eq!(g1.run(&mut d1), 11, "member 1 round {round}");
        assert_eq!(g2.run(&mut d2), 22, "member 2 round {round}");
    }
    // Each member translated only its private page1 block; page0 stayed shared.
    assert_eq!(d1.stats().blocks - d1_blocks_before, 1);
    assert_eq!(d2.stats().blocks, 1);

    // Demoting every remaining range (empty slice) isolates page0 too.
    g1.code(CODE, &[movz_x0(33), SVC]);
    g2.code(CODE, &[movz_x0(44), SVC]);
    assert_eq!(space.unshare(&[]), UnshareResult::Ok);
    for round in 0..2 {
        assert_eq!(g1.run(&mut d1), 33, "empty unshare m1 round {round}");
        assert_eq!(g2.run(&mut d2), 44, "empty unshare m2 round {round}");
    }
}

#[test]
fn barriers_resume_in_rewritten_code() {
    for barrier in [0xd503_3b9f, 0xd503_3fdf] {
        // dsb ish, isb
        let Some(mut dbt) = Dbt::new() else {
            return;
        };
        let mut g = Guest::new();
        let next = CODE + 8;
        g.code(CODE, &[0xd50b_7521, barrier, movz_x0(1), SVC]); // ic ivau, x1
        assert_eq!(g.run_at(&mut dbt, next), 1);
        g.code(next, &[movz_x0(2)]);
        g.cpu.state_mut().x[1] = (0xab << 56) | CODE;
        assert_eq!(g.run(&mut dbt), 2);
        assert_eq!(g.cpu.state().ivau_page, 0);
        assert_eq!(dbt.stats().exits_interp, 0);
        assert!(dbt.stats().invalidated > 0);
    }
}

#[test]
fn ic_ivau_invalidates_page_zero() {
    let Some(mut dbt) = Dbt::new() else { return };
    let mut g = Guest::with_pages(4);
    let page = &mut g.pages[3].0;
    page[..4].copy_from_slice(&movz_x0(1).to_le_bytes());
    page[4..8].copy_from_slice(&SVC.to_le_bytes());
    unsafe {
        g.mmu
            .map(
                0,
                NonNull::new(page.as_mut_ptr()).unwrap(),
                PAGE_SIZE,
                prot::READ | prot::EXEC,
            )
            .unwrap();
    }
    g.code(CODE, &[0xd50b_7521, 0xd503_3b9f, 0xd61f_0040]); // ic ivau, x1; dsb ish; br x2
    assert_eq!(g.run_at(&mut dbt, 0), 1);
    for (tag, value) in [(0xab << 56, 2), (0, 3)] {
        g.pages[3].0[..4].copy_from_slice(&movz_x0(value).to_le_bytes());
        g.cpu.state_mut().x[1] = tag;
        assert_eq!(g.run(&mut dbt), u64::from(value));
    }
}

#[test]
fn invalidation_keeps_blocks_whose_code_did_not_change() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::new();
    let other = CODE + 0x100;
    g.code(CODE, &[movz_x0(7), SVC]);
    g.code(other, &[movz_x0(8), SVC]);
    assert_eq!(g.run(&mut dbt), 7);
    assert_eq!(g.run_at(&mut dbt, other), 8);
    // The JIT changed only one place in the same page, with a per-page ic ivau: only the changed
    // block is invalidated and translated again
    g.code(other, &[movz_x0(9), SVC]);
    let before = dbt.stats();
    dbt.invalidate(&g.cpu, CODE, PAGE_SIZE);
    assert_eq!(g.run(&mut dbt), 7);
    assert_eq!(g.run_at(&mut dbt, other), 9);
    let after = dbt.stats();
    assert_eq!(after.invalidated - before.invalidated, 1);
    assert_eq!(after.blocks - before.blocks, 1);
    // The retired record for `other` is between the new block and the live block at CODE.
    g.code(CODE, &[movz_x0(10), SVC]);
    dbt.invalidate(&g.cpu, CODE, PAGE_SIZE);
    assert_eq!(g.run(&mut dbt), 10);
    assert_eq!(g.run_at(&mut dbt, other), 9);
    assert_eq!(dbt.stats().invalidated - after.invalidated, 1);
}

#[test]
fn recheck_retires_only_blocks_that_changed() {
    let _pool = lock_pool();
    const KEY: u64 = 0x5eed_0003;
    let Some(mut dbt) = keyed_dbt(KEY) else {
        return;
    };
    let mut g = Guest::new();
    let second = CODE + PAGE_SIZE;
    g.code(CODE, &[b(CODE, second)]);
    g.code(second, &[movz_x0(5), SVC]);
    assert_eq!(g.run(&mut dbt), 5);
    drop(dbt);
    // Change only the second page: the first page's block and its link to the second page are
    // kept, and the second page's block is invalidated and translated again
    g.code(second, &[movz_x0(6), SVC]);
    let mut dbt = keyed_dbt(KEY).unwrap();
    assert_eq!(g.run(&mut dbt), 6);
    let after = dbt.stats();
    assert_eq!(after.invalidated, 1);
    assert_eq!(after.blocks, 1);
}

#[test]
fn parking_and_flushing_over_and_over_keeps_free_slots() {
    let _pool = lock_pool();
    const KEY: u64 = 0x5eed_0004;
    if Dbt::new().is_none() {
        return;
    }
    // With no empty slot in the table an insertion keeps searching forever: run it in another
    // thread, and a timeout counts as failure
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut dbt = keyed_dbt(KEY).unwrap();
        let mut g = Guest::new();
        let second = CODE + PAGE_SIZE;
        g.code(CODE, &[movz_x0(1), SVC]);
        g.code(second, &[movz_x0(2), SVC]);
        let source = DbtSource {
            start: CODE,
            len: 2 * PAGE_SIZE,
            id: [1, 0, 0, 0, 0],
        };
        let host = NonNull::new(g.pages[1].0.as_mut_ptr()).unwrap();
        // The smallest table has 4096 entries: leaking one tombstone per round would fill it in a
        // few thousand rounds
        for _ in 0..5000 {
            assert_eq!(g.run(&mut dbt), 1);
            assert_eq!(g.run_at(&mut dbt, second), 2);
            // The address space changed (exec of the same program) and the second page is not
            // mapped yet: returning to the pool marks it stale so the blocks there are parked
            dbt.space().set_sources(&[source]);
            drop(dbt);
            dbt = keyed_dbt(KEY).unwrap();
            dbt.space().trust(&[]);
            g.mmu.unmap(second, PAGE_SIZE).unwrap();
            g.cpu.tlb_flush();
            assert_eq!(g.run(&mut dbt), 1);
            // Mapped back: restored the first time it is executed, without retranslation
            unsafe {
                g.mmu
                    .map(second, host, PAGE_SIZE, prot::READ | prot::EXEC)
                    .unwrap();
            }
            let blocks = dbt.stats().blocks;
            assert_eq!(g.run_at(&mut dbt, second), 2);
            assert_eq!(dbt.stats().blocks, blocks);
            dbt.flush();
        }
        done.send(()).unwrap();
    });
    let result = finished.recv_timeout(std::time::Duration::from_secs(60));
    assert!(
        result.is_ok(),
        "translation table full: an insertion found no empty slot"
    );
}

#[test]
fn flushing_waits_for_threads_running_and_entering_the_same_space() {
    if Dbt::new().is_none() {
        return;
    }
    // A full flush has to wait until every other thread has stopped (parked) or left translated
    // code: half the threads keep spinning in a loop and stop only when kicked; half enter and
    // leave frequently. Never getting there (hanging) counts as failure. After the flush, the
    // thread that requested it first translates a few other pieces of code, overwriting the old
    // translations at the start of the code cache: if a thread were still running old
    // translations during the flush, it would run into them and compute wrong results or crash.
    // All threads run the same code (shared translations), with the loop count in x0
    const OTHER: u64 = CODE + 0x100;
    let program = |g: &mut Guest| {
        g.code(CODE, &[SUB_X0_1, cbnz_x0(CODE + 4, CODE), movz_x0(7), SVC]);
        for i in 0..16u16 {
            let at = OTHER + 0x10 * u64::from(i);
            g.code(at, &[movz_x0(100 + i), ADD_X1_1, SVC]);
        }
    };
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut dbt = Dbt::new().unwrap();
        let space = dbt.space().clone();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let workers: Vec<_> = (0..4)
            .map(|i| {
                let (space, stop) = (space.clone(), stop.clone());
                std::thread::spawn(move || {
                    let mut dbt = Dbt::attach(&space, 0).unwrap();
                    let mut g = Guest::new();
                    program(&mut g);
                    let mut runs = 0u64;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        g.cpu.state_mut().pc = CODE;
                        g.cpu.state_mut().x[0] = if i % 2 == 0 { 200_000 } else { 1 };
                        run_to_svc(&mut dbt, &mut g.cpu);
                        assert_eq!(g.cpu.state().x[0], 7);
                        runs += 1;
                    }
                    (runs, dbt.stats().flushes)
                })
            })
            .collect();
        let mut g = Guest::new();
        program(&mut g);
        for _ in 0..200 {
            dbt.flush();
            for i in 0..16u16 {
                g.cpu.state_mut().pc = OTHER + 0x10 * u64::from(i);
                run_to_svc(&mut dbt, &mut g.cpu);
                assert_eq!(g.cpu.state().x[0], u64::from(100 + i));
            }
            g.cpu.state_mut().pc = CODE;
            g.cpu.state_mut().x[0] = 1;
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], 7);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut flushes = dbt.stats().flushes;
        for w in workers {
            let (runs, n) = w.join().unwrap();
            assert!(runs > 0);
            flushes += n;
        }
        done.send(flushes).unwrap();
    });
    let flushes = finished
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("a full flush kept waiting for the other threads to stop, or a thread failed");
    // Every flush request results in exactly one flush (done by the thread that sees it first)
    assert_eq!(flushes, 200);
}

fn cbnz_x0(from: u64, to: u64) -> u32 {
    imm19(0xb500_0000, from, to, 0)
}

/// Runs to an svc, continuing when interrupted (a full flush needs the other threads to stop).
fn run_to_svc(dbt: &mut Dbt, cpu: &mut Cpu) {
    loop {
        match dbt.run(cpu) {
            Exit::Svc { imm: 0 } => return,
            Exit::Kick => {}
            e => panic!("unexpected exit {e:?}"),
        }
    }
}

#[test]
fn returns_follow_x30_even_when_the_prediction_is_wrong() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::new();
    let f = CODE + 0x100;
    let other = CODE + 0x200;
    g.code(CODE, &[bl(CODE, f), movz_x0(7), SVC]);
    // An ordinary call and return: returns to just after the call
    g.code(f, &[RET]);
    assert_eq!(g.run(&mut dbt), 7);
    assert_eq!(g.run(&mut dbt), 7);
    // The callee changed x30 (as longjmp does): the shadow stack top does not match, so return by
    // x30
    g.code(f, &[adr_x30(f, other), RET]);
    g.code(other, &[movz_x0(9), SVC]);
    dbt.invalidate(&g.cpu, f, 4);
    assert_eq!(g.run(&mut dbt), 9);
}

fn adr_x30(from: u64, to: u64) -> u32 {
    let off = (to as i64 - from as i64) as u32;
    0x1000_001e | (off & 3) << 29 | ((off >> 2) & 0x7_ffff) << 5
}

#[test]
fn returning_to_the_empty_entry_marker_is_still_checked() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::new();
    // An empty shadow-stack entry records guest address 1: when x30 equals it, return still goes
    // by x30, giving a pc alignment fault
    g.code(CODE, &[0xd280_003e, RET]); // movz x30, #1; ret
    g.cpu.state_mut().pc = CODE;
    assert!(matches!(
        dbt.run(&mut g.cpu),
        Exit::Fault {
            addr: 1,
            kind: FaultKind::Alignment,
            ..
        }
    ));
}

#[test]
fn deep_recursion_wraps_the_shadow_stack() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::new();
    let f = CODE + 0x100;
    // main: x0 = 200; bl f; svc. f recurses x0 levels deep, and x1 is incremented on each return:
    // past the shadow stack's 64 entries the bottom entries are overwritten and deeper returns
    // can only be looked up by x30, with the same result
    g.code(CODE, &[movz_x0(200), bl(CODE + 4, f), SVC]);
    let done = f + 6 * 4;
    g.code(
        f,
        &[
            cbz_x0(f, done),
            STP_FP_LR_PRE,
            SUB_X0_1,
            bl(f + 12, f),
            LDP_FP_LR_POST,
            ADD_X1_1,
            RET,
        ],
    );
    for _ in 0..2 {
        g.cpu.state_mut().x[1] = 0;
        assert_eq!(g.run(&mut dbt), 0);
        assert_eq!(g.cpu.state().x[1], 200);
        assert_eq!(g.cpu.state().sp, STACK);
    }
}

#[test]
fn cross_page_accesses_stay_in_translated_code() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    g.code(CODE, &[LDR_X0_X2, STR_X3_X4, LDP_X5_X6_X7, SVC]);
    // Each new top byte refills both pages. Repeating it exercises the cached pair.
    for (round, top_byte) in [0, 0, 0xab, 0xab, 0xff].into_iter().enumerate() {
        let tag = top_byte << 56;
        let value = 0x1122_3344_5566_7788 + round as u64;
        let s = g.cpu.state_mut();
        s.x[2] = tag | before_page(1, 4);
        s.x[3] = value;
        s.x[4] = tag | before_page(1, 2);
        s.x[7] = tag | before_page(1, 12);
        let expect = crossing(&g, 1, 4);
        g.run(&mut dbt);
        let s = g.cpu.state();
        assert_eq!(s.x[0], expect);
        assert_eq!(g.data(0, 4096 - 8) >> 48, value & 0xffff);
        assert_eq!(g.data(1, 0) & 0xffff_ffff_ffff, value >> 16);
        assert_eq!(s.x[6], crossing(&g, 1, 4));
        assert_eq!(s.x[5], g.data(0, 4096 - 12));
    }
    assert_eq!(dbt.stats().exits_interp, 0);
}

#[test]
fn tagged_group_writeback_and_exclusive_aliases() {
    let Some(mut dbt) = Dbt::new() else { return };
    let mut g = Guest::with_data();
    let f = CODE + 0x900;
    g.code(
        f,
        &[
            LDR_X0_X2,
            0xf800_8443, // str x3, [x2], #8
            0xc85f_7c85, // ldxr x5, [x4]
            0xc806_7ce3, // stxr w6, x3, [x7]
            SVC,
        ],
    );
    let s = g.cpu.state_mut();
    s.x[2] = (0xab << 56) | DATA;
    s.x[3] = 12345;
    s.x[4] = (0xcd << 56) | (DATA + 8);
    s.x[7] = DATA + 8;
    let pair = (g.data(0, 0), g.data(0, 8));
    g.run_at(&mut dbt, f);
    let s = g.cpu.state();
    assert_eq!((s.x[0], s.x[5]), pair);
    assert_eq!(s.x[2], (0xab << 56) | (DATA + 8));
    assert_eq!(s.x[6], 0);
    assert_eq!((g.data(0, 0), g.data(0, 8)), (12345, 12345));
    assert!(dbt.stats().insns_grouped > 0);
    assert_eq!(dbt.stats().exits_interp, 0);
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn exceptions_clear_translated_exclusive_reservations() {
    use std::sync::atomic::{AtomicU32, Ordering};

    const LDAXR: u32 = 0xc85f_fc20; // ldaxr x0, [x1]
    const STLXR: u32 = 0xc802_fc23; // stlxr w2, x3, [x1]
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        let mut g = Guest::with_data();
        let original = g.data(0, 0);
        g.cpu.state_mut().x[1] = DATA;
        g.cpu.state_mut().x[3] = 99;
        let retry = CODE + 0x100;
        g.code(retry, &[STLXR, SVC]);
        for (i, (insn, expected)) in [
            (
                STLXR,
                Exit::Fault {
                    addr: DATA,
                    access: Access::Write,
                    kind: FaultKind::Page,
                },
            ),
            (0, Exit::Undefined { insn: 0 }),
            (0xd420_0020, Exit::Breakpoint { imm: 1 }),
            (SVC, Exit::Svc { imm: 0 }),
        ]
        .into_iter()
        .enumerate()
        {
            if insn == STLXR {
                g.mmu.protect(DATA, PAGE_SIZE, prot::READ).unwrap();
                g.cpu.tlb_flush();
            }
            let pc = CODE + 16 * i as u64;
            g.code(pc, &[LDAXR, insn]);
            assert_eq!(go(&mut g, &mut dbt, pc), expected, "{regs:?}");
            assert_eq!(g.cpu.state().x[0], original);
            if insn == STLXR {
                g.mmu
                    .protect(DATA, PAGE_SIZE, prot::READ | prot::WRITE)
                    .unwrap();
                g.cpu.tlb_flush();
            }
            g.run_at(&mut dbt, retry);
            assert_eq!(
                (g.cpu.state().x[2], g.data(0, 0)),
                (1, original),
                "{regs:?} {expected:?}"
            );
        }

        // Publish readiness after LDAXR, then spin at a block entry until the host kicks.
        let pc = CODE + 0x200;
        g.code(pc, &[LDAXR, 0x889f_fc83, 0x1400_0000]); // stlr w3, [x4]; b .
        g.cpu.state_mut().x[4] = STACK - PAGE_SIZE;
        g.cpu.state_mut().pc = pc;
        let kicker = g.cpu.kicker();
        // The guest publishes to this aligned word with STLR.
        let ready = unsafe { AtomicU32::from_ptr(g.pages[2].0.as_mut_ptr().cast()) };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while ready.load(Ordering::Acquire) == 0 {
                    std::thread::yield_now();
                }
                unsafe { kicker.kick() };
            });
            let exit = dbt.run(&mut g.cpu);
            ready.store(1, Ordering::Release); // release the helper on an unexpected early exit
            assert_eq!(exit, Exit::Kick, "{regs:?}");
        });
        assert_eq!(g.cpu.state().pc, pc + 8);
        assert_eq!(g.cpu.state().x[0], original);
        g.run_at(&mut dbt, retry);
        assert_eq!(
            (g.cpu.state().x[2], g.data(0, 0)),
            (1, original),
            "{regs:?}"
        );

        // DSB drains this IC IVAU through R_CODE between the exclusive instructions.
        let pc = CODE + 0x300;
        g.code(pc, &[LDAXR, 0xd50b_7521, 0xd503_3f9f, STLXR, SVC]);
        g.run_at(&mut dbt, pc);
        assert_eq!((g.cpu.state().x[2], g.data(0, 0)), (0, 99), "{regs:?}");
    }
}

#[test]
fn a_write_only_mapping_cannot_authorize_a_grouped_read() {
    let Some(mut dbt) = Dbt::new() else { return };
    let mut g = Guest::with_data();
    // The raw MMU can represent write-only pages even though Linux adds read permission.
    g.mmu.protect(DATA, PAGE_SIZE, prot::WRITE).unwrap();
    let f = CODE + 0xb00;
    g.code(CODE, &[STR_X3_X4, SVC]);
    g.code(f, &[LDR_X0_X2, 0xf900_0443, SVC]); // ldr x0, [x2]; str x3, [x2, #8]
    for tag in [0xab << 56, 0] {
        let s = g.cpu.state_mut();
        s.x[2] = tag | DATA;
        s.x[4] = s.x[2];
        s.x[3] = 99;
        g.run(&mut dbt);
        assert_eq!(g.data(0, 0), 99);
        let before = g.data(0, 8);
        assert_eq!(
            go(&mut g, &mut dbt, f),
            Exit::Fault {
                addr: DATA,
                access: Access::Read,
                kind: FaultKind::Page
            }
        );
        assert_eq!(g.cpu.state().pc, f);
        assert_eq!(g.data(0, 8), before);
    }
}

#[test]
fn cross_page_accesses_to_scattered_host_pages_use_tier0() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    g.code(CODE, &[LDR_X0_X2, SVC]);
    g.cpu.state_mut().x[2] = before_page(3, 4);
    // On the host, page 2 is followed by the page before page 3, so each page must be accessed
    // through the page table separately
    assert_eq!(g.run(&mut dbt), crossing(&g, 3, 4));
    assert_eq!(dbt.stats().exits_interp, 1);
}

#[test]
fn cross_page_faults_are_precise() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    // A write crossing into a read-only page, a read crossing into an unmapped page: reported at
    // the second page, and the first page must not be written
    let cases = [
        (STR_X3_X4, 4, before_page(5, 4), DATA + 5 * PAGE_SIZE),
        (LDR_X0_X2, 2, before_page(6, 4), DATA + 6 * PAGE_SIZE),
        (LDR_X0_X2, 2, u64::MAX - 3, 0),
        (LDR_X0_X2, 2, (0xab01u64 << 48) | DATA, (1 << 48) | DATA),
        (
            STR_X3_X4,
            4,
            (0xab << 56) | before_page(5, 4),
            DATA + 5 * PAGE_SIZE,
        ),
    ];
    for (insn, reg, addr, fault) in cases {
        g.code(CODE, &[insn, SVC]);
        dbt.invalidate(&g.cpu, CODE, 8);
        let before = g.data(4, 4096 - 8);
        g.cpu.state_mut().x[reg] = addr;
        g.cpu.state_mut().pc = CODE;
        match dbt.run(&mut g.cpu) {
            Exit::Fault { addr, .. } if fault != 0 => assert_eq!(addr, fault),
            Exit::Fault { .. } => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(g.cpu.state().pc, CODE);
        assert_eq!(g.data(4, 4096 - 8), before);
    }
}

const LDR_X1_X2_8: u32 = 0xf940_0441; // ldr x1, [x2, #8]

// The following tests check whether accesses are grouped. An instance may come from the pool,
// carrying "no more grouping here" marks (by pc) recorded by other tests, so each test puts its
// code at its own address.

#[test]
fn exits_beyond_48_bits_keep_the_whole_pc() {
    // An exit stub keeps the guest pc and the exit reason in one data word (low 48 bits, high 16
    // bits); when the computed branch target is beyond 48 bits a different stub is used. Code in
    // the last page of the address space runs to the end of the page and falls to 2^48: the
    // instruction fetch fault reports the full address, which must not be truncated to 0
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_pages(4);
    const LAST: u64 = (1 << 48) - PAGE_SIZE;
    let page = &mut g.pages[3].0;
    page[..4].copy_from_slice(&b(LAST, LAST + 4092).to_le_bytes());
    page[4092..].copy_from_slice(&movz_x0(5).to_le_bytes());
    let host = NonNull::new(g.pages[3].0.as_mut_ptr()).unwrap();
    unsafe {
        g.mmu
            .map(LAST, host, PAGE_SIZE, prot::READ | prot::EXEC)
            .unwrap()
    };
    g.cpu.state_mut().pc = LAST;
    match dbt.run(&mut g.cpu) {
        Exit::Fault { addr, .. } => assert_eq!(addr, 1 << 48),
        other => panic!("{other:?}"),
    }
    assert_eq!(g.cpu.state().pc, 1 << 48);
    assert_eq!(g.cpu.state().x[0], 5);
}

#[test]
fn accesses_with_the_same_base_share_one_check() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::new();
    // A function prologue and epilogue around instructions that rewrite stolen registers: 6
    // memory accesses in all, checked only once
    let f = CODE + 0x100;
    g.code(
        f,
        &[
            0xa9bd_7bfd, // stp x29, x30, [sp, #-48]!
            0xa901_47f0, // stp x16, x17, [sp, #16]
            0xf900_17fb, // str x27, [sp, #40]
            0xd280_0010, // movz x16, #0
            0xd280_0011, // movz x17, #0
            0xd280_001b, // movz x27, #0
            0xa941_47f0, // ldp x16, x17, [sp, #16]
            0xf940_17fb, // ldr x27, [sp, #40]
            0xa8c3_7bfd, // ldp x29, x30, [sp], #48
            SVC,
        ],
    );
    let regs = [16, 17, 27, 29, 30];
    for (i, &r) in regs.iter().enumerate() {
        g.cpu.state_mut().x[r] = 0x1111 * (i as u64 + 1);
    }
    g.run_at(&mut dbt, f);
    for (i, &r) in regs.iter().enumerate() {
        assert_eq!(g.cpu.state().x[r], 0x1111 * (i as u64 + 1));
    }
    assert_eq!(g.cpu.state().sp, STACK);
    let s = dbt.stats();
    assert_eq!(s.insns_grouped, 5);
    assert_eq!(s.exits_interp, 0);
}

#[test]
fn shared_checks_across_scattered_host_pages_are_undone() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    let f = CODE + 0x200;
    g.code(f, &[LDR_X0_X2, LDR_X1_X2_8, SVC]);
    // Each of the two accesses stays within a page, but together they cross into the next page,
    // which is not adjacent on the host: falls back to Tier 0, and from the second time on this
    // block is no longer grouped
    for (ungrouped, interp) in [(0, 1), (1, 2), (1, 2)] {
        g.cpu.state_mut().x[2] = before_page(3, 8);
        g.run_at(&mut dbt, f);
        assert_eq!(g.cpu.state().x[0], g.data(2, 4096 - 8));
        assert_eq!(g.cpu.state().x[1], g.data(3, 0));
        let s = dbt.stats();
        assert_eq!((s.ungrouped, s.exits_interp), (ungrouped, interp));
    }
    // The same code elsewhere, accessing two pages that are adjacent on the host, still shares
    // one check
    let f = CODE + 0x300;
    g.code(f, &[LDR_X0_X2, LDR_X1_X2_8, SVC]);
    g.cpu.state_mut().x[2] = before_page(1, 8);
    g.run_at(&mut dbt, f);
    assert_eq!(g.cpu.state().x[1], g.data(1, 0));
    let s = dbt.stats();
    assert_eq!((s.ungrouped, s.insns_grouped), (1, 2));
}

#[test]
fn shared_checks_cover_accesses_behind_branches() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    // The second load comes after a conditional branch, and the next page it accesses is not
    // mapped; when x0 is 0 it does not execute
    let f = CODE + 0x400;
    g.code(f, &[LDR_X0_X2, cbz_x0(f + 4, f + 12), LDR_X1_X2_8, SVC]);
    g.pages[8].0[4096 - 8..].fill(0);
    g.cpu.state_mut().x[1] = 7;
    for ungrouped in [0, 1, 1] {
        g.cpu.state_mut().x[2] = before_page(6, 8);
        g.run_at(&mut dbt, f);
        assert_eq!(g.cpu.state().x[0], 0);
        assert_eq!(g.cpu.state().x[1], 7);
        assert_eq!(dbt.stats().ungrouped, ungrouped);
    }
}

#[test]
fn alternating_group_leaders_in_same_slot_are_both_ungrouped() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    // Three leaders spaced by 64 * 4 = 256 bytes: all three mapped to the same direct-mapped
    // strikes[64] slot previously, so alternating failures evicted each other forever.
    let leaders = [CODE + 0x200, CODE + 0x300, CODE + 0x400];
    for &f in &leaders {
        g.code(f, &[LDR_X0_X2, LDR_X1_X2_8, SVC]);
    }
    // Round 1 records first strikes; round 2 ungroups all three; round 3 stays ungrouped.
    for (ungrouped, interp) in [(0, 3), (3, 6), (3, 6)] {
        for &f in &leaders {
            g.cpu.state_mut().x[2] = before_page(3, 8);
            g.run_at(&mut dbt, f);
            assert_eq!(g.cpu.state().x[0], g.data(2, 4096 - 8));
            assert_eq!(g.cpu.state().x[1], g.data(3, 0));
        }
        assert_eq!(
            (dbt.stats().ungrouped, dbt.stats().exits_interp),
            (ungrouped, interp)
        );
    }
}

#[test]
fn watchpoints_send_only_watched_pages_to_tier0() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    let f = CODE + 0x500;
    g.code(f, &[LDR_X0_X2, STR_X3_X4, SVC]);
    let page = DATA + 4 * PAGE_SIZE;
    let watched = page + 0x100;
    g.cpu
        .state_mut()
        .set_hw_debug(&[], &[(watched, watched + 8, WATCH_STORE)]);
    let interp = |dbt: &Dbt| dbt.stats().exits_interp;
    // Read the write-watched page and write another page: the first time misses the TLB and is
    // executed by Tier 0, which fills the table; after that everything stays in translated code
    let s = g.cpu.state_mut();
    (s.x[2], s.x[3], s.x[4]) = (page + 0x108, 5, DATA + 0x10);
    for _ in 0..2 {
        assert_eq!(go(&mut g, &mut dbt, f), Exit::Svc { imm: 0 });
    }
    let before = interp(&dbt);
    assert_eq!(go(&mut g, &mut dbt, f), Exit::Svc { imm: 0 });
    assert_eq!(interp(&dbt), before);
    assert_eq!(g.cpu.state().x[0], g.data(4, 0x108));
    // Writing bytes of the watched page that are not watched: executed by Tier 0 every time
    g.cpu.state_mut().x[4] = page + 0x108;
    for i in 1..=2 {
        assert_eq!(go(&mut g, &mut dbt, f), Exit::Svc { imm: 0 });
        assert_eq!(interp(&dbt), before + i);
    }
    assert_eq!(g.data(4, 0x108), 5);
    // Writing the watched bytes: stops at this instruction without writing; the preceding read
    // has already executed
    let old = g.data(4, 0x100);
    let s = g.cpu.state_mut();
    (s.x[0], s.x[4]) = (0, (0xab << 56) | (watched + 4));
    let hit = Exit::Fault {
        addr: watched + 4,
        access: Access::Write,
        kind: FaultKind::Watchpoint,
    };
    assert_eq!(go(&mut g, &mut dbt, f), hit);
    assert_eq!(g.cpu.state().pc, f + 4);
    assert_eq!(g.cpu.state().x[0], g.data(4, 0x108));
    assert_eq!(g.data(4, 0x100), old);
    // Read watchpoint: the read half does not enter the TLB either
    g.cpu
        .state_mut()
        .set_hw_debug(&[], &[(watched, watched + 8, WATCH_LOAD)]);
    let s = g.cpu.state_mut();
    (s.x[2], s.x[4]) = (watched, DATA + 0x10);
    let hit = Exit::Fault {
        addr: watched,
        access: Access::Read,
        kind: FaultKind::Watchpoint,
    };
    assert_eq!(go(&mut g, &mut dbt, f), hit);
    assert_eq!(g.cpu.state().pc, f);
    // After removing it, the whole page is in translated code again
    g.cpu.state_mut().set_hw_debug(&[], &[]);
    g.cpu.state_mut().x[4] = page + 0x100;
    assert_eq!(go(&mut g, &mut dbt, f), Exit::Svc { imm: 0 });
    let before = interp(&dbt);
    assert_eq!(go(&mut g, &mut dbt, f), Exit::Svc { imm: 0 });
    assert_eq!(interp(&dbt), before);
    assert_eq!(g.data(4, 0x100), 5);
}

#[test]
fn watchpoints_stop_inside_shared_checks_and_atomics() {
    let Some(mut dbt) = Dbt::new() else {
        return;
    };
    let mut g = Guest::with_data();
    // Several stack writes in a function prologue sharing one check: stops at the instruction
    // writing the watched slot, with the earlier ones already executed
    let f = CODE + 0x600;
    g.code(
        f,
        &[
            0xa9bd_7bfd, // stp x29, x30, [sp, #-48]!
            0xa901_47f0, // stp x16, x17, [sp, #16]
            0xf900_17fb, // str x27, [sp, #40]
            0x9100_c3ff, // add sp, sp, #48
            SVC,
        ],
    );
    let slot = STACK - 8;
    g.cpu
        .state_mut()
        .set_hw_debug(&[], &[(slot, slot + 8, WATCH_STORE)]);
    g.cpu.state_mut().x[29] = 0x2929;
    let hit = Exit::Fault {
        addr: slot,
        access: Access::Write,
        kind: FaultKind::Watchpoint,
    };
    assert_eq!(go(&mut g, &mut dbt, f), hit);
    assert_eq!(g.cpu.state().pc, f + 8);
    assert_eq!(g.cpu.state().sp, STACK - 48);
    let stack = &g.pages[2].0;
    assert_eq!(
        u64::from_le_bytes(stack[4096 - 48..4096 - 40].try_into().unwrap()),
        0x2929
    );
    // Not a case of the group being unable to share a check: "no more grouping here" is not
    // recorded
    assert_eq!(dbt.stats().ungrouped, 0);
    g.cpu.state_mut().set_hw_debug(&[], &[]);
    assert_eq!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 });
    assert_eq!(g.cpu.state().sp, STACK);

    // An atomic read-modify-write counts as a read: a read watchpoint must stop it too
    let f = CODE + 0x700;
    g.code(f, &[0xf825_00e6, SVC]); // ldadd x5, x6, [x7]
    let at = DATA + 4 * PAGE_SIZE + 0x200;
    g.cpu.state_mut().x[7] = at;
    g.cpu.state_mut().x[5] = 1;
    assert_eq!(go(&mut g, &mut dbt, f), Exit::Svc { imm: 0 });
    let after = g.data(4, 0x200);
    g.cpu
        .state_mut()
        .set_hw_debug(&[], &[(at, at + 8, WATCH_LOAD)]);
    let exit = go(&mut g, &mut dbt, f);
    assert!(
        matches!(exit, Exit::Fault { kind: FaultKind::Watchpoint, addr, .. } if addr == at),
        "{exit:?}"
    );
    assert_eq!(g.cpu.state().pc, f);
    assert_eq!(g.data(4, 0x200), after);
}

#[test]
fn memops_accelerate_large_and_preserve_small_and_fallbacks() {
    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let mut dbt = Dbt::attach(&space, 0).unwrap();
    let mut g = Guest::with_data();

    // Stub functions at distinct entry PCs: if guest code runs (small n < 128 or fallback), they
    // return sentinel 0x7777; if exec_memop runs, it completes the operation and returns via x30.
    let f_memset = CODE + 0x100;
    let f_memcpy = CODE + 0x120;
    let f_memmove = CODE + 0x140;
    let f_memcmp = CODE + 0x160;
    let f_memchr = CODE + 0x180;
    let f_strncmp = CODE + 0x1a0;
    for pc in [f_memset, f_memcpy, f_memmove, f_memcmp, f_memchr, f_strncmp] {
        g.code(pc, &[movz_x0(0x7777), RET]);
    }
    space.set_memops(&[
        DbtMemop {
            pc: f_memset,
            kind: MEMOP_MEMSET,
            reserved: 0,
        },
        DbtMemop {
            pc: f_memcpy,
            kind: MEMOP_MEMCPY,
            reserved: 0,
        },
        DbtMemop {
            pc: f_memmove,
            kind: MEMOP_MEMMOVE,
            reserved: 0,
        },
        DbtMemop {
            pc: f_memcmp,
            kind: MEMOP_MEMCMP,
            reserved: 0,
        },
        DbtMemop {
            pc: f_memchr,
            kind: MEMOP_MEMCHR,
            reserved: 0,
        },
        DbtMemop {
            pc: f_strncmp,
            kind: MEMOP_STRNCMP,
            reserved: 0,
        },
    ]);

    let caller = CODE + 0x40;
    g.code(caller, &[0xd63f_0120, SVC]); // blr x9; svc #0
    let call = |g: &mut Guest, dbt: &mut Dbt, target: u64, x0: u64, x1: u64, x2: u64| -> u64 {
        let s = g.cpu.state_mut();
        s.x[9] = target;
        s.x[0] = x0;
        s.x[1] = x1;
        s.x[2] = x2;
        g.run_at(dbt, caller)
    };

    // Small operations (n < 128) stay inline in Tier 1 and execute the guest stub.
    assert_eq!(call(&mut g, &mut dbt, f_memset, DATA, 0x5a, 127), 0x7777);
    assert_eq!(
        call(&mut g, &mut dbt, f_memcpy, DATA, DATA + 0x100, 64),
        0x7777
    );

    // Cross-page memset across scattered host pages (DATA + 2*4096 and DATA + 3*4096 are reversed
    // in host memory).
    let p2_end = before_page(3, 64);
    assert_eq!(call(&mut g, &mut dbt, f_memset, p2_end, 0xa5, 256), p2_end);
    assert!(g.pages[6].0[4096 - 64..].iter().all(|&b| b == 0xa5));
    assert!(g.pages[5].0[..192].iter().all(|&b| b == 0xa5));

    // Cross-page memcpy from DATA + 0 (pages 3, 4) into DATA + 2*4096 (scattered pages 6, 5).
    for (i, b) in g.pages[3].0[4096 - 100..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    for (i, b) in g.pages[4].0[..200].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(5).wrapping_add(7);
    }
    let src = before_page(1, 100);
    let dst = before_page(3, 100);
    assert_eq!(call(&mut g, &mut dbt, f_memcpy, dst, src, 300), dst);
    assert_eq!(&g.pages[6].0[4096 - 100..], &g.pages[3].0[4096 - 100..]);
    assert_eq!(&g.pages[5].0[..200], &g.pages[4].0[..200]);

    // Overlapping memmove in both directions across a scattered page boundary.
    let expected: Vec<u8> = g.pages[6].0[4096 - 100..]
        .iter()
        .chain(&g.pages[5].0[..156])
        .copied()
        .collect();
    // Backward copy: dst > src, overlapping across page 2 -> page 3.
    let dst_fwd = dst + 32;
    assert_eq!(
        call(&mut g, &mut dbt, f_memmove, dst_fwd, dst, 256),
        dst_fwd
    );
    let moved_fwd: Vec<u8> = g.pages[6].0[4096 - 68..]
        .iter()
        .chain(&g.pages[5].0[..188])
        .copied()
        .collect();
    assert_eq!(moved_fwd, expected);
    // Forward copy: dst < src, moving back to dst.
    assert_eq!(call(&mut g, &mut dbt, f_memmove, dst, dst_fwd, 256), dst);
    let moved_back: Vec<u8> = g.pages[6].0[4096 - 100..]
        .iter()
        .chain(&g.pages[5].0[..156])
        .copied()
        .collect();
    assert_eq!(moved_back, expected);

    // memcmp equal and differing across pages.
    assert_eq!(call(&mut g, &mut dbt, f_memcmp, src, dst, 256), 0);
    g.pages[5].0[10] = g.pages[4].0[10].wrapping_add(1);
    let cmp = call(&mut g, &mut dbt, f_memcmp, src, dst, 256) as i64;
    assert!(cmp < 0, "expected negative memcmp result, got {cmp}");

    // memchr across pages, preserving a TBI top-byte tag on the returned pointer.
    g.pages[6].0[4096 - 100..].fill(b'x');
    g.pages[5].0[..200].fill(b'x');
    g.pages[5].0[42] = b'Z';
    let tagged_dst = dst | (0xab_u64 << 56);
    assert_eq!(
        call(&mut g, &mut dbt, f_memchr, tagged_dst, b'Z' as u64, 300),
        tagged_dst + 142
    );
    assert_eq!(
        call(&mut g, &mut dbt, f_memchr, tagged_dst, b'Q' as u64, 300),
        0
    );

    // strncmp stops at NUL before n and distinguishes differing bytes.
    g.pages[3].0[4096 - 100..].fill(b'a');
    g.pages[4].0[..200].fill(b'a');
    g.pages[6].0[4096 - 100..].fill(b'a');
    g.pages[5].0[..200].fill(b'a');
    g.pages[4].0[50] = 0;
    g.pages[5].0[50] = 0;
    g.pages[4].0[51] = b'1';
    g.pages[5].0[51] = b'2';
    assert_eq!(call(&mut g, &mut dbt, f_strncmp, src, dst, 256), 0);
    g.pages[4].0[49] = b'b';
    assert!((call(&mut g, &mut dbt, f_strncmp, src, dst, 256) as i64) > 0);

    // Watchpoint active: exec_memop must decline and fall back to guest code.
    let watched = DATA + 4 * PAGE_SIZE;
    g.cpu
        .state_mut()
        .set_hw_debug(&[], &[(watched, watched + 8, WATCH_STORE)]);
    assert_eq!(call(&mut g, &mut dbt, f_memset, watched, 0x33, 256), 0x7777);
    g.cpu.state_mut().set_hw_debug(&[], &[]);

    // Precise fault pre-validation: a memset crossing from writable page 4 into read-only page 5
    // must leave page 4 untouched and fall back to guest code.
    g.pages[7].0[4096 - 64..].fill(0x11);
    let ro_cross = before_page(5, 64);
    assert_eq!(
        call(&mut g, &mut dbt, f_memset, ro_cross, 0xee, 256),
        0x7777
    );
    assert!(g.pages[7].0[4096 - 64..].iter().all(|&b| b == 0x11));

    // Shadow return stack stays aligned across a nested caller -> memop call -> caller ret.
    let outer = CODE + 0x200;
    let inner = CODE + 0x220;
    g.code(outer, &[bl(outer, inner), SVC]);
    g.code(
        inner,
        &[STP_FP_LR_PRE, bl(inner + 4, f_memset), LDP_FP_LR_POST, RET],
    );
    let s = g.cpu.state_mut();
    s.x[0] = DATA + 4 * PAGE_SIZE;
    s.x[1] = 0x42;
    s.x[2] = 256;
    assert_eq!(g.run_at(&mut dbt, outer), DATA + 4 * PAGE_SIZE);
    assert!(g.pages[7].0[..256].iter().all(|&b| b == 0x42));
}

#[test]
fn memops_bypass_templates_retire_on_update_and_clear_on_pool_reuse() {
    let _pool = lock_pool();
    let Some(space_a) = DbtSpace::new(0xfeed_cafe, DbtRegs::Default) else {
        return;
    };
    let mut g = Guest::with_data();
    let f = CODE + 0x300;
    let caller = CODE + 0x340;
    g.code(f, &[movz_x0(0x5555), RET]);
    g.code(caller, &[bl(caller, f), SVC]);

    // 1. Populate the global template arena from an instance WITHOUT memops first.
    {
        let space_plain = DbtSpace::new(0, DbtRegs::Default).unwrap();
        let mut dbt_plain = Dbt::attach(&space_plain, 0).unwrap();
        let s = g.cpu.state_mut();
        s.x[0] = DATA;
        s.x[1] = 0x99;
        s.x[2] = 256;
        assert_eq!(g.run_at(&mut dbt_plain, caller), 0x5555);
    }

    // 2. Register memop on space_a: must NOT reuse the plain template from above, and must retire
    //    existing translations on live updates.
    {
        let mut dbt_a = Dbt::attach(&space_a, 0).unwrap();
        // Translate f before registering memop.
        let s = g.cpu.state_mut();
        s.x[0] = DATA;
        s.x[1] = 0x99;
        s.x[2] = 256;
        assert_eq!(g.run_at(&mut dbt_a, caller), 0x5555);

        // Register memop dynamically: existing block at f must be retired.
        space_a.set_memops(&[DbtMemop {
            pc: f,
            kind: MEMOP_MEMSET,
            reserved: 0,
        }]);
        let s = g.cpu.state_mut();
        s.x[0] = DATA;
        s.x[1] = 0x99;
        s.x[2] = 256;
        assert_eq!(g.run_at(&mut dbt_a, caller), DATA);
        assert!(g.pages[3].0[..256].iter().all(|&b| b == 0x99));

        // Remove memop dynamically: must immediately revert to guest code.
        space_a.set_memops(&[]);
        g.pages[3].0[..256].fill(0);
        let s = g.cpu.state_mut();
        s.x[0] = DATA;
        s.x[1] = 0x88;
        s.x[2] = 256;
        assert_eq!(g.run_at(&mut dbt_a, caller), 0x5555);
        assert!(g.pages[3].0[..256].iter().all(|&b| b == 0));

        // Re-register before returning space_a to the pool.
        space_a.set_memops(&[DbtMemop {
            pc: f,
            kind: MEMOP_MEMSET,
            reserved: 0,
        }]);
        let s = g.cpu.state_mut();
        s.x[0] = DATA;
        s.x[1] = 0x77;
        s.x[2] = 256;
        assert_eq!(g.run_at(&mut dbt_a, caller), DATA);
    }

    // 3. Another fresh space without memops must NOT be polluted by space_a's memop translation.
    {
        let space_other = DbtSpace::new(0, DbtRegs::Default).unwrap();
        let mut dbt_other = Dbt::attach(&space_other, 0).unwrap();
        let s = g.cpu.state_mut();
        s.x[0] = DATA;
        s.x[1] = 0x66;
        s.x[2] = 256;
        assert_eq!(g.run_at(&mut dbt_other, caller), 0x5555);
    }

    // 4. Pool reuse: dropping space_a returns it to the pool under key 0xfeed_cafe; the next
    //    instance taking it without calling set_memops must NOT inherit space_a's memops.
    drop(space_a);
    let space_reused = DbtSpace::new(0xfeed_cafe, DbtRegs::Default).unwrap();
    let mut dbt_reused = Dbt::attach(&space_reused, 0).unwrap();
    g.pages[3].0[..256].fill(0);
    let s = g.cpu.state_mut();
    s.x[0] = DATA;
    s.x[1] = 0x55;
    s.x[2] = 256;
    assert_eq!(g.run_at(&mut dbt_reused, caller), 0x5555);
    assert!(g.pages[3].0[..256].iter().all(|&b| b == 0));
}

#[test]
fn memops_in_code_group_ignore_private_mappings() {
    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let mut g = Guest::with_data();
    let f = CODE + 0x400;
    let caller = CODE + 0x440;
    g.code(f, &[movz_x0(0x4444), RET]);
    g.code(caller, &[bl(caller, f), SVC]);

    let tag = space.new_tag().unwrap();
    // Register a shared range that does NOT cover f, and register f as a memop.
    space.share(&[DbtSource {
        start: CODE + PAGE_SIZE,
        len: PAGE_SIZE,
        id: [1, 2, 0, 3, 4],
    }]);
    space.set_memops(&[DbtMemop {
        pc: f,
        kind: MEMOP_MEMSET,
        reserved: 0,
    }]);

    let mut dbt = Dbt::attach(&space, tag).unwrap();
    let s = g.cpu.state_mut();
    s.x[0] = DATA;
    s.x[1] = 0x22;
    s.x[2] = 256;
    // f is outside shared ranges (private to this tag), so it must not use the shared memop.
    assert_eq!(g.run_at(&mut dbt, caller), 0x4444);
}

#[test]
fn memops_concurrent_set_memops_keeps_translations_consistent() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    const N: usize = 16;
    let ops: Vec<DbtMemop> = (0..N)
        .map(|i| DbtMemop {
            pc: CODE + 0x10 * i as u64,
            kind: MEMOP_MEMSET,
            reserved: 0,
        })
        .collect();
    let setup = |g: &mut Guest| {
        for i in 0..N {
            let f = CODE + 0x10 * i as u64;
            let caller = CODE + 0x200 + 0x10 * i as u64;
            g.code(f, &[movz_x0(0x5555), RET]);
            if i % 2 == 0 {
                g.code(caller, &[bl(caller, f), SVC]);
            } else {
                // adr x30, .+8; cbnz x2, f; svc. Race the memop gate in a batch peer too.
                g.code(caller, &[0x1000_005e, cbnz_x0(caller + 4, f) | 2, SVC]);
            }
        }
    };

    let mut dbt = Dbt::attach(&space, 0).unwrap();
    let mut g = Guest::with_data();
    setup(&mut g);

    for final_enabled in [true, false] {
        space.set_memops(if final_enabled { &[] } else { &ops });
        dbt.flush();

        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicUsize::new(0));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let (space, stop, done) = (space.clone(), stop.clone(), done.clone());
                std::thread::spawn(move || {
                    let mut dbt = Dbt::attach(&space, 0).unwrap();
                    let mut g = Guest::with_data();
                    setup(&mut g);
                    let mut i = 0usize;
                    while !stop.load(Ordering::Relaxed) {
                        let caller = CODE + 0x200 + 0x10 * (i % N) as u64;
                        g.pages[3].0[..256].fill(0);
                        let s = g.cpu.state_mut();
                        s.pc = caller;
                        s.x[0] = DATA;
                        s.x[1] = 0x7a;
                        s.x[2] = 256;
                        run_to_svc(&mut dbt, &mut g.cpu);
                        let ret = g.cpu.state().x[0];
                        if ret == DATA {
                            assert!(g.pages[3].0[..256].iter().all(|&b| b == 0x7a));
                        } else {
                            assert_eq!(ret, 0x5555);
                            assert!(g.pages[3].0[..256].iter().all(|&b| b == 0));
                        }
                        i += 1;
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();

        for round in 0..32 {
            space.set_memops(if final_enabled { &[] } else { &ops });
            if round % 4 == 0 {
                dbt.flush();
            }
            space.set_memops(if final_enabled { &ops } else { &[] });
        }
        // Let workers finish any in-flight translations racing the final update.
        let target = done.load(Ordering::Relaxed) + 64;
        while done.load(Ordering::Relaxed) < target {
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        for w in workers {
            w.join().unwrap();
        }

        // Verify directly without calling set_memops again so any stale block installed across
        // the final registration change is caught.
        for i in 0..N {
            let caller = CODE + 0x200 + 0x10 * i as u64;
            g.pages[3].0[..256].fill(0);
            let s = g.cpu.state_mut();
            s.pc = caller;
            s.x[0] = DATA;
            s.x[1] = 0x7a;
            s.x[2] = 256;
            run_to_svc(&mut dbt, &mut g.cpu);
            if final_enabled {
                assert_eq!(g.cpu.state().x[0], DATA);
                assert!(g.pages[3].0[..256].iter().all(|&b| b == 0x7a));
            } else {
                assert_eq!(g.cpu.state().x[0], 0x5555);
                assert!(g.pages[3].0[..256].iter().all(|&b| b == 0));
            }
        }
    }
}

#[test]
fn memops_in_cache_same_page_fast_path_and_sizemax() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::with_data();

        // Warm data pages 0, 1, 2 (host pages 3, 4, 6) and read-only page 5 (host page 8) in the
        // data TLB by executing one load/store per page in translated code.
        let warm = CODE + 0x20;
        g.code(
            warm,
            &[
                0xf900_0001, // str x1, [x0]
                0xf940_0043, // ldr x3, [x2]
                SVC,
            ],
        );
        let warm_rw = |g: &mut Guest, dbt: &mut Dbt, addr: u64| {
            let s = g.cpu.state_mut();
            s.x[0] = addr;
            s.x[1] = 0;
            s.x[2] = addr;
            g.run_at(dbt, warm);
        };
        warm_rw(&mut g, &mut dbt, DATA);
        warm_rw(&mut g, &mut dbt, DATA + PAGE_SIZE);
        warm_rw(&mut g, &mut dbt, DATA + 2 * PAGE_SIZE);

        let f_memset = CODE + 0x100;
        let f_memcpy = CODE + 0x120;
        let f_memmove = CODE + 0x140;
        let f_memcmp = CODE + 0x160;
        let f_memchr = CODE + 0x180;
        let f_strncmp = CODE + 0x1a0;
        for pc in [f_memset, f_memcpy, f_memmove, f_memcmp, f_memchr, f_strncmp] {
            g.code(pc, &[movz_x0(0x7777), RET]);
        }
        space.set_memops(&[
            DbtMemop {
                pc: f_memset,
                kind: MEMOP_MEMSET,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memcpy,
                kind: MEMOP_MEMCPY,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memmove,
                kind: MEMOP_MEMMOVE,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memcmp,
                kind: MEMOP_MEMCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memchr,
                kind: MEMOP_MEMCHR,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strncmp,
                kind: MEMOP_STRNCMP,
                reserved: 0,
            },
        ]);

        // Caller preserves X3..X29 and NZCV; test checks they survive every fast-path call.
        let caller = CODE + 0x40;
        g.code(caller, &[0xd63f_0120, SVC]); // blr x9; svc #0
        let call_checked =
            |g: &mut Guest, dbt: &mut Dbt, target: u64, x0: u64, x1: u64, x2: u64| -> (u64, u64) {
                let before_interp = dbt.stats().exits_interp;
                let s = g.cpu.state_mut();
                s.x[9] = target;
                s.x[0] = x0;
                s.x[1] = x1;
                s.x[2] = x2;
                for r in 3..29 {
                    if r != 9 {
                        s.x[r] = 0x1111_0000_0000_0000 + r as u64;
                    }
                }
                s.nzcv = 0xa000_0000; // N=1, Z=0, C=1, V=0
                let ret = g.run_at(dbt, caller);
                let s = g.cpu.state();
                assert_eq!(s.x[1], x1, "x1 clobbered for {regs:?}");
                assert_eq!(s.x[2], x2, "x2 clobbered for {regs:?}");
                for r in 3..29 {
                    if r != 9 {
                        assert_eq!(
                            s.x[r],
                            0x1111_0000_0000_0000 + r as u64,
                            "x{r} clobbered for {regs:?}"
                        );
                    }
                }
                assert_eq!(s.nzcv, 0xa000_0000, "NZCV clobbered for {regs:?}");
                (ret, dbt.stats().exits_interp - before_interp)
            };

        // Below fast-path threshold: must stay in guest stub (sentinel 0x7777).
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, DATA, 0xaa, 31).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memcpy, DATA, DATA + 64, 31).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memmove, DATA, DATA + 64, 31).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memcmp, DATA, DATA + 64, 7).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memchr, DATA, 0xaa, 0).0,
            0x7777
        );

        // In-cache same-page memset across every boundary length (32..=4096) with guard bytes.
        for &len in &[32usize, 33, 47, 63, 64, 65, 95, 96, 97, 127, 128, 513, 4096] {
            let off = if len == 4096 { 0 } else { 7 };
            g.pages[3].0.fill(0x55);
            let (ret, interps) = call_checked(
                &mut g,
                &mut dbt,
                f_memset,
                DATA + off as u64,
                0x1ab,
                len as u64,
            );
            assert_eq!(ret, DATA + off as u64);
            assert_eq!(interps, 0, "memset({len}) should stay in-cache");
            assert!(g.pages[3].0[..off].iter().all(|&b| b == 0x55));
            assert!(g.pages[3].0[off..off + len].iter().all(|&b| b == 0xab));
            assert!(g.pages[3].0[off + len..].iter().all(|&b| b == 0x55));
        }

        // In-cache same-page memcpy & overlapping memmove (forward, backward, and dst == src).
        let pattern: Vec<u8> = (0..4096).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        for &len in &[32usize, 33, 47, 48, 63, 64, 65, 95, 127, 255, 4096] {
            let off = if len == 4096 { 0 } else { 5 };
            g.pages[4].0.copy_from_slice(&pattern);
            g.pages[3].0.fill(0xee);
            let dst = DATA + off as u64;
            let src = DATA + PAGE_SIZE + off as u64;
            let (ret, interps) = call_checked(&mut g, &mut dbt, f_memcpy, dst, src, len as u64);
            assert_eq!(ret, dst);
            assert_eq!(interps, 0, "memcpy({len}) should stay in-cache");
            assert!(g.pages[3].0[..off].iter().all(|&b| b == 0xee));
            assert_eq!(&g.pages[3].0[off..off + len], &pattern[off..off + len]);
            assert!(g.pages[3].0[off + len..].iter().all(|&b| b == 0xee));
        }
        for &shift in &[1usize, 7, 17, 31, 33, 64] {
            for &len in &[32usize, 33, 63, 64, 95, 129] {
                // Backward overlap: dst > src
                g.pages[3].0.copy_from_slice(&pattern);
                let mut expected = pattern.clone();
                expected.copy_within(100..100 + len, 100 + shift);
                let (ret, interps) = call_checked(
                    &mut g,
                    &mut dbt,
                    f_memmove,
                    DATA + (100 + shift) as u64,
                    DATA + 100,
                    len as u64,
                );
                assert_eq!(ret, DATA + (100 + shift) as u64);
                assert_eq!(interps, 0);
                assert_eq!(
                    &g.pages[3].0[..],
                    &expected[..],
                    "bwd shift={shift} len={len}"
                );

                // Forward overlap: dst < src
                g.pages[3].0.copy_from_slice(&pattern);
                let mut expected = pattern.clone();
                expected.copy_within(100 + shift..100 + shift + len, 100);
                let (ret, interps) = call_checked(
                    &mut g,
                    &mut dbt,
                    f_memmove,
                    DATA + 100,
                    DATA + (100 + shift) as u64,
                    len as u64,
                );
                assert_eq!(ret, DATA + 100);
                assert_eq!(interps, 0);
                assert_eq!(
                    &g.pages[3].0[..],
                    &expected[..],
                    "fwd shift={shift} len={len}"
                );
            }
        }
        // dst == src no-op
        g.pages[3].0.copy_from_slice(&pattern);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memmove, DATA + 64, DATA + 64, 128),
            (DATA + 64, 0)
        );
        assert_eq!(&g.pages[3].0[..], &pattern[..]);

        // In-cache same-page memcmp: equal, self, and differing at head/middle/tail with unsigned bytes.
        for &len in &[8usize, 9, 15, 16, 17, 31, 32, 63, 127, 256, 4096] {
            let off = if len == 4096 { 0 } else { 3 };
            g.pages[3].0.copy_from_slice(&pattern);
            g.pages[4].0.copy_from_slice(&pattern);
            let a = DATA + off as u64;
            let b = DATA + PAGE_SIZE + off as u64;
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memcmp, a, b, len as u64),
                (0, 0)
            );
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memcmp, a, a, len as u64),
                (0, 0)
            );
            for &pos in &[0usize, 1, 7, len / 2, len - 1] {
                g.pages[3].0[off + pos] = 0xff;
                g.pages[4].0[off + pos] = 0x00;
                let (res, interps) = call_checked(&mut g, &mut dbt, f_memcmp, a, b, len as u64);
                assert_eq!(interps, 0);
                assert_eq!(res as i64, 255, "memcmp +diff len={len} pos={pos}");
                let (res, interps) = call_checked(&mut g, &mut dbt, f_memcmp, b, a, len as u64);
                assert_eq!(interps, 0);
                assert_eq!(res as i64, -255, "memcmp -diff len={len} pos={pos}");
                g.pages[3].0[off + pos] = pattern[off + pos];
                g.pages[4].0[off + pos] = pattern[off + pos];
            }
        }

        // In-cache first-page memchr (including n = SIZE_MAX) + cross-page SIZE_MAX fallback.
        g.pages[3].0.fill(b'a');
        g.pages[4].0.fill(b'a');
        for &pos in &[0usize, 1, 7, 8, 9, 15, 16, 31, 63, 100] {
            g.pages[3].0[5 + pos] = b'Q';
            let (res, interps) =
                call_checked(&mut g, &mut dbt, f_memchr, DATA + 5, b'Q' as u64, 200);
            assert_eq!(res, DATA + 5 + pos as u64);
            assert_eq!(interps, 0, "memchr hit pos={pos} should stay in-cache");
            // Same call with n = SIZE_MAX (as musl strnlen does) must also finish in-cache!
            let (res, interps) =
                call_checked(&mut g, &mut dbt, f_memchr, DATA + 5, b'Q' as u64, u64::MAX);
            assert_eq!(res, DATA + 5 + pos as u64);
            assert_eq!(
                interps, 0,
                "memchr(SIZE_MAX) same-page hit should stay in-cache"
            );
            g.pages[3].0[5 + pos] = b'a';
        }
        // Same-page miss returns NULL in-cache.
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memchr, DATA + 5, b'Q' as u64, 200),
            (0, 0)
        );
        // Cross-page memchr with n = SIZE_MAX and a TBI top-byte tag: falls back cleanly to
        // exec_memop and finds the match on page 1 without failing on MEMOP_MAX_BYTES.
        g.pages[4].0[77] = b'Z';
        let tagged_start = before_page(1, 32) | (0x5a_u64 << 56);
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_memchr,
                tagged_start,
                b'Z' as u64,
                u64::MAX
            ),
            (tagged_start + 32 + 77, 0)
        );
        // Cross-page strncmp with n = SIZE_MAX stops at NUL without failing on MEMOP_MAX_BYTES.
        g.pages[3].0[4096 - 32..].fill(b'm');
        g.pages[4].0[..100].fill(b'm');
        g.pages[6].0[4096 - 32..].fill(b'm');
        g.pages[5].0[..100].fill(b'm');
        g.pages[4].0[40] = 0;
        g.pages[5].0[40] = 0;
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_strncmp,
                before_page(1, 32),
                before_page(3, 32),
                u64::MAX
            ),
            (0, 0)
        );

        // Read-only page 5: warm read TLB, ensure memset declines in-cache fast path (no write TLB)
        // and falls back to guest code with zero writes.
        let ro_page = DATA + 5 * PAGE_SIZE;
        g.pages[8].0[..64].fill(0x3c);
        let read_only = CODE + 0x30;
        g.code(read_only, &[0xf940_0003, SVC]); // ldr x3, [x0]; svc #0
        g.cpu.state_mut().x[0] = ro_page;
        g.run_at(&mut dbt, read_only);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, ro_page, 0xee, 64).0,
            0x7777
        );
        assert!(g.pages[8].0[..64].iter().all(|&b| b == 0x3c));

        // Watchpoint on a previously warm page (after TLB flush): must decline fast path and fall
        // back to guest code for both 32..127 B and >= 128 B.
        g.cpu
            .state_mut()
            .set_hw_debug(&[], &[(DATA, DATA + 8, WATCH_STORE)]);
        g.cpu.tlb_flush();
        g.pages[3].0[..256].fill(0x22);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, DATA, 0x99, 64).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, DATA, 0x99, 256).0,
            0x7777
        );
        assert!(g.pages[3].0[..256].iter().all(|&b| b == 0x22));
        g.cpu.state_mut().set_hw_debug(&[], &[]);
    }
}

#[test]
fn yield_is_emitted_verbatim_and_preserves_state() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::new();
        let f = CODE + 0x100;
        g.code(
            f,
            &[
                0xd503_201f, // nop (emits nothing)
                0xd503_203f, // yield (copied verbatim)
                SVC,
            ],
        );
        g.cpu.state_mut().x[0] = 0x1234_5678;
        g.cpu.state_mut().nzcv = 0x9000_0000;
        assert_eq!(g.run_at(&mut dbt, f), 0x1234_5678);
        assert_eq!(g.cpu.state().nzcv, 0x9000_0000);
        let st = dbt.stats();
        assert_eq!(st.insns_copied, 1, "{regs:?}");
        assert_eq!(st.exits_interp, 0, "{regs:?}");
    }
}

#[test]
fn long_blocks_run_past_64_insns_and_stop_on_host_budget() {
    let _pool = lock_pool();
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // 1. A 256-instruction block (255 ALU instructions + SVC) fits in a single block and
        //    reuses cleanly via the template cache in a second instance. Use the second code page
        //    so nogroup marks recorded by other tests in page CODE do not split the template key.
        let long_pc = CODE + PAGE_SIZE;
        let mut long_code = vec![0x9100_0400u32; 255]; // add x0, x0, #1
        long_code.push(SVC);
        g.code(long_pc, &long_code);
        g.cpu.state_mut().x[0] = 10;
        assert_eq!(g.run_at(&mut dbt, long_pc), 265, "{regs:?}");
        assert_eq!(dbt.stats().blocks, 1, "{regs:?}");
        assert_eq!(dbt.stats().insns, 256, "{regs:?}");

        // Second fresh instance hits the >64-insn template cleanly (testing lazy word snapshot).
        let mut dbt2 = Dbt::with_regs(regs).unwrap();
        g.cpu.state_mut().x[0] = 100;
        assert_eq!(g.run_at(&mut dbt2, long_pc), 355, "{regs:?}");
        assert_eq!(dbt2.stats().blocks, 1, "{regs:?}");
        assert_eq!(dbt2.stats().blocks_shared, 1, "{regs:?}");

        // 2. 256 heavy ungrouped exclusive instructions exceed MAX_BLOCK_WORDS / MAX_STUBS if not
        //    split by the host budget; must split cleanly without triggering a guard failure.
        let heavy_pc = CODE + PAGE_SIZE + 0x800;
        let mut heavy_code = Vec::with_capacity(256);
        for _ in 0..127 {
            heavy_code.push(0xc85f_7c41); // ldxr x1, [x2]
            heavy_code.push(0xc803_7c41); // stxr w3, x1, [x2]
        }
        heavy_code.push(0x9100_0400); // add x0, x0, #1
        heavy_code.push(SVC);
        g.code(heavy_pc, &heavy_code);
        g.cpu.state_mut().x[0] = 41;
        g.cpu.state_mut().x[2] = DATA;
        let before_blocks = dbt.stats().blocks;
        assert_eq!(g.run_at(&mut dbt, heavy_pc), 42, "{regs:?}");
        assert!(
            dbt.stats().blocks - before_blocks >= 2,
            "heavy block should split on host budget ({regs:?})"
        );
        assert_eq!(dbt.stats().exits_interp, 0, "{regs:?}");
    }
}

#[test]
fn eight_interleaved_groups_share_checks() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();
        let f = CODE + 0x100;
        // 8 distinct base registers (x1..x8), each accessed twice in interleaved order:
        // round 0: ldr x10, [xi, #0]; add x0, x0, x10
        // round 1: ldr x10, [xi, #8]; add x0, x0, x10
        let mut code = Vec::new();
        for off_idx in [0u32, 1u32] {
            for base in 1u32..=8 {
                code.push(0xf940_000a | (off_idx << 10) | (base << 5)); // ldr x10, [x{base}, #{off}]
                code.push(0x8b0a_0000); // add x0, x0, x10
            }
        }
        code.push(SVC);
        g.code(f, &code);

        let mut expected = 0u64;
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            for i in 0..8usize {
                s.x[i + 1] = DATA + (i * 16) as u64;
            }
        }
        for i in 0..8usize {
            expected = expected
                .wrapping_add(g.data(0, i * 16))
                .wrapping_add(g.data(0, i * 16 + 8));
        }
        assert_eq!(g.run_at(&mut dbt, f), expected, "{regs:?}");
        let st = dbt.stats();
        assert_eq!(st.insns_grouped, 8, "{regs:?}");
        assert_eq!(st.exits_interp, 0, "{regs:?}");
    }
}

#[test]
fn affine_aliases_group_before_and_after_leader() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // 1. Pre-leader SUB #8 from a stolen base (x28 in Default, x25 in Go):
        //    sub x20, xBase, #8; ldr x0, [x20]; ldr x1, [xBase, #0]; ldr x2, [xBase, #16]
        let base_reg: u32 = match regs {
            DbtRegs::Default => 28,
            DbtRegs::Go => 25,
        };
        let f1 = CODE + 0x200;
        g.code(
            f1,
            &[
                0xd100_2014 | (base_reg << 5), // sub x20, xBase, #8
                0xf940_0280,                   // ldr x0, [x20]
                0xf940_0001 | (base_reg << 5), // ldr x1, [xBase, #0]
                0xf940_0802 | (base_reg << 5), // ldr x2, [xBase, #16]
                SVC,
            ],
        );
        g.cpu.state_mut().x[base_reg as usize] = DATA + 0x40;
        let before = dbt.stats();
        g.run_at(&mut dbt, f1);
        let s = g.cpu.state();
        assert_eq!(s.x[0], g.data(0, 0x38), "{regs:?}");
        assert_eq!(s.x[1], g.data(0, 0x40), "{regs:?}");
        assert_eq!(s.x[2], g.data(0, 0x50), "{regs:?}");
        assert_eq!(
            dbt.stats().insns_grouped - before.insns_grouped,
            2,
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_interp, 0, "{regs:?}");

        // 2. Pre-leader MOV X5, X2 + post-index LD1 on X5 + offset load on X2
        //    (matching ggml_gemv_q8_0_4x4_q8_0):
        let f2 = CODE + 0x280;
        g.code(
            f2,
            &[
                0xaa02_03e5, // mov x5, x2
                0x4cdf_70a0, // ld1 {v0.16b}, [x5], #16
                0x4c40_70a1, // ld1 {v1.16b}, [x5]
                0xf85f_8040, // ldur x0, [x2, #-8]
                SVC,
            ],
        );
        g.cpu.state_mut().x[2] = DATA + 0x80;
        let before = dbt.stats();
        g.run_at(&mut dbt, f2);
        let s = g.cpu.state();
        assert_eq!(s.x[0], g.data(0, 0x78), "{regs:?}");
        assert_eq!(s.x[2], DATA + 0x80, "{regs:?}");
        assert_eq!(s.x[5], DATA + 0x90, "{regs:?}");
        assert_eq!(s.v[0], [g.data(0, 0x80), g.data(0, 0x88)], "{regs:?}");
        assert_eq!(s.v[1], [g.data(0, 0x90), g.data(0, 0x98)], "{regs:?}");
        assert_eq!(
            dbt.stats().insns_grouped - before.insns_grouped,
            2,
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_interp, 0, "{regs:?}");

        // 3. Mid-group MOV X5, X2 + ADD X6, X5, #16:
        let f3 = CODE + 0x300;
        g.code(
            f3,
            &[
                0xf85f_8040, // ldur x0, [x2, #-8]
                0xaa02_03e5, // mov x5, x2
                0x9100_40a6, // add x6, x5, #16
                0xf940_00a1, // ldr x1, [x5]
                0xf940_00c3, // ldr x3, [x6]
                SVC,
            ],
        );
        g.cpu.state_mut().x[2] = DATA + 0x100;
        let before = dbt.stats();
        g.run_at(&mut dbt, f3);
        let s = g.cpu.state();
        assert_eq!(s.x[0], g.data(0, 0xf8), "{regs:?}");
        assert_eq!(s.x[1], g.data(0, 0x100), "{regs:?}");
        assert_eq!(s.x[3], g.data(0, 0x110), "{regs:?}");
        assert_eq!(
            dbt.stats().insns_grouped - before.insns_grouped,
            2,
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_interp, 0, "{regs:?}");

        // 4. Non-SP leader derived from misaligned SP must NOT suppress SP alignment fault on a
        //    later [sp] access.
        let f4 = CODE + 0x380;
        g.code(
            f4,
            &[
                0x9100_23e9, // add x9, sp, #8
                0xf940_0120, // ldr x0, [x9]
                0xf940_0521, // ldr x1, [x9, #8]
                0xf940_03e2, // ldr x2, [sp]
                SVC,
            ],
        );
        g.cpu.state_mut().sp = STACK - 24; // misaligned (mod 16 == 8)
        assert_eq!(
            go(&mut g, &mut dbt, f4),
            Exit::Fault {
                addr: STACK - 24,
                access: Access::Read,
                kind: FaultKind::StackAlignment,
            },
            "{regs:?}"
        );
        assert_eq!(g.cpu.state().pc, f4 + 12, "{regs:?}");
        g.cpu.state_mut().sp = STACK;

        // 5. Overlapping out-of-span alias (`add x3, x2, #1024`) must not collide across groups.
        let f5 = CODE + 0x400;
        g.code(
            f5,
            &[
                0xf940_0040, // ldr x0, [x2]
                0x9110_0043, // add x3, x2, #1024
                0xf940_0061, // ldr x1, [x3]
                0xf940_0464, // ldr x4, [x3, #8]
                0xf940_0445, // ldr x5, [x2, #8]
                SVC,
            ],
        );
        g.cpu.state_mut().x[2] = DATA + 0x20;
        g.run_at(&mut dbt, f5);
        let s = g.cpu.state();
        assert_eq!(s.x[0], g.data(0, 0x20), "{regs:?}");
        assert_eq!(s.x[1], g.data(0, 0x420), "{regs:?}");
        assert_eq!(s.x[4], g.data(0, 0x428), "{regs:?}");
        assert_eq!(s.x[5], g.data(0, 0x28), "{regs:?}");
    }
}

#[test]
fn stolen_base_and_mreg_accesses_group_correctly() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();
        let (stolen_a, stolen_b): (u32, u32) = match regs {
            DbtRegs::Default => (28, 16),
            DbtRegs::Go => (25, 21),
        };

        // 1. Stolen base with negative g->lo, post-index writeback, and TBI tag.
        let f1 = CODE + 0x500;
        g.code(
            f1,
            &[
                0xf85f_8000 | (stolen_a << 5), // ldur x0, [xStolen, #-8]
                0xf841_0401 | (stolen_a << 5), // ldr x1, [xStolen], #16
                0xf940_0002 | (stolen_a << 5), // ldr x2, [xStolen]
                SVC,
            ],
        );
        let tagged = (0xab_u64 << 56) | (DATA + 0x60);
        g.cpu.state_mut().x[stolen_a as usize] = tagged;
        let before = dbt.stats();
        g.run_at(&mut dbt, f1);
        let s = g.cpu.state();
        assert_eq!(s.x[0], g.data(0, 0x58), "{regs:?}");
        assert_eq!(s.x[1], g.data(0, 0x60), "{regs:?}");
        assert_eq!(s.x[2], g.data(0, 0x70), "{regs:?}");
        assert_eq!(s.x[stolen_a as usize], tagged + 16, "{regs:?}");
        assert_eq!(
            dbt.stats().insns_grouped - before.insns_grouped,
            2,
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_interp, 0, "{regs:?}");

        // 2. M_REG grouping with stolen base + stolen index advancing via ADD #imm (LSL #3),
        //    plus a store back through the same M_REG address.
        let f2 = CODE + 0x580;
        g.code(
            f2,
            &[
                // ldr x0, [xStolenA, xStolenB, lsl #3]
                0xf860_7800 | (stolen_b << 16) | (stolen_a << 5),
                // add xStolenB, xStolenB, #1
                0x9100_0400 | (stolen_b << 5) | stolen_b,
                // ldr x1, [xStolenA, xStolenB, lsl #3]
                0xf860_7801 | (stolen_b << 16) | (stolen_a << 5),
                // str x3, [xStolenA, xStolenB, lsl #3]
                0xf820_7803 | (stolen_b << 16) | (stolen_a << 5),
                SVC,
            ],
        );
        let s = g.cpu.state_mut();
        s.x[stolen_a as usize] = DATA + 0x100;
        s.x[stolen_b as usize] = 2;
        s.x[3] = 0xdead_beef_cafe_babe;
        let expect0 = g.data(0, 0x110);
        let expect1 = g.data(0, 0x118);
        let before = dbt.stats();
        g.run_at(&mut dbt, f2);
        let s = g.cpu.state();
        assert_eq!(s.x[0], expect0, "{regs:?}");
        assert_eq!(s.x[1], expect1, "{regs:?}");
        assert_eq!(s.x[stolen_b as usize], 3, "{regs:?}");
        assert_eq!(g.data(0, 0x118), 0xdead_beef_cafe_babe, "{regs:?}");
        assert_eq!(
            dbt.stats().insns_grouped - before.insns_grouped,
            2,
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_interp, 0, "{regs:?}");

        // 3. M_REG with UXTW (option=2) must NOT treat `add xIndex, xIndex, #1` as +8 across a
        //    32-bit wrap: start at x3 = 0xffff_ffff with base chosen so the first load hits
        //    DATA + 0x200, and after add x3, #1 the wrapped w3 == 0 loads from unmapped base_uxtw.
        let f3 = CODE + 0x600;
        g.code(
            f3,
            &[
                0xf863_5840, // ldr x0, [x2, w3, uxtw #3]
                0x9100_0463, // add x3, x3, #1
                0xf863_5841, // ldr x1, [x2, w3, uxtw #3]
                SVC,
            ],
        );
        let s = g.cpu.state_mut();
        let base_uxtw = (DATA + 0x200).wrapping_sub(0xffff_ffffu64 << 3);
        s.x[2] = base_uxtw;
        s.x[3] = 0xffff_ffff;
        assert!(matches!(
            go(&mut g, &mut dbt, f3),
            Exit::Fault {
                access: Access::Read,
                kind: FaultKind::Page,
                ..
            }
        ));
        assert_eq!(g.cpu.state().pc, f3 + 8, "{regs:?}");
        assert_eq!(g.cpu.state().x[0], g.data(0, 0x200), "{regs:?}");
    }
}

#[test]
fn fast_loop_accelerates_canonical_strided_loops() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // 1. Loop 1 shape (ggml_vec_dot_f16): 2 pointers += 64, cmp x6, x2; b.ne across two
        //    adjacent pages (DATA + 0x40 .. DATA + 0x1840 = 96 iterations, crossing page 0 -> 1).
        let f1 = CODE + 0x700;
        g.code(
            f1,
            &[
                0xad40_5854,            // ldp q20, q22, [x2]
                0xad40_5c95,            // ldp q21, q23, [x4]
                0xad41_6858,            // ldp q24, q26, [x2, #32]
                0x9101_0042,            // add x2, x2, #0x40
                0xad41_6c99,            // ldp q25, q27, [x4, #32]
                0x9101_0084,            // add x4, x4, #0x40
                0x4ef5_87bd,            // add v29.2d, v29.2d, v21.2d
                0x4ef4_87bd,            // add v29.2d, v29.2d, v20.2d
                0x4ef8_87bd,            // add v29.2d, v29.2d, v24.2d
                0x4ef9_87bd,            // add v29.2d, v29.2d, v25.2d
                0xeb02_00df,            // cmp x6, x2
                b_cond(f1 + 44, f1, 1), // b.ne f1
                SVC,
            ],
        );
        let n1 = 96usize;
        let off1 = 0x40usize;
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA + off1 as u64;
            s.x[4] = DATA + off1 as u64;
            s.x[6] = DATA + (off1 + n1 * 64) as u64;
            s.v[29] = [0, 0];
            s.nzcv = 0x8000_0000;
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f1);
        let mut exp_v29 = [0u64; 2];
        for iter in 0..n1 {
            let base = off1 + iter * 64;
            for delta in [0usize, 32] {
                let addr = base + delta;
                let lo = g.data(addr / 4096, addr % 4096);
                let hi = g.data((addr + 8) / 4096, (addr + 8) % 4096);
                exp_v29[0] = exp_v29[0].wrapping_add(lo).wrapping_add(lo);
                exp_v29[1] = exp_v29[1].wrapping_add(hi).wrapping_add(hi);
            }
        }
        let s = g.cpu.state();
        assert_eq!(s.v[29], exp_v29, "{regs:?}");
        assert_eq!(s.x[2], DATA + (off1 + n1 * 64) as u64, "{regs:?}");
        assert_eq!(s.x[4], DATA + (off1 + n1 * 64) as u64, "{regs:?}");
        assert_eq!(s.nzcv, 0x6000_0000, "{regs:?}"); // cmp equal: Z=1, C=1
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
        assert_eq!(dbt.stats().exits_interp, before.exits_interp, "{regs:?}");

        // 2. Loop 2 shape (ggml_gemv_q4_0): non-pow2 post-index strides (+34, +72), 32-bit signed
        //    counter starting negative (w5 = -5 -> w6 = 95, 100 iters across pages 0 -> 1).
        let f2 = CODE + 0x760;
        g.code(
            f2,
            &[
                0x3cc0_2057,             // ldur q23, [x2, #2]
                0x1100_04a5,             // add w5, w5, #1
                0x3cc1_2056,             // ldur q22, [x2, #18]
                0x7c42_2459,             // ldr h25, [x2], #34
                0x3cc0_801c,             // ldur q28, [x0, #8]
                0xfc44_8418,             // ldr d24, [x0], #72
                0x4ef7_879d,             // add v29.2d, v28.2d, v23.2d
                0x4ef6_87bd,             // add v29.2d, v29.2d, v22.2d
                0x4efd_87de,             // add v30.2d, v30.2d, v29.2d
                0x6b05_00df,             // cmp w6, w5
                b_cond(f2 + 40, f2, 12), // b.gt f2
                SVC,
            ],
        );
        let n2 = 100usize;
        {
            let s = g.cpu.state_mut();
            s.x[0] = DATA + 16;
            s.x[2] = DATA + 32;
            s.x[5] = (-5i32) as u32 as u64;
            s.x[6] = 95;
            s.v[30] = [0, 0];
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f2);
        let read_u64 = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            for (k, byte) in b.iter_mut().enumerate() {
                let p = (off + k) / 4096;
                let host = DATA_HOST_PAGES[p];
                *byte = g.pages[host].0[(off + k) % 4096];
            }
            u64::from_le_bytes(b)
        };
        let mut exp_v30 = [0u64; 2];
        for iter in 0..n2 {
            let p0 = 16 + iter * 72;
            let p2 = 32 + iter * 34;
            for (lane, acc) in exp_v30.iter_mut().enumerate() {
                let a = read_u64(p0 + 8 + lane * 8);
                let b = read_u64(p2 + 2 + lane * 8);
                let c = read_u64(p2 + 18 + lane * 8);
                *acc = acc.wrapping_add(a).wrapping_add(b).wrapping_add(c);
            }
        }
        let s = g.cpu.state();
        assert_eq!(s.v[30], exp_v30, "{regs:?}");
        assert_eq!(s.x[0], DATA + 16 + (n2 * 72) as u64, "{regs:?}");
        assert_eq!(s.x[2], DATA + 32 + (n2 * 34) as u64, "{regs:?}");
        assert_eq!(s.x[5], 95, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
        assert_eq!(dbt.stats().exits_interp, before.exits_interp, "{regs:?}");

        // 3. Loop 3 shape (ggml_gemv_q8_0): negative offsets [-2]/[-8], derived alias mov x5, x2
        //    with post-index ld1 [x5], #64 and ld1 [x5], verifying exact restored guest x5!
        let f3 = CODE + 0x7c0;
        g.code(
            f3,
            &[
                0x7c5f_e000,             // ldur h0, [x0, #-2]
                0xaa02_03e5,             // mov x5, x2
                0xfc5f_8053,             // ldur d19, [x2, #-8]
                0x1100_04c6,             // add w6, w6, #1
                0x9102_2042,             // add x2, x2, #0x88
                0x4cdf_20bc,             // ld1 {v28.16b-v31.16b}, [x5], #64
                0x4c40_a016,             // ld1 {v22.16b-v23.16b}, [x0]
                0x9100_8800,             // add x0, x0, #0x22
                0x4c40_20b8,             // ld1 {v24.16b-v27.16b}, [x5]
                0x4efc_86d4,             // add v20.2d, v22.2d, v28.2d
                0x4ef8_8694,             // add v20.2d, v20.2d, v24.2d
                0x4ef4_86b5,             // add v21.2d, v21.2d, v20.2d
                0x6b06_00ff,             // cmp w7, w6
                b_cond(f3 + 52, f3, 12), // b.gt f3
                SVC,
            ],
        );
        let n3 = 50usize;
        {
            let s = g.cpu.state_mut();
            s.x[0] = DATA + 16;
            s.x[2] = DATA + 16;
            s.x[5] = 0;
            s.x[6] = 0;
            s.x[7] = n3 as u64;
            s.v[21] = [0, 0];
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f3);
        let s = g.cpu.state();
        assert_eq!(s.x[0], DATA + 16 + (n3 * 0x22) as u64, "{regs:?}");
        assert_eq!(s.x[2], DATA + 16 + (n3 * 0x88) as u64, "{regs:?}");
        assert_eq!(
            s.x[5],
            DATA + 16 + ((n3 - 1) * 0x88 + 64) as u64,
            "{regs:?}"
        );
        assert_eq!(s.x[6], n3 as u64, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
        assert_eq!(dbt.stats().exits_interp, before.exits_interp, "{regs:?}");

        // 4. Loop 4 shape (ggml_gemm_q4_0): 5 pointers including stolen base (x28 in Default, x25
        //    in Go), derived alias sub x20, xBase, #8, mid-body subs x24, x24, #1 + b.gt.
        let base_s: u32 = match regs {
            DbtRegs::Default => 28,
            DbtRegs::Go => 25,
        };
        let f4 = CODE + 0x820;
        g.code(
            f4,
            &[
                0x3dc0_0003 | (base_s << 5),          // ldr q3, [xBase]
                0x3dc0_029f,                          // ldr q31, [x20] -- wait: set x20 first below
                0xd100_2014 | (base_s << 5),          // sub x20, xBase, #8
                0xfd40_0291,                          // ldr d17, [x20]
                0xf100_0718,                          // subs x24, x24, #1
                0x9101_2000 | (base_s << 5) | base_s, // add xBase, xBase, #0x48
                0x3dc0_02a4,                          // ldr q4, [x21]
                0x9102_22b5,                          // add x21, x21, #0x88
                0x3dc0_02c5,                          // ldr q5, [x22]
                0x9102_22d6,                          // add x22, x22, #0x88
                0x3dc0_02e6,                          // ldr q6, [x23]
                0x9102_22f7,                          // add x23, x23, #0x88
                0x3dc0_0127,                          // ldr q7, [x9]
                0x9102_2129,                          // add x9, x9, #0x88
                0x4ee3_8484,                          // add v4.2d, v4.2d, v3.2d
                0x4ee5_8484,                          // add v4.2d, v4.2d, v5.2d
                0x4ee6_8484,                          // add v4.2d, v4.2d, v6.2d
                0x4ee7_8484,                          // add v4.2d, v4.2d, v7.2d
                0x4ee4_8508,                          // add v8.2d, v8.2d, v4.2d
                b_cond(f4 + 76, f4, 12),              // b.gt f4
                SVC,
            ],
        );
        // Replace slot 1 with NOP (0xd503201f) so x20 is written before read!
        g.code(f4 + 4, &[0xd503_201f]);
        let n4 = 40usize;
        {
            let s = g.cpu.state_mut();
            s.x[base_s as usize] = DATA + 16;
            s.x[21] = DATA + 32;
            s.x[22] = DATA + 48;
            s.x[23] = DATA + 64;
            s.x[9] = DATA + 80;
            s.x[24] = n4 as u64;
            s.v[8] = [0, 0];
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f4);
        let s = g.cpu.state();
        assert_eq!(
            s.x[base_s as usize],
            DATA + 16 + (n4 * 0x48) as u64,
            "{regs:?}"
        );
        assert_eq!(
            s.x[20],
            DATA + 16 + ((n4 - 1) * 0x48) as u64 - 8,
            "{regs:?}"
        );
        assert_eq!(s.x[21], DATA + 32 + (n4 * 0x88) as u64, "{regs:?}");
        assert_eq!(s.x[24], 0, "{regs:?}");
        assert_eq!(s.nzcv, 0x6000_0000, "{regs:?}"); // subs 1 - 1 -> Z=1, C=1
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
        assert_eq!(dbt.stats().exits_interp, before.exits_interp, "{regs:?}");

        // 5. Write loop with overlapping src/dst on the same page + CBNZ countdown.
        let f5 = CODE + 0x8a0;
        g.code(
            f5,
            &[
                0xf840_842a,            // ldr x10, [x1], #8
                0x9100_054a,            // add x10, x10, #1
                0xf800_844a,            // str x10, [x2], #8
                0xd100_0463,            // sub x3, x3, #1
                cbnz_x(f5 + 16, f5, 3), // cbnz x3, f5
                SVC,
            ],
        );
        // Copy 32 u64s from DATA+0x100 to DATA+0x108 (overlapping forward shift by 8 bytes:
        // every element propagates the first word + iter!).
        let init_word = g.data(0, 0x100);
        {
            let s = g.cpu.state_mut();
            s.x[1] = DATA + 0x100;
            s.x[2] = DATA + 0x108;
            s.x[3] = 32;
            s.nzcv = 0x9000_0000;
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f5);
        for k in 1..=32usize {
            assert_eq!(
                g.data(0, 0x100 + k * 8),
                init_word.wrapping_add(k as u64),
                "overlap iter {k} ({regs:?})"
            );
        }
        // CBNZ loop does not touch NZCV at all.
        assert_eq!(g.cpu.state().nzcv, 0x9000_0000, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        // 6. Immediate compare (cmp x4, #60; b.lo) with non-power-of-2 counter step (+3).
        let f6 = CODE + 0x8e0;
        g.code(
            f6,
            &[
                0xf840_842a,            // ldr x10, [x1], #8
                0x8b0a_0000,            // add x0, x0, x10
                0x9100_0c84,            // add x4, x4, #3
                0xf100_f09f,            // cmp x4, #60
                b_cond(f6 + 16, f6, 3), // b.lo f6
                SVC,
            ],
        );
        let mut exp6 = 0u64;
        for k in 0..20usize {
            exp6 = exp6.wrapping_add(g.data(0, 0x400 + k * 8));
        }
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA + 0x400;
            s.x[4] = 0;
        }
        let before = dbt.stats();
        assert_eq!(g.run_at(&mut dbt, f6), exp6, "{regs:?}");
        assert_eq!(g.cpu.state().x[4], 60, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
    }
}

#[test]
fn fast_loop_preserves_exact_faults_tbi_watchpoints_and_kicks() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // 1. Precise fault when a fast-loop write crosses from RW page 4 into RO page 5, with a
        //    derived alias x5 that must hold the exact guest address at the faulting PC!
        let f1 = CODE + 0x920;
        g.code(
            f1,
            &[
                0xaa02_03e5,            // mov x5, x2
                0xf840_842a,            // ldr x10, [x1], #8
                0xf900_00aa,            // str x10, [x5]
                0x9100_2042,            // add x2, x2, #8
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f1 + 20, f1, 1), // b.ne f1
                SVC,
            ],
        );
        // Start 10 u64s before end of RW page 4, try to write 16 u64s -> 10 succeed, 11th faults
        // on RO page 5 at `str x10, [x5]` (f1 + 8).
        let start_dst = DATA + 5 * PAGE_SIZE - 80;
        {
            let s = g.cpu.state_mut();
            s.x[1] = DATA + 0x100;
            s.x[2] = start_dst;
            s.x[3] = 16;
            s.x[5] = 0;
        }
        let before = dbt.stats();
        assert_eq!(
            go(&mut g, &mut dbt, f1),
            Exit::Fault {
                addr: DATA + 5 * PAGE_SIZE,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        let s = g.cpu.state();
        assert_eq!(s.pc, f1 + 8, "{regs:?}");
        assert_eq!(s.x[2], DATA + 5 * PAGE_SIZE, "{regs:?}");
        assert_eq!(
            s.x[5],
            DATA + 5 * PAGE_SIZE,
            "alias must be guest VA ({regs:?})"
        );
        assert_eq!(s.x[3], 6, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        // 2. Scattered host pages (DATA + 2*PAGE_SIZE -> DATA + 3*PAGE_SIZE are mapped in reverse
        //    host order!) + TBI tag (0xab << 56) + negative offset [-8].
        let f2 = CODE + 0x960;
        g.code(
            f2,
            &[
                0xaa02_03e5,            // mov x5, x2
                0xf85f_804a,            // ldur x10, [x2, #-8]
                0xf940_00ab,            // ldr x11, [x5]
                0x8b0a_0000,            // add x0, x0, x10
                0x8b0b_0000,            // add x0, x0, x11
                0x9100_2042,            // add x2, x2, #8
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f2 + 28, f2, 1), // b.ne f2
                SVC,
            ],
        );
        let tag = 0xab_u64 << 56;
        let base_va = DATA + 3 * PAGE_SIZE - 64; // 8 u64s in page 2, then 8 u64s in page 3
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = tag | base_va;
            s.x[3] = 16;
            s.x[5] = 0;
        }
        let mut exp2 = 0u64;
        for k in 0..16usize {
            let a1 = (base_va + (k * 8) as u64 - 8) - DATA;
            let a2 = (base_va + (k * 8) as u64) - DATA;
            exp2 = exp2
                .wrapping_add(g.data((a1 / 4096) as usize, (a1 % 4096) as usize))
                .wrapping_add(g.data((a2 / 4096) as usize, (a2 % 4096) as usize));
        }
        assert_eq!(g.run_at(&mut dbt, f2), exp2, "{regs:?}");
        assert_eq!(g.cpu.state().x[2], tag | (base_va + 128), "{regs:?}");
        assert_eq!(g.cpu.state().x[5], tag | (base_va + 120), "{regs:?}");

        // 3. Hardware watchpoint inside a warmed page must NOT be bypassed by the fast loop.
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = DATA + 0x200;
            s.x[3] = 20;
        }
        g.run_at(&mut dbt, f2); // warm TLB for page 0
        g.cpu.tlb_flush();
        g.cpu
            .state_mut()
            .set_hw_debug(&[], &[(DATA + 0x240, DATA + 0x248, WATCH_LOAD)]);
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = DATA + 0x200;
            s.x[3] = 20;
        }
        assert_eq!(
            go(&mut g, &mut dbt, f2),
            Exit::Fault {
                addr: DATA + 0x240,
                access: Access::Read,
                kind: FaultKind::Watchpoint,
            },
            "{regs:?}"
        );
        g.cpu.state_mut().set_hw_debug(&[], &[]);
        g.cpu.tlb_flush();

        // 4. Boundary counter edge cases (cnt = 1, signed/unsigned B <= C, non-multiple B.NE,
        //    and NZCV preservation when fast loop bails).
        let f4 = CODE + 0x9c0;
        g.code(
            f4,
            &[
                0xf840_842a,            // ldr x10, [x1], #8
                0x8b0a_0000,            // add x0, x0, x10
                0xeb01_00df,            // cmp x6, x1
                b_cond(f4 + 12, f4, 1), // b.ne f4
                SVC,
            ],
        );
        // Single iteration (diff == 8 -> rem_backedges == 0 -> bails cleanly to slow loop).
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA + 0x100;
            s.x[6] = DATA + 0x108;
        }
        assert_eq!(g.run_at(&mut dbt, f4), g.data(0, 0x100), "{regs:?}");

        // 64-bit signed compare with INT64_MIN / negative counters (`cmp x6, x4; b.gt`).
        let f5 = CODE + 0x9e0;
        g.code(
            f5,
            &[
                0xf840_842a,             // ldr x10, [x1], #8
                0x8b0a_0000,             // add x0, x0, x10
                0x9100_0484,             // add x4, x4, #1
                0xeb04_00df,             // cmp x6, x4
                b_cond(f5 + 16, f5, 12), // b.gt f5
                SVC,
            ],
        );
        // x4 = 10, x6 = -1 (signed B < C -> 1 iteration only, must not enter fast loop).
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA + 0x100;
            s.x[4] = 10;
            s.x[6] = u64::MAX;
        }
        assert_eq!(g.run_at(&mut dbt, f5), g.data(0, 0x100), "{regs:?}");
        assert_eq!(g.cpu.state().x[4], 11, "{regs:?}");
        // x4 = -3, x6 = 5 (signed B > C crossing 0 -> 8 iterations).
        let mut exp5 = 0u64;
        for k in 0..8usize {
            exp5 = exp5.wrapping_add(g.data(0, 0x100 + k * 8));
        }
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA + 0x100;
            s.x[4] = (-3i64) as u64;
            s.x[6] = 5;
        }
        assert_eq!(g.run_at(&mut dbt, f5), exp5, "{regs:?}");
        assert_eq!(g.cpu.state().x[4], 5, "{regs:?}");

        // 5. Kick responsiveness: a long-running fast loop exits with Exit::Kick promptly.
        let f6 = CODE + 0xa20;
        g.code(
            f6,
            &[
                0xf940_002a, // ldr x10, [x1]   (stride 0)
                0xf840_844b, // ldr x11, [x2], #8 (would cross if unbounded, reset via sub)
                0xd100_2042, // sub x2, x2, #8  -- net stride 0
                SVC,
            ],
        );
        // Use a real strided loop over page 0 (500 iters) with kick set before entry & from thread.
        let _ = f6;
        let f_kick = CODE + 0xa40;
        g.code(
            f_kick,
            &[
                0xf940_002a,                    // ldr x10, [x1]
                0xf940_004b,                    // ldr x11, [x2]
                0x9100_0442,                    // add x2, x2, #1
                0xf100_0463,                    // subs x3, x3, #1
                b_cond(f_kick + 16, f_kick, 1), // b.ne f_kick
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[1] = DATA;
            s.x[2] = DATA;
            s.x[3] = 3000;
        }
        let kicker = g.cpu.kicker();
        unsafe { kicker.kick() };
        assert_eq!(go(&mut g, &mut dbt, f_kick), Exit::Kick, "{regs:?}");
    }
}

#[test]
fn fast_loop_rejects_unsafe_patterns() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // 1a. Pointer value stored to memory with `[x2]` (imm == 0): unshifted `[R_add, x2]` keeps
        //     `x2` as a genuine guest VA, so this safely fast-loops without leaking a host address.
        let f1 = CODE + 0xa80;
        g.code(
            f1,
            &[
                0xf940_004a,            // ldr x10, [x2]  (x2 is an induction pointer)
                0xf900_0082,            // str x2, [x4]   (stores x2's guest address value!)
                0x9100_2042,            // add x2, x2, #8
                0x9100_2084,            // add x4, x4, #8
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f1 + 20, f1, 1), // b.ne f1
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA + 0x100;
            s.x[4] = DATA + 0x200;
            s.x[3] = 8;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f1);
        assert!(
            dbt.stats().fast_loops > before,
            "zero-offset pointer store fast-loops safely via unshifted root ({regs:?})"
        );
        assert_eq!(g.data(0, 0x200), DATA + 0x100, "{regs:?}");
        assert_eq!(g.data(0, 0x208), DATA + 0x108, "{regs:?}");

        // 1b. Pointer opacity violation with non-zero offset `[x2, #8]` (cannot use unshifted
        //     `[R_add, x2]`): must still be rejected by fast_loop.
        let f1b = CODE + 0xaa0;
        g.code(
            f1b,
            &[
                0xf940_044a,              // ldr x10, [x2, #8]
                0xf900_0082,              // str x2, [x4]
                0x9100_2042,              // add x2, x2, #8
                0x9100_2084,              // add x4, x4, #8
                0xf100_0463,              // subs x3, x3, #1
                b_cond(f1b + 20, f1b, 1), // b.ne f1b
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA + 0x100;
            s.x[4] = DATA + 0x200;
            s.x[3] = 8;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f1b);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "non-zero-offset pointer store must not fast-loop ({regs:?})"
        );
        assert_eq!(g.data(0, 0x200), DATA + 0x100, "{regs:?}");
        assert_eq!(g.data(0, 0x208), DATA + 0x108, "{regs:?}");

        // 2. Read-before-write cross-iteration alias: `add x0, x0, x5` before `mov x5, x2`.
        let f2 = CODE + 0xac0;
        g.code(
            f2,
            &[
                0x8b05_0000,            // add x0, x0, x5
                0xaa02_03e5,            // mov x5, x2
                0xf940_00aa,            // ldr x10, [x5]
                0x9100_2042,            // add x2, x2, #8
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f2 + 20, f2, 1), // b.ne f2
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = DATA + 0x100;
            s.x[5] = 7;
            s.x[3] = 4;
        }
        let before = dbt.stats().fast_loops;
        let expected = 7 + (DATA + 0x100) + (DATA + 0x108) + (DATA + 0x110);
        assert_eq!(g.run_at(&mut dbt, f2), expected, "{regs:?}");
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "RBW alias must not fast-loop ({regs:?})"
        );

        // 3. Atomic load inside loop must be rejected.
        let f3 = CODE + 0xb00;
        g.code(
            f3,
            &[
                0xc8df_fc4a,            // ldar x10, [x2]
                0x9100_2042,            // add x2, x2, #8
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f3 + 12, f3, 1), // b.ne f3
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA + 0x100;
            s.x[3] = 4;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f3);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "atomic loop must not fast-loop ({regs:?})"
        );

        // 4. SP-based loop must be rejected.
        let f4 = CODE + 0xb40;
        g.code(
            f4,
            &[
                0xf841_07ea,            // ldr x10, [sp], #16
                0x8b0a_0000,            // add x0, x0, x10
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f4 + 12, f4, 1), // b.ne f4
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.sp = STACK - 128;
            s.x[3] = 4;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f4);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "SP loop must not fast-loop ({regs:?})"
        );
        g.cpu.state_mut().sp = STACK;

        // 5. M_REG with UXTW (option=2) and advancing index must be rejected (32-bit wrap hazard).
        let f5 = CODE + 0xb80;
        g.code(
            f5,
            &[
                0xf866_582a,            // ldr x10, [x1, w6, uxtw #3]
                0x8b0a_0000,            // add x0, x0, x10
                0x9100_04c6,            // add x6, x6, #1
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f5 + 16, f5, 1), // b.ne f5
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[6] = 0;
            s.x[3] = 8;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f5);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "UXTW induction index must be rejected ({regs:?})"
        );

        // 6. M_REG with 32-bit index update (add w6, w6, #1) must be rejected (clears upper 32 bits).
        let f6 = CODE + 0xbc0;
        g.code(
            f6,
            &[
                0xf866_782a,            // ldr x10, [x1, x6, lsl #3]
                0x8b0a_0000,            // add x0, x0, x10
                0x1100_04c6,            // add w6, w6, #1
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f6 + 16, f6, 1), // b.ne f6
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[6] = 0;
            s.x[3] = 8;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f6);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "32-bit index add must be rejected ({regs:?})"
        );

        // 7. M_REG with rn == rm must be rejected (shifting rn would double-shift the address).
        let f7 = CODE + 0xc00;
        g.code(
            f7,
            &[
                0xf862_684a,            // ldr x10, [x2, x2]
                0x9100_2042,            // add x2, x2, #8
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f7 + 12, f7, 1), // b.ne f7
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA / 2;
            s.x[3] = 4;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f7);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "rn==rm M_REG must be rejected ({regs:?})"
        );

        // 8. Loop-local NZCV read-before-write (cset before any flag writer) must be rejected.
        let f8 = CODE + 0xc40;
        g.code(
            f8,
            &[
                0xf840_842a,            // ldr x10, [x1], #8
                0x1a9f_47e7,            // cset w7, pl  (reads pre-loop/prev-iter NZCV!)
                0x8b07_0000,            // add x0, x0, x7
                0xeb04_003f,            // cmp x1, x4
                b_cond(f8 + 16, f8, 1), // b.ne f8
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[4] = DATA + 64;
            s.nzcv = 0x8000_0000; // N=1 (pl is false on iter 0, then true after cmp x1, x4!)
        }
        let before = dbt.stats().fast_loops;
        let res8 = g.run_at(&mut dbt, f8);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "RBW NZCV must be rejected ({regs:?})"
        );
        assert_eq!(res8, 0, "{regs:?}"); // N=1 before loop and N=1 on every cmp x1 < x4

        // 9. Inner CMP comparing a shifted pointer must be rejected (pointer opacity).
        let f9 = CODE + 0xc80;
        g.code(
            f9,
            &[
                0xf840_842a,            // ldr x10, [x1], #8
                0xeb05_003f,            // cmp x1, x5  (reads shifted x1!)
                0x1a9f_17e7,            // cset w7, eq
                0x8b07_0000,            // add x0, x0, x7
                0xf100_0463,            // subs x3, x3, #1
                b_cond(f9 + 20, f9, 1), // b.ne f9
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[5] = DATA + 32;
            s.x[3] = 8;
        }
        let before = dbt.stats().fast_loops;
        assert_eq!(g.run_at(&mut dbt, f9), 1, "{regs:?}");
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "inner CMP on shifted ptr must be rejected ({regs:?})"
        );

        // 10. Register-stride pointer with non-invariant stride register must be rejected.
        let f10 = CODE + 0xcc0;
        g.code(
            f10,
            &[
                0xf940_008a,              // ldr x10, [x4]
                0x8b09_0084,              // add x4, x4, x9
                0x9100_2129,              // add x9, x9, #8 (mutates stride reg!)
                0x8b0a_0000,              // add x0, x0, x10
                0xf100_0463,              // subs x3, x3, #1
                b_cond(f10 + 20, f10, 1), // b.ne f10
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[4] = DATA;
            s.x[9] = 8;
            s.x[3] = 6;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f10);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "non-invariant stride reg must be rejected ({regs:?})"
        );

        // 11. Register-stride pointer accessed AFTER `add x4, x4, x9` must be rejected.
        let f11 = CODE + 0xd00;
        g.code(
            f11,
            &[
                0x8b09_0084,              // add x4, x4, x9
                0xf940_008a,              // ldr x10, [x4]
                0x8b0a_0000,              // add x0, x0, x10
                0xf100_0463,              // subs x3, x3, #1
                b_cond(f11 + 16, f11, 1), // b.ne f11
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[4] = DATA;
            s.x[9] = 8;
            s.x[3] = 6;
        }
        let before = dbt.stats().fast_loops;
        g.run_at(&mut dbt, f11);
        assert_eq!(
            dbt.stats().fast_loops,
            before,
            "access after reg-stride add must be rejected ({regs:?})"
        );
    }
}

#[test]
fn fast_loop_flash_attn_mreg_regstride_and_nzcv() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // Populate data pages 0..4 with finite floats (1.0 + idx * 0.25) and page 0..1 with
        // small f16 values for exact float/NZCV verification.
        for p in 0..5usize {
            let host = [3, 4, 6, 5, 7][p];
            for k in 0..1024usize {
                let f = ((p * 1024 + k) % 64) as f32 * 0.25 - 4.0;
                g.pages[host].0[k * 4..k * 4 + 4].copy_from_slice(&f.to_le_bytes());
            }
        }
        let read_f32 = |g: &Guest, addr: u64| -> f32 {
            let off = (addr - DATA) as usize;
            let host = DATA_HOST_PAGES[off / 4096];
            let p = off % 4096;
            f32::from_le_bytes(g.pages[host].0[p..p + 4].try_into().unwrap())
        };

        // 1. Loop 0x6f260 shape: induction base x2 with both plain [x2] and M_REG [x2, x28, lsl #2]
        //    (x28 is stolen in Default!), plus stolen post-index ldp [x17], #256.
        let f1 = CODE + 0xd60;
        g.code(
            f1,
            &[
                0xacc8_7e3c,            // ldp q28, q31, [x17], #256
                0xbc7c_7857,            // ldr s23, [x2, x28, lsl #2]
                0x4d40_c85d,            // ld1r {v29.4s}, [x2]
                0x9100_1042,            // add x2, x2, #4
                0x4f97_139b,            // fmla v27.4s, v28.4s, v23.s[0]
                0x4e3d_cf99,            // fmla v25.4s, v28.4s, v29.4s
                0x4e3d_cff8,            // fmla v24.4s, v31.4s, v29.4s
                0x4f97_13fa,            // fmla v26.4s, v31.4s, v23.s[0]
                0xeb03_005f,            // cmp x2, x3
                b_cond(f1 + 36, f1, 1), // b.ne f1
                SVC,
            ],
        );
        // 1a. Contiguous host pages (page 0 + page 1 share addend): x28 = 1024 floats (4096 B) ->
        //     [x2] is on page 0 and [x2, x28, lsl #2] is on page 1 with the SAME addend!
        let run_f1 =
            |g: &mut Guest, dbt: &mut Dbt, x2_start: u64, x28_floats: u64, n: usize| -> [f32; 4] {
                let s = g.cpu.state_mut();
                s.x[17] = DATA;
                s.x[2] = x2_start;
                s.x[3] = x2_start + (n * 4) as u64;
                s.x[28] = x28_floats;
                for v in [24usize, 25, 26, 27] {
                    s.v[v] = [0, 0];
                }
                g.run_at(dbt, f1);
                let s = g.cpu.state();
                assert_eq!(s.x[2], x2_start + (n * 4) as u64);
                assert_eq!(s.x[17], DATA + (n * 256) as u64);
                assert_eq!(s.nzcv, 0x6000_0000);
                let lo = s.v[27][0].to_le_bytes();
                let hi = s.v[27][1].to_le_bytes();
                [
                    f32::from_le_bytes(lo[0..4].try_into().unwrap()),
                    f32::from_le_bytes(lo[4..8].try_into().unwrap()),
                    f32::from_le_bytes(hi[0..4].try_into().unwrap()),
                    f32::from_le_bytes(hi[4..8].try_into().unwrap()),
                ]
            };
        let exp_f1 = |g: &Guest, x2_start: u64, x28_floats: u64, n: usize| -> [f32; 4] {
            let mut acc = [0.0f32; 4];
            for k in 0..n {
                let s23 = read_f32(g, x2_start + (k * 4) as u64 + x28_floats * 4);
                for (lane, slot) in acc.iter_mut().enumerate() {
                    let v28 = read_f32(g, DATA + (k * 256 + lane * 4) as u64);
                    *slot = v28.mul_add(s23, *slot);
                }
            }
            acc
        };
        let before = dbt.stats();
        let got_same = run_f1(&mut g, &mut dbt, DATA + 0x100, 1024, 24);
        assert_eq!(
            got_same,
            exp_f1(&g, DATA + 0x100, 1024, 24),
            "same-addend M_REG ({regs:?})"
        );
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
        assert_eq!(dbt.stats().exits_interp, before.exits_interp, "{regs:?}");

        // 1b. Scattered non-contiguous host pages (page 2 -> page 3 have DIFFERENT host addends!):
        //     prologue addend-equality check must bail cleanly and produce the exact same result!
        let got_diff = run_f1(&mut g, &mut dbt, DATA + 2 * PAGE_SIZE + 0x100, 1024, 24);
        assert_eq!(
            got_diff,
            exp_f1(&g, DATA + 2 * PAGE_SIZE + 0x100, 1024, 24),
            "mismatched-addend M_REG must bail cleanly ({regs:?})"
        );

        // 2. Loop 0x6f5a0 shape: loop-invariant register stride `add x4, x4, x26` (stolen in Default!).
        let f2 = CODE + 0xda0;
        g.code(
            f2,
            &[
                0xad40_7c9c,            // ldp q28, q31, [x4]
                0x8b1a_0084,            // add x4, x4, x26
                0xbd41_0037,            // ldr s23, [x1, #256]
                0x4d40_c83d,            // ld1r {v29.4s}, [x1]
                0x9100_1021,            // add x1, x1, #4
                0x4f97_139b,            // fmla v27.4s, v28.4s, v23.s[0]
                0x4e3d_cf99,            // fmla v25.4s, v28.4s, v29.4s
                0x4e3d_cff8,            // fmla v24.4s, v31.4s, v29.4s
                0x4f97_13fa,            // fmla v26.4s, v31.4s, v23.s[0]
                0xeb14_003f,            // cmp x1, x20
                b_cond(f2 + 40, f2, 1), // b.ne f2
                SVC,
            ],
        );
        let run_f2 = |g: &mut Guest, dbt: &mut Dbt, x4_start: u64, stride: u64, n: usize| -> f32 {
            let s = g.cpu.state_mut();
            s.x[4] = x4_start;
            s.x[26] = stride;
            s.x[1] = DATA;
            s.x[20] = DATA + (n * 4) as u64;
            for v in [24usize, 25, 26, 27] {
                s.v[v] = [0, 0];
            }
            g.run_at(dbt, f2);
            let s = g.cpu.state();
            assert_eq!(s.x[1], DATA + (n * 4) as u64);
            assert_eq!(s.x[4], x4_start.wrapping_add(stride.wrapping_mul(n as u64)));
            f32::from_le_bytes(s.v[27][0].to_le_bytes()[0..4].try_into().unwrap())
        };
        let exp_f2 = |g: &Guest, x4_start: u64, stride: u64, n: usize| -> f32 {
            let mut acc = 0.0f32;
            for k in 0..n {
                let s23 = read_f32(g, DATA + 256 + (k * 4) as u64);
                let v28 = read_f32(g, x4_start.wrapping_add(stride.wrapping_mul(k as u64)));
                acc = v28.mul_add(s23, acc);
            }
            acc
        };
        let before = dbt.stats();
        // 2a. Normal positive stride (256 B) crossing page 0 -> page 1 (24 iters).
        assert_eq!(
            run_f2(&mut g, &mut dbt, DATA + 0x200, 256, 24),
            exp_f2(&g, DATA + 0x200, 256, 24),
            "{regs:?}"
        );
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
        // 2b. Zero stride (bails cleanly via udiv -> 0).
        assert_eq!(
            run_f2(&mut g, &mut dbt, DATA + 0x200, 0, 10),
            exp_f2(&g, DATA + 0x200, 0, 10),
            "{regs:?}"
        );
        // 2c. Negative stride (-32 B, bails cleanly via udiv -> 0).
        let neg32 = (-32i64) as u64;
        assert_eq!(
            run_f2(&mut g, &mut dbt, DATA + 0x800, neg32, 10),
            exp_f2(&g, DATA + 0x800, neg32, 10),
            "{regs:?}"
        );
        // 2d. Stride >= 4096 (bails cleanly via udiv -> 0).
        assert_eq!(
            run_f2(&mut g, &mut dbt, DATA, 4096, 4),
            exp_f2(&g, DATA, 4096, 4),
            "{regs:?}"
        );

        // 3. Loop 0x6ed64 shape: M_REG with loop-invariant bases x1/x2 + 64-bit induction index x6
        //    + 32-bit compare `cmp w10, w6; b.gt` + loop-local write-before-read NZCV (`fcmp`+`cset`).
        //    Store half-precision 0x3c00 (+1.0) and 0xbc00 (-1.0) in page 0..1.
        for k in 0..128usize {
            let h: u16 = if k == 99 { 0xbc00 } else { 0x3c00 }; // -1.0 at k=99, +1.0 elsewhere
            g.pages[3].0[k * 2..k * 2 + 2].copy_from_slice(&h.to_le_bytes());
        }
        let f3 = CODE + 0xde0;
        g.code(
            f3,
            &[
                0x7c66_783f,             // ldr h31, [x1, x6, lsl #1]
                0x1ee2_43ff,             // fcvt s31, h31
                0x1e28_0bff,             // fmul s31, s31, s8
                0x1e2e_23e0,             // fcmp s31, s14
                0xbc26_785f,             // str s31, [x2, x6, lsl #2]
                0x9100_04c6,             // add x6, x6, #1
                0x1a9f_47e7,             // cset w7, pl
                0x5200_00e7,             // eor w7, w7, #1
                0x0a07_0000,             // and w0, w0, w7
                0x6b06_015f,             // cmp w10, w6
                b_cond(f3 + 40, f3, 12), // b.gt f3
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 1;
            s.x[1] = DATA;
            s.x[2] = DATA + PAGE_SIZE; // RW page 1
            s.x[6] = 0;
            s.x[10] = 100;
            s.v[8] = [2.0f32.to_bits() as u64, 0]; // s8 = 2.0
            s.v[14] = [3.0f32.to_bits() as u64, 0]; // s14 = 3.0 -> +2.0 < 3.0 (MI -> pl=0 -> eor=1)
        }
        let before = dbt.stats();
        assert_eq!(g.run_at(&mut dbt, f3), 1, "all 100 elems < 3.0 ({regs:?})");
        let s = g.cpu.state();
        assert_eq!(s.x[1], DATA, "{regs:?}");
        assert_eq!(s.x[2], DATA + PAGE_SIZE, "{regs:?}");
        assert_eq!(s.x[6], 100, "{regs:?}");
        assert_eq!(s.nzcv, 0x6000_0000, "{regs:?}");
        assert_eq!(read_f32(&g, DATA + PAGE_SIZE + 98 * 4), 2.0, "{regs:?}");
        assert_eq!(read_f32(&g, DATA + PAGE_SIZE + 99 * 4), -2.0, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        // 3b. Hostile fault check on 0x6ed64: place output near end of RW page 4 so iteration 8
        //     faults at `str s31, [x2, x6, lsl #2]` on RO page 5, and place input near end of page 5
        //     so iteration 8 faults at `ldr h31, [x1, x6, lsl #1]` (BEFORE `fcmp`!) on unmapped
        //     page 6 — verify exact guest x1, x2, x6 AND exact NZCV from `cmp w10, w6` of iter 7!
        for k in 0..8usize {
            let off = 4096 - 16 + k * 2;
            g.pages[8].0[off..off + 2].copy_from_slice(&0x3c00u16.to_le_bytes());
            // +1.0 in page 5
        }
        {
            let s = g.cpu.state_mut();
            s.x[0] = 1;
            s.x[1] = DATA + 6 * PAGE_SIZE - 16; // 8 f16s in page 5, 9th faults on unmapped page 6!
            s.x[2] = DATA + 4 * PAGE_SIZE; // RW page 4
            s.x[6] = 0;
            s.x[10] = 20;
            s.v[8] = [2.0f32.to_bits() as u64, 0];
            s.v[14] = [0.0f32.to_bits() as u64, 0]; // +2.0 > 0.0 -> fcmp sets C=1,N=0,Z=0,V=0 (0x2000_0000)
        }
        // `cmp w10=20, w6=8` sets C=1 (20 >= 8), N=0, Z=0, V=0 (0x2000_0000). To distinguish fcmp
        // from cmp, use s14 = +5.0 (+2.0 < +5.0 -> fcmp sets N=1, C=0 = 0x8000_0000, whereas
        // `cmp w10=20, w6=8` sets N=0, C=1 = 0x2000_0000!).
        g.cpu.state_mut().v[14] = [5.0f32.to_bits() as u64, 0];
        assert_eq!(
            go(&mut g, &mut dbt, f3),
            Exit::Fault {
                addr: DATA + 6 * PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        let s = g.cpu.state();
        assert_eq!(s.pc, f3, "fault must land on ldr h31 ({regs:?})");
        assert_eq!(s.x[1], DATA + 6 * PAGE_SIZE - 16, "x1 restored ({regs:?})");
        assert_eq!(s.x[2], DATA + 4 * PAGE_SIZE, "x2 restored ({regs:?})");
        assert_eq!(s.x[6], 8, "8 iterations completed before fault ({regs:?})");
        assert_eq!(
            s.nzcv, 0x2000_0000,
            "NZCV at pre-fcmp fault must match cmp w10, w6 from iter 7, not fcmp ({regs:?})"
        );

        // 4. Loop 0x6f3a0 (fcmpe + fcsel max-reduce) and 0x6f804 (M_REG read+write on same base).
        let f4 = CODE + 0xe20;
        g.code(
            f4,
            &[
                0xbc40_441e,            // ldr s30, [x0], #4
                0x1e3f_23d0,            // fcmpe s30, s31
                0x1e3e_4fff,            // fcsel s31, s31, s30, mi
                0xeb18_001f,            // cmp x0, x24
                b_cond(f4 + 16, f4, 1), // b.ne f4
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = DATA;
            s.x[24] = DATA + 64 * 4;
            s.v[31] = [(-1000.0f32).to_bits() as u64, 0];
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f4);
        let max_got = f32::from_le_bytes(
            g.cpu.state().v[31][0].to_le_bytes()[0..4]
                .try_into()
                .unwrap(),
        );
        let max_exp = (0..64)
            .map(|k| read_f32(&g, DATA + k * 4))
            .fold(-1000.0f32, f32::max);
        assert_eq!(max_got, max_exp, "fcmpe+fcsel max ({regs:?})");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        let f5 = CODE + 0xe40;
        g.code(
            f5,
            &[
                0x3ce0_685f,            // ldr q31, [x2, x0]
                0x3ce0_69dd,            // ldr q29, [x14, x0]
                0x4e3d_d7ff,            // fadd v31.4s, v31.4s, v29.4s
                0x3ca0_69df,            // str q31, [x14, x0]
                0x9100_4000,            // add x0, x0, #16
                0xeb01_001f,            // cmp x0, x1
                b_cond(f5 + 24, f5, 1), // b.ne f5
                SVC,
            ],
        );
        let dst_base = DATA + 4 * PAGE_SIZE;
        let expected_first = read_f32(&g, DATA) + read_f32(&g, dst_base);
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = 32 * 16;
            s.x[2] = DATA;
            s.x[14] = dst_base;
        }
        let before = dbt.stats();
        g.run_at(&mut dbt, f5);
        assert_eq!(
            read_f32(&g, dst_base),
            expected_first,
            "M_REG rw stream ({regs:?})"
        );
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        // 5. Loop-wide stolen-register pinning edge cases:
        //    5a. Unwritten stolen base [xS0, x6, lsl #3] + written stolen counter xS1 (npin == 2).
        //    5b. Written stolen alias mov xS0, x2 + written stolen counter xS1 (npin == 2).
        //    5c. 3 distinct stolen registers across separate instructions (npin == 0 fallback path).
        let (s0, s1, s2): (u32, u32, u32) = match regs {
            DbtRegs::Default => (16, 17, 28),
            DbtRegs::Go => (21, 22, 23),
        };
        let f6 = CODE + 0xe80;
        g.code(
            f6,
            &[
                0xf866_780a | (s0 << 5), // ldr x10, [xS0, x6, lsl #3] (xS0 unwritten base)
                0x8b0a_0000,             // add x0, x0, x10
                0x9100_04c6,             // add x6, x6, #1
                0xf100_0400 | (s1 << 5) | s1, // subs xS1, xS1, #1 (xS1 written non-ptr)
                b_cond(f6 + 16, f6, 1),  // b.ne f6
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[s0 as usize] = DATA + 0x100;
            s.x[6] = 0;
            s.x[s1 as usize] = 24;
        }
        let mut exp6 = 0u64;
        for k in 0..24usize {
            exp6 = exp6.wrapping_add(g.data(0, 0x100 + k * 8));
        }
        let before = dbt.stats();
        assert_eq!(
            g.run_at(&mut dbt, f6),
            exp6,
            "pinned unwritten stolen base ({regs:?})"
        );
        assert_eq!(
            g.cpu.state().x[s0 as usize],
            DATA + 0x100,
            "xS0 must stay guest VA ({regs:?})"
        );
        assert_eq!(g.cpu.state().x[s1 as usize], 0, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        let f7 = CODE + 0xec0;
        g.code(
            f7,
            &[
                0xaa02_03e0 | s0,             // mov xS0, x2 (written stolen alias of x2!)
                0xf940_000a | (s0 << 5),      // ldr x10, [xS0]
                0x8b0a_0000,                  // add x0, x0, x10
                0x9100_2042,                  // add x2, x2, #8
                0xf100_0400 | (s1 << 5) | s1, // subs xS1, xS1, #1
                b_cond(f7 + 20, f7, 1),       // b.ne f7
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = DATA + 0x100;
            s.x[s0 as usize] = 0;
            s.x[s1 as usize] = 24;
        }
        let before = dbt.stats();
        assert_eq!(
            g.run_at(&mut dbt, f7),
            exp6,
            "pinned written stolen alias ({regs:?})"
        );
        assert_eq!(g.cpu.state().x[2], DATA + 0x100 + 24 * 8, "{regs:?}");
        assert_eq!(
            g.cpu.state().x[s0 as usize],
            DATA + 0x100 + 23 * 8,
            "pinned stolen alias must be restored to guest VA ({regs:?})"
        );
        assert_eq!(g.cpu.state().x[s1 as usize], 0, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        let f8 = CODE + 0xf00;
        g.code(
            f8,
            &[
                0xf860_780a | (s1 << 16) | (s0 << 5), // ldr x10, [xS0, xS1, lsl #3] (2 stolen)
                0x8b0a_0000,                          // add x0, x0, x10
                0x9100_2000 | (s0 << 5) | s0,         // add xS0, xS0, #8
                0xf100_0400 | (s2 << 5) | s2,         // subs xS2, xS2, #1 (3rd stolen -> npin=0)
                b_cond(f8 + 16, f8, 1),               // b.ne f8
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[s0 as usize] = DATA + 0x80;
            s.x[s1 as usize] = 16; // +128 bytes -> starts at DATA + 0x100
            s.x[s2 as usize] = 24;
        }
        let before = dbt.stats();
        assert_eq!(
            g.run_at(&mut dbt, f8),
            exp6,
            "3-stolen fallback M_REG ({regs:?})"
        );
        assert_eq!(
            g.cpu.state().x[s0 as usize],
            DATA + 0x80 + 24 * 8,
            "{regs:?}"
        );
        assert_eq!(g.cpu.state().x[s1 as usize], 16, "{regs:?}");
        assert_eq!(g.cpu.state().x[s2 as usize], 0, "{regs:?}");
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn superpage_refill_prefill_fast_loops_demotion_and_memops() {
    const SUPER: u64 = PAGE_SIZE << 9; // 2 MiB
    const RW: u32 = prot::READ | prot::WRITE;
    // Map two contiguous 2 MiB superpages at a 2 MiB-aligned guest VA backed by a non-2 MiB-aligned
    // (4 KiB-aligned) host allocation, plus one extra page for CoW demotion testing.
    let mut backing = vec![0u8; (2 * SUPER + 2 * PAGE_SIZE) as usize + 4096];
    let align_off = (4096 - (backing.as_ptr() as usize & 4095)) & 4095;
    let base_ptr = unsafe { backing.as_mut_ptr().add(align_off) };
    // Start at +4 KiB so the host pointer is guaranteed 4 KiB-aligned and not 2 MiB-aligned when
    // the allocator returned a 2 MiB-aligned buffer.
    let super_host = unsafe { NonNull::new_unchecked(base_ptr.add(PAGE_SIZE as usize)) };
    let alt_host = unsafe { NonNull::new_unchecked(base_ptr) };
    let buf_va = 0x2000_0000u64; // 2 MiB-aligned, 4 MiB total

    // Fill backing memory with deterministic u64 values (8-byte word index + 1).
    let words = unsafe {
        std::slice::from_raw_parts_mut(super_host.as_ptr().cast::<u64>(), (2 * SUPER / 8) as usize)
    };
    for (i, w) in words.iter_mut().enumerate() {
        *w = (i as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(1);
    }

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g = Guest::new();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        unsafe {
            g.mmu.map(buf_va, super_host, 2 * SUPER, RW).unwrap();
        }
        let s0: u32 = match regs {
            DbtRegs::Default => 16,
            DbtRegs::Go => 21,
        };

        // 1. Sequential scan across 80 pages (320 KiB, crossing a 256 KiB tlb_used word boundary
        //    and a 2 MiB superpage boundary) via plain non-fast-loop code: exercises superpage
        //    emit_fill + sequential batch prefill (8 slots at a time) + cross-superpage refill.
        //    Use SP-relative/branchy block or simple strided scan with a conditional branch so it
        //    goes through normal inline TLB + emit_refill (not fast loop).
        let f_seq = CODE + 0x100;
        let start_off = SUPER - 20 * PAGE_SIZE; // crosses 2 MiB boundary after 20 pages
        g.code(
            f_seq,
            &[
                0xf940_0043,                  // ldr x3, [x2]
                0x8b03_0000,                  // add x0, x0, x3
                0x9140_0442,                  // add x2, x2, #4096
                0xb400_0024,                  // cbz x4, +4 (prevents fast-loop match)
                0xf100_0484,                  // subs x4, x4, #1
                b_cond(f_seq + 20, f_seq, 1), // b.ne f_seq
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + start_off;
            s.x[4] = 80;
        }
        let mut exp_seq = 0u64;
        for k in 0..80u64 {
            exp_seq = exp_seq.wrapping_add(words[((start_off + k * PAGE_SIZE) / 8) as usize]);
        }
        let before = dbt.stats();
        assert_eq!(
            g.run_at(&mut dbt, f_seq),
            exp_seq,
            "superpage sequential prefill ({regs:?})"
        );
        assert_eq!(
            dbt.stats().exits_interp,
            before.exits_interp,
            "no tier0 exits ({regs:?})"
        );

        // 2. Constant-stride fast loops spanning multiple 4 KiB pages inside a 2 MiB superpage:
        //    (a) 256 B stride x 80 iters = 20 KiB (5x 4 KiB pages, like flash_attn 0x6f260)
        //    (b) 136 B non-pow2 stride x 120 iters = 16,320 B (like ggml_gemm_q4_0_4x4_q8_0),
        //        also run crossing the 2 MiB boundary!
        let f_256 = CODE + 0x200;
        g.code(
            f_256,
            &[
                0xf940_0043,                  // ldr x3, [x2]
                0x8b03_0000,                  // add x0, x0, x3
                0x9104_0042,                  // add x2, x2, #256
                0xf100_0484,                  // subs x4, x4, #1
                b_cond(f_256 + 16, f_256, 1), // b.ne f_256
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + 0x300;
            s.x[4] = 80;
        }
        let mut exp_256 = 0u64;
        for k in 0..80u64 {
            exp_256 = exp_256.wrapping_add(words[((0x300 + k * 256) / 8) as usize]);
        }
        let before = dbt.stats();
        assert_eq!(
            g.run_at(&mut dbt, f_256),
            exp_256,
            "2 MiB 256B fast loop ({regs:?})"
        );
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        // TBI top-byte tag on 2 MiB superpage fast loop
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = (0xab_u64 << 56) | (buf_va + 0x300);
            s.x[4] = 80;
        }
        assert_eq!(
            g.run_at(&mut dbt, f_256),
            exp_256,
            "TBI 2 MiB fast loop ({regs:?})"
        );
        assert_eq!(
            g.cpu.state().x[2],
            (0xab_u64 << 56) | (buf_va + 0x300 + 80 * 256)
        );

        // Non-pow2 136 B stride crossing the 2 MiB superpage boundary
        let f_136 = CODE + 0x240;
        g.code(
            f_136,
            &[
                0xf940_0043,                  // ldr x3, [x2]
                0x8b03_0000,                  // add x0, x0, x3
                0x9102_2042,                  // add x2, x2, #136
                0xf100_0484,                  // subs x4, x4, #1
                b_cond(f_136 + 16, f_136, 1), // b.ne f_136
                SVC,
            ],
        );
        let off_136 = SUPER - 1000;
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + off_136;
            s.x[4] = 120;
        }
        let mut exp_136 = 0u64;
        for k in 0..120u64 {
            exp_136 = exp_136.wrapping_add(words[((off_136 + k * 136) / 8) as usize]);
        }
        let before = dbt.stats();
        assert_eq!(
            g.run_at(&mut dbt, f_136),
            exp_136,
            "2 MiB 136B boundary-crossing ({regs:?})"
        );
        assert!(dbt.stats().fast_loops > before.fast_loops, "{regs:?}");

        // 3. Register-stride fast loop (like flash_attn 0x6f5a0):
        //    (a) stride_reg = 256 (fits in 2 MiB via MUL without UDIV)
        //    (b) stride_reg = 4096 (>= 4 KiB, still runs in 2 MiB superpage!)
        //    (c) stride_reg = 256 crossing 2 MiB boundary (exercises UDIV shrink path)
        //    (d) stride_reg = 0 (repeats same address safely)
        //    (e) stride_reg = -256 (negative, bails cleanly to slow loop)
        let f_rstr = CODE + 0x280;
        g.code(
            f_rstr,
            &[
                0xf940_0043,                    // ldr x3, [x2]
                0x8b03_0000,                    // add x0, x0, x3
                0x8b00_0042 | (s0 << 16),       // add x2, x2, xS0 (stolen stride reg)
                0xf100_0484,                    // subs x4, x4, #1
                b_cond(f_rstr + 16, f_rstr, 1), // b.ne f_rstr
                SVC,
            ],
        );
        for (start, stride, iters, label) in [
            (0x1000u64, 256i64, 64u64, "regstride 256 in 2M"),
            (0x1000u64, 4096i64, 32u64, "regstride 4096 in 2M"),
            (SUPER - 1024, 256i64, 64u64, "regstride 256 crossing 2M"),
            (0x1000u64, 0i64, 16u64, "regstride 0"),
            (0x8000u64, -256i64, 32u64, "regstride -256"),
        ] {
            let mut exp = 0u64;
            for k in 0..iters {
                let off = (start as i64 + (k as i64) * stride) as u64;
                exp = exp.wrapping_add(words[(off / 8) as usize]);
            }
            {
                let s = g.cpu.state_mut();
                s.x[0] = 0;
                s.x[2] = buf_va + start;
                s.x[s0 as usize] = stride as u64;
                s.x[4] = iters;
            }
            assert_eq!(g.run_at(&mut dbt, f_rstr), exp, "{label} ({regs:?})");
        }

        // 4. Watchpoint inside a 2 MiB superpage must stop precisely at the watched address
        //    even after cpu->stlb was populated by previous runs.
        let watch_va = buf_va + 0x300 + 40 * 256;
        g.cpu
            .state_mut()
            .set_hw_debug(&[], &[(watch_va, watch_va + 8, WATCH_LOAD)]);
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + 0x300;
            s.x[4] = 80;
            s.pc = f_256;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: watch_va,
                access: Access::Read,
                kind: FaultKind::Watchpoint,
            },
            "watchpoint inside 2 MiB superpage ({regs:?})"
        );
        g.cpu.state_mut().set_hw_debug(&[], &[]);

        // 5. Demotion + tlb_flush must invalidate cpu->stlb so a replaced/unmapped/RO page inside
        //    the former 2 MiB superpage is observed immediately.
        //    First warm stlb again on buf_va, then replace page 10 with alt_host (different data),
        //    flush TLB, and verify the loop reads alt_host's value.
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + 0x300;
            s.x[4] = 80;
        }
        assert_eq!(g.run_at(&mut dbt, f_256), exp_256);

        let alt_val = 0xdead_beef_cafe_babe_u64;
        unsafe {
            alt_host
                .as_ptr()
                .cast::<u64>()
                .add(0x300 / 8)
                .write(alt_val);
            g.mmu
                .map_shared(buf_va + 10 * PAGE_SIZE, alt_host, PAGE_SIZE, prot::READ)
                .unwrap();
        }
        g.cpu.tlb_flush();
        let mut exp_200 = 0u64;
        for k in 0..200u64 {
            let off = 0x300 + k * 256;
            if (10 * PAGE_SIZE..11 * PAGE_SIZE).contains(&off) {
                let in_page = (off - 10 * PAGE_SIZE) as usize;
                let v = unsafe { alt_host.as_ptr().add(in_page).cast::<u64>().read() };
                exp_200 = exp_200.wrapping_add(v);
            } else {
                exp_200 = exp_200.wrapping_add(words[(off / 8) as usize]);
            }
        }
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + 0x300;
            s.x[4] = 200;
        }
        assert_eq!(
            g.run_at(&mut dbt, f_256),
            exp_200,
            "demoted page observed after flush ({regs:?})"
        );

        // Unmap page 11 and confirm exact fault at buf_va + 11 * PAGE_SIZE + 0x000
        g.mmu.unmap(buf_va + 11 * PAGE_SIZE, PAGE_SIZE).unwrap();
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = buf_va + 0x300;
            s.x[4] = 200;
            s.pc = f_256;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: buf_va + 11 * PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "exact fault on unmapped demoted page ({regs:?})"
        );
    }

    // 6. exec_memop bulk span paths across > 2 MiB superpages (memset, memcpy/memmove forward &
    //    backward overlap, memcmp, memchr, strncmp).
    let mut g = Guest::new();
    let space = DbtSpace::new(0, DbtRegs::Default).unwrap();
    let mut dbt = Dbt::attach(&space, 0).unwrap();
    unsafe {
        g.mmu.map(buf_va, super_host, 2 * SUPER, RW).unwrap();
    }
    let fn_memset = CODE + 0x400;
    let fn_memmove = CODE + 0x410;
    let fn_memcmp = CODE + 0x420;
    let fn_memchr = CODE + 0x430;
    let fn_strncmp = CODE + 0x440;
    for pc in [fn_memset, fn_memmove, fn_memcmp, fn_memchr, fn_strncmp] {
        g.code(pc, &[0xd65f_03c0]); // ret (never reached on memop hit)
    }
    space.set_memops(&[
        DbtMemop {
            pc: fn_memset,
            kind: MEMOP_MEMSET,
            reserved: 0,
        },
        DbtMemop {
            pc: fn_memmove,
            kind: MEMOP_MEMMOVE,
            reserved: 0,
        },
        DbtMemop {
            pc: fn_memcmp,
            kind: MEMOP_MEMCMP,
            reserved: 0,
        },
        DbtMemop {
            pc: fn_memchr,
            kind: MEMOP_MEMCHR,
            reserved: 0,
        },
        DbtMemop {
            pc: fn_strncmp,
            kind: MEMOP_STRNCMP,
            reserved: 0,
        },
    ]);
    let ret_svc = CODE + 0x480;
    g.code(ret_svc, &[SVC]);

    let bytes =
        unsafe { std::slice::from_raw_parts_mut(super_host.as_ptr(), (2 * SUPER) as usize) };
    let len = (SUPER + 0x12345) as usize; // > 2 MiB, crosses superpage boundary

    // memset > 2 MiB
    {
        let s = g.cpu.state_mut();
        s.x[0] = buf_va + 0x100;
        s.x[1] = 0x5a;
        s.x[2] = len as u64;
        s.x[30] = ret_svc;
    }
    assert_eq!(g.run_at(&mut dbt, fn_memset), buf_va + 0x100);
    assert!(bytes[0x100..0x100 + len].iter().all(|&b| b == 0x5a));

    // Seed pattern and test backward overlapping memmove across 2 MiB boundary
    for (i, b) in bytes[0x100..0x100 + len].iter_mut().enumerate() {
        *b = ((i * 7 + 3) & 0xff) as u8;
    }
    let shift = 0x500usize;
    let expected_copy: Vec<u8> = bytes[0x100..0x100 + len].to_vec();
    {
        let s = g.cpu.state_mut();
        s.x[0] = buf_va + (0x100 + shift) as u64;
        s.x[1] = buf_va + 0x100;
        s.x[2] = len as u64;
        s.x[30] = ret_svc;
    }
    assert_eq!(
        g.run_at(&mut dbt, fn_memmove),
        buf_va + (0x100 + shift) as u64
    );
    assert_eq!(
        &bytes[0x100 + shift..0x100 + shift + len],
        &expected_copy[..]
    );

    // memcmp equal across > 2 MiB (using two non-overlapping superpage ranges)
    let dst2 = (SUPER + 0x2000) as usize;
    let cmp_len = (SUPER - 0x4000) as usize;
    bytes.copy_within(0x100..0x100 + cmp_len, dst2);
    {
        let s = g.cpu.state_mut();
        s.x[0] = buf_va + 0x100;
        s.x[1] = buf_va + dst2 as u64;
        s.x[2] = cmp_len as u64;
        s.x[30] = ret_svc;
    }
    assert_eq!(g.run_at(&mut dbt, fn_memcmp), 0);

    // memchr finding a byte past the 2 MiB superpage boundary
    bytes[0..0x220000].fill(b'A');
    bytes[0x215432] = b'Z';
    {
        let s = g.cpu.state_mut();
        s.x[0] = buf_va + 0x10;
        s.x[1] = b'Z' as u64;
        s.x[2] = 0x220000;
        s.x[30] = ret_svc;
    }
    assert_eq!(g.run_at(&mut dbt, fn_memchr), buf_va + 0x215432);

    // strncmp crossing the 2 MiB superpage boundary
    bytes[0..0x201000].fill(b'x');
    bytes[0x200500] = 0;
    {
        let s = g.cpu.state_mut();
        s.x[0] = buf_va;
        s.x[1] = buf_va;
        s.x[2] = 0x201000;
        s.x[30] = ret_svc;
    }
    assert_eq!(g.run_at(&mut dbt, fn_strncmp), 0);
}

#[test]
fn fast_loop_gemm_bloc_derived_index_sp_and_cross_page() {
    let _pool = lock_pool();
    let add_x = |rd: u32, rn: u32, rm: u32| 0x8b00_0000u32 | (rm << 16) | (rn << 5) | rd;
    let lsl1 = |rd: u32, rn: u32| 0xd37f_f800u32 | (rn << 5) | rd;
    let ldr_q_reg = |rt: u32, rn: u32, rm: u32| 0x3ce0_6800u32 | (rm << 16) | (rn << 5) | rt;
    let stp_q_sp = |rt1: u32, rt2: u32, off: u32| {
        0xad00_03e0u32 | (((off / 16) & 0x7f) << 15) | (rt2 << 10) | rt1
    };
    let fmla_8h = |rd: u32, rn: u32, rm: u32| 0x4e40_0c00u32 | (rm << 16) | (rn << 5) | rd;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // Populate data pages 0..4 with exact IEEE-754 f16 values (+1.0 = 0x3c00, +0.5 = 0x3800)
        // so fmla v.8h accumulates exact integers with zero rounding ambiguity.
        for p in 0..5usize {
            let host = [3, 4, 6, 5, 7][p];
            for k in 0..2048usize {
                let h: u16 = if (p + k) & 1 == 0 { 0x3c00 } else { 0x3800 };
                g.pages[host].0[k * 2..k * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
        }
        let read_u64 = |g: &Guest, addr: u64| -> u64 {
            let off = (addr - DATA) as usize;
            let host = DATA_HOST_PAGES[off / 4096];
            let p = off % 4096;
            u64::from_le_bytes(g.pages[host].0[p..p + 8].try_into().unwrap())
        };

        // 1. Single-page tinyBLAS::gemm_bloc<4,5>-shaped kernel:
        //    - Derived shifted indices `add tmp, row_off, x0; lsl tmp, tmp, #1`
        //    - > 2 stolen GPRs in Default (x16/x17 read-only + x27/x28 written scratch!)
        //    - Zero-stride SP stores `stp q0..q3, [sp, #0..352]`
        //    - Derived compare `add x3, x0, #15; add x0, x0, #8; cmp x11, x3; b.gt`
        let f_single = CODE + 0x100;
        let single_insns = [
            add_x(7, 10, 0),                         // add x7, x10, x0
            add_x(6, 17, 0),                         // add x6, x17, x0 (stolen x17 read)
            add_x(28, 16, 0),    // add x28, x16, x0 (2 stolen: x16 read, x28 write)
            add_x(27, 15, 0),    // add x27, x15, x0 (stolen x27 write)
            lsl1(7, 7),          // lsl x7, x7, #1
            lsl1(6, 6),          // lsl x6, x6, #1
            lsl1(5, 28),         // lsl x5, x28, #1 (stolen x28 read)
            lsl1(4, 27),         // lsl x4, x27, #1 (stolen x27 read)
            ldr_q_reg(15, 2, 7), // ldr q15, [x2, x7]
            ldr_q_reg(11, 1, 6), // ldr q11, [x1, x6]
            fmla_8h(0, 11, 15),  // fmla v0.8h, v11.8h, v15.8h
            ldr_q_reg(11, 1, 5), // ldr q11, [x1, x5]
            fmla_8h(1, 11, 15),  // fmla v1.8h, v11.8h, v15.8h
            ldr_q_reg(11, 1, 4), // ldr q11, [x1, x4]
            fmla_8h(2, 11, 15),  // fmla v2.8h, v11.8h, v15.8h
            0x9100_3c03,         // add x3, x0, #15
            0x9100_2000,         // add x0, x0, #8
            stp_q_sp(0, 1, 0),   // stp q0, q1, [sp, #0]
            stp_q_sp(2, 3, 352), // stp q2, q3, [sp, #352] (384 B stack span)
            0xeb03_017f,         // cmp x11, x3
            b_cond(f_single + 20 * 4, f_single, 12), // b.gt f_single
            SVC,
        ];
        g.code(f_single, &single_insns);

        let run_gemm =
            |g: &mut Guest, dbt: &mut Dbt, pc: u64, sp: u64, n: i64| -> (u64, u64, u64, u64) {
                let s = g.cpu.state_mut();
                s.x[0] = 0;
                s.x[1] = DATA;
                s.x[2] = DATA;
                s.x[10] = 0;
                s.x[11] = n as u64;
                s.x[15] = 256;
                s.x[16] = 512;
                s.x[17] = 768;
                s.x[18] = 1024;
                s.x[9] = 128;
                s.x[12] = 256;
                s.x[13] = 384;
                for r in 19..=25usize {
                    s.x[r] = 0xfeed_0000_0000_0000u64 + r as u64;
                }
                s.sp = sp;
                for v in 0..4usize {
                    s.v[v] = [0, 0];
                }
                g.run_at(dbt, pc);
                let s = g.cpu.state();
                assert_eq!(s.sp, sp, "SP restored exactly ({regs:?})");
                assert_eq!(s.x[1], DATA, "x1 restored ({regs:?})");
                assert_eq!(s.x[2], DATA, "x2 restored ({regs:?})");
                for r in 19..=25usize {
                    assert_eq!(
                        s.x[r],
                        0xfeed_0000_0000_0000u64 + r as u64,
                        "borrowed non-stolen x{r} must be preserved ({regs:?})"
                    );
                }
                (s.x[0], s.x[3], s.v[0][0], s.nzcv)
            };

        // 1a. SP inside a single page + derived-compare boundary counts (0, 1, 2, 16 iters).
        let before = dbt.stats();
        let (x0_15, x3_15, _, _) = run_gemm(&mut g, &mut dbt, f_single, STACK - 512, 15);
        assert_eq!(
            (x0_15, x3_15),
            (8, 15),
            "N=15 -> 1 iter, 0 back-edges ({regs:?})"
        );
        assert!(
            dbt.stats().fast_loops > before.fast_loops,
            "gemm_bloc<4,5> matched ({regs:?})"
        );

        let (x0_16, x3_16, _, _) = run_gemm(&mut g, &mut dbt, f_single, STACK - 512, 16);
        assert_eq!(
            (x0_16, x3_16),
            (16, 23),
            "N=16 -> 2 iters, 1 back-edge ({regs:?})"
        );

        let (x0_23, x3_23, _, _) = run_gemm(&mut g, &mut dbt, f_single, STACK - 512, 23);
        assert_eq!(
            (x0_23, x3_23),
            (16, 23),
            "N=23 -> 2 iters, 1 back-edge ({regs:?})"
        );

        let (x0_24, x3_24, v0_24, _) = run_gemm(&mut g, &mut dbt, f_single, STACK - 512, 24);
        assert_eq!(
            (x0_24, x3_24),
            (24, 31),
            "N=24 -> 3 iters, 2 back-edges ({regs:?})"
        );

        // Compare N=128 against Tier 0 (interpreter) for exact v0..v2, x27, x28, nzcv, and stack!
        let sp_in = DATA + 4 * PAGE_SIZE + 0x200;
        let (x0_128, x3_128, v0_128, nzcv_128) = run_gemm(&mut g, &mut dbt, f_single, sp_in, 128);
        assert_eq!((x0_128, x3_128), (128, 135), "{regs:?}");
        assert_eq!(
            g.cpu.state().x[28],
            512 + 120,
            "x28 scratch preserved ({regs:?})"
        );
        assert_eq!(
            g.cpu.state().x[27],
            256 + 120,
            "x27 scratch preserved ({regs:?})"
        );
        assert_eq!(
            read_u64(&g, sp_in),
            v0_128,
            "spilled q0 matches v0 ({regs:?})"
        );
        assert_eq!(
            read_u64(&g, sp_in + 352),
            g.cpu.state().v[2][0],
            "spilled q2 matches v2 ({regs:?})"
        );
        assert_ne!(v0_128, v0_24);
        assert_eq!(nzcv_128, 0x8000_0000, "cmp 128, 135 sets N=1 ({regs:?})");

        // 1b. SP straddling a 4 KiB boundary across CONTIGUOUS host pages (page 0 -> page 1):
        //     must run in fast loop with zero Tier 0 exits and write exact values across the seam!
        let sp_cross = DATA + PAGE_SIZE - 128;
        let before_interp = dbt.stats().exits_interp;
        let (x0_c, _, v0_c, _) = run_gemm(&mut g, &mut dbt, f_single, sp_cross, 128);
        assert_eq!(
            (x0_c, v0_c),
            (128, v0_128),
            "cross-page contiguous SP ({regs:?})"
        );
        assert_eq!(read_u64(&g, sp_cross), v0_128);
        assert_eq!(read_u64(&g, sp_cross + 352), g.cpu.state().v[2][0]);
        assert_eq!(
            dbt.stats().exits_interp,
            before_interp,
            "no tier0 exits on contiguous cross-page SP ({regs:?})"
        );

        // 1c. SP straddling NON-CONTIGUOUS host pages (page 2 -> page 3 have swapped host pages!):
        //     prologue must detect addend mismatch and bail cleanly to slow loop!
        let sp_scat = DATA + 3 * PAGE_SIZE - 128;
        let (x0_s, _, v0_s, _) = run_gemm(&mut g, &mut dbt, f_single, sp_scat, 128);
        assert_eq!(
            (x0_s, v0_s),
            (128, v0_128),
            "scattered cross-page SP bails cleanly ({regs:?})"
        );
        assert_eq!(read_u64(&g, sp_scat), v0_128);
        assert_eq!(read_u64(&g, sp_scat + 352), g.cpu.state().v[2][0]);

        // 1d. Hostile misaligned SP -> prologue bails, exact FaultKind::Align!
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[2] = DATA;
            s.x[10] = 0;
            s.x[11] = 128;
            s.x[15] = 256;
            s.x[16] = 512;
            s.x[17] = 768;
            s.sp = sp_in + 8; // misaligned!
        }
        assert_eq!(
            go(&mut g, &mut dbt, f_single),
            Exit::Fault {
                addr: sp_in + 8,
                access: Access::Write,
                kind: FaultKind::StackAlignment,
            },
            "misaligned SP must fault precisely ({regs:?})"
        );

        // 1e. Hostile read-only SP page (page 5 is RO) -> exact write page fault!
        let sp_ro = DATA + 5 * PAGE_SIZE + 0x100;
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[2] = DATA;
            s.x[10] = 0;
            s.x[11] = 128;
            s.x[15] = 256;
            s.x[16] = 512;
            s.x[17] = 768;
            s.sp = sp_ro;
        }
        assert_eq!(
            go(&mut g, &mut dbt, f_single),
            Exit::Fault {
                addr: sp_ro,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "read-only SP must fault on write ({regs:?})"
        );

        // 2. Cross-4 KiB-code-page tinyBLAS::gemm_bloc<4,6>-shaped loop:
        //    4 instructions at end of page 0 (CODE + 0xff0..0x1000) and body + back-edge in page 1
        //    (CODE + 0x1000..), mapped from NON-CONTIGUOUS host pages so any contiguous-code bug fails.
        let mut g2 = Guest::with_pages(10);
        // Remap CODE + PAGE_SIZE to host page 9 (far from host page 0) so page 0 and page 1 are
        // non-contiguous in host memory!
        let base2 = NonNull::new(g2.pages.as_mut_ptr().cast::<u8>()).unwrap();
        let rw = prot::READ | prot::WRITE;
        unsafe {
            g2.mmu.unmap(CODE + PAGE_SIZE, PAGE_SIZE).unwrap();
            g2.mmu
                .map(
                    CODE + PAGE_SIZE,
                    base2.add(9 * 4096),
                    PAGE_SIZE,
                    prot::READ | prot::EXEC,
                )
                .unwrap();
            for (p, host, perm) in [
                (0, 3, rw),
                (1, 4, rw),
                (2, 6, rw),
                (3, 5, rw),
                (4, 7, rw),
                (5, 8, prot::READ),
            ] {
                g2.mmu
                    .map(
                        DATA + p * PAGE_SIZE,
                        base2.add(host * 4096),
                        PAGE_SIZE,
                        perm,
                    )
                    .unwrap();
            }
        }
        for p in 0..5usize {
            let host = [3, 4, 6, 5, 7][p];
            for k in 0..2048usize {
                let h: u16 = if (p + k) & 1 == 0 { 0x3c00 } else { 0x3800 };
                g2.pages[host].0[k * 2..k * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
        }
        let f_cross = CODE + 0xff0; // 4 instructions on page 0, rest on page 1!
        let cross_insns = [
            // Page 0 (0xff0..0x1000)
            add_x(3, 10, 0), // 0xff0: add x3, x10, x0
            add_x(7, 18, 0), // 0xff4: add x7, x18, x0 (stolen x18)
            add_x(6, 9, 0),  // 0xff8: add x6, x9, x0
            add_x(5, 12, 0), // 0xffc: add x5, x12, x0
            // Page 1 (0x1000..)
            lsl1(3, 3),                            // 0x1000: lsl x3, x3, #1
            lsl1(7, 7),                            // 0x1004: lsl x7, x7, #1
            lsl1(6, 6),                            // 0x1008: lsl x6, x6, #1
            lsl1(5, 5),                            // 0x100c: lsl x5, x5, #1
            ldr_q_reg(15, 2, 3),                   // 0x1010: ldr q15, [x2, x3]
            add_x(3, 17, 0),                       // 0x1014: add x3, x17, x0 (stolen x17)
            ldr_q_reg(14, 2, 6),                   // 0x1018: ldr q14, [x2, x6]
            lsl1(3, 3),                            // 0x101c: lsl x3, x3, #1
            ldr_q_reg(13, 2, 5),                   // 0x1020: ldr q13, [x2, x5]
            ldr_q_reg(11, 1, 7),                   // 0x1024: ldr q11, [x1, x7]
            add_x(7, 16, 0),                       // 0x1028: add x7, x16, x0 (stolen x16)
            lsl1(7, 7),                            // 0x102c: lsl x7, x7, #1
            fmla_8h(0, 11, 15),                    // 0x1030: fmla v0.8h, v11.8h, v15.8h
            ldr_q_reg(11, 1, 3),                   // 0x1034: ldr q11, [x1, x3]
            0x9100_3c03,                           // 0x1038: add x3, x0, #15
            0x9100_2000,                           // 0x103c: add x0, x0, #8
            fmla_8h(1, 11, 14),                    // 0x1040: fmla v1.8h, v11.8h, v14.8h
            ldr_q_reg(11, 1, 7),                   // 0x1044: ldr q11, [x1, x7]
            fmla_8h(2, 11, 13),                    // 0x1048: fmla v2.8h, v11.8h, v13.8h
            stp_q_sp(0, 1, 0),                     // 0x104c: stp q0, q1, [sp, #0]
            stp_q_sp(2, 3, 352),                   // 0x1050: stp q2, q3, [sp, #352]
            0xeb03_017f,                           // 0x1054: cmp x11, x3
            b_cond(f_cross + 26 * 4, f_cross, 12), // 0x1058: b.gt f_cross
            SVC,
        ];
        // Write first 4 insns to host page 0 (0xff0..0x1000) and remaining to host page 9 (0x0..)!
        for (i, insn) in cross_insns.iter().enumerate() {
            let bytes = insn.to_le_bytes();
            if i < 4 {
                let off = 0xff0 + i * 4;
                g2.pages[0].0[off..off + 4].copy_from_slice(&bytes);
            } else {
                let off = (i - 4) * 4;
                g2.pages[9].0[off..off + 4].copy_from_slice(&bytes);
            }
        }

        let mut dbt2 = Dbt::with_regs(regs).unwrap();
        let before2 = dbt2.stats();
        let (x0_x, x3_x, v0_x, nzcv_x) = run_gemm(
            &mut g2,
            &mut dbt2,
            f_cross,
            DATA + 4 * PAGE_SIZE + 0x100,
            128,
        );
        assert_eq!(
            (x0_x, x3_x, nzcv_x),
            (128, 135, 0x8000_0000),
            "cross-page fast loop ({regs:?})"
        );
        assert!(
            dbt2.stats().fast_loops > before2.fast_loops,
            "cross-page fast loop matched ({regs:?})"
        );
        assert_eq!(
            v0_x, v0_128,
            "cross-page fast loop value matches ({regs:?})"
        );

        // 2b. Template reuse across instances for the cross-page fast loop
        let mut dbt3 = Dbt::with_regs(regs).unwrap();
        let (x0_t, _, v0_t, _) = run_gemm(
            &mut g2,
            &mut dbt3,
            f_cross,
            DATA + 4 * PAGE_SIZE + 0x100,
            128,
        );
        assert_eq!(
            (x0_t, v0_t),
            (128, v0_128),
            "cross-page template reuse ({regs:?})"
        );
        assert!(
            dbt3.stats().blocks_shared > 0,
            "cross-page template hit ({regs:?})"
        );
        assert!(
            dbt3.stats().fast_loops > 0,
            "cross-page template preserved fast_loops stat ({regs:?})"
        );

        // 2c. Exact data fault inside page 1 of cross-page fast loop (at 0x1010: ldr q15, [x2, x3]):
        //     place x2 so iter 4 (x0 = 32 -> offset 64 B) hits unmapped DATA + 6 * PAGE_SIZE.
        {
            let s = g2.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[2] = DATA + 6 * PAGE_SIZE - 64; // 4 iters (64 B) in page 5, iter 4 faults on page 6!
            s.x[10] = 0;
            s.x[11] = 128;
            s.x[9] = 0;
            s.x[12] = 0;
            s.x[16] = 0;
            s.x[17] = 0;
            s.x[18] = 0;
            s.sp = DATA + 4 * PAGE_SIZE + 0x100;
        }
        assert_eq!(
            go(&mut g2, &mut dbt2, f_cross),
            Exit::Fault {
                addr: DATA + 6 * PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "cross-page data fault ({regs:?})"
        );
        assert_eq!(
            g2.cpu.state().pc,
            CODE + 0x1010,
            "exact fault PC in page 1 ({regs:?})"
        );
        assert_eq!(
            g2.cpu.state().x[0],
            32,
            "4 iters completed before fault ({regs:?})"
        );
        assert_eq!(
            g2.cpu.state().x[2],
            DATA + 6 * PAGE_SIZE - 64,
            "x2 restored ({regs:?})"
        );
        assert_eq!(
            g2.cpu.state().sp,
            DATA + 4 * PAGE_SIZE + 0x100,
            "SP restored ({regs:?})"
        );

        // 2d. Hostile page-1 code modification + invalidate(CODE + PAGE_SIZE, PAGE_SIZE) ONLY:
        //     change `add x0, x0, #8` (at page 1 offset 0x3c) to `add x0, x0, #16` (`0x9100_4000`)
        //     and verify the cross-page block starting in page 0 IS invalidated!
        g2.pages[9].0[0x3c..0x40].copy_from_slice(&0x9100_4000u32.to_le_bytes());
        dbt2.invalidate(&g2.cpu, CODE + PAGE_SIZE, PAGE_SIZE);
        let (x0_mod, _, _, _) = run_gemm(
            &mut g2,
            &mut dbt2,
            f_cross,
            DATA + 4 * PAGE_SIZE + 0x100,
            128,
        );
        assert_eq!(
            x0_mod, 144,
            "modified page-1 step=16 runs 9 iters (0..=128 -> 144) ({regs:?})"
        );
        assert_eq!(
            g2.cpu.state().x[3],
            128 + 15,
            "iter 8 saw x0=128 -> x3=143, then x0=144 ({regs:?})"
        );
        // Verify it truly ran 9 iters (not 16): v0_x had 16 iters of +1.0*+1.0, new has 9 iters!
        assert_ne!(
            g2.cpu.state().v[0][0],
            v0_x,
            "page-1 rewrite observed by page-0 block ({regs:?})"
        );

        // 2e. Hostile page-1 unmap + invalidate(CODE + PAGE_SIZE, PAGE_SIZE):
        //     re-running from f_cross must execute page 0 and fault cleanly at CODE + PAGE_SIZE!
        g2.mmu.unmap(CODE + PAGE_SIZE, PAGE_SIZE).unwrap();
        g2.cpu.tlb_flush();
        dbt2.invalidate(&g2.cpu, CODE + PAGE_SIZE, PAGE_SIZE);
        {
            let s = g2.cpu.state_mut();
            s.x[0] = 0;
            s.x[1] = DATA;
            s.x[2] = DATA;
            s.x[10] = 0;
            s.x[11] = 128;
            s.sp = DATA + 4 * PAGE_SIZE + 0x100;
        }
        assert_eq!(
            go(&mut g2, &mut dbt2, f_cross),
            Exit::Fault {
                addr: CODE + PAGE_SIZE,
                access: Access::Exec,
                kind: FaultKind::Page,
            },
            "unmapped page 1 must invalidate cross-page block and fault at page 1 ({regs:?})"
        );
    }
}

fn b_cond(from: u64, to: u64, cond: u32) -> u32 {
    imm19(0x5400_0000, from, to, cond & 15)
}

fn cbnz_x(from: u64, to: u64, rt: u32) -> u32 {
    imm19(0xb500_0000, from, to, rt & 31)
}

fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | branch_offset(from, to, 0x3ff_ffff)
}

fn cbz_x(from: u64, to: u64, rt: u32) -> u32 {
    imm19(0xb400_0000, from, to, rt & 31)
}

fn cbz_x0(from: u64, to: u64) -> u32 {
    cbz_x(from, to, 0)
}

fn movz_x0(imm: u16) -> u32 {
    0xd280_0000 | (imm as u32) << 5
}

fn b(from: u64, to: u64) -> u32 {
    0x1400_0000 | branch_offset(from, to, 0x3ff_ffff)
}

/// The address of the first byte of data page `page` minus `before`: an access starting here
/// crosses into page `page`.
fn before_page(page: u64, before: u64) -> u64 {
    DATA + page * PAGE_SIZE - before
}

/// The expected value of a cross-page access: the last `before` bytes of page `page - 1` followed
/// by the first bytes of page `page`.
fn crossing(g: &Guest, page: usize, before: usize) -> u64 {
    let lo = g.data(page - 1, 4096 - 8) >> (8 * (8 - before));
    let hi = g.data(page, 0) << (8 * before);
    lo | hi
}

/// Runs from `pc` to an svc or a fault.
fn go(g: &mut Guest, dbt: &mut Dbt, pc: u64) -> Exit {
    g.cpu.state_mut().pc = pc;
    dbt.run(&mut g.cpu)
}

#[test]
fn memop_self_copy_validates_pages_before_returning() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::with_data();

        let f_memcpy = CODE + 0x100;
        let f_memmove = CODE + 0x120;
        let caller = CODE + 0x40;
        g.code(f_memcpy, &[movz_x0(0x7777), RET]);
        g.code(f_memmove, &[movz_x0(0x7777), RET]);
        g.code(caller, &[0xd63f_0120, SVC]); // blr x9; svc #0
        space.set_memops(&[
            DbtMemop {
                pc: f_memcpy,
                kind: MEMOP_MEMCPY,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memmove,
                kind: MEMOP_MEMMOVE,
                reserved: 0,
            },
        ]);

        let ro_page = DATA + 5 * PAGE_SIZE;
        let unmapped = DATA + 6 * PAGE_SIZE;

        for target in [f_memcpy, f_memmove] {
            for len in [256u64, 5000] {
                // Unmapped dst == src with n >= 128 must decline exec_memop and run guest code.
                {
                    let s = g.cpu.state_mut();
                    s.x[9] = target;
                    s.x[0] = unmapped;
                    s.x[1] = unmapped;
                    s.x[2] = len;
                }
                assert_eq!(g.run_at(&mut dbt, caller), 0x7777, "{regs:?} len={len}");

                // Read-only dst == src with n >= 128 must also decline exec_memop.
                {
                    let s = g.cpu.state_mut();
                    s.x[9] = target;
                    s.x[0] = ro_page;
                    s.x[1] = ro_page;
                    s.x[2] = len;
                }
                assert_eq!(g.run_at(&mut dbt, caller), 0x7777, "{regs:?} len={len}");

                // Writable+readable dst == src (including cross-page > 4 KiB through exec_memop)
                // succeeds without running guest stub.
                let before0 = g.pages[3].0;
                let before1 = g.pages[4].0;
                {
                    let s = g.cpu.state_mut();
                    s.x[9] = target;
                    s.x[0] = DATA;
                    s.x[1] = DATA;
                    s.x[2] = len;
                }
                assert_eq!(g.run_at(&mut dbt, caller), DATA, "{regs:?} len={len}");
                assert_eq!(g.pages[3].0, before0, "{regs:?} len={len}");
                assert_eq!(g.pages[4].0, before1, "{regs:?} len={len}");
            }

            // Zero-length copy stays below the length gate and runs guest code directly.
            {
                let s = g.cpu.state_mut();
                s.x[9] = target;
                s.x[0] = unmapped;
                s.x[1] = unmapped;
                s.x[2] = 0;
            }
            assert_eq!(g.run_at(&mut dbt, caller), 0x7777, "{regs:?}");
        }
    }
}

#[test]
fn revive_does_not_insert_duplicate_key_after_early_stop() {
    let _pool = lock_pool();
    const KEY: u64 = 0x5eed_0005;
    let Some(mut dbt) = keyed_dbt(KEY) else {
        return;
    };
    // 2 initial code pages (CODE, CODE+PAGE_SIZE) + 1 stack page + 6 extra code pages.
    let mut g = Guest::with_pages(9);
    let base = NonNull::new(g.pages.as_mut_ptr().cast::<u8>()).unwrap();
    let park_page = CODE + PAGE_SIZE;
    let park_host = unsafe { base.add(4096) };
    let extra_base = CODE + 2 * PAGE_SIZE;
    unsafe {
        g.mmu
            .map(
                extra_base,
                base.add(3 * 4096),
                6 * PAGE_SIZE,
                prot::READ | prot::EXEC,
            )
            .unwrap();
    }

    // Install pc_a before pc_b on park_page so page_head visits pc_b first during dbt_revive.
    let pc_a = park_page;
    let pc_b = park_page + 0x10;
    let pc_c = park_page + 0x20;
    g.code(pc_a, &[movz_x0(11), SVC]);
    g.code(pc_b, &[movz_x0(22), SVC]);
    g.code(pc_c, &[movz_x0(33), SVC]);
    assert_eq!(g.run_at(&mut dbt, pc_a), 11);
    assert_eq!(g.run_at(&mut dbt, pc_b), 22);

    // Fill the initial 4096-slot table to 3071 occupied slots (3/4 load is 3072):
    // 2 blocks on park_page + 3069 distinct blocks across the 6 extra code pages.
    for i in 0..3069usize {
        let page_idx = 3 + i / 512;
        let off = (i % 512) * 8;
        let insns = [movz_x0(1), SVC];
        g.pages[page_idx].0[off..off + 4].copy_from_slice(&insns[0].to_le_bytes());
        g.pages[page_idx].0[off + 4..off + 8].copy_from_slice(&insns[1].to_le_bytes());
        let pc = extra_base + (i as u64) * 8;
        assert_eq!(g.run_at(&mut dbt, pc), 1);
    }

    // Park park_page while keeping the 3069 extra blocks live (table_occupied stays 3071).
    let source = DbtSource {
        start: park_page,
        len: PAGE_SIZE,
        id: [1, 2, 0, 0, PAGE_SIZE],
    };
    dbt.space().set_sources(&[source]);
    drop(dbt);
    let mut dbt = keyed_dbt(KEY).unwrap();
    dbt.space().trust(&[]);
    g.mmu.unmap(park_page, PAGE_SIZE).unwrap();
    g.cpu.tlb_flush();
    assert_eq!(g.run_at(&mut dbt, extra_base), 1);

    // Remap park_page and run pc_a: dbt_revive revives pc_b (n=1), hits 3071+1 == 3072 and
    // stops before pc_a; dbt_run then translates and installs a fresh pc_a (growing the table).
    unsafe {
        g.mmu
            .map(park_page, park_host, PAGE_SIZE, prot::READ | prot::EXEC)
            .unwrap();
    }
    assert_eq!(g.run_at(&mut dbt, pc_a), 11);

    // Run a third PC on park_page to trigger dbt_revive again if any parked block remained.
    assert_eq!(g.run_at(&mut dbt, pc_c), 33);

    // Rewrite pc_a and invalidate: exactly one live block for pc_a must exist (no duplicate key).
    g.code(pc_a, &[movz_x0(99), SVC]);
    let inv_before = dbt.stats().invalidated;
    dbt.invalidate(&g.cpu, pc_a, 4);
    assert_eq!(dbt.stats().invalidated - inv_before, 1);
    assert_eq!(g.run_at(&mut dbt, pc_a), 99);
}

#[test]
fn concurrent_attach_during_conditional_branch_linking() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    const PAIRS: usize = 32;
    let setup = |g: &mut Guest| {
        for i in 0..PAIRS {
            let src = CODE + (i as u64) * 0x20;
            let dst = CODE + 0x800 + (i as u64) * 0x10;
            // src: cbz x0, dst; movz x0, #1; svc #0
            // dst: movz x0, #2; svc #0
            g.code(src, &[cbz_x0(src, dst), movz_x0(1), SVC]);
            g.code(dst, &[movz_x0(2), SVC]);
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let space2 = space.clone();
    let stop2 = stop.clone();
    let attacher = std::thread::spawn(move || {
        let mut g = Guest::new();
        setup(&mut g);
        while !stop2.load(Ordering::Relaxed) {
            let mut dbt = Dbt::attach(&space2, 0).unwrap();
            for i in 0..PAIRS {
                let src = CODE + (i as u64) * 0x20;
                g.cpu.state_mut().x[0] = 0;
                g.cpu.state_mut().pc = src;
                run_to_svc(&mut dbt, &mut g.cpu);
                assert_eq!(g.cpu.state().x[0], 2);
            }
        }
    });

    let mut dbt = Dbt::attach(&space, 0).unwrap();
    let mut g = Guest::new();
    setup(&mut g);
    for _ in 0..32 {
        dbt.flush();
        // Translate src (not taken), then dst directly, then take src -> dst so the link hits
        // the already-translated path with patch_branch_site != NULL while attacher races attach.
        for i in 0..PAIRS {
            let src = CODE + (i as u64) * 0x20;
            let dst = CODE + 0x800 + (i as u64) * 0x10;
            g.cpu.state_mut().x[0] = 1;
            g.cpu.state_mut().pc = src;
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], 1);

            g.cpu.state_mut().pc = dst;
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], 2);

            g.cpu.state_mut().x[0] = 0;
            g.cpu.state_mut().pc = src;
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], 2);
        }
    }
    stop.store(true, Ordering::Relaxed);
    attacher.join().unwrap();
}

#[test]
fn concurrent_instances_update_spare_stats_independently() {
    let _pool = lock_pool();
    if DbtSpace::new(0, DbtRegs::Default).is_none() {
        return;
    }
    let workers: Vec<_> = (0..4)
        .map(|id| {
            std::thread::spawn(move || {
                let mut g = Guest::new();
                g.code(CODE, &[movz_x0(7), SVC]);
                let ops = [DbtMemop {
                    pc: CODE,
                    kind: MEMOP_MEMSET,
                    reserved: 0,
                }];
                for r in 0..24u64 {
                    let space = DbtSpace::new(0x1000 + id * 100 + r, DbtRegs::Default).unwrap();
                    let mut dbt = Dbt::attach(&space, 0).unwrap();
                    assert_eq!(g.run(&mut dbt), 7);
                    space.set_memops(&ops);
                    space.set_memops(&[]);
                    space.retire_outside(&[]);
                    drop(dbt);
                    drop(space);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
}

#[test]
fn unallocated_id_registers_fault_in_tier1() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::new();
        // REVIDR_EL1 (CRm=0, op2=6) reads 0 and proceeds to SVC.
        g.cpu.state_mut().x[0] = 0xbeef;
        g.code(CODE, &[0xd538_00c0, SVC]);
        assert_eq!(g.run(&mut dbt), 0, "{regs:?}");

        // Unallocated CRm=0 (op2=1) and CRm=1 (op2=0) must exit Undefined in Tier 1.
        for insn in [0xd538_0020u32, 0xd538_0100u32] {
            dbt.flush();
            let mut g = Guest::new();
            g.code(CODE, &[insn, SVC]);
            g.cpu.state_mut().pc = CODE;
            let exit = dbt.run(&mut g.cpu);
            assert_eq!(exit, Exit::Undefined { insn }, "{regs:?} {insn:#x}");
            assert_eq!(g.cpu.state().pc, CODE, "{regs:?} {insn:#x}");
        }
    }
}

#[test]
fn code_group_private_conditional_branch_relinks_across_members() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let tag1 = space.new_tag().unwrap();
    let tag2 = space.new_tag().unwrap();
    const SHARED_CODE: u64 = CODE;
    const PRIV_CODE: u64 = CODE + PAGE_SIZE;
    space.share(&[DbtSource {
        start: SHARED_CODE,
        len: PAGE_SIZE,
        id: [1, 2, 3, 4, 5],
    }]);

    let setup_member = |g: &mut Guest, shared_val: u16, priv_val: u16| {
        // Shared conditional branch pair on page 0 (identical code across both members).
        let s_src = SHARED_CODE;
        let s_dst = SHARED_CODE + 0x40;
        g.code(s_src, &[cbz_x0(s_src, s_dst), movz_x0(1), SVC]);
        g.code(s_dst, &[movz_x0(shared_val), SVC]);

        // Private conditional branch pairs on page 1 (member-specific results in private JIT page).
        for i in 0..16u64 {
            let p_src = PRIV_CODE + i * 0x20;
            let p_dst = PRIV_CODE + 0x800 + i * 0x10;
            g.code(p_src, &[cbz_x0(p_src, p_dst), movz_x0(1), SVC]);
            g.code(p_dst, &[movz_x0(priv_val + i as u16), SVC]);
        }
    };

    let run_pc = |dbt: &mut Dbt, g: &mut Guest, pc: u64, x0: u64| -> u64 {
        let s = g.cpu.state_mut();
        s.x[0] = x0;
        s.pc = pc;
        run_to_svc(dbt, &mut g.cpu);
        g.cpu.state().x[0]
    };

    // Keep member 2 actively running shared + private code while member 1 translates and relinks
    // its own private conditional branches (and also races a same-tag helper thread).
    let stop = Arc::new(AtomicBool::new(false));
    let space_m2 = space.clone();
    let stop_m2 = stop.clone();
    let member2 = std::thread::spawn(move || {
        let mut g = Guest::new();
        setup_member(&mut g, 20, 200);
        let mut dbt = Dbt::attach(&space_m2, tag2).unwrap();
        while !stop_m2.load(Ordering::Relaxed) {
            assert_eq!(run_pc(&mut dbt, &mut g, SHARED_CODE, 0), 20);
            for i in 0..16u64 {
                assert_eq!(run_pc(&mut dbt, &mut g, PRIV_CODE + i * 0x20, 0), 200 + i);
            }
        }
    });

    let exercise_relinks = |dbt: &mut Dbt, g: &mut Guest| {
        for _ in 0..16 {
            dbt.flush();
            for i in 0..16u64 {
                let (p_src, p_dst) = (PRIV_CODE + i * 0x20, PRIV_CODE + 0x800 + i * 0x10);
                assert_eq!(run_pc(dbt, g, p_src, 1), 1);
                assert_eq!(run_pc(dbt, g, p_dst, 0), 100 + i);
                // Already-translated private conditional branch relinks directly when solo on tag1.
                assert_eq!(run_pc(dbt, g, p_src, 0), 100 + i);
            }
            assert_eq!(run_pc(dbt, g, SHARED_CODE, 0), 20);
        }
    };

    // Member 1 runs solo for its tag while member 2 is attached on tag2: private conditional
    // branches must execute cleanly and relink on both install and already-translated paths.
    let mut g1 = Guest::new();
    setup_member(&mut g1, 20, 100);
    let mut dbt1 = Dbt::attach(&space, tag1).unwrap();
    exercise_relinks(&mut dbt1, &mut g1);

    // Also stress concurrent attach/detach on the SAME tag1 while member 1 relinks.
    let space_same = space.clone();
    let stop_same = Arc::new(AtomicBool::new(false));
    let stop_same2 = stop_same.clone();
    let peer_same_tag = std::thread::spawn(move || {
        let mut g = Guest::new();
        setup_member(&mut g, 20, 100);
        while !stop_same2.load(Ordering::Relaxed) {
            let mut dbt = Dbt::attach(&space_same, tag1).unwrap();
            for i in 0..16u64 {
                assert_eq!(run_pc(&mut dbt, &mut g, PRIV_CODE + i * 0x20, 0), 100 + i);
            }
        }
    });

    exercise_relinks(&mut dbt1, &mut g1);

    stop_same.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    peer_same_tag.join().unwrap();
    member2.join().unwrap();
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod deferred_relinks {
    use super::*;
    use std::os::unix::fs::FileExt;

    // Inspect the actual host branch. Both the stub and the direct branch produce identical
    // guest results and exit counts. The existing perf map gives the RX address of each block.
    struct CodeMap {
        path: std::path::PathBuf,
        mem: std::fs::File,
    }

    impl CodeMap {
        fn first_body_word(&self, pc: u64) -> u64 {
            let name = format!("g_{pc:x}");
            let map = std::fs::read_to_string(&self.path).unwrap();
            let address = map
                .lines()
                .rev()
                .find_map(|line| {
                    let mut words = line.split_whitespace();
                    let address = words.next()?;
                    (words.nth(1)? == name).then(|| u64::from_str_radix(address, 16).unwrap())
                })
                .unwrap();
            address + 8 // Skip the two-word kick check.
        }

        fn word(&self, site: u64) -> u32 {
            let mut bytes = [0; 4];
            self.mem.read_exact_at(&mut bytes, site).unwrap();
            u32::from_ne_bytes(bytes)
        }
    }

    #[test]
    fn conditional_branch_batches() {
        // Perf-map recording is process-wide and is configured at the first install.
        if std::env::var_os("APPINE_TEST_RELINK_MAP").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "deferred_relinks::conditional_branch_batches"])
                .env("APPINE_PERF_MAP", "1")
                .env("APPINE_TEST_RELINK_MAP", "1")
                .spawn()
                .unwrap();
            let status = child.wait().unwrap();
            let removed = std::fs::remove_file(format!("/tmp/perf-{}.map", child.id()));
            assert!(status.success());
            removed.unwrap();
            return;
        }
        let map = CodeMap {
            path: format!("/tmp/perf-{}.map", std::process::id()).into(),
            mem: std::fs::File::open("/proc/self/mem").unwrap(),
        };
        batch_and_piggyback(&map);
        retired_entry(&map);
        full_flush(&map);
        peer_attach(&map, false);
        peer_attach(&map, true);
        detach(&map);
    }

    // Install the source before the destination, leaving its conditional side exit unlinked.
    fn prepare_relink(
        g: &mut Guest,
        dbt: &mut Dbt,
        src: u64,
        dst: u64,
        branch: fn(u64, u64) -> u32,
    ) {
        g.code(src, &[branch(src, dst), SVC]);
        g.code(dst, &[movz_x0(2), SVC]);
        g.cpu.state_mut().x[0] = 1;
        g.cpu.state_mut().nzcv = 0;
        assert_eq!(g.run_at(dbt, src), 1);
        assert_eq!(g.run_at(dbt, dst), 2);
    }

    fn take_relink(g: &mut Guest, dbt: &mut Dbt, src: u64) {
        g.cpu.state_mut().x[0] = 0;
        g.cpu.state_mut().nzcv = 1 << 30; // Z
        assert_eq!(g.run_at(dbt, src), 2);
    }

    // Installing a fresh block also drains pending conditional relinks.
    fn install_svc(g: &mut Guest, dbt: &mut Dbt, pc: u64) {
        g.code(pc, &[SVC]);
        g.run_at(dbt, pc);
    }

    fn batch_and_piggyback(map: &CodeMap) {
        let branches: [fn(u64, u64) -> u32; 3] = [
            cbz_x0,
            |from, to| b_cond(from, to, 0), // B.EQ
            |from, to| 0x3600_0000 | ((((to as i64 - from as i64) / 4) as u32 & 0x3fff) << 5), // TBZ W0, #0
        ];
        for private in [false, true] {
            let space = DbtSpace::new(0, DbtRegs::Default).unwrap();
            let tag = if private { space.new_tag().unwrap() } else { 0 };
            let _other_member =
                private.then(|| Dbt::attach(&space, space.new_tag().unwrap()).unwrap());
            let mut dbt = Dbt::attach(&space, tag).unwrap();
            let mut g = Guest::new();
            let src = |i| CODE + 16 * i;
            let mut expected = Vec::new();
            for i in 0..40 {
                let dst = CODE + 0x800 + 8 * i;
                let branch = branches[i as usize % branches.len()];
                prepare_relink(&mut g, &mut dbt, src(i), dst, branch);
                let site = map.first_body_word(src(i));
                expected.push((site, branch(site, map.first_body_word(dst))));
            }
            let count_direct = || {
                expected
                    .iter()
                    .filter(|&&(site, direct)| map.word(site) == direct)
                    .count()
            };
            take_relink(&mut g, &mut dbt, src(0));
            assert_eq!(count_direct(), 0);
            for i in 1..40 {
                take_relink(&mut g, &mut dbt, src(i));
            }
            // All targets existed, so only a bounded batch drain could have patched branches.
            assert!((1..40).contains(&count_direct()));
            install_svc(&mut g, &mut dbt, CODE + PAGE_SIZE);
            assert_eq!(count_direct(), 40);
            let exits = dbt.stats().exits_chain;
            for i in 0..40 {
                take_relink(&mut g, &mut dbt, src(i));
            }
            assert_eq!(dbt.stats().exits_chain, exits);
        }
    }

    fn retired_entry(map: &CodeMap) {
        let mut dbt = Dbt::new().unwrap();
        let mut g = Guest::new();
        let src = CODE + 0x80;
        let dst = CODE + 0x100;
        prepare_relink(&mut g, &mut dbt, src, dst, cbz_x0);
        // This live source retains a conditional opcode throughout the retirement. Its queued
        // rewrite must also be discarded when the retirement epoch changes.
        let other = src + 16;
        prepare_relink(&mut g, &mut dbt, other, dst + 16, cbz_x0);
        let other_site = map.first_body_word(other);
        let other_original = map.word(other_site);
        // A forward B skips the kick check and enters exactly at the CBZ in code[2].
        g.code(CODE, &[b(CODE, src)]);
        g.cpu.state_mut().x[0] = 1;
        assert_eq!(g.run(&mut dbt), 1);
        take_relink(&mut g, &mut dbt, src);
        take_relink(&mut g, &mut dbt, other);
        g.code(src, &[movz_x0(7), SVC]);
        let entry = map.first_body_word(src);
        assert_eq!(map.word(entry) & 0xff00_001f, 0xb400_0000); // CBZ X0
        dbt.invalidate(&g.cpu, src, 4);
        let forward = map.word(entry);
        assert_eq!(forward, 0x17ff_fffe); // B back two words to the retired entry
        assert_eq!(dbt.stats().invalidated, 1);
        install_svc(&mut g, &mut dbt, CODE + PAGE_SIZE);
        assert_eq!(map.word(entry), forward);
        assert_eq!(map.word(other_site), other_original);
        assert_eq!(g.run(&mut dbt), 7);
    }

    fn full_flush(map: &CodeMap) {
        let mut dbt = Dbt::new().unwrap();
        let mut g = Guest::new();
        let dst = CODE + 0x100;
        prepare_relink(&mut g, &mut dbt, CODE, dst, cbz_x0);
        take_relink(&mut g, &mut dbt, CODE);
        let old_entry = map.first_body_word(CODE);
        let before_flush = map.word(old_entry);
        dbt.flush();
        // Reuse the old source's cache position with a conditional targeting different code.
        let new_src = CODE + PAGE_SIZE;
        let new_dst = new_src + 0x200;
        prepare_relink(&mut g, &mut dbt, new_src, new_dst, cbz_x0);
        assert_eq!(dbt.stats().flushes, 1);
        let entry = map.first_body_word(new_src);
        assert_eq!(entry, old_entry);
        let original = map.word(entry);
        assert_eq!(original, before_flush);
        take_relink(&mut g, &mut dbt, new_src);
        install_svc(&mut g, &mut dbt, dst);
        assert_ne!(map.word(entry), original);
    }

    fn peer_attach(map: &CodeMap, shared: bool) {
        use std::sync::mpsc;

        let space = DbtSpace::new(0, DbtRegs::Default).unwrap();
        let tag = space.new_tag().unwrap();
        let peer_tag = if shared {
            space.share(&[DbtSource {
                start: CODE,
                len: PAGE_SIZE,
                id: [0; 5],
            }]);
            space.new_tag().unwrap()
        } else {
            tag
        };
        let mut dbt = Dbt::attach(&space, tag).unwrap();
        let mut g = Guest::new();
        for i in 0..3 {
            prepare_relink(&mut g, &mut dbt, CODE + 16 * i, CODE + 0x80 + 8 * i, cbz_x0);
        }
        take_relink(&mut g, &mut dbt, CODE);
        let sites = [0, 16, 32].map(|off| map.first_body_word(CODE + off));
        let original = sites.map(|site| map.word(site));
        std::thread::scope(|scope| {
            let (attached, ready) = mpsc::sync_channel(0);
            let (release, hold) = mpsc::channel::<()>();
            let space = &space;
            scope.spawn(move || {
                let _peer = Dbt::attach(space, peer_tag).unwrap();
                attached.send(()).unwrap();
                let _ = hold.recv();
            });
            ready.recv().unwrap();
            // Drain an edge queued before attach, then take an edge while its code has two owners.
            install_svc(&mut g, &mut dbt, CODE + PAGE_SIZE);
            take_relink(&mut g, &mut dbt, CODE + 16);
            drop(release);
        });
        take_relink(&mut g, &mut dbt, CODE + 32);
        install_svc(&mut g, &mut dbt, CODE + PAGE_SIZE + 16);
        assert_eq!(map.word(sites[0]), original[0]);
        assert_eq!(map.word(sites[1]), original[1]);
        assert_ne!(map.word(sites[2]), original[2]);
    }

    fn detach(map: &CodeMap) {
        let space = DbtSpace::new(0, DbtRegs::Default).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::new();
        prepare_relink(&mut g, &mut dbt, CODE, CODE + 0x100, cbz_x0);
        let site = map.first_body_word(CODE);
        let original = map.word(site);
        take_relink(&mut g, &mut dbt, CODE);
        drop(dbt);
        // Reuse the pooled attachment in the same live space and generation.
        let mut next = Dbt::attach(&space, 0).unwrap();
        install_svc(&mut g, &mut next, CODE + PAGE_SIZE);
        assert_eq!(map.word(site), original);
        take_relink(&mut g, &mut next, CODE);
    }
}

#[test]
fn tbi0_register_branches_memop_returns_and_entry_match_tier0() {
    const TAG: u64 = 0x5a << 56;
    const KERNEL_BIT: u64 = 1 << 55;
    const NZCV_INIT: u64 = 0xa000_0000; // N=1, Z=0, C=1, V=0

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let stolen = match regs {
            DbtRegs::Default => 16u32,
            DbtRegs::Go => 21u32,
        };

        // 1. Tagged BR (non-stolen x1 and stolen reg), BLR (x1, stolen, and x30), RET (x30 and
        //    non-x30): untag TTBR0 targets, preserve source register and NZCV, and produce
        //    untagged ADR/ADRP/LDR-literal/BL-LR results matching Tier 0.
        let mut g = Guest::with_data();
        let br_x1 = CODE;
        let br_stolen = CODE + 0x10;
        let blr_x1 = CODE + 0x20;
        let blr_x30 = CODE + 0x30;
        let ret_x30 = CODE + 0x40;
        let ret_stolen = CODE + 0x50;
        let target = CODE + 0x100;
        let callee = CODE + 0x140;

        g.code(br_x1, &[0xd61f_0020]); // br x1
        g.code(br_stolen, &[0xd61f_0000 | (stolen << 5)]); // br x_stolen
        g.code(blr_x1, &[0xd63f_0020, SVC]); // blr x1; svc #0
        g.code(blr_x30, &[0xd63f_03c0, SVC]); // blr x30; svc #0
        g.code(ret_x30, &[RET]); // ret
        g.code(ret_stolen, &[0xd65f_0000 | (stolen << 5)]); // ret x_stolen
        g.code(
            target,
            &[
                0x1000_0000, // target + 0:  adr x0, .
                0x9000_0002, // target + 4:  adrp x2, .
                0x5800_0083, // target + 8:  ldr x3, .+16 (target + 24)
                0x9400_0001, // target + 12: bl .+4
                0xaa1e_03e4, // target + 16: mov x4, x30
                SVC,         // target + 20: svc #0
                0xdead_beef, // target + 24
                0x1234_5678, // target + 28
            ],
        );
        // Callee tags its own return address before RET to exercise predicted-return miss + TBI0.
        g.code(
            callee,
            &[
                0x1000_0000, // adr x0, .
                0xaa1e_03e5, // mov x5, x30 (untagged return pc written by blr)
                0xaa09_03de, // orr x30, x30, x9 (tag x30)
                RET,
            ],
        );

        fn run_both(
            g0: &mut Guest,
            g1: &mut Guest,
            dbt: &mut Dbt,
            mut setup: impl FnMut(&mut appine_engine::CpuState),
            mut check: impl FnMut(&str, Exit, &appine_engine::CpuState),
        ) {
            for (tier, run_t1) in [("T0", false), ("T1", true)] {
                let cur = if run_t1 { &mut *g1 } else { &mut *g0 };
                let s = cur.cpu.state_mut();
                s.x = [0; 31];
                setup(s);
                let exit = if run_t1 {
                    dbt.run(&mut cur.cpu)
                } else {
                    cur.cpu.run()
                };
                check(tier, exit, cur.cpu.state());
            }
        }

        let lit_expected = u64::from(0xdead_beefu32) | (u64::from(0x1234_5678u32) << 32);
        let mut g0 = Guest::with_data();
        g0.pages[0].0.copy_from_slice(&g.pages[0].0);

        // The first tagged branch needs a translation. Repeat with a warm canonical cache entry:
        // tagged branches still miss the raw probe, and untagged branches can hit it directly.
        for round in 0..2 {
            for (entry, reg, use_entry_tag) in [
                (br_x1, 1usize, false),
                (br_stolen, stolen as usize, false),
                (ret_x30, 30usize, false),
                (ret_stolen, stolen as usize, false),
                (target, 0usize, true),
            ] {
                let raw_target = if round == 1 && entry == br_x1 {
                    target
                } else {
                    TAG | target
                };
                run_both(
                    &mut g0,
                    &mut g,
                    &mut dbt,
                    |s| {
                        s.nzcv = NZCV_INIT;
                        if !use_entry_tag {
                            s.x[reg] = raw_target;
                        }
                        s.pc = if use_entry_tag { TAG | entry } else { entry };
                    },
                    |tier, exit, st| {
                        assert_eq!(
                            exit,
                            Exit::Svc { imm: 0 },
                            "{regs:?} {tier} round={round} entry={entry:#x}"
                        );
                        assert_eq!(st.x[0], target, "{regs:?} {tier} adr");
                        assert_eq!(st.x[2], target & !0xfff, "{regs:?} {tier} adrp");
                        assert_eq!(st.x[3], lit_expected, "{regs:?} {tier} ldr literal");
                        assert_eq!(st.x[4], target + 16, "{regs:?} {tier} bl lr");
                        assert_eq!(st.nzcv, NZCV_INIT, "{regs:?} {tier} nzcv preserved");
                        assert_eq!(st.pc, target + 24, "{regs:?} {tier} final pc");
                        if !use_entry_tag && reg != 0 && reg != 2 && reg != 3 && reg != 4 {
                            let expected_reg = if reg == 30 { target + 16 } else { raw_target };
                            assert_eq!(st.x[reg], expected_reg, "{regs:?} {tier} source reg");
                        }
                    },
                );
            }

            // Tagged BLR (x1 and x30) returning via tagged X30.
            for (entry, reg) in [(blr_x1, 1usize), (blr_x30, 30usize)] {
                run_both(
                    &mut g0,
                    &mut g,
                    &mut dbt,
                    |s| {
                        s.nzcv = NZCV_INIT;
                        s.x[reg] = TAG | callee;
                        s.x[9] = TAG;
                        s.pc = entry;
                    },
                    |tier, exit, st| {
                        assert_eq!(
                            exit,
                            Exit::Svc { imm: 0 },
                            "{regs:?} {tier} blr round={round} entry={entry:#x}"
                        );
                        assert_eq!(st.x[0], callee, "{regs:?} {tier} callee adr");
                        assert_eq!(st.x[5], entry + 4, "{regs:?} {tier} untagged link");
                        assert_eq!(st.x[30], TAG | (entry + 4), "{regs:?} {tier} tagged lr");
                        assert_eq!(st.nzcv, NZCV_INIT, "{regs:?} {tier} nzcv preserved");
                        assert_eq!(st.pc, entry + 8, "{regs:?} {tier} resumed after blr");
                    },
                );
            }
        }

        // 2. Registered libc memop called with tagged X30: run n = 256 first (out-of-line
        //    exec_memop return, which also warms DATA's write TLB), then n = 64 on the same page
        //    (in-cache memop_memset -> d->memop_ret -> d->rs_miss -> d->lookup with zero R_INTERP).
        let f_memset = CODE + 0x200;
        let ret_pad = CODE + 0x240;
        // Fallback guest body (must not run when memop handles both sizes).
        g.code(f_memset, &[RET]);
        g.code(ret_pad, &[0x1000_0004, SVC]); // adr x4, .; svc #0
        space.set_memops(&[DbtMemop {
            pc: f_memset,
            kind: MEMOP_MEMSET,
            reserved: 0,
        }]);
        for (i, len, expect_in_cache) in [(0u64, 256u64, false), (1, 64, true)] {
            let dst = DATA + i * 512;
            let fill = (0x33 + i) as u8;
            let interp_before = dbt.stats().exits_interp;
            let s = g.cpu.state_mut();
            s.x = [0; 31];
            s.x[0] = dst;
            s.x[1] = u64::from(fill);
            s.x[2] = len;
            s.x[30] = TAG | ret_pad;
            s.nzcv = NZCV_INIT;
            s.pc = f_memset;
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Svc { imm: 0 },
                "{regs:?} memop len={len}"
            );
            if expect_in_cache {
                assert_eq!(
                    dbt.stats().exits_interp,
                    interp_before,
                    "{regs:?} len={len} should stay in-cache through memop_ret -> rs_miss"
                );
            }
            let st = g.cpu.state();
            assert_eq!(st.x[4], ret_pad, "{regs:?} memop return adr len={len}");
            assert_eq!(st.x[30], TAG | ret_pad, "{regs:?} memop x30 preserved");
            assert_eq!(st.nzcv, NZCV_INIT, "{regs:?} memop nzcv preserved");
            assert_eq!(st.pc, ret_pad + 8);
            let off = (i * 512) as usize;
            assert!(
                g.pages[3].0[off..off + len as usize]
                    .iter()
                    .all(|&b| b == fill),
                "{regs:?} memop wrote bytes len={len}"
            );
        }

        // 3. Fault parity between Tier 0 and Tier 1 for tagged TTBR0 faults and bit-55=1 faults
        //    (via BR, RET, and direct entry pc).
        let cases = [
            (TAG | (target + 2), target + 2, FaultKind::Alignment),
            (TAG | 0x1234_0000, 0x1234_0000, FaultKind::Page),
            (TAG | DATA, DATA, FaultKind::Page),
            (
                TAG | (1u64 << 48) | target,
                (1u64 << 48) | target,
                FaultKind::Page,
            ),
            (
                TAG | KERNEL_BIT | target,
                TAG | KERNEL_BIT | target,
                FaultKind::Page,
            ),
            (
                (0xffu64 << 56) | KERNEL_BIT | target,
                (0xffu64 << 56) | KERNEL_BIT | target,
                FaultKind::Page,
            ),
            (
                TAG | KERNEL_BIT | (target + 2),
                TAG | KERNEL_BIT | (target + 2),
                FaultKind::Alignment,
            ),
        ];
        for (raw, expected, kind) in cases {
            let want = Exit::Fault {
                addr: expected,
                access: Access::Exec,
                kind,
            };
            for (mode, entry, reg) in [
                ("br", br_x1, Some(1usize)),
                ("ret", ret_x30, Some(30usize)),
                ("entry", raw, None),
            ] {
                run_both(
                    &mut g0,
                    &mut g,
                    &mut dbt,
                    |s| {
                        if let Some(r) = reg {
                            s.x[r] = raw;
                        }
                        s.pc = entry;
                    },
                    |tier, exit, st| {
                        assert_eq!(exit, want, "{regs:?} {tier} {mode} raw={raw:#x}");
                        assert_eq!(st.pc, expected, "{regs:?} {tier} {mode} pc raw={raw:#x}");
                    },
                );
            }
        }
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn stlb_fast_path_in_emit_fill() {
    const SUPER: u64 = PAGE_SIZE << 9; // 2 MiB
    const RW: u32 = prot::READ | prot::WRITE;
    const RO: u32 = prot::READ;
    const NZCV_A: u64 = 0xa000_0000; // N=1, C=1
    const NZCV_B: u64 = 0x5000_0000; // Z=1, V=1
    const SENTINEL_X3: u64 = 0x1357_2468_9ace_bdf0;
    const SENTINEL_STOLEN: u64 = 0xfeed_face_caf0_1234;

    // Allocate 3 separate 2 MiB host buffers (+ 1 extra page for demotion), each intentionally
    // offset by +4 KiB so host bases are 4 KiB-aligned (non-2 MiB-aligned) and superpage 0 and
    // superpage 1 are non-contiguous in host memory.
    let alloc_aligned = |len: usize| -> (Vec<u8>, NonNull<u8>) {
        let mut buf = vec![0u8; len + 2 * PAGE_SIZE as usize];
        let align_off = (4096 - (buf.as_ptr() as usize & 4095)) & 4095;
        let ptr = unsafe { NonNull::new_unchecked(buf.as_mut_ptr().add(align_off + 4096)) };
        (buf, ptr)
    };
    let (_rw0_buf, rw0_host) = alloc_aligned(SUPER as usize);
    let (_rw1_buf, rw1_host) = alloc_aligned(SUPER as usize);
    let (_ro_buf, ro_host) = alloc_aligned(SUPER as usize);
    let (_alt_buf, alt_host) = alloc_aligned(PAGE_SIZE as usize);

    let rw0_va = 0x2000_0000u64;
    let rw1_va = rw0_va + SUPER;
    let ro_va = 0x3000_0000u64;

    let fill_pattern = |ptr: NonNull<u8>, seed: u64| {
        let words = unsafe {
            std::slice::from_raw_parts_mut(ptr.as_ptr().cast::<u64>(), (SUPER / 8) as usize)
        };
        for (i, w) in words.iter_mut().enumerate() {
            *w = seed
                .wrapping_add(i as u64)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(1);
        }
    };
    let read_host_u64 = |ptr: NonNull<u8>, byte_off: u64| -> u64 {
        unsafe {
            ptr.as_ptr()
                .add(byte_off as usize)
                .cast::<u64>()
                .read_unaligned()
        }
    };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        fill_pattern(rw0_host, 0x1000_0000);
        fill_pattern(rw1_host, 0x2000_0000);
        fill_pattern(ro_host, 0x3000_0000);

        let mut g = Guest::new();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        unsafe {
            g.mmu.map(rw0_va, rw0_host, SUPER, RW).unwrap();
            g.mmu.map(rw1_va, rw1_host, SUPER, RW).unwrap();
            g.mmu.map(ro_va, ro_host, SUPER, RO).unwrap();
        }
        let s0: usize = match regs {
            DbtRegs::Default => 16,
            DbtRegs::Go => 21,
        };

        // Single-access blocks: preserve x3, stolen s0, and NZCV across emit_refill / emit_fill.
        let f_ldr = CODE + 0x100;
        g.code(
            f_ldr,
            &[
                0xf940_0041, // ldr x1, [x2]
                SVC,
            ],
        );
        let f_str = CODE + 0x120;
        g.code(
            f_str,
            &[
                0xf900_0041, // str x1, [x2]
                SVC,
            ],
        );
        // Sequential page scan loop (cbz prevents fast-loop match -> uses inline TLB + emit_fill).
        let f_seq = CODE + 0x140;
        g.code(
            f_seq,
            &[
                0xf940_0041,                  // ldr x1, [x2]
                0x8b01_0000,                  // add x0, x0, x1
                0x9140_0442,                  // add x2, x2, #4096
                0xb400_0024,                  // cbz x4, +4
                0xf100_0484,                  // subs x4, x4, #1
                b_cond(f_seq + 20, f_seq, 1), // b.ne f_seq
                SVC,
            ],
        );

        let do_load = |g: &mut Guest, dbt: &mut Dbt, addr: u64, nzcv: u64| -> u64 {
            let s = g.cpu.state_mut();
            s.x[1] = 0;
            s.x[2] = addr;
            s.x[3] = SENTINEL_X3;
            s.x[s0] = SENTINEL_STOLEN;
            s.nzcv = nzcv;
            s.pc = f_ldr;
            assert_eq!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 });
            let st = g.cpu.state();
            assert_eq!(st.x[3], SENTINEL_X3, "x3 preserved on load ({regs:?})");
            assert_eq!(st.x[s0], SENTINEL_STOLEN, "stolen reg preserved ({regs:?})");
            assert_eq!(st.nzcv, nzcv, "NZCV preserved on load ({regs:?})");
            st.x[1]
        };

        let do_store = |g: &mut Guest, dbt: &mut Dbt, addr: u64, val: u64, nzcv: u64| -> Exit {
            let s = g.cpu.state_mut();
            s.x[1] = val;
            s.x[2] = addr;
            s.x[3] = SENTINEL_X3;
            s.x[s0] = SENTINEL_STOLEN;
            s.nzcv = nzcv;
            s.pc = f_str;
            let exit = dbt.run(&mut g.cpu);
            let st = g.cpu.state();
            assert_eq!(st.x[3], SENTINEL_X3, "x3 preserved on store ({regs:?})");
            assert_eq!(st.x[s0], SENTINEL_STOLEN, "stolen reg preserved ({regs:?})");
            assert_eq!(st.nzcv, nzcv, "NZCV preserved on store ({regs:?})");
            exit
        };

        // 1. RW superpage: warm STLB on page 0, then hit STLB on cold non-sequential 4 KiB slots
        //    for both read refills and write refills with zero Tier 0 exits.
        let before = dbt.stats().exits_interp;
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va, NZCV_A),
            read_host_u64(rw0_host, 0)
        );
        for (i, page) in [10u64, 30, 70, 511].into_iter().enumerate() {
            let off = page * PAGE_SIZE + 0x18;
            let nzcv = if i & 1 == 0 { NZCV_A } else { NZCV_B };
            assert_eq!(
                do_load(&mut g, &mut dbt, rw0_va + off, nzcv),
                read_host_u64(rw0_host, off),
                "RW STLB read hit page {page} ({regs:?})"
            );
        }
        for (i, page) in [20u64, 40, 80, 510].into_iter().enumerate() {
            let off = page * PAGE_SIZE + 0x20;
            let val = 0xabcd_0000_0000_0000 | page;
            let nzcv = if i & 1 == 0 { NZCV_B } else { NZCV_A };
            assert_eq!(
                do_store(&mut g, &mut dbt, rw0_va + off, val, nzcv),
                Exit::Svc { imm: 0 },
                "RW STLB write hit page {page} ({regs:?})"
            );
            assert_eq!(read_host_u64(rw0_host, off), val);
        }
        // Read-miss STLB hit on an RW superpage must also populate tag_write in the 4 KiB TLB so
        // an immediate write to that same page succeeds inline without Tier 0 exits.
        let rw_page90 = 90 * PAGE_SIZE + 0x40;
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va + rw_page90, NZCV_A),
            read_host_u64(rw0_host, rw_page90)
        );
        assert_eq!(
            do_store(
                &mut g,
                &mut dbt,
                rw0_va + rw_page90,
                0x55aa_1234_5678_9abc,
                NZCV_B
            ),
            Exit::Svc { imm: 0 }
        );
        assert_eq!(read_host_u64(rw0_host, rw_page90), 0x55aa_1234_5678_9abc);
        assert_eq!(
            dbt.stats().exits_interp,
            before,
            "RW STLB hits must not exit to Tier 0 ({regs:?})"
        );

        // 2. RO superpage: warm STLB via page 0, hit STLB on non-sequential reads AND sequential
        //    8-slot batch prefill, then confirm writes to single-slot, batch-prefilled, and
        //    cold-4KiB/warm-STLB pages ALL fault cleanly without modifying memory.
        let before = dbt.stats().exits_interp;
        assert_eq!(
            do_load(&mut g, &mut dbt, ro_va, NZCV_A),
            read_host_u64(ro_host, 0)
        );
        for page in [5u64, 25, 511] {
            let off = page * PAGE_SIZE + 0x10;
            assert_eq!(
                do_load(&mut g, &mut dbt, ro_va + off, NZCV_B),
                read_host_u64(ro_host, off),
                "RO STLB read hit page {page} ({regs:?})"
            );
        }
        // Sequential read of pages 6..22 triggers STLB-hit 8-slot batch prefill on RO superpage.
        let mut exp_ro_seq = 0u64;
        for page in 6..22u64 {
            exp_ro_seq = exp_ro_seq.wrapping_add(read_host_u64(ro_host, page * PAGE_SIZE));
        }
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = ro_va + 6 * PAGE_SIZE;
            s.x[4] = 16;
        }
        assert_eq!(
            g.run_at(&mut dbt, f_seq),
            exp_ro_seq,
            "RO STLB sequential batch prefill ({regs:?})"
        );
        assert_eq!(
            dbt.stats().exits_interp,
            before,
            "RO STLB reads must not exit to Tier 0 ({regs:?})"
        );

        // Writes to (a) single-slot STLB-filled page 5, (b) batch-prefilled page 12, and (c) cold
        // 4 KiB slot page 100 with warm RO STLB entry must all fault cleanly.
        for page in [5u64, 12, 100, 511] {
            let off = page * PAGE_SIZE + 0x10;
            let orig = read_host_u64(ro_host, off);
            assert_eq!(
                do_store(&mut g, &mut dbt, ro_va + off, 0xdead_beef_dead_beef, NZCV_A),
                Exit::Fault {
                    addr: ro_va + off,
                    access: Access::Write,
                    kind: FaultKind::Page,
                },
                "RO superpage write must fault on page {page} ({regs:?})"
            );
            assert_eq!(
                read_host_u64(ro_host, off),
                orig,
                "RO superpage memory must stay unmodified ({regs:?})"
            );
        }

        // Permission upgrade RO -> RW WITHOUT tlb_flush: write refill must miss STLB write half
        // (tag_write == 0), walk radix tree, observe RW, and succeed.
        g.mmu.protect(ro_va, SUPER, RW).unwrap();
        let before = dbt.stats().exits_interp;
        let upg_off = 100 * PAGE_SIZE + 0x10;
        assert_eq!(
            do_store(
                &mut g,
                &mut dbt,
                ro_va + upg_off,
                0x1122_3344_5566_7788,
                NZCV_B
            ),
            Exit::Svc { imm: 0 },
            "RO->RW upgrade without flush must miss STLB write half and succeed ({regs:?})"
        );
        assert_eq!(read_host_u64(ro_host, upg_off), 0x1122_3344_5566_7788);
        assert_eq!(dbt.stats().exits_interp, before);
        // Downgrade back to RO + flush -> write faults again.
        g.mmu.protect(ro_va, SUPER, RO).unwrap();
        g.cpu.tlb_flush();
        assert_eq!(
            do_store(&mut g, &mut dbt, ro_va + upg_off, 0x9999, NZCV_A),
            Exit::Fault {
                addr: ro_va + upg_off,
                access: Access::Write,
                kind: FaultKind::Page,
            }
        );

        // 3. Sequential prefill near & across the 2 MiB boundary between two NON-CONTIGUOUS
        //    superpages (rw0_va -> rw1_va), plus cross-4KiB accesses exercising emit_fill(T0/x3).
        g.cpu.tlb_flush();
        // Warm STLB for rw0_va via page 0, then scan sequentially from page 500 across page 511
        // into rw1_va (pages 0..11 of rw1_va). If batch prefill ever spilled past page 511 into
        // rw1_va using rw0_host's addend, the checksum would mismatch.
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va, NZCV_A),
            read_host_u64(rw0_host, 0)
        );
        let mut exp_cross_2m = 0u64;
        for k in 0..24u64 {
            let v = if k < 12 {
                read_host_u64(rw0_host, (500 + k) * PAGE_SIZE)
            } else {
                read_host_u64(rw1_host, (k - 12) * PAGE_SIZE)
            };
            exp_cross_2m = exp_cross_2m.wrapping_add(v);
        }
        let before = dbt.stats().exits_interp;
        {
            let s = g.cpu.state_mut();
            s.x[0] = 0;
            s.x[2] = rw0_va + 500 * PAGE_SIZE;
            s.x[4] = 24;
        }
        assert_eq!(
            g.run_at(&mut dbt, f_seq),
            exp_cross_2m,
            "sequential prefill near/across non-contiguous 2 MiB boundary ({regs:?})"
        );
        assert_eq!(dbt.stats().exits_interp, before);

        // Cross-4KiB-page unaligned 8-byte load & store inside warm rw0_va (pages 200..201 and
        // 210..211 are cold in 4 KiB TLB while STLB is warm): exercises emit_fill(T0) & emit_fill(x3).
        let before = dbt.stats().exits_interp;
        let x4k_r = 200 * PAGE_SIZE + 4092;
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va + x4k_r, NZCV_A),
            read_host_u64(rw0_host, x4k_r),
            "cross-4KiB load via warm STLB ({regs:?})"
        );
        let x4k_w = 210 * PAGE_SIZE + 4092;
        assert_eq!(
            do_store(
                &mut g,
                &mut dbt,
                rw0_va + x4k_w,
                0x0123_4567_89ab_cdef,
                NZCV_B
            ),
            Exit::Svc { imm: 0 },
            "cross-4KiB store via warm STLB ({regs:?})"
        );
        assert_eq!(read_host_u64(rw0_host, x4k_w), 0x0123_4567_89ab_cdef);
        assert_eq!(
            dbt.stats().exits_interp,
            before,
            "same-superpage cross-4KiB access must stay in Tier 1 ({regs:?})"
        );

        // Cross-2MiB-boundary unaligned 8-byte load across non-contiguous rw0_va and rw1_va (both
        // warm in STLB): emit_fill fills both from STLB, probe detects addend mismatch and falls
        // back cleanly to Tier 0 to assemble the exact split 8 bytes.
        let lo_u32 = unsafe {
            rw0_host
                .as_ptr()
                .add((SUPER - 4) as usize)
                .cast::<u32>()
                .read_unaligned()
        };
        let hi_u32 = unsafe { rw1_host.as_ptr().cast::<u32>().read_unaligned() };
        let exp_split = u64::from(lo_u32) | (u64::from(hi_u32) << 32);
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va + SUPER - 4, NZCV_A),
            exp_split,
            "cross-2MiB non-contiguous load via warm STLBs ({regs:?})"
        );

        // 4. TBI top-byte addresses on STLB hits and tag changes.
        let tag_a = 0xab_u64 << 56;
        let tag_b = 0xcd_u64 << 56;
        let before = dbt.stats().exits_interp;
        // Populate STLB with tag_a on page 2, then hit STLB with tag_a on cold pages 14 & 16.
        assert_eq!(
            do_load(&mut g, &mut dbt, tag_a | (rw0_va + 2 * PAGE_SIZE), NZCV_A),
            read_host_u64(rw0_host, 2 * PAGE_SIZE)
        );
        assert_eq!(
            do_load(&mut g, &mut dbt, tag_a | (rw0_va + 14 * PAGE_SIZE), NZCV_B),
            read_host_u64(rw0_host, 14 * PAGE_SIZE)
        );
        assert_eq!(
            do_store(
                &mut g,
                &mut dbt,
                tag_a | (rw0_va + 16 * PAGE_SIZE + 8),
                0x7777_8888_9999_aaaa,
                NZCV_A
            ),
            Exit::Svc { imm: 0 }
        );
        assert_eq!(
            read_host_u64(rw0_host, 16 * PAGE_SIZE + 8),
            0x7777_8888_9999_aaaa
        );
        // Switching to tag_b must miss STLB (top byte differs), walk radix table, and succeed.
        assert_eq!(
            do_load(
                &mut g,
                &mut dbt,
                tag_b | (rw0_va + 16 * PAGE_SIZE + 8),
                NZCV_B
            ),
            0x7777_8888_9999_aaaa
        );
        assert_eq!(
            do_store(
                &mut g,
                &mut dbt,
                tag_b | (rw0_va + 18 * PAGE_SIZE + 8),
                0x3333_4444_5555_6666,
                NZCV_A
            ),
            Exit::Svc { imm: 0 }
        );
        assert_eq!(
            read_host_u64(rw0_host, 18 * PAGE_SIZE + 8),
            0x3333_4444_5555_6666
        );
        assert_eq!(dbt.stats().exits_interp, before);
        // Non-zero bits 55:48 must still fault even when STLB is warm for the low 48 bits.
        let bad_va = (1u64 << 48) | rw0_va;
        {
            let s = g.cpu.state_mut();
            s.x[2] = bad_va;
            s.pc = f_ldr;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: bad_va,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );

        // 5. Watchpoints bypass emit_fill / STLB even when STLB is already warm.
        //    Warm STLB for untagged rw0_va first, then install a write watchpoint on cold page 300.
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va, NZCV_A),
            read_host_u64(rw0_host, 0)
        );
        let wp_va = rw0_va + 300 * PAGE_SIZE + 0x10;
        g.cpu
            .state_mut()
            .set_hw_debug(&[], &[(wp_va, wp_va + 8, WATCH_STORE)]);
        assert_eq!(
            do_store(&mut g, &mut dbt, wp_va, 0x4242, NZCV_B),
            Exit::Fault {
                addr: wp_va,
                access: Access::Write,
                kind: FaultKind::Watchpoint,
            },
            "watchpoint must bypass warm STLB in emit_fill ({regs:?})"
        );
        g.cpu.state_mut().set_hw_debug(&[], &[]);

        // 6. STLB invalidation on demotion and unmap (with tlb_flush): replaced RO page and
        //    unmapped page inside former superpage must be observed immediately.
        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va, NZCV_A),
            read_host_u64(rw0_host, 0)
        );
        let alt_val = 0x0bad_c0de_f00d_cafe_u64;
        unsafe {
            alt_host.as_ptr().cast::<u64>().write(alt_val);
            g.mmu
                .map_shared(rw0_va + 35 * PAGE_SIZE, alt_host, PAGE_SIZE, RO)
                .unwrap();
        }
        g.mmu.unmap(rw0_va + 36 * PAGE_SIZE, PAGE_SIZE).unwrap();
        g.cpu.tlb_flush();

        assert_eq!(
            do_load(&mut g, &mut dbt, rw0_va + 35 * PAGE_SIZE, NZCV_A),
            alt_val,
            "demoted page observed after tlb_flush ({regs:?})"
        );
        assert_eq!(
            do_store(&mut g, &mut dbt, rw0_va + 35 * PAGE_SIZE, 0x1234, NZCV_B),
            Exit::Fault {
                addr: rw0_va + 35 * PAGE_SIZE,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "demoted RO page write must fault ({regs:?})"
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = rw0_va + 36 * PAGE_SIZE;
            s.pc = f_ldr;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: rw0_va + 36 * PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "unmapped page in former superpage must fault ({regs:?})"
        );
    }
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn host_fpcr() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, fpcr", out(reg) v, options(nomem, nostack)) };
    v
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn enter_exit_fpcr_skip_and_restore() {
    const FADD_D0_D1_D2: u32 = 0x1e62_2820; // fadd d0, d1, d2
    const FDIV_D0_D1_D2: u32 = 0x1e62_1820; // fdiv d0, d1, d2
    const FMOV_X0_D0: u32 = 0x9e66_0000; // fmov x0, d0
    const FMOV_X3_D0: u32 = 0x9e66_0003; // fmov x3, d0
    const FMOV_X4_D0: u32 = 0x9e66_0004; // fmov x4, d0
    const MSR_FPCR_X1: u32 = 0xd51b_4401; // msr fpcr, x1
    const MSR_FPCR_X5: u32 = 0xd51b_4405; // msr fpcr, x5

    const FZ: u64 = 1 << 24;
    const RP: u64 = 1 << 22;
    const RM: u64 = 2 << 22;
    const RZ: u64 = 3 << 22;

    let orig_fpcr = host_fpcr();
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g_t1 = Guest::new();
        let mut g_t0 = Guest::new();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");

        let (f_fz, f_rm, f_mid) = (CODE + 0x100, CODE + 0x140, CODE + 0x180);
        for g in [&mut g_t1, &mut g_t0] {
            g.code(f_fz, &[FADD_D0_D1_D2, FMOV_X0_D0, SVC]);
            g.code(f_rm, &[FDIV_D0_D1_D2, FMOV_X0_D0, SVC]);
            g.code(
                f_mid,
                &[
                    FADD_D0_D1_D2,
                    FMOV_X3_D0,
                    MSR_FPCR_X1,
                    FADD_D0_D1_D2,
                    FMOV_X4_D0,
                    MSR_FPCR_X5,
                    FADD_D0_D1_D2,
                    FMOV_X0_D0,
                    SVC,
                ],
            );
        }

        let mut run = |pc: u64,
                       fpcr: u64,
                       nzcv: u64,
                       label: &str,
                       init: &dyn Fn(&mut appine_engine::CpuState)| {
            for g in [&mut g_t1, &mut g_t0] {
                let s = g.cpu.state_mut();
                s.fpcr = fpcr;
                s.fpsr = 0;
                s.nzcv = nzcv;
                s.pc = pc;
                init(s);
            }
            assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
            assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
            assert_eq!(host_fpcr(), orig_fpcr, "host fpcr ({label}, {regs:?})");
            assert_eq!(g_t1.cpu.state().nzcv, nzcv, "nzcv ({label}, {regs:?})");
            assert_eq!(
                g_t1.cpu.state().fpcr,
                fpcr,
                "guest fpcr ({label}, {regs:?})"
            );
            (g_t1.cpu.state().x, g_t0.cpu.state().x)
        };

        // 1. Subnormal addition with guest_fpcr == host_fpcr and guest_fpcr != host_fpcr (FZ).
        for (fpcr, nzcv, label) in [
            (orig_fpcr, 0xa000_0000u64, "equal"),
            (orig_fpcr ^ FZ, 0x5000_0000u64, "fz_toggled"),
        ] {
            let (x1, x0) = run(f_fz, fpcr, nzcv, label, &|s| {
                s.v[1] = [1, 0]; // smallest positive subnormal f64 (5e-324)
                s.v[2] = [0, 0]; // +0.0
            });
            assert_eq!(x1[0], x0[0], "fadd result ({label}, {regs:?})");
            assert_eq!(
                x1[0],
                u64::from(fpcr & FZ == 0),
                "fz effect ({label}, {regs:?})"
            );
        }

        // 2. Rounding modes (RN, RP, RM, RZ) on +1.0/3.0 and -1.0/3.0.
        for (num, mode, expected) in [
            (1.0_f64, 0, 0x3fd5_5555_5555_5555u64),
            (1.0_f64, RP, 0x3fd5_5555_5555_5556u64),
            (1.0_f64, RM, 0x3fd5_5555_5555_5555u64),
            (1.0_f64, RZ, 0x3fd5_5555_5555_5555u64),
            (-1.0_f64, 0, 0xbfd5_5555_5555_5555u64),
            (-1.0_f64, RP, 0xbfd5_5555_5555_5555u64),
            (-1.0_f64, RM, 0xbfd5_5555_5555_5556u64),
            (-1.0_f64, RZ, 0xbfd5_5555_5555_5555u64),
        ] {
            let fpcr = (orig_fpcr & !RZ) | mode;
            let (x1, x0) = run(f_rm, fpcr, 0x6000_0000, "rmode", &|s| {
                s.v[1] = [num.to_bits(), 0];
                s.v[2] = [3.0_f64.to_bits(), 0];
            });
            assert_eq!(x1[0], expected, "mode={mode:#x}, {regs:?}");
            assert_eq!(x1[0], x0[0], "mode={mode:#x}, {regs:?}");
        }

        // 3. Mid-run MSR FPCR transitions: host_fpcr -> toggled FZ -> back to host_fpcr.
        let (x1, x0) = run(f_mid, orig_fpcr, 0x9000_0000, "mid-run", &|s| {
            s.v[1] = [1, 0];
            s.v[2] = [0, 0];
            s.x[1] = orig_fpcr ^ FZ;
            s.x[5] = orig_fpcr;
        });
        assert_eq!(
            (x1[3], x1[4], x1[0]),
            (x0[3], x0[4], x0[0]),
            "mid-run fpcr transitions ({regs:?})"
        );
        assert_ne!(x1[3], x1[4]);
        assert_eq!(x1[3], x1[0]);
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn stolen_rd_write_only_and_read_modify_write() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let stolen: [u32; 6] = match regs {
            DbtRegs::Default => [16, 17, 18, 26, 27, 28],
            DbtRegs::Go => [18, 21, 22, 23, 24, 25],
        };
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");

        // Exercise write-only Rd, read-modify-write Rd (MOVK, BFI, BFXIL), Rd == Rn aliasing,
        // 32-bit zero extension, SIMD GPR writes/reads, and MRS/MSR NZCV across every stolen reg.
        for (idx, &s) in stolen.iter().enumerate() {
            let s1 = stolen[(idx + 1) % stolen.len()];
            let s2 = stolen[(idx + 2) % stolen.len()];
            let mov_from_s = |d: u32| 0xaa00_03e0 | (s << 16) | d;
            let pc = CODE + 0x100 + (idx as u64) * 0x100;
            let prog = [
                // 1. Write-only Rd (ADD X_s, X0, #1)
                0x9100_0400 | s,
                // 2. Aliased Rd == Rn (ADD X_s, X_s, #1)
                0x9100_0400 | (s << 5) | s,
                // 3. Read-modify-write MOVK X_s, #0xabcd, LSL #16
                0xf2a0_0000 | (0xabcd << 5) | s,
                // 4. Read-modify-write BFI X_s, X1, #8, #16 (immr=56, imms=15)
                0xb378_3c00 | (1 << 5) | s,
                // 5. Read-modify-write BFXIL X_s, X2, #4, #12 (immr=4, imms=15)
                0xb344_3c00 | (2 << 5) | s,
                // 6. Save intermediate result in X3, then test 32-bit write-only + 32-bit RMW
                mov_from_s(3),
                0x1100_0400 | s, // add wS, w0, #1 (clears upper 32 bits)
                0x72a0_0000 | (0x1234 << 5) | s, // movk wS, #0x1234, lsl #16
                0x3318_2c00 | (1 << 5) | s, // bfi wS, w1, #8, #12 (immr=24, imms=11)
                mov_from_s(4),
                // 7. Write-only MOVZ / UBFX
                0xd2a0_0000 | (0x5678 << 5) | s, // movz xS, #0x5678, lsl #16
                mov_from_s(5),
                0xd348_5c00 | (1 << 5) | s, // ubfx xS, x1, #8, #16
                mov_from_s(6),
                // 8. SIMD GPR write (UMOV X_s, V0.D[0]; UMOV W_s, V0.S[1]; SMOV X_s, V0.H[1]; FMOV X_s, D0)
                //    and SIMD GPR read (INS V1.D[0], X_s)
                0x4e08_3c00 | s, // umov xS, v0.d[0]
                mov_from_s(7),
                0x0e0c_3c00 | s, // umov wS, v0.s[1]
                mov_from_s(8),
                0x4e06_2c00 | s, // smov xS, v0.h[1]
                mov_from_s(9),
                0x9e66_0000 | s,        // fmov xS, d0
                0x4e08_1c01 | (s << 5), // ins v1.d[0], xS
                // 9. MRS X_s, NZCV (write-only Rd) and MSR NZCV, X_s1 (read-only Rt)
                0xd53b_4200 | s, // mrs xS, nzcv
                mov_from_s(10),
                0xd51b_4200 | s1, // msr nzcv, xS1
                // 10. 3-stolen-register MADD (write-only Rd + 2 stolen sources) interleaved with
                //     grouped loads on X11 to verify t2_group = -1 invalidation.
                0xf940_016c,                              // ldr x12, [x11, #0]
                0x9b00_0000 | (s2 << 16) | (s1 << 5) | s, // madd xS, xS1, xS2, x0
                0xf940_056d,                              // ldr x13, [x11, #8]
                // 11. 3-stolen-register MADD where Rd == Ra (Rd is also read via Ra!)
                0x9b00_0000 | (s2 << 16) | (s << 10) | (s1 << 5) | s, // madd xS, xS1, xS2, xS
                SVC,
            ];
            g_t1.code(pc, &prog);
            g_t0.code(pc, &prog);

            for g in [&mut g_t1, &mut g_t0] {
                let st = g.cpu.state_mut();
                st.x = [0; 31];
                st.x[0] = 0x1122_3344_5566_7788;
                st.x[1] = 0xdead_beef_cafe_babe;
                st.x[2] = 0x0123_4567_89ab_cdef;
                st.x[11] = DATA;
                st.x[s as usize] = 0xffff_ffff_ffff_ffff;
                st.x[s1 as usize] = 0x6000_0000; // valid NZCV + non-zero multiplier
                st.x[s2 as usize] = 0x0000_0000_0000_0013;
                st.v[0] = [0xfedc_ba98_8001_2345, 0x1122_3344_5566_7788];
                st.v[1] = [0, 0];
                st.nzcv = 0xa000_0000;
                st.pc = pc;
            }
            let before_interp = dbt.stats().exits_interp;
            assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
            assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
            assert_eq!(
                dbt.stats().exits_interp,
                before_interp,
                "unexpected Tier 0 fallback for stolen x{s} ({regs:?})"
            );
            assert_eq!(
                g_t1.cpu.state().x,
                g_t0.cpu.state().x,
                "GPR mismatch for stolen x{s} ({regs:?})"
            );
            assert_eq!(
                g_t1.cpu.state().v[1],
                g_t0.cpu.state().v[1],
                "SIMD V1 mismatch for stolen x{s} ({regs:?})"
            );
            assert_eq!(
                g_t1.cpu.state().nzcv,
                g_t0.cpu.state().nzcv,
                "NZCV mismatch for stolen x{s} ({regs:?})"
            );
        }
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn lazy_fp_state_across_blocks_exits_and_fpsr_fpcr() {
    fn set_host_fpsr(v: u64) {
        unsafe { core::arch::asm!("msr fpsr, {}", in(reg) v, options(nomem, nostack)) };
    }

    fn run_case(
        g_t1: &mut Guest,
        g_t0: &mut Guest,
        dbt: &mut Dbt,
        orig_fpcr: u64,
        pc: u64,
        init: impl Fn(&mut appine_engine::CpuState),
    ) {
        for g in [&mut *g_t1, &mut *g_t0] {
            let s = g.cpu.state_mut();
            init(s);
            s.pc = pc;
        }
        assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
        assert_eq!(host_fpcr(), orig_fpcr);
    }

    const FADD_D0_D1_D2: u32 = 0x1e62_2820; // fadd d0, d1, d2
    const FDIV_D3_D1_D2: u32 = 0x1e62_1823; // fdiv d3, d1, d2 (raises IXC on 1.0/3.0)
    const FMOV_X0_D0: u32 = 0x9e66_0000; // fmov x0, d0
    const MRS_FPSR_X2: u32 = 0xd53b_4422; // mrs x2, fpsr
    const MSR_FPSR_X3: u32 = 0xd51b_4423; // msr fpsr, x3
    const MSR_FPCR_X4: u32 = 0xd51b_4404; // msr fpcr, x4
    const LDR_Q4_X5: u32 = 0x3dc0_00a4; // ldr q4, [x5]
    const STR_Q0_X5: u32 = 0x3d80_00a0; // str q0, [x5]
    const FZ: u64 = 1 << 24;
    const IXC: u64 = 1 << 4;

    let orig_fpcr = host_fpcr();
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");

        // 1. Integer-only block -> SVC must preserve untouched guest V0..V31, FPCR, FPSR, NZCV
        //    even when host FPSR differs from guest FPSR.
        let f_int_only = CODE + 0x100;
        // 2. Integer -> forward B -> FP block -> forward B -> integer -> SVC
        let f_int_to_fp = CODE + 0x140;
        let f_fp_mid = CODE + 0x180;
        let f_int_tail = CODE + 0x1c0;
        // 3. Integer -> FP -> R_INTERP (MSR FPCR change + MSR FPSR) -> FP -> SVC
        let f_interp_mix = CODE + 0x200;
        // 4. Integer -> MRS FPSR (must lazily load guest FPSR) -> SVC
        let f_mrs_fpsr = CODE + 0x240;
        // 6. SIMD load/store block (no SIMD DP, only LDR/STR Q) -> SVC
        let f_simd_ldst = CODE + 0x300;

        for g in [&mut g_t1, &mut g_t0] {
            g.code(f_int_only, &[ADD_X1_1, SVC]);
            g.code(f_int_to_fp, &[ADD_X1_1, b(f_int_to_fp + 4, f_fp_mid)]);
            g.code(
                f_fp_mid,
                &[
                    FADD_D0_D1_D2,
                    FDIV_D3_D1_D2,
                    FMOV_X0_D0,
                    b(f_fp_mid + 12, f_int_tail),
                ],
            );
            g.code(f_int_tail, &[ADD_X1_1, SVC]);
            g.code(
                f_interp_mix,
                &[
                    FADD_D0_D1_D2,
                    MSR_FPCR_X4, // changes FPCR -> R_INTERP
                    FADD_D0_D1_D2,
                    MSR_FPSR_X3, // writes FPSR -> inline
                    MRS_FPSR_X2,
                    FMOV_X0_D0,
                    SVC,
                ],
            );
            g.code(f_mrs_fpsr, &[ADD_X1_1, MRS_FPSR_X2, SVC]);
            g.code(f_simd_ldst, &[LDR_Q4_X5, STR_Q0_X5, SVC]);
        }

        // Case 1: integer-only run preserves all V0-V31, FPCR, FPSR even with different host FPSR.
        set_host_fpsr(IXC);
        run_case(&mut g_t1, &mut g_t0, &mut dbt, orig_fpcr, f_int_only, |s| {
            s.x[1] = 10;
            s.fpcr = orig_fpcr ^ FZ;
            s.fpsr = 0x1; // IOC only (different from host IXC)
            s.nzcv = 0xa000_0000;
            for i in 0..32 {
                s.v[i] = [0x1111_0000 + i as u64, 0x2222_0000 + i as u64];
            }
        });
        assert_eq!(g_t1.cpu.state().x[1], g_t0.cpu.state().x[1]);
        assert_eq!(g_t1.cpu.state().v, g_t0.cpu.state().v);
        assert_eq!(g_t1.cpu.state().fpsr, 0x1);
        assert_eq!(g_t1.cpu.state().fpcr, orig_fpcr ^ FZ);
        assert_eq!(g_t1.cpu.state().nzcv, 0xa000_0000);

        // Case 2: integer -> forward B -> FP -> forward B -> integer -> SVC (cold + warm linked).
        for round in 0..2 {
            set_host_fpsr(if round == 0 { 0 } else { 0x0800_0001 });
            run_case(
                &mut g_t1,
                &mut g_t0,
                &mut dbt,
                orig_fpcr,
                f_int_to_fp,
                |s| {
                    s.x[1] = 100;
                    s.fpcr = orig_fpcr;
                    s.fpsr = 0;
                    s.nzcv = 0x5000_0000;
                    s.v[0] = [0, 0];
                    s.v[1] = [1.0_f64.to_bits(), 0];
                    s.v[2] = [3.0_f64.to_bits(), 0];
                    s.v[3] = [0, 0];
                    s.v[15] = [0xdead_beef_cafe_0001, 0x0123_4567_89ab_cdef];
                },
            );
            assert_eq!(g_t1.cpu.state().x[0], g_t0.cpu.state().x[0]);
            assert_eq!(g_t1.cpu.state().x[1], 102);
            assert_eq!(g_t1.cpu.state().v[0], g_t0.cpu.state().v[0]);
            assert_eq!(g_t1.cpu.state().v[3], g_t0.cpu.state().v[3]);
            assert_eq!(g_t1.cpu.state().v[15], g_t0.cpu.state().v[15]);
            assert_eq!(g_t1.cpu.state().fpsr, g_t0.cpu.state().fpsr);
            assert_ne!(g_t1.cpu.state().fpsr & IXC, 0, "fdiv 1/3 must raise IXC");
            assert_eq!(g_t1.cpu.state().nzcv, 0x5000_0000);
        }

        // Case 3: FP -> R_INTERP (MSR FPCR change) -> FP -> MSR/MRS FPSR -> SVC.
        run_case(
            &mut g_t1,
            &mut g_t0,
            &mut dbt,
            orig_fpcr,
            f_interp_mix,
            |s| {
                s.fpcr = orig_fpcr;
                s.fpsr = 0;
                s.nzcv = 0x9000_0000;
                s.v[1] = [1, 0]; // subnormal
                s.v[2] = [0, 0];
                s.x[4] = orig_fpcr ^ FZ;
                s.x[3] = 0x0800_0005; // QC | OFC | IOC
            },
        );
        assert_eq!(g_t1.cpu.state().x[0], g_t0.cpu.state().x[0]);
        assert_eq!(g_t1.cpu.state().x[2], g_t0.cpu.state().x[2]);
        assert_eq!(g_t1.cpu.state().fpcr, orig_fpcr ^ FZ);
        assert_eq!(g_t1.cpu.state().fpsr, 0x0800_0005);
        assert_eq!(g_t1.cpu.state().nzcv, 0x9000_0000);

        // Case 4: integer block containing MRS FPSR must read guest FPSR, not stale host FPSR.
        set_host_fpsr(0);
        run_case(&mut g_t1, &mut g_t0, &mut dbt, orig_fpcr, f_mrs_fpsr, |s| {
            s.fpsr = 0x17;
            s.fpcr = orig_fpcr;
        });
        assert_eq!(g_t1.cpu.state().x[2], 0x17);
        assert_eq!(g_t1.cpu.state().fpsr, 0x17);

        // Case 5: R_KICK mid-FP-loop must flush live guest V registers cleanly and resume accurately.
        {
            let f_live_kick = CODE + 0x340;
            // Loop adding d2 (1.0) into d0 and incrementing x0 forever until kicked.
            let fadd_d0_d0_d2 = 0x1e62_2800u32; // fadd d0, d0, d2
            let add_x0_1 = 0x9100_0400u32; // add x0, x0, #1
            g_t1.code(
                f_live_kick,
                &[fadd_d0_d0_d2, add_x0_1, b(f_live_kick + 8, f_live_kick)],
            );
            let s = g_t1.cpu.state_mut();
            s.x[0] = 0;
            s.fpcr = orig_fpcr;
            s.fpsr = 0;
            s.v[0] = [0.0_f64.to_bits(), 0];
            s.v[2] = [1.0_f64.to_bits(), 0];
            s.pc = f_live_kick;
            let kicker = g_t1.cpu.kicker();
            let t = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(5));
                unsafe { kicker.kick() };
            });
            assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Kick);
            t.join().unwrap();
            assert_eq!(host_fpcr(), orig_fpcr);
            let iters = g_t1.cpu.state().x[0];
            let d0 = f64::from_bits(g_t1.cpu.state().v[0][0]);
            assert!(iters > 0, "loop should have executed before R_KICK");
            assert_eq!(
                d0, iters as f64,
                "R_KICK must flush live V0 ({regs:?}): d0={d0}, iters={iters}"
            );
        }

        // Case 6: SIMD load/store-only block lazily loads and flushes V registers.
        run_case(
            &mut g_t1,
            &mut g_t0,
            &mut dbt,
            orig_fpcr,
            f_simd_ldst,
            |s| {
                s.x[5] = DATA;
                s.v[0] = [0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00];
                s.v[4] = [0, 0];
            },
        );
        assert_eq!(g_t1.cpu.state().v[4], g_t0.cpu.state().v[4]);
        assert_eq!(g_t1.data(0, 0), 0x1122_3344_5566_7788);
        assert_eq!(g_t1.data(0, 8), 0x99aa_bbcc_ddee_ff00);
    }
    set_host_fpsr(0);
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn dispatcher_jump_cache_reuse_retirement_and_flush() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g = Guest::new();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");

        // The first SVC leaves the PC at p1 for the next dispatcher jump-cache probe.
        let p0 = CODE + 0x100;
        let p1 = p0 + 8;
        g.code(p0, &[movz_x0(10), SVC, movz_x0(20), SVC]);

        // Warm both jump-cache entries.
        for _ in 0..4 {
            assert_eq!(g.run_at(&mut dbt, p0), 10);
            assert_eq!(g.cpu.state().pc, p1);
            assert!(matches!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 }));
            assert_eq!(g.cpu.state().x[0], 20);
        }
        let blocks_warm = dbt.stats().blocks;

        // Retire p1 through content-based invalidation. The cached entry must hit the forwarding stub,
        // retranslate p1, refresh the jump cache, and run the updated instruction on subsequent entries.
        g.code(p1, &[movz_x0(30), SVC]);
        dbt.invalidate(&g.cpu, p1, 4);
        for _ in 0..4 {
            assert_eq!(g.run_at(&mut dbt, p0), 10);
            assert_eq!(g.cpu.state().pc, p1);
            assert!(matches!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 }));
            assert_eq!(g.cpu.state().x[0], 30);
        }
        assert_eq!(dbt.stats().blocks, blocks_warm + 1);

        // A full flush rotates the jump-cache cookie. Both updated PCs must run.
        g.code(p0, &[movz_x0(40), SVC, movz_x0(50), SVC]);
        dbt.flush();
        for _ in 0..3 {
            assert_eq!(g.run_at(&mut dbt, p0), 40);
            assert_eq!(g.cpu.state().pc, p1);
            assert!(matches!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 }));
            assert_eq!(g.cpu.state().x[0], 50);
        }
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn eager_inline_linking_and_multithreaded_cond_pretranslate() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        // 1. Eagerly link inline B, BL, BL landing pad (R_CHAIN_FWD), and page fallthrough when
        //    targets are already installed -> zero R_CHAIN exits.
        let mut g = Guest::new();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        let callee = CODE + 0x200;
        let cont = CODE + 0x104;
        let caller = CODE + 0x100;
        let page_end = CODE + PAGE_SIZE - 4;
        let next_page = CODE + PAGE_SIZE;

        g.code(callee, &[ADD_X1_1, RET]);
        g.code(caller, &[bl(caller, callee), ADD_X1_1, SVC]);
        g.code(page_end, &[ADD_X1_1]);
        g.code(next_page, &[ADD_X1_1, SVC]);

        // Pre-install callee, continuation (pc + 4), and next_page.
        g.cpu.state_mut().x[1] = 0;
        assert_eq!(g.run_at(&mut dbt, cont), 0);
        assert_eq!(g.cpu.state().x[1], 1);
        assert_eq!(g.run_at(&mut dbt, next_page), 0);
        assert_eq!(g.cpu.state().x[1], 2);
        // Install callee by calling it from an unrelated caller first.
        let probe_call = CODE + 0x300;
        g.code(probe_call, &[bl(probe_call, callee), SVC]);
        assert_eq!(g.run_at(&mut dbt, probe_call), 0);

        // Now translating caller and page_end must link BL, landing pad, and fallthrough eagerly.
        let chains_before = dbt.stats().exits_chain;
        g.cpu.state_mut().x[1] = 10;
        assert_eq!(g.run_at(&mut dbt, caller), 0);
        assert_eq!(g.cpu.state().x[1], 12);
        assert_eq!(g.run_at(&mut dbt, page_end), 0);
        assert_eq!(g.cpu.state().x[1], 14);
        assert_eq!(
            dbt.stats().exits_chain,
            chains_before,
            "eager inline linking should avoid R_CHAIN exits ({regs:?})"
        );

        // 2. Multithreaded pre-publication conditional-branch relinking (nthreads > 1).
        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt1 = Dbt::attach(&space, 0).unwrap();
        let _dbt2 = Dbt::attach(&space, 0).unwrap(); // nthreads == 2 -> can_relink_branch == false
        let src = CODE + 0x400;
        let dst = CODE + 0x440;
        g.code(src, &[cbz_x0(src, dst), movz_x0(11), SVC]);
        g.code(dst, &[movz_x0(22), SVC]);

        let chains0 = dbt1.stats().exits_chain;
        g.cpu.state_mut().x[0] = 0;
        assert_eq!(g.run_at(&mut dbt1, src), 22);
        assert_eq!(
            dbt1.stats().exits_chain,
            chains0,
            "multithreaded pre-translate should link same-page cond branch pre-publication ({regs:?})"
        );
        g.cpu.state_mut().x[0] = 1;
        assert_eq!(g.run_at(&mut dbt1, src), 11);
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn ret_miss_out_of_line_jump_cache_and_tbi0() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        // Map three code pages at distinct jump-cache indices to exercise d->ret_miss hits,
        // misses, warm reuse with zero exits_lookup, and TBI0-tagged X30 fallback.
        let mut pages: Box<[Page]> = (0..4).map(|_| Page([0; 4096])).collect();
        let mut mmu = Mmu::new();
        let base = NonNull::new(pages.as_mut_ptr().cast::<u8>()).unwrap();
        let code_a = 0x40_0000u64;
        let code_b = code_a + PAGE_SIZE;
        let code_c = code_a + 2 * PAGE_SIZE;
        let stack = 0x80_0000u64;
        unsafe {
            mmu.map(code_a, base, 3 * PAGE_SIZE, prot::READ | prot::EXEC)
                .unwrap();
            mmu.map(
                stack - PAGE_SIZE,
                base.add(3 * 4096),
                PAGE_SIZE,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }
        let write_code = |pages: &mut [Page], page_idx: usize, off: usize, insns: &[u32]| {
            for (i, &w) in insns.iter().enumerate() {
                let at = off + i * 4;
                pages[page_idx].0[at..at + 4].copy_from_slice(&w.to_le_bytes());
            }
        };
        let br_x2 = 0xd61f_0040u32; // br x2
        let mov_x30_x2 = 0xaa02_03feu32; // mov x30, x2
        let mov_x30_x3 = 0xaa03_03feu32; // mov x30, x3
        let mov_x30_x4 = 0xaa04_03feu32; // mov x30, x4
        let subs_x0_1 = 0xf100_0400u32; // subs x0, x0, #1
        // code_a (+0): add x1, x1, #1; mov x30, x3; ret (jumps to code_b via d->ret_miss)
        write_code(&mut pages, 0, 0, &[ADD_X1_1, mov_x30_x3, RET]);
        // code_b (+0): add x1, x1, #2; subs x0, x0, #1; cbz x0, +8; mov x30, x2; ret; svc
        write_code(
            &mut pages,
            1,
            0,
            &[
                0x9100_0821, // add x1, x1, #2
                subs_x0_1,
                cbz_x0(code_b + 8, code_b + 20),
                mov_x30_x2,
                RET,
                SVC,
            ],
        );
        // code_c (+0): br x2 (and +0x10: mov x30, x4; ret for TBI0 tagged ret_miss check)
        write_code(&mut pages, 2, 0, &[br_x2]);
        write_code(&mut pages, 2, 0x10, &[mov_x30_x4, RET]);
        write_code(&mut pages, 2, 0x40, &[movz_x0(77), SVC]);

        let mut cpu = unsafe { Cpu::new(&mmu) };
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        {
            let s = cpu.state_mut();
            s.sp = stack;
            s.x[0] = 50;
            s.x[1] = 0;
            s.x[2] = code_a;
            s.x[3] = code_b;
            s.pc = code_c;
        }
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[1], 150);
        let lookups_after_warm = dbt.stats().exits_lookup;

        // Second run: both targets stay resident in the jump cache via d->ret_miss with zero exits_lookup.
        {
            let s = cpu.state_mut();
            s.x[0] = 50;
            s.x[1] = 0;
            s.pc = code_c;
        }
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[1], 150);
        assert_eq!(
            dbt.stats().exits_lookup,
            lookups_after_warm,
            "warm d->ret_miss targets should hit the jump cache without exits_lookup ({regs:?})"
        );

        // Tagged X30 (TBI0) on RET X30 -> d->ret_miss -> d->lookup untags and succeeds.
        {
            let s = cpu.state_mut();
            s.x[4] = (0xab_u64 << 56) | (code_c + 0x40);
            s.pc = code_c + 0x10;
        }
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[0], 77);
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn grouping_continues_past_out_of_span_tpidr_and_ldar_stlr_and_wide_span() {
    const MRS_X10_TPIDR: u32 = 0xd53b_d04a; // mrs x10, tpidr_el0
    const LDAR_X11_X3: u32 = 0xc8df_fc6b; // ldar x11, [x3]
    const STLR_X11_X3: u32 = 0xc89f_fc6b; // stlr x11, [x3]
    const LDR_X0_X2_0: u32 = 0xf940_0040; // ldr x0, [x2, #0]
    const LDR_X1_X2_1536: u32 = 0xf943_0041; // ldr x1, [x2, #1536] (192 * 8 = 1536 <= 2048)
    const LDR_X4_X2_3072: u32 = 0xf946_0044; // ldr x4, [x2, #3072] (384 * 8 = 3072 > 2048 -> out of span)
    const LDR_X5_X2_16: u32 = 0xf940_0845; // ldr x5, [x2, #16] (back in span!)
    const LDR_X6_X2_24: u32 = 0xf940_0c46; // ldr x6, [x2, #24]
    const LDR_X7_X2_32: u32 = 0xf940_1047; // ldr x7, [x2, #32]

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        let prog = [
            LDR_X0_X2_0,    // leader (offset 0)
            MRS_X10_TPIDR,  // allowed without breaking group or clobbering T2
            LDR_X5_X2_16,   // grouped #1 (offset 16)
            LDAR_X11_X3,    // allowed atomic (clobbers T2 -> reload)
            LDR_X6_X2_24,   // grouped #2 (offset 24)
            STLR_X11_X3,    // allowed release store (clobbers T2 -> reload)
            LDR_X4_X2_3072, // out-of-span (> GROUP_SPAN=2048): skipped with clobbered=true!
            LDR_X1_X2_1536, // grouped #3 (offset 1536 <= GROUP_SPAN=2048!)
            LDR_X7_X2_32,   // grouped #4 (offset 32)
            SVC,
        ];
        g_t1.code(CODE, &prog);
        g_t0.code(CODE, &prog);
        for g in [&mut g_t1, &mut g_t0] {
            let s = g.cpu.state_mut();
            s.x[2] = DATA;
            s.x[3] = DATA + 0x200;
            s.tpidr_el0 = 0xfeed_face_cafe_beef;
            s.pc = CODE;
        }
        assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
        assert_eq!(g_t1.cpu.state().x, g_t0.cpu.state().x, "{regs:?}");
        assert_eq!(
            dbt.stats().insns_grouped,
            4,
            "all 4 in-span members after MRS TPIDR, LDAR, STLR, and out-of-span skip must group ({regs:?})"
        );
        assert_eq!(dbt.stats().ungrouped, 0);
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn inlined_sysregs_dit_fpsr_and_128bit_exclusives_match_tier0() {
    use appine_engine::hwcap;

    const MRS_CTR: u32 = 0xd53b_0020; // mrs x0, ctr_el0
    const MRS_TPIDRRO: u32 = 0xd53b_d061; // mrs x1, tpidrro_el0
    const MRS_MIDR: u32 = 0xd538_0002; // mrs x2, midr_el1
    const MRS_MPIDR: u32 = 0xd538_00a3; // mrs x3, mpidr_el1
    const MRS_REVIDR: u32 = 0xd538_00c4; // mrs x4, revidr_el1
    const MRS_PFR0: u32 = 0xd538_0405; // mrs x5, id_aa64pfr0_el1
    const MRS_ISAR0: u32 = 0xd538_0606; // mrs x6, id_aa64isar0_el1
    const MRS_ISAR1: u32 = 0xd538_0627; // mrs x7, id_aa64isar1_el1
    const MSR_FPSR_X8: u32 = 0xd51b_4428; // msr fpsr, x8
    const MRS_FPSR_X9: u32 = 0xd53b_4429; // mrs x9, fpsr
    const MSR_FPSR_XZR: u32 = 0xd51b_443f; // msr fpsr, xzr
    const MRS_FPSR_X10: u32 = 0xd53b_442a; // mrs x10, fpsr
    // 128-bit and 64-bit pair exclusives
    const LDAXP_X12_X13_X11: u32 = 0xc87f_b56c; // ldaxp x12, x13, [x11]
    const STLXP_W14_X15_X19_X11: u32 = 0xc82e_cd6f; // stlxp w14, x15, x19, [x11]
    const LDXP_W20_W19_X11: u32 = 0x887f_4d74; // ldxp w20, w19, [x11]
    const STXP_W14_W15_W20_X11: u32 = 0x882e_516f; // stxp w14, w15, w20, [x11]

    fn run_inline(
        [g_t1, g_t0]: [&mut Guest; 2],
        dbt: &mut Dbt,
        regs: DbtRegs,
        pc: u64,
        prog: &[u32],
        label: &str,
        init: impl Fn(&mut appine_engine::CpuState),
    ) {
        for g in [&mut *g_t1, &mut *g_t0] {
            g.code(pc, prog);
            let s = g.cpu.state_mut();
            init(s);
            s.pc = pc;
        }
        let interp_before = dbt.stats().exits_interp;
        assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            dbt.stats().exits_interp,
            interp_before,
            "{label} should stay inline ({regs:?})"
        );
        assert_eq!(g_t1.cpu.state().x, g_t0.cpu.state().x);
    }

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        let stolen = match regs {
            DbtRegs::Default => 16u32,
            DbtRegs::Go => 21u32,
        };

        // 1. System registers + MSR FPSR (including stolen register)
        let f_sys = CODE + 0x100;
        let msr_fpsr_stolen = 0xd51b_4420 | stolen;
        let mrs_ctr_stolen = 0xd53b_0020 | stolen;
        let prog_sys = [
            MRS_CTR,
            MRS_TPIDRRO,
            MRS_MIDR,
            MRS_MPIDR,
            MRS_REVIDR,
            MRS_PFR0,
            MRS_ISAR0,
            MRS_ISAR1,
            MSR_FPSR_X8,
            MRS_FPSR_X9,
            MSR_FPSR_XZR,
            MRS_FPSR_X10,
            msr_fpsr_stolen,
            mrs_ctr_stolen,
            SVC,
        ];
        run_inline(
            [&mut g_t1, &mut g_t0],
            &mut dbt,
            regs,
            f_sys,
            &prog_sys,
            "inlined sysregs and MSR FPSR",
            |s| {
                s.x[8] = u64::MAX; // must mask to FPSR_MASK (0x0800_009f)
                s.x[stolen as usize] = 0x0800_0015;
                s.nzcv = 0x6000_0000;
            },
        );
        assert_eq!(g_t1.cpu.state().fpsr, g_t0.cpu.state().fpsr);
        assert_eq!(g_t1.cpu.state().nzcv, 0x6000_0000);

        // 2. MSR/MRS DIT (immediate and register) when advertised
        if appine_engine::guest_hwcap() & hwcap::DIT != 0 {
            let f_dit = CODE + 0x200;
            let msr_dit_1 = 0xd503_415fu32;
            let msr_dit_0 = 0xd503_405fu32;
            let mrs_dit_x0 = 0xd53b_42a0u32;
            let mrs_dit_x1 = 0xd53b_42a1u32;
            let msr_dit_x2 = 0xd51b_42a2u32;
            let msr_dit_stolen = 0xd51b_42a0u32 | stolen;
            let mrs_dit_x3 = 0xd53b_42a3u32;
            let prog_dit = [
                msr_dit_1,
                mrs_dit_x0,
                msr_dit_0,
                mrs_dit_x1,
                msr_dit_x2,
                mrs_dit_x3,
                msr_dit_stolen,
                SVC,
            ];
            run_inline(
                [&mut g_t1, &mut g_t0],
                &mut dbt,
                regs,
                f_dit,
                &prog_dit,
                "DIT",
                |s| {
                    s.dit = 0;
                    s.x[2] = 1 << 24;
                    s.x[stolen as usize] = 1 << 24;
                    s.nzcv = 0xa000_0000;
                },
            );
            assert_eq!(g_t1.cpu.state().dit, 1);
            assert_eq!(g_t1.cpu.state().nzcv, 0xa000_0000);
            // Reset DIT back to 0 so host DIT stays clean.
            let f_dit_off = CODE + 0x240;
            g_t1.code(f_dit_off, &[msr_dit_0, SVC]);
            g_t1.cpu.state_mut().pc = f_dit_off;
            assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
            assert_eq!(g_t1.cpu.state().dit, 0);
        }

        // 3. 128-bit and 64-bit pair exclusives (LDAXP/STLXP, LDXP/STXP): success, mismatch,
        //    stolen registers, and alignment fault.
        let f_excl = CODE + 0x300;
        let s1 = stolen;
        let s2 = match regs {
            DbtRegs::Default => 17u32,
            DbtRegs::Go => 22u32,
        };
        let ldaxp_s = 0xc87f_8160 | (s2 << 10) | s1; // ldaxp xS1, xS2, [x11]
        let stlxp_s = 0xc820_8160 | (s1 << 16) | (s2 << 10) | s1; // stlxp wS1, xS1, xS2, [x11]
        let prog_excl = [
            // 16-byte success (non-stolen)
            LDAXP_X12_X13_X11,
            STLXP_W14_X15_X19_X11,
            // 16-byte failure (monitor cleared by previous stlxp)
            0xc820_cd6f, // stlxp w0, x15, x19, [x11] -> status in w0 must be 1
            // 16-byte with stolen rt, rt2, rs
            ldaxp_s,
            stlxp_s,
            // 8-byte pair (size=2) success
            LDXP_W20_W19_X11,
            STXP_W14_W15_W20_X11,
            SVC,
        ];
        run_inline(
            [&mut g_t1, &mut g_t0],
            &mut dbt,
            regs,
            f_excl,
            &prog_excl,
            "pair exclusives",
            |s| {
                s.x = [0; 31];
                s.x[11] = DATA; // 16-byte aligned
                s.x[15] = 0xaaaa_bbbb_cccc_dddd;
                s.x[19] = 0x1111_2222_3333_4444;
                s.nzcv = 0x5000_0000;
            },
        );
        assert_eq!(g_t1.cpu.state().nzcv, 0x5000_0000);
        assert_eq!(g_t1.data(0, 0), g_t0.data(0, 0));
        assert_eq!(g_t1.data(0, 8), g_t0.data(0, 8));
        assert_eq!(
            g_t1.cpu.state().x[0],
            1,
            "unreserved stlxp must fail with 1"
        );
        assert_eq!(
            g_t1.cpu.state().x[14],
            0,
            "reserved stxp must succeed with 0"
        );
        assert_eq!(
            g_t1.cpu.state().x[s1 as usize],
            0,
            "stolen stlxp must succeed with 0"
        );

        // Misaligned 16-byte LDAXP must fault identically to Tier 0.
        let f_align = CODE + 0x380;
        g_t1.code(f_align, &[LDAXP_X12_X13_X11, SVC]);
        g_t1.cpu.state_mut().x[11] = DATA + 8;
        g_t1.cpu.state_mut().pc = f_align;
        assert_eq!(
            dbt.run(&mut g_t1.cpu),
            Exit::Fault {
                addr: DATA + 8,
                access: Access::Read,
                kind: FaultKind::Alignment,
            }
        );

        // 4. Base-defined fast-path parity: reserved encodings in fast-pathed groups must stay UNDEF.
        let undef_cases = [
            0x3280_0000u32, // MOVZ/N/K opc=1 (reserved)
            0x52c0_0000u32, // MOVZ 32-bit hw=2 (reserved)
            0x0b60_0000u32, // ADD shifted reg shift=3 (reserved)
            0x0b20_1400u32, // ADD extended imm3=5 (reserved)
            0x0a00_8000u32, // AND 32-bit imm6=32 (reserved)
            0xb9c0_0000u32, // LDR size=2 opc=3 (reserved)
            0xf880_0c00u32, // PRFM pre-index (reserved)
            0x6800_0000u32, // STNP/LDPSW opc=1 store (reserved)
            0x6840_0000u32, // LDPSW no-alloc idx=0 (reserved)
            0xe840_0000u32, // LDP pair_opc=3 (reserved)
        ];
        for (i, &bad) in undef_cases.iter().enumerate() {
            let pc = CODE + 0x500 + (i as u64) * 8;
            g_t1.code(pc, &[bad, SVC]);
            g_t1.cpu.state_mut().pc = pc;
            assert_eq!(
                dbt.run(&mut g_t1.cpu),
                Exit::Undefined { insn: bad },
                "reserved encoding {bad:#x} must remain UNDEF ({regs:?})"
            );
        }
    }
}

#[test]
fn memops_superpage_stlb_in_cache_and_fallbacks() {
    const SUPER: u64 = PAGE_SIZE << 9; // 2 MiB
    const RW: u32 = prot::READ | prot::WRITE;

    struct SuperBuf {
        _backing: Vec<u8>,
        alt_host: NonNull<u8>,
        super_host: NonNull<u8>,
    }

    impl SuperBuf {
        fn new(super_bytes: usize) -> Self {
            // Offset `super_host` by +4 KiB so it is 4 KiB-aligned but not necessarily
            // 2 MiB-aligned, matching `superpage_refill_prefill_fast_loops_demotion_and_memops`.
            let mut backing = vec![0u8; super_bytes + 2 * PAGE_SIZE as usize + 4096];
            let align_off = (4096 - (backing.as_ptr() as usize & 4095)) & 4095;
            let base_ptr = unsafe { backing.as_mut_ptr().add(align_off) };
            let alt_host = unsafe { NonNull::new_unchecked(base_ptr) };
            let super_host = unsafe { NonNull::new_unchecked(base_ptr.add(PAGE_SIZE as usize)) };
            Self {
                _backing: backing,
                alt_host,
                super_host,
            }
        }

        fn slice(&self, off: usize, len: usize) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.super_host.as_ptr().add(off), len) }
        }

        fn slice_mut(&mut self, off: usize, len: usize) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.super_host.as_ptr().add(off), len) }
        }

        fn alt(&self, off: usize, len: usize) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.alt_host.as_ptr().add(off), len) }
        }

        fn alt_mut(&mut self, off: usize, len: usize) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.alt_host.as_ptr().add(off), len) }
        }
    }

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };

        // Allocate backing before `g` so `g.mmu` is dropped before the host buffer.
        let mut buf = SuperBuf::new((2 * SUPER) as usize);
        let buf_va = 0x2000_0000u64; // 2 MiB-aligned, 4 MiB total (two superpages)

        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::new();
        unsafe {
            g.mmu.map(buf_va, buf.super_host, 2 * SUPER, RW).unwrap();
        }

        let warm_rw_fn = CODE + 0x20;
        g.code(
            warm_rw_fn,
            &[
                0xf900_0001, // str x1, [x0]
                0xf940_0043, // ldr x3, [x2]
                SVC,
            ],
        );
        let warm_rw = |g: &mut Guest, dbt: &mut Dbt, addr: u64| {
            let s = g.cpu.state_mut();
            s.x[0] = addr;
            s.x[1] = 0;
            s.x[2] = addr;
            g.run_at(dbt, warm_rw_fn);
        };

        let f_memset = CODE + 0x100;
        let f_memcpy = CODE + 0x120;
        let f_memmove = CODE + 0x140;
        let f_memcmp = CODE + 0x160;
        let f_memchr = CODE + 0x180;
        let f_strlen = CODE + 0x1a0;
        let f_strcmp = CODE + 0x1c0;
        let f_strncmp = CODE + 0x1e0;
        for pc in [
            f_memset, f_memcpy, f_memmove, f_memcmp, f_memchr, f_strlen, f_strcmp,
        ] {
            g.code(pc, &[movz_x0(0x7777), RET]);
        }
        // strncmp guest stub: return 0 for n == 0, sentinel 0x7777 for n != 0.
        g.code(
            f_strncmp,
            &[
                0xb400_0062, // cbz x2, +12
                movz_x0(0x7777),
                RET,
                movz_x0(0),
                RET,
            ],
        );
        space.set_memops(&[
            DbtMemop {
                pc: f_memset,
                kind: MEMOP_MEMSET,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memcpy,
                kind: MEMOP_MEMCPY,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memmove,
                kind: MEMOP_MEMMOVE,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memcmp,
                kind: MEMOP_MEMCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: f_memchr,
                kind: MEMOP_MEMCHR,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strlen,
                kind: MEMOP_STRLEN,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strcmp,
                kind: MEMOP_STRCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strncmp,
                kind: MEMOP_STRNCMP,
                reserved: 0,
            },
        ]);

        let caller = CODE + 0x40;
        g.code(caller, &[0xd63f_0120, SVC]); // blr x9; svc #0
        let call_checked =
            |g: &mut Guest, dbt: &mut Dbt, target: u64, x0: u64, x1: u64, x2: u64| -> (u64, u64) {
                let before_interp = dbt.stats().exits_interp;
                let s = g.cpu.state_mut();
                s.x[9] = target;
                s.x[0] = x0;
                s.x[1] = x1;
                s.x[2] = x2;
                for r in 3..=29 {
                    if r != 9 {
                        s.x[r] = 0x1111_0000_0000_0000 + r as u64;
                    }
                }
                s.nzcv = 0xa000_0000;
                let ret = g.run_at(dbt, caller);
                let s = g.cpu.state();
                assert_eq!(s.x[1], x1, "x1 clobbered for {regs:?}");
                assert_eq!(s.x[2], x2, "x2 clobbered for {regs:?}");
                for r in 3..=29 {
                    if r != 9 {
                        assert_eq!(
                            s.x[r],
                            0x1111_0000_0000_0000 + r as u64,
                            "x{r} clobbered for {regs:?}"
                        );
                    }
                }
                assert_eq!(s.nzcv, 0xa000_0000, "NZCV clobbered for {regs:?}");
                (ret, dbt.stats().exits_interp - before_interp)
            };

        // 1. Warm cpu->stlb for superpage 0 only (touching page 0 leaves pages 15..64 cold in 4 KiB
        //    tlb, forcing every cross-4 KiB memop below onto the 2 MiB stlb fast path).
        warm_rw(&mut g, &mut dbt, buf_va);

        let off_a = 16 * 4096 - 19; // starts 19 B before 4 KiB boundary
        let off_b = 48 * 4096 - 19;
        let va_a = buf_va + off_a as u64;
        let va_b = buf_va + off_b as u64;

        // Note: len = 64 (< 128) proves the 2 MiB stlb in-cache path ran instead of falling back
        // to the guest stub (0x7777). Copy/fill ops (`memset`/`memcpy`/`memmove`) stay in-cache
        // via `stlb` up to 4 KiB (handing 8192/16384 to `exec_memop`), while compare/scan ops
        // (`memcmp`/`memchr`/`strlen`/`strcmp`/`strncmp`) stay in-cache up to 64 KiB.
        for &len in &[64usize, 512, 4096, 8192, 16384] {
            // MEMOP_MEMSET
            buf.slice_mut(off_a - 16, len + 32).fill(0x55);
            let (ret, interps) = call_checked(&mut g, &mut dbt, f_memset, va_a, 0x1ab, len as u64);
            assert_eq!(ret, va_a, "stlb memset({len}) ({regs:?})");
            assert_eq!(interps, 0, "stlb memset({len}) exits_interp ({regs:?})");
            assert!(buf.slice(off_a - 16, 16).iter().all(|&b| b == 0x55));
            assert!(buf.slice(off_a, len).iter().all(|&b| b == 0xab));
            assert!(buf.slice(off_a + len, 16).iter().all(|&b| b == 0x55));

            // MEMOP_MEMCPY & non-overlapping MEMOP_MEMMOVE
            let pat: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            for (name, target) in [("memcpy", f_memcpy), ("memmove", f_memmove)] {
                buf.slice_mut(off_b, len).copy_from_slice(&pat);
                buf.slice_mut(off_a - 16, len + 32).fill(0xee);
                let (ret, interps) = call_checked(&mut g, &mut dbt, target, va_a, va_b, len as u64);
                assert_eq!(ret, va_a, "stlb {name}({len}) ({regs:?})");
                assert_eq!(interps, 0, "stlb {name}({len}) exits_interp ({regs:?})");
                assert!(buf.slice(off_a - 16, 16).iter().all(|&b| b == 0xee));
                assert_eq!(buf.slice(off_a, len), &pat[..]);
                assert!(buf.slice(off_a + len, 16).iter().all(|&b| b == 0xee));
            }

            // MEMOP_MEMCMP (equal and differing past the 4 KiB page boundary)
            buf.slice_mut(off_a, len).copy_from_slice(&pat);
            buf.slice_mut(off_b, len).copy_from_slice(&pat);
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memcmp, va_a, va_b, len as u64),
                (0, 0),
                "stlb memcmp eq({len}) ({regs:?})"
            );
            for pos in [32usize, len - 1] {
                buf.slice_mut(off_a, len)[pos] = 0xff;
                buf.slice_mut(off_b, len)[pos] = 0x00;
                let (res, interps) =
                    call_checked(&mut g, &mut dbt, f_memcmp, va_a, va_b, len as u64);
                assert_eq!(interps, 0);
                assert_eq!(
                    res as i32, 255,
                    "stlb memcmp +diff len={len} pos={pos} ({regs:?})"
                );
                let (res, interps) =
                    call_checked(&mut g, &mut dbt, f_memcmp, va_b, va_a, len as u64);
                assert_eq!(interps, 0);
                assert_eq!(
                    res as i32, -255,
                    "stlb memcmp -diff len={len} pos={pos} ({regs:?})"
                );
                buf.slice_mut(off_a, len)[pos] = pat[pos];
                buf.slice_mut(off_b, len)[pos] = pat[pos];
            }

            // MEMOP_MEMCHR (miss and hit past the 4 KiB boundary, including SIZE_MAX)
            buf.slice_mut(off_a, len + 32).fill(b'a');
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memchr, va_a, b'Z' as u64, len as u64),
                (0, 0),
                "stlb memchr miss({len}) ({regs:?})"
            );
            buf.slice_mut(off_a, len)[len - 1] = b'Z';
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memchr, va_a, b'Z' as u64, len as u64),
                (va_a + (len - 1) as u64, 0),
                "stlb memchr hit({len}) ({regs:?})"
            );
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memchr, va_a, b'Z' as u64, u64::MAX),
                (va_a + (len - 1) as u64, 0),
                "stlb memchr SIZE_MAX hit({len}) ({regs:?})"
            );

            // MEMOP_STRLEN, MEMOP_STRCMP, MEMOP_STRNCMP crossing 4 KiB boundaries
            let str_pat: Vec<u8> = (0..len).map(|i| ((i % 251) + 1) as u8).collect();
            buf.slice_mut(off_a, len).copy_from_slice(&str_pat);
            buf.slice_mut(off_a + len, 2).copy_from_slice(&[0, 0x11]);
            buf.slice_mut(off_b, len).copy_from_slice(&str_pat);
            buf.slice_mut(off_b + len, 2).copy_from_slice(&[0, 0x22]);

            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strlen, va_a, 0xdead, 0xbeef),
                (len as u64, 0),
                "stlb strlen({len}) ({regs:?})"
            );
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strcmp, va_a, va_b, 0xbeef),
                (0, 0),
                "stlb strcmp eq({len}) ({regs:?})"
            );
            for n in [len as u64, (len + 64) as u64, u64::MAX] {
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strncmp, va_a, va_b, n),
                    (0, 0),
                    "stlb strncmp eq({len}, n={n}) ({regs:?})"
                );
            }
            // Differ past the 4 KiB boundary at len - 1
            buf.slice_mut(off_a, len)[len - 1] = 0xfe;
            buf.slice_mut(off_b, len)[len - 1] = 0x02;
            let (res, interps) = call_checked(&mut g, &mut dbt, f_strcmp, va_a, va_b, 0xbeef);
            assert_eq!(interps, 0);
            assert_eq!(
                res as i32,
                0xfe - 0x02,
                "stlb strcmp +diff({len}) ({regs:?})"
            );
            let (res, interps) = call_checked(&mut g, &mut dbt, f_strcmp, va_b, va_a, 0xbeef);
            assert_eq!(interps, 0);
            assert_eq!(
                res as i32,
                0x02 - 0xfe,
                "stlb strcmp -diff({len}) ({regs:?})"
            );
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strncmp, va_a, va_b, (len - 1) as u64),
                (0, 0),
                "stlb strncmp diff after n({len}) ({regs:?})"
            );
            for n in [len as u64, u64::MAX] {
                let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, va_a, va_b, n);
                assert_eq!(interps, 0);
                assert_eq!(
                    res as i32,
                    0xfe - 0x02,
                    "stlb strncmp +diff({len}, n={n}) ({regs:?})"
                );
                let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, va_b, va_a, n);
                assert_eq!(interps, 0);
                assert_eq!(
                    res as i32,
                    0x02 - 0xfe,
                    "stlb strncmp -diff({len}, n={n}) ({regs:?})"
                );
            }
        }

        // 2. CRITICAL regression: overlapping MEMOP_MEMMOVE inside one 2 MiB superpage, covering
        //    both cross-4K in-cache `stlb` overlap up to the 4 KiB cap (`(2048, 4096)`,
        //    `(37, 4096)`, `(19, 64)`) and `> 4 KiB` `exec_memop` overlap (`4096 <= dst - src < n`),
        //    plus forward overlap and `dst == src`.
        for &(shift, len) in &[
            (2048usize, 4096usize),
            (37, 4096),
            (4096, 8192),
            (4096 + 37, 16384),
            (8191, 8192),
            (37, 8192),
            (19, 64),
        ] {
            let span = shift + len;
            let init: Vec<u8> = (0..span).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();

            // Backward overlap: dst = src + shift (host_dst > host_src, 0 < shift < len)
            buf.slice_mut(off_a - 16, span + 32).fill(0xcc);
            buf.slice_mut(off_a, span).copy_from_slice(&init);
            let mut expected = init.clone();
            expected.copy_within(0..len, shift);
            let (ret, interps) = call_checked(
                &mut g,
                &mut dbt,
                f_memmove,
                va_a + shift as u64,
                va_a,
                len as u64,
            );
            assert_eq!(
                ret,
                va_a + shift as u64,
                "stlb bwd overlap shift={shift} len={len} ({regs:?})"
            );
            assert_eq!(interps, 0);
            assert!(buf.slice(off_a - 16, 16).iter().all(|&b| b == 0xcc));
            assert_eq!(
                buf.slice(off_a, span),
                &expected[..],
                "stlb bwd overlap corrupted shift={shift} len={len} ({regs:?})"
            );
            assert!(buf.slice(off_a + span, 16).iter().all(|&b| b == 0xcc));

            // Forward overlap: dst < src (src - dst == shift)
            buf.slice_mut(off_a - 16, span + 32).fill(0xcc);
            buf.slice_mut(off_a, span).copy_from_slice(&init);
            let mut expected = init.clone();
            expected.copy_within(shift..shift + len, 0);
            let (ret, interps) = call_checked(
                &mut g,
                &mut dbt,
                f_memmove,
                va_a,
                va_a + shift as u64,
                len as u64,
            );
            assert_eq!(
                ret, va_a,
                "stlb fwd overlap shift={shift} len={len} ({regs:?})"
            );
            assert_eq!(interps, 0);
            assert!(buf.slice(off_a - 16, 16).iter().all(|&b| b == 0xcc));
            assert_eq!(
                buf.slice(off_a, span),
                &expected[..],
                "stlb fwd overlap corrupted shift={shift} len={len} ({regs:?})"
            );
            assert!(buf.slice(off_a + span, 16).iter().all(|&b| b == 0xcc));
        }
        // dst == src across 4 KiB page boundaries inside superpage 0
        for &len in &[64usize, 8192] {
            let init: Vec<u8> = (0..len).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
            buf.slice_mut(off_a, len).copy_from_slice(&init);
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_memmove, va_a, va_a, len as u64),
                (va_a, 0),
                "stlb dst==src len={len} ({regs:?})"
            );
            assert_eq!(buf.slice(off_a, len), &init[..]);
        }

        // 3. Fallback when crossing a 2 MiB superpage boundary (even with BOTH superpages warm in
        //    stlb): n = 64 (< 128) must fall back to the guest stub (0x7777), while n = 256 and
        //    strlen/strcmp fall back cleanly to exec_memop with exact results.
        warm_rw(&mut g, &mut dbt, buf_va + SUPER);
        let cross_off = SUPER as usize - 19;
        let cross_va = buf_va + cross_off as u64;
        buf.slice_mut(cross_off, 256).fill(b'm');
        buf.slice_mut(off_b, 256).fill(b'm');
        buf.slice_mut(cross_off, 256)[40] = b'Z';
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, cross_va, 0x99, 64).0,
            0x7777,
            "2 MiB crossing memset(64) must not use stlb ({regs:?})"
        );
        assert_eq!(buf.slice(cross_off, 1)[0], b'm');
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memcpy, cross_va, va_b, 64).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memmove, cross_va, va_b, 64).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memcmp, cross_va, va_b, 64).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memchr, cross_va, b'Z' as u64, 64).0,
            0x7777
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, cross_va, va_b, 64).0,
            0x7777
        );

        // n = 256 and strlen/strcmp crossing 2 MiB boundary succeed via exec_memop.
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, cross_va, 0x6b, 256),
            (cross_va, 0)
        );
        assert!(buf.slice(cross_off, 256).iter().all(|&b| b == 0x6b));
        let pat256: Vec<u8> = (0..256).map(|i| ((i * 17 + 5) & 0xff) as u8).collect();
        buf.slice_mut(off_b, 256).copy_from_slice(&pat256);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memcpy, cross_va, va_b, 256),
            (cross_va, 0)
        );
        assert_eq!(buf.slice(cross_off, 256), &pat256[..]);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memcmp, cross_va, va_b, 256),
            (0, 0)
        );
        // Backward overlapping memmove across 2 MiB boundary
        buf.slice_mut(cross_off + 256, 32).fill(0);
        let (ret, interps) =
            call_checked(&mut g, &mut dbt, f_memmove, cross_va + 32, cross_va, 256);
        assert_eq!((ret, interps), (cross_va + 32, 0));
        assert_eq!(buf.slice(cross_off + 32, 256), &pat256[..]);
        // memchr, strlen, strcmp, strncmp across 2 MiB boundary
        buf.slice_mut(cross_off, 256).fill(b'q');
        buf.slice_mut(off_b, 256).fill(b'q');
        buf.slice_mut(cross_off, 256)[100] = 0;
        buf.slice_mut(off_b, 256)[100] = 0;
        buf.slice_mut(cross_off, 256)[70] = b'W';
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memchr, cross_va, b'W' as u64, 256),
            (cross_va + 70, 0)
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strlen, cross_va, 0, 0),
            (100, 0)
        );
        buf.slice_mut(off_b, 256)[70] = b'W';
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strcmp, cross_va, va_b, 0),
            (0, 0)
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, cross_va, va_b, 256),
            (0, 0)
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, cross_va, va_b, u64::MAX),
            (0, 0)
        );
        buf.slice_mut(cross_off, 256)[70] = 0x80;
        buf.slice_mut(off_b, 256)[70] = 0x7f;
        let (res, interps) = call_checked(&mut g, &mut dbt, f_strcmp, cross_va, va_b, 0);
        assert_eq!(interps, 0);
        assert_ne!(res, 0x7777);
        assert!((res as i32) > 0, "2 MiB cross strcmp sign ({regs:?})");
        let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, cross_va, va_b, u64::MAX);
        assert_eq!(interps, 0);
        assert_ne!(res, 0x7777);
        assert!((res as i32) > 0, "2 MiB cross strncmp sign ({regs:?})");

        // 4. Fallback when n exceeds the in-cache caps (4 KiB for copy/fill, 64 KiB for
        //    compare/scan; 256 KiB exceeds both) inside superpage 0.
        let big_len = 256 * 1024usize;
        let big_a = 0x1_0000usize;
        let big_b = 0x8_0000usize;
        let big_va_a = buf_va + big_a as u64;
        let big_va_b = buf_va + big_b as u64;
        buf.slice_mut(big_a - 16, 16).fill(0x21);
        buf.slice_mut(big_a + big_len, 16).fill(0x21);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, big_va_a, 0x3d, big_len as u64),
            (big_va_a, 0)
        );
        assert!(buf.slice(big_a - 16, 16).iter().all(|&b| b == 0x21));
        assert!(buf.slice(big_a, big_len).iter().all(|&b| b == 0x3d));
        assert!(buf.slice(big_a + big_len, 16).iter().all(|&b| b == 0x21));

        for (i, b) in buf.slice_mut(big_b, big_len).iter_mut().enumerate() {
            *b = ((i * 29 + 1) % 251 + 1) as u8;
        }
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_memcpy,
                big_va_a,
                big_va_b,
                big_len as u64
            ),
            (big_va_a, 0)
        );
        assert_eq!(buf.slice(big_a, big_len), buf.slice(big_b, big_len));
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_memcmp,
                big_va_a,
                big_va_b,
                big_len as u64
            ),
            (0, 0)
        );
        // Backward overlapping memmove > 64 KiB
        let big_expected = buf.slice(big_a, big_len).to_vec();
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_memmove,
                big_va_a + 8192,
                big_va_a,
                big_len as u64
            ),
            (big_va_a + 8192, 0)
        );
        assert_eq!(buf.slice(big_a + 8192, big_len), &big_expected[..]);

        // memchr, strlen, strcmp, strncmp > 64 KiB
        let str_big = 128 * 1024usize;
        buf.slice_mut(big_a, str_big).fill(b'k');
        buf.slice_mut(big_b, str_big).fill(b'k');
        buf.slice_mut(big_a + str_big, 1)[0] = 0;
        buf.slice_mut(big_b + str_big, 1)[0] = 0;
        buf.slice_mut(big_a + str_big - 7, 1)[0] = b'!';
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_memchr,
                big_va_a,
                b'!' as u64,
                big_len as u64
            ),
            (big_va_a + (str_big - 7) as u64, 0)
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strlen, big_va_a, 0, 0),
            (str_big as u64, 0)
        );
        buf.slice_mut(big_b + str_big - 7, 1)[0] = b'!';
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strcmp, big_va_a, big_va_b, 0),
            (0, 0)
        );
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_strncmp,
                big_va_a,
                big_va_b,
                big_len as u64
            ),
            (0, 0)
        );

        // 5. MEMOP_STRNCMP warms tlb/stlb on exec_memop and stays in-cache (exits_interp == 0) on
        //    subsequent short calls including n < 128 cross-4K, n = 256, and n = u64::MAX.
        g.cpu.tlb_flush();
        let s1_a_off = SUPER as usize + 0x100;
        let s1_b_off = SUPER as usize + 0x200;
        let s1_a = buf_va + s1_a_off as u64;
        let s1_b = buf_va + s1_b_off as u64;
        buf.slice_mut(s1_a_off, 13)
            .copy_from_slice(b"hello_world!\0");
        buf.slice_mut(s1_b_off, 13)
            .copy_from_slice(b"hello_world!\0");
        let s1_c_off = SUPER as usize + 5 * 4096 - 8;
        let s1_d_off = SUPER as usize + 8 * 4096 - 8;
        let s1_c = buf_va + s1_c_off as u64;
        let s1_d = buf_va + s1_d_off as u64;
        buf.slice_mut(s1_c_off, 33).fill(b'r');
        buf.slice_mut(s1_d_off, 33).fill(b'r');
        buf.slice_mut(s1_c_off + 20, 1)[0] = b'X';
        buf.slice_mut(s1_d_off + 20, 1)[0] = b'Y';
        buf.slice_mut(s1_c_off + 32, 1)[0] = 0;
        buf.slice_mut(s1_d_off + 32, 1)[0] = 0;

        // Cold superpage 1: exec_memop runs and warms both tlb and stlb.
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, s1_a, s1_b, 256),
            (0, 0),
            "cold superpage strncmp(256) ({regs:?})"
        );
        // Immediately call cross-4K strncmp with n = 64 (< 128!): MUST stay in-cache via the stlb
        // entry warmed by the previous call (returning 'X' - 'Y' = -1, NOT guest stub 0x7777!).
        let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, s1_c, s1_d, 64);
        assert_eq!(interps, 0);
        assert_eq!(
            res as i32,
            b'X' as i32 - b'Y' as i32,
            "strncmp exec_memop must warm stlb for subsequent cross-4K n=64 call ({regs:?})"
        );
        // Subsequent short-string calls with n = 256 and n = u64::MAX stay in-cache.
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, s1_a, s1_b, 256),
            (0, 0)
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, s1_a, s1_b, u64::MAX),
            (0, 0)
        );

        // 6. Superpage demotion: partial unmap/map_shared demotes L2 superpage to L3, invalidating
        //    the stlb fast path on cross-4K spans and respecting new page permissions/holes.
        warm_rw(&mut g, &mut dbt, buf_va);
        let p20_cross_off = 20 * 4096 - 19;
        let p20_cross_va = buf_va + p20_cross_off as u64;
        // Before demotion: cross-4K n = 64 hits stlb in-cache.
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, p20_cross_va, 0x44, 64),
            (p20_cross_va, 0)
        );

        // Demote superpage 0 to L3 by unmapping distant page 25 and flushing TLB. Pages 19 and 20
        // remain writable L3 pages, so n = 64 must now fall back to guest stub while n = 256 falls
        // back to exec_memop and succeeds.
        g.mmu.unmap(buf_va + 25 * PAGE_SIZE, PAGE_SIZE).unwrap();
        g.cpu.tlb_flush();
        warm_rw(&mut g, &mut dbt, buf_va + 19 * PAGE_SIZE);
        warm_rw(&mut g, &mut dbt, buf_va + 20 * PAGE_SIZE);
        buf.slice_mut(p20_cross_off, 256).fill(0x11);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, p20_cross_va, 0xdd, 64).0,
            0x7777,
            "demoted L3 pages must not hit stlb for cross-4K memset(64) ({regs:?})"
        );
        assert!(buf.slice(p20_cross_off, 64).iter().all(|&b| b == 0x11));
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_memset, p20_cross_va, 0xdd, 256),
            (p20_cross_va, 0),
            "demoted L3 pages must fall back to exec_memop for cross-4K memset(256) ({regs:?})"
        );
        assert!(buf.slice(p20_cross_off, 256).iter().all(|&b| b == 0xdd));

        // Replace page 20 with read-only alt_host and unmap page 21: memset across 19->20 must
        // decline exec_memop without touching page 19, and strlen at page 20's tail must respect
        // the unmapped page 21 boundary.
        buf.alt_mut(0, 4096).fill(0x22);
        unsafe {
            g.mmu
                .map_shared(buf_va + 20 * PAGE_SIZE, buf.alt_host, PAGE_SIZE, prot::READ)
                .unwrap();
        }
        g.mmu.unmap(buf_va + 21 * PAGE_SIZE, PAGE_SIZE).unwrap();
        g.cpu.tlb_flush();
        warm_rw(&mut g, &mut dbt, buf_va + 19 * PAGE_SIZE);
        buf.slice_mut(p20_cross_off, 19).fill(0x11);
        let (ret, interps) = call_checked(&mut g, &mut dbt, f_memset, p20_cross_va, 0xee, 256);
        assert_eq!(ret, 0x7777, "demoted RO page 20 must decline ({regs:?})");
        assert!(interps >= 1);
        assert!(buf.slice(p20_cross_off, 19).iter().all(|&b| b == 0x11));
        assert!(buf.alt(0, 256).iter().all(|&b| b == 0x22));

        buf.alt_mut(4085, 10).fill(b'z');
        buf.alt_mut(4095, 1)[0] = 0;
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_strlen,
                buf_va + 20 * PAGE_SIZE + 4085,
                0,
                0
            ),
            (10, 0),
            "strlen ending at last byte before unmapped demoted page 21 ({regs:?})"
        );
        buf.alt_mut(4095, 1)[0] = b'z';
        let (ret, interps) = call_checked(
            &mut g,
            &mut dbt,
            f_strlen,
            buf_va + 20 * PAGE_SIZE + 4085,
            0,
            0,
        );
        assert_eq!(
            ret, 0x7777,
            "unterminated strlen into unmapped demoted page 21 must fall back ({regs:?})"
        );
        assert!(interps >= 1);
    }
}

#[test]
fn memops_strlen_strcmp_strncmp_correctness_and_boundaries() {
    const SUPER: u64 = PAGE_SIZE << 9; // 2 MiB
    const RW: u32 = prot::READ | prot::WRITE;
    const TAG_A: u64 = 0x5a << 56;
    const TAG_B: u64 = 0xab << 56;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };

        // Backing for the single-superpage boundary check, declared before `g` for drop order.
        let mut sp_backing = vec![0u8; (SUPER + 2 * PAGE_SIZE) as usize + 4096];
        let sp_align = (4096 - (sp_backing.as_ptr() as usize & 4095)) & 4095;
        let sp_host = unsafe {
            NonNull::new_unchecked(sp_backing.as_mut_ptr().add(sp_align + PAGE_SIZE as usize))
        };
        let sp_va = 0x2400_0000u64; // 2 MiB-aligned; sp_va + SUPER is UNMAPPED

        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::with_data();
        unsafe {
            g.mmu.map(sp_va, sp_host, SUPER, RW).unwrap();
        }

        let warm_ro_fn = CODE + 0x30;
        let caller = CODE + 0x40;
        g.code(warm_ro_fn, &[0xf940_0003, SVC]); // ldr x3, [x0]; svc
        g.code(caller, &[0xd63f_0120, SVC]); // blr x9; svc

        let warm_all = |g: &mut Guest, dbt: &mut Dbt| {
            // Read-only warm so existing test strings at page offsets (including offset 0) are
            // never clobbered.
            for p in 0..6u64 {
                g.cpu.state_mut().x[0] = DATA + p * PAGE_SIZE;
                g.run_at(dbt, warm_ro_fn);
            }
            // Warm superpage read STLB at slot 16 so its 4 KiB TLB fill does not evict
            // `DATA + 0..5 * PAGE_SIZE` (4 KiB TLB slots 0..5).
            g.cpu.state_mut().x[0] = sp_va + 16 * PAGE_SIZE;
            g.run_at(dbt, warm_ro_fn);
        };

        let f_strlen = CODE + 0x100;
        let f_strcmp = CODE + 0x120;
        let f_strncmp = CODE + 0x140;
        let f_strcmp_real = CODE + 0x180;
        g.code(f_strlen, &[movz_x0(0x7777), RET]);
        g.code(f_strcmp, &[movz_x0(0x7777), RET]);
        g.code(
            f_strncmp,
            &[
                0xb400_0062, // cbz x2, +12
                movz_x0(0x7777),
                RET,
                movz_x0(0),
                RET,
            ],
        );
        // Real minimal guest strcmp loop used to verify exact Page fault on unterminated a == b.
        g.code(
            f_strcmp_real,
            &[
                0x3840_1402, // ldrb w2, [x0], #1
                0x3840_1423, // ldrb w3, [x1], #1
                0x4b03_0044, // sub w4, w2, w3
                0x3500_0044, // cbnz w4, +8 (done)
                0x35ff_ff82, // cbnz w2, -16 (loop)
                0x9340_7c80, // sxtw x0, w4
                RET,
            ],
        );

        space.set_memops(&[
            DbtMemop {
                pc: f_strlen,
                kind: MEMOP_STRLEN,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strcmp,
                kind: MEMOP_STRCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strncmp,
                kind: MEMOP_STRNCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: f_strcmp_real,
                kind: MEMOP_STRCMP,
                reserved: 0,
            },
        ]);

        let call_checked =
            |g: &mut Guest, dbt: &mut Dbt, target: u64, x0: u64, x1: u64, x2: u64| -> (u64, u64) {
                let before_interp = dbt.stats().exits_interp;
                let s = g.cpu.state_mut();
                s.x[9] = target;
                s.x[0] = x0;
                s.x[1] = x1;
                s.x[2] = x2;
                for r in 3..=29 {
                    if r != 9 {
                        s.x[r] = 0x1111_0000_0000_0000 + r as u64;
                    }
                }
                s.nzcv = 0xa000_0000;
                let ret = g.run_at(dbt, caller);
                let s = g.cpu.state();
                assert_eq!(s.x[1], x1, "x1 clobbered for {regs:?}");
                assert_eq!(s.x[2], x2, "x2 clobbered for {regs:?}");
                for r in 3..=29 {
                    if r != 9 {
                        assert_eq!(
                            s.x[r],
                            0x1111_0000_0000_0000 + r as u64,
                            "x{r} clobbered for {regs:?}"
                        );
                    }
                }
                assert_eq!(s.nzcv, 0xa000_0000, "NZCV clobbered for {regs:?}");
                (ret, dbt.stats().exits_interp - before_interp)
            };

        warm_all(&mut g, &mut dbt);

        // =====================================================================
        // A. MEMOP_STRLEN correctness & boundary cases
        // =====================================================================
        let swar_bytes = [0x01u8, 0x7f, 0x80, 0x81, b'a', 0xfe, 0xff, 0x02];
        let mut strlen_lens: Vec<usize> = (0..=16).collect();
        strlen_lens.extend([31, 32, 63, 64]);
        for off in 0..8usize {
            for &len in &strlen_lens {
                g.pages[3].0[..128].fill(0xfe);
                let base = 16 + off;
                for i in 0..len {
                    g.pages[3].0[base + i] = swar_bytes[(i + off) % swar_bytes.len()];
                }
                g.pages[3].0[base + len] = 0;
                g.pages[3].0[base + len + 1] = 0x01;
                assert_eq!(
                    call_checked(
                        &mut g,
                        &mut dbt,
                        f_strlen,
                        DATA + base as u64,
                        0x1234,
                        0x5678
                    ),
                    (len as u64, 0),
                    "strlen off={off} len={len} ({regs:?})"
                );
            }
        }

        // String ending at the very last byte of 4 KiB page 5 (host page 8), immediately followed
        // by UNMAPPED page 6: must succeed without faulting on both warm TLB and cold TLB.
        for cold in [false, true] {
            for &len in &[
                0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64,
            ] {
                if cold {
                    g.cpu.tlb_flush();
                }
                let start = 4096 - 1 - len;
                g.pages[8].0[start..4095].fill(b'p');
                g.pages[8].0[4095] = 0;
                assert_eq!(
                    call_checked(
                        &mut g,
                        &mut dbt,
                        f_strlen,
                        DATA + 5 * PAGE_SIZE + start as u64,
                        0,
                        0
                    ),
                    (len as u64, 0),
                    "strlen 4K tail cold={cold} len={len} ({regs:?})"
                );
            }
        }
        warm_all(&mut g, &mut dbt);

        // String ending at the very last byte of a 2 MiB superpage immediately followed by an
        // UNMAPPED page (including lengths crossing 4 KiB boundaries inside the superpage).
        for &len in &[0usize, 1, 7, 8, 15, 16, 63, 64, 4100, 8200] {
            let start = SUPER as usize - 1 - len;
            unsafe {
                let tail = std::slice::from_raw_parts_mut(sp_host.as_ptr().add(start), len + 1);
                let ref_buf = std::slice::from_raw_parts_mut(sp_host.as_ptr().add(0x1000), len + 1);
                for i in 0..len {
                    let b = swar_bytes[i % swar_bytes.len()];
                    tail[i] = b;
                    ref_buf[i] = b;
                }
                tail[len] = 0;
                ref_buf[len] = 0;
            }
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strlen, sp_va + start as u64, 0, 0),
                (len as u64, 0),
                "strlen 2M tail len={len} ({regs:?})"
            );
            assert_eq!(
                call_checked(
                    &mut g,
                    &mut dbt,
                    f_strcmp,
                    sp_va + start as u64,
                    sp_va + 0x1000,
                    0
                ),
                (0, 0),
                "strcmp 2M tail len={len} ({regs:?})"
            );
            assert_eq!(
                call_checked(
                    &mut g,
                    &mut dbt,
                    f_strncmp,
                    sp_va + start as u64,
                    sp_va + 0x1000,
                    u64::MAX
                ),
                (0, 0),
                "strncmp 2M tail len={len} ({regs:?})"
            );
        }

        // Cross-4K-page non-superpage strlen (reversed host pages 2 -> 3, i.e. host 6 -> host 5).
        g.pages[6].0[4096 - 19..].fill(b'c');
        g.pages[5].0[..128].fill(b'd');
        for &tail_nul in &[0usize, 1, 7, 8, 77] {
            g.pages[5].0[..128].fill(b'd');
            g.pages[5].0[tail_nul] = 0;
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strlen, before_page(3, 19), 0, 0),
                ((19 + tail_nul) as u64, 0),
                "cross-page strlen tail_nul={tail_nul} ({regs:?})"
            );
        }

        // TBI tagged pointer for strlen (same-page and cross-page).
        g.pages[3].0[32..55].fill(b't');
        g.pages[3].0[55] = 0;
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strlen, TAG_A | (DATA + 32), 0, 0),
            (23, 0),
            "TBI same-page strlen ({regs:?})"
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strlen, TAG_A | before_page(3, 19), 0, 0),
            ((19 + 77) as u64, 0),
            "TBI cross-page strlen ({regs:?})"
        );

        // =====================================================================
        // B. MEMOP_STRCMP & MEMOP_STRNCMP correctness & SWAR edge cases
        // =====================================================================
        // 1. Equal strings (including empty "") across alignment pairs, with differing bytes after
        //    the terminating NUL.
        for off_a in 0..8usize {
            for off_b in 0..8usize {
                g.pages[3].0[16..48].fill(0xaa);
                g.pages[4].0[16..48].fill(0x55);
                g.pages[3].0[16 + off_a] = 0;
                g.pages[4].0[16 + off_b] = 0;
                let a = DATA + (16 + off_a) as u64;
                let b = DATA + PAGE_SIZE + (16 + off_b) as u64;
                assert_eq!(call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0), (0, 0));
                assert_eq!(call_checked(&mut g, &mut dbt, f_strncmp, a, b, 1), (0, 0));
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strncmp, a, b, u64::MAX),
                    (0, 0)
                );
            }
        }
        for &(off_a, off_b) in &[(0usize, 0usize), (1, 5), (3, 7), (7, 2)] {
            for &len in &[1usize, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 31, 32, 63, 64] {
                g.pages[3].0[..128].fill(0xaa);
                g.pages[4].0[..128].fill(0x55);
                let ba = 16 + off_a;
                let bb = 16 + off_b;
                for i in 0..len {
                    let v = swar_bytes[i % swar_bytes.len()];
                    g.pages[3].0[ba + i] = v;
                    g.pages[4].0[bb + i] = v;
                }
                g.pages[3].0[ba + len] = 0;
                g.pages[4].0[bb + len] = 0;
                let a = DATA + ba as u64;
                let b = DATA + PAGE_SIZE + bb as u64;
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0),
                    (0, 0),
                    "strcmp eq ({off_a},{off_b}) len={len} ({regs:?})"
                );
                for n in [len as u64, (len + 1) as u64, 256, u64::MAX] {
                    assert_eq!(
                        call_checked(&mut g, &mut dbt, f_strncmp, a, b, n),
                        (0, 0),
                        "strncmp eq ({off_a},{off_b}) len={len} n={n} ({regs:?})"
                    );
                }
            }
        }

        // 2. Mismatch at every byte 0..=15 (plus 31, 32, 63) at aligned & misaligned offsets.
        let mut diff_positions: Vec<usize> = (0..=15).collect();
        diff_positions.extend([31, 32, 63]);
        for &(off_a, off_b) in &[(0usize, 0usize), (3, 5)] {
            let ba = 16 + off_a;
            let bb = 16 + off_b;
            let a = DATA + ba as u64;
            let b = DATA + PAGE_SIZE + bb as u64;
            for &pos in &diff_positions {
                let len = pos + 4;
                g.pages[3].0[ba..ba + len].fill(b'm');
                g.pages[4].0[bb..bb + len].fill(b'm');
                g.pages[3].0[ba + len] = 0;
                g.pages[4].0[bb + len] = 0;
                g.pages[3].0[ba + pos] = b'z';
                g.pages[4].0[bb + pos] = b'a';
                let want = b'z' as i32 - b'a' as i32;
                let (r1, i1) = call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0);
                let (r2, i2) = call_checked(&mut g, &mut dbt, f_strcmp, b, a, 0);
                assert_eq!((r1 as i32, i1), (want, 0), "strcmp + pos={pos} ({regs:?})");
                assert_eq!((r2 as i32, i2), (-want, 0), "strcmp - pos={pos} ({regs:?})");
                for n in [(pos + 1) as u64, 128, u64::MAX] {
                    let (r1, i1) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, n);
                    let (r2, i2) = call_checked(&mut g, &mut dbt, f_strncmp, b, a, n);
                    assert_eq!(
                        (r1 as i32, i1),
                        (want, 0),
                        "strncmp + pos={pos} n={n} ({regs:?})"
                    );
                    assert_eq!(
                        (r2 as i32, i2),
                        (-want, 0),
                        "strncmp - pos={pos} n={n} ({regs:?})"
                    );
                }
            }
        }

        // 3. Unsigned byte comparison with high-bit bytes (0x7f vs 0x80, 0xff vs 0x01, 0x00 vs 0x80).
        for &pos in &[0usize, 3, 7, 8, 11] {
            let a = DATA + 32;
            let b = DATA + PAGE_SIZE + 32;
            for &(ca, cb) in &[
                (0x7fu8, 0x80u8),
                (0x80, 0x7f),
                (0xff, 0x01),
                (0x01, 0xff),
                (0x00, 0x80),
                (0x80, 0x00),
                (0x00, 0xff),
                (0xff, 0x00),
            ] {
                g.pages[3].0[32..64].fill(b'A');
                g.pages[4].0[32..64].fill(b'A');
                g.pages[3].0[32 + pos] = ca;
                g.pages[4].0[32 + pos] = cb;
                g.pages[3].0[32 + pos + 2] = 0;
                g.pages[4].0[32 + pos + 2] = 0;
                let want = ca as i32 - cb as i32;
                let (res, interps) = call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0);
                assert_eq!(
                    (res as i32, interps),
                    (want, 0),
                    "strcmp unsigned {ca:#x} vs {cb:#x} at {pos} ({regs:?})"
                );
                for n in [16u64, u64::MAX] {
                    let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, n);
                    assert_eq!(
                        (res as i32, interps),
                        (want, 0),
                        "strncmp unsigned {ca:#x} vs {cb:#x} at {pos} n={n} ({regs:?})"
                    );
                }
            }
        }

        // 4. Critical SWAR edge cases across multiple alignments:
        for &off in &[0usize, 1, 3, 7] {
            let ba = 64 + off;
            let bb = 64 + off;
            let a = DATA + ba as u64;
            let b = DATA + PAGE_SIZE + bb as u64;

            // (a) NUL in a and b at byte k, and mismatch AFTER k in the same 8-byte word:
            //     MUST return 0, NOT the diff after NUL!
            for k in 0..8usize {
                g.pages[3].0[ba..ba + 16].fill(0xff);
                g.pages[4].0[bb..bb + 16].fill(0x01);
                for i in 0..k {
                    g.pages[3].0[ba + i] = b'a' + i as u8;
                    g.pages[4].0[bb + i] = b'a' + i as u8;
                }
                g.pages[3].0[ba + k] = 0;
                g.pages[4].0[bb + k] = 0;
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0),
                    (0, 0),
                    "SWAR NUL-before-diff strcmp off={off} k={k} ({regs:?})"
                );
                for n in [8u64, 64, u64::MAX] {
                    assert_eq!(
                        call_checked(&mut g, &mut dbt, f_strncmp, a, b, n),
                        (0, 0),
                        "SWAR NUL-before-diff strncmp off={off} k={k} n={n} ({regs:?})"
                    );
                }
            }

            // (b) Mismatch at byte j < k BEFORE NUL in the same 8-byte word:
            //     MUST return exact a[j] - b[j]!
            for k in 1..8usize {
                for j in 0..k {
                    g.pages[3].0[ba..ba + 16].fill(0x02);
                    g.pages[4].0[bb..bb + 16].fill(0xfd);
                    for i in 0..k {
                        g.pages[3].0[ba + i] = b'a' + i as u8;
                        g.pages[4].0[bb + i] = b'a' + i as u8;
                    }
                    g.pages[3].0[ba + j] = b'X';
                    g.pages[4].0[bb + j] = b'Y';
                    g.pages[3].0[ba + k] = 0;
                    g.pages[4].0[bb + k] = 0;
                    let want = b'X' as i32 - b'Y' as i32;
                    let (res, interps) = call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0);
                    assert_eq!(
                        (res as i32, interps),
                        (want, 0),
                        "SWAR diff-before-NUL strcmp off={off} j={j} k={k} ({regs:?})"
                    );
                    let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, 8);
                    assert_eq!(
                        (res as i32, interps),
                        (want, 0),
                        "SWAR diff-before-NUL strncmp off={off} j={j} k={k} ({regs:?})"
                    );
                }
            }

            // (c) a ends with NUL while b continues (and vice versa), including high-bit next byte.
            for k in 0..=8usize {
                for &next_b in &[b'c', 0x80u8] {
                    g.pages[3].0[ba..ba + 16].fill(b'Z');
                    g.pages[4].0[bb..bb + 16].fill(b'Q');
                    for i in 0..k {
                        g.pages[3].0[ba + i] = b'a' + i as u8;
                        g.pages[4].0[bb + i] = b'a' + i as u8;
                    }
                    g.pages[3].0[ba + k] = 0;
                    g.pages[4].0[bb + k] = next_b;
                    g.pages[4].0[bb + k + 1] = 0;
                    let want_neg = -(next_b as i32);
                    let want_pos = next_b as i32;
                    let (r1, i1) = call_checked(&mut g, &mut dbt, f_strcmp, a, b, 0);
                    let (r2, i2) = call_checked(&mut g, &mut dbt, f_strcmp, b, a, 0);
                    assert_eq!(
                        (r1 as i32, i1),
                        (want_neg, 0),
                        "prefix NUL strcmp(a,b) off={off} k={k} next={next_b:#x} ({regs:?})"
                    );
                    assert_eq!(
                        (r2 as i32, i2),
                        (want_pos, 0),
                        "prefix NUL strcmp(b,a) off={off} k={k} next={next_b:#x} ({regs:?})"
                    );
                    for n in [32u64, u64::MAX] {
                        let (r1, i1) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, n);
                        let (r2, i2) = call_checked(&mut g, &mut dbt, f_strncmp, b, a, n);
                        assert_eq!((r1 as i32, i1), (want_neg, 0));
                        assert_eq!((r2 as i32, i2), (want_pos, 0));
                    }
                }
            }
        }

        // (d) a == b edge cases near unmapped page 6:
        //     - Terminated at last byte of page 5 -> MUST return 0 cleanly.
        for cold in [false, true] {
            for &len in &[0usize, 1, 7, 8, 15, 16, 64] {
                if cold {
                    g.cpu.tlb_flush();
                }
                let start = 4096 - 1 - len;
                g.pages[8].0[start..4095].fill(b's');
                g.pages[8].0[4095] = 0;
                let p = DATA + 5 * PAGE_SIZE + start as u64;
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strcmp, p, p, 0),
                    (0, 0),
                    "a==b terminated strcmp cold={cold} len={len} ({regs:?})"
                );
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strncmp, p, p, u64::MAX),
                    (0, 0),
                    "a==b terminated strncmp cold={cold} len={len} ({regs:?})"
                );
            }
        }
        warm_all(&mut g, &mut dbt);

        //     - NON-NUL-terminated page 5 followed by UNMAPPED page 6:
        //       MUST NOT silently return 0! Must fall back to guest code / fault at page 6.
        g.pages[8].0[4080..4096].fill(b'x');
        let p_unterm = DATA + 5 * PAGE_SIZE + 4080;
        let (ret, interps) = call_checked(&mut g, &mut dbt, f_strcmp, p_unterm, p_unterm, 0);
        assert_eq!(
            ret, 0x7777,
            "a==b unterminated strcmp must fall back, NOT return 0 ({regs:?})"
        );
        assert!(interps >= 1);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, p_unterm, p_unterm, 32).0,
            0x7777,
            "a==b unterminated strncmp(32) must fall back ({regs:?})"
        );
        let (ret, interps) =
            call_checked(&mut g, &mut dbt, f_strncmp, p_unterm, p_unterm, u64::MAX);
        assert_eq!(
            ret, 0x7777,
            "a==b unterminated strncmp(SIZE_MAX) must fall back ({regs:?})"
        );
        assert!(interps >= 1);
        // Exact n == 16 remaining bytes on page 5 (no NUL) MUST return 0 without reading page 6!
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, p_unterm, p_unterm, 16),
            (0, 0),
            "a==b strncmp(16) exact page end must not touch unmapped page 6 ({regs:?})"
        );
        // With real guest strcmp body, a == b unterminated faults precisely at unmapped page 6.
        {
            let s = g.cpu.state_mut();
            s.x[9] = f_strcmp_real;
            s.x[0] = p_unterm;
            s.x[1] = p_unterm;
            s.sp = STACK;
        }
        assert_eq!(
            go(&mut g, &mut dbt, caller),
            Exit::Fault {
                addr: DATA + 6 * PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "a==b unterminated real strcmp must fault at page 6 ({regs:?})"
        );

        // 5. strncmp n = 0, 1, < len, == len, > len, u64::MAX, and diff after n.
        let unmapped = DATA + 6 * PAGE_SIZE;
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, unmapped, unmapped, 0),
            (0, 0),
            "strncmp(n=0) must return 0 without dereferencing ({regs:?})"
        );
        g.pages[3].0[100..104].copy_from_slice(b"aX\0\0");
        g.pages[4].0[100..104].copy_from_slice(b"aY\0\0");
        assert_eq!(
            call_checked(
                &mut g,
                &mut dbt,
                f_strncmp,
                DATA + 100,
                DATA + PAGE_SIZE + 100,
                1
            ),
            (0, 0),
            "strncmp(n=1) equal prefix ({regs:?})"
        );
        g.pages[4].0[100] = b'b';
        let (res, interps) = call_checked(
            &mut g,
            &mut dbt,
            f_strncmp,
            DATA + 100,
            DATA + PAGE_SIZE + 100,
            1,
        );
        assert_eq!((res as i32, interps), (b'a' as i32 - b'b' as i32, 0));

        for &len in &[1usize, 3, 7, 8, 9, 15, 16, 31, 32] {
            let a = DATA + 200;
            let b = DATA + PAGE_SIZE + 200;
            g.pages[3].0[200..200 + len].fill(b'g');
            g.pages[4].0[200..200 + len].fill(b'g');
            // Diff at byte `len` (just after n = len):
            g.pages[3].0[200 + len] = b'A';
            g.pages[4].0[200 + len] = b'Z';
            g.pages[3].0[200 + len + 1] = 0;
            g.pages[4].0[200 + len + 1] = 0;
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strncmp, a, b, len as u64),
                (0, 0),
                "strncmp diff after n={len} ({regs:?})"
            );
            let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, (len + 1) as u64);
            assert_eq!((res as i32, interps), (b'A' as i32 - b'Z' as i32, 0));
            let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, u64::MAX);
            assert_eq!((res as i32, interps), (b'A' as i32 - b'Z' as i32, 0));
            // NUL at `len` in a vs 'z' in b:
            g.pages[3].0[200 + len] = 0;
            g.pages[4].0[200 + len] = b'z';
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strncmp, a, b, len as u64),
                (0, 0),
                "strncmp n==len before NUL/char ({regs:?})"
            );
            let (res, interps) = call_checked(&mut g, &mut dbt, f_strncmp, a, b, (len + 1) as u64);
            assert_eq!((res as i32, interps), (-(b'z' as i32), 0));
        }

        // 6. Strings ending at page 5 boundary before unmapped page 6 (asymmetric rem_a vs rem_b,
        //    warm TLB and cold TLB, and exact-n non-NUL strncmp).
        for cold in [false, true] {
            for &len in &[0usize, 1, 7, 8, 9, 15, 16, 33] {
                if cold {
                    g.cpu.tlb_flush();
                }
                let p5_start = 4096 - 1 - len;
                g.pages[8].0[p5_start..4095].fill(b'e');
                g.pages[8].0[4095] = 0;
                g.pages[3].0[300..300 + len].fill(b'e');
                g.pages[3].0[300 + len] = 0;
                let p0 = DATA + 300;
                let p5 = DATA + 5 * PAGE_SIZE + p5_start as u64;
                assert_eq!(call_checked(&mut g, &mut dbt, f_strcmp, p0, p5, 0), (0, 0));
                assert_eq!(call_checked(&mut g, &mut dbt, f_strcmp, p5, p0, 0), (0, 0));
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strncmp, p0, p5, u64::MAX),
                    (0, 0)
                );
                assert_eq!(
                    call_checked(&mut g, &mut dbt, f_strncmp, p5, p0, u64::MAX),
                    (0, 0)
                );
                // Differ at the very last byte before unmapped page 6 (NUL on p5 vs '!' on p0):
                g.pages[3].0[300 + len] = b'!';
                g.pages[3].0[300 + len + 1] = 0;
                let (r1, i1) = call_checked(&mut g, &mut dbt, f_strcmp, p5, p0, 0);
                let (r2, i2) = call_checked(&mut g, &mut dbt, f_strcmp, p0, p5, 0);
                assert_eq!(i1, 0);
                assert_eq!(i2, 0);
                assert_ne!(r1, 0x7777);
                assert_ne!(r2, 0x7777);
                assert!((r1 as i32) < 0);
                assert!((r2 as i32) > 0);
            }
        }
        warm_all(&mut g, &mut dbt);
        for &k in &[1usize, 3, 7, 8, 9, 15, 16] {
            let p5_start = 4096 - k;
            g.pages[8].0[p5_start..4096].fill(b'n');
            g.pages[3].0[300..300 + k].fill(b'n');
            g.pages[3].0[300 + k] = b'!'; // after n
            let p0 = DATA + 300;
            let p5 = DATA + 5 * PAGE_SIZE + p5_start as u64;
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strncmp, p5, p0, k as u64),
                (0, 0),
                "strncmp exact non-NUL page-end k={k} ({regs:?})"
            );
            assert_eq!(
                call_checked(&mut g, &mut dbt, f_strncmp, p0, p5, k as u64),
                (0, 0)
            );
        }

        // 7. Cross-page strcmp & strncmp via exec_memop (scattered non-contiguous host pages).
        g.pages[3].0[4096 - 24..].fill(b'v');
        g.pages[4].0[..64].fill(b'v');
        g.pages[6].0[4096 - 24..].fill(b'v');
        g.pages[5].0[..64].fill(b'v');
        g.pages[4].0[40] = 0;
        g.pages[5].0[40] = 0;
        g.pages[4].0[41] = b'1';
        g.pages[5].0[41] = b'2';
        let ca = before_page(1, 24);
        let cb = before_page(3, 24);
        assert_eq!(call_checked(&mut g, &mut dbt, f_strcmp, ca, cb, 0), (0, 0));
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, ca, cb, 256),
            (0, 0)
        );
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, ca, cb, u64::MAX),
            (0, 0)
        );
        // High-bit unsigned diff right at byte 0 of the second page:
        g.pages[4].0[0] = 0x7f;
        g.pages[5].0[0] = 0x80;
        let (r1, i1) = call_checked(&mut g, &mut dbt, f_strcmp, ca, cb, 0);
        let (r2, i2) = call_checked(&mut g, &mut dbt, f_strcmp, cb, ca, 0);
        assert_eq!((i1, i2), (0, 0));
        assert_ne!(r1, 0x7777);
        assert_ne!(r2, 0x7777);
        assert!((r1 as i32) < 0 && (r2 as i32) > 0);
        let (r1, i1) = call_checked(&mut g, &mut dbt, f_strncmp, ca, cb, u64::MAX);
        assert_eq!(i1, 0);
        assert_ne!(r1, 0x7777);
        assert!((r1 as i32) < 0);

        // 8. TBI tagged pointers (a tagged, b tagged, both tagged; same-page and cross-page).
        g.pages[3].0[400..412].copy_from_slice(b"tagged_str!\0");
        g.pages[4].0[400..412].copy_from_slice(b"tagged_str!\0");
        let ta = DATA + 400;
        let tb = DATA + PAGE_SIZE + 400;
        for (pa, pb) in [
            (TAG_A | ta, tb),
            (ta, TAG_B | tb),
            (TAG_A | ta, TAG_B | tb),
            (TAG_A | ca, TAG_B | cb),
        ] {
            let want_neg = pa == (TAG_A | ca);
            let (r_sc, i_sc) = call_checked(&mut g, &mut dbt, f_strcmp, pa, pb, 0);
            let (r_sn, i_sn) = call_checked(&mut g, &mut dbt, f_strncmp, pa, pb, 256);
            let (r_sm, i_sm) = call_checked(&mut g, &mut dbt, f_strncmp, pa, pb, u64::MAX);
            assert_eq!((i_sc, i_sn, i_sm), (0, 0, 0));
            for r in [r_sc, r_sn, r_sm] {
                assert_ne!(r, 0x7777);
                if want_neg {
                    assert!((r as i32) < 0, "TBI diff ({regs:?})");
                } else {
                    assert_eq!(r, 0, "TBI eq ({regs:?})");
                }
            }
        }

        // 9. Active watchpoints (nwatch != 0): strlen, strcmp, and strncmp must fall back to guest.
        g.cpu
            .state_mut()
            .set_hw_debug(&[], &[(DATA, DATA + 8, WATCH_LOAD)]);
        g.cpu.tlb_flush();
        let (r_sl, i_sl) = call_checked(&mut g, &mut dbt, f_strlen, DATA, 0, 0);
        assert_eq!(r_sl, 0x7777, "watchpoint strlen must fall back ({regs:?})");
        assert!(i_sl >= 1);
        let (r_sc, i_sc) = call_checked(&mut g, &mut dbt, f_strcmp, DATA, DATA + 64, 0);
        assert_eq!(r_sc, 0x7777, "watchpoint strcmp must fall back ({regs:?})");
        assert!(i_sc >= 1);
        assert_eq!(
            call_checked(&mut g, &mut dbt, f_strncmp, DATA, DATA + 64, 16).0,
            0x7777,
            "watchpoint strncmp(16) must fall back ({regs:?})"
        );
        let (r_sn, i_sn) = call_checked(&mut g, &mut dbt, f_strncmp, DATA, DATA + 64, 256);
        assert_eq!(
            r_sn, 0x7777,
            "watchpoint strncmp(256) must fall back ({regs:?})"
        );
        assert!(i_sn >= 1);
        g.cpu.state_mut().set_hw_debug(&[], &[]);

        // 10. 4 KiB TLB warming on MEMOP_STRNCMP exec_memop: after a cold n=256 call, a subsequent
        //     n=16 (< 128) call on the same page stays in-cache (not 0x7777), as does n=u64::MAX.
        g.cpu.tlb_flush();
        g.pages[3].0[500..512].copy_from_slice(b"warm_4k_abc\0");
        g.pages[3].0[560..572].copy_from_slice(b"warm_4k_abd\0");
        let (r_cold, i_cold) =
            call_checked(&mut g, &mut dbt, f_strncmp, DATA + 500, DATA + 560, 256);
        assert_eq!(i_cold, 0);
        assert_ne!(r_cold, 0x7777);
        assert!((r_cold as i32) < 0);
        let (r_hot16, i_hot16) =
            call_checked(&mut g, &mut dbt, f_strncmp, DATA + 500, DATA + 560, 16);
        assert_eq!(
            (r_hot16 as i32, i_hot16),
            (b'c' as i32 - b'd' as i32, 0),
            "strncmp exec_memop must warm 4 KiB tlb for subsequent n=16 call ({regs:?})"
        );
        let (r_hotmax, i_hotmax) = call_checked(
            &mut g,
            &mut dbt,
            f_strncmp,
            DATA + 500,
            DATA + 560,
            u64::MAX,
        );
        assert_eq!((r_hotmax as i32, i_hotmax), (b'c' as i32 - b'd' as i32, 0));

        // 11. Shadow return stack (dbt_rs) + full x1..=x29 (including x9) + NZCV preservation
        //     across nested BL frames for both warm in-cache and cross-page exec_memop paths.
        warm_all(&mut g, &mut dbt);
        let nested = [
            (CODE + 0x200, CODE + 0x280, f_strlen),
            (CODE + 0x220, CODE + 0x2a0, f_strcmp),
            (CODE + 0x240, CODE + 0x2c0, f_strncmp),
        ];
        for (inner, outer, target) in nested {
            g.code(outer, &[bl(outer, inner), SVC]);
            g.code(
                inner,
                &[STP_FP_LR_PRE, bl(inner + 4, target), LDP_FP_LR_POST, RET],
            );
        }
        let check_nested =
            |g: &mut Guest, dbt: &mut Dbt, outer: u64, x0: u64, x1: u64, x2: u64| -> (u64, u64) {
                let before = dbt.stats().exits_interp;
                let s = g.cpu.state_mut();
                s.sp = STACK;
                s.x[0] = x0;
                s.x[1] = x1;
                s.x[2] = x2;
                for r in 3..=29 {
                    s.x[r] = 0x2222_0000_0000_0000 + r as u64;
                }
                s.nzcv = 0xa000_0000;
                let ret = g.run_at(dbt, outer);
                let s = g.cpu.state();
                assert_eq!(s.sp, STACK, "sp clobbered in nested call ({regs:?})");
                assert_eq!(s.x[1], x1, "x1 clobbered in nested call ({regs:?})");
                assert_eq!(s.x[2], x2, "x2 clobbered in nested call ({regs:?})");
                for r in 3..=29 {
                    assert_eq!(
                        s.x[r],
                        0x2222_0000_0000_0000 + r as u64,
                        "x{r} clobbered in nested call ({regs:?})"
                    );
                }
                assert_eq!(
                    s.nzcv, 0xa000_0000,
                    "NZCV clobbered in nested call ({regs:?})"
                );
                (ret, dbt.stats().exits_interp - before)
            };
        // In-cache nested calls
        assert_eq!(
            check_nested(&mut g, &mut dbt, CODE + 0x280, ta, 11, 22),
            (11, 0)
        );
        assert_eq!(
            check_nested(&mut g, &mut dbt, CODE + 0x2a0, ta, tb, 22),
            (0, 0)
        );
        assert_eq!(
            check_nested(&mut g, &mut dbt, CODE + 0x2c0, ta, tb, u64::MAX),
            (0, 0)
        );
        // Cross-page exec_memop nested calls (`before_page(3, 19)` has 19 B on page 2 + 40 B on
        // page 3 before NUL at offset 40, set by section 7 above).
        assert_eq!(
            check_nested(&mut g, &mut dbt, CODE + 0x280, before_page(3, 19), 11, 22),
            (59, 0)
        );
        let (r_sc, i_sc) = check_nested(&mut g, &mut dbt, CODE + 0x2a0, ca, cb, 22);
        assert_eq!(i_sc, 0);
        assert_ne!(r_sc, 0x7777);
        assert!((r_sc as i32) < 0);
        let (r_sn, i_sn) = check_nested(&mut g, &mut dbt, CODE + 0x2c0, ca, cb, 256);
        assert_eq!(i_sn, 0);
        assert_ne!(r_sn, 0x7777);
        assert!((r_sn as i32) < 0);

        g.mmu.unmap(sp_va, SUPER).unwrap();
        g.cpu.tlb_flush();
    }
}

#[test]
fn conditional_batch_publication_races() {
    use std::sync::Barrier;

    const WORKERS: usize = 4;
    const SITES: usize = 64;
    let dst = CODE + 0xc00;
    let invalidate = CODE + PAGE_SIZE;
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let mut admin = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::new();
        for i in 0..SITES {
            let pc = CODE + 16 * i as u64;
            g.code(pc, &[cbz_x0(pc, dst), cbnz_x0(pc + 4, dst + 16), SVC]);
        }
        g.code(invalidate, &[0xd50b_7521, 0xd503_3b9f, SVC]); // ic ivau, x1; dsb ish
        for round in 0..12 {
            let value = 100 * round;
            g.code(dst, &[movz_x0(value), SVC]);
            g.code(dst + 16, &[movz_x0(value + 1), SVC]);
            g.cpu.state_mut().x[1] = dst;
            g.cpu.state_mut().pc = invalidate;
            run_to_svc(&mut admin, &mut g.cpu);
            // Check every edge left by the previous race after changing just the targets.
            for i in 0..SITES {
                g.cpu.state_mut().x[0] = (i & 1) as u64;
                assert_eq!(
                    g.run_at(&mut admin, CODE + 16 * i as u64),
                    u64::from(value) + (i & 1) as u64
                );
            }
            admin.flush();
            let start = Barrier::new(WORKERS + 1);
            std::thread::scope(|s| {
                for w in 0..WORKERS {
                    let mut cpu = unsafe { Cpu::new(&g.mmu) };
                    let mut dbt = Dbt::attach(&space, 0).unwrap();
                    let start = &start;
                    s.spawn(move || {
                        start.wait();
                        for j in 0..2 * SITES {
                            let i = (j + w) % SITES;
                            cpu.state_mut().pc = CODE + 16 * i as u64;
                            cpu.state_mut().x[0] = (i & 1) as u64;
                            run_to_svc(&mut dbt, &mut cpu);
                            assert_eq!(cpu.state().x[0], u64::from(value) + (i & 1) as u64);
                        }
                    });
                }
                start.wait();
                for i in 0..12 {
                    if i % 3 == 0 {
                        admin.flush();
                    }
                    space.retire_outside(&[]);
                    admin.invalidate(&g.cpu, CODE, PAGE_SIZE);
                    g.cpu.state_mut().pc = invalidate;
                    run_to_svc(&mut admin, &mut g.cpu);
                }
            });
        }
    }
}

#[test]
fn shared_conditional_batch_skips_private_target_links() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let dst = CODE + 0x100;
        // A subpage range puts a private target within the shared source's pretranslation window.
        space.share(&[DbtSource {
            start: CODE,
            len: 16,
            id: [0; 5],
        }]);
        let mut members: Vec<_> = (1..=2)
            .map(|value| {
                let mut g = Guest::new();
                g.code(CODE, &[cbz_x0(CODE, dst), SVC]);
                g.code(dst, &[movz_x0(value), SVC]);
                let dbt = Dbt::attach(&space, space.new_tag().unwrap()).unwrap();
                (g, dbt, u64::from(value))
            })
            .collect();
        for _ in 0..3 {
            for (g, dbt, value) in &mut members {
                g.cpu.state_mut().x[0] = 0;
                assert_eq!(g.run(dbt), *value);
            }
        }
    }
}

/// Cold same-page conditional branches. Each site installs a main block and two targets.
/// The barriers exclude attachment, MMU setup and destruction from the wall time.
#[test]
fn conditional_translation_contention() {
    use std::sync::Barrier;
    use std::time::Instant;

    let _pool = lock_pool(); // This workload can roll over the global template arena.
    const WORKERS: usize = 6;
    const NPAGES: usize = 96;
    const SITES: usize = NPAGES * 128;
    for (regs, grouped) in [(DbtRegs::Default, false), (DbtRegs::Go, true)] {
        let Some(space) = DbtSpace::new(0, regs) else {
            return;
        };
        let mut pages: Box<[Page]> = (0..NPAGES).map(|_| Page([0; 4096])).collect();
        for (i, site) in pages
            .iter_mut()
            .flat_map(|p| p.0.chunks_exact_mut(32))
            .enumerate()
        {
            let pc = CODE + 32 * i as u64;
            let ops = [
                cbz_x0(pc, pc + 16),
                cbnz_x0(pc + 4, pc + 24),
                SVC,
                SVC,
                movz_x0(i as u16),
                SVC,
                movz_x0(i as u16 + 1),
                SVC,
            ];
            for (out, word) in site.chunks_exact_mut(4).zip(ops) {
                out.copy_from_slice(&word.to_le_bytes());
            }
        }
        if grouped {
            space.share(&[DbtSource {
                start: CODE,
                len: NPAGES as u64 * PAGE_SIZE,
                id: [0; 5],
            }]);
        }
        let spaces = if grouped { WORKERS } else { 1 };
        let mmus: Vec<_> = (0..spaces)
            .map(|_| {
                let mut mmu = Mmu::new();
                // All CPUs and their MMUs are dropped before these immutable code pages.
                let host = NonNull::from(&pages[0]).cast::<u8>();
                unsafe {
                    mmu.map(
                        CODE,
                        host,
                        NPAGES as u64 * PAGE_SIZE,
                        prot::READ | prot::EXEC,
                    )
                    .unwrap()
                };
                mmu
            })
            .collect();
        let ready = Barrier::new(WORKERS + 1);
        let start = Barrier::new(WORKERS + 1);
        std::thread::scope(|s| {
            let mut workers = Vec::new();
            for worker in 0..WORKERS {
                let mut cpu = unsafe { Cpu::new(&mmus[worker % spaces]) };
                let tag = if grouped { space.new_tag().unwrap() } else { 0 };
                let mut dbt = Dbt::attach(&space, tag).unwrap();
                let (ready, start) = (&ready, &start);
                workers.push(s.spawn(move || {
                    ready.wait();
                    start.wait();
                    for i in (worker..SITES).step_by(WORKERS) {
                        cpu.state_mut().pc = CODE + 32 * i as u64;
                        cpu.state_mut().x[0] = (i & 1) as u64;
                        run_to_svc(&mut dbt, &mut cpu);
                        assert_eq!(cpu.state().x[0], (i + (i & 1)) as u64);
                    }
                    Instant::now()
                }));
            }
            ready.wait();
            let begin = Instant::now();
            start.wait();
            let end = workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .max()
                .unwrap();
            eprintln!(
                "{regs:?}: {SITES} conditional sites, {WORKERS} workers, {:?}",
                end - begin
            );
        });
    }
}

#[test]
fn zero_offset_base_elision_and_cold_refill_stub() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();
        let rw = DATA;
        let ro = DATA + 5 * PAGE_SIZE;
        let unmapped = DATA + 6 * PAGE_SIZE;

        // 1. Single imm == 0 loads/stores (including base == x0 and base == sp), M_POST, pair
        //    M_POST, structure M_POST, and grouped g->lo == 0 on cold TLB, warm TLB, and cross-page.
        let pc_single = CODE + 0x200;
        g.code(
            pc_single,
            &[
                0xf940_0001, // ldr x1, [x0]         (imm == 0, base_reg = x0)
                0xf900_0041, // str x1, [x2]         (imm == 0, base_reg = x2)
                0x3940_0043, // ldrb w3, [x2]        (1-byte imm == 0, base_reg = x2)
                0xf940_03e4, // ldr x4, [sp]         (imm == 0, base_reg = SP_HOST, in_granule)
                0xf840_8405, // ldr x5, [x0], #8     (M_POST, base_reg = x0)
                0xa8c1_1c06, // ldp x6, x7, [x0], #16 (pair M_POST, base_reg = x0)
                0x4cdf_7000, // ld1 {v0.16b}, [x0], #16 (structure M_POST)
                0xf940_0000, // ldr x0, [x0]         (Rt == Rn == x0!)
                SVC,
            ],
        );
        for cold in [true, false] {
            if cold {
                g.cpu.tlb_flush();
            }
            let s = g.cpu.state_mut();
            s.x[0] = rw;
            s.x[2] = rw + 0x800;
            s.sp = rw + 0x400;
            s.nzcv = 0xb000_0000;
            let ret = g.run_at(&mut dbt, pc_single);
            let s = g.cpu.state();
            assert_eq!(s.x[1], g.data(0, 0), "{regs:?} cold={cold}");
            assert_eq!(g.data(0, 0x800), g.data(0, 0), "{regs:?} cold={cold}");
            assert_eq!(s.x[3], g.data(0, 0) & 0xff, "{regs:?} cold={cold}");
            assert_eq!(s.x[4], g.data(0, 0x400), "{regs:?} cold={cold}");
            assert_eq!(s.x[5], g.data(0, 0), "{regs:?} cold={cold}");
            assert_eq!(s.x[6], g.data(0, 8), "{regs:?} cold={cold}");
            assert_eq!(s.x[7], g.data(0, 16), "{regs:?} cold={cold}");
            assert_eq!(
                s.v[0],
                [g.data(0, 24), g.data(0, 32)],
                "{regs:?} cold={cold}"
            );
            assert_eq!(ret, g.data(0, 40), "{regs:?} cold={cold}");
            assert_eq!(s.nzcv, 0xb000_0000, "NZCV preserved ({regs:?} cold={cold})");
        }

        // 2. Cross-page imm == 0 access via cold refill stub (data page 0 -> page 1).
        let pc_cross = CODE + 0x260;
        g.code(
            pc_cross,
            &[
                0xf940_0001, // ldr x1, [x0]
                0xf900_0041, // str x1, [x2]
                SVC,
            ],
        );
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[0] = rw + PAGE_SIZE - 4;
            s.x[2] = rw + 2 * PAGE_SIZE - 4;
            s.nzcv = 0x5000_0000;
        }
        g.run_at(&mut dbt, pc_cross);
        let lo = u32::from_le_bytes(
            g.pages[DATA_HOST_PAGES[0]].0[4092..4096]
                .try_into()
                .unwrap(),
        );
        let hi = u32::from_le_bytes(g.pages[DATA_HOST_PAGES[1]].0[0..4].try_into().unwrap());
        let expected_cross = (u64::from(hi) << 32) | u64::from(lo);
        assert_eq!(g.cpu.state().x[1], expected_cross, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, 0x5000_0000, "{regs:?}");

        // 3. Exact fault via cold 6-word refill stub (imm == 0 on unmapped/RO page).
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[0] = unmapped;
            s.x[2] = rw;
            s.nzcv = 0xa000_0000;
            s.pc = pc_cross;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: unmapped,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        assert_eq!(g.cpu.state().pc, pc_cross, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, 0xa000_0000, "{regs:?}");

        // 4. Grouped g->lo == 0 && !base_in_t0 (cold refill + warm hit + R_UNGROUP on RO write).
        let pc_grp = CODE + 0x2a0;
        g.code(
            pc_grp,
            &[
                0xf940_0001, // ldr x1, [x0]
                0xf940_0402, // ldr x2, [x0, #8]
                0xf900_0801, // str x1, [x0, #16]
                SVC,
            ],
        );
        g.cpu.tlb_flush();
        let grp_before = dbt.stats().insns_grouped;
        {
            let s = g.cpu.state_mut();
            s.x[0] = rw + 0x100;
            s.nzcv = 0x3000_0000;
        }
        g.run_at(&mut dbt, pc_grp);
        assert!(dbt.stats().insns_grouped > grp_before, "{regs:?}");
        assert_eq!(g.data(0, 0x110), g.data(0, 0x100), "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, 0x3000_0000, "{regs:?}");

        // Fault on RO page inside g->lo == 0 group: first two loads succeed, third store faults.
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[0] = ro;
            s.pc = pc_grp;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: ro + 16,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        assert_eq!(g.cpu.state().pc, pc_grp + 8, "{regs:?}");
    }
}

#[test]
fn stolen_reg_write_through_cache_and_aliasing() {
    fn run_tier0(
        g: &Guest,
        pc: u64,
        init: impl FnOnce(&mut Cpu),
    ) -> (Exit, [u64; 31], u64, u64, u64) {
        let mut cpu = unsafe { Cpu::new(&g.mmu) };
        init(&mut cpu);
        cpu.state_mut().pc = pc;
        let exit = cpu.run();
        let s = cpu.state();
        (exit, s.x, s.sp, s.nzcv, s.pc)
    }

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let (s0, s1, s2): (u32, u32, u32) = match regs {
            DbtRegs::Default => (16, 17, 26),
            DbtRegs::Go => (21, 22, 23),
        };
        let mut g = Guest::with_data();
        let rw = DATA;
        let unmapped = DATA + 6 * PAGE_SIZE;

        // 1. Stolen-register ALU chains (1, 2, and 3 stolen regs, 32-bit zero-ext, MOVK, BFM,
        //    swapped order, ADR into stolen reg, CBZ/CBNZ on cached stolen reg, and cold refill
        //    with base_reg != T0 clobbering T0 between reads of a cached stolen reg).
        let pc1 = CODE + 0x300;
        let code1 = [
            0x9100_4000 | s0,                          // add xS0, x0, #16
            0xd100_2000 | (s0 << 5) | s1,              // sub xS1, xS0, #8
            0x8b00_0001 | (s1 << 16) | (s0 << 5),      // add x1, xS0, xS1
            0xcb00_0002 | (s0 << 16) | (s1 << 5),      // sub x2, xS1, xS0 (swapped!)
            0x1100_0c00 | (s0 << 5) | s0,              // add wS0, wS0, #3 (32-bit zero-ext!)
            0xf2a0_0240 | s0,                          // movk xS0, #0x12, lsl #16 (reads_rd)
            0x8b00_0000 | (s1 << 16) | (s0 << 5) | s2, // add xS2, xS0, xS1 (3 stolen -> T2)
            0xf940_0063,                               // ldr x3, [x3] (cold refill clobbers T0!)
            0x8b00_0004 | (s2 << 16) | (s0 << 5),      // add x4, xS0, xS2 (must reload cleanly)
            0x1000_0040 | s1,                          // adr xS1, .+8
            0x8b00_0005 | (s1 << 16) | (s1 << 5),      // add x5, xS1, xS1
            0xb400_0040 | s0,                          // cbz xS0, .+8 (not taken)
            0x9100_04a5,                               // add x5, x5, #1
            SVC,
        ];
        g.code(pc1, &code1);
        let init1 = |cpu: &mut Cpu| {
            let s = cpu.state_mut();
            s.x[0] = 0xffff_ffff_0000_0100;
            s.x[3] = rw + 0x100;
            s.nzcv = 0x9000_0000;
        };
        let exp1 = run_tier0(&g, pc1, init1);
        g.cpu.tlb_flush();
        init1(&mut g.cpu);
        g.cpu.state_mut().pc = pc1;
        let got1 = dbt.run(&mut g.cpu);
        assert_eq!(got1, exp1.0, "{regs:?}");
        assert_eq!(g.cpu.state().x, exp1.1, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, exp1.3, "{regs:?}");

        // 2. Memory aliasing on stolen registers: STR s0,[s0], LDR s0,[s0], M_POST writeback,
        //    LDP/STP aliasing with stolen base, and write-through fault precision.
        let pc2 = CODE + 0x380;
        let code2 = [
            0xf900_0000 | (s0 << 5) | s0,              // str xS0, [xS0]
            0xf940_0006 | (s0 << 5),                   // ldr x6, [xS0]
            0xf840_8407 | (s0 << 5),                   // ldr x7, [xS0], #8
            0xa900_0000 | (s1 << 10) | (s0 << 5) | s0, // stp xS0, xS1, [xS0]
            0xa940_0000 | (s0 << 10) | (s0 << 5) | 8,  // ldp x8, xS0, [xS0] (rt2 overwrites base!)
            0x8b00_0009 | (s0 << 16) | (8 << 5),       // add x9, x8, xS0
            0xf940_0000 | (s1 << 5) | s1,              // ldr xS1, [xS1] (overwrites stolen base)
            0x8b00_000a | (s1 << 16) | (s1 << 5),      // add x10, xS1, xS1
            SVC,
        ];
        g.code(pc2, &code2);
        let init2 = |cpu: &mut Cpu| {
            let s = cpu.state_mut();
            s.x[s0 as usize] = rw + 0x200;
            s.x[s1 as usize] = rw + 0x240;
            s.nzcv = 0x6000_0000;
        };
        // Save backing page before Tier 0 mutates it, then restore for Tier 1.
        let saved_page = g.pages[DATA_HOST_PAGES[0]].0;
        let exp2 = run_tier0(&g, pc2, init2);
        let expected_page = g.pages[DATA_HOST_PAGES[0]].0;
        g.pages[DATA_HOST_PAGES[0]].0 = saved_page;
        g.cpu.tlb_flush();
        g.cpu.state_mut().x.fill(0);
        init2(&mut g.cpu);
        g.cpu.state_mut().pc = pc2;
        let got2 = dbt.run(&mut g.cpu);
        assert_eq!(got2, exp2.0, "{regs:?}");
        assert_eq!(g.cpu.state().x, exp2.1, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, exp2.3, "{regs:?}");
        assert_eq!(g.pages[DATA_HOST_PAGES[0]].0, expected_page, "{regs:?}");

        // 3. Write-through guarantee on fault: mutate stolen s0, then immediately fault on [x1].
        let pc3 = CODE + 0x3e0;
        g.code(
            pc3,
            &[
                0x9101_0c00 | (s0 << 5) | s0, // add xS0, xS0, #67
                0xf940_0020,                  // ldr x0, [x1] -> faults!
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[s0 as usize] = 1000;
            s.x[1] = unmapped;
            s.pc = pc3;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: unmapped,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        assert_eq!(
            g.cpu.state().x[s0 as usize],
            1067,
            "write-through before fault ({regs:?})"
        );
        assert_eq!(g.cpu.state().pc, pc3 + 4, "{regs:?}");
    }
}

#[test]
fn const_br_blr_direct_chaining_and_konst_affine() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let stolen: u32 = match regs {
            DbtRegs::Default => 16,
            DbtRegs::Go => 21,
        };
        let mut g = Guest::with_data();

        // Target functions at CODE + 0x500 (returns 0x55) and CODE + 0x540 (adds 7 and RETs).
        let t_br = CODE + 0x500;
        let t_blr = CODE + 0x540;
        g.code(t_br, &[movz_x0(0x55), SVC]);
        g.code(t_blr, &[0x9100_1c00, RET]); // add x0, x0, #7; ret

        // 1. ADR -> SUB imm -> MOV to stolen reg -> BR stolen (constant-target direct chain, 0 lookups).
        //    PC = CODE + 0x480; ADR x1, +0x90 -> CODE + 0x510; SUB x1, x1, #16 -> CODE + 0x500;
        //    MOV xS, x1; BR xS.
        let pc_br = CODE + 0x480;
        let adr_off = ((t_br + 16) - pc_br) as u32;
        let adr_x1 = 0x1000_0001 | ((adr_off & 3) << 29) | (((adr_off >> 2) & 0x7ffff) << 5);
        g.code(
            pc_br,
            &[
                adr_x1,                      // adr x1, t_br + 16
                0xd100_4021,                 // sub x1, x1, #16 (konst tracks SUB imm!)
                0xaa01_03e0 | stolen,        // mov xS, x1      (konst tracks MOV Xd, Xm!)
                0xd61f_0000 | (stolen << 5), // br xS           (direct R_CHAIN_FWD!)
            ],
        );
        let lookups_before = dbt.stats().exits_lookup;
        assert_eq!(g.run_at(&mut dbt, pc_br), 0x55, "{regs:?}");
        assert_eq!(
            dbt.stats().exits_lookup,
            lookups_before,
            "constant BR must chain directly without R_LOOKUP ({regs:?})"
        );

        // 2. ADR x30, t_blr; BLR x30 (tests BLR X30 with konst + emit_call + predicted RET X30).
        let pc_blr = CODE + 0x4a0;
        let blr_off = (t_blr - pc_blr) as u32;
        let adr_x30 = 0x1000_001e | ((blr_off & 3) << 29) | (((blr_off >> 2) & 0x7ffff) << 5);
        g.code(
            pc_blr,
            &[
                adr_x30,     // adr x30, t_blr
                0xd63f_03c0, // blr x30 (constant direct call, overwrites x30 with pc_blr + 8)
                SVC,
            ],
        );
        let lookups_before = dbt.stats().exits_lookup;
        g.cpu.state_mut().x[0] = 35;
        assert_eq!(g.run_at(&mut dbt, pc_blr), 42, "{regs:?}");
        assert_eq!(g.cpu.state().x[30], pc_blr + 8, "{regs:?}");
        assert_eq!(
            dbt.stats().exits_lookup,
            lookups_before,
            "constant BLR must chain directly without R_LOOKUP ({regs:?})"
        );

        // 3. Misaligned constant BR must fall back cleanly to fault (not emit invalid link).
        let pc_mis = CODE + 0x4c0;
        let mis_off = ((t_br + 2) - pc_mis) as u32;
        let adr_mis = 0x1000_0001 | ((mis_off & 3) << 29) | (((mis_off >> 2) & 0x7ffff) << 5);
        g.code(pc_mis, &[adr_mis, 0xd61f_0020]); // adr x1, t_br + 2; br x1
        g.cpu.state_mut().pc = pc_mis;
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: t_br + 2,
                access: Access::Exec,
                kind: FaultKind::Alignment,
            },
            "{regs:?}"
        );

        // 4. Pre-leader ADDS/SUBS (rd < 31) preserves affine alias into following group.
        let pc_aff = CODE + 0x580;
        g.code(
            pc_aff,
            &[
                0xb100_4022, // adds x2, x1, #16 (pre-leader affine alias + sets NZCV)
                0xf100_2023, // subs x3, x1, #8  (pre-leader affine alias + sets NZCV)
                0xf940_0024, // ldr x4, [x1]     (leader)
                0xf940_0045, // ldr x5, [x2]     (grouped via x2 = x1 + 16)
                0xf940_0066, // ldr x6, [x3]     (grouped via x3 = x1 - 8)
                SVC,
            ],
        );
        let grp_before = dbt.stats().insns_grouped;
        g.cpu.state_mut().x[1] = DATA + 0x100;
        g.run_at(&mut dbt, pc_aff);
        assert_eq!(
            dbt.stats().insns_grouped - grp_before,
            2,
            "pre-leader ADDS/SUBS aliases must group ({regs:?})"
        );
        let s = g.cpu.state();
        assert_eq!(s.x[4], g.data(0, 0x100), "{regs:?}");
        assert_eq!(s.x[5], g.data(0, 0x110), "{regs:?}");
        assert_eq!(s.x[6], g.data(0, 0x0f8), "{regs:?}");
        assert_eq!(
            s.nzcv, 0x2000_0000,
            "SUBS non-zero no-borrow sets C=1 ({regs:?})"
        );
    }
}

#[test]
fn lse_exclusives_non_excl_tbi_halfword_align_dczva_and_swar_memops() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let (s0, s1): (u32, u32) = match regs {
            DbtRegs::Default => (16, 17),
            DbtRegs::Go => (21, 22),
        };
        let mut g = Guest::with_data();
        let rw = DATA;

        // 1. Exclusives (1/2/4/8 B STXR + 8 B STXP with stolen & non-stolen regs and cross-tag TBI):
        //    success, contended failure, and monitor mismatch, all preserving NZCV.
        for size in 0u32..4 {
            let pc = CODE + 0x600 + u64::from(size) * 0x40;
            let ldxr = (size << 30) | 0x085f_fc01 | (2 << 5); // ldaxr{b,h,w,x} x1, [x2]
            let stxr_stolen = (size << 30) | 0x0800_fc00 | (s0 << 16) | (3 << 5) | s1; // stlxr wS0, xS1, [x3]
            g.code(pc, &[ldxr, stxr_stolen, SVC]);

            let val_off = 0x40 + (size as usize) * 8;
            let mask = if size == 3 {
                !0u64
            } else {
                (1u64 << (8 << size)) - 1
            };
            let new_val = 0xdead_beef_cafe_babe_u64;
            // Cross-tag TBI success: LDXR with tag 0xaa, STXR with tag 0x55.
            g.cpu.tlb_flush();
            {
                let s = g.cpu.state_mut();
                s.x[2] = (0xaa_u64 << 56) | (rw + val_off as u64);
                s.x[3] = (0x55_u64 << 56) | (rw + val_off as u64);
                s.x[s1 as usize] = new_val;
                s.x[s0 as usize] = 99;
                s.nzcv = 0xb000_0000;
            }
            g.run_at(&mut dbt, pc);
            assert_eq!(
                g.cpu.state().x[s0 as usize],
                0,
                "STXR size={size} ({regs:?})"
            );
            assert_eq!(
                g.data(0, val_off) & mask,
                new_val & mask,
                "size={size} ({regs:?})"
            );
            assert_eq!(g.cpu.state().nzcv, 0xb000_0000, "size={size} ({regs:?})");

            // Monitor mismatch (different address): status = 1, memory unchanged.
            {
                let s = g.cpu.state_mut();
                s.x[2] = rw + val_off as u64;
                s.x[3] = rw + val_off as u64 + 64;
                s.x[s1 as usize] = 0x1111_2222_3333_4444;
                s.nzcv = 0x5000_0000;
            }
            let before_other = g.data(0, val_off + 64);
            g.run_at(&mut dbt, pc);
            assert_eq!(
                g.cpu.state().x[s0 as usize],
                1,
                "mismatch size={size} ({regs:?})"
            );
            assert_eq!(g.data(0, val_off + 64), before_other, "{regs:?}");
            assert_eq!(g.cpu.state().nzcv, 0x5000_0000, "{regs:?}");
        }

        // Contended STXR (memory modified between LDXR and STXR) -> returns status 1.
        let pc_contend = CODE + 0x700;
        g.code(
            pc_contend,
            &[
                0xc85f_fc41, // ldaxr x1, [x2]
                0xf900_0044, // str x4, [x2] (external/concurrent write changes value)
                0xc800_fc45, // stlxr w0, x5, [x2]
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = rw + 0x200;
            s.x[4] = 0x1234_5678_9abc_def0;
            s.x[5] = 0xfeed_face_dead_beef;
            s.nzcv = 0xa000_0000;
        }
        assert_eq!(
            g.run_at(&mut dbt, pc_contend),
            1,
            "contended STXR fails ({regs:?})"
        );
        assert_eq!(g.data(0, 0x200), 0x1234_5678_9abc_def0, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, 0xa000_0000, "{regs:?}");

        // 8-byte pair exclusive (LDAXP/STLXP W, stolen rt/rt2/rs) success + contended failure.
        let pc_pair = CODE + 0x740;
        let ldaxp_w = 0x887f_8000 | (4 << 10) | (2 << 5) | 3; // ldaxp w3, w4, [x2]
        let stlxp_w = 0x8820_8000 | (s0 << 16) | (s1 << 10) | (2 << 5) | s0; // stlxp wS0, wS0, wS1, [x2]
        g.code(pc_pair, &[ldaxp_w, stlxp_w, SVC]);
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[2] = (0x77_u64 << 56) | (rw + 0x280);
            s.x[s0 as usize] = 0x1111_2222_aaaa_bbbb;
            s.x[s1 as usize] = 0x3333_4444_cccc_dddd;
            s.nzcv = 0x9000_0000;
        }
        g.run_at(&mut dbt, pc_pair);
        assert_eq!(
            g.cpu.state().x[s0 as usize],
            0,
            "8B STLXP success ({regs:?})"
        );
        assert_eq!(g.data(0, 0x280), 0xcccc_dddd_aaaa_bbbb, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, 0x9000_0000, "{regs:?}");

        let pc_pair_fail = CODE + 0x760;
        g.code(
            pc_pair_fail,
            &[
                ldaxp_w,
                0xf900_0045, // str x5, [x2]
                stlxp_w,
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.x[2] = rw + 0x280;
            s.x[5] = 0x5555_6666_7777_8888;
            s.x[s0 as usize] = 0x1234;
            s.x[s1 as usize] = 0x5678;
            s.nzcv = 0x3000_0000;
        }
        g.run_at(&mut dbt, pc_pair_fail);
        assert_eq!(
            g.cpu.state().x[s0 as usize],
            1,
            "contended 8B STLXP fails ({regs:?})"
        );
        assert_eq!(g.data(0, 0x280), 0x5555_6666_7777_8888, "{regs:?}");
        assert_eq!(g.cpu.state().nzcv, 0x3000_0000, "{regs:?}");

        // 2. Non-exclusive LDAR/STLR with TBI tag and halfword (bytes == 2) tbnz alignment fault.
        let pc_ldar = CODE + 0x7a0;
        g.code(
            pc_ldar,
            &[
                0x489f_fc41, // stlrh w1, [x2]
                0x48df_fc40, // ldarh w0, [x2]
                SVC,
            ],
        );
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[1] = 0xbeef;
            s.x[2] = (0xc3_u64 << 56) | (rw + 0x302);
            s.nzcv = 0x7000_0000;
        }
        assert_eq!(
            g.run_at(&mut dbt, pc_ldar),
            0xbeef,
            "TBI STLRH/LDARH ({regs:?})"
        );
        assert_eq!(g.cpu.state().nzcv, 0x7000_0000, "{regs:?}");

        // Odd address must trigger halfword alignment fault via 1-insn tbnz #0.
        {
            let s = g.cpu.state_mut();
            s.x[2] = rw + 0x303;
            s.pc = pc_ldar;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: rw + 0x303,
                access: Access::Write,
                kind: FaultKind::Alignment,
            },
            "{regs:?}"
        );
        assert_eq!(g.cpu.state().pc, pc_ldar, "{regs:?}");

        // 3. DC ZVA with in_granule = true: unaligned pointer inside 64 B block zeroes exact 64 B.
        let pc_zva = CODE + 0x7e0;
        g.code(pc_zva, &[0xd50b_7420, SVC]); // dc zva, x0
        g.pages[DATA_HOST_PAGES[0]].0[0x500..0x580].fill(0x5a);
        g.cpu.tlb_flush();
        {
            let s = g.cpu.state_mut();
            s.x[0] = rw + 0x51d; // unaligned offset within [0x500, 0x540)
            s.nzcv = 0xc000_0000;
        }
        g.run_at(&mut dbt, pc_zva);
        assert!(
            g.pages[DATA_HOST_PAGES[0]].0[0x500..0x540]
                .iter()
                .all(|&b| b == 0),
            "{regs:?}"
        );
        assert!(
            g.pages[DATA_HOST_PAGES[0]].0[0x540..0x580]
                .iter()
                .all(|&b| b == 0x5a),
            "{regs:?}"
        );
        assert_eq!(g.cpu.state().nzcv, 0xc000_0000, "{regs:?}");

        // 4. emit_mov_const fast paths (MOVZ, MOVN, 64-bit logical bitmask ORR, and multi-word
        //    fallback) via ADR/ADRP into both non-stolen and stolen registers, preserving NZCV.
        let pc_const = CODE + 0x800; // CODE = 0x1_0000 -> pc_const = 0x1_0800
        let enc_adr = |rd: u32, off: i64| -> u32 {
            let u = off as u64;
            0x1000_0000 | (((u & 3) as u32) << 29) | ((((u >> 2) & 0x7ffff) as u32) << 5) | rd
        };
        let enc_adrp = |rd: u32, pages: i64| -> u32 {
            let u = pages as u64;
            0x9000_0000 | (((u & 3) as u32) << 29) | ((((u >> 2) & 0x7ffff) as u32) << 5) | rd
        };
        let const_code = [
            enc_adr(0, -(pc_const as i64)),                // 0 (MOVZ 0)
            enc_adr(1, -(pc_const as i64 + 4) - 1),        // ~0 (MOVN #0)
            enc_adr(2, -(pc_const as i64 + 8) - 0x1235),   // ~0x1234 (MOVN #0x1234, hw=0)
            enc_adrp(3, -0x10010),                         // 0xffff_ffff_0000_0000 (ORR bitmask!)
            enc_adrp(4, 0x0ffef),                          // 0x0000_0000_ffff_f000 (ORR bitmask!)
            enc_adrp(s0, -0x10010),                        // stolen rd: 0xffff_ffff_0000_0000
            enc_adrp(s1, -0x00020), // stolen rd: 0xffff_ffff_ffff_0000 (MOVN)
            enc_adr(5, -(pc_const as i64 + 28) - 0x12345), // multi-word fallback
            SVC,
        ];
        g.code(pc_const, &const_code);
        let mut t0_cpu = unsafe { Cpu::new(&g.mmu) };
        t0_cpu.state_mut().pc = pc_const;
        t0_cpu.state_mut().nzcv = 0xe000_0000;
        assert!(matches!(t0_cpu.run(), Exit::Svc { imm: 0 }));
        g.cpu.state_mut().nzcv = 0xe000_0000;
        g.run_at(&mut dbt, pc_const);
        for r in [0usize, 1, 2, 3, 4, 5, s0 as usize, s1 as usize] {
            assert_eq!(
                g.cpu.state().x[r],
                t0_cpu.state().x[r],
                "emit_mov_const reg x{r} ({regs:?})"
            );
        }
        assert_eq!(g.cpu.state().nzcv, 0xe000_0000, "{regs:?}");

        // 5. SWAR memchr (no x7 spill) & strlen (no x6 spill) preserve x3..x7 and NZCV across
        //    8-byte word hit, byte-tail hit, not-found, and 1-insn 0x0101... / enc_and_80s paths.
        let pc_memchr = CODE + 0x840;
        let pc_strlen = CODE + 0x880;
        let pc_call = CODE + 0x8c0;
        g.code(pc_memchr, &[movz_x0(0x7777), RET]);
        g.code(pc_strlen, &[movz_x0(0x7777), RET]);
        dbt.space().set_memops(&[
            DbtMemop {
                pc: pc_memchr,
                kind: MEMOP_MEMCHR,
                reserved: 0,
            },
            DbtMemop {
                pc: pc_strlen,
                kind: MEMOP_STRLEN,
                reserved: 0,
            },
        ]);
        // Warm TLB for DATA page 0 first, then call memchr and strlen via BL.
        let bl_memchr =
            0x9400_0000 | ((((pc_memchr as i64 - (pc_call + 4) as i64) >> 2) as u32) & 0x3ff_ffff);
        let bl_strlen =
            0x9400_0000 | ((((pc_strlen as i64 - (pc_call + 16) as i64) >> 2) as u32) & 0x3ff_ffff);
        g.code(
            pc_call,
            &[
                0xf940_0009, // ldr x9, [x0] (warms 4 KiB read TLB)
                bl_memchr,   // x0 = memchr(x0, x1, x2)
                0xaa00_03ea, // mov x10, x0
                0xaa08_03e0, // mov x0, x8
                bl_strlen,   // x0 = strlen(x8)
                SVC,
            ],
        );
        // Place "abcdefghijklmnopq\0" (len 17: 2 SWAR words + 1 tail byte) at DATA + 0x600.
        let buf = rw + 0x600;
        g.pages[DATA_HOST_PAGES[0]].0[0x600..0x612].copy_from_slice(b"abcdefghijklmnopq\0");
        let sentinels = [
            0x1111_0003u64,
            0x2222_0004,
            0x3333_0005,
            0x4444_0006,
            0x5555_0007,
        ];
        for (needle, limit, exp_chr) in [
            (b'k' as u64, 32u64, buf + 10), // word hit
            (b'q' as u64, 17u64, buf + 16), // byte-tail hit
            (b'z' as u64, 18u64, 0u64),     // not found within n
        ] {
            let s = g.cpu.state_mut();
            s.x[0] = buf;
            s.x[1] = needle;
            s.x[2] = limit;
            s.x[3..8].copy_from_slice(&sentinels);
            s.x[8] = buf;
            s.nzcv = 0xd000_0000;
            let len = g.run_at(&mut dbt, pc_call);
            let s = g.cpu.state();
            assert_eq!(s.x[10], exp_chr, "memchr needle={needle} ({regs:?})");
            assert_eq!(len, 17, "strlen ({regs:?})");
            assert_eq!(&s.x[3..8], &sentinels, "x3..x7 preserved ({regs:?})");
            assert_eq!(s.nzcv, 0xd000_0000, "NZCV preserved ({regs:?})");
        }
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn same_page_constant_address_grouping_coalesces_and_respects_boundaries() {
    fn enc_adrp(rd: u32, pc: u64, target: u64) -> u32 {
        let delta = (((target & !0xfff) as i64) - ((pc & !0xfff) as i64)) >> 12;
        let d = delta as u32;
        0x9000_0000 | ((d & 3) << 29) | (((d >> 2) & 0x7ffff) << 5) | rd
    }
    fn enc_adr(rd: u32, pc: u64, target: u64) -> u32 {
        let d = ((target as i64) - (pc as i64)) as u32;
        0x1000_0000 | ((d & 3) << 29) | (((d >> 2) & 0x7ffff) << 5) | rd
    }
    fn enc_ldr_lit_x(rt: u32, pc: u64, target: u64) -> u32 {
        let disp = (((target as i64) - (pc as i64)) >> 2) as u32;
        0x5800_0000 | ((disp & 0x7ffff) << 5) | rt
    }

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let (s1, s2) = match regs {
            DbtRegs::Default => (16u32, 17u32),
            DbtRegs::Go => (21u32, 22u32),
        };

        // Subtest A: Same-page constant accesses across distinct ADRP/ADD/SUB/MOV bases,
        // negative offset relative to leader, write permission propagation (write |= !m.load),
        // stolen Rt/Rt2 pair, and T2 reload across an intervening non-constant load.
        let pc_a = CODE + 0xb00;
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        let prog_a = [
            enc_adrp(0, pc_a, DATA),       // x0 = DATA
            0x9101_0000,                   // add x0, x0, #64 (DATA+64)
            0xf940_0003,                   // ldr x3, [x0, #0]  (leader @ DATA+64)
            0xd100_8001,                   // sub x1, x0, #32   (DATA+32)
            0xf900_0023,                   // str x3, [x1, #0]  (grouped @ -32, write!)
            enc_adrp(2, pc_a + 20, DATA),  // x2 = DATA (fresh unrelated reg!)
            0xaa02_03e4,                   // mov x4, x2        (DATA)
            0xa940_0080 | (s2 << 10) | s1, // ldp xS1, xS2, [x4, #0] (grouped @ -64!)
            0xf940_0125,                   // ldr x5, [x9, #0]  (non-const, clobbers T2)
            0x9104_0086,                   // add x6, x4, #256  (DATA+256)
            0xf940_04c7,                   // ldr x7, [x6, #8]  (grouped @ +200, reload!)
            0xf940_0000,                   // ldr x0, [x0, #0]  (grouped @ 0, kills x0)
            0xf940_0048,                   // ldr x8, [x2, #16] (grouped @ -48, x2 alive!)
            SVC,
        ];
        for g in [&mut g_t1, &mut g_t0] {
            g.code(pc_a, &prog_a);
            let s = g.cpu.state_mut();
            s.x[9] = DATA + PAGE_SIZE;
            s.nzcv = 0x5000_0000;
            s.pc = pc_a;
        }
        assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            g_t1.cpu.state().x,
            g_t0.cpu.state().x,
            "Subtest A x ({regs:?})"
        );
        assert_eq!(g_t1.cpu.state().nzcv, 0x5000_0000);
        assert_eq!(
            g_t1.data(0, 32),
            g_t0.data(0, 32),
            "Subtest A store ({regs:?})"
        );
        assert_eq!(
            dbt.stats().insns_grouped,
            5,
            "all 5 same-page constant members must coalesce ({regs:?})"
        );
        assert_eq!(dbt.stats().ungrouped, 0);

        // Subtest B: M_LITERAL + ADR/ADRP on the SAME read-only code page coalesce under one check,
        // while cross-page constant accesses (page 0 offset 4088 and page 1 offset 0) do NOT
        // coalesce across the 4 KiB boundary.
        let pc_b = CODE + 0xc00;
        let lit0 = CODE + 0xd00;
        let lit1 = CODE + 0xd08;
        let lit2 = CODE + 0xd10;
        let prog_b = [
            enc_ldr_lit_x(3, pc_b, lit0),       // ldr x3, lit0 (M_LITERAL leader)
            enc_ldr_lit_x(4, pc_b + 4, lit1),   // ldr x4, lit1 (M_LITERAL grouped #1)
            enc_adr(5, pc_b + 8, lit2),         // adr x5, lit2
            0xf940_00a6,                        // ldr x6, [x5] (konst grouped #2)
            enc_ldr_lit_x(s1, pc_b + 16, lit1), // ldr xS1, lit1 (stolen Rt grouped #3)
            SVC,
        ];
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        for g in [&mut g_t1, &mut g_t0] {
            g.code(pc_b, &prog_b);
            g.code(
                lit0,
                &[
                    0x1122_3344,
                    0x5566_7788,
                    0x99aa_bbcc,
                    0xddee_ff00,
                    0x1357_9bdf,
                    0x2468_ace0,
                ],
            );
            g.cpu.state_mut().pc = pc_b;
        }
        assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            g_t1.cpu.state().x,
            g_t0.cpu.state().x,
            "Subtest B ({regs:?})"
        );
        assert_eq!(
            dbt.stats().insns_grouped,
            3,
            "M_LITERAL + ADR constant loads on same page must coalesce ({regs:?})"
        );

        // Cross-page check: DATA + 4088 (page 0) and DATA + 4096 (page 1) via separate ADRP regs
        // must NOT coalesce across the 4 KiB page boundary!
        let pc_cross = CODE + 0xc80;
        let prog_cross = [
            enc_adrp(0, pc_cross, DATA),            // x0 = DATA (page 0)
            enc_adrp(1, pc_cross + 4, DATA + 4096), // x1 = DATA + 4096 (page 1)
            0xf947_fc03,                            // ldr x3, [x0, #4088]
            0xf940_0024,                            // ldr x4, [x1, #0]
            SVC,
        ];
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        for g in [&mut g_t1, &mut g_t0] {
            g.code(pc_cross, &prog_cross);
            g.cpu.state_mut().pc = pc_cross;
        }
        assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
        assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
        assert_eq!(g_t1.cpu.state().x, g_t0.cpu.state().x);
        assert_eq!(
            dbt.stats().insns_grouped,
            0,
            "constant accesses on different 4 KiB pages must never coalesce ({regs:?})"
        );
        assert_eq!(dbt.stats().ungrouped, 0);

        // Subtest C: Write permission propagation on a read-only page behind a skipped branch
        // triggers R_UNGROUP cleanly without a false write fault, then ungroups after 2 strikes.
        let pc_ro = CODE + 0xd80;
        let prog_ro = [
            enc_ldr_lit_x(3, pc_ro, lit0), // leader: read from RO code page
            cbz_x0(pc_ro + 4, pc_ro + 16), // if x0 == 0 skip the RO store
            enc_adr(4, pc_ro + 8, lit0),   // adr x4, lit0
            0xf900_0083,                   // str x3, [x4] (grouped -> write = true!)
            SVC,
        ];
        let mut g_t1 = Guest::with_data();
        let mut g_t0 = Guest::with_data();
        let mut dbt = Dbt::with_regs(regs).expect("tier 1");
        for g in [&mut g_t1, &mut g_t0] {
            g.code(pc_ro, &prog_ro);
            g.code(lit0, &[0xdead_beef, 0xcafe_babe]);
        }
        for (expected_ungrouped, expected_interp) in [(0, 1), (1, 2), (1, 2)] {
            for g in [&mut g_t1, &mut g_t0] {
                g.cpu.state_mut().x[0] = 0;
                g.cpu.state_mut().x[3] = 0;
                g.cpu.state_mut().pc = pc_ro;
            }
            assert_eq!(g_t0.cpu.run(), Exit::Svc { imm: 0 });
            assert_eq!(dbt.run(&mut g_t1.cpu), Exit::Svc { imm: 0 });
            assert_eq!(g_t1.cpu.state().x, g_t0.cpu.state().x);
            assert_eq!(
                (dbt.stats().ungrouped, dbt.stats().exits_interp),
                (expected_ungrouped, expected_interp),
                "skipped RO store in constant group must recover via R_UNGROUP ({regs:?})"
            );
        }
    }
}

#[test]
fn tier0_base_defined_matches_interp() {
    if !Dbt::is_supported() {
        return;
    }
    unsafe extern "C" {
        fn appine_dbt_tier0_base_defined(insn: u32) -> bool;
    }

    enum Mode {
        /// `dbt_tier0_base_defined(insn)` must never return true when Tier 0 returns UNDEF.
        Sound,
        /// `dbt_tier0_base_defined(insn)` must exactly equal Tier 0 definedness.
        Exact,
        /// `dbt_tier0_base_defined(insn)` must equal this exact boolean (and stay sound).
        Expect(bool),
    }

    let mmu = Mmu::new();
    let mut cpu = unsafe { Cpu::new(&mmu) };
    let mut check = |insn: u32, mode: Mode| {
        let base = unsafe { appine_dbt_tier0_base_defined(insn) };
        cpu.state_mut().pc = 0x1000;
        cpu.state_mut().sp = 0x1000;
        let tier0_def = !matches!(cpu.exec_insn(insn), Some(Exit::Undefined { .. }));
        if base {
            assert!(
                tier0_def,
                "dbt_tier0_base_defined returned true for Tier 0 UNDEF insn {insn:#010x}"
            );
        }
        match mode {
            Mode::Sound => {}
            Mode::Exact => assert_eq!(
                base, tier0_def,
                "dbt_tier0_base_defined mismatch for insn {insn:#010x} (tier0_def={tier0_def})"
            ),
            Mode::Expect(expected) => assert_eq!(
                base, expected,
                "dbt_tier0_base_defined unexpected result for insn {insn:#010x} (tier0_def={tier0_def})"
            ),
        }
    };

    // dp_imm (bits 28:25 = 100x): logical immediate (g=4), SBFM/BFM/UBFM (g=6), EXTR (g=7), reserved (g=3).
    for sf in 0..=1u32 {
        for opc in 0..=3u32 {
            // g = 3 (reserved / MTE / CSSC): must stay false.
            check(
                (sf << 31) | (opc << 29) | (0b100_011 << 23),
                Mode::Expect(false),
            );
            for n in 0..=1u32 {
                // g = 4: AND/ORR/EOR/ANDS (immediate)
                for imms in 0..64u32 {
                    for immr in [0u32, 1, 31, 32, 63] {
                        let insn = (sf << 31)
                            | (opc << 29)
                            | (0b100_100 << 23)
                            | (n << 22)
                            | (immr << 16)
                            | (imms << 10)
                            | (1 << 5)
                            | 2;
                        check(insn, Mode::Exact);
                    }
                }
                // g = 6: SBFM/BFM/UBFM (exhaustive over all 65,536 (sf, opc, n, immr, imms))
                for immr in 0..64u32 {
                    for imms in 0..64u32 {
                        let insn = (sf << 31)
                            | (opc << 29)
                            | (0b100_110 << 23)
                            | (n << 22)
                            | (immr << 16)
                            | (imms << 10)
                            | (3 << 5)
                            | 4;
                        check(insn, Mode::Exact);
                    }
                }
                // g = 7: EXTR (exhaustive over sf, op21, N, o0, imms)
                for o0 in 0..=1u32 {
                    for imms in 0..64u32 {
                        let insn = (sf << 31)
                            | (opc << 29)
                            | (0b100_111 << 23)
                            | (n << 22)
                            | (o0 << 21)
                            | (2 << 16)
                            | (imms << 10)
                            | (1 << 5);
                        check(insn, Mode::Exact);
                    }
                }
            }
        }
    }

    // dp_reg (bits 28:25 = 0xd): ADC/SBC, CCMP/CCMN, CSEL, 2-src (excl. CRC32), 1-src, 3-src.
    for sf in 0..=1u32 {
        for op in 0..=1u32 {
            for s in 0..=1u32 {
                let prefix = (sf << 31) | (op << 30) | (s << 29) | (0xd << 25);
                // op2 = 0: ADC/ADCS/SBC/SBCS (imm6 == 0) vs FlagM RMIF/SETF8/SETF16 (imm6 != 0)
                for imm6 in 0..64u32 {
                    let insn = prefix | (2 << 16) | (imm6 << 10) | (1 << 5) | 0xd;
                    check(insn, Mode::Expect(imm6 == 0));
                }
                // op2 = 2: CCMN/CCMP (reg & imm)
                for cond in [0u32, 5, 14, 15] {
                    for o11 in 0..=1u32 {
                        for o10 in 0..=1u32 {
                            for o4 in 0..=1u32 {
                                let insn = prefix
                                    | (2 << 21)
                                    | (3 << 16)
                                    | (cond << 12)
                                    | (o11 << 11)
                                    | (o10 << 10)
                                    | (1 << 5)
                                    | (o4 << 4)
                                    | 0x5;
                                check(insn, Mode::Exact);
                            }
                        }
                    }
                }
                // op2 = 4: CSEL/CSINC/CSINV/CSNEG
                for o11 in 0..=1u32 {
                    for o10 in 0..=1u32 {
                        let insn = prefix | (4 << 21) | (2 << 16) | (o11 << 11) | (o10 << 10);
                        check(insn, Mode::Exact);
                    }
                }
                // op2 = 6: 2-src (UDIV/SDIV/LSLV/LSRV/ASRV/RORV; CRC32 must stay false) & 1-src
                for rm in [0u32, 1, 16, 31] {
                    for opc in 0..64u32 {
                        let insn = prefix | (6 << 21) | (rm << 16) | (opc << 10) | (1 << 5);
                        let is_crc32 = op == 0 && s == 0 && (0x10..=0x17).contains(&opc);
                        check(
                            insn,
                            if is_crc32 {
                                Mode::Expect(false)
                            } else {
                                Mode::Exact
                            },
                        );
                    }
                }
                // Unallocated op2 = 1, 3, 5, 7
                for op2 in [1u32, 3, 5, 7] {
                    check(prefix | (op2 << 21), Mode::Expect(false));
                }
                // op2 = 8..15: 3-source (MADD/MSUB/SMADDL/SMSUBL/SMULH/UMADDL/UMSUBL/UMULH)
                for op31 in 0..8u32 {
                    for o0 in 0..=1u32 {
                        for ra in [0u32, 17, 31] {
                            let insn = prefix
                                | ((8 | op31) << 21)
                                | (2 << 16)
                                | (o0 << 15)
                                | (ra << 10)
                                | (1 << 5);
                            check(insn, Mode::Exact);
                        }
                    }
                }
            }
        }
    }

    // Randomized fuzz across all op groups verifying zero false positives against Tier 0.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u32 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as u32
    };
    let hot_tops = [0x4u32, 0x5, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd];
    for i in 0..150_000u32 {
        let mut insn = next_u32();
        if i % 4 != 0 {
            let top = hot_tops[(i as usize) % hot_tops.len()];
            insn = (insn & !(0xf << 25)) | (top << 25);
        }
        check(insn, Mode::Sound);
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn nogroup_bloom_covers_cross_page_span_without_blocking_unrelated_pages() {
    // Place a failing grouped leader within 32 bytes of the end of page 0 so NOGROUP_SPAN (256 B)
    // extends into page 1. Both page 0 and page 1 must hit the nogroup Bloom filter while a
    // far PC on page 1 and an unrelated mapped page continue grouping normally.
    let _pool = lock_pool();
    let mut g = Guest::with_data();
    let mut dbt = Dbt::new().unwrap();

    let leader_pc = CODE + PAGE_SIZE - 32;
    let next_page_pc = CODE + PAGE_SIZE;
    let far_page1_pc = CODE + PAGE_SIZE + 0x400;

    // Crosses from DATA page 2 to non-adjacent host DATA page 3, triggering R_UNGROUP.
    g.code(leader_pc, &[LDR_X0_X2, LDR_X1_X2_8, SVC]);
    g.code(next_page_pc, &[LDR_X0_X2, LDR_X1_X2_8, SVC]);
    g.code(far_page1_pc, &[LDR_X0_X2, LDR_X1_X2_8, SVC]);

    // Map an unrelated 3rd code page at CODE + 2 * PAGE_SIZE (absent from nogroup_bloom).
    let mut page2 = Box::new(Page([0; 4096]));
    let insns = [LDR_X0_X2, LDR_X1_X2_8, SVC];
    for (i, w) in insns.iter().enumerate() {
        page2.0[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    let unrelated_page_pc = CODE + 2 * PAGE_SIZE;
    unsafe {
        g.mmu
            .map(
                unrelated_page_pc,
                NonNull::new(page2.0.as_mut_ptr()).unwrap(),
                PAGE_SIZE,
                prot::READ | prot::EXEC,
            )
            .unwrap();
    }

    // Two R_UNGROUP strikes record leader_pc in nogroup[] and set both page 0 and page 1 bloom bits.
    g.cpu.state_mut().x[2] = before_page(3, 8);
    let _ = g.run_at(&mut dbt, leader_pc);
    g.cpu.state_mut().x[2] = before_page(3, 8);
    let _ = g.run_at(&mut dbt, leader_pc);
    assert_eq!(dbt.stats().ungrouped, 1);

    // Page 1 start (within NOGROUP_SPAN of leader_pc) must NOT group.
    g.cpu.state_mut().x[2] = DATA;
    let grouped_before = dbt.stats().insns_grouped;
    let _ = g.run_at(&mut dbt, next_page_pc);
    assert_eq!(
        dbt.stats().insns_grouped,
        grouped_before,
        "next_page_pc within NOGROUP_SPAN of cross-page leader must not group"
    );

    // Later on page 1 (outside NOGROUP_SPAN) must still group.
    let _ = g.run_at(&mut dbt, far_page1_pc);
    assert!(
        dbt.stats().insns_grouped > grouped_before,
        "far_page1_pc outside NOGROUP_SPAN must still group"
    );

    // Unrelated page 2 (not in nogroup_bloom) must still group.
    let grouped_mid = dbt.stats().insns_grouped;
    let _ = g.run_at(&mut dbt, unrelated_page_pc);
    assert!(
        dbt.stats().insns_grouped > grouped_mid,
        "unrelated page must still group"
    );
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn forward_cond_folding_groups_and_join_meets() {
    let _pool = lock_pool();
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g = Guest::with_data();
        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        // 1. Dominating group on x2 spanning a folded CBZ (on stolen x27/x26) + non-dominating
        //    group on x3 inside the skipped arm (must not leak past join into x8 load).
        let stolen = match regs {
            DbtRegs::Default => 27u32,
            DbtRegs::Go => 26u32,
        };
        let p1 = CODE;
        g.code(
            p1,
            &[
                0xf940_0040, // ldr x0, [x2]
                cbz_x(p1 + 4, p1 + 20, stolen),
                0xf940_0064, // ldr x4, [x3]
                0xf940_0465, // ldr x5, [x3, #8]
                0xf940_0446, // ldr x6, [x2, #8]
                0xf940_0847, // ldr x7, [x2, #16]
                0xf940_0868, // ldr x8, [x3, #16]
                SVC,
            ],
        );
        // Taken path (xStolen == 0): x3 points to DATA+0x100, never accessed at +0/+8, only +16.
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA;
            s.x[3] = DATA + 0x100;
            s.x[stolen as usize] = 0;
            s.x[4] = 0xdead;
            s.x[6] = 0xbeef;
        }
        let b0 = dbt.stats();
        let _ = g.run_at(&mut dbt, p1);
        assert_eq!(
            dbt.stats().blocks - b0.blocks,
            1,
            "folded into 1 block ({regs:?})"
        );
        assert!(dbt.stats().insns_grouped > b0.insns_grouped, "{regs:?}");
        {
            let s = g.cpu.state();
            assert_eq!(s.x[0], g.data(0, 0), "{regs:?}");
            assert_eq!(s.x[4], 0xdead, "skipped arm must not run ({regs:?})");
            assert_eq!(s.x[6], 0xbeef, "skipped arm must not run ({regs:?})");
            assert_eq!(s.x[7], g.data(0, 16), "{regs:?}");
            assert_eq!(s.x[8], g.data(0, 0x110), "{regs:?}");
        }
        // Not-taken path (xStolen == 1): runs skipped arm and join point in the same block.
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA;
            s.x[3] = DATA + 0x100;
            s.x[stolen as usize] = 1;
        }
        let b1 = dbt.stats();
        let _ = g.run_at(&mut dbt, p1);
        assert_eq!(
            dbt.stats().blocks,
            b1.blocks,
            "reused single block ({regs:?})"
        );
        {
            let s = g.cpu.state();
            assert_eq!(s.x[4], g.data(0, 0x100), "{regs:?}");
            assert_eq!(s.x[5], g.data(0, 0x108), "{regs:?}");
            assert_eq!(s.x[6], g.data(0, 8), "{regs:?}");
            assert_eq!(s.x[7], g.data(0, 16), "{regs:?}");
            assert_eq!(s.x[8], g.data(0, 0x110), "{regs:?}");
        }

        // 2. Alias-offset divergence meet: `add x2, x2, #16` inside skipped arm must kill x2
        //    from the group at the join point so taken and fallthrough read different offsets.
        let p2 = CODE + 0x100;
        let tbnz_x1_0 = |from: u64, to: u64| -> u32 {
            let off = ((to as i64 - from as i64) >> 2) as u32 & 0x3fff;
            0x3700_0001 | (off << 5)
        };
        g.code(
            p2,
            &[
                0xf940_0040,                // ldr x0, [x2]
                tbnz_x1_0(p2 + 4, p2 + 12), // tbnz w1, #0, p2+12
                0x9100_4042,                // add x2, x2, #16
                0xf940_0043,                // ldr x3, [x2] (DATA if taken, DATA+16 if not)
                SVC,
            ],
        );
        g.cpu.state_mut().x[2] = DATA;
        g.cpu.state_mut().x[1] = 1; // taken -> x2 stays DATA
        let _ = g.run_at(&mut dbt, p2);
        assert_eq!(g.cpu.state().x[3], g.data(0, 0), "taken offset ({regs:?})");
        g.cpu.state_mut().x[2] = DATA;
        g.cpu.state_mut().x[1] = 0; // not taken -> x2 becomes DATA+16
        let _ = g.run_at(&mut dbt, p2);
        assert_eq!(
            g.cpu.state().x[3],
            g.data(0, 16),
            "fallthrough offset ({regs:?})"
        );

        // 3. SP alignment meet: checking SP inside a skipped arm must NOT elide SP alignment
        //    checking at the join point when the branch skips the check.
        let p3 = CODE + 0x200;
        g.code(
            p3,
            &[
                cbz_x(p3, p3 + 8, 1), // cbz x1, p3+8
                0xf940_03e0,          // ldr x0, [sp]  (checks SP only on not-taken path!)
                0xf940_03e2,          // ldr x2, [sp]  (join: MUST still check SP on taken path!)
                SVC,
            ],
        );
        // First run aligned not-taken path to translate, then misaligned taken path must fault.
        g.cpu.state_mut().sp = DATA;
        g.cpu.state_mut().x[1] = 1;
        let _ = g.run_at(&mut dbt, p3);
        g.cpu.state_mut().sp = DATA + 8; // misaligned SP!
        g.cpu.state_mut().x[1] = 0; // skips first SP check
        g.cpu.state_mut().pc = p3;
        assert!(
            matches!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    kind: FaultKind::StackAlignment,
                    ..
                }
            ),
            "misaligned SP on taken path must fault ({regs:?})"
        );
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn forward_ifelse_b_and_dead_terminator_continuation() {
    let _pool = lock_pool();
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut g = Guest::with_data();
        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        // 1. Classic if/else diamond with unconditional forward B + dominating group on x2.
        let p1 = CODE;
        g.code(
            p1,
            &[
                0xf940_0040, // ldr x0, [x2]
                cbz_x(p1 + 4, p1 + 20, 1),
                0xf940_0443,         // ldr x3, [x2, #8]
                0xd280_0164,         // mov x4, #11
                b(p1 + 16, p1 + 28), // b merge
                0xf940_0843,         // ldr x3, [x2, #16]
                0xd280_02c4,         // mov x4, #22
                0xf940_0c45,         // ldr x5, [x2, #24]
                SVC,
            ],
        );
        let b0 = dbt.stats();
        g.cpu.state_mut().x[2] = DATA;
        g.cpu.state_mut().x[1] = 1; // then arm
        let _ = g.run_at(&mut dbt, p1);
        assert_eq!(
            dbt.stats().blocks - b0.blocks,
            1,
            "if/else folded into 1 block ({regs:?})"
        );
        assert_eq!(g.cpu.state().x[3], g.data(0, 8), "{regs:?}");
        assert_eq!(g.cpu.state().x[4], 11, "{regs:?}");
        assert_eq!(g.cpu.state().x[5], g.data(0, 24), "{regs:?}");

        g.cpu.state_mut().x[2] = DATA;
        g.cpu.state_mut().x[1] = 0; // else arm
        let b1 = dbt.stats();
        let _ = g.run_at(&mut dbt, p1);
        assert_eq!(
            dbt.stats().blocks,
            b1.blocks,
            "else arm reused same block ({regs:?})"
        );
        assert_eq!(g.cpu.state().x[3], g.data(0, 16), "{regs:?}");
        assert_eq!(g.cpu.state().x[4], 22, "{regs:?}");
        assert_eq!(g.cpu.state().x[5], g.data(0, 24), "{regs:?}");

        // 2. Dead-fallthrough RET guard: fast path skips over `ret` in the SAME block with x2
        //    group surviving across dead RET; early-return path executes `ret` to `ret_pad`.
        let p2 = CODE + 0x100;
        let ret_pad = CODE + 0x180;
        g.code(ret_pad, &[SVC]);
        g.code(
            p2,
            &[
                0xf940_0040,                // ldr x0, [x2]
                cbnz_x(p2 + 4, p2 + 16, 1), // cbnz x1, p2+16 (fast path)
                0xd280_0c60,                // mov x0, #99
                0xd65f_03c0,                // ret (dead-fallthrough terminator!)
                0xf940_0443,                // ldr x3, [x2, #8] (fast path, grouped with p2+0!)
                SVC,
            ],
        );
        let b2 = dbt.stats();
        g.cpu.state_mut().x[2] = DATA;
        g.cpu.state_mut().x[1] = 1; // fast path skips ret
        g.cpu.state_mut().x[30] = ret_pad;
        let _ = g.run_at(&mut dbt, p2);
        assert_eq!(
            dbt.stats().blocks - b2.blocks,
            1,
            "dead RET continued in 1 block ({regs:?})"
        );
        assert!(dbt.stats().insns_grouped > b2.insns_grouped, "{regs:?}");
        assert_eq!(g.cpu.state().x[0], g.data(0, 0), "{regs:?}");
        assert_eq!(g.cpu.state().x[3], g.data(0, 8), "{regs:?}");

        // Early-return path takes `ret` to `ret_pad`.
        g.cpu.state_mut().x[2] = DATA;
        g.cpu.state_mut().x[1] = 0;
        g.cpu.state_mut().x[30] = ret_pad;
        let _ = g.run_at(&mut dbt, p2);
        assert_eq!(g.cpu.state().x[0], 99, "{regs:?}");
        assert_eq!(g.cpu.state().pc, ret_pad + 4, "{regs:?}");
    }
}

#[test]
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn cross_page_straight_line_block_grouping_invalidation_and_ungroup() {
    let _pool = lock_pool();
    appine_engine::install_fault_guard();
    let mut g = Guest::with_data();
    let mut dbt = Dbt::new().unwrap();

    // Straddle the 4 KiB page boundary between CODE page 0 and CODE page 1.
    let entry = CODE + PAGE_SIZE - 12;
    let p1 = CODE + PAGE_SIZE;
    g.code(
        entry,
        &[
            0xf940_0040, // ldr x0, [x2]
            cbz_x(entry + 4, p1 + 4, 1),
            0x9100_0484, // add x4, x4, #1
        ],
    );
    g.code(
        p1,
        &[
            0x9100_0884, // add x4, x4, #2
            0xf940_0443, // ldr x3, [x2, #8]
            SVC,
        ],
    );

    let b0 = dbt.stats();
    g.cpu.state_mut().x[2] = DATA;
    g.cpu.state_mut().x[1] = 0; // taken across page boundary
    g.cpu.state_mut().x[4] = 10;
    let _ = g.run_at(&mut dbt, entry);
    assert_eq!(
        dbt.stats().blocks - b0.blocks,
        1,
        "merged across page boundary"
    );
    assert!(
        dbt.stats().insns_grouped > b0.insns_grouped,
        "grouped across page boundary"
    );
    assert_eq!(g.cpu.state().x[0], g.data(0, 0));
    assert_eq!(g.cpu.state().x[3], g.data(0, 8));
    assert_eq!(g.cpu.state().x[4], 10);

    // Export and prewarm `.dbt` image containing the non-fast-loop cross-page block.
    let src = DbtSource {
        start: CODE,
        len: 2 * PAGE_SIZE,
        id: [0x11, 0x22, 0x33, 0x44, 0x55],
    };
    let img = dbt.space().export_source(&src, None, 1, 0).unwrap();
    let space2 = DbtSpace::new(0, DbtRegs::Default).unwrap();
    assert!(space2.prewarm_source(&g.mmu, &src, &img).unwrap() >= 1);

    // Content-based invalidation on page 1 MUST retire the cross-page block starting on page 0.
    g.code(p1, &[0x9100_2884]); // change `add x4, x4, #2` -> `add x4, x4, #10`
    dbt.invalidate(&g.cpu, p1, PAGE_SIZE);
    g.cpu.state_mut().x[2] = DATA;
    g.cpu.state_mut().x[1] = 1; // fallthrough executes both page0+0xffc (+1) and page1+0x0 (+10)
    g.cpu.state_mut().x[4] = 10;
    let _ = g.run_at(&mut dbt, entry);
    assert_eq!(
        g.cpu.state().x[4],
        21,
        "page-1 rewrite must invalidate cross-page block"
    );

    // R_UNGROUP on a leader located on page 1 inside a cross-page block starting on page 0 must
    // retire the cross-page block and disable grouping on retranslation.
    let entry2 = CODE + PAGE_SIZE - 8;
    g.code(entry2, &[0x9100_0484, 0x9100_0484]); // 2x add x4, x4, #1 on page 0
    g.code(p1, &[LDR_X0_X2, LDR_X1_X2_8, SVC]); // failing group leader at p1 (page 1!)
    dbt.invalidate(&g.cpu, CODE, 2 * PAGE_SIZE);
    g.cpu.state_mut().x[2] = before_page(3, 8);
    let _ = g.run_at(&mut dbt, entry2);
    g.cpu.state_mut().x[2] = before_page(3, 8);
    let _ = g.run_at(&mut dbt, entry2);
    assert_eq!(dbt.stats().ungrouped, 1, "page-1 leader ungrouped");
    let g_after = dbt.stats().insns_grouped;
    g.cpu.state_mut().x[2] = DATA;
    let _ = g.run_at(&mut dbt, entry2);
    assert_eq!(
        dbt.stats().insns_grouped,
        g_after,
        "cross-page block must be retranslated ungrouped after page-1 leader strikes"
    );
}

#[test]
fn group_max_128_multireg_cache_join_preserve_and_anchor() {
    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let Some(mut dbt) = Dbt::with_regs(regs) else {
            return;
        };
        let mut g = Guest::with_data();

        // 1. >32-member single group (GROUP_MAX = 128): 50 loads from x2 summed into x0.
        let p1 = CODE;
        let mut code1 = Vec::new();
        for i in 0u32..50 {
            code1.push(0xf940_0041 | (i << 10)); // ldr x1, [x2, #(i*8)]
            code1.push(0x8b01_0000); // add x0, x0, x1
        }
        code1.push(SVC);
        g.code(p1, &code1);
        let b1 = dbt.stats();
        g.cpu.state_mut().x[0] = 0;
        g.cpu.state_mut().x[2] = DATA;
        let sum = g.run_at(&mut dbt, p1);
        let exp: u64 = (0..50usize)
            .map(|i| g.data(0, i * 8))
            .fold(0u64, u64::wrapping_add);
        assert_eq!(sum, exp, "50-member group sum ({regs:?})");
        assert_eq!(
            dbt.stats().insns_grouped - b1.insns_grouped,
            49,
            "all 50 loads must coalesce into 1 group ({regs:?})"
        );

        // 2. Four interleaved groups (exercising {T2, T1, T0} hits, LRU eviction, stolen-reg
        //    promotion, and group-completion slot release).
        let stolen = match regs {
            DbtRegs::Default => 27u32,
            DbtRegs::Go => 23u32,
        };
        let p2 = CODE + 0x200;
        g.code(
            p2,
            &[
                0xf940_0045,                  // ldr x5, [x2, #0]   (G0 leader)
                0xf940_0066,                  // ldr x6, [x3, #0]   (G1 leader)
                0xf940_0087,                  // ldr x7, [x4, #0]   (G2 leader)
                0xf940_0128,                  // ldr x8, [x9, #0]   (G3 leader)
                0xf940_0445,                  // ldr x5, [x2, #8]   (G0 -> T1)
                0xf940_0466,                  // ldr x6, [x3, #8]   (G1 -> T0)
                0xf940_0487,                  // ldr x7, [x4, #8]   (G2 -> LRU evict)
                0xf940_0528,                  // ldr x8, [x9, #8]   (G3 -> LRU evict)
                0xf940_0840 | stolen,         // ldr xStolen, [x2, #16] (G0: needs T2 promotion!)
                0xf940_0866,                  // ldr x6, [x3, #16]  (G1)
                0xf940_0887,                  // ldr x7, [x4, #16]  (G2)
                0x8b00_00a5 | (stolen << 16), // add x5, x5, xStolen (uses stolen reg)
                0xf940_0c4a,                  // ldr x10, [x2, #24] (G0 last)
                0xf940_0c6b,                  // ldr x11, [x3, #24] (G1 last)
                0xf940_0c8c,                  // ldr x12, [x4, #24] (G2 last)
                0xf940_0d2d,                  // ldr x13, [x9, #24] (G3 last)
                SVC,
            ],
        );
        let b2 = dbt.stats();
        {
            let s = g.cpu.state_mut();
            s.x[2] = DATA;
            s.x[3] = DATA + 0x100;
            s.x[4] = DATA + 0x200;
            s.x[9] = DATA + 0x300;
        }
        let _ = g.run_at(&mut dbt, p2);
        assert_eq!(dbt.stats().insns_grouped - b2.insns_grouped, 11, "{regs:?}");
        {
            let s = g.cpu.state();
            assert_eq!(s.x[5], g.data(0, 8).wrapping_add(g.data(0, 16)), "{regs:?}");
            assert_eq!(s.x[6], g.data(0, 0x110), "{regs:?}");
            assert_eq!(s.x[7], g.data(0, 0x210), "{regs:?}");
            assert_eq!(s.x[8], g.data(0, 0x308), "{regs:?}");
            assert_eq!(s.x[10], g.data(0, 24), "{regs:?}");
            assert_eq!(s.x[11], g.data(0, 0x118), "{regs:?}");
            assert_eq!(s.x[12], g.data(0, 0x218), "{regs:?}");
            assert_eq!(s.x[13], g.data(0, 0x318), "{regs:?}");
        }

        // 3. Folded forward joins: (A) non-clobbering diamond (spill=false), (B) one-arm clobber
        //    diamond (meets to reload), (C) dead-fallthrough clobbering arm before join.
        let p3 = CODE + 0x300;
        let ret_pad = CODE + 0x3c0;
        g.code(ret_pad, &[SVC]);
        g.code(
            p3,
            &[
                0xf940_0040,                 // 0: ldr x0, [x2, #0]
                cbz_x(p3 + 4, p3 + 12, 1),   // 1: cbz x1, +3 (non-clobbering skip)
                0x9100_0400,                 // 2: add x0, x0, #1
                0xf940_0445,                 // 3: ldr x5, [x2, #8] (join A, T2 preserved!)
                cbz_x(p3 + 16, p3 + 24, 3),  // 4: cbz x3, +6 (skips clobbering memop)
                0xf940_0086,                 // 5: ldr x6, [x4, #0] (clobbers T2 in fallthrough!)
                0xf940_0847,                 // 6: ldr x7, [x2, #16] (join B, must reload!)
                cbnz_x(p3 + 28, p3 + 40, 8), // 7: cbnz x8, +10 (skips dead-RET clobber arm)
                0xf940_0486,                 // 8: ldr x6, [x4, #8] (clobbers T2 in dead arm)
                0xd65f_03c0,                 // 9: ret (dead-fallthrough terminator)
                0xf940_0c49,                 // 10: ldr x9, [x2, #24] (join C, restored from #7)
                SVC,
            ],
        );
        for &(x1, x3) in &[(0u64, 0u64), (1, 0), (0, 1), (1, 1)] {
            {
                let s = g.cpu.state_mut();
                s.x[1] = x1;
                s.x[2] = DATA;
                s.x[3] = x3;
                s.x[4] = DATA + 0x100;
                s.x[6] = 0xdead;
                s.x[8] = 1;
                s.x[30] = ret_pad;
            }
            let _ = g.run_at(&mut dbt, p3);
            let s = g.cpu.state();
            assert_eq!(
                s.x[0],
                g.data(0, 0).wrapping_add(x1),
                "{regs:?} ({x1},{x3})"
            );
            assert_eq!(s.x[5], g.data(0, 8), "{regs:?} ({x1},{x3})");
            assert_eq!(
                s.x[6],
                if x3 != 0 { g.data(0, 0x100) } else { 0xdead },
                "{regs:?} ({x1},{x3})"
            );
            assert_eq!(s.x[7], g.data(0, 16), "{regs:?} ({x1},{x3})");
            assert_eq!(s.x[9], g.data(0, 24), "{regs:?} ({x1},{x3})");
        }
        // Also test the dead-RET early return arm.
        {
            let s = g.cpu.state_mut();
            s.x[1] = 0;
            s.x[2] = DATA;
            s.x[3] = 0;
            s.x[4] = DATA + 0x100;
            s.x[8] = 0;
            s.x[30] = ret_pad;
        }
        let _ = g.run_at(&mut dbt, p3);
        assert_eq!(g.cpu.state().x[6], g.data(0, 0x108), "{regs:?}");
        assert_eq!(g.cpu.state().pc, ret_pad + 4, "{regs:?}");

        // 4. High-offset LDP group anchoring (sp + #0x240..#0x270 via affine alias x11 interleaved
        //    with x2: raw offsets > 504 exceed 64-bit LDP imm7, so anchoring at g->lo = 0x240
        //    makes every LDP encode directly without scratch ADD).
        let p4 = CODE + 0x400;
        g.code(
            p4,
            &[
                0x9109_03eb, // add x11, sp, #0x240
                0xf941_23ec, // ldr x12, [sp, #0x240]    (SP leader, lo = 0x240!)
                0xf940_0041, // ldr x1, [x2, #0]         (G1 leader)
                0xa941_1965, // ldp x5, x6, [x11, #16]   (SP + 0x250 -> off0=0x250 > 504, anchored=0x10!)
                0xf940_0443, // ldr x3, [x2, #8]         (G1 member)
                0xa942_2167, // ldp x7, x8, [x11, #32]   (SP + 0x260 -> off0=0x260 > 504, anchored=0x20!)
                0xf940_0844, // ldr x4, [x2, #16]        (G1 member)
                0xa943_2969, // ldp x9, x10, [x11, #48]  (SP + 0x270 -> off0=0x270 > 504, anchored=0x30!)
                SVC,
            ],
        );
        let b4 = dbt.stats();
        {
            let s = g.cpu.state_mut();
            s.sp = DATA;
            s.x[2] = DATA + 0x100;
        }
        let _ = g.run_at(&mut dbt, p4);
        assert_eq!(dbt.stats().insns_grouped - b4.insns_grouped, 5, "{regs:?}");
        {
            let s = g.cpu.state();
            assert_eq!(s.x[12], g.data(0, 0x240), "{regs:?}");
            assert_eq!(s.x[5], g.data(0, 0x250), "{regs:?}");
            assert_eq!(s.x[6], g.data(0, 0x258), "{regs:?}");
            assert_eq!(s.x[7], g.data(0, 0x260), "{regs:?}");
            assert_eq!(s.x[8], g.data(0, 0x268), "{regs:?}");
            assert_eq!(s.x[9], g.data(0, 0x270), "{regs:?}");
            assert_eq!(s.x[10], g.data(0, 0x278), "{regs:?}");
            assert_eq!(s.x[1], g.data(0, 0x100), "{regs:?}");
            assert_eq!(s.x[3], g.data(0, 0x108), "{regs:?}");
            assert_eq!(s.x[4], g.data(0, 0x110), "{regs:?}");
        }
    }
}

#[test]
fn rodata_constant_folding_watchpoint_and_revocation() {
    use appine_engine::{UnshareResult, WATCH_LOAD, trim_dbt_pool};
    if !Dbt::is_supported() {
        return;
    }
    let _guard = lock_pool();

    const RO_VA: u64 = 0x5000_0000;
    const RO2_VA: u64 = 0x5000_1000;
    const TEXT_VA: u64 = 0x5002_0000; // +0x20000 above RO_VA (within ADRP range)

    // Helper: encode ADRP Xd, target_page from `pc`.
    let adrp = |rd: u32, pc: u64, target: u64| -> u32 {
        let delta = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
        let imm = (delta as u32) & 0x1f_ffff;
        0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5) | rd
    };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        trim_dbt_pool();
        let mut ro_page = Box::new(Page([0; 4096]));
        let mut ro2_page = Box::new(Page([0; 4096]));
        let mut text_page = Box::new(Page([0; 4096]));

        ro_page.0[0x00..0x08].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        ro_page.0[0x08..0x10].copy_from_slice(&0x99aa_bbcc_ddee_ff00u64.to_le_bytes());
        ro_page.0[0x10..0x18].copy_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
        ro_page.0[0x18..0x1c].copy_from_slice(&0x8000_1234u32.to_le_bytes());
        ro_page.0[0x1c..0x1e].copy_from_slice(&0x8123u16.to_le_bytes());
        ro_page.0[0x1e] = 0xfe;
        ro_page.0[0x20..0x28].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
        ro2_page.0[0x00..0x08].copy_from_slice(&0x5555_6666_7777_8888u64.to_le_bytes());

        let stolen = if matches!(regs, DbtRegs::Default) {
            16u32
        } else {
            21u32
        };

        let prog: Vec<u32> = vec![
            adrp(0, TEXT_VA, RO_VA),
            0x3dc0_0000,          // ldr q0, [x0, #0]
            0xfd40_0001,          // ldr d1, [x0, #0]
            0xbd40_0002,          // ldr s2, [x0, #0]
            0xf940_0801,          // ldr x1, [x0, #0x10]
            0xb940_1802,          // ldr w2, [x0, #0x18]
            0xb980_1803,          // ldrsw x3, [x0, #0x18]
            0x7940_3804,          // ldrh w4, [x0, #0x1c]
            0x7980_3805,          // ldrsh x5, [x0, #0x1c]
            0x79c0_3806,          // ldrsh w6, [x0, #0x1c]
            0x3940_7807,          // ldrb w7, [x0, #0x1e]
            0x3980_7808,          // ldrsb x8, [x0, #0x1e]
            0x39c0_7809,          // ldrsb w9, [x0, #0x1e]
            0xf940_1000 | stolen, // ldr x<stolen>, [x0, #0x20]
            0xf940_081f,          // ldr xzr, [x0, #0x10]
            0x3dc0_0003,          // ldr q3, [x0, #0]
            SVC,
        ];
        for (i, w) in prog.iter().enumerate() {
            text_page.0[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                RO_VA,
                NonNull::new(ro_page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ,
            )
            .unwrap();
            mmu.map(
                RO2_VA,
                NonNull::new(ro2_page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ,
            )
            .unwrap();
            mmu.map(
                TEXT_VA,
                NonNull::new(text_page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
        }

        // Reference execution on Tier 0.
        let mut ref_cpu = unsafe { Cpu::new(&mmu) };
        ref_cpu.state_mut().pc = TEXT_VA;
        assert_eq!(ref_cpu.run(), Exit::Svc { imm: 0 });

        // Tier 1 with RO_VA registered in ro_sources.
        let ro_src = DbtSource {
            start: RO_VA,
            len: 4096,
            id: [7, 100, 0, 1234, 0x30000],
        };
        let ro2_src = DbtSource {
            start: RO2_VA,
            len: 4096,
            id: [7, 101, 0, 5678, 4096],
        };
        let space = DbtSpace::new(0x7c01, regs).unwrap();
        assert_eq!(space.set_ro_sources(&[ro_src]), UnshareResult::Ok);
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");

        // Bit-exact equivalence against Tier 0 for all registers (GPR + stolen + SIMD).
        for r in 0..10 {
            assert_eq!(cpu.state().x[r], ref_cpu.state().x[r], "{regs:?} x{r}");
        }
        assert_eq!(
            cpu.state().x[stolen as usize],
            ref_cpu.state().x[stolen as usize],
            "{regs:?} stolen x{stolen}"
        );
        for v in 0..4 {
            assert_eq!(cpu.state().v[v], ref_cpu.state().v[v], "{regs:?} v{v}");
        }

        // Verify folding actually occurred: mutating ro_page while ro_src is still active is
        // invisible to the folded literal pool until revocation.
        ro_page.0[0x10..0x18].copy_from_slice(&0xaaaa_bbbb_cccc_ddddu64.to_le_bytes());
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[1],
            0xdead_beef_cafe_babe,
            "{regs:?}: folded rodata must serve the compile-time literal"
        );

        // Growing ro_sources (adding ro2_src while keeping ro_src) must NOT request a flush.
        assert_eq!(space.set_ro_sources(&[ro_src, ro2_src]), UnshareResult::Ok);

        // Arming a hardware watchpoint on the folded .rodata address must still trap precisely
        // via the force_nwatch guard on the already-translated block.
        cpu.state_mut()
            .set_hw_debug(&[], &[(RO_VA + 0x10, RO_VA + 0x18, WATCH_LOAD)]);
        cpu.tlb_flush();
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(
            dbt.run(&mut cpu),
            Exit::Fault {
                addr: RO_VA + 0x10,
                access: Access::Read,
                kind: FaultKind::Watchpoint,
            },
            "{regs:?}: watchpoint on folded rodata must fire precisely"
        );
        cpu.state_mut().set_hw_debug(&[], &[]);

        // Revoking ro_src after a block folded from it surgically retires folded blocks in place
        // (without a full cache flush), so the next run retranslates and observes the new value.
        assert_eq!(space.set_ro_sources(&[ro2_src]), UnshareResult::Ok);
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(dbt.stats().flushes, 0, "{regs:?}");
        assert_eq!(
            cpu.state().x[1],
            0xaaaa_bbbb_cccc_dddd,
            "{regs:?}: post-revocation run must observe updated rodata"
        );

        // Pool reuse: re-fold on a keyed space, return to pool, then verify both warm reuse
        // (matching set_ro_sources -> 0 flushes) and safe flush (omitted set_ro_sources -> flush).
        drop(dbt);
        drop(space);
        trim_dbt_pool();
        ro_page.0[0x10..0x18].copy_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes());
        let text_src = DbtSource {
            start: TEXT_VA,
            len: 4096,
            id: [7, 100, 0x10000, 1234, 0x30000],
        };
        let pool_key = 0x7c99_0000 + regs as u64;
        {
            let sp = DbtSpace::new(pool_key, regs).unwrap();
            assert_eq!(sp.set_ro_sources(&[ro_src]), UnshareResult::Ok);
            let mut d1 = Dbt::attach(&sp, 0).unwrap();
            cpu.tlb_flush();
            cpu.state_mut().pc = TEXT_VA;
            assert_eq!(d1.run(&mut cpu), Exit::Svc { imm: 0 });
            assert_eq!(cpu.state().x[1], 0x1111_2222_3333_4444);
            sp.set_sources(&[text_src]);
        }
        // Reuse 1: matching set_ro_sources keeps warm pooled translation with 0 flushes.
        {
            let sp = DbtSpace::new(pool_key, regs).unwrap();
            sp.trust(&[text_src]);
            assert_eq!(sp.set_ro_sources(&[ro_src]), UnshareResult::Ok);
            let mut d2 = Dbt::attach(&sp, 0).unwrap();
            cpu.tlb_flush();
            cpu.state_mut().pc = TEXT_VA;
            assert_eq!(d2.run(&mut cpu), Exit::Svc { imm: 0 });
            assert_eq!(
                d2.stats().flushes,
                0,
                "{regs:?}: matching ro_sources reuses pooled block"
            );
            assert_eq!(
                d2.stats().blocks,
                0,
                "{regs:?}: warm pool hit without retranslation"
            );
            assert_eq!(cpu.state().x[1], 0x1111_2222_3333_4444);
            sp.set_sources(&[text_src]);
        }
        // Reuse 2: next user does NOT call set_ro_sources and changed ro_page -> dbt_recheck flushes.
        ro_page.0[0x10..0x18].copy_from_slice(&0x9999_8888_7777_6666u64.to_le_bytes());
        {
            let sp = DbtSpace::new(pool_key, regs).unwrap();
            sp.trust(&[text_src]);
            let mut d3 = Dbt::attach(&sp, 0).unwrap();
            cpu.tlb_flush();
            cpu.state_mut().pc = TEXT_VA;
            assert_eq!(d3.run(&mut cpu), Exit::Svc { imm: 0 });
            assert_eq!(
                d3.stats().flushes,
                1,
                "{regs:?}: pooled space with ro_folded must flush if ro_sources not verified"
            );
            assert_eq!(cpu.state().x[1], 0x9999_8888_7777_6666);
        }
    }
    trim_dbt_pool();
}

#[test]
fn large_block_1023_fwd_branches_and_groups() {
    use appine_engine::trim_dbt_pool;
    let _guard = lock_pool();
    if Dbt::new().is_none() {
        return;
    }
    appine_engine::install_fault_guard();
    // Build a 360-insn straight-line block with 45 forward conditional branches (45 unique joins,
    // exceeding the old 32-branch/32-join and 256-insn limits) plus 140 same-base loads/stores
    // (exceeding the old GROUP_MAX=128 limit).
    let mut prog: Vec<u32> = Vec::new();
    // 45 diamonds: cbz x0, +2; add x1, x1, #1; add x2, x2, #1 (join)
    for _ in 0..45 {
        prog.push(0xb400_0040); // cbz x0, +8 (+2 insns)
        prog.push(0x9100_0421); // add x1, x1, #1
        prog.push(0x9100_0442); // add x2, x2, #1
    }
    // 140 same-base stores & loads on x3 (DATA): str x2, [x3, #off]; ldr x4, [x3, #off]
    for i in 0..70u32 {
        let off = (i * 8) & 0x3ff;
        prog.push(0xf900_0062 | ((off / 8) << 10)); // str x2, [x3, #off]
        prog.push(0xf940_0064 | ((off / 8) << 10)); // ldr x4, [x3, #off]
    }
    // Pad with 90 arithmetic insns to cross >360 total insns.
    prog.extend(std::iter::repeat_n(0x9100_0484, 90)); // add x4, x4, #1
    prog.push(SVC);
    assert!(prog.len() > 350 && prog.len() < 1023);

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        trim_dbt_pool();
        let mut g = Guest::with_data();
        g.code(CODE, &prog);
        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        for cond in [0u64, 1u64] {
            let mut ref_g = Guest::with_data();
            ref_g.code(CODE, &prog);
            ref_g.cpu.state_mut().x[0] = cond;
            ref_g.cpu.state_mut().x[1] = 0;
            ref_g.cpu.state_mut().x[2] = 0;
            ref_g.cpu.state_mut().x[3] = DATA;
            ref_g.cpu.state_mut().pc = CODE;
            assert_eq!(ref_g.cpu.run(), Exit::Svc { imm: 0 });

            g.cpu.state_mut().x[0] = cond;
            g.cpu.state_mut().x[1] = 0;
            g.cpu.state_mut().x[2] = 0;
            g.cpu.state_mut().x[3] = DATA;
            g.cpu.state_mut().pc = CODE;
            assert_eq!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 }, "{regs:?}");
            assert_eq!(g.cpu.state().x[1], ref_g.cpu.state().x[1], "{regs:?}");
            assert_eq!(g.cpu.state().x[2], ref_g.cpu.state().x[2], "{regs:?}");
            assert_eq!(g.cpu.state().x[4], ref_g.cpu.state().x[4], "{regs:?}");
        }
        assert_eq!(
            dbt.stats().blocks,
            1,
            "{regs:?}: 360-insn block with 45 forward joins must translate as 1 block"
        );
        assert!(
            dbt.stats().insns_grouped >= 135,
            "{regs:?}: GROUP_MAX=256 must coalesce >128 same-base accesses (got {})",
            dbt.stats().insns_grouped
        );
    }
    trim_dbt_pool();
}

fn movz_x(rd: u32, imm: u16) -> u32 {
    0xd280_0000 | ((imm as u32) << 5) | rd
}

fn b_rel(op: u32, from: u64, to: u64) -> u32 {
    op | branch_offset(from, to, 0x03ff_ffff)
}

fn write_page_words(page: &mut Page, off: usize, words: &[u32]) {
    for (i, w) in words.iter().enumerate() {
        page.0[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

#[test]
fn fp_entry_skip_across_chains_call_pad_retire_and_revive() {
    use appine_engine::trim_dbt_pool;
    let _guard = lock_pool();
    if Dbt::new().is_none() {
        return;
    }
    appine_engine::install_fault_guard();

    // Layout:
    //   CODE + 0x000 (non-FP entry): mov x1, #5; b CODE+0x040 (non-FP -> FP)
    //   CODE + 0x040 (FP loop):      add v0.2d, v0.2d, v1.2d; subs x1, x1, #1; b.ne CODE+0x040;
    //                                b CODE+0x080 (FP -> FP forward)
    //   CODE + 0x080 (FP caller):    add v0.2d, v0.2d, v1.2d; bl CODE+0x0c0 (callee does SVC!);
    //                                add v0.2d, v0.2d, v1.2d (landing pad MUST NOT skip fp_loaded!);
    //                                svc #0
    //   CODE + 0x0c0 (callee):       svc #0; ret x30 (clears dbt_fp_loaded via SVC exit, returns
    //                                without touching FP!)
    let add_v0_v1 = 0x4ee1_8400u32; // add v0.2d, v0.2d, v1.2d
    let subs_x1_1 = 0xf100_0421u32; // subs x1, x1, #1
    let bne_back2 = 0x54ff_ffc1u32; // b.ne -8 (-2 insns)

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        trim_dbt_pool();
        let mut g = Guest::new();
        g.code(
            CODE,
            &[movz_x(1, 5), b_rel(0x1400_0000, CODE + 4, CODE + 0x40)],
        );
        g.code(
            CODE + 0x40,
            &[
                add_v0_v1,
                subs_x1_1,
                bne_back2,
                b_rel(0x1400_0000, CODE + 0x4c, CODE + 0x80),
            ],
        );
        g.code(
            CODE + 0x80,
            &[
                add_v0_v1,
                b_rel(0x9400_0000, CODE + 0x84, CODE + 0xc0),
                add_v0_v1,
                SVC,
            ],
        );
        g.code(CODE + 0xc0, &[SVC, RET]);

        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        // Run twice: first cold (links), second warm (exercises linked FP->FP backward/forward
        // skips AND post-SVC call landing pad reload of v0!).
        for pass in 0..3 {
            if pass == 2 {
                // Exercise retirement + parking + revival of FP-entry blocks!
                dbt.invalidate(&g.cpu, CODE, PAGE_SIZE);
            }
            g.cpu.state_mut().pc = CODE;
            g.cpu.state_mut().v[0] = [10, 20];
            g.cpu.state_mut().v[1] = [1, 2];
            // First SVC is inside callee at CODE+0xc0 (after 5 loop adds + 1 pre-BL add = +6).
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Svc { imm: 0 },
                "{regs:?} pass {pass}"
            );
            assert_eq!(g.cpu.state().pc, CODE + 0xc4);
            assert_eq!(g.cpu.state().v[0], [16, 32], "{regs:?} pass {pass} pre-ret");
            // Mutate v0 while outside Tier 1 (as a signal/syscall handler could) to prove the
            // call return landing pad MUST reload v0..v31 from cpu->v instead of skipping fp_loaded!
            g.cpu.state_mut().v[0] = [100, 200];
            // Resume at ret_x30 -> returns to CODE+0x88 (landing pad) -> add v0, v0, v1 -> SVC!
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Svc { imm: 0 },
                "{regs:?} pass {pass}"
            );
            assert_eq!(g.cpu.state().pc, CODE + 0x90);
            assert_eq!(
                g.cpu.state().v[0],
                [101, 202],
                "{regs:?} pass {pass}: call landing pad must reload dbt_fp_loaded after callee SVC"
            );
        }
    }
    trim_dbt_pool();
}

#[test]
fn same_file_immutable_leaf_bl_inlining_tamper_ungroup_and_revocation() {
    use appine_engine::{UnshareResult, trim_dbt_pool};
    let _guard = lock_pool();
    if Dbt::new().is_none() {
        return;
    }
    appine_engine::install_fault_guard();

    const TEXT_VA: u64 = 0x2000_0000; // 2 pages: page 0 = callers, page 1 = callees
    const DATA_A: u64 = 0x3000_0000;
    const DATA_B: u64 = 0x3000_1000; // non-contiguous host page for R_UNGROUP test
    const STACK_VA: u64 = 0x4000_0000;
    let add_v0_v1 = 0x4ee1_8400u32;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        trim_dbt_pool();
        let mut text0 = Box::new(Page([0; 4096]));
        let mut text1 = Box::new(Page([0; 4096]));
        let mut data_a = Box::new(Page([0; 4096]));
        let mut data_b = Box::new(Page([0; 4096]));
        let mut stack_page = Box::new(Page([0; 4096]));

        data_a.0[0xff8..0x1000].copy_from_slice(&0x1111_2222u64.to_le_bytes());
        data_b.0[0x000..0x008].copy_from_slice(&0x3333_4444u64.to_le_bytes());

        // Callee 1 at TEXT_VA + 0x1000: tiny leaf (<= 8 insns, <= 1 memop), does NOT write x30.
        //   add x0, x0, #7; ret
        let callee_tiny = TEXT_VA + 0x1000;
        // Callee 2 at TEXT_VA + 0x1100: SIMD/FP leaf (>= 16 FP insns), saves/restores x30 on
        //   [sp, #0], also loads [x5, #0] and [x5, #8] (grouped across pages to test R_UNGROUP!),
        //   and has an internal forward branch.
        let callee_fp = TEXT_VA + 0x1100;
        // Tamper target at TEXT_VA + 0x1400: mov x0, #999; svc #0
        let tamper_tgt = TEXT_VA + 0x1400;

        write_page_words(&mut text1, 0x000, &[0x9100_1c00, RET]); // add x0, x0, #7; ret

        let mut fp_body: Vec<u32> = vec![
            0xf900_03fe, // str x30, [sp, #0]
            0xf940_00a6, // ldr x6, [x5, #0]
            0xf940_04a7, // ldr x7, [x5, #8]  (groups with x6; fails across scattered host pages!)
            0xb400_0042, // cbz x2, +8 (internal forward branch over tamper store)
            0xf900_03e2, // str x2, [sp, #0]  (tampers saved x30 when x2 != 0!)
        ];
        fp_body.extend(std::iter::repeat_n(add_v0_v1, 16));
        fp_body.push(0xf940_03fe); // ldr x30, [sp, #0]
        fp_body.push(RET);
        write_page_words(&mut text1, 0x100, &fp_body);
        write_page_words(&mut text1, 0x400, &[movz_x(0, 999), SVC]);

        // Caller 1 at TEXT_VA + 0x000: has a conditional branch jumping PAST the BL (must NOT
        // fold into the inlined callee!), then BL callee_tiny, then SVC.
        //   0x00: cbnz x1, +12 (jumps to 0x0c -> mov x0, #55; svc)
        //   0x04: bl callee_tiny
        //   0x08: svc #0
        //   0x0c: mov x0, #55
        //   0x10: svc #0
        write_page_words(
            &mut text0,
            0x000,
            &[
                0xb500_0061, // cbnz x1, +12 (0x0c)
                b_rel(0x9400_0000, TEXT_VA + 0x04, callee_tiny),
                SVC,
                movz_x(0, 55),
                SVC,
            ],
        );

        // Caller 2 at TEXT_VA + 0x100: BL callee_fp; add x0, x6, x7; svc #0
        write_page_words(
            &mut text0,
            0x100,
            &[
                b_rel(0x9400_0000, TEXT_VA + 0x100, callee_fp),
                0x8b07_00c0, // add x0, x6, x7
                SVC,
            ],
        );

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                TEXT_VA,
                NonNull::new(text0.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                TEXT_VA + 4096,
                NonNull::new(text1.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                DATA_A,
                NonNull::new(data_a.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
            mmu.map(
                DATA_B,
                NonNull::new(data_b.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
            mmu.map(
                STACK_VA,
                NonNull::new(stack_page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }

        let text_src = DbtSource {
            start: TEXT_VA,
            len: 8192,
            id: [9, 200, 0, 4242, 8192],
        };
        let space = DbtSpace::new(0x9d00 + regs as u64, regs).unwrap();
        space.set_immutable_sources(&[text_src]);
        assert_eq!(space.set_ro_sources(&[text_src]), UnshareResult::Ok);
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };

        // 1. Caller 1 taken branch past BL (x1 = 1 -> must NOT jump into callee_tiny!).
        cpu.state_mut().pc = TEXT_VA;
        cpu.state_mut().x[0] = 10;
        cpu.state_mut().x[1] = 1;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[0],
            55,
            "{regs:?}: caller branch past BL must not fold into callee"
        );

        // 2. Caller 1 not-taken branch -> executes inlined tiny leaf!
        cpu.state_mut().pc = TEXT_VA;
        cpu.state_mut().x[0] = 10;
        cpu.state_mut().x[1] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[0],
            17,
            "{regs:?}: tiny leaf BL inlining result"
        );
        assert_eq!(
            cpu.state().x[30],
            TEXT_VA + 8,
            "{regs:?}: architectural x30 preserved"
        );

        // 3. Caller 2 -> executes inlined SIMD/FP leaf with normal return.
        cpu.state_mut().pc = TEXT_VA + 0x100;
        cpu.state_mut().sp = STACK_VA + 0x800;
        cpu.state_mut().x[2] = 0;
        cpu.state_mut().x[5] = DATA_A + 0xf00;
        cpu.state_mut().v[0] = [1, 2];
        cpu.state_mut().v[1] = [3, 4];
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().v[0], [1 + 16 * 3, 2 + 16 * 4], "{regs:?}");
        assert_eq!(cpu.state().x[30], TEXT_VA + 0x104, "{regs:?}");

        // 4. Caller 2 with x30 tamper on stack -> STUB_RET_MISS must redirect to tamper_tgt!
        cpu.state_mut().pc = TEXT_VA + 0x100;
        cpu.state_mut().sp = STACK_VA + 0x800;
        cpu.state_mut().x[2] = tamper_tgt;
        cpu.state_mut().x[5] = DATA_A + 0xf00;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[0],
            999,
            "{regs:?}: tampered saved x30 in inlined leaf must redirect via STUB_RET_MISS"
        );

        // 5. R_UNGROUP inside inlined cross-page callee (x5 = DATA_A + 0xff8 straddling to DATA_B
        //    on non-contiguous host pages!): must retire enclosing caller after 2 strikes and run cleanly!
        for _ in 0..3 {
            cpu.state_mut().pc = TEXT_VA + 0x100;
            cpu.state_mut().sp = STACK_VA + 0x800;
            cpu.state_mut().x[2] = 0;
            cpu.state_mut().x[5] = DATA_A + 0xff8;
            assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
            assert_eq!(
                cpu.state().x[0],
                0x1111_2222 + 0x3333_4444,
                "{regs:?}: cross-page ungroup inside inlined callee"
            );
        }

        // 6. Export to `.dbt` disk image (HEADER_FLAG_RO_SELF) and prewarm into a fresh space.
        let image = space.export_source(&text_src, None, 1, 0).unwrap();
        let fresh = DbtSpace::new(0x9d10 + regs as u64, regs).unwrap();
        fresh.set_immutable_sources(&[text_src]);
        assert_eq!(fresh.set_ro_sources(&[text_src]), UnshareResult::Ok);
        assert!(
            fresh.prewarm_source(&mmu, &text_src, &image).is_ok(),
            "{regs:?}"
        );
        let mut dbt2 = Dbt::attach(&fresh, 0).unwrap();
        cpu.state_mut().pc = TEXT_VA;
        cpu.state_mut().x[0] = 20;
        cpu.state_mut().x[1] = 0;
        assert_eq!(dbt2.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 27, "{regs:?}: prewarmed inlined leaf");

        // 7. Revoking text_src from ro_sources retires caller so modified callee is observed!
        write_page_words(&mut text1, 0x000, &[0x9100_3400, RET]); // add x0, x0, #13; ret
        assert_eq!(space.set_ro_sources(&[]), UnshareResult::Ok);
        cpu.state_mut().pc = TEXT_VA;
        cpu.state_mut().x[0] = 10;
        cpu.state_mut().x[1] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[0],
            23,
            "{regs:?}: revoking ro_sources must retire inlined caller and run updated callee"
        );
    }
    trim_dbt_pool();
}

#[test]
fn dead_adrp_elision_and_fault_precision() {
    use appine_engine::{UnshareResult, trim_dbt_pool};
    let _guard = lock_pool();
    if Dbt::new().is_none() {
        return;
    }
    appine_engine::install_fault_guard();

    const RO_VA: u64 = 0x2000_0000;
    const TEXT_VA: u64 = 0x2001_0000;
    let adrp = |rd: u32, pc: u64, target: u64| -> u32 {
        let delta = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
        let imm = (delta as u32) & 0x1f_ffff;
        0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5) | rd
    };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        trim_dbt_pool();
        let mut ro_page = Box::new(Page([0; 4096]));
        let mut text_page = Box::new(Page([0; 4096]));
        ro_page.0[0x00..0x08].copy_from_slice(&0xfeed_face_dead_beefu64.to_le_bytes());
        ro_page.0[0x08..0x10].copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());

        // Case 1: Dead ADRP before folded .rodata load + immediate overwrite by self-load & next ADRP.
        //   0x00: adrp x8, RO_VA           (dead: only feeds folded ldr d0, then overwritten by movz!)
        //   0x04: fd400100 ldr d0, [x8, #0]
        //   0x08: movz x8, #0x42
        //   0x0c: adrp x9, RO_VA           (dead: overwritten directly by folded ldr x9, [x9, #8]!)
        //   0x10: f9400529 ldr x9, [x9, #8]
        //   0x14: svc #0
        // Case 2 (at +0x40): Intervening faulting load between ADRP and overwrite — ADRP MUST NOT
        //   be elided so x8 == RO_VA when the fault is reported!
        //   0x40: adrp x8, RO_VA
        //   0x44: fd400100 ldr d0, [x8, #0]
        //   0x48: f9400001 ldr x1, [x0]    (faults when x0 == 0!)
        //   0x4c: movz x8, #0x99
        //   0x50: svc #0
        let p1 = [
            adrp(8, TEXT_VA, RO_VA),
            0xfd40_0100,
            movz_x(8, 0x42),
            adrp(9, TEXT_VA + 0x0c, RO_VA),
            0xf940_0529,
            SVC,
        ];
        let p2 = [
            adrp(8, TEXT_VA + 0x40, RO_VA),
            0xfd40_0100,
            0xf940_0001, // ldr x1, [x0]
            movz_x(8, 0x99),
            SVC,
        ];
        write_page_words(&mut text_page, 0x00, &p1);
        write_page_words(&mut text_page, 0x40, &p2);

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                RO_VA,
                NonNull::new(ro_page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ,
            )
            .unwrap();
            mmu.map(
                TEXT_VA,
                NonNull::new(text_page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
        }

        let ro_src = DbtSource {
            start: RO_VA,
            len: 4096,
            id: [11, 300, 0, 5555, 4096],
        };
        let space = DbtSpace::new(0x9e00 + regs as u64, regs).unwrap();
        assert_eq!(space.set_ro_sources(&[ro_src]), UnshareResult::Ok);
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };

        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().v[0][0], 0xfeed_face_dead_beef, "{regs:?}");
        assert_eq!(cpu.state().x[8], 0x42, "{regs:?}");
        assert_eq!(cpu.state().x[9], 0x1234_5678_9abc_def0, "{regs:?}");

        // Fault precision check: x0 = 0 faults at TEXT_VA + 0x48, x8 MUST equal RO_VA!
        cpu.state_mut().pc = TEXT_VA + 0x40;
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[8] = 0xbad;
        assert_eq!(
            dbt.run(&mut cpu),
            Exit::Fault {
                addr: 0,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        assert_eq!(cpu.state().pc, TEXT_VA + 0x48, "{regs:?}");
        assert_eq!(
            cpu.state().x[8],
            RO_VA,
            "{regs:?}: ADRP before faulting load must NOT be elided"
        );
    }
    trim_dbt_pool();
}

#[test]
fn leaf_reject_cache_invalidation_and_unmapped_page_safety() {
    use appine_engine::{UnshareResult, trim_dbt_pool};
    let _guard = lock_pool();
    if Dbt::new().is_none() {
        return;
    }
    appine_engine::install_fault_guard();

    const TEXT_VA: u64 = 0x2010_0000;
    let bl = |from: u64, to: u64| -> u32 {
        let disp = ((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff;
        0x9400_0000 | disp
    };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        trim_dbt_pool();
        let mut text0 = Box::new(Page([0; 4096]));
        let mut text1 = Box::new(Page([0; 4096]));
        let mut text2 = Box::new(Page([0; 4096]));

        let callee_nonleaf = TEXT_VA + 0x1000;
        let callee_inner = TEXT_VA + 0x1040;
        let callee_lazy = TEXT_VA + 0x2000;

        // Caller A (0x000) & Caller B (0x040) call callee_nonleaf.
        write_page_words(&mut text0, 0x000, &[bl(TEXT_VA, callee_nonleaf), SVC]);
        write_page_words(
            &mut text0,
            0x040,
            &[0x9100_0400, bl(TEXT_VA + 0x044, callee_nonleaf), SVC], // add x0, x0, #1; bl
        );
        // Caller C (0x080) & Caller D (0x0c0) call callee_lazy (initially unmapped!).
        write_page_words(&mut text0, 0x080, &[bl(TEXT_VA + 0x080, callee_lazy), SVC]);
        write_page_words(
            &mut text0,
            0x0c0,
            &[0x9100_0800, bl(TEXT_VA + 0x0c4, callee_lazy), SVC], // add x0, x0, #2; bl
        );

        // callee_nonleaf initially contains a nested BL (non-leaf -> rejected and cached).
        write_page_words(
            &mut text1,
            0x000,
            &[
                0xd100_43ff, // sub sp, sp, #16
                0xf900_03fe, // str x30, [sp]
                bl(callee_nonleaf + 8, callee_inner),
                0xf940_03fe, // ldr x30, [sp]
                0x9100_43ff, // add sp, sp, #16
                RET,
            ],
        );
        write_page_words(&mut text1, 0x040, &[0x9100_1400, RET]); // add x0, x0, #5; ret

        // callee_lazy is a tiny valid leaf, but page text2 is NOT mapped yet!
        write_page_words(&mut text2, 0x000, &[0x9100_2400, RET]); // add x0, x0, #9; ret

        let mut stack = Box::new(Page([0; 4096]));
        const STACK_VA: u64 = 0x2020_0000;

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                TEXT_VA,
                NonNull::new(text0.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                TEXT_VA + 0x1000,
                NonNull::new(text1.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                STACK_VA,
                NonNull::new(stack.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }

        let text_src = DbtSource {
            start: TEXT_VA,
            len: 3 * 4096,
            id: [99, 100, 0, 1234, 3 * 4096],
        };
        let space = DbtSpace::new(0x9f00 + regs as u64, regs).unwrap();
        space.set_immutable_sources(&[text_src]);
        assert_eq!(space.set_ro_sources(&[text_src]), UnshareResult::Ok);
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };

        // 1. Run Caller A then Caller B -> callee_nonleaf is rejected and hits leaf_reject on B.
        cpu.state_mut().pc = TEXT_VA;
        cpu.state_mut().sp = STACK_VA + 0x800;
        cpu.state_mut().x[0] = 10;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 15, "{regs:?}");

        cpu.state_mut().pc = TEXT_VA + 0x040;
        cpu.state_mut().sp = STACK_VA + 0x800;
        cpu.state_mut().x[0] = 10;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 16, "{regs:?}");

        // 2. Run Caller C while callee_lazy's page is UNMAPPED: translates Caller C (cannot
        //    inline unmapped callee) and faults at callee_lazy, without poisoning leaf_reject.
        cpu.state_mut().pc = TEXT_VA + 0x080;
        cpu.state_mut().x[0] = 10;
        assert_eq!(
            dbt.run(&mut cpu),
            Exit::Fault {
                addr: callee_lazy,
                access: Access::Exec,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );

        // Now map text2 (WITHOUT advancing inval_seq!) and run Caller D: callee_lazy MUST inline!
        unsafe {
            mmu.map(
                callee_lazy,
                NonNull::new(text2.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
        }
        let blocks_before = dbt.stats().blocks;
        cpu.state_mut().pc = TEXT_VA + 0x0c0;
        cpu.state_mut().x[0] = 10;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 21, "{regs:?}");
        // Inlined Caller D + SVC return pad = 2 blocks (no separate block compiled for callee_lazy).
        assert_eq!(
            dbt.stats().blocks - blocks_before,
            2,
            "{regs:?}: unmapped page must not poison leaf_reject cache"
        );

        // 3. Rewrite callee_nonleaf into a tiny leaf and re-register immutable_sources (bumping
        //    inval_seq); a new caller at 0x100 must see leaf_reject invalidated and inline it!
        write_page_words(&mut text1, 0x000, &[0x9100_1c00, RET]); // add x0, x0, #7; ret
        write_page_words(
            &mut text0,
            0x100,
            &[0x9100_0c00, bl(TEXT_VA + 0x104, callee_nonleaf), SVC], // add x0, x0, #3; bl
        );
        dbt.invalidate(&cpu, TEXT_VA + 0x1000, 4096);
        space.set_immutable_sources(&[text_src]);
        assert_eq!(space.set_ro_sources(&[text_src]), UnshareResult::Ok);
        let blocks_before = dbt.stats().blocks;
        cpu.state_mut().pc = TEXT_VA + 0x100;
        cpu.state_mut().x[0] = 10;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 20, "{regs:?}");
        assert_eq!(
            dbt.stats().blocks - blocks_before,
            2,
            "{regs:?}: set_immutable_sources must invalidate leaf_reject cache"
        );
    }
    trim_dbt_pool();
}

#[test]
fn live_batch_translation_and_verified_immutable_safety() {
    use appine_engine::trim_dbt_pool;
    use std::sync::Arc;

    if !Dbt::is_supported() {
        return;
    }
    let _guard = lock_pool();
    trim_dbt_pool();

    let add_x0 = |imm: u32| -> u32 { 0x9100_0000u32 | ((imm & 0xfff) << 10) };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        // Pages:
        //   page0 (TEXT_VA + 0x0000): diamond/B/BL/early-term/unmapped/nonimm/cross-page start
        //   page1 (TEXT_VA + 0x1000): cross-page continuation + callee + oversized chain part 1
        //   page2 (TEXT_VA + 0x2000): oversized chain part 2 (exceeds LIVE_BATCH_MAX_HOST_WORDS)
        //   page3 (TEXT_VA + 0x3000): UNMAPPED (inside text_src, tests precise fault)
        //   nonimm (TEXT_VA + 0x8000): mapped PROT_EXEC but OUTSIDE text_src
        const TEXT_VA: u64 = 0x7c00_0000;
        const NONIMM_VA: u64 = TEXT_VA + 0x8000;
        const DATA_VA: u64 = 0x7c10_0000;
        let mut page0 = Box::new(Page([0; 4096]));
        let mut page1 = Box::new(Page([0; 4096]));
        let mut page2 = Box::new(Page([0; 4096]));
        let mut nonimm = Box::new(Page([0; 4096]));
        let mut data = Box::new(Page([0; 4096]));

        let b0 = TEXT_VA;
        let b1 = TEXT_VA + 0x040;
        let b2 = TEXT_VA + 0x080;
        let callee = TEXT_VA + 0x1040;
        let early = TEXT_VA + 0x100;
        let early_cold = TEXT_VA + 0x140;
        let b_unmapped = TEXT_VA + 0x180;
        let unmapped_va = TEXT_VA + 0x3000;
        let b_nonimm = TEXT_VA + 0x1c0;
        let cross_start = TEXT_VA + 0xff8; // 2 insns on page0, continues onto page1 + 0x000

        // 1. Pure folded diamond (b0) -> b1 (BL callee -> ret pad -> b2) -> SVC.
        //    callee has 10 insns (> 8 leaf-inline cap) so it stays a separate block and must be
        //    batched alongside b0, b1, b1's return pad, and b2 with zero chain exits.
        write_page_words(
            &mut page0,
            0x000,
            &[
                cbz_x(b0, b0 + 8, 1), // if x1 == 0 skip next insn
                add_x0(1),            // x0 += 1
                b(b0 + 8, b1),
            ],
        );
        write_page_words(
            &mut page0,
            0x040,
            &[
                add_x0(2),
                bl(b1 + 4, callee),
                add_x0(4), // return pad at b1 + 8
                b(b1 + 12, b2),
            ],
        );
        write_page_words(&mut page0, 0x080, &[add_x0(16), SVC]);
        write_page_words(
            &mut page1,
            0x040,
            &[
                add_x0(1),
                add_x0(1),
                add_x0(1),
                add_x0(1),
                add_x0(1),
                add_x0(1),
                add_x0(1),
                add_x0(1),
                add_x0(0),
                RET,
            ],
        );

        // 2. Folded early terminator (FWD_DEAD_TERM): `cbz x1, +8; ret; b early_cold`
        //    Must NOT set PREP_FOLLOW_UNCOND and must NOT speculatively translate early_cold.
        write_page_words(
            &mut page0,
            0x100,
            &[cbz_x(early, early + 8, 1), RET, b(early + 8, early_cold)],
        );
        write_page_words(&mut page0, 0x140, &[add_x0(99), SVC]);

        // 3. Branch to unmapped page inside text_src (must fault precisely after add_x0(3)).
        write_page_words(
            &mut page0,
            0x180,
            &[add_x0(3), b(b_unmapped + 4, unmapped_va)],
        );

        // 4. Branch to mapped non-immutable page outside text_src (must NOT batch nonimm).
        write_page_words(&mut page0, 0x1c0, &[add_x0(5), b(b_nonimm + 4, NONIMM_VA)]);
        write_page_words(&mut nonimm, 0x000, &[add_x0(7), SVC]);

        // 5. Cross-page straight-line block inside text_src.
        write_page_words(&mut page0, 0xff8, &[add_x0(11), add_x0(13)]);
        write_page_words(&mut page1, 0x000, &[add_x0(17), SVC]);

        // 6. Chain of 6 large blocks (each ~120 distinct memops -> ~900+ host words each) linked
        //    via `B` so total host words exceed LIVE_BATCH_MAX_HOST_WORDS (4096), exercising the
        //    `scratch_tail_used` slice-1 fallback without overflowing t->batch_scratch.
        let big_addrs = [
            TEXT_VA + 0x1200,
            TEXT_VA + 0x1400,
            TEXT_VA + 0x1600,
            TEXT_VA + 0x1800,
            TEXT_VA + 0x2000,
            TEXT_VA + 0x2200,
        ];
        // Build each block with alternating LDR from [x2] + ADD x2, x2, #8 (ungrouped-ish /
        // sizeable host code) or non-grouped LDR X3, [X4] with volatile base updates so each block
        // emits ~800-1100 host words (> 4096 combined across 6 blocks).
        for (bi, &va) in big_addrs.iter().enumerate() {
            let mut body = Vec::new();
            // 110 pairs of `eor x4, x4, #0; ldr x3, [x4]; add x0, x0, #1` -> each LDR gets its own
            // inline TLB check + refill stub (~10-12 host words/load => ~1100+ host words/block).
            for _ in 0..38 {
                body.push(0x9100_0400); // add x0, x0, #1
                body.push(0xf940_0083); // ldr x3, [x4]
                body.push(0xca05_0084); // eor x4, x4, x5 (x5 == 0, breaks affine/group tracking)
            }
            if bi + 1 < big_addrs.len() {
                body.push(b(va + (body.len() as u64) * 4, big_addrs[bi + 1]));
            } else {
                body.push(SVC);
            }
            if va < TEXT_VA + 0x2000 {
                write_page_words(&mut page1, (va - (TEXT_VA + 0x1000)) as usize, &body);
            } else {
                write_page_words(&mut page2, (va - (TEXT_VA + 0x2000)) as usize, &body);
            }
        }

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                TEXT_VA,
                NonNull::new(page0.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                TEXT_VA + 0x1000,
                NonNull::new(page1.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                TEXT_VA + 0x2000,
                NonNull::new(page2.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                NONIMM_VA,
                NonNull::new(nonimm.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                DATA_VA,
                NonNull::new(data.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }

        let text_src = DbtSource {
            start: TEXT_VA,
            len: 4 * 4096,
            id: [77, 88, 0, 1337, 4 * 4096],
        };
        let space = DbtSpace::new(0x7c00 + regs as u64, regs).unwrap();
        space.set_immutable_sources(&[text_src]);
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };

        // 1. Entire diamond + B + BL + callee + ret-pad + b2 chain compiles & links in ONE batch.
        cpu.state_mut().pc = b0;
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[1] = 1;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 1 + 2 + 8 + 4 + 16, "{regs:?}");
        assert_eq!(
            dbt.stats().exits_chain,
            0,
            "{regs:?}: unconditional diamond/B/BL chain must batch with 0 chain exits"
        );
        assert_eq!(
            dbt.stats().blocks,
            5,
            "{regs:?}: b0, b1, callee, ret-pad, b2"
        );

        // 2. Folded early-return block must NOT speculatively batch `early_cold`.
        let blocks_before = dbt.stats().blocks;
        cpu.state_mut().pc = early;
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[1] = 1; // takes RET (jumps to b2 via x30)
        cpu.state_mut().x[30] = b2;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 16, "{regs:?}");
        assert_eq!(
            dbt.stats().blocks - blocks_before,
            1,
            "{regs:?}: folded early terminator must not batch cold target"
        );

        // 3. Unmapped target inside text_src stops batching and faults precisely.
        cpu.state_mut().pc = b_unmapped;
        cpu.state_mut().x[0] = 10;
        assert_eq!(
            dbt.run(&mut cpu),
            Exit::Fault {
                addr: unmapped_va,
                access: Access::Exec,
                kind: FaultKind::Page,
            },
            "{regs:?}"
        );
        assert_eq!(
            cpu.state().x[0],
            13,
            "{regs:?}: prefix before unmapped branch must run"
        );

        // 4. Non-immutable target outside text_src is NOT batched, then runs cleanly.
        let chains_before = dbt.stats().exits_chain;
        cpu.state_mut().pc = b_nonimm;
        cpu.state_mut().x[0] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 12, "{regs:?}");
        assert!(
            dbt.stats().exits_chain > chains_before,
            "{regs:?}: non-immutable target must not be speculatively live-batched"
        );

        // 5. Cross-page immutable block executes and invalidates cleanly (revoking verified_immutable).
        cpu.state_mut().pc = cross_start;
        cpu.state_mut().x[0] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(cpu.state().x[0], 11 + 13 + 17, "{regs:?}");
        write_page_words(&mut page1, 0x000, &[add_x0(29), SVC]);
        dbt.invalidate(&cpu, TEXT_VA + 0x1000, 4096);
        cpu.state_mut().pc = cross_start;
        cpu.state_mut().x[0] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[0],
            11 + 13 + 29,
            "{regs:?}: invalidate() must revoke verified_immutable and observe mutated page1"
        );

        // 6. Oversized batch chain (> 4096 combined host words) executes cleanly without overflow.
        space.set_immutable_sources(&[text_src]);
        cpu.state_mut().pc = big_addrs[0];
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[4] = DATA_VA;
        cpu.state_mut().x[5] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
        assert_eq!(
            cpu.state().x[0],
            (big_addrs.len() as u64) * 38,
            "{regs:?}: oversized live batch must not overflow t->batch_scratch"
        );

        // 7. Second space hits anonymous templates.arena with verified_immutable fast path, and
        //    clearing set_immutable_sources(&[]) revokes it cleanly.
        {
            let s2 = DbtSpace::new(0x7c40 + regs as u64, regs).unwrap();
            s2.set_immutable_sources(&[text_src]);
            let mut dbt2 = Dbt::attach(&s2, 0).unwrap();
            cpu.state_mut().pc = b0;
            cpu.state_mut().x[0] = 0;
            cpu.state_mut().x[1] = 1;
            assert_eq!(dbt2.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
            assert_eq!(cpu.state().x[0], 1 + 2 + 8 + 4 + 16, "{regs:?}");
            assert!(
                dbt2.stats().blocks_shared >= 1,
                "{regs:?}: second space should reuse templates from live-batched space"
            );
            s2.set_immutable_sources(&[]);
            dbt2.flush();
            write_page_words(&mut page0, 0x080, &[add_x0(32), SVC]);
            cpu.state_mut().pc = b0;
            cpu.state_mut().x[0] = 0;
            cpu.state_mut().x[1] = 1;
            assert_eq!(dbt2.run(&mut cpu), Exit::Svc { imm: 0 }, "{regs:?}");
            assert_eq!(cpu.state().x[0], 1 + 2 + 8 + 4 + 32, "{regs:?}");
            write_page_words(&mut page0, 0x080, &[add_x0(16), SVC]);
        }

        // 8. Multithreaded (!alone) live batching + verified_immutable + concurrent flush/invalidate.
        let mt_space = Arc::new(DbtSpace::new(0x7c80 + regs as u64, regs).unwrap());
        mt_space.set_immutable_sources(&[text_src]);
        let p0 = page0.0.as_mut_ptr() as usize;
        let p1 = page1.0.as_mut_ptr() as usize;
        let p2 = page2.0.as_mut_ptr() as usize;
        let d0 = data.0.as_mut_ptr() as usize;
        let barrier = Arc::new(std::sync::Barrier::new(4));
        std::thread::scope(|s| {
            for tid in 0..4usize {
                let mt_space = Arc::clone(&mt_space);
                let barrier = Arc::clone(&barrier);
                s.spawn(move || {
                    let mut lmmu = Mmu::new();
                    unsafe {
                        lmmu.map(
                            TEXT_VA,
                            NonNull::new(p0 as *mut u8).unwrap(),
                            4096,
                            prot::READ | prot::EXEC,
                        )
                        .unwrap();
                        lmmu.map(
                            TEXT_VA + 0x1000,
                            NonNull::new(p1 as *mut u8).unwrap(),
                            4096,
                            prot::READ | prot::EXEC,
                        )
                        .unwrap();
                        lmmu.map(
                            TEXT_VA + 0x2000,
                            NonNull::new(p2 as *mut u8).unwrap(),
                            4096,
                            prot::READ | prot::EXEC,
                        )
                        .unwrap();
                        lmmu.map(
                            DATA_VA,
                            NonNull::new(d0 as *mut u8).unwrap(),
                            4096,
                            prot::READ | prot::WRITE,
                        )
                        .unwrap();
                    }
                    let mut ldbt = Dbt::attach(&mt_space, 0).unwrap();
                    let mut lcpu = unsafe { Cpu::new(&lmmu) };
                    let run_to_svc = |dbt: &mut Dbt, cpu: &mut Cpu| {
                        loop {
                            let exit = dbt.run(cpu);
                            if exit != Exit::Kick {
                                return exit;
                            }
                        }
                    };
                    barrier.wait();
                    for iter in 0..40 {
                        if tid == 0 && iter % 10 == 5 {
                            ldbt.flush();
                        } else if tid == 1 && iter % 10 == 7 {
                            ldbt.invalidate(&lcpu, TEXT_VA, 4096);
                            mt_space.set_immutable_sources(&[text_src]);
                        }
                        lcpu.state_mut().pc = b0;
                        lcpu.state_mut().x[0] = 0;
                        lcpu.state_mut().x[1] = (iter & 1) as u64;
                        assert_eq!(
                            run_to_svc(&mut ldbt, &mut lcpu),
                            Exit::Svc { imm: 0 },
                            "{regs:?} tid={tid}"
                        );
                        let want = (iter & 1) as u64 + 2 + 8 + 4 + 16;
                        assert_eq!(lcpu.state().x[0], want, "{regs:?} tid={tid} iter={iter}");

                        lcpu.state_mut().pc = big_addrs[0];
                        lcpu.state_mut().x[0] = 0;
                        lcpu.state_mut().x[4] = DATA_VA;
                        lcpu.state_mut().x[5] = 0;
                        assert_eq!(
                            run_to_svc(&mut ldbt, &mut lcpu),
                            Exit::Svc { imm: 0 },
                            "{regs:?} tid={tid}"
                        );
                        assert_eq!(lcpu.state().x[0], (big_addrs.len() as u64) * 38);
                    }
                });
            }
        });
    }
    trim_dbt_pool();
}

#[test]
fn wave3_group_plan_fast_paths_and_fused_translate_parity() {
    if !Dbt::is_supported() {
        return;
    }
    let _pool = lock_pool();

    let ldr_x =
        |rt: u32, rn: u32, imm: u32| -> u32 { 0xf940_0000 | ((imm / 8) << 10) | (rn << 5) | rt };
    let str_x =
        |rt: u32, rn: u32, imm: u32| -> u32 { 0xf900_0000 | ((imm / 8) << 10) | (rn << 5) | rt };
    let ldr_x_post = |rt: u32, rn: u32, imm: i32| -> u32 {
        0xf840_0400 | (((imm as u32) & 0x1ff) << 12) | (rn << 5) | rt
    };
    let add_x = |rd: u32, rn: u32, rm: u32| -> u32 { 0x8b00_0000 | (rm << 16) | (rn << 5) | rd };
    let add_x_imm =
        |rd: u32, rn: u32, imm: u32| -> u32 { 0x9100_0000 | (imm << 10) | (rn << 5) | rd };
    let add_w_imm =
        |rd: u32, rn: u32, imm: u32| -> u32 { 0x1100_0000 | (imm << 10) | (rn << 5) | rd };
    let mov_x = |rd: u32, rm: u32| -> u32 { 0xaa00_03e0 | (rm << 16) | rd };
    let madd_x = |rd: u32, rn: u32, rm: u32, ra: u32| -> u32 {
        0x9b00_0000 | (rm << 16) | (ra << 10) | (rn << 5) | rd
    };
    let adr = |rd: u32, off_bytes: i32| -> u32 {
        let imm = off_bytes as u32;
        0x1000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_ffff) << 5) | rd
    };
    let br = |rn: u32| -> u32 { 0xd61f_0000 | (rn << 5) };
    let mrs_tpidr = |rt: u32| -> u32 { 0xd53b_d040 | rt };
    let msr_tpidr = |rt: u32| -> u32 { 0xd51b_d040 | rt };
    let prfm_pldl1keep = |rn: u32, imm: u32| -> u32 { 0xf980_0000 | ((imm / 8) << 10) | (rn << 5) };
    let nop: u32 = 0xd503_201f;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        // Pick 3 distinct stolen regs for each convention (Default: 16/17/27; Go: 21/22/23).
        let (s0, s1, s2) = match regs {
            DbtRegs::Default => (16u32, 17u32, 27u32),
            DbtRegs::Go => (21u32, 22u32, 23u32),
        };

        let mut g = Guest::with_data_pattern(|p, i| ((p * 37 + i * 3) & 0xff) as u8);
        for slot in 0..8usize {
            let val = 0x1000_0000_0000_0000u64 + (slot as u64 + 1) * 0x11;
            let bytes = val.to_le_bytes();
            g.pages[DATA_HOST_PAGES[0]].0[slot * 8..(slot + 1) * 8].copy_from_slice(&bytes);
        }
        // Store DATA + 16 at [DATA + 0] so `ldr x0, [x0, #0]` self-overwrite points to valid data.
        g.pages[DATA_HOST_PAGES[0]].0[0..8].copy_from_slice(&(DATA + 16).to_le_bytes());

        // Block 1: 3-stolen ADD + 4-operand MADD (3rd stolen reg in Ra bits[14:10]) between
        // grouped accesses, plus intervening different-base LDR/STR, PRFM, and trailing ALU tail.
        let b1 = CODE + 0x100;
        let b1_insns = [
            ldr_x(1, 0, 8),        // leader on x0
            add_x(s0, s1, s2),     // 3 distinct stolen regs -> uses_t2 must spill T2
            ldr_x(2, 0, 16),       // member 1 (reloads spilled group base)
            madd_x(3, s0, s1, s2), // 4 operands, 3 distinct stolen regs incl. Ra (pos 10)
            prfm_pldl1keep(0, 24), // prefetch (no-op in uimm fast path)
            ldr_x(4, 5, 0),        // different-base LDR (clobbers T2, does not kill x0)
            str_x(4, 5, 8),        // different-base STR
            ldr_x(6, 0, 24),       // member 2 (grouped with leader)
            add_x_imm(7, 1, 5),    // trailing non-memop ALU tail past last_mem_idx
            add_x(7, 7, 2),
            add_x(7, 7, 6),
            SVC,
        ];
        g.code(b1, &b1_insns);

        // Block 2: self-overwriting leader WITH affine alias (must still group!) vs WITHOUT alias
        // (early-outs with alias_mask == 0).
        let b2 = CODE + 0x200;
        let b2_insns = [
            mov_x(8, 0),    // x8 = x0 (affine alias)
            ldr_x(0, 0, 0), // overwrites x0, but x8 remains live in alias_mask!
            ldr_x(9, 8, 8), // joins leader via x8 alias
            ldr_x(0, 0, 0), // final memop AND self-overwriting (last_mem_idx + alias_mask==0)
            SVC,
        ];
        g.code(b2, &b2_insns);

        // Block 3: folded forward diamond (has_fwd == true) exercising plan_affine_uimm_step on
        // the forward-branch grouping path + non-matching uimm load/store in the arm.
        let b3 = CODE + 0x300;
        let b3_join = b3 + 4 * 5;
        let b3_insns = [
            ldr_x(1, 0, 8),                          // 0: leader on x0 (dominates join)
            imm19(0x3400_0000, b3 + 4, b3_join, 10), // 1: CBZ x10, b3_join
            ldr_x(2, 5, 0),                          // 2: arm different-base uimm load
            add_x_imm(11, 2, 1),                     // 3: arm ALU
            str_x(11, 5, 16),                        // 4: arm different-base uimm store
            ldr_x(3, 0, 24),                         // 5: join member on x0 (grouped with 0)
            SVC,
        ];
        g.code(b3, &b3_insns);

        // Block 4: fused konst & affine tracking across ADR, 64-bit/32-bit ADD, MOV XZR, M_POST,
        // MRS/MSR TPIDR_EL0, HINT, and indirect BR on a constant target.
        let b4 = CODE + 0x400;
        let b4_target = CODE + 0x480;
        let b4_insns = [
            adr(1, 0x80),        // x1 = b4_target (konst)
            add_x_imm(2, 1, 0),  // x2 = b4_target (konst + affine)
            mov_x(3, 2),         // x3 = b4_target (konst + affine)
            add_w_imm(1, 1, 4),  // 32-bit ADD kills konst/affine on x1
            mov_x(2, 31),        // MOV X2, XZR kills konst/affine on x2
            ldr_x_post(4, 0, 8), // M_POST updates affine on x0
            ldr_x(6, 0, 0),      // reads [orig_x0 + 8]
            nop,                 // HINT preserves konst on x3
            mrs_tpidr(12),       // MRS kills x12 only (x3 stays konst)
            br(3),               // const BR directly chains to b4_target
        ];
        g.code(b4, &b4_insns);
        let b4_t_insns = [
            msr_tpidr(12), // MSR clears konst/affine conservatively
            SVC,
        ];
        g.code(b4_target, &b4_t_insns);

        let mut dbt = Dbt::with_regs(regs).unwrap();
        let grouped_before = dbt.stats().insns_grouped;
        {
            let mut run_and_compare = |pc: u64, x10: u64| {
                let mut t0_cpu = unsafe { Cpu::new(&g.mmu) };
                t0_cpu.state_mut().sp = STACK;
                t0_cpu.state_mut().pc = pc;
                t0_cpu.state_mut().x[0] = DATA;
                t0_cpu.state_mut().x[5] = DATA + 0x20;
                t0_cpu.state_mut().x[10] = x10;
                t0_cpu.state_mut().x[s0 as usize] = 3;
                t0_cpu.state_mut().x[s1 as usize] = 5;
                t0_cpu.state_mut().x[s2 as usize] = 7;
                t0_cpu.state_mut().tpidr_el0 = 0xdead_beef;
                assert_eq!(t0_cpu.run(), Exit::Svc { imm: 0 });

                g.cpu.state_mut().sp = STACK;
                g.cpu.state_mut().pc = pc;
                g.cpu.state_mut().x = [0; 31];
                g.cpu.state_mut().x[0] = DATA;
                g.cpu.state_mut().x[5] = DATA + 0x20;
                g.cpu.state_mut().x[10] = x10;
                g.cpu.state_mut().x[s0 as usize] = 3;
                g.cpu.state_mut().x[s1 as usize] = 5;
                g.cpu.state_mut().x[s2 as usize] = 7;
                g.cpu.state_mut().tpidr_el0 = 0xdead_beef;
                run_to_svc(&mut dbt, &mut g.cpu);

                assert_eq!(
                    g.cpu.state().x,
                    t0_cpu.state().x,
                    "{regs:?} pc={pc:#x} x10={x10}"
                );
                assert_eq!(
                    g.cpu.state().tpidr_el0,
                    t0_cpu.state().tpidr_el0,
                    "{regs:?} pc={pc:#x}"
                );
            };

            run_and_compare(b1, 0);
            run_and_compare(b2, 0);
            run_and_compare(b3, 0);
            run_and_compare(b3, 1);
            run_and_compare(b4, 0);
        }
        assert!(
            dbt.stats().insns_grouped >= grouped_before + 4,
            "{regs:?} expected grouped members across b1/b2/b3, got {}",
            dbt.stats().insns_grouped - grouped_before
        );

        // Verify Tier 0 / Tier 1 whitelist parity on invalid encodings across every fused arm of
        // dbt_translate_insn().
        let bad_insns: &[u32] = &[
            0x0000_0000, // unallocated (top = 0)
            0xffc0_0000, // uimm LDR/STR invalid (size=3, opc=3)
            0xe940_0000, // LDP invalid (opc=3)
            0x6840_0000, // LDPSW non-temporal invalid (opc=1, idx=0)
            0xf880_0400, // pre/post PRFUM invalid (sz=3, opc=2, op=1)
            0xf861_0800, // reg-offset invalid option (opt=0)
            0x9180_0000, // dp_imm g=3 reserved
            0x1240_0000, // 32-bit logical imm N=1 invalid
            0x9280_0000, // MOV opc=1 invalid
            0xf340_0000, // SBFM/BFM/UBFM opc=3 invalid
            0x93a0_0000, // EXTR o0=1 invalid
            0x0a00_8000, // 32-bit logical shifted reg imm6>=32 invalid
            0x0b60_0000, // ADD shifted reg shift=3 invalid
            0x8b20_5000, // ADD extended reg imm3=5 invalid
            0xda80_0800, // CSEL op2=4 bit 11 set invalid
            0xfa40_0010, // CCMP bit 4 set invalid
            0x9ac0_0000, // 2-source invalid opc=0
            0xd530_0000, // unallocated sysreg read
            0xd420_0020, // BRK #1
            0xd400_0021, // SVC #1
        ];
        for (idx, &bad) in bad_insns.iter().enumerate() {
            let pc = CODE + 0x800 + (idx as u64) * 8;
            g.code(pc, &[bad, SVC]);

            let mut t0_cpu = unsafe { Cpu::new(&g.mmu) };
            t0_cpu.state_mut().sp = STACK;
            t0_cpu.state_mut().pc = pc;
            let t0_exit = t0_cpu.run();

            g.cpu.state_mut().sp = STACK;
            g.cpu.state_mut().pc = pc;
            let t1_exit = loop {
                let e = dbt.run(&mut g.cpu);
                if e != Exit::Kick {
                    break e;
                }
            };
            assert_eq!(
                t1_exit, t0_exit,
                "{regs:?} Tier 1/0 parity mismatch for insn {bad:#010x}"
            );
        }
    }
    appine_engine::trim_dbt_pool();
}

#[test]
fn wave4a_prefault_accounting_pool_trim_and_flush_safety() {
    if !Dbt::is_supported() {
        return;
    }
    if run_isolated_in_subprocess("wave4a_prefault_accounting_pool_trim_and_flush_safety") {
        return;
    }
    let _pool = lock_pool();
    appine_engine::trim_dbt_pool();
    appine_engine::unmap_written_code();

    // Build 128 guest pages (512 KiB) containing 16,384 distinct 8-insn blocks chained via direct
    // branches. Executing all 16,384 blocks drives:
    //   - d->cache past the 512 KiB prefault threshold (>2 MiB host code, RW+RX MADV_POPULATE_*),
    //   - templates.arena past 512 KiB (>2 MiB templates, 128 KiB MADV_POPULATE_WRITE),
    //   - d->table through 2^12 -> 2^15 table_rebuild (chunked MADV_POPULATE_WRITE),
    //   - d->blocks (>512 KiB) and d->words (>512 KiB) past the 256 KiB linear prefault threshold.
    const NPAGES: usize = 128;
    const BLOCKS_PER_PAGE: usize = 128; // 128 * 32 B = 4096 B
    const NBLOCKS: usize = NPAGES * BLOCKS_PER_PAGE;
    const BASE: u64 = 0x2000_0000;

    let mut mmu = Mmu::new();
    let mut pages = Vec::with_capacity(NPAGES);
    for p in 0..NPAGES {
        let mut page = Box::new(Page([0; 4096]));
        for b in 0..BLOCKS_PER_PAGE {
            let idx = p * BLOCKS_PER_PAGE + b;
            let off = b * 32;
            let is_last = idx + 1 == NBLOCKS;
            // 7 arithmetic instructions + direct branch to next block (or SVC on final block).
            let insns: [u32; 8] = [
                0x9100_0400, // add x0, x0, #1
                0x9100_0821, // add x1, x1, #2
                0xd280_0002, // mov x2, #0
                0x8b01_0042, // add x2, x2, x1
                0x9100_0c63, // add x3, x3, #3
                0xca02_0063, // eor x3, x3, x2
                0x9100_0484, // add x4, x4, #1
                if is_last {
                    SVC
                } else {
                    0x1400_0001 // b +4 (next 32-byte block)
                },
            ];
            for (k, &w) in insns.iter().enumerate() {
                page.0[off + k * 4..off + k * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        let va = BASE + (p as u64) * 4096;
        unsafe {
            mmu.map(
                va,
                NonNull::new(page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
        }
        .unwrap();
        pages.push(page);
    }

    let run_chain = |dbt: &mut Dbt, mmu: &Mmu, start_block: usize| -> u64 {
        let mut cpu = unsafe { Cpu::new(mmu) };
        cpu.state_mut().pc = BASE + (start_block as u64) * 32;
        cpu.state_mut().sp = STACK;
        run_to_svc(dbt, &mut cpu);
        cpu.state().x[0]
    };

    // Pass 1: grow past all prefault thresholds and verify written_code_bytes() / unmap_written_code().
    let key = 0x5741_5645_3441u64;
    {
        let space = DbtSpace::new(key, DbtRegs::Default).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        assert_eq!(run_chain(&mut dbt, &mmu, 0), NBLOCKS as u64);
        assert!(
            appine_engine::written_code_bytes() >= 512 * 1024,
            "prefaulted RW code-cache pages must be accounted in written_code_bytes()"
        );
        appine_engine::unmap_written_code();
        assert_eq!(
            appine_engine::written_code_bytes(),
            0,
            "unmap_written_code() must drop all accounted prefaulted RW pages"
        );

        // Re-execute after unmap_written_code() and after an explicit flush().
        assert_eq!(run_chain(&mut dbt, &mmu, 0), NBLOCKS as u64);
        dbt.flush();
        assert_eq!(run_chain(&mut dbt, &mmu, NBLOCKS - 2048), 2048);
    } // returns to warm pool (keep == true), trimming any unused prefault tail

    // Pass 2: reuse the pooled space (same key), then execute the full chain past the trimmed tail.
    {
        let space = DbtSpace::new(key, DbtRegs::Default).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        assert_eq!(run_chain(&mut dbt, &mmu, 0), NBLOCKS as u64);
    }

    // Pass 3: non-kept space (key == 0) exercises !keep full release + prefault cursor reset.
    {
        let space = DbtSpace::new(0, DbtRegs::Default).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        assert_eq!(run_chain(&mut dbt, &mmu, 0), NBLOCKS as u64);
    }

    // Pass 4: advance into Arena B and drive past its 512 KiB prefault threshold, verifying
    // Arena B RW+RX prefault accounting, unmap_written_code(), and !keep reclamation.
    {
        unsafe extern "C" {
            fn appine_dbt_advance_to_arena_b_for_test(dbt: *mut core::ffi::c_void);
        }
        let space = DbtSpace::new(0, DbtRegs::Default).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        unsafe { appine_dbt_advance_to_arena_b_for_test(space.as_raw_ptr()) };
        assert_eq!(run_chain(&mut dbt, &mmu, 0), NBLOCKS as u64);
        assert!(
            appine_engine::written_code_bytes() >= 512 * 1024,
            "prefaulted Arena B RW pages must be accounted in written_code_bytes()"
        );
        appine_engine::unmap_written_code();
        assert_eq!(appine_engine::written_code_bytes(), 0);
    }

    // Trim the pool + template arena (reclaiming prefaulted template pages) and run once more.
    appine_engine::trim_dbt_pool();
    appine_engine::unmap_written_code();
    assert_eq!(appine_engine::written_code_bytes(), 0);
    {
        let space = DbtSpace::new(0, DbtRegs::Go).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        assert_eq!(run_chain(&mut dbt, &mmu, NBLOCKS - 4096), 4096);
    }
    appine_engine::trim_dbt_pool();
    drop(pages);
}

#[test]
fn d4a_center_anchored_256m_cross_half_veneers_retire_and_reclaim() {
    if !Dbt::is_supported() {
        return;
    }
    if run_isolated_in_subprocess("d4a_center_anchored_256m_cross_half_veneers_retire_and_reclaim")
    {
        return;
    }
    let _pool = lock_pool();
    appine_engine::trim_dbt_pool();
    appine_engine::unmap_written_code();
    unsafe extern "C" {
        fn appine_dbt_advance_to_arena_b_for_test(dbt: *mut core::ffi::c_void);
        fn appine_dbt_veneer_count_for_test(dbt: *const core::ffi::c_void) -> usize;
    }

    const BASE: u64 = 0x5000_0000;
    const STACK: u64 = 0x5100_0000;
    const PC_A1: u64 = BASE; // Arena A callee: adds 100 to x0, checks NZCV via csel, svc
    const PC_A2: u64 = BASE + 0x040; // Arena A caller: subs x1, x1, #1; b.eq PC_B1; svc
    const PC_B1: u64 = BASE + 0x080; // Arena B caller/callee: adds 10 to x0, b PC_A1
    const PC_B2: u64 = BASE + 0x0c0; // Arena B 2nd caller to PC_A1 (tests veneer deduplication)
    const PC_FP_A: u64 = BASE + 0x100; // Arena A FP block: fadd d0, d0, d1; adds x0, x0, #1; svc
    const PC_FP_B: u64 = BASE + 0x140; // Arena B FP block: fadd d0, d0, d1; b PC_FP_A

    fn b_off(from: u64, to: u64) -> u32 {
        0x1400_0000 | (((to.wrapping_sub(from) >> 2) as u32) & 0x03ff_ffff)
    }
    fn beq_off(from: u64, to: u64) -> u32 {
        0x5400_0000 | ((((to.wrapping_sub(from) >> 2) as u32) & 0x7_ffff) << 5)
    }

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut page = Box::new(Page([0; 4096]));
        let mut stack = Box::new(Page([0; 4096]));
        let write_insns = |page: &mut Page, pc: u64, insns: &[u32]| {
            let off = (pc - BASE) as usize;
            for (i, &w) in insns.iter().enumerate() {
                page.0[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        };

        // PC_A1: csel x2, x3, x4, eq (observes NZCV from caller across veneer); add x0, x0, #100; svc
        write_insns(
            &mut page,
            PC_A1,
            &[
                0x9a84_0062, // csel x2, x3, x4, eq
                0x9101_9000, // add x0, x0, #100
                0xd400_0001, // svc #0
            ],
        );
        // PC_A2: subs x1, x1, #1; b.eq PC_B1; svc #0
        write_insns(
            &mut page,
            PC_A2,
            &[
                0xf100_0421, // subs x1, x1, #1 (sets Z=1 when x1==1)
                beq_off(PC_A2 + 4, PC_B1),
                0xd400_0001, // svc #0
            ],
        );
        // PC_B1: add x0, x0, #10 (NZCV-preserving!); b PC_A1
        write_insns(
            &mut page,
            PC_B1,
            &[
                0x9100_2800, // add x0, x0, #10
                b_off(PC_B1 + 4, PC_A1),
            ],
        );
        // PC_B2: add x0, x0, #20; b PC_A1 (second cross-half caller to same target PC_A1)
        write_insns(
            &mut page,
            PC_B2,
            &[
                0x9100_5000, // add x0, x0, #20
                b_off(PC_B2 + 4, PC_A1),
            ],
        );
        // PC_FP_A: fadd d0, d0, d1; csel x2, x3, x4, eq; svc #0
        write_insns(
            &mut page,
            PC_FP_A,
            &[
                0x1e61_2800, // fadd d0, d0, d1
                0x9a84_0062, // csel x2, x3, x4, eq
                0xd400_0001, // svc #0
            ],
        );
        // PC_FP_B: fadd d0, d0, d1; subs x1, x1, #1; b PC_FP_A
        write_insns(
            &mut page,
            PC_FP_B,
            &[
                0x1e61_2800, // fadd d0, d0, d1
                0xf100_0421, // subs x1, x1, #1
                b_off(PC_FP_B + 8, PC_FP_A),
            ],
        );

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                BASE,
                NonNull::new(page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                STACK - 4096,
                NonNull::new(stack.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }

        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };

        // 1. Compile PC_A1, PC_A2 (not-taken branch so PC_B1 stays uncompiled), and PC_FP_A in Arena A.
        cpu.state_mut().pc = PC_A1;
        cpu.state_mut().sp = STACK;
        cpu.state_mut().x[0] = 1;
        cpu.state_mut().x[3] = 0xaaaa;
        cpu.state_mut().x[4] = 0xbbbb;
        cpu.state_mut().nzcv = 0x4000_0000; // Z=1
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (101, 0xaaaa),
            "{regs:?}"
        );

        cpu.state_mut().pc = PC_A2;
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[1] = 2; // subs -> 1 (Z=0), falls through to svc
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[1], 1, "{regs:?}");

        cpu.state_mut().pc = PC_FP_A;
        cpu.state_mut().v[0] = [1.5f64.to_bits(), 0];
        cpu.state_mut().v[1] = [2.25f64.to_bits(), 0];
        cpu.state_mut().nzcv = 0x4000_0000;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(f64::from_bits(cpu.state().v[0][0]), 3.75, "{regs:?}");
        assert_eq!(
            unsafe { appine_dbt_veneer_count_for_test(space.as_raw_ptr()) },
            0,
            "Arena A alone must emit zero veneers ({regs:?})"
        );

        // 2. Advance allocator into Arena B (>= 128 MiB away from Arena A).
        unsafe { appine_dbt_advance_to_arena_b_for_test(space.as_raw_ptr()) };

        // 3. Compile PC_B1 in Arena B -> compile-time cross-half link to PC_A1 in Arena A!
        cpu.state_mut().pc = PC_B1;
        cpu.state_mut().x[0] = 5;
        cpu.state_mut().x[3] = 0x1111;
        cpu.state_mut().x[4] = 0x2222;
        cpu.state_mut().nzcv = 0x4000_0000; // Z=1 must survive veneer!
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (115, 0x1111),
            "{regs:?}"
        );
        let v_after_b1 = unsafe { appine_dbt_veneer_count_for_test(space.as_raw_ptr()) };
        assert_eq!(
            v_after_b1, 1,
            "PC_B1 -> PC_A1 must emit 1 center veneer ({regs:?})"
        );

        // 4. Compile PC_B2 in Arena B -> same target PC_A1 must deduplicate the existing veneer!
        cpu.state_mut().pc = PC_B2;
        cpu.state_mut().x[0] = 5;
        cpu.state_mut().nzcv = 0; // Z=0 must also survive veneer!
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (125, 0x2222),
            "{regs:?}"
        );
        assert_eq!(
            unsafe { appine_dbt_veneer_count_for_test(space.as_raw_ptr()) },
            v_after_b1,
            "second cross-half caller to PC_A1 must reuse the deduplicated veneer ({regs:?})"
        );

        // 5. Execute PC_A2 (Arena A) with x1=1 -> runtime R_CHAIN cross-half patch A -> B (PC_B1) -> A (PC_A1)!
        //    Attach a second thread so the unlocked !alone R_CHAIN path is exercised too.
        let _peer = Dbt::attach(&space, 0).unwrap();
        let chain_before = dbt.stats().exits_chain;
        cpu.state_mut().pc = PC_A2;
        cpu.state_mut().x[0] = 7;
        cpu.state_mut().x[1] = 1; // subs -> 0 (Z=1), takes b.eq PC_B1 -> b PC_A1
        cpu.state_mut().x[3] = 0x3333;
        cpu.state_mut().x[4] = 0x4444;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (117, 0x3333),
            "{regs:?}"
        );
        assert_eq!(
            dbt.stats().exits_chain,
            chain_before + 1,
            "first cross-half R_CHAIN exit should patch via center veneer ({regs:?})"
        );
        // Second run must stay 100% in-cache via the patched veneer (zero R_CHAIN exits)!
        cpu.state_mut().pc = PC_A2;
        cpu.state_mut().x[0] = 8;
        cpu.state_mut().x[1] = 1;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (118, 0x3333),
            "{regs:?}"
        );
        assert_eq!(
            dbt.stats().exits_chain,
            chain_before + 1,
            "patched cross-half veneer link must execute without R_CHAIN exits ({regs:?})"
        );

        // 6. FP-to-FP cross-half link (PC_FP_B in Arena B -> PC_FP_A+4 in Arena A) preserves V0..V31 & NZCV!
        cpu.state_mut().pc = PC_FP_B;
        cpu.state_mut().v[0] = [10.0f64.to_bits(), 0];
        cpu.state_mut().v[1] = [2.5f64.to_bits(), 0];
        cpu.state_mut().x[1] = 1; // subs -> Z=1
        cpu.state_mut().x[3] = 0x5555;
        cpu.state_mut().x[4] = 0x6666;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(f64::from_bits(cpu.state().v[0][0]), 15.0, "{regs:?}");
        assert_eq!(
            cpu.state().x[2],
            0x5555,
            "NZCV must survive FP cross-half veneer ({regs:?})"
        );

        // 7. Cross-half retirement forwarding: rewrite PC_A1 (add #100 -> add #200) while cursor is
        //    in Arena B so the forwarding stub lives in Arena B and PC_A1's Arena A entry jumps to
        //    it via a center veneer!
        write_insns(
            &mut page,
            PC_A1,
            &[
                0x9a84_0062, // csel x2, x3, x4, eq
                0x9103_2000, // add x0, x0, #200
                0xd400_0001, // svc #0
            ],
        );
        dbt.invalidate(&cpu, PC_A1, 16);
        // Calling PC_B1 (whose patched veneer still jumps to old PC_A1 in Arena A) must follow
        // PC_A1's cross-half forwarding stub -> retranslate PC_A1 -> return +200!
        cpu.state_mut().pc = PC_B1;
        cpu.state_mut().x[0] = 5;
        cpu.state_mut().nzcv = 0x4000_0000;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (215, 0x5555),
            "{regs:?}"
        );
        assert_eq!(
            dbt.stats().flushes,
            0,
            "cross-half retirement must not flush ({regs:?})"
        );

        // 8. Flush resets veneer island & returns allocator cleanly to Arena A, preserving routines!
        drop(_peer);
        dbt.flush();
        cpu.state_mut().pc = PC_A2;
        cpu.state_mut().x[0] = 3;
        cpu.state_mut().x[1] = 1;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            cpu.state().x[0],
            213,
            "routines must remain valid after flush ({regs:?})"
        );
        assert_eq!(
            unsafe { appine_dbt_veneer_count_for_test(space.as_raw_ptr()) },
            0,
            "flush + Arena A re-execution must reset veneer count to zero ({regs:?})"
        );

        drop(dbt);
        drop(space);
        appine_engine::unmap_written_code();
        assert_eq!(appine_engine::written_code_bytes(), 0);
    }
    appine_engine::trim_dbt_pool();
}

#[test]
fn d4b_cold_r_chain_stubs_arena_ab_at_entry_cas_and_reclaim() {
    if !Dbt::is_supported() {
        return;
    }
    if run_isolated_in_subprocess("d4b_cold_r_chain_stubs_arena_ab_at_entry_cas_and_reclaim") {
        return;
    }
    let _guard = lock_pool();
    unsafe extern "C" {
        fn appine_dbt_advance_to_arena_b_for_test(dbt: *mut std::ffi::c_void);
        fn appine_dbt_cold_stub_count_for_test(dbt: *const std::ffi::c_void) -> usize;
    }
    appine_engine::install_fault_guard();
    appine_engine::trim_dbt_pool();

    const BASE: u64 = 0x5200_0000;
    const STACK: u64 = 0x5201_0000;
    const PC_LEAF: u64 = BASE;
    const PC_RESOLVED: u64 = BASE + 0x20;
    const PC_UNRES_COND: u64 = BASE + 0x40;
    const PC_COND_TGT: u64 = BASE + 0x60;
    const PC_CALLER: u64 = BASE + 0x80;
    const PC_CALLEE: u64 = BASE + 0xa0;
    const PC_AT_ENTRY: u64 = BASE + 0xe0;
    const PC_AT_TGT1: u64 = BASE + 0x100;
    const PC_AT_TGT2: u64 = BASE + 0x120;
    const PC_ARENA_B: u64 = BASE + 0x140;
    const PC_ARENA_B_TGT: u64 = BASE + 0x160;

    let b_off = |from: u64, to: u64| -> u32 {
        0x1400_0000 | (((to.wrapping_sub(from) >> 2) as u32) & 0x03ff_ffff)
    };
    let bl_off = |from: u64, to: u64| -> u32 {
        0x9400_0000 | (((to.wrapping_sub(from) >> 2) as u32) & 0x03ff_ffff)
    };
    let beq_off = |from: u64, to: u64| -> u32 {
        0x5400_0000 | ((((to.wrapping_sub(from) >> 2) as u32) & 0x7ffff) << 5)
    };
    let write_insns = |page: &mut Page, pc: u64, insns: &[u32]| {
        let off = (pc - BASE) as usize;
        for (i, &w) in insns.iter().enumerate() {
            page.0[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
    };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut page = Box::new(Page([0; 4096]));
        let mut stack = Box::new(Page([0; 4096]));

        // PC_LEAF: add x0, x0, #1; svc #0
        write_insns(&mut page, PC_LEAF, &[0x9100_0400, SVC]);
        // PC_RESOLVED: add x0, x0, #2; b PC_LEAF (target compiled first -> 0 cold stubs)
        write_insns(
            &mut page,
            PC_RESOLVED,
            &[0x9100_0800, b_off(PC_RESOLVED + 4, PC_LEAF)],
        );
        // PC_UNRES_COND: fadd d0, d0, d1; subs x1, x1, #1; b.eq PC_COND_TGT; svc #0
        write_insns(
            &mut page,
            PC_UNRES_COND,
            &[
                0x1e61_2800, // fadd d0, d0, d1
                0xf100_0421, // subs x1, x1, #1
                beq_off(PC_UNRES_COND + 8, PC_COND_TGT),
                SVC,
            ],
        );
        // PC_COND_TGT: csel x2, x3, x4, eq; fadd d0, d0, d1; svc #0
        write_insns(&mut page, PC_COND_TGT, &[0x9a84_0062, 0x1e61_2800, SVC]);
        // PC_CALLER: bl PC_CALLEE; add x0, x0, #5; svc #0 (exercises 1-word BL landing pad!)
        // Make PC_CALLEE 10 insns so leaf-BL inlining does not inline it.
        write_insns(
            &mut page,
            PC_CALLER,
            &[bl_off(PC_CALLER, PC_CALLEE), 0x9100_1400, SVC],
        );
        write_insns(
            &mut page,
            PC_CALLEE,
            &[
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0x9100_0400,
                0xd65f_03c0, // ret
            ],
        );
        // PC_AT_ENTRY: single-instruction `b PC_AT_TGT1` (LINK_AT_ENTRY at code[ENTRY_CHECK_WORDS])
        write_insns(&mut page, PC_AT_ENTRY, &[b_off(PC_AT_ENTRY, PC_AT_TGT1)]);
        write_insns(&mut page, PC_AT_TGT1, &[0x9100_2800, SVC]); // add x0, x0, #10; svc
        write_insns(&mut page, PC_AT_TGT2, &[0x9100_5000, SVC]); // add x0, x0, #20; svc
        // PC_ARENA_B: subs x1, x1, #1; b.eq PC_ARENA_B_TGT; svc #0
        write_insns(
            &mut page,
            PC_ARENA_B,
            &[0xf100_0421, beq_off(PC_ARENA_B + 4, PC_ARENA_B_TGT), SVC],
        );
        // PC_ARENA_B_TGT: csel x2, x3, x4, eq; add x0, x0, #7; svc #0
        write_insns(&mut page, PC_ARENA_B_TGT, &[0x9a84_0062, 0x9100_1c00, SVC]);

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                BASE,
                NonNull::new(page.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                STACK - 4096,
                NonNull::new(stack.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }

        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut cpu = unsafe { Cpu::new(&mmu) };
        cpu.state_mut().sp = STACK;

        // 1. Pre-resolved link allocates ZERO cold stubs.
        cpu.state_mut().pc = PC_LEAF;
        cpu.state_mut().x[0] = 10;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 11, "{regs:?}");
        assert_eq!(
            unsafe { appine_dbt_cold_stub_count_for_test(space.as_raw_ptr()) },
            0,
            "{regs:?}"
        );
        cpu.state_mut().pc = PC_RESOLVED;
        cpu.state_mut().x[0] = 10;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 13, "{regs:?}");
        assert_eq!(
            unsafe { appine_dbt_cold_stub_count_for_test(space.as_raw_ptr()) },
            0,
            "already-resolved link must allocate 0 cold stubs ({regs:?})"
        );

        // 2. Unresolved conditional branch allocates 1 cold stub, preserves NZCV & FP on exit_cold,
        //    and patches out on first execution.
        cpu.state_mut().pc = PC_UNRES_COND;
        cpu.state_mut().v[0] = [1.0f64.to_bits(), 0];
        cpu.state_mut().v[1] = [0.5f64.to_bits(), 0];
        cpu.state_mut().x[1] = 2; // not taken first -> compiles PC_UNRES_COND with cold stub
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            unsafe { appine_dbt_cold_stub_count_for_test(space.as_raw_ptr()) },
            1,
            "unresolved cond branch must allocate 1 cold stub ({regs:?})"
        );
        let chains = dbt.stats().exits_chain;
        cpu.state_mut().pc = PC_UNRES_COND;
        cpu.state_mut().v[0] = [2.0f64.to_bits(), 0];
        cpu.state_mut().v[1] = [1.25f64.to_bits(), 0];
        cpu.state_mut().x[1] = 1; // Z=1, takes cold stub -> exit_cold -> links to PC_COND_TGT
        cpu.state_mut().x[3] = 0xaaaa;
        cpu.state_mut().x[4] = 0xbbbb;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(f64::from_bits(cpu.state().v[0][0]), 4.5, "{regs:?}");
        assert_eq!(
            cpu.state().x[2],
            0xaaaa,
            "NZCV must survive exit_cold ({regs:?})"
        );
        assert_eq!(dbt.stats().exits_chain, chains + 1, "{regs:?}");
        // Second taken execution must run with 0 new R_CHAIN exits.
        cpu.state_mut().pc = PC_UNRES_COND;
        cpu.state_mut().v[0] = [2.0f64.to_bits(), 0];
        cpu.state_mut().v[1] = [1.25f64.to_bits(), 0];
        cpu.state_mut().x[1] = 1;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(f64::from_bits(cpu.state().v[0][0]), 4.5, "{regs:?}");
        assert_eq!(cpu.state().x[2], 0xaaaa, "{regs:?}");
        assert_eq!(dbt.stats().exits_chain, chains + 1, "{regs:?}");

        // 3. 1-word BL call pad links cleanly on first return and stays linked.
        cpu.state_mut().pc = PC_CALLER;
        cpu.state_mut().x[0] = 1;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 15, "{regs:?}");
        let chains_bl = dbt.stats().exits_chain;
        cpu.state_mut().pc = PC_CALLER;
        cpu.state_mut().x[0] = 2;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 16, "{regs:?}");
        assert_eq!(dbt.stats().exits_chain, chains_bl, "{regs:?}");

        // 4. LINK_AT_ENTRY (`b PC_AT_TGT1` at code[2]): patches via cold-zone CAS check and
        //    retires cleanly when rewritten to `b PC_AT_TGT2`.
        cpu.state_mut().pc = PC_AT_ENTRY;
        cpu.state_mut().x[0] = 3;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 13, "{regs:?}");
        let chains_entry = dbt.stats().exits_chain;
        cpu.state_mut().pc = PC_AT_ENTRY;
        cpu.state_mut().x[0] = 4;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 14, "{regs:?}");
        assert_eq!(
            dbt.stats().exits_chain,
            chains_entry,
            "LINK_AT_ENTRY cold-zone CAS must patch site ({regs:?})"
        );
        // Rewrite and invalidate PC_AT_ENTRY -> must retire cleanly to PC_AT_TGT2!
        write_insns(&mut page, PC_AT_ENTRY, &[b_off(PC_AT_ENTRY, PC_AT_TGT2)]);
        dbt.invalidate(&cpu, PC_AT_ENTRY, 4);
        cpu.state_mut().pc = PC_AT_ENTRY;
        cpu.state_mut().x[0] = 4;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 24, "{regs:?}");

        // 5. Arena B cold stub zone: unresolved branch in Arena B routes through Arena B's top-down
        //    cold stub -> exit_cold at 126 MiB -> patches in Arena B, then flush resets to 0.
        unsafe { appine_dbt_advance_to_arena_b_for_test(space.as_raw_ptr()) };
        let cold_before_b = unsafe { appine_dbt_cold_stub_count_for_test(space.as_raw_ptr()) };
        cpu.state_mut().pc = PC_ARENA_B;
        cpu.state_mut().x[0] = 1;
        cpu.state_mut().x[1] = 2; // not taken first
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            unsafe { appine_dbt_cold_stub_count_for_test(space.as_raw_ptr()) },
            cold_before_b + 1,
            "Arena B unresolved branch must allocate 1 cold stub in Arena B ({regs:?})"
        );
        let chains_b = dbt.stats().exits_chain;
        cpu.state_mut().pc = PC_ARENA_B;
        cpu.state_mut().x[0] = 10;
        cpu.state_mut().x[1] = 1; // taken -> Arena B cold stub -> exit_cold -> patches!
        cpu.state_mut().x[3] = 0x7777;
        cpu.state_mut().x[4] = 0x8888;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (17, 0x7777),
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_chain, chains_b + 1, "{regs:?}");
        cpu.state_mut().pc = PC_ARENA_B;
        cpu.state_mut().x[0] = 20;
        cpu.state_mut().x[1] = 1;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(
            (cpu.state().x[0], cpu.state().x[2]),
            (27, 0x7777),
            "{regs:?}"
        );
        assert_eq!(dbt.stats().exits_chain, chains_b + 1, "{regs:?}");

        dbt.flush();
        // Trigger the requested flush via a 0-link block (PC_LEAF) and verify cold zones reset to 0.
        cpu.state_mut().pc = PC_LEAF;
        cpu.state_mut().x[0] = 5;
        run_to_svc(&mut dbt, &mut cpu);
        assert_eq!(cpu.state().x[0], 6, "{regs:?}");
        assert_eq!(
            unsafe { appine_dbt_cold_stub_count_for_test(space.as_raw_ptr()) },
            0,
            "flush must reset Arena A and Arena B cold stub zones ({regs:?})"
        );

        drop(dbt);
        drop(space);
        appine_engine::unmap_written_code();
        assert_eq!(appine_engine::written_code_bytes(), 0);
    }
    appine_engine::trim_dbt_pool();
}

#[test]
fn rodata_fold_propagates_konst_and_relro_revocation() {
    use appine_engine::UnshareResult;

    let _guard = lock_pool();
    if !Dbt::is_supported() {
        return;
    }

    const TEXT_VA: u64 = 0x1000_0000;
    const TARGET_VA: u64 = 0x1000_1000;
    const RELRO_VA: u64 = 0x1001_0000;
    const BSS_VA: u64 = 0x1002_0000;

    const TEXT_SRC: DbtSource = DbtSource {
        start: TEXT_VA,
        len: 0x2000,
        id: [70, 700, 0, 1, 0x20000],
    };
    const RELRO_HASH_A: u64 = 0x1234_5678_9abc_def0;
    const RELRO_HASH_B: u64 = 0xfedc_ba98_7654_3210;
    const RELRO_SRC_A: DbtSource = DbtSource {
        start: RELRO_VA,
        len: 4096,
        id: [70, 700, DbtSpace::RO_RELRO_FLAG, RELRO_HASH_A, 4096],
    };
    const RELRO_SRC_B: DbtSource = DbtSource {
        start: RELRO_VA,
        len: 4096,
        id: [70, 700, DbtSpace::RO_RELRO_FLAG, RELRO_HASH_B, 4096],
    };

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut text = Box::new(Page([0; 4096]));
        let mut target = Box::new(Page([0; 4096]));
        let mut relro = Box::new(Page([0; 4096]));
        let mut bss = Box::new(Page([0; 4096]));

        // RELRO[0x10] = BSS_VA + 0x20 (simulating __stack_chk_guard GOT pointer)
        // RELRO[0x18] = TARGET_VA     (simulating GOT function pointer)
        relro.0[0x10..0x18].copy_from_slice(&(BSS_VA + 0x20).to_le_bytes());
        relro.0[0x18..0x20].copy_from_slice(&TARGET_VA.to_le_bytes());
        bss.0[0x20..0x28].copy_from_slice(&0xaaaa_bbbb_cccc_dddd_u64.to_le_bytes());

        // Block 1 @ TEXT_VA:
        //   adrp x8, RELRO_VA        (+16 pages)
        //   ldr  x8, [x8, #0x10]     -> folded to BSS_VA + 0x20, propagates konst!
        //   ldr  x1, [x8]            -> known-address TLB deref of live BSS
        //   adrp x16, RELRO_VA       (+16 pages)
        //   ldr  x16, [x16, #0x18]   -> folded to TARGET_VA, propagates konst!
        //   br   x16                 -> constant BR direct chain to TARGET_VA!
        let adrp_x8 = 0x9000_0008 | ((16u32 >> 2) << 5);
        let adrp_x16 = 0x9000_0010 | ((16u32 >> 2) << 5);
        let prog = [
            adrp_x8,
            0xf940_0908, // ldr x8, [x8, #0x10]
            0xf940_0101, // ldr x1, [x8]
            adrp_x16,
            0xf940_0e10, // ldr x16, [x16, #0x18]
            0xd61f_0200, // br x16
        ];
        for (i, w) in prog.iter().enumerate() {
            text.0[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        // Target @ TARGET_VA: add x2, x1, #7; svc #0
        let tgt = [0x9100_1c22_u32, SVC];
        for (i, w) in tgt.iter().enumerate() {
            target.0[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                TEXT_VA,
                NonNull::new(text.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                TARGET_VA,
                NonNull::new(target.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                RELRO_VA,
                NonNull::new(relro.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ,
            )
            .unwrap();
            mmu.map(
                BSS_VA,
                NonNull::new(bss.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }
        let mut cpu = unsafe { Cpu::new(&mmu) };
        let space = DbtSpace::new(0, regs).unwrap();
        space.set_immutable_sources(&[TEXT_SRC]);
        assert_eq!(space.set_ro_sources(&[RELRO_SRC_A]), UnshareResult::Ok);
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        // First run translates TEXT_VA -> TARGET_VA and chains constant BR directly.
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[1], 0xaaaa_bbbb_cccc_dddd, "{regs:?}");
        assert_eq!(cpu.state().x[2], 0xaaaa_bbbb_cccc_dde4, "{regs:?}");

        // Live BSS update is observed (only the GOT pointer was folded, not the BSS deref)
        // AND the constant BR through GOT executes with zero exits_lookup & zero exits_chain!
        bss.0[0x20..0x28].copy_from_slice(&0x1111_2222_3333_4444_u64.to_le_bytes());
        let chains_before = dbt.stats().exits_chain;
        let lookup_before = dbt.stats().exits_lookup;
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(cpu.state().x[1], 0x1111_2222_3333_4444, "{regs:?}");
        assert_eq!(cpu.state().x[2], 0x1111_2222_3333_444b, "{regs:?}");
        assert_eq!(
            dbt.stats().exits_chain,
            chains_before,
            "GOT-folded constant BR must chain directly ({regs:?})"
        );
        assert_eq!(
            dbt.stats().exits_lookup,
            lookup_before,
            "GOT-folded constant BR must not take indirect lookup exit ({regs:?})"
        );

        // Revoking/updating RELRO_SRC_A -> RELRO_SRC_B surgically retires TEXT_VA even though
        // TEXT_VA < RELRO_VA (zero full flush!), so updated RELRO contents take effect!
        bss.0[0x40..0x48].copy_from_slice(&0x9999_8888_7777_6666_u64.to_le_bytes());
        relro.0[0x10..0x18].copy_from_slice(&(BSS_VA + 0x40).to_le_bytes());
        assert_eq!(space.set_ro_sources(&[RELRO_SRC_B]), UnshareResult::Ok);
        assert_eq!(
            dbt.stats().flushes,
            0,
            "RELRO update must retire surgically without full flush ({regs:?})"
        );
        cpu.tlb_flush();
        cpu.state_mut().pc = TEXT_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            cpu.state().x[1],
            0x9999_8888_7777_6666,
            "surgical RELRO revocation must observe new GOT entry ({regs:?})"
        );
        assert_eq!(cpu.state().x[2], 0x9999_8888_7777_666d, "{regs:?}");
    }
    appine_engine::trim_dbt_pool();
}

#[test]
fn folded_forward_branch_join_preserves_matching_konst_and_affine() {
    let _guard = lock_pool();
    if !Dbt::is_supported() {
        return;
    }
    const CODE_VA: u64 = 0x1100_0000;
    const DATA_VA: u64 = 0x1100_4000;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let mut code = Box::new(Page([0; 4096]));
        let mut data = Box::new(Page([0; 4096]));
        for i in 0..32u32 {
            let off = (i as usize) * 8;
            data.0[off..off + 8].copy_from_slice(&(0x100u64 + i as u64).to_le_bytes());
        }

        // Case 1 @ CODE_VA + 0x00: Matching affine & konst across a folded forward branch.
        //   add x9, x8, #16        (x9 = x8 + 16)
        //   cbz x0, +2             (skip nop)
        //   add x3, x3, #1         (does not touch x8 or x9)
        //   ldr x1, [x8, #0]       (join point! x9 == x8 + 16 must survive -> groups with x8!)
        //   ldr x2, [x9, #0]       (groups with x8 via affine alias x9 = x8 + 16!)
        //   svc #0
        let case1 = [
            0x9100_4109_u32, // add x9, x8, #16
            0xb400_0040,     // cbz x0, +8
            0x9100_0463,     // add x3, x3, #1
            0xf940_0101,     // ldr x1, [x8, #0]
            0xf940_0122,     // ldr x2, [x9, #0]
            SVC,
        ];
        for (i, w) in case1.iter().enumerate() {
            code.0[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        // Case 2 @ CODE_VA + 0x80: Differing affine across a folded forward branch must be killed!
        //   add x9, x8, #16        (taken edge: x9 = x8 + 16)
        //   cbz x0, +2
        //   add x9, x8, #32        (fallthrough edge: x9 = x8 + 32)
        //   ldr x1, [x8, #0]       (join point! x9 differs -> MUST NOT group x9 as x8+16!)
        //   ldr x2, [x9, #0]
        //   svc #0
        let case2 = [
            0x9100_4109_u32, // add x9, x8, #16
            0xb400_0040,     // cbz x0, +8
            0x9100_8109,     // add x9, x8, #32
            0xf940_0101,     // ldr x1, [x8, #0]
            0xf940_0122,     // ldr x2, [x9, #0]
            SVC,
        ];
        for (i, w) in case2.iter().enumerate() {
            code.0[0x80 + i * 4..0x80 + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        // Case 3 @ CODE_VA + 0x100: Matching vs differing konst across folded forward branch.
        //   adrp x10, DATA_VA      (+4 pages)
        //   adrp x11, DATA_VA      (+4 pages)
        //   cbz  x0, +2
        //   add  x11, x11, #64     (x11 differs; x10 still DATA_VA on both edges!)
        //   ldr  x1, [x10, #8]     (join: x10 known == DATA_VA)
        //   ldr  x2, [x11, #8]     (join: x11 killed -> reads DATA_VA+8 when x0==0, +72 when x0!=0)
        //   svc  #0
        let adrp_x10 = 0x9000_000a | ((4u32 >> 2) << 5);
        let adrp_x11 = 0x9000_000b | ((4u32 >> 2) << 5);
        let case3 = [
            adrp_x10,
            adrp_x11,
            0xb400_0040, // cbz x0, +8
            0x9101_016b, // add x11, x11, #64
            0xf940_0541, // ldr x1, [x10, #8]
            0xf940_0562, // ldr x2, [x11, #8]
            SVC,
        ];
        for (i, w) in case3.iter().enumerate() {
            code.0[0x100 + i * 4..0x100 + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        let mut mmu = Mmu::new();
        unsafe {
            mmu.map(
                CODE_VA,
                NonNull::new(code.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::EXEC,
            )
            .unwrap();
            mmu.map(
                DATA_VA,
                NonNull::new(data.0.as_mut_ptr()).unwrap(),
                4096,
                prot::READ | prot::WRITE,
            )
            .unwrap();
        }
        let mut cpu = unsafe { Cpu::new(&mmu) };
        let space = DbtSpace::new(0, regs).unwrap();
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        // Case 1: x8 and x9 group across the join!
        let grp_before = dbt.stats().insns_grouped;
        cpu.state_mut().pc = CODE_VA;
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[3] = 10;
        cpu.state_mut().x[8] = DATA_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            (cpu.state().x[1], cpu.state().x[2], cpu.state().x[3]),
            (0x100, 0x102, 10)
        );
        assert!(
            dbt.stats().insns_grouped > grp_before,
            "matching affine alias must survive folded forward-branch join ({regs:?})"
        );
        cpu.state_mut().pc = CODE_VA;
        cpu.state_mut().x[0] = 1;
        cpu.state_mut().x[3] = 10;
        cpu.state_mut().x[8] = DATA_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            (cpu.state().x[1], cpu.state().x[2], cpu.state().x[3]),
            (0x100, 0x102, 11)
        );

        // Case 2: differing affine alias is killed at join -> both paths read exact slots.
        cpu.state_mut().pc = CODE_VA + 0x80;
        cpu.state_mut().x[0] = 0;
        cpu.state_mut().x[8] = DATA_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            (cpu.state().x[1], cpu.state().x[2]),
            (0x100, 0x102),
            "{regs:?}"
        );
        cpu.state_mut().pc = CODE_VA + 0x80;
        cpu.state_mut().x[0] = 1;
        cpu.state_mut().x[8] = DATA_VA;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            (cpu.state().x[1], cpu.state().x[2]),
            (0x100, 0x104),
            "{regs:?}"
        );

        // Case 3: matching vs differing konst across join.
        cpu.state_mut().pc = CODE_VA + 0x100;
        cpu.state_mut().x[0] = 0;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            (cpu.state().x[1], cpu.state().x[2]),
            (0x101, 0x101),
            "{regs:?}"
        );
        cpu.state_mut().pc = CODE_VA + 0x100;
        cpu.state_mut().x[0] = 1;
        assert_eq!(dbt.run(&mut cpu), Exit::Svc { imm: 0 });
        assert_eq!(
            (cpu.state().x[1], cpu.state().x[2]),
            (0x101, 0x109),
            "{regs:?}"
        );
    }
    appine_engine::trim_dbt_pool();
}

#[test]
fn code_group_private_invalidate_preserves_other_members() {
    let Some(space) = DbtSpace::new(0, DbtRegs::Default) else {
        return;
    };
    let tag1 = space.new_tag().unwrap();
    let tag2 = space.new_tag().unwrap();
    const SHARED_CODE: u64 = CODE;
    const IVAU_CODE: u64 = CODE + 0x40;
    const PRIV_CODE: u64 = CODE + PAGE_SIZE;
    space.share(&[DbtSource {
        start: SHARED_CODE,
        len: PAGE_SIZE,
        id: [1, 2, 3, 4, 5],
    }]);

    let mut g1 = Guest::new();
    let mut g2 = Guest::new();
    for g in [&mut g1, &mut g2] {
        g.code(SHARED_CODE, &[movz_x0(77), SVC]);
        g.code(IVAU_CODE, &[0xd50b_7521, 0xd503_3b9f, SVC]); // ic ivau, x1; dsb ish; svc #0
    }
    g1.code(PRIV_CODE, &[movz_x0(111), SVC]);
    g2.code(PRIV_CODE, &[movz_x0(222), SVC]);

    let mut dbt1 = Dbt::attach(&space, tag1).unwrap();
    let mut dbt2 = Dbt::attach(&space, tag2).unwrap();

    let run_pc = |dbt: &mut Dbt, g: &mut Guest, pc: u64| -> u64 {
        g.cpu.state_mut().pc = pc;
        run_to_svc(dbt, &mut g.cpu);
        g.cpu.state().x[0]
    };

    assert_eq!(run_pc(&mut dbt1, &mut g1, SHARED_CODE), 77);
    assert_eq!(run_pc(&mut dbt2, &mut g2, SHARED_CODE), 77);
    assert_eq!(run_pc(&mut dbt1, &mut g1, PRIV_CODE), 111);
    assert_eq!(run_pc(&mut dbt2, &mut g2, PRIV_CODE), 222);

    let m2_blocks_before = dbt2.stats().blocks;
    let check_m1_priv_update =
        |dbt1: &mut Dbt,
         g1: &mut Guest,
         dbt2: &mut Dbt,
         g2: &mut Guest,
         val: u16,
         invalidate: fn(&mut Dbt, &mut Guest)| {
            let inv_before = dbt1.stats().invalidated;
            g1.code(PRIV_CODE, &[movz_x0(val), SVC]);
            invalidate(dbt1, g1);
            assert_eq!(dbt1.stats().invalidated, inv_before + 1);
            assert_eq!(run_pc(dbt1, g1, PRIV_CODE), u64::from(val));
            assert_eq!(run_pc(dbt2, g2, PRIV_CODE), 222);
            assert_eq!(dbt2.stats().blocks, m2_blocks_before);
        };

    // 1. ic ivau (dbt_code_changed) on member 1's private page retires only member 1's block.
    check_m1_priv_update(&mut dbt1, &mut g1, &mut dbt2, &mut g2, 333, |dbt, g| {
        g.cpu.state_mut().x[1] = PRIV_CODE;
        g.cpu.state_mut().pc = IVAU_CODE;
        run_to_svc(dbt, &mut g.cpu);
    });

    // 2. Small-range appine_dbt_invalidate on member 1's private page preserves member 2.
    check_m1_priv_update(&mut dbt1, &mut g1, &mut dbt2, &mut g2, 444, |dbt, g| {
        dbt.invalidate(&g.cpu, PRIV_CODE, PAGE_SIZE);
    });

    // 3. Large (>= INVALIDATE_MAX_PAGES) private-only range invalidation preserves member 2
    //    and shared blocks while retiring member 1's changed private block.
    check_m1_priv_update(&mut dbt1, &mut g1, &mut dbt2, &mut g2, 555, |dbt, g| {
        dbt.invalidate(&g.cpu, PRIV_CODE, 300 * PAGE_SIZE);
    });
    assert_eq!(run_pc(&mut dbt2, &mut g2, SHARED_CODE), 77);
    assert_eq!(dbt2.stats().blocks, m2_blocks_before);

    // 4. Invalidating the shared page from member 1 still retires the shared (tag-0) block.
    let inv_before = dbt1.stats().invalidated;
    g1.code(SHARED_CODE, &[movz_x0(88), SVC]);
    g2.code(SHARED_CODE, &[movz_x0(88), SVC]);
    dbt1.invalidate(&g1.cpu, SHARED_CODE, PAGE_SIZE);
    assert_eq!(dbt1.stats().invalidated, inv_before + 1);
    assert_eq!(run_pc(&mut dbt1, &mut g1, SHARED_CODE), 88);
    assert_eq!(run_pc(&mut dbt2, &mut g2, SHARED_CODE), 88);
    assert_eq!(dbt2.stats().blocks, m2_blocks_before);
}

#[cfg(target_os = "linux")]
struct DirectArenaReservation {
    base: u64,
}

#[cfg(target_os = "linux")]
impl DirectArenaReservation {
    const SIZE: usize = 32 << 30;
    const GUARD_BYTES: usize = 64 << 10;

    fn reserve() -> Self {
        const MAP_FIXED_NOREPLACE: libc::c_int = 0x10_0000;
        let candidates = [
            0x40_0000_0000u64,
            0x60_0000_0000,
            0x30_0000_0000,
            0x20_0000_0000,
            0x70_0000_0000,
            0x10_0000_0000,
        ];
        for base in candidates {
            let start = (base - Self::GUARD_BYTES as u64) as *mut libc::c_void;
            let ptr = unsafe {
                libc::mmap(
                    start,
                    Self::SIZE + 2 * Self::GUARD_BYTES,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE
                        | libc::MAP_ANONYMOUS
                        | libc::MAP_NORESERVE
                        | MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED && ptr == start {
                return Self { base };
            }
            if ptr != libc::MAP_FAILED {
                unsafe { libc::munmap(ptr, Self::SIZE + 2 * Self::GUARD_BYTES) };
            }
        }
        panic!("could not reserve a 32 GiB Direct Arena slot");
    }

    fn reset_prot_none(&self, gva: u64, len: usize) {
        let addr = (self.base + gva) as *mut libc::c_void;
        let ptr = unsafe {
            libc::mmap(
                addr,
                len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        assert_eq!(ptr, addr);
    }
}

#[cfg(target_os = "linux")]
impl Drop for DirectArenaReservation {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(
                (self.base - Self::GUARD_BYTES as u64) as *mut libc::c_void,
                Self::SIZE + 2 * Self::GUARD_BYTES,
            );
        }
    }
}

#[cfg(target_os = "linux")]
struct SharedMemfd {
    fd: libc::c_int,
    host: *mut u8,
    len: usize,
}

#[cfg(target_os = "linux")]
impl SharedMemfd {
    fn new(name: &std::ffi::CStr, pages: usize) -> Self {
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let len = pages * PAGE_SIZE as usize;
        assert_eq!(unsafe { libc::ftruncate(fd, len as libc::off_t) }, 0);
        let host = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert_ne!(host, libc::MAP_FAILED);
        Self {
            fd,
            host: host.cast(),
            len,
        }
    }

    fn page_ptr(&self, page_idx: usize) -> *mut u8 {
        unsafe { self.host.add(page_idx * PAGE_SIZE as usize) }
    }

    fn page_non_null(&self, page_idx: usize) -> std::ptr::NonNull<u8> {
        std::ptr::NonNull::new(self.page_ptr(page_idx)).unwrap()
    }

    fn mirror_pages(
        &self,
        arena: &DirectArenaReservation,
        gva: u64,
        page_idx: usize,
        pages: usize,
        prot_flags: libc::c_int,
    ) {
        let addr = (arena.base + gva) as *mut libc::c_void;
        let ptr = unsafe {
            libc::mmap(
                addr,
                pages * PAGE_SIZE as usize,
                prot_flags,
                libc::MAP_SHARED | libc::MAP_FIXED,
                self.fd,
                (page_idx as libc::off_t) * (PAGE_SIZE as libc::off_t),
            )
        };
        assert_eq!(ptr, addr);
    }

    fn truncate(&self, len: libc::off_t) {
        assert_eq!(unsafe { libc::ftruncate(self.fd, len) }, 0);
    }
}

#[cfg(target_os = "linux")]
impl Drop for SharedMemfd {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.host.cast(), self.len);
            libc::close(self.fd);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_arena_loads_stores_faults_tbi_atomics_watchpoints_and_mt() {
    if !Dbt::is_supported() {
        return;
    }
    appine_engine::install_fault_guard();

    // Non-contiguous bitmask bases (like 0x50_0000_0000) must be rejected; power-of-two /
    // contiguous-run bases must be accepted.
    assert!(unsafe { DbtSpace::new_with_arena(0, DbtRegs::Default, 0x50_0000_0000) }.is_none());
    assert!(unsafe { DbtSpace::new_with_arena(0, DbtRegs::Default, 0x40_0000_1000) }.is_none());

    let arena = DirectArenaReservation::reserve();
    let arena_base = arena.base;

    // Back 4 guest pages with a shared memfd mirrored into [arena_base + DATA_GVA, ...).
    const DATA_PAGES: usize = 4;
    const DATA_GVA: u64 = 0x10_0000;
    let memfd = SharedMemfd::new(c"direct-arena-test", DATA_PAGES);
    memfd.mirror_pages(
        &arena,
        DATA_GVA,
        0,
        DATA_PAGES,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    let data_len = DATA_PAGES * PAGE_SIZE as usize;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let space =
            unsafe { DbtSpace::new_with_arena(0, regs, arena_base) }.expect("direct arena space");
        assert_eq!(space.arena_base(), arena_base);
        // Regression test: registered memops on a Direct Arena space with n == 0 (< 32) skip the
        // in-cache memop stub cleanly and never spin on STALE in prepare_block/valid_prep.
        space.set_memops(&[DbtMemop {
            pc: CODE,
            kind: MEMOP_MEMCPY,
            reserved: 0,
        }]);
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        let mut g = Guest::new();
        unsafe {
            g.mmu
                .map(
                    DATA_GVA,
                    memfd.page_non_null(0),
                    data_len as u64,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
        }

        // 1. Direct loads/stores, LDP/STP, unaligned page-crossing (4094), SIMD LDR/STR Q,
        //    and TBI0-tagged pointer access (0xab00_...).
        let prog = CODE;
        g.code(
            prog,
            &[
                0xf900_0001, // str x1, [x0, #0]
                0xf940_0002, // ldr x2, [x0, #0]
                0xa900_1403, // stp x3, x5, [x0, #0]
                0xf900_0404, // str x4, [x0, #8]
                // Unaligned 8-byte store & load crossing 4 KiB page boundary at x6 = DATA + 4094
                0xf900_00c7, // str x7, [x6, #0]
                0xf940_00c8, // ldr x8, [x6, #0]
                // TBI-tagged pointer load (x9 = 0xab00_0000_0010_0000) -> falls through to Tier 0!
                0xf940_012a, // ldr x10, [x9, #0]
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = prog;
            s.sp = DATA_GVA + 3 * PAGE_SIZE;
            s.x[0] = DATA_GVA;
            s.x[1] = 0x1111_2222_3333_4444;
            s.x[3] = 0xaaaa_bbbb_cccc_dddd;
            s.x[4] = 0x5555_6666_7777_8888;
            s.x[5] = 0x9999_0000_1111_2222;
            s.x[6] = DATA_GVA + PAGE_SIZE - 2;
            s.x[7] = 0x0102_0304_0506_0708;
            s.x[9] = (0xabu64 << 56) | DATA_GVA;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[2], 0x1111_2222_3333_4444);
        assert_eq!(g.cpu.state().x[8], 0x0102_0304_0506_0708);
        assert_eq!(g.cpu.state().x[10], 0xaaaa_bbbb_cccc_dddd);

        // 2. Precise SIGSEGV recovery: fault on PROT_NONE unmapped guest page preserves exact
        //    pc, GPRs, sp, nzcv, and live SIMD v0, and reports exact fault_addr = gva!
        const UNMAPPED_GVA: u64 = 0x20_0000;
        let fault_prog = CODE + 0x100;
        g.code(
            fault_prog,
            &[
                0x3dc0_0000, // ldr q0, [x0, #0]  (activates dbt_fp_loaded = 1!)
                0xf940_0022, // ldr x2, [x1, #0]  (faults at UNMAPPED_GVA!)
                SVC,
            ],
        );
        unsafe {
            let p = memfd.page_ptr(0).cast::<u64>();
            p.write_volatile(0x1234_5678_9abc_def0);
            p.add(1).write_volatile(0x0fed_cba9_8765_4321);
        }
        {
            let s = g.cpu.state_mut();
            s.pc = fault_prog;
            s.sp = DATA_GVA + 3 * PAGE_SIZE;
            s.nzcv = 0xa000_0000;
            s.x[0] = DATA_GVA;
            s.x[1] = UNMAPPED_GVA + 0x38;
            s.x[11] = 0xdead_beef_1234_5678;
        }
        let exit = dbt.run(&mut g.cpu);
        assert_eq!(
            exit,
            Exit::Fault {
                addr: UNMAPPED_GVA + 0x38,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} direct-arena SIGSEGV must report exact fault_addr"
        );
        assert_eq!(
            g.cpu.state().pc,
            fault_prog + 4,
            "{regs:?} exact faulting pc"
        );
        assert_eq!(g.cpu.state().nzcv, 0xa000_0000, "{regs:?} nzcv preserved");
        assert_eq!(
            g.cpu.state().x[11],
            0xdead_beef_1234_5678,
            "{regs:?} GPR preserved"
        );
        assert_eq!(
            g.cpu.state().v[0],
            [0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321],
            "{regs:?} live SIMD v0 preserved across SIGSEGV"
        );

        // 3. Hot-trace (dbt_trace) fault recovery regression test (reproduces Geekbench 7 HTML5
        //    Browser SIGSEGV): a 2-segment hot loop triggers trace compilation, then executes
        //    `stp q1, q0, [x4, #0]` against UNMAPPED_GVA inside the compiled trace and must
        //    recover cleanly with exact pc, GPRs, live SIMD v0/v1, and fault address.
        let trace_prog = CODE + 0x200;
        g.code(
            trace_prog,
            &[
                0xf100_0421, // subs x1, x1, #1
                0x5400_00e0, // b.eq +28 (done)
                0x1400_0002, // b +8 (block_b; forces 2 trace segments)
                0xd503_201f, // nop
                0xf101_903f, // cmp x1, #100
                0x9a80_0044, // csel x4, x2, x0, eq
                0xad00_0081, // stp q1, q0, [x4, #0]
                0x17ff_fff9, // b -28 (trace_prog)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = trace_prog;
            s.sp = DATA_GVA + 3 * PAGE_SIZE;
            s.x[0] = DATA_GVA;
            s.x[1] = 5000;
            s.x[2] = UNMAPPED_GVA;
            s.v[0] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
            s.v[1] = [0xaaaa_bbbb_cccc_dddd, 0x9999_8888_7777_6666];
        }
        let texit = loop {
            match dbt.run(&mut g.cpu) {
                Exit::Kick => continue,
                other => break other,
            }
        };
        assert_eq!(
            texit,
            Exit::Fault {
                addr: UNMAPPED_GVA,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?} hot trace STP Q1, Q0 SIGSEGV must recover cleanly (never HostFault)"
        );
        assert!(
            dbt.stats().traces >= 1,
            "{regs:?} expected hot trace compilation before fault (traces={})",
            dbt.stats().traces
        );
        assert_eq!(
            g.cpu.state().pc,
            trace_prog + 0x18,
            "{regs:?} exact trace fault pc"
        );
        assert_eq!(
            g.cpu.state().x[1],
            100,
            "{regs:?} exact trace iteration count"
        );
        assert_eq!(
            g.cpu.state().v[0],
            [0x1111_2222_3333_4444, 0x5555_6666_7777_8888],
            "{regs:?} v0 preserved across hot-trace fault"
        );
        assert_eq!(
            g.cpu.state().v[1],
            [0xaaaa_bbbb_cccc_dddd, 0x9999_8888_7777_6666],
            "{regs:?} v1 preserved across hot-trace fault"
        );

        // 4. Hardware watchpoint fallback: setting a watchpoint on DATA_GVA must fire Watchpoint!
        g.cpu
            .state_mut()
            .set_hw_debug(&[], &[(DATA_GVA, DATA_GVA + 8, WATCH_LOAD)]);
        g.cpu.state_mut().pc = prog;
        g.cpu.state_mut().x[0] = DATA_GVA;
        let wexit = dbt.run(&mut g.cpu);
        assert_eq!(
            wexit,
            Exit::Fault {
                addr: DATA_GVA,
                access: Access::Read,
                kind: FaultKind::Watchpoint,
            },
            "{regs:?} watchpoint must fire even in Direct Arena space"
        );
        g.cpu.state_mut().set_hw_debug(&[], &[]);
    }

    // 5. Multi-threaded 8-thread concurrent LSE atomic LDADDAL on the same Direct Arena slot!
    let space = unsafe { DbtSpace::new_with_arena(0, DbtRegs::Default, arena_base) }
        .expect("mt arena space");
    let mmu = Mmu::new();
    let mut code_page = vec![0u32; PAGE_SIZE as usize / 4];
    // Loop: x1 iterations of `ldaddal x2, xzr, [x0]`; subs x1, x1, #1; b.ne -8; svc #0
    code_page[0] = 0xf8e2_001f; // ldaddal x2, xzr, [x0]
    code_page[1] = 0xf100_0421; // subs x1, x1, #1
    code_page[2] = 0x54ff_ffc1; // b.ne -8
    code_page[3] = SVC;
    let code_host = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            PAGE_SIZE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(code_host, libc::MAP_FAILED);
    unsafe {
        std::ptr::copy_nonoverlapping(code_page.as_ptr(), code_host.cast(), code_page.len());
        mmu.map_shared(
            CODE,
            std::ptr::NonNull::new(code_host.cast()).unwrap(),
            PAGE_SIZE,
            prot::READ | prot::EXEC,
        )
        .unwrap();
        mmu.map_shared(
            DATA_GVA,
            memfd.page_non_null(0),
            data_len as u64,
            prot::READ | prot::WRITE,
        )
        .unwrap();
        memfd.page_ptr(0).cast::<u64>().write_volatile(0);
    }
    const THREADS: u64 = 8;
    const ITERS: u64 = 20_000;
    std::thread::scope(|sc| {
        for _ in 0..THREADS {
            let sp = space.clone();
            let mmu_ptr = &mmu as *const Mmu as usize;
            sc.spawn(move || {
                let mut dbt = Dbt::attach(&sp, 0).unwrap();
                let mmu_ref = unsafe { &*(mmu_ptr as *const Mmu) };
                let mut cpu = unsafe { Cpu::new(mmu_ref) };
                {
                    let s = cpu.state_mut();
                    s.pc = CODE;
                    s.sp = DATA_GVA + 3 * PAGE_SIZE;
                    s.x[0] = DATA_GVA;
                    s.x[1] = ITERS;
                    s.x[2] = 1;
                }
                loop {
                    match dbt.run(&mut cpu) {
                        Exit::Svc { .. } => break,
                        Exit::Kick => continue,
                        other => panic!("unexpected mt exit: {other:?}"),
                    }
                }
            });
        }
    });
    let final_sum = unsafe { memfd.page_ptr(0).cast::<u64>().read_volatile() };
    assert_eq!(
        final_sum,
        THREADS * ITERS,
        "8-thread direct-arena LDADDAL lost updates"
    );

    unsafe {
        libc::munmap(code_host, PAGE_SIZE as usize);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_arena_guard_band_ldp_writeback_exclusives_and_prot_read() {
    if !Dbt::is_supported() {
        return;
    }
    appine_engine::install_fault_guard();

    let arena = DirectArenaReservation::reserve();
    let arena_base = arena.base;

    const NUM_PAGES: usize = 7;
    let memfd = SharedMemfd::new(c"direct-arena-edge", NUM_PAGES);

    const LDP_A: u64 = 0x10_0000; // page 0 mapped RW; page 1 unmapped initially then mapped
    const LDP_B: u64 = 0x12_0000; // page 2 unmapped; page 3 mapped RW
    const RO_GVA: u64 = 0x14_0000; // page 4 mapped PROT_READ
    const EXCL_GVA: u64 = 0x16_0000; // page 6 mapped RW (atomics + stack)
    const HIGH_GVA: u64 = 32u64 << 30; // page 5 mapped ONLY in soft-MMU (upper guard band)
    const UNMAPPED_GVA: u64 = 0x20_0000;

    // Populate sentinel values via the RW host view of the memfd.
    unsafe {
        memfd
            .page_ptr(0)
            .add(PAGE_SIZE as usize - 8)
            .cast::<u64>()
            .write_volatile(0x1122_3344_5566_7788);
        memfd
            .page_ptr(1)
            .cast::<u64>()
            .write_volatile(0x99aa_bbcc_ddee_ff00);
        memfd
            .page_ptr(3)
            .cast::<u64>()
            .write_volatile(0xfeed_face_cafe_beef);
        memfd
            .page_ptr(4)
            .cast::<u64>()
            .write_volatile(0x0102_0304_0506_0708);
        memfd
            .page_ptr(4)
            .add(0x20)
            .cast::<u64>()
            .write_volatile(0xa5a5_5a5a_dead_beef);
        memfd
            .page_ptr(5)
            .add(8)
            .cast::<u64>()
            .write_volatile(0x7777_8888_9999_aaaa);
    }

    memfd.mirror_pages(&arena, LDP_A, 0, 1, libc::PROT_READ | libc::PROT_WRITE);
    memfd.mirror_pages(
        &arena,
        LDP_B + PAGE_SIZE,
        3,
        1,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    memfd.mirror_pages(&arena, RO_GVA, 4, 1, libc::PROT_READ);
    memfd.mirror_pages(&arena, EXCL_GVA, 6, 1, libc::PROT_READ | libc::PROT_WRITE);

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        // Restore LDP_A + PAGE_SIZE to PROT_NONE before each register-set iteration.
        arena.reset_prot_none(LDP_A + PAGE_SIZE, PAGE_SIZE as usize);

        let space = unsafe { DbtSpace::new_with_arena(0, regs, arena_base) }
            .expect("direct arena edge space");
        let mut dbt = Dbt::attach(&space, 0).unwrap();

        let mut g = Guest::new();
        unsafe {
            g.mmu
                .map(
                    LDP_A,
                    memfd.page_non_null(0),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    LDP_B + PAGE_SIZE,
                    memfd.page_non_null(3),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(RO_GVA, memfd.page_non_null(4), PAGE_SIZE, prot::READ)
                .unwrap();
            g.mmu
                .map(
                    HIGH_GVA,
                    memfd.page_non_null(5),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    EXCL_GVA,
                    memfd.page_non_null(6),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
        }

        // 1. Guard-band underflow (`APPINE_ARENA_RECOVER_STEP_TIER0` replay -> exact 64-bit addr).
        let underflow_pc = CODE;
        g.code(
            underflow_pc,
            &[
                0xf85f_0002, // ldur x2, [x0, #-16]
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = underflow_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = 0;
            s.x[2] = 0xbad0;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                // 0u64.wrapping_sub(16) = 0xffff_ffff_ffff_fff0; Tier 0 untags the top byte (TBI0).
                addr: 0x00ff_ffff_ffff_fff0,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} lower guard-band underflow must replay in Tier 0 with exact untagged addr"
        );
        assert_eq!(g.cpu.state().pc, underflow_pc);
        assert_eq!(g.cpu.state().x[0], 0);

        // 2. Guard-band overflow (`APPINE_ARENA_RECOVER_STEP_TIER0` replay):
        //    (a) unmapped at 32 GiB + 0x2008 -> exact Fault
        //    (b) mapped in soft-MMU at 32 GiB + 8 -> succeeds in Tier 0 and resumes to SVC!
        let overflow_pc = CODE + 0x100;
        g.code(
            overflow_pc,
            &[
                0xf940_0802, // ldr x2, [x0, #16]
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = overflow_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = HIGH_GVA - 8; // base < 32 GiB; effective addr = HIGH_GVA + 8 (mapped in MMU)
            s.x[2] = 0;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(
            g.cpu.state().x[2],
            0x7777_8888_9999_aaaa,
            "{regs:?} upper guard-band replay must succeed when mapped in soft-MMU"
        );

        let overflow_fault_pc = CODE + 0x140;
        // Base = 32 GiB - 0x400 (< 32 GiB); effective addr = 32 GiB + 0x1400 (in 64 KiB guard
        // band and unmapped in soft-MMU).
        g.code(
            overflow_fault_pc,
            &[
                0xf94c_0002, // ldr x2, [x0, #0x1800] (uimm12 = 0x300)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = overflow_fault_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = HIGH_GVA - 0x400;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: HIGH_GVA + 0x1400,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} upper guard-band overflow on unmapped page must report exact Fault"
        );
        assert_eq!(g.cpu.state().pc, overflow_fault_pc);

        // 3. Page-crossing LDP Rt == Rn / Rt2 == Rn (plus stolen+Rn combos):
        //    Rn MUST stay intact on Data Abort so restarting after mapping page 1 succeeds.
        let ldp_cases: &[(u64, u32, &str)] = &[
            (CODE + 0x200, 0xa940_0400, "ldp x0, x1, [x0, #0]"),
            (CODE + 0x240, 0xa940_0001, "ldp x1, x0, [x0, #0]"),
            (CODE + 0x280, 0xa940_4800, "ldp x0, x18, [x0, #0]"),
            (CODE + 0x2c0, 0xa940_0012, "ldp x18, x0, [x0, #0]"),
        ];
        let cross_a = LDP_A + PAGE_SIZE - 8;
        let cross_b = LDP_B + PAGE_SIZE - 8;
        for &(pc, insn, label) in ldp_cases {
            g.code(pc, &[insn, SVC]);
            {
                let s = g.cpu.state_mut();
                s.pc = pc;
                s.sp = EXCL_GVA + PAGE_SIZE;
                s.x[0] = cross_a;
                s.x[1] = 0xdead_0001;
                s.x[18] = 0xdead_0012;
            }
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    addr: LDP_A + PAGE_SIZE,
                    access: Access::Read,
                    kind: FaultKind::Page,
                },
                "{regs:?} {label} must fault on unmapped second page"
            );
            assert_eq!(g.cpu.state().pc, pc, "{regs:?} {label} exact fault pc");
            assert_eq!(
                g.cpu.state().x[0],
                cross_a,
                "{regs:?} {label} must NOT corrupt Rn (x0) on Data Abort"
            );

            // Also test first half unmapped, second half mapped (LDP_B).
            {
                let s = g.cpu.state_mut();
                s.pc = pc;
                s.x[0] = cross_b;
                s.x[1] = 0xdead_0001;
                s.x[18] = 0xdead_0012;
            }
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    addr: cross_b,
                    access: Access::Read,
                    kind: FaultKind::Page,
                },
                "{regs:?} {label} must fault on unmapped first page"
            );
            assert_eq!(
                g.cpu.state().x[0],
                cross_b,
                "{regs:?} {label} must NOT corrupt Rn (x0) when first half faults"
            );
        }

        // Now map LDP_A + PAGE_SIZE and verify restarting each LDP completes with exact values.
        memfd.mirror_pages(
            &arena,
            LDP_A + PAGE_SIZE,
            1,
            1,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        unsafe {
            g.mmu
                .map(
                    LDP_A + PAGE_SIZE,
                    memfd.page_non_null(1),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
        }
        let expected_after: &[(u64, u64, u64, u64)] = &[
            // (pc, expected x0, expected x1, expected x18)
            (
                CODE + 0x200,
                0x1122_3344_5566_7788,
                0x99aa_bbcc_ddee_ff00,
                0xdead_0012,
            ),
            (
                CODE + 0x240,
                0x99aa_bbcc_ddee_ff00,
                0x1122_3344_5566_7788,
                0xdead_0012,
            ),
            (
                CODE + 0x280,
                0x1122_3344_5566_7788,
                0xdead_0001,
                0x99aa_bbcc_ddee_ff00,
            ),
            (
                CODE + 0x2c0,
                0x99aa_bbcc_ddee_ff00,
                0xdead_0001,
                0x1122_3344_5566_7788,
            ),
        ];
        for &(pc, ex0, ex1, ex18) in expected_after {
            {
                let s = g.cpu.state_mut();
                s.pc = pc;
                s.sp = EXCL_GVA + PAGE_SIZE;
                s.x[0] = cross_a;
                s.x[1] = 0xdead_0001;
                s.x[18] = 0xdead_0012;
            }
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], ex0, "{regs:?} pc={pc:#x} x0");
            assert_eq!(g.cpu.state().x[1], ex1, "{regs:?} pc={pc:#x} x1");
            assert_eq!(g.cpu.state().x[18], ex18, "{regs:?} pc={pc:#x} x18");
        }

        // 4. Pre-index and post-index fault precision: Rn MUST remain unchanged on fault.
        let pre_pc = CODE + 0x300;
        g.code(
            pre_pc,
            &[
                0xf841_0c02, // ldr x2, [x0, #16]!
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = pre_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = UNMAPPED_GVA;
            s.x[2] = 0x1234;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: UNMAPPED_GVA + 16,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} pre-index fault addr"
        );
        assert_eq!(g.cpu.state().pc, pre_pc);
        assert_eq!(
            g.cpu.state().x[0],
            UNMAPPED_GVA,
            "{regs:?} pre-index must not modify Rn on fault"
        );

        let post_pc = CODE + 0x340;
        g.code(
            post_pc,
            &[
                0xf801_0402, // str x2, [x0], #16
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = post_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = UNMAPPED_GVA;
            s.x[2] = 0x5678;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: UNMAPPED_GVA,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?} post-index fault addr"
        );
        assert_eq!(g.cpu.state().pc, post_pc);
        assert_eq!(
            g.cpu.state().x[0],
            UNMAPPED_GVA,
            "{regs:?} post-index must not modify Rn on fault"
        );

        // 5. LDXR/STXR across guard-band replay (preserves excl_size) vs architectural fault
        //    (clears excl_size).
        unsafe {
            memfd
                .page_ptr(6)
                .cast::<u64>()
                .write_volatile(0x1000_2000_3000_4000);
        }
        let excl_replay_pc = CODE + 0x400;
        g.code(
            excl_replay_pc,
            &[
                0xc85f_7c02, // ldxr x2, [x0]
                0xf940_0823, // ldr x3, [x1, #16] -> hits upper guard band (STEP_TIER0)
                0xc804_7c05, // stxr w4, x5, [x0] -> must succeed (w4 == 0)!
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = excl_replay_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = EXCL_GVA;
            s.x[1] = HIGH_GVA - 8;
            s.x[4] = 99;
            s.x[5] = 0x5555_6666_7777_8888;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[2], 0x1000_2000_3000_4000);
        assert_eq!(g.cpu.state().x[3], 0x7777_8888_9999_aaaa);
        assert_eq!(
            g.cpu.state().x[4],
            0,
            "{regs:?} guard-band Tier 0 replay must preserve excl_size so STXR succeeds"
        );
        assert_eq!(
            unsafe { memfd.page_ptr(6).cast::<u64>().read_volatile() },
            0x5555_6666_7777_8888
        );

        let excl_fault_pc = CODE + 0x440;
        g.code(
            excl_fault_pc,
            &[
                0xc85f_7c02, // ldxr x2, [x0]
                0xf940_0023, // ldr x3, [x1, #0] -> architectural page fault clears excl_size
                0xc804_7c05, // stxr w4, x5, [x0] -> must fail (w4 == 1) after fault
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = excl_fault_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = EXCL_GVA;
            s.x[1] = UNMAPPED_GVA;
            s.x[4] = 99;
            s.x[5] = 0xaaaa_bbbb_cccc_dddd;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: UNMAPPED_GVA,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );
        g.cpu.state_mut().pc = excl_fault_pc + 8;
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(
            g.cpu.state().x[4],
            1,
            "{regs:?} STXR after architectural fault must fail (excl_size cleared)"
        );
        assert_eq!(
            unsafe { memfd.page_ptr(6).cast::<u64>().read_volatile() },
            0x5555_6666_7777_8888,
            "{regs:?} failed STXR must not overwrite memory"
        );

        // 6. PROT_READ write fault (SEGV_ACCERR): read succeeds, store faults with Access::Write.
        let ro_pc = CODE + 0x500;
        g.code(
            ro_pc,
            &[
                0xf940_0002, // ldr x2, [x0, #0]
                0xf900_1003, // str x3, [x0, #0x20]
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = ro_pc;
            s.sp = EXCL_GVA + PAGE_SIZE;
            s.x[0] = RO_GVA;
            s.x[2] = 0;
            s.x[3] = 0x1111_1111_1111_1111;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: RO_GVA + 0x20,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?} write to PROT_READ arena page must report Write Page fault"
        );
        assert_eq!(g.cpu.state().pc, ro_pc + 4);
        assert_eq!(g.cpu.state().x[2], 0x0102_0304_0506_0708);
        assert_eq!(
            unsafe { memfd.page_ptr(4).add(0x20).cast::<u64>().read_volatile() },
            0xa5a5_5a5a_dead_beef,
            "{regs:?} PROT_READ data must remain untouched"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_arena_sigbus_past_eof_returns_host_fault() {
    if !Dbt::is_supported() {
        return;
    }
    if run_isolated_in_subprocess("direct_arena_sigbus_past_eof_returns_host_fault") {
        return;
    }
    appine_engine::install_fault_guard();

    let arena = DirectArenaReservation::reserve();
    let arena_base = arena.base;

    const BUS_GVA: u64 = 0x10_0000;
    let memfd = SharedMemfd::new(c"direct-arena-sigbus", 1);
    memfd.mirror_pages(&arena, BUS_GVA, 0, 1, libc::PROT_READ | libc::PROT_WRITE);
    // Truncate to 0 so accessing either the arena mirror or the soft-MMU host page triggers SIGBUS.
    memfd.truncate(0);

    let space = unsafe { DbtSpace::new_with_arena(0, DbtRegs::Default, arena_base) }
        .expect("direct arena sigbus space");
    let mut dbt = Dbt::attach(&space, 0).unwrap();
    let mut g = Guest::new();
    unsafe {
        g.mmu
            .map(
                BUS_GVA,
                memfd.page_non_null(0),
                PAGE_SIZE,
                prot::READ | prot::WRITE,
            )
            .unwrap();
    }
    g.code(
        CODE,
        &[
            0xf940_0002, // ldr x2, [x0, #0] -> SIGBUS in arena -> guarded Tier 0 replay -> SIGBUS
            SVC,
        ],
    );
    {
        let s = g.cpu.state_mut();
        s.pc = CODE;
        s.sp = STACK;
        s.x[0] = BUS_GVA;
    }
    match dbt.run(&mut g.cpu) {
        Exit::HostFault { signal, .. } => assert_eq!(signal, libc::SIGBUS),
        other => panic!("expected HostFault(SIGBUS) on truncated memfd, got {other:?}"),
    }
}

/// Direct-arena `fast_loop` range hoisting, mid-loop `SIGSEGV` unshift and pinned-register
/// recovery, negative-stride loops, and repeated `SVC` cached-guard execution.
#[cfg(target_os = "linux")]
#[test]
fn direct_arena_fast_loop_and_fault_recovery() {
    if !Dbt::is_supported()
        || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != PAGE_SIZE as libc::c_long
    {
        return;
    }
    appine_engine::install_fault_guard();
    let arena = DirectArenaReservation::reserve();
    let arena_base = arena.base;

    const DATA_GVA: u64 = 0x10_0000;
    const DATA_PAGES: usize = 4;
    let data_len = DATA_PAGES * PAGE_SIZE as usize;
    let memfd = SharedMemfd::new(c"direct-arena-fl-test", DATA_PAGES);

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        // Mirror only the first 2 pages RW; pages 2..3 stay PROT_NONE to force a mid-loop SIGSEGV!
        memfd.mirror_pages(&arena, DATA_GVA, 0, 2, libc::PROT_READ | libc::PROT_WRITE);
        arena.reset_prot_none(DATA_GVA + 2 * PAGE_SIZE, 2 * PAGE_SIZE as usize);
        unsafe { std::ptr::write_bytes(memfd.page_ptr(0), 0, data_len) };

        let space =
            unsafe { DbtSpace::new_with_arena(0, regs, arena_base) }.expect("direct arena space");
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::new();
        unsafe {
            g.mmu
                .map(
                    DATA_GVA,
                    memfd.page_non_null(0),
                    data_len as u64,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
        }

        // 1. Exact mem_seq_32M_x8 loop shape with 3 STOLEN GPRs (ptr, acc, inc) for BOTH register
        //    sets so pinning uses T0/T1 + a borrowed non-stolen host reg (fx->borrow_mask != 0)
        //    AND a stolen shifted pointer + written pinned stolen GPR fault mid-loop!
        //    Default stolen: {x16, x17, x18, x26, x27, x28} -> ptr=x26, acc=x27, inc=x28
        //    Go stolen:      {x18, x21, x22, x23, x24, x25} -> ptr=x21, acc=x22, inc=x23
        let (ptr_reg, acc_reg, inc_reg): (usize, usize, usize) = match regs {
            DbtRegs::Default => (26, 27, 28),
            DbtRegs::Go => (21, 22, 23),
        };
        let fl_prog = CODE;
        g.code(
            fl_prog,
            &[
                0xad3f_8c02 | ((ptr_reg as u32) << 5), // stp q2, q3, [Xptr, #-0x10]
                0x9100_8000 | ((ptr_reg as u32) << 5) | (ptr_reg as u32), // add Xptr, Xptr, #0x20
                0x8b00_0000 | ((inc_reg as u32) << 16) | ((acc_reg as u32) << 5) | (acc_reg as u32), // add Xacc, Xacc, Xinc
                0xf100_118c, // subs x12, x12, #4
                0x54ff_ff81, // b.ne -16 (fl_prog)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = fl_prog;
            s.sp = DATA_GVA + PAGE_SIZE;
            for r in 0..31 {
                s.x[r] = 0xdead_0000 | (r as u64);
            }
            s.x[ptr_reg] = DATA_GVA + 0x10;
            s.x[12] = (data_len as u64) / 8; // 2048 u64s = 512 iterations of 32 bytes
            s.x[acc_reg] = 100;
            s.x[inc_reg] = 3;
            s.v[2] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
            s.v[3] = [0xaaaa_bbbb_cccc_dddd, 0x9999_8888_7777_6666];
        }
        let exit = dbt.run(&mut g.cpu);
        assert!(
            dbt.stats().fast_loops >= 1,
            "{regs:?} Direct Arena must match fast_loop"
        );
        assert_eq!(
            exit,
            Exit::Fault {
                addr: DATA_GVA + 2 * PAGE_SIZE,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?} mid-fast_loop SIGSEGV must report exact faulting page"
        );
        // After 256 iterations (8 KiB = 2 pages), stolen shifted ptr_reg must be UNSHIFTED,
        // x12 == 1024 remaining u64s, written stolen acc_reg == 100 + 256*3, and all unrelated
        // non-stolen GPRs (including the borrowed host reg) must keep their sentinel values!
        assert_eq!(g.cpu.state().pc, fl_prog, "{regs:?} exact faulting pc");
        assert_eq!(
            g.cpu.state().x[ptr_reg],
            DATA_GVA + 2 * PAGE_SIZE + 0x10,
            "{regs:?} stolen shifted pointer x{ptr_reg} must be unshifted on SIGSEGV"
        );
        assert_eq!(g.cpu.state().x[12], 1024, "{regs:?} exact counter x12");
        assert_eq!(
            g.cpu.state().x[acc_reg],
            100 + 256 * 3,
            "{regs:?} written pinned stolen x{acc_reg} preserved"
        );
        assert_eq!(
            g.cpu.state().x[inc_reg],
            3,
            "{regs:?} pinned stolen x{inc_reg} preserved"
        );
        for r in 0..31 {
            if r != ptr_reg && r != acc_reg && r != inc_reg && r != 12 {
                assert_eq!(
                    g.cpu.state().x[r],
                    0xdead_0000 | (r as u64),
                    "{regs:?} untouched/borrowed GPR x{r} corrupted on SIGSEGV"
                );
            }
        }
        assert_eq!(
            g.cpu.state().v[2],
            [0x1111_2222_3333_4444, 0x5555_6666_7777_8888],
            "{regs:?} v2 preserved"
        );
        assert_eq!(
            g.cpu.state().v[3],
            [0xaaaa_bbbb_cccc_dddd, 0x9999_8888_7777_6666],
            "{regs:?} v3 preserved"
        );

        // Demand-map pages 2..3 RW and resume to completion!
        memfd.mirror_pages(
            &arena,
            DATA_GVA + 2 * PAGE_SIZE,
            2,
            2,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[ptr_reg], DATA_GVA + data_len as u64 + 0x10);
        assert_eq!(g.cpu.state().x[12], 0);
        assert_eq!(g.cpu.state().x[acc_reg], 100 + 512 * 3);
        let words =
            unsafe { std::slice::from_raw_parts(memfd.page_ptr(0).cast::<u64>(), data_len / 8) };
        for chunk in words.chunks_exact(4) {
            assert_eq!(
                chunk,
                &[
                    0x1111_2222_3333_4444,
                    0x5555_6666_7777_8888,
                    0xaaaa_bbbb_cccc_dddd,
                    0x9999_8888_7777_6666,
                ]
            );
        }

        // 2. Negative-stride sum loop + repeated SVC loop (tests cached guard ctx across SVCs
        //    and alternating with soft-MMU Dbt on the same thread).
        let neg_prog = CODE + 0x100;
        g.code(
            neg_prog,
            &[
                0xf85f_8c02, // ldr x2, [x0, #-8]!
                0x8b02_0063, // add x3, x3, x2
                0xf100_0421, // subs x1, x1, #1
                0x54ff_ffa1, // b.ne -12 (neg_prog)
                SVC,
            ],
        );
        let before_fl = dbt.stats().fast_loops;
        {
            let s = g.cpu.state_mut();
            s.pc = neg_prog;
            s.x[0] = DATA_GVA + data_len as u64;
            s.x[1] = (data_len as u64) / 8;
            s.x[3] = 0;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert!(
            dbt.stats().fast_loops > before_fl,
            "{regs:?} negative-stride Direct Arena loop must match fast_loop"
        );
        let expected_sum: u64 = words.iter().copied().fold(0u64, u64::wrapping_add);
        assert_eq!(
            g.cpu.state().x[3],
            expected_sum,
            "{regs:?} negative-stride sum mismatch"
        );
        assert_eq!(g.cpu.state().x[0], DATA_GVA);

        // 3. Repeated SVC loop + soft-MMU switch on same thread (guard cache correctness).
        let svc_prog = CODE + 0x200;
        g.code(
            svc_prog,
            &[
                0xf100_0421, // subs x1, x1, #1
                SVC,
                0x54ff_ffc1, // b.ne -8 (svc_prog)
                0xd280_0040, // mov x0, #2
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = svc_prog;
            s.x[0] = 0;
            s.x[1] = 200;
        }
        let mut svc_count = 0u64;
        loop {
            match dbt.run(&mut g.cpu) {
                Exit::Svc { .. } => {
                    svc_count += 1;
                    if g.cpu.state().x[0] == 2 {
                        break;
                    }
                }
                Exit::Kick => continue,
                other => panic!("unexpected svc loop exit: {other:?}"),
            }
        }
        assert_eq!(svc_count, 201);

        // Run a soft-MMU Dbt on the SAME thread, then back to Direct Arena fault recovery!
        let soft_space = DbtSpace::new(0, regs).expect("soft space");
        let mut soft_dbt = Dbt::attach(&soft_space, 0).unwrap();
        g.cpu.state_mut().pc = svc_prog + 12; // mov x0, #2; svc
        run_to_svc(&mut soft_dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[0], 2);

        // Back to Direct Arena: unmapped page fault must still recover cleanly!
        let fault_prog = CODE + 0x300;
        g.code(fault_prog, &[0xf940_0002, SVC]); // ldr x2, [x0]
        g.cpu.state_mut().pc = fault_prog;
        g.cpu.state_mut().x[0] = 0x30_0000; // unmapped PROT_NONE
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: 0x30_0000,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );

        // 4. Shifted-root alias + SP-based load (bit 31 in shifted_mask) + FL_CMP_INC live NZCV
        //    on mid-loop SIGSEGV (omit_ctrl must stay false in Direct Arena).
        //    Remap pages 2..3 back to PROT_NONE first.
        arena.reset_prot_none(DATA_GVA + 2 * PAGE_SIZE, 2 * PAGE_SIZE as usize);
        let alias_sp_prog = CODE + 0x400;
        g.code(
            alias_sp_prog,
            &[
                0x9100_2005, // add x5, x0, #8       (shifted alias of x0)
                0xf940_00a6, // ldr x6, [x5]         (faults on page 2)
                0xf940_03e8, // ldr x8, [sp]         (uses_sp -> SP shifted by +arena_base)
                0x8b06_00e7, // add x7, x7, x6
                0x8b08_00e7, // add x7, x7, x8
                0x9100_4000, // add x0, x0, #16
                0x9100_0442, // add x2, x2, #1
                0xeb04_005f, // cmp x2, x4           (FL_CMP_INC, must keep live NZCV)
                0x54ff_ff03, // b.lo -32 (alias_sp_prog)
                SVC,
            ],
        );
        let before_fl = dbt.stats().fast_loops;
        {
            let s = g.cpu.state_mut();
            s.pc = alias_sp_prog;
            s.sp = DATA_GVA;
            s.x[0] = DATA_GVA;
            s.x[2] = 0;
            s.x[4] = (data_len as u64) / 16;
            s.x[7] = 0;
            s.nzcv = 0x6000_0000; // Z=1, C=1 initially; CMP inside loop must clear both (C=0, Z=0)
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: DATA_GVA + 2 * PAGE_SIZE + 8,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );
        assert!(
            dbt.stats().fast_loops > before_fl,
            "{regs:?} alias+SP+FL_CMP_INC loop must match fast_loop"
        );
        assert_eq!(g.cpu.state().pc, alias_sp_prog + 4);
        assert_eq!(
            g.cpu.state().x[0],
            DATA_GVA + 2 * PAGE_SIZE,
            "{regs:?} shifted root x0 must be unshifted"
        );
        assert_eq!(
            g.cpu.state().x[5],
            DATA_GVA + 2 * PAGE_SIZE + 8,
            "{regs:?} shifted alias x5 must be unshifted"
        );
        assert_eq!(
            g.cpu.state().sp,
            DATA_GVA,
            "{regs:?} shifted SP must be unshifted"
        );
        assert_eq!(
            g.cpu.state().nzcv & 0x6000_0000,
            0,
            "{regs:?} live NZCV from CMP must reflect x2 < x4 (Z=0, C=0)"
        );

        // 5. Page-crossing LDP Rt == Rn inside a loop must be rejected by Direct Arena fast_loop
        //    so the single-block staged LDP path preserves Rn cleanly on mid-LDP page fault!
        let ldp_prog = CODE + 0x500;
        g.code(
            ldp_prog,
            &[
                0x9100_0005, // add x5, x0, #0
                0xa940_18a5, // ldp x5, x6, [x5]     (page-crossing Rt == Rn!)
                0x8b05_00e7, // add x7, x7, x5
                0x8b06_00e7, // add x7, x7, x6
                0x9100_4000, // add x0, x0, #16
                0xf100_0421, // subs x1, x1, #1
                0x54ff_ff41, // b.ne -24 (ldp_prog)
                SVC,
            ],
        );
        let before_fl = dbt.stats().fast_loops;
        {
            let s = g.cpu.state_mut();
            s.pc = ldp_prog;
            s.sp = DATA_GVA;
            // Iteration 0 reads [page 1 end - 8, page 2 start + 8): crosses into PROT_NONE page 2!
            s.x[0] = DATA_GVA + 2 * PAGE_SIZE - 8;
            s.x[1] = 4;
            s.x[7] = 0;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: DATA_GVA + 2 * PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );
        assert_eq!(
            dbt.stats().fast_loops,
            before_fl,
            "{regs:?} Direct Arena fast_loop must reject LDP Rt == Rn for page-crossing restartability"
        );
        assert_eq!(g.cpu.state().pc, ldp_prog + 4);
        assert_eq!(
            g.cpu.state().x[5],
            DATA_GVA + 2 * PAGE_SIZE - 8,
            "{regs:?} LDP Rt == Rn base register x5 must remain intact on page-crossing fault"
        );

        // 6. Switching between two distinct Direct Arena DbtSpaces on the same thread must
        //    update the cached guard binding cleanly.
        let space2 =
            unsafe { DbtSpace::new_with_arena(0, regs, arena_base) }.expect("direct arena space2");
        let mut dbt2 = Dbt::attach(&space2, 0).unwrap();
        g.cpu.state_mut().pc = fault_prog;
        g.cpu.state_mut().x[0] = 0x31_0000;
        assert_eq!(
            dbt2.run(&mut g.cpu),
            Exit::Fault {
                addr: 0x31_0000,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );
        drop(dbt2);
        drop(space2);
        // Original space must still recover cleanly after space2 detached and freed!
        g.cpu.state_mut().pc = fault_prog;
        g.cpu.state_mut().x[0] = 0x32_0000;
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: 0x32_0000,
                access: Access::Read,
                kind: FaultKind::Page,
            }
        );
    }
}

/// Direct-arena intra-block base-register caching (`arena_ok_mask` + `T2` host-base cache with
/// bounded `±16 KiB` drift), compile-time `M_LITERAL` folding, fast `SP_HOST` prologues/epilogues,
/// exhaustive invalidation (pointer chasing, `ldp`, `add`, `fmov`, forward-branch joins, stolen
/// base regs), upper/lower guard-band edge cases, and JIT code-size reduction verification.
#[cfg(target_os = "linux")]
#[test]
fn direct_arena_base_cache_literal_and_sp() {
    if !Dbt::is_supported()
        || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != PAGE_SIZE as libc::c_long
    {
        return;
    }
    appine_engine::install_fault_guard();

    unsafe extern "C" {
        fn appine_dbt_code_words_for_test(dbt: *const core::ffi::c_void) -> usize;
    }
    let code_words = |space: &DbtSpace| -> usize {
        unsafe { appine_dbt_code_words_for_test(space.as_raw_ptr()) }
    };

    let arena = DirectArenaReservation::reserve();
    let arena_base = arena.base;

    let write_u64s = |base: *mut u8, byte_off: usize, vals: &[u64]| unsafe {
        let p = base.add(byte_off).cast::<u64>();
        for (i, &v) in vals.iter().enumerate() {
            p.add(i).write_volatile(v);
        }
    };
    let write_u32s = |base: *mut u8, byte_off: usize, vals: &[u32]| unsafe {
        let p = base.add(byte_off).cast::<u32>();
        for (i, &v) in vals.iter().enumerate() {
            p.add(i).write_volatile(v);
        }
    };

    const DATA_GVA: u64 = 0x10_0000;
    const DATA_PAGES: usize = 4;
    let data_len = DATA_PAGES * PAGE_SIZE as usize;
    let data = SharedMemfd::new(c"direct-arena-cache-test", DATA_PAGES);
    let host_data = data.page_ptr(0);
    // 3-page memfd for edge-case mappings (page 0x1000, top page 32 GiB - 4 KiB, literals).
    let edge = SharedMemfd::new(c"direct-arena-edge-test", 3);
    // 2 pages mapped ONLY in g.mmu at 32 GiB (0x8_0000_0000) and 64 GiB (0x10_0000_0000)
    // to verify guard-band / >32 GiB Tier 0 fallback reads exact out-of-arena memory!
    let high = SharedMemfd::new(c"direct-arena-high-test", 2);

    const LOW_PAGE_GVA: u64 = PAGE_SIZE; // 0x1000
    const TOP_PAGE_GVA: u64 = (DirectArenaReservation::SIZE as u64) - PAGE_SIZE; // 32 GiB - 4 KiB
    const LIT_CODE_GVA: u64 = 0x20_0000;
    const HIGH_OVER_32G: u64 = DirectArenaReservation::SIZE as u64; // 0x8_0000_0000
    const HIGH_LIT_GVA: u64 = 0x10_0000_0000; // 64 GiB

    data.mirror_pages(
        &arena,
        DATA_GVA,
        0,
        DATA_PAGES,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    edge.mirror_pages(
        &arena,
        LOW_PAGE_GVA,
        0,
        1,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    edge.mirror_pages(
        &arena,
        TOP_PAGE_GVA,
        1,
        1,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    edge.mirror_pages(
        &arena,
        LIT_CODE_GVA,
        2,
        1,
        libc::PROT_READ | libc::PROT_WRITE,
    );

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        let space =
            unsafe { DbtSpace::new_with_arena(0, regs, arena_base) }.expect("direct arena space");
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::new();
        unsafe {
            g.mmu
                .map(
                    DATA_GVA,
                    data.page_non_null(0),
                    data_len as u64,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    LOW_PAGE_GVA,
                    edge.page_non_null(0),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    TOP_PAGE_GVA,
                    edge.page_non_null(1),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    LIT_CODE_GVA,
                    edge.page_non_null(2),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE | prot::EXEC,
                )
                .unwrap();
            g.mmu
                .map(
                    HIGH_OVER_32G,
                    high.page_non_null(0),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    HIGH_LIT_GVA,
                    high.page_non_null(1),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE | prot::EXEC,
                )
                .unwrap();
        }

        // 1. Repeated loads off the same base (8x LDR -> T2 hit: 4 + 7 = 11 insns vs uncached 32)
        //    + demand fault on 3rd cached load crossing into PROT_NONE page 1!
        unsafe {
            let p = host_data.cast::<u64>();
            for i in 0..8usize {
                p.add(i)
                    .write_volatile(0x1000_0000_0000_0000u64 + i as u64 * 0x1111);
            }
        }
        write_u64s(data.page_ptr(1), 0, &[0xfeed_face_dead_beef]);
        let struct_prog = CODE;
        g.code(
            struct_prog,
            &[
                0xf940_0001, // ldr x1, [x0, #0]
                0xf940_0402, // ldr x2, [x0, #8]
                0xf940_0803, // ldr x3, [x0, #16]
                0xf940_0c04, // ldr x4, [x0, #24]
                0xf940_1005, // ldr x5, [x0, #32]
                0xf940_1406, // ldr x6, [x0, #40]
                0xf940_1807, // ldr x7, [x0, #48]
                0xf940_1c08, // ldr x8, [x0, #56]
                SVC,
            ],
        );
        let w_before = code_words(&space);
        g.cpu.state_mut().pc = struct_prog;
        g.cpu.state_mut().x[0] = DATA_GVA;
        run_to_svc(&mut dbt, &mut g.cpu);
        let w_struct = code_words(&space) - w_before;
        for i in 0..8usize {
            assert_eq!(
                g.cpu.state().x[1 + i],
                0x1000_0000_0000_0000u64 + i as u64 * 0x1111,
                "{regs:?} struct load #{i}"
            );
        }
        // Uncached Direct Arena emitted 2(kick) + 8*4(loads) + 4(svc) + 1*4(R_INTERP) = ~42 words;
        // Base-register caching emits 2(kick) + 4 + 7*1 + 4(svc) + 4(R_INTERP) = ~21 words.
        assert!(
            w_struct <= 26,
            "{regs:?} 8-load struct chain expected <= 26 host words (uncached ~42), got {w_struct}"
        );

        // Demand fault on 3rd cached load off same base x0 (page 1 PROT_NONE -> recover -> map -> resume).
        arena.reset_prot_none(DATA_GVA + PAGE_SIZE, PAGE_SIZE as usize);
        let fault3_prog = CODE + 0x80;
        g.code(
            fault3_prog,
            &[
                0xf940_0001, // ldr x1, [x0, #0]
                0xf940_0402, // ldr x2, [x0, #8]   (T2 hit)
                0xf948_0003, // ldr x3, [x0, #4096] (T2 hit -> SIGSEGV on PROT_NONE page 1!)
                SVC,
            ],
        );
        g.cpu.state_mut().pc = fault3_prog;
        g.cpu.state_mut().x[0] = DATA_GVA;
        g.cpu.state_mut().x[1] = 0;
        g.cpu.state_mut().x[2] = 0;
        g.cpu.state_mut().x[3] = 0;
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: DATA_GVA + PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} 3rd cached load demand fault"
        );
        assert_eq!(g.cpu.state().pc, fault3_prog + 8);
        assert_eq!(g.cpu.state().x[1], 0x1000_0000_0000_0000);
        assert_eq!(g.cpu.state().x[2], 0x1000_0000_0000_1111);
        data.mirror_pages(
            &arena,
            DATA_GVA + PAGE_SIZE,
            1,
            1,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[3], 0xfeed_face_dead_beef);

        // 2. Exhaustive invalidation:
        //    (a) pointer-chase `ldr x0, [x0, #0]` overwriting base x0,
        //    (b) `ldp x1, x0, [x0, #0]` overwriting base x0 in rt2,
        //    (c) `add x0, x0, x5` modifying base,
        //    (d) `fmov x0, d0` (SIMD->GPR!) overwriting base,
        //    (e) post-index writeback chain `ldr x1/x2/x3, [x0], #8`,
        //    (f) forward-branch diamond modifying x0 on only one branch!
        unsafe {
            let p = host_data.cast::<u64>();
            p.write_volatile(DATA_GVA + 0x100); // [DATA+0] -> DATA+0x100
            p.add(0x100 / 8).write_volatile(0xaa11_bb22_cc33_dd44);
            p.add(0x108 / 8).write_volatile(DATA_GVA + 0x200); // rt2 -> DATA+0x200
            p.add(0x200 / 8).write_volatile(0x5566_7788_99aa_bbcc);
            p.add(0x300 / 8).write_volatile(0x1234_5678_9abc_def0);
            p.add(0x400 / 8).write_volatile(0x0fed_cba9_8765_4321);
            p.add(0x408 / 8).write_volatile(0x2222_3333_4444_5555);
            p.add(0x410 / 8).write_volatile(0x6666_7777_8888_9999);
            p.add(0x500 / 8).write_volatile(0xdead_beef_cafe_1111);
            p.add(0x600 / 8).write_volatile(0xdead_beef_cafe_2222);
        }
        let inv_prog = CODE + 0x100;
        g.code(
            inv_prog,
            &[
                0xf940_0000, // ldr x0, [x0, #0]       (x0 = DATA+0x100, invalidates x0!)
                0xa940_0001, // ldp x1, x0, [x0, #0]   (x1 = 0xaa11.., x0 = DATA+0x200 via rt2!)
                0xf940_0002, // ldr x2, [x0, #0]       (reads DATA+0x200!)
                0x8b05_0000, // add x0, x0, x5         (x5 = 0x100 -> x0 = DATA+0x300!)
                0xf940_0003, // ldr x3, [x0, #0]       (reads DATA+0x300!)
                0x9e66_0000, // fmov x0, d0            (x0 = DATA+0x400 via SIMD->GPR!)
                0xf840_8406, // ldr x6, [x0], #8       (post-index chain off DATA+0x400)
                0xf840_8407, // ldr x7, [x0], #8
                0xf840_8408, // ldr x8, [x0], #8
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = inv_prog;
            s.x[0] = DATA_GVA;
            s.x[5] = 0x100;
            s.v[0] = [DATA_GVA + 0x400, 0];
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[1], 0xaa11_bb22_cc33_dd44);
        assert_eq!(g.cpu.state().x[2], 0x5566_7788_99aa_bbcc);
        assert_eq!(g.cpu.state().x[3], 0x1234_5678_9abc_def0);
        assert_eq!(g.cpu.state().x[6], 0x0fed_cba9_8765_4321);
        assert_eq!(g.cpu.state().x[7], 0x2222_3333_4444_5555);
        assert_eq!(g.cpu.state().x[8], 0x6666_7777_8888_9999);
        assert_eq!(g.cpu.state().x[0], DATA_GVA + 0x418);

        // Forward-branch diamond: x0 cached before branch, modified ONLY on fallthrough path!
        let diamond_prog = CODE + 0x180;
        g.code(
            diamond_prog,
            &[
                0xf940_0001, // ldr x1, [x0, #0]       (caches T2 = x0 | H_BASE)
                0xb400_0045, // cbz x5, +8 (join)
                0x9104_0000, // add x0, x0, #0x100     (only when x5 != 0)
                0xf940_0002, // join: ldr x2, [x0, #0]
                SVC,
            ],
        );
        for (cond, want_x2) in [(0u64, 0xdead_beef_cafe_1111), (1u64, 0xdead_beef_cafe_2222)] {
            g.cpu.state_mut().pc = diamond_prog;
            g.cpu.state_mut().x[0] = DATA_GVA + 0x500;
            g.cpu.state_mut().x[5] = cond;
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(
                g.cpu.state().x[2],
                want_x2,
                "{regs:?} diamond join cond={cond}"
            );
        }

        // Forward-branch diamond with T2 unset on branch edge (must not assume T2 valid at join)
        // and dead fallthrough (`b` before join) propagating branch-edge T2 state cleanly:
        let join_edge_prog = CODE + 0x1c0;
        g.code(
            join_edge_prog,
            &[
                0xb400_0045, // [0] cbz x5, +8 -> [2] (T2 == ARENA_T2_NONE on branch edge)
                0xf940_0001, // [1] ldr x1, [x0, #0] (caches T2 on fallthrough only)
                0xf940_0002, // [2] join: ldr x2, [x0, #0] (must reload T2 when taken!)
                0xb400_0065, // [3] cbz x5, +12 -> [6] (carries T2 off = 0)
                0x9104_0000, // [4] add x0, x0, #0x100 (t2_base_off = +0x100)
                0x1400_0002, // [5] b +8 -> [7] (dead fallthrough -> prev_dead = true at [6])
                0xd503_201f, // [6] join_a: nop (prev_dead = true, adopts [3]'s T2 off = 0)
                0xf940_0004, // [7] join_b: ldr x4, [x0, #0] (meets off=+0x100 vs off=0)
                SVC,
            ],
        );
        for (cond, want_x4) in [(0u64, 0xdead_beef_cafe_1111), (1u64, 0xdead_beef_cafe_2222)] {
            g.cpu.state_mut().pc = join_edge_prog;
            g.cpu.state_mut().x[0] = DATA_GVA + 0x500;
            g.cpu.state_mut().x[5] = cond;
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(
                g.cpu.state().x[2],
                0xdead_beef_cafe_1111,
                "{regs:?} join_edge x2 cond={cond}"
            );
            assert_eq!(
                g.cpu.state().x[4],
                want_x4,
                "{regs:?} join_edge x4 cond={cond}"
            );
        }

        // 3. Stolen base register caching + T1 stolen-reg cache preservation!
        let (stolen_base, stolen_acc): (u32, u32) = match regs {
            DbtRegs::Default => (26, 17),
            DbtRegs::Go => (22, 23),
        };
        let enc_ldr_uimm = |rt: u32, rn: u32, off_bytes: u32| -> u32 {
            0xf940_0000u32 | ((off_bytes / 8) << 10) | (rn << 5) | rt
        };
        let enc_add_reg =
            |rd: u32, rn: u32, rm: u32| -> u32 { 0x8b00_0000u32 | (rm << 16) | (rn << 5) | rd };
        let stolen_prog = CODE + 0x200;
        g.code(
            stolen_prog,
            &[
                enc_ldr_uimm(1, stolen_base, 0),
                enc_add_reg(stolen_acc, stolen_acc, 1),
                enc_ldr_uimm(2, stolen_base, 8),
                enc_add_reg(stolen_acc, stolen_acc, 2),
                enc_ldr_uimm(3, stolen_base, 16),
                enc_add_reg(stolen_acc, stolen_acc, 3),
                enc_ldr_uimm(4, stolen_base, 24),
                enc_add_reg(stolen_acc, stolen_acc, 4),
                SVC,
            ],
        );
        write_u64s(host_data, 0, &[10, 20, 30, 40]);
        let w_before = code_words(&space);
        {
            let s = g.cpu.state_mut();
            s.pc = stolen_prog;
            s.x[stolen_base as usize] = DATA_GVA;
            s.x[stolen_acc as usize] = 5;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        let w_stolen = code_words(&space) - w_before;
        assert_eq!(g.cpu.state().x[stolen_acc as usize], 105);
        assert!(
            w_stolen <= 34,
            "{regs:?} stolen-base 4-load+acc block expected <= 34 host words, got {w_stolen}"
        );

        // 4. Upper guard-band boundary: base at 32 GiB - 4 KiB, 1st load at +0 succeeds (caching
        //    T2 = H_BASE + 32 GiB - 4 KiB), 2nd cached load at +4096 crosses into 32 GiB!
        //    Must trap via upper 64 KiB guard band -> guard.c -> Tier 0 and read high!
        write_u64s(edge.page_ptr(1), 0, &[0x1111_aaaa_2222_bbbb]);
        write_u64s(high.page_ptr(0), 0, &[0xdead_cafe_beef_0001]);
        let upper_prog = CODE + 0x280;
        g.code(
            upper_prog,
            &[
                0xf940_0001, // ldr x1, [x0, #0]     (at 32 GiB - 4 KiB; caches T2!)
                0xf948_0002, // ldr x2, [x0, #4096]  (T2 hit -> H_BASE + 32 GiB -> guard band -> Tier 0!)
                SVC,
            ],
        );
        g.cpu.state_mut().pc = upper_prog;
        g.cpu.state_mut().x[0] = TOP_PAGE_GVA;
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[1], 0x1111_aaaa_2222_bbbb);
        assert_eq!(
            g.cpu.state().x[2],
            0xdead_cafe_beef_0001,
            "{regs:?} upper guard band must fall back cleanly to Tier 0"
        );

        // 5. Lower guard-band boundary: base at 0, 1st load at +4096 validates base=0 (< 32 GiB)
        //    and caches T2 = H_BASE + 0; 2nd cached load at #-16 hits lower 64 KiB guard band!
        //    Also test SP=0 -> ldr [sp, #4096]; sub sp, sp, #16; ldr [sp, #0] (negative drift wrap!).
        write_u64s(edge.page_ptr(0), 0, &[0x3333_cccc_4444_dddd]);
        let lower_prog = CODE + 0x300;
        g.code(
            lower_prog,
            &[
                0xf948_0001, // ldr x1, [x0, #4096]  (x0=0 -> caches T2 = H_BASE + 0)
                0xf85f_0002, // ldur x2, [x0, #-16]  (T2 hit -> H_BASE - 16 -> lower guard -> Tier 0!)
                SVC,
            ],
        );
        g.cpu.state_mut().pc = lower_prog;
        g.cpu.state_mut().x[0] = 0;
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: 0x00ff_ffff_ffff_fff0, // TBI0-untagged (0 - 16)
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} lower guard band must report TBI0-untagged wrapped fault addr, never HostFault"
        );
        assert_eq!(g.cpu.state().x[1], 0x3333_cccc_4444_dddd);
        assert_eq!(g.cpu.state().pc, lower_prog + 4);

        let lower_sp_prog = CODE + 0x340;
        g.code(
            lower_sp_prog,
            &[
                0xf948_03e1, // ldr x1, [sp, #4096]  (sp=0 -> caches T2 = H_BASE + 0)
                0xd100_43ff, // sub sp, sp, #16      (sp wraps to 0xffff...fff0, t2_base_off = -16)
                0xf940_03e2, // ldr x2, [sp, #0]     (T2 hit [T2, #-16] -> lower guard -> Tier 0!)
                SVC,
            ],
        );
        g.cpu.state_mut().pc = lower_sp_prog;
        g.cpu.state_mut().sp = 0;
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: 0x00ff_ffff_ffff_fff0, // TBI0-untagged (0 - 16)
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} wrapped SP via t2_base_off must trap cleanly in lower guard band"
        );
        assert_eq!(g.cpu.state().x[1], 0x3333_cccc_4444_dddd);
        assert_eq!(g.cpu.state().sp, 0xffff_ffff_ffff_fff0);
        assert_eq!(g.cpu.state().pc, lower_sp_prog + 8);

        // 6. Cumulative SP drift exceeding ±16 KiB safety bound forces re-validation!
        //    Start sp = 4096 (0x1000): ldr [sp, #0] caches T2; 5x `sub sp, sp, #4096` = -20 KiB
        //    (> 16 KiB cap -> kills T2 & clears arena_ok_mask[31], wrapping sp to 0xffff...c000);
        //    subsequent `ldr x2, [sp, #0]` MUST re-check SP -> R_INTERP -> exact fault!
        let drift_prog = CODE + 0x380;
        g.code(
            drift_prog,
            &[
                0xf940_03e1, // ldr x1, [sp, #0]
                0xd140_07ff, // sub sp, sp, #4096 (-4 KiB)
                0xd140_07ff, // sub sp, sp, #4096 (-8 KiB)
                0xd140_07ff, // sub sp, sp, #4096 (-12 KiB)
                0xd140_07ff, // sub sp, sp, #4096 (-16 KiB)
                0xd140_07ff, // sub sp, sp, #4096 (-20 KiB > 16 KiB cap -> kills T2!)
                0xf940_03e2, // ldr x2, [sp, #0]  (must re-validate -> R_INTERP -> fault!)
                SVC,
            ],
        );
        g.cpu.state_mut().pc = drift_prog;
        g.cpu.state_mut().sp = LOW_PAGE_GVA;
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: 0x00ff_ffff_ffff_c000, // TBI0-untagged (4096 - 20480)
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} cumulative SP drift > 16 KiB must force re-validation"
        );
        assert_eq!(g.cpu.state().x[1], 0x3333_cccc_4444_dddd);
        assert_eq!(g.cpu.state().sp, 0xffff_ffff_ffff_c000);
        assert_eq!(g.cpu.state().pc, drift_prog + 24);

        // Also verify valid bounded SP drift (`sub sp, #64; str [sp]; add sp, #64; ldur [sp, #-64]`):
        let drift_ok_prog = CODE + 0x3c0;
        g.code(
            drift_ok_prog,
            &[
                0xf940_03e0, // ldr x0, [sp, #0]
                0xd101_03ff, // sub sp, sp, #64    (t2_base_off = -64)
                0xf900_03e1, // str x1, [sp, #0]   (T2 hit: [T2, #-64]!)
                0x9101_03ff, // add sp, sp, #64    (t2_base_off = 0)
                0xf85c_03e2, // ldur x2, [sp, #-64] (T2 hit: [T2, #-64]!)
                SVC,
            ],
        );
        g.cpu.state_mut().pc = drift_ok_prog;
        g.cpu.state_mut().sp = DATA_GVA + 2 * PAGE_SIZE;
        g.cpu.state_mut().x[1] = 0x7777_8888_9999_aaaa;
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[2], 0x7777_8888_9999_aaaa);
        assert_eq!(g.cpu.state().sp, DATA_GVA + 2 * PAGE_SIZE);

        // 7. Prologue/epilogue pre/post-index `stp/ldp [sp, #-64]!` / `[sp], #64` + code size +
        //    demand fault mid-prologue (verifying SP writeback did NOT run on fault!).
        let pro_prog = CODE + 0x400;
        g.code(
            pro_prog,
            &[
                0xa9bc_7bfd, // stp x29, x30, [sp, #-64]!
                0x9100_03fd, // mov x29, sp
                0xa901_53f3, // stp x19, x20, [sp, #16]
                0xa902_5bf5, // stp x21, x22, [sp, #32]
                0xf900_1bf7, // str x23, [sp, #48]
                0xa941_53f3, // ldp x19, x20, [sp, #16]
                0xa942_5bf5, // ldp x21, x22, [sp, #32]
                0xa8c4_7bfd, // ldp x29, x30, [sp], #64
                SVC,
            ],
        );
        let w_before = code_words(&space);
        {
            let s = g.cpu.state_mut();
            s.pc = pro_prog;
            s.sp = DATA_GVA + 3 * PAGE_SIZE;
            s.x[19] = 0x19;
            s.x[20] = 0x20;
            s.x[21] = 0x21;
            s.x[22] = 0x22;
            s.x[23] = 0x23;
            s.x[29] = 0x29;
            s.x[30] = 0x30;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        let w_pro = code_words(&space) - w_before;
        assert_eq!(g.cpu.state().sp, DATA_GVA + 3 * PAGE_SIZE);
        assert_eq!(g.cpu.state().x[29], 0x29);
        assert_eq!(g.cpu.state().x[30], 0x30);
        assert_eq!(g.cpu.state().x[19], 0x19);
        assert_eq!(g.cpu.state().x[22], 0x22);
        // Uncached Direct Arena: 2(kick)+8(stp!)+1(mov)+4+2+2+2+2+3 + 3*4(stubs) = 38..40 words;
        // Cached SP path: 2(kick)+8(stp!)+1(mov)+1+1+1+1+1+2 + 3*4(stubs) = 30 words in Default.
        if matches!(regs, DbtRegs::Default) {
            assert!(
                w_pro <= 30,
                "Default prologue+epilogue expected <= 30 host words (uncached ~39), got {w_pro}"
            );
        }

        // Demand fault mid-prologue on 2nd chained `stp [sp, #-16]!` (T2 hit with eff_off = -16!):
        arena.reset_prot_none(DATA_GVA, PAGE_SIZE as usize);
        let pro_fault_prog = CODE + 0x480;
        g.code(
            pro_fault_prog,
            &[
                0xa9be_7bfd, // stp x29, x30, [sp, #-32]!  (writes DATA+4096, succeeds!)
                0xa9bf_53f3, // stp x19, x20, [sp, #-16]!  (T2 hit -> writes DATA+4080 -> SIGSEGV!)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = pro_fault_prog;
            s.sp = DATA_GVA + PAGE_SIZE + 32;
            s.x[19] = 0xaaaa_1111;
            s.x[20] = 0xbbbb_2222;
            s.x[29] = 0xcccc_3333;
            s.x[30] = 0xdddd_4444;
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: DATA_GVA + PAGE_SIZE - 16,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?} mid-prologue chained stp! demand fault"
        );
        assert_eq!(g.cpu.state().pc, pro_fault_prog + 4);
        assert_eq!(
            g.cpu.state().sp,
            DATA_GVA + PAGE_SIZE,
            "{regs:?} SP writeback must NOT have executed on faulting stp!"
        );
        data.mirror_pages(&arena, DATA_GVA, 0, 1, libc::PROT_READ | libc::PROT_WRITE);
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().sp, DATA_GVA + PAGE_SIZE - 16);
        unsafe {
            let p = host_data.add(PAGE_SIZE as usize - 16).cast::<u64>();
            assert_eq!(p.read_volatile(), 0xaaaa_1111);
            assert_eq!(p.add(1).read_volatile(), 0xbbbb_2222);
        }

        // 8. `M_LITERAL` folding:
        //    (a) 4 adjacent literals < 32 GiB (folded at translate time + T2 const reuse: 1 insn each!)
        //    (b) `M_LITERAL` >= 32 GiB (at HIGH_LIT_GVA = 64 GiB) falls back cleanly via Tier 0!
        let enc_ldr_lit_x = |rt: u32, off_bytes: i32| -> u32 {
            0x5800_0000u32 | ((((off_bytes >> 2) as u32) & 0x7ffff) << 5) | rt
        };
        let enc_ldr_lit_d = |rt: u32, off_bytes: i32| -> u32 {
            0x5c00_0000u32 | ((((off_bytes >> 2) as u32) & 0x7ffff) << 5) | rt
        };
        write_u32s(
            edge.page_ptr(2),
            0,
            &[
                enc_ldr_lit_x(1, 0x40), // literal at +0x40
                enc_ldr_lit_x(2, 0x44), // literal at +0x48 (T2 const hit!)
                enc_ldr_lit_x(3, 0x48), // literal at +0x50 (T2 const hit!)
                enc_ldr_lit_d(4, 0x4c), // literal at +0x58 (T2 const hit!)
                SVC,
            ],
        );
        write_u64s(
            edge.page_ptr(2),
            0x40,
            &[
                0x1111_2222_3333_4444,
                0x5555_6666_7777_8888,
                0x9999_aaaa_bbbb_cccc,
                0xdddd_eeee_ffff_0123,
            ],
        );
        let w_before = code_words(&space);
        g.cpu.state_mut().pc = LIT_CODE_GVA;
        run_to_svc(&mut dbt, &mut g.cpu);
        let w_lit = code_words(&space) - w_before;
        assert_eq!(g.cpu.state().x[1], 0x1111_2222_3333_4444);
        assert_eq!(g.cpu.state().x[2], 0x5555_6666_7777_8888);
        assert_eq!(g.cpu.state().x[3], 0x9999_aaaa_bbbb_cccc);
        assert_eq!(g.cpu.state().v[4][0], 0xdddd_eeee_ffff_0123);
        // Uncached lowering emitted 4 * ~6 + stubs = ~40+ words; literal folding emits ~3 + 4*1 + entry/stubs <= 24 words.
        assert!(
            w_lit <= 24,
            "{regs:?} 4x M_LITERAL block expected <= 24 host words (uncached ~40+), got {w_lit}"
        );

        // M_LITERAL >= 32 GiB at HIGH_LIT_GVA (64 GiB):
        write_u32s(high.page_ptr(1), 0, &[enc_ldr_lit_x(1, 0x40), SVC]);
        write_u64s(high.page_ptr(1), 0x40, &[0xbeef_cafe_1234_5678]);
        g.cpu.state_mut().pc = HIGH_LIT_GVA;
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(
            g.cpu.state().x[1],
            0xbeef_cafe_1234_5678,
            "{regs:?} M_LITERAL >= 32 GiB must fall back cleanly to Tier 0"
        );

        // 9. Regression for stolen-base M_REG and out-of-range M_OFFSET (`base == T0` aliasing):
        //    When rn is stolen (e.g. X28 in Default, X25 in Go), `base` is loaded into T0; M_REG
        //    and out-of-range M_OFFSET overwrite T0 with `base + disp` and must NEVER treat T0 as
        //    still equal to `base` (neither skipping bounds checks nor caching T2 as `rn`).
        const FAR_OFF_GVA: u64 = DATA_GVA + 0x9000;
        data.mirror_pages(
            &arena,
            FAR_OFF_GVA,
            1,
            1,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        unsafe {
            g.mmu
                .map(
                    FAR_OFF_GVA,
                    data.page_non_null(1),
                    PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
        }
        let stolen_b: u32 = match regs {
            DbtRegs::Default => 28,
            DbtRegs::Go => 25,
        };
        let b_sh = stolen_b << 5;
        // 9a: CPython ceval SWAP pattern: ldur [xB,#-8], M_REG ldr/str [xB,x0,lsl#3], stur [xB,#-8]
        write_u64s(
            host_data,
            0,
            &[
                0xaaaa_0000_0000_0000,
                0xbbbb_1111_1111_1111, // [xB, #-16]
                0xcccc_2222_2222_2222, // [xB, #-8]
                0xdddd_3333_3333_3333,
            ],
        );
        let swap_prog = CODE + 0x500;
        g.code(
            swap_prog,
            &[
                0xf85f_8004 | b_sh, // ldur x4, [xB, #-8]
                0xf860_7802 | b_sh, // ldr  x2, [xB, x0, lsl #3]  (M_REG: x0 = -2 -> xB - 16)
                0xf820_7804 | b_sh, // str  x4, [xB, x0, lsl #3]  (M_REG: must NOT poison T2!)
                0xf81f_8002 | b_sh, // stur x2, [xB, #-8]         (must write xB - 8, NOT xB - 24!)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = swap_prog;
            s.x[stolen_b as usize] = DATA_GVA + 24;
            s.x[0] = (-2i64) as u64;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        unsafe {
            let p = host_data.cast::<u64>();
            assert_eq!(
                p.add(0).read_volatile(),
                0xaaaa_0000_0000_0000,
                "{regs:?} M_REG on stolen base must not clobber [xB, #-24]"
            );
            assert_eq!(
                p.add(1).read_volatile(),
                0xcccc_2222_2222_2222,
                "{regs:?} M_REG str [xB, #-16] mismatch"
            );
            assert_eq!(
                p.add(2).read_volatile(),
                0xbbbb_1111_1111_1111,
                "{regs:?} stur [xB, #-8] after M_REG on stolen base mismatch"
            );
        }

        // 9b: M_REG on already-validated stolen base crossing >= 32 GiB must NOT skip lsr+cbnz!
        write_u64s(high.page_ptr(0), 0, &[0xfeed_face_dead_beef]);
        let high_mreg_prog = CODE + 0x540;
        g.code(
            high_mreg_prog,
            &[
                0xf940_0004 | b_sh, // ldr x4, [xB, #0]       (marks xB in arena_ok_mask!)
                0xf860_6805 | b_sh, // ldr x5, [xB, x0]       (xB + x0 == HIGH_OVER_32G -> Tier 0!)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = high_mreg_prog;
            s.x[stolen_b as usize] = DATA_GVA;
            s.x[0] = HIGH_OVER_32G - DATA_GVA;
            s.x[5] = 0;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(
            g.cpu.state().x[5],
            0xfeed_face_dead_beef,
            "{regs:?} M_REG >= 32 GiB on validated stolen base must fall back to Tier 0"
        );

        // 9c: Out-of-range M_OFFSET (`#0x9000 > 32768`) on stolen base must NOT poison T2 as `xB`!
        write_u64s(host_data, 0, &[0x1122_3344_5566_7788]);
        write_u64s(
            data.page_ptr(1),
            0,
            &[0x99aa_bbcc_ddee_ff00, 0x0102_0304_0506_0708],
        );
        let far_off_prog = CODE + 0x580;
        g.code(
            far_off_prog,
            &[
                0x3de4_0000 | b_sh, // ldr q0, [xB, #0x9000]  (imm > 32768: overwrites T0!)
                0xf940_0003 | b_sh, // ldr x3, [xB, #0]       (must read DATA_GVA, NOT +0x9000!)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = far_off_prog;
            s.x[stolen_b as usize] = DATA_GVA;
            s.x[3] = 0;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().v[0][0], 0x99aa_bbcc_ddee_ff00);
        assert_eq!(g.cpu.state().v[0][1], 0x0102_0304_0506_0708);
        assert_eq!(
            g.cpu.state().x[3],
            0x1122_3344_5566_7788,
            "{regs:?} out-of-range M_OFFSET on stolen base must not poison T2"
        );

        // 10. Direct Arena hot trace compilation (BL/RET inlining + emit_trace_set_lr X30
        //     invalidation + intra-trace T2 caching). Put the loop in mirrored `LIT_CODE_GVA` so
        //     `ldr w6, [x30, #0]` inside the callee executes natively off the arena and fails
        //     immediately if `emit_trace_set_lr` forgets to invalidate cached `T2` for `x30`.
        let trace_loop = LIT_CODE_GVA + 0x100;
        let trace_insns: [u32; 8] = [
            0xaa00_03fe, // mov x30, x0 (x30 = DATA_GVA)
            0xf940_03c3, // ldr x3, [x30, #0] (caches T2 = x30 | H_BASE)
            0x9400_000e, // bl +0x38 (trace_callee = trace_loop + 0x40; overwrites x30!)
            0x8b03_0042, // add x2, x2, x3 (return word at trace_loop + 0xc)
            0x8b04_0042, // add x2, x2, x4
            0xf100_0421, // subs x1, x1, #1
            0x54ff_ff41, // b.ne -24 (trace_loop)
            SVC,
        ];
        let callee_insns: [u32; 5] = [
            0xb940_03c6, // ldr w6, [x30, #0] (must read 0x8b03_0042, NOT [DATA_GVA]!)
            0xf940_0404, // ldr x4, [x0, #8]  (caches T2 = x0 | H_BASE)
            0xf940_0805, // ldr x5, [x0, #16] (T2 hit inside trace)
            0x8b05_0084, // add x4, x4, x5
            0xd65f_03c0, // ret
        ];
        write_u64s(host_data, 0, &[3, 5, 7]);
        write_u32s(edge.page_ptr(2), 0x100, &trace_insns);
        write_u32s(edge.page_ptr(2), 0x140, &callee_insns);
        let traces_before = dbt.stats().traces;
        {
            let s = g.cpu.state_mut();
            s.pc = trace_loop;
            s.x[0] = DATA_GVA;
            s.x[1] = 5_000;
            s.x[2] = 0;
            s.x[6] = 0;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert!(
            dbt.stats().traces > traces_before,
            "{regs:?} Direct Arena hot BL/RET loop should compile a trace"
        );
        assert_eq!(g.cpu.state().x[2], 5_000 * (3 + 5 + 7));
        assert_eq!(
            g.cpu.state().x[6],
            0x8b03_0042,
            "{regs:?} emit_trace_set_lr must invalidate cached T2 for x30 inside Direct Arena trace"
        );

        if matches!(regs, DbtRegs::Default) {
            eprintln!(
                "DIRECT_ARENA_JIT_WORDS: struct8={w_struct} stolen4={w_stolen} prologue_epilogue={w_pro} lit4={w_lit}"
            );
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn direct_arena_trace_hoist_memop_and_leaf_inline() {
    if !Dbt::is_supported()
        || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != PAGE_SIZE as libc::c_long
    {
        return;
    }
    appine_engine::install_fault_guard();

    let arena = DirectArenaReservation::reserve();
    let arena_base = arena.base;

    const DATA_GVA: u64 = 0x0010_0000;
    const DATA_PAGES: usize = 24; // 96 KiB for large > 64 KiB memop tests
    const HIGH_OVER_32G: u64 = 0x10_0000_0000; // 64 GiB (outside 32 GiB arena)
    let data_len = DATA_PAGES * PAGE_SIZE as usize;

    let data = SharedMemfd::new(c"appine-da-hoist-memop", DATA_PAGES);
    let host_data = data.host.cast::<libc::c_void>();
    let high = SharedMemfd::new(c"appine-da-high", 2);
    let high_host = high.host.cast::<libc::c_void>();

    let mirror_map = |gva: u64, off: u64, len: usize, prot_flags: i32| {
        assert_eq!(off % PAGE_SIZE, 0);
        assert_eq!(len % PAGE_SIZE as usize, 0);
        data.mirror_pages(
            &arena,
            gva,
            (off / PAGE_SIZE) as usize,
            len / PAGE_SIZE as usize,
            prot_flags,
        );
    };
    let mirror_none = |gva: u64, len: usize| {
        arena.reset_prot_none(gva, len);
    };

    let b_imm = |from: u64, to: u64| -> u32 { 0x1400_0000 | branch_offset(from, to, 0x3ff_ffff) };
    let bl_imm = |from: u64, to: u64| -> u32 { 0x9400_0000 | branch_offset(from, to, 0x3ff_ffff) };
    let b_cond = |from: u64, to: u64, cond: u32| -> u32 { imm19(0x5400_0000, from, to, cond) };
    let cbz_x = |from: u64, to: u64, rt: u32| -> u32 { imm19(0xb400_0000, from, to, rt) };
    let cbnz_x = |from: u64, to: u64, rt: u32| -> u32 { imm19(0xb500_0000, from, to, rt) };
    const RET: u32 = 0xd65f_03c0;

    for regs in [DbtRegs::Default, DbtRegs::Go] {
        mirror_map(DATA_GVA, 0, data_len, libc::PROT_READ | libc::PROT_WRITE);
        let space =
            unsafe { DbtSpace::new_with_arena(0, regs, arena_base) }.expect("direct arena space");
        let mut dbt = Dbt::attach(&space, 0).unwrap();
        let mut g = Guest::new();
        unsafe {
            g.mmu
                .map(
                    DATA_GVA,
                    std::ptr::NonNull::new(host_data.cast()).unwrap(),
                    data_len as u64,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
            g.mmu
                .map(
                    HIGH_OVER_32G,
                    std::ptr::NonNull::new(high_host.cast()).unwrap(),
                    2 * PAGE_SIZE,
                    prot::READ | prot::WRITE,
                )
                .unwrap();
        }

        // ---- Part A: Direct Arena dbt_trace multi-block hot-loop hoisting + faults + FP ----
        let stolen_b: u32 = match regs {
            DbtRegs::Default => 26,
            DbtRegs::Go => 22,
        };
        let b_sh = stolen_b << 5;
        let head = CODE;
        let mid = CODE + 0x40;
        let cold = CODE + 0x80;
        let latch = CODE + 0xc0;
        let done = CODE + 0x100;

        // Multi-block loop using:
        // - normal invariant base X1 (reads [X1, #0] and [X1, #8])
        // - stolen invariant base xB (reads [xB, #0] and writes [xB, #8], plus M_REG [xB, X4, lsl #3])
        // - invariant SP (reads [sp, #0])
        // - FP accumulation `fadd d0, d0, d1` (exercises uses_fp loop_off hoisting!)
        g.code(
            head,
            &[
                0xf940_0025,              // ldr x5, [x1, #0]
                0xf940_03e6,              // ldr x6, [sp, #0]
                cbz_x(head + 8, cold, 3), // cold path when x3 == 0
                b_imm(head + 12, mid),
            ],
        );
        g.code(
            mid,
            &[
                0xf940_0427,        // ldr x7, [x1, #8]
                0xf940_0008 | b_sh, // ldr x8, [xB, #0]
                0xf864_7809 | b_sh, // ldr x9, [xB, x4, lsl #3] (invariant M_REG!)
                0x8b05_0042,        // add x2, x2, x5
                0x8b06_0042,        // add x2, x2, x6
                0x8b07_0042,        // add x2, x2, x7
                0x8b08_0042,        // add x2, x2, x8
                0x8b09_0042,        // add x2, x2, x9
                0x1e61_2800,        // fadd d0, d0, d1
                b_imm(mid + 36, latch),
            ],
        );
        g.code(
            cold,
            &[
                0x9100_0c42, // add x2, x2, #3
                b_imm(cold + 4, latch),
            ],
        );
        g.code(
            latch,
            &[
                0xf900_0402 | b_sh,         // str x2, [xB, #8]
                0xf100_0400,                // subs x0, x0, #1
                b_cond(latch + 8, head, 1), // b.ne head
                b_imm(latch + 12, done),
            ],
        );
        g.code(done, &[SVC]);

        unsafe {
            let p0 = host_data.cast::<u64>();
            p0.add(0).write_volatile(10); // [DATA+0]
            p0.add(1).write_volatile(20); // [DATA+8]
            let p1 = host_data.cast::<u8>().add(PAGE_SIZE as usize).cast::<u64>();
            p1.add(0).write_volatile(30); // [xB+0]
            p1.add(1).write_volatile(0); // [xB+8] (written)
            p1.add(2).write_volatile(40); // [xB+16] (M_REG x4=2)
            let sp_p = host_data
                .cast::<u8>()
                .add(2 * PAGE_SIZE as usize)
                .cast::<u64>();
            sp_p.write_volatile(5); // [sp+0]
        }

        let traces_before = dbt.stats().traces;
        let grouped_before = dbt.stats().insns_grouped;
        {
            let s = g.cpu.state_mut();
            s.pc = head;
            s.sp = DATA_GVA + 2 * PAGE_SIZE;
            s.x[0] = 4300;
            s.x[1] = DATA_GVA;
            s.x[2] = 0;
            s.x[3] = 1; // hot path
            s.x[4] = 2; // M_REG index -> +16
            s.x[stolen_b as usize] = DATA_GVA + PAGE_SIZE;
            s.v[0] = [0.0f64.to_bits(), 0];
            s.v[1] = [1.5f64.to_bits(), 0];
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        let traces_delta = dbt.stats().traces - traces_before;
        let grouped_delta = dbt.stats().insns_grouped - grouped_before;
        assert!(
            traces_delta >= 1,
            "{regs:?} Direct Arena multi-block hot loop must compile a trace (got {traces_delta})"
        );
        assert!(
            grouped_delta > 0,
            "{regs:?} Direct Arena trace must hoist invariant bases (insns_grouped={grouped_delta})"
        );
        assert_eq!(g.cpu.state().x[2], 4300 * (10 + 5 + 20 + 30 + 40));
        assert_eq!(f64::from_bits(g.cpu.state().v[0][0]), 4300.0 * 1.5);
        unsafe {
            let p1 = host_data.cast::<u8>().add(PAGE_SIZE as usize).cast::<u64>();
            assert_eq!(p1.add(1).read_volatile(), 4300 * (10 + 5 + 20 + 30 + 40));
        }

        // A2: Side-exit inside compiled Direct Arena trace (x3 == 0 takes cold path!)
        {
            let s = g.cpu.state_mut();
            s.pc = head;
            s.sp = DATA_GVA + 2 * PAGE_SIZE;
            s.x[0] = 5;
            s.x[1] = DATA_GVA;
            s.x[2] = 100;
            s.x[3] = 0; // cold path!
            s.x[4] = 2;
            s.x[stolen_b as usize] = DATA_GVA + PAGE_SIZE;
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[2], 100 + 5 * 3);

        // A3: Mid-trace PROT_NONE demand-paging read fault on hoisted [xB, #0] + CoW RO write fault on [xB, #8]!
        mirror_none(DATA_GVA + PAGE_SIZE, PAGE_SIZE as usize);
        {
            let s = g.cpu.state_mut();
            s.pc = head;
            s.sp = DATA_GVA + 2 * PAGE_SIZE;
            s.x[0] = 3;
            s.x[1] = DATA_GVA;
            s.x[2] = 0;
            s.x[3] = 1;
            s.x[4] = 2;
            s.x[stolen_b as usize] = DATA_GVA + PAGE_SIZE;
            s.v[0] = [0.0f64.to_bits(), 0];
            s.v[1] = [2.0f64.to_bits(), 0];
        }
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: DATA_GVA + PAGE_SIZE,
                access: Access::Read,
                kind: FaultKind::Page,
            },
            "{regs:?} mid-trace PROT_NONE demand fault on hoisted stolen base"
        );
        assert_eq!(g.cpu.state().pc, mid + 4);
        assert_eq!(g.cpu.state().x[5], 10);
        assert_eq!(g.cpu.state().x[7], 20);
        assert_eq!(g.cpu.state().x[stolen_b as usize], DATA_GVA + PAGE_SIZE);

        // Remap xB page READ-ONLY (simulating CoW!) -> read succeeds, store [xB, #8] faults Write!
        mirror_map(
            DATA_GVA + PAGE_SIZE,
            PAGE_SIZE,
            PAGE_SIZE as usize,
            libc::PROT_READ,
        );
        assert_eq!(
            dbt.run(&mut g.cpu),
            Exit::Fault {
                addr: DATA_GVA + PAGE_SIZE + 8,
                access: Access::Write,
                kind: FaultKind::Page,
            },
            "{regs:?} mid-trace CoW RO write fault on hoisted stolen base"
        );
        assert_eq!(g.cpu.state().pc, latch);
        assert_eq!(g.cpu.state().x[2], 10 + 5 + 20 + 30 + 40);
        assert_eq!(f64::from_bits(g.cpu.state().v[0][0]), 2.0);

        // Remap RW and finish remaining iterations cleanly!
        mirror_map(
            DATA_GVA + PAGE_SIZE,
            PAGE_SIZE,
            PAGE_SIZE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[2], 3 * (10 + 5 + 20 + 30 + 40));
        assert_eq!(f64::from_bits(g.cpu.state().v[0][0]), 6.0);

        // A4: Re-enter compiled trace with base >= 32 GiB (HIGH_OVER_32G): preheader R_UNGROUP
        //     must exit cleanly and execute via Tier 0 with exact values!
        unsafe {
            let hp = high_host.cast::<u64>();
            hp.add(0).write_volatile(7);
            hp.add(1).write_volatile(8);
        }
        {
            let s = g.cpu.state_mut();
            s.pc = head;
            s.sp = DATA_GVA + 2 * PAGE_SIZE;
            s.x[0] = 2;
            s.x[1] = HIGH_OVER_32G; // >= 32 GiB -> preheader R_UNGROUP!
            s.x[2] = 0;
            s.x[3] = 1;
            s.x[4] = 2;
            s.x[stolen_b as usize] = DATA_GVA + PAGE_SIZE;
            s.v[0] = [0.0f64.to_bits(), 0];
            s.v[1] = [1.0f64.to_bits(), 0];
        }
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(g.cpu.state().x[2], 2 * (7 + 5 + 8 + 30 + 40));

        // A5: Page-crossing hoisted LDP with Rt == Rn and Rt2 == Rn inside a Direct Arena hot
        //     trace (including out-of-imm7 offset exercising member_scratch): a demand-paging
        //     fault on the second 8 bytes must preserve Rn cleanly for restart.
        for &(rt2_aliases_rn, ldp_base) in &[(false, CODE + 0x780), (true, CODE + 0x800)] {
            let ldp_head = ldp_base;
            let ldp_body = ldp_base + 0x20;
            let ldp_done = ldp_base + 0x60;
            // Anchor the hoisted x1 group at offset 0 (DATA_GVA + 0xcf0), then place the affine
            // LDP at offset +0x308 (DATA_GVA + 0xff8, > 504 imm7 limit, crossing into page 1).
            let add_alias = if rt2_aliases_rn {
                0x910c_2026 // add x6, x1, #0x308
            } else {
                0x910c_2025 // add x5, x1, #0x308
            };
            let ldp_insn = if rt2_aliases_rn {
                0xa940_18c5 // ldp x5, x6, [x6]
            } else {
                0xa940_18a5 // ldp x5, x6, [x5]
            };
            g.code(
                ldp_head,
                &[cbz_x(ldp_head, ldp_done, 0), b_imm(ldp_head + 4, ldp_body)],
            );
            g.code(
                ldp_body,
                &[
                    0xf940_0027, // ldr x7, [x1, #0]
                    add_alias,
                    ldp_insn,
                    0x8b05_0042, // add x2, x2, x5
                    0x8b06_0042, // add x2, x2, x6
                    0x8b07_0042, // add x2, x2, x7
                    0xd100_0400, // sub x0, x0, #1
                    cbnz_x(ldp_body + 28, ldp_head, 0),
                    b_imm(ldp_body + 32, ldp_done),
                ],
            );
            g.code(ldp_done, &[SVC]);
            unsafe {
                data.page_ptr(0).add(0xcf0).cast::<u64>().write_volatile(3);
                data.page_ptr(0)
                    .add(0xff8)
                    .cast::<u64>()
                    .write_volatile(0x1111_2222_3333_4444);
                data.page_ptr(1)
                    .cast::<u64>()
                    .write_volatile(0x5555_6666_7777_8888);
            }
            let traces_before_ldp = dbt.stats().traces;
            {
                let s = g.cpu.state_mut();
                s.pc = ldp_head;
                s.x[0] = 5000;
                s.x[1] = DATA_GVA + 0xcf0;
                s.x[2] = 0;
            }
            run_to_svc(&mut dbt, &mut g.cpu);
            let iter_sum = 3u64
                .wrapping_add(0x1111_2222_3333_4444)
                .wrapping_add(0x5555_6666_7777_8888);
            assert_eq!(g.cpu.state().x[2], iter_sum.wrapping_mul(5000));
            assert!(
                dbt.stats().traces > traces_before_ldp,
                "{regs:?} hoisted LDP loop (rt2={rt2_aliases_rn}) must compile as a trace"
            );

            // Remap page 1 PROT_NONE so the hoisted page-crossing LDP faults on the second half.
            mirror_none(DATA_GVA + PAGE_SIZE, PAGE_SIZE as usize);
            {
                let s = g.cpu.state_mut();
                s.pc = ldp_head;
                s.x[0] = 3;
                s.x[1] = DATA_GVA + 0xcf0;
                s.x[2] = 0;
            }
            let exit = dbt.run(&mut g.cpu);
            assert_eq!(
                exit,
                Exit::Fault {
                    addr: DATA_GVA + PAGE_SIZE,
                    access: Access::Read,
                    kind: FaultKind::Page,
                },
                "{regs:?} hoisted page-crossing LDP (rt2={rt2_aliases_rn}) must fault on page 1"
            );
            assert_eq!(g.cpu.state().pc, ldp_body + 8);
            let rn_val = if rt2_aliases_rn {
                g.cpu.state().x[6]
            } else {
                g.cpu.state().x[5]
            };
            assert_eq!(
                rn_val,
                DATA_GVA + 0xff8,
                "{regs:?} hoisted LDP (rt2={rt2_aliases_rn}) must not corrupt Rn before page-1 fault"
            );

            mirror_map(
                DATA_GVA + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[2], iter_sum.wrapping_mul(3));
        }

        // ---- Part B: Direct Arena In-Cache Libc memop Accelerators ----
        // Real minimal ARM64 fallback implementations at distinct PCs so both in-cache hits AND
        // demand-page / CoW / OOB fallbacks execute architecturally exact guest code!
        let fn_memset = CODE + 0x200;
        let fn_memcpy = CODE + 0x240;
        let fn_memmove = CODE + 0x2a0;
        let fn_memcmp = CODE + 0x300;
        let fn_memchr = CODE + 0x360;
        let fn_strlen = CODE + 0x3c0;
        let fn_strcmp = CODE + 0x400;
        let fn_strncmp = CODE + 0x460;
        let call_site = CODE + 0x500;

        // memset(x0=dst, x1=c, x2=n) -> x0=dst
        g.code(
            fn_memset,
            &[
                0xaa00_03e9, // mov x9, x0
                0xaa02_03ea, // mov x10, x2
                cbz_x(fn_memset + 8, fn_memset + 24, 10),
                0x3800_1521, // strb w1, [x9], #1
                0xd100_054a, // sub x10, x10, #1
                cbnz_x(fn_memset + 20, fn_memset + 12, 10),
                RET,
            ],
        );
        // memcpy/memmove(x0=dst, x1=src, x2=n) -> x0=dst (overlap-safe!)
        let emit_memmove_guest = |g: &mut Guest, base: u64| {
            g.code(
                base,
                &[
                    cbz_x(base, base + 76, 2),        // +0:  cbz x2, done
                    0xeb01_001f,                      // +4:  cmp x0, x1
                    b_cond(base + 8, base + 76, 0),   // +8:  b.eq done
                    b_cond(base + 12, base + 48, 8),  // +12: b.hi bwd
                    0xaa00_03e9,                      // +16: mov x9, x0
                    0xaa01_03ea,                      // +20: mov x10, x1
                    0xaa02_03eb,                      // +24: mov x11, x2
                    0x3840_154c,                      // +28: ldrb w12, [x10], #1
                    0x3800_152c,                      // +32: strb w12, [x9], #1
                    0xd100_056b,                      // +36: sub x11, x11, #1
                    cbnz_x(base + 40, base + 28, 11), // +40: cbnz x11, fwd
                    RET,                              // +44: ret
                    0x8b02_0009,                      // +48: bwd: add x9, x0, x2
                    0x8b02_002a,                      // +52: add x10, x1, x2
                    0xaa02_03eb,                      // +56: mov x11, x2
                    0x385f_fd4c,                      // +60: ldrb w12, [x10, #-1]!
                    0x381f_fd2c,                      // +64: strb w12, [x9, #-1]!
                    0xd100_056b,                      // +68: sub x11, x11, #1
                    cbnz_x(base + 72, base + 60, 11), // +72: cbnz x11, bwd_loop
                    RET,                              // +76: done: ret
                ],
            );
        };
        emit_memmove_guest(&mut g, fn_memcpy);
        emit_memmove_guest(&mut g, fn_memmove);

        // memcmp(x0=a, x1=b, x2=n) -> x0
        g.code(
            fn_memcmp,
            &[
                cbz_x(fn_memcmp, fn_memcmp + 36, 2),        // +0: cbz x2, eq
                0x3840_1409,                                // +4: ldrb w9, [x0], #1
                0x3840_142a,                                // +8: ldrb w10, [x1], #1
                0xcb0a_012b,                                // +12: sub x11, x9, x10
                cbnz_x(fn_memcmp + 16, fn_memcmp + 28, 11), // +16: cbnz x11, diff
                0xd100_0442,                                // +20: sub x2, x2, #1
                cbnz_x(fn_memcmp + 24, fn_memcmp + 4, 2),   // +24: cbnz x2, loop
                0xaa0b_03e0,                                // +28: diff: mov x0, x11
                RET,                                        // +32: ret
                0xd280_0000,                                // +36: eq: mov x0, #0
                RET,                                        // +40: ret
            ],
        );
        // memchr(x0=s, x1=c, x2=n) -> x0
        g.code(
            fn_memchr,
            &[
                0x9240_1c21,                              // +0: and x1, x1, #0xff
                cbz_x(fn_memchr + 4, fn_memchr + 36, 2),  // +4: cbz x2, notfound
                0x3840_1409,                              // +8: ldrb w9, [x0], #1
                0xcb01_0129,                              // +12: sub x9, x9, x1
                cbz_x(fn_memchr + 16, fn_memchr + 28, 9), // +16: cbz x9, found
                0xd100_0442,                              // +20: sub x2, x2, #1
                cbnz_x(fn_memchr + 24, fn_memchr + 8, 2), // +24: cbnz x2, loop
                0xd100_0400,                              // +28: found: sub x0, x0, #1
                RET,                                      // +32: ret
                0xd280_0000,                              // +36: notfound: mov x0, #0
                RET,                                      // +40: ret
            ],
        );
        // strlen(x0=s) -> x0
        g.code(
            fn_strlen,
            &[
                0xaa00_03e9,                              // +0: mov x9, x0
                0x3840_152a,                              // +4: ldrb w10, [x9], #1
                cbnz_x(fn_strlen + 8, fn_strlen + 4, 10), // +8: cbnz x10, loop
                0xd100_0529,                              // +12: sub x9, x9, #1
                0xcb00_0120,                              // +16: sub x0, x9, x0
                RET,                                      // +20: ret
            ],
        );
        // strcmp(x0=a, x1=b) -> x0
        g.code(
            fn_strcmp,
            &[
                0x3840_1409,                                // +0: ldrb w9, [x0], #1
                0x3840_142a,                                // +4: ldrb w10, [x1], #1
                0xcb0a_012b,                                // +8: sub x11, x9, x10
                cbnz_x(fn_strcmp + 12, fn_strcmp + 20, 11), // +12: cbnz x11, done
                cbnz_x(fn_strcmp + 16, fn_strcmp, 9),       // +16: cbnz x9, loop
                0xaa0b_03e0,                                // +20: done: mov x0, x11
                RET,                                        // +24: ret
            ],
        );
        // strncmp(x0=a, x1=b, x2=n) -> x0
        g.code(
            fn_strncmp,
            &[
                cbz_x(fn_strncmp, fn_strncmp + 40, 2),        // +0: cbz x2, eq
                0x3840_1409,                                  // +4: ldrb w9, [x0], #1
                0x3840_142a,                                  // +8: ldrb w10, [x1], #1
                0xcb0a_012b,                                  // +12: sub x11, x9, x10
                cbnz_x(fn_strncmp + 16, fn_strncmp + 32, 11), // +16: cbnz x11, diff
                cbz_x(fn_strncmp + 20, fn_strncmp + 32, 9),   // +20: cbz x9, diff
                0xd100_0442,                                  // +24: sub x2, x2, #1
                cbnz_x(fn_strncmp + 28, fn_strncmp + 4, 2),   // +28: cbnz x2, loop
                0xaa0b_03e0,                                  // +32: diff: mov x0, x11
                RET,                                          // +36: ret
                0xd280_0000,                                  // +40: eq: mov x0, #0
                RET,                                          // +44: ret
            ],
        );

        space.set_memops(&[
            DbtMemop {
                pc: fn_memset,
                kind: MEMOP_MEMSET,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_memcpy,
                kind: MEMOP_MEMCPY,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_memmove,
                kind: MEMOP_MEMMOVE,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_memcmp,
                kind: MEMOP_MEMCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_memchr,
                kind: MEMOP_MEMCHR,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_strlen,
                kind: MEMOP_STRLEN,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_strcmp,
                kind: MEMOP_STRCMP,
                reserved: 0,
            },
            DbtMemop {
                pc: fn_strncmp,
                kind: MEMOP_STRNCMP,
                reserved: 0,
            },
        ]);

        // Helper: invoke memop via BL at `call_site`, checking NZCV and X3..X7 preservation!
        let call_memop =
            |g: &mut Guest, dbt: &mut Dbt, target: u64, x0: u64, x1: u64, x2: u64| -> (u64, u64) {
                g.code(call_site, &[bl_imm(call_site, target), SVC]);
                dbt.invalidate(&g.cpu, call_site, 8);
                let interp_before = dbt.stats().exits_interp;
                {
                    let s = g.cpu.state_mut();
                    s.pc = call_site;
                    s.x[0] = x0;
                    s.x[1] = x1;
                    s.x[2] = x2;
                    s.x[3] = 0x3333_0000_0000_0003;
                    s.x[4] = 0x4444_0000_0000_0004;
                    s.x[5] = 0x5555_0000_0000_0005;
                    s.x[6] = 0x6666_0000_0000_0006;
                    s.x[7] = 0x7777_0000_0000_0007;
                    s.nzcv = 0xa000_0000;
                }
                run_to_svc(dbt, &mut g.cpu);
                let s = g.cpu.state();
                assert_eq!(s.x[3], 0x3333_0000_0000_0003, "{regs:?} x3 clobbered");
                assert_eq!(s.x[4], 0x4444_0000_0000_0004, "{regs:?} x4 clobbered");
                assert_eq!(s.x[5], 0x5555_0000_0000_0005, "{regs:?} x5 clobbered");
                assert_eq!(s.x[6], 0x6666_0000_0000_0006, "{regs:?} x6 clobbered");
                assert_eq!(s.x[7], 0x7777_0000_0000_0007, "{regs:?} x7 clobbered");
                (s.x[0], dbt.stats().exits_interp - interp_before)
            };

        let host_slice = |off: usize, len: usize| -> &[u8] {
            unsafe { std::slice::from_raw_parts(host_data.cast::<u8>().add(off), len) }
        };
        let host_slice_mut = |off: usize, len: usize| -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(host_data.cast::<u8>().add(off), len) }
        };

        // B1: memset (tiny 0/17, in-cache 32/33/4096 cross-page, large 8192 via exec_memop)
        for &(off, len, byte, expect_in_cache) in &[
            (0usize, 0usize, 0x11u8, false),
            (5, 17, 0x22, false),
            (1, 32, 0x33, true),
            (3, 33, 0x44, true),
            (4080, 4096, 0x55, true), // crosses page 0 -> page 1!
            (0, 8192, 0x66, false),   // > 4 KiB -> exec_memop host NEON!
        ] {
            host_slice_mut(0, 12288).fill(0xee);
            let (ret, interps) = call_memop(
                &mut g,
                &mut dbt,
                fn_memset,
                DATA_GVA + off as u64,
                byte as u64,
                len as u64,
            );
            assert_eq!(ret, DATA_GVA + off as u64, "{regs:?} memset ret len={len}");
            if expect_in_cache {
                assert_eq!(
                    interps, 0,
                    "{regs:?} memset len={len} must hit in-cache helper"
                );
                assert_eq!(g.cpu.state().nzcv, 0xa000_0000, "{regs:?} memset NZCV");
            }
            assert!(host_slice(off, len).iter().all(|&b| b == byte));
            if off > 0 {
                assert_eq!(host_slice(off - 1, 1)[0], 0xee);
            }
            assert_eq!(host_slice(off + len, 1)[0], 0xee);
        }

        // B2: memcpy / memmove (unaligned, cross-page, large > 4 KiB, forward & backward overlap)
        for &(dst_off, src_off, len, expect_in_cache) in &[
            (200usize, 0usize, 0usize, false),
            (201, 3, 19, false),
            (203, 5, 32, true),
            (4085, 7, 137, true), // unaligned cross-page!
            (4096, 0, 4096, true),
            (16384, 0, 16384, false), // > 4 KiB -> exec_memop!
            (100, 116, 128, true),    // forward overlap (dst < src)
            (116, 100, 128, true),    // backward overlap (dst > src)
            (100, 100, 128, true),    // identical dst == src
        ] {
            let mut expected = vec![0u8; 32768];
            for (i, b) in expected.iter_mut().enumerate() {
                *b = ((i * 73 + 19) & 0xff) as u8;
            }
            host_slice_mut(0, 32768).copy_from_slice(&expected);
            expected.copy_within(src_off..src_off + len, dst_off);
            let target = if dst_off > src_off && dst_off < src_off + len {
                fn_memmove
            } else {
                fn_memcpy
            };
            let (ret, interps) = call_memop(
                &mut g,
                &mut dbt,
                target,
                DATA_GVA + dst_off as u64,
                DATA_GVA + src_off as u64,
                len as u64,
            );
            assert_eq!(ret, DATA_GVA + dst_off as u64);
            if expect_in_cache {
                assert_eq!(
                    interps, 0,
                    "{regs:?} memmove len={len} must hit in-cache helper"
                );
                assert_eq!(g.cpu.state().nzcv, 0xa000_0000);
            }
            assert_eq!(
                host_slice(0, 32768),
                expected.as_slice(),
                "{regs:?} memmove len={len}"
            );
        }

        // B3: Overlapping backward memmove crossing into a PROT_NONE demand-paged page + CoW RO dst:
        //     PROVES zero corruption of src before fault and 100% exact copy after demand-page!
        {
            let mut expected = vec![0u8; 8192];
            for (i, b) in expected.iter_mut().enumerate() {
                *b = ((i * 37 + 5) & 0xff) as u8;
            }
            host_slice_mut(0, 8192).copy_from_slice(&expected);
            let src_off = 3000usize;
            let dst_off = 3100usize;
            let len = 2000usize; // dst spans page 0 (3100..4096) -> page 1 (4096..5100)
            let before_fault_snap = expected.clone();
            expected.copy_within(src_off..src_off + len, dst_off);

            // Make page 1 PROT_NONE!
            mirror_none(DATA_GVA + PAGE_SIZE, PAGE_SIZE as usize);
            g.code(call_site, &[bl_imm(call_site, fn_memmove), SVC]);
            dbt.invalidate(&g.cpu, call_site, 8);
            {
                let s = g.cpu.state_mut();
                s.pc = call_site;
                s.x[0] = DATA_GVA + dst_off as u64;
                s.x[1] = DATA_GVA + src_off as u64;
                s.x[2] = len as u64;
            }
            // In-cache probe faults on page 1 -> guard.c returns 2 -> guest memmove runs ->
            // guest bwd loop reads src[len-1] on page 1 FIRST -> page 0 must be 100% untouched!
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    addr: DATA_GVA + (src_off + len - 1) as u64,
                    access: Access::Read,
                    kind: FaultKind::Page,
                },
                "{regs:?} overlapping memmove PROT_NONE demand fault"
            );
            assert_eq!(
                host_slice(0, 4096),
                &before_fault_snap[..4096],
                "{regs:?} overlapping memmove must NOT corrupt page 0 before page 1 fault!"
            );

            // Remap page 1 READ-ONLY (CoW) -> still faults Write with zero corruption!
            mirror_map(
                DATA_GVA + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE as usize,
                libc::PROT_READ,
            );
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    addr: DATA_GVA + (dst_off + len - 1) as u64,
                    access: Access::Write,
                    kind: FaultKind::Page,
                },
                "{regs:?} overlapping memmove CoW RO write fault"
            );
            assert_eq!(host_slice(0, 4096), &before_fault_snap[..4096]);

            // Remap page 1 RW and resume -> exact overlapping copy!
            mirror_map(
                DATA_GVA + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], DATA_GVA + dst_off as u64);
            assert_eq!(host_slice(0, 8192), expected.as_slice());
        }

        // B4: memcmp (equal, diff, unsigned 0xff vs 0x01, > 64 KiB exec_memop)
        {
            host_slice_mut(0, 8192).fill(0x41);
            host_slice_mut(8192, 8192).fill(0x41);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_memcmp, DATA_GVA, DATA_GVA + 8192, 4100);
            assert_eq!(r, 0);
            assert_eq!(interps, 0);

            host_slice_mut(35, 1)[0] = 0xff;
            host_slice_mut(8192 + 35, 1)[0] = 0x01;
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_memcmp, DATA_GVA, DATA_GVA + 8192, 37);
            assert!(
                (r as i64) > 0,
                "{regs:?} memcmp 0xff vs 0x01 must be positive, got {}",
                r as i64
            );
            assert_eq!(interps, 0);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_memcmp, DATA_GVA + 8192, DATA_GVA, 37);
            assert!(
                (r as i64) < 0,
                "{regs:?} memcmp 0x01 vs 0xff must be negative, got {}",
                r as i64
            );
            assert_eq!(interps, 0);

            // > 64 KiB -> exec_memop
            host_slice_mut(0, 70000).fill(0x2a);
            host_slice_mut(70000, 4).fill(0x2a);
            let (r, _) = call_memop(&mut g, &mut dbt, fn_memcmp, DATA_GVA, DATA_GVA + 4, 68000);
            assert_eq!(r, 0);
        }

        // B5: strlen, memchr, strcmp, strncmp (unaligned 0..7, cross-page, PROT_NONE guard right
        //     after NUL, PROT_NONE demand-page mid-string, strlen(NULL) exact fault!)
        {
            // Unaligned strlen (offsets 0..7) + cross-page strlen (5000 B)
            for align in 0usize..8 {
                let len = 13 + align * 3;
                host_slice_mut(0, 64).fill(0);
                host_slice_mut(align, len).fill(b'a');
                let (r, interps) =
                    call_memop(&mut g, &mut dbt, fn_strlen, DATA_GVA + align as u64, 0, 0);
                assert_eq!(r, len as u64, "{regs:?} strlen align={align}");
                assert_eq!(interps, 0);
            }
            host_slice_mut(0, 6000).fill(b'x');
            host_slice_mut(5000, 1)[0] = 0;
            let (r, interps) = call_memop(&mut g, &mut dbt, fn_strlen, DATA_GVA, 0, 0);
            assert_eq!(r, 5000);
            assert_eq!(interps, 0);

            // String ending 2 bytes before a PROT_NONE guard page:
            mirror_none(DATA_GVA + PAGE_SIZE, PAGE_SIZE as usize);
            host_slice_mut(4093, 3).copy_from_slice(b"hi\0");
            let (r, interps) = call_memop(&mut g, &mut dbt, fn_strlen, DATA_GVA + 4093, 0, 0);
            assert_eq!(r, 2, "{regs:?} strlen 2B before PROT_NONE page");
            assert_eq!(
                interps, 0,
                "{regs:?} aligned strlen must NOT fault at page end"
            );

            // strcmp / strncmp with 2B string right before a PROT_NONE page: page-safe chunking
            // must complete in-cache without faulting on page 1 or falling back to guest code!
            host_slice_mut(0, 3).copy_from_slice(b"hi\0");
            // Warm fn_strcmp / fn_strncmp memop entry blocks first so any fallback to fn_strcmp+4
            // would translate an extra block.
            let (r, interps) = call_memop(&mut g, &mut dbt, fn_strcmp, DATA_GVA, DATA_GVA, 0);
            assert_eq!(r, 0);
            assert_eq!(interps, 0);
            let (r, interps) = call_memop(&mut g, &mut dbt, fn_strncmp, DATA_GVA, DATA_GVA, 100);
            assert_eq!(r, 0);
            assert_eq!(interps, 0);
            let blocks_before_tail_cmp = dbt.stats().blocks;
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_strcmp, DATA_GVA + 4093, DATA_GVA, 0);
            assert_eq!(r, 0, "{regs:?} strcmp 2B before PROT_NONE page");
            assert_eq!(interps, 0);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_strncmp, DATA_GVA + 4093, DATA_GVA, 100);
            assert_eq!(r, 0, "{regs:?} strncmp 2B before PROT_NONE page");
            assert_eq!(interps, 0);
            // call_site is invalidated twice (2 blocks); guest fn_strcmp+4 / fn_strncmp+4 must NOT
            // have been translated (no SIGSEGV fallback into guest libc).
            assert_eq!(
                dbt.stats().blocks - blocks_before_tail_cmp,
                2,
                "{regs:?} page-tail strcmp/strncmp must stay in-cache without SIGSEGV fallback"
            );

            // strlen crossing into PROT_NONE demand-paged page -> exact Read fault -> map -> exact len!
            host_slice_mut(4090, 6).fill(b'z');
            host_slice_mut(4096, 10).fill(b'z');
            host_slice_mut(4106, 1)[0] = 0;
            g.code(call_site, &[bl_imm(call_site, fn_strlen), SVC]);
            dbt.invalidate(&g.cpu, call_site, 8);
            g.cpu.state_mut().pc = call_site;
            g.cpu.state_mut().x[0] = DATA_GVA + 4090;
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    addr: DATA_GVA + PAGE_SIZE,
                    access: Access::Read,
                    kind: FaultKind::Page,
                },
                "{regs:?} strlen crossing into PROT_NONE demand page"
            );
            mirror_map(
                DATA_GVA + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            run_to_svc(&mut dbt, &mut g.cpu);
            assert_eq!(g.cpu.state().x[0], 16);

            // strlen(NULL) -> exact guest Fault at addr 0 (never HostFault!)
            g.code(call_site, &[bl_imm(call_site, fn_strlen), SVC]);
            dbt.invalidate(&g.cpu, call_site, 8);
            g.cpu.state_mut().pc = call_site;
            g.cpu.state_mut().x[0] = 0;
            assert_eq!(
                dbt.run(&mut g.cpu),
                Exit::Fault {
                    addr: 0,
                    access: Access::Read,
                    kind: FaultKind::Page,
                },
                "{regs:?} strlen(NULL) must report exact guest fault at 0"
            );

            // memchr (pre-aligned, word hit, tail hit, not-found, n=u64::MAX)
            host_slice_mut(0, 256).fill(b'A');
            host_slice_mut(1, 1)[0] = b'!';
            host_slice_mut(19, 1)[0] = b'?';
            host_slice_mut(67, 1)[0] = b'#';
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_memchr, DATA_GVA + 1, b'!' as u64, 100);
            assert_eq!(r, DATA_GVA + 1);
            assert_eq!(interps, 0);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_memchr, DATA_GVA + 2, b'?' as u64, 100);
            assert_eq!(r, DATA_GVA + 19);
            assert_eq!(interps, 0);
            let (r, interps) = call_memop(
                &mut g,
                &mut dbt,
                fn_memchr,
                DATA_GVA + 3,
                b'#' as u64,
                u64::MAX,
            );
            assert_eq!(r, DATA_GVA + 67);
            assert_eq!(interps, 0);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_memchr, DATA_GVA + 3, b'$' as u64, 50);
            assert_eq!(r, 0);
            assert_eq!(interps, 0);

            // strcmp & strncmp (equal, diff, unsigned 0xfe vs 0x02, bounded n)
            host_slice_mut(0, 32).copy_from_slice(b"hello_world_0123456789_abcdef00\0");
            host_slice_mut(64, 32).copy_from_slice(b"hello_world_0123456789_abcdef00\0");
            let (r, interps) = call_memop(&mut g, &mut dbt, fn_strcmp, DATA_GVA, DATA_GVA + 64, 0);
            assert_eq!(r, 0);
            assert_eq!(interps, 0);
            host_slice_mut(20, 1)[0] = 0xfe;
            host_slice_mut(64 + 20, 1)[0] = 0x02;
            let (r, interps) = call_memop(&mut g, &mut dbt, fn_strcmp, DATA_GVA, DATA_GVA + 64, 0);
            assert!((r as i64) > 0);
            assert_eq!(interps, 0);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_strncmp, DATA_GVA, DATA_GVA + 64, 20);
            assert_eq!(r, 0);
            assert_eq!(interps, 0);
            let (r, interps) =
                call_memop(&mut g, &mut dbt, fn_strncmp, DATA_GVA, DATA_GVA + 64, 21);
            assert!((r as i64) > 0);
            assert_eq!(interps, 0);

            // Cross-page equal and differing strcmp / strncmp (spanning 5000 B across 2 pages)
            host_slice_mut(0, 5001).fill(b'm');
            host_slice_mut(5000, 1)[0] = 0;
            host_slice_mut(8192 + 5, 5001).fill(b'm');
            host_slice_mut(8192 + 5 + 5000, 1)[0] = 0;
            let (r, interps) = call_memop(
                &mut g,
                &mut dbt,
                fn_strcmp,
                DATA_GVA,
                DATA_GVA + 8192 + 5,
                0,
            );
            assert_eq!(r, 0);
            assert_eq!(interps, 0);
            let (r, interps) = call_memop(
                &mut g,
                &mut dbt,
                fn_strncmp,
                DATA_GVA,
                DATA_GVA + 8192 + 5,
                5000,
            );
            assert_eq!(r, 0);
            assert_eq!(interps, 0);
            host_slice_mut(4095, 1)[0] = b'z';
            let (r, interps) = call_memop(
                &mut g,
                &mut dbt,
                fn_strcmp,
                DATA_GVA,
                DATA_GVA + 8192 + 5,
                0,
            );
            assert_eq!(r as i64, (b'z' as i64) - (b'm' as i64));
            assert_eq!(interps, 0);

            // B6: OOB >= 32 GiB (HIGH_OVER_32G) succeeds via exec_memop fallback!
            unsafe {
                std::ptr::write_bytes(high_host.cast::<u8>(), 0x77, 256);
            }
            let (ret, _) = call_memop(&mut g, &mut dbt, fn_memset, HIGH_OVER_32G, 0x99, 256);
            assert_eq!(ret, HIGH_OVER_32G);
            unsafe {
                let s = std::slice::from_raw_parts(high_host.cast::<u8>(), 256);
                assert!(s.iter().all(|&b| b == 0x99));
            }
            // 64-bit wraparound dst = u64::MAX - 15, n = 64 -> must fault cleanly (never HostFault!)
            g.code(call_site, &[bl_imm(call_site, fn_memset), SVC]);
            dbt.invalidate(&g.cpu, call_site, 8);
            {
                let s = g.cpu.state_mut();
                s.pc = call_site;
                s.x[0] = u64::MAX - 15;
                s.x[1] = 0xaa;
                s.x[2] = 64;
            }
            assert!(
                matches!(dbt.run(&mut g.cpu), Exit::Fault { .. }),
                "{regs:?} wraparound memset must report guest Fault, never HostFault"
            );

            // B7: Exclusive reservation (LDXR) must survive a memop_ranges STEP_TIER0 handoff
            //     when self-copy memmove(p, p, 64) on a PROT_READ page traps on the pre-mutation
            //     write probe and guest memmove returns immediately without faulting.
            let excl_site = CODE + 0x880;
            g.code(
                excl_site,
                &[
                    0xc85f_7dee, // ldxr x14, [x15]
                    bl_imm(excl_site + 4, fn_memmove),
                    0xc80c_7ded, // stxr w12, x13, [x15]
                    SVC,
                ],
            );
            unsafe {
                data.page_ptr(0)
                    .add(0x200)
                    .cast::<u64>()
                    .write_volatile(0x1122_3344_5566_7788);
            }
            mirror_map(
                DATA_GVA + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE as usize,
                libc::PROT_READ,
            );
            {
                let s = g.cpu.state_mut();
                s.pc = excl_site;
                s.x[0] = DATA_GVA + PAGE_SIZE;
                s.x[1] = DATA_GVA + PAGE_SIZE;
                s.x[2] = 64;
                s.x[15] = DATA_GVA + 0x200;
                s.x[12] = 1;
                s.x[13] = 0x99aa_bbcc_ddee_ff00;
            }
            run_to_svc(&mut dbt, &mut g.cpu);
            mirror_map(
                DATA_GVA + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            assert_eq!(g.cpu.state().x[0], DATA_GVA + PAGE_SIZE);
            assert_eq!(g.cpu.state().x[14], 0x1122_3344_5566_7788);
            assert_eq!(
                g.cpu.state().x[12],
                0,
                "{regs:?} LDXR/STXR reservation must survive memop_ranges STEP_TIER0 handoff"
            );
            assert_eq!(
                unsafe { data.page_ptr(0).add(0x200).cast::<u64>().read_volatile() },
                0x99aa_bbcc_ddee_ff00
            );
        }

        // ---- Part C: Direct Arena leaf inlining (12 insns, 3 memops) + nested FP call/ret ----
        // Register immutable + ro_immutable covering CODE page so try_inline_leaf_bl activates!
        let src = DbtSource {
            start: CODE,
            len: PAGE_SIZE,
            id: [0x11, 0x22, 0, 0x44, PAGE_SIZE],
        };
        space.set_immutable_sources(&[src]);
        space.set_ro_sources(&[src]);

        let leaf_fn = CODE + 0x600;
        let leaf_caller = CODE + 0x660;
        // 11-insn, 3-memop leaf (> soft-MMU 8-insn/1-memop cap, <= DA 16-insn/4-memop cap!)
        g.code(
            leaf_fn,
            &[
                0xf940_0001, // ldr x1, [x0, #0]
                0xf940_0402, // ldr x2, [x0, #8]
                0xf940_0803, // ldr x3, [x0, #16]
                0x8b02_0021, // add x1, x1, x2
                0x8b03_0021, // add x1, x1, x3
                0x9100_0421, // add x1, x1, #1
                0x9100_0821, // add x1, x1, #2
                0x9100_0c21, // add x1, x1, #3
                0x9100_1021, // add x1, x1, #4
                0xaa01_03e0, // mov x0, x1
                RET,
            ],
        );
        g.code(leaf_caller, &[bl_imm(leaf_caller, leaf_fn), SVC]);
        unsafe {
            let p = host_data.cast::<u64>();
            p.add(0).write_volatile(100);
            p.add(1).write_volatile(200);
            p.add(2).write_volatile(300);
        }
        let blocks_before_leaf = dbt.stats().blocks;
        g.cpu.state_mut().pc = leaf_caller;
        g.cpu.state_mut().x[0] = DATA_GVA;
        run_to_svc(&mut dbt, &mut g.cpu);
        assert_eq!(
            g.cpu.state().x[0],
            610,
            "{regs:?} Direct Arena 11-insn 3-memop leaf inline"
        );
        // Caller (inlining leaf_fn) + continuation SVC = 2 blocks (without inlining: 3 blocks!).
        assert_eq!(
            dbt.stats().blocks - blocks_before_leaf,
            2,
            "{regs:?} Direct Arena 11-insn 3-memop leaf must inline into caller"
        );

        // Nested FP caller -> non-inlined callee with SVC (clears dbt_fp_loaded = 0!) -> returns
        // via integer-only block to FP continuation: verifies call return pad preserves FP state!
        let fp_callee = CODE + 0x700;
        let fp_caller = CODE + 0x740;
        g.code(
            fp_callee,
            &[
                0xd400_0021, // svc #1 (exits Tier 1 -> clears dbt_fp_loaded = 0!)
                0x9100_0400, // add x0, x0, #1 (integer-only block -> dbt_fp_loaded stays 0!)
                RET,         // pops shadow stack -> jumps to fp_caller landing pad!
            ],
        );
        g.code(
            fp_caller,
            &[
                0x1e61_2800, // fadd d0, d0, d1 (activates dbt_fp_loaded = 1)
                bl_imm(fp_caller + 4, fp_callee),
                0x1e61_2800, // fadd d0, d0, d1 (continuation MUST reload FP!)
                SVC,
            ],
        );
        {
            let s = g.cpu.state_mut();
            s.pc = fp_caller;
            s.x[0] = 41;
            s.v[0] = [12.0f64.to_bits(), 0];
            s.v[1] = [2.5f64.to_bits(), 0];
        }
        assert_eq!(dbt.run(&mut g.cpu), Exit::Svc { imm: 1 });
        assert_eq!(dbt.run(&mut g.cpu), Exit::Svc { imm: 0 });
        assert_eq!(g.cpu.state().x[0], 42);
        assert_eq!(
            f64::from_bits(g.cpu.state().v[0][0]),
            17.0,
            "{regs:?} FP state across SVC-exiting callee return pad must remain exact"
        );
    }
}

#[path = "dbt/disk.rs"]
mod disk;
